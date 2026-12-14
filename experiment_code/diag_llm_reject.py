# -*- coding: utf-8 -*-
"""2026 CVE LLM 诊断: 前 N 个 CVE 跑 LLM 过滤, 按 CWE/语言/弱信号分层 输出汇总。"""
from __future__ import annotations
import json
import sys
import time
import threading
from pathlib import Path
from collections import defaultdict, Counter

sys.path.insert(0, "d:/my_datavul")
from vulds import nvd_extract as ne
from vulds import pipeline as pl
from vulds.github_fetch import GitHubClient
from vulds.llm_filter import MonoLLMFilter, LABEL_SECURITY
from vulds.config import load_config


class _SampleTimeout(Exception):
    """单样本 LLM 过滤超时(避免大文件/大 diff 卡死整个批)。"""
    pass


def _call_with_timeout(fn, args=(), kwargs=None, timeout=300):
    """Windows 兼容的线程级超时调用(300s 墙钟上限)。"""
    kwargs = kwargs or {}
    result_holder = {}

    def _worker():
        try:
            result_holder["result"] = fn(*args, **kwargs)
        except Exception as e:
            result_holder["exc"] = e

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise _SampleTimeout(f"timeout after {timeout}s")
    if "exc" in result_holder:
        raise result_holder["exc"]
    return result_holder["result"]


def _timeout_filter(llm, sample, timeout=300):
    """给 llm.filter() 加墙钟超时。超时按 API 故障处理: 放行并打 llm_error/timeout 标记。"""
    try:
        return _call_with_timeout(llm.filter, args=(sample,), timeout=timeout)
    except _SampleTimeout:
        return {
            "keep": True,
            "label_corrected": False,
            "undecidable": None,
            "classification": None,
            "root_cause": {"undecidable": False, "reasoning": f"timeout_{timeout}s",
                           "rca_file_lines": [], "iterations": 0},
            "llm_mock": False,
            "llm_unfiltered": True,
            "llm_error": True,
            "llm_timeout": True,
            "consistency": None,
        }


# 已知死锁 CVE: threading.join 超时对 subprocess 阻塞不可靠, 这些 CVE 会卡住整个批。
# CVE-2026-22602: 大 commit + joern CLI 不退出, 实测卡 >20min 仍不返回。
# CVE-2026-22589: 同样模式, 卡在 _process_one_cve 内部 >25min 无响应。
KNOWN_DEADLOCK_CVES = {"CVE-2026-22602", "CVE-2026-22589"}


def _partial_save(out, idx_done):
    """增量持久化: 每 N 个 CVE 写一次 JSON, 避免后续死锁丢全部已处理结果。"""
    out_path = Path("d:/my_datavul/output/diag_batch.json")
    out_path.parent.mkdir(exist_ok=True)
    # 标记本次为部分结果(便于下游识别)
    out = dict(out)
    out["partial"] = True
    out["n_cves_done"] = idx_done
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)


def main(n: int):
    cfg = load_config("d:/my_datavul/config.json")
    client = GitHubClient(cache_dir="d:/my_datavul/output/_cache",
                          delay=0.5, max_retries=3)
    llm = MonoLLMFilter(cfg)
    ok, err = llm.ping()
    print(f"LLM: {llm.analysis_model} ok={ok} err={err}\n", flush=True)
    nvd_paths = [f"d:/my_datavul/nvdcve-2.0-2026.json/nvdcve-2.0-2026.json"]
    recs = list(ne.iter_patch_cves(nvd_paths, max_count=n))
    print(f"前 {len(recs)} 个 CVE\n" + "=" * 70, flush=True)

    all_samples = []
    stats = defaultdict(int)
    stats["n_cves_requested"] = n
    cve_stats = {}
    cwe_dist = defaultdict(lambda: {"total": 0, "keep": 0, "reject": 0})
    SAVE_EVERY = 5  # 每 5 CVE 增量写一次 JSON

    for idx, rec in enumerate(recs):
        cve_id = rec.get("cve_id", f"UNK{idx}")
        # 跳过已知死锁 CVE(threading 超时对 subprocess 无效, 会卡整批)
        if cve_id in KNOWN_DEADLOCK_CVES:
            print(f"[CVE {idx+1}/{len(recs)}] {cve_id} SKIP (known deadlock)", flush=True)
            stats["n_cves_skipped_deadlock"] += 1
            cve_stats[cve_id] = {"status": "skipped_deadlock", "n_samples": 0}
            continue
        print(f"[CVE {idx+1}/{len(recs)}] {cve_id} start", flush=True)
        t0 = time.time()
        try:
            samples, delta = _call_with_timeout(
                pl._process_one_cve, args=(rec, client, cfg), timeout=180)
        except _SampleTimeout:
            print(f"  -> [TIMEOUT] pipeline fetch >180s, skip", flush=True)
            stats["n_cves_pipeline_timeout"] += 1
            cve_stats[cve_id] = {"status": "pipeline_timeout", "n_samples": 0}
            # 死锁兜底: 强制增量保存后 continue(threading join 不一定真停, 但主循环继续)
            _partial_save({
                "config": {"n_cves_requested": n, "n_cves_fetched": len(recs),
                           "model": llm.analysis_model},
                "stats": dict(stats),
                "cve_stats": cve_stats,
                "cwe_dist": {k: v for k, v in cwe_dist.items()},
                "samples": all_samples,
            }, idx + 1)
            continue
        except Exception as e:
            print(f"  -> [ERROR] {type(e).__name__}: {e}", flush=True)
            stats["n_cves_errors"] += 1
            cve_stats[cve_id] = {"status": "error", "n_samples": 0,
                                 "last_error": str(e)}
            continue
        for k, v in delta.items():
            if isinstance(v, int):
                stats[k] += v
        if not samples:
            cve_stats[cve_id] = {"status": "no_samples", "n_samples": 0,
                                 "last_error": delta.get("last_error")}
            stats["n_cves_without_samples"] += 1
            print(f"  -> no samples ({time.time()-t0:.1f}s)", flush=True)
            continue
        stats["n_cves_with_samples"] += 1
        cve_keep = 0
        cve_reject = 0
        for s in samples:
            stats["total_samples"] += 1
            result = _timeout_filter(llm, s, timeout=300)
            if result.get("llm_timeout"):
                stats["n_timeout"] += 1
                print(f"    [TIMEOUT] func={s.get('func_name')} file={s.get('file')}",
                      flush=True)
            keep = result["keep"]
            undec = bool(result.get("root_cause") and result["root_cause"].get("undecidable"))
            cls = result.get("classification") or {}
            label = cls.get("label")
            conf = cls.get("confidence") or 0.0
            lowconf = (label == LABEL_SECURITY and conf < llm.confidence)
            nonsec = (label is not None and label != LABEL_SECURITY)
            reject_reason = ("label≠sec" if nonsec else
                             ("undecidable" if undec else
                              ("lowconf" if lowconf else "other")))
            if keep:
                stats["keep"] += 1
                cve_keep += 1
            else:
                stats["reject"] += 1
                cve_reject += 1
                if reject_reason == "label≠sec":
                    stats["reject_label"] += 1
                elif reject_reason == "undecidable":
                    stats["reject_undecidable"] += 1
                elif reject_reason == "lowconf":
                    stats["reject_lowconf"] += 1
            # RCA 行号
            rca = result.get("root_cause") or {}
            vlines = rca.get("rca_file_lines") or []
            if vlines:
                stats["rca_lines_success"] += 1
            else:
                stats["rca_lines_none"] += 1
            iters = rca.get("iterations")
            backend = rca.get("context_backend")
            # CWE 统计(v2.1.6: nvd_extract 字段叫 cwes 不是 cwe_ids)
            cwes = rec.get("cwes") or rec.get("cwe_ids") or []
            for cw in cwes:
                if cw:
                    cwe_dist[cw]["total"] += 1
                    if keep:
                        cwe_dist[cw]["keep"] += 1
                    else:
                        cwe_dist[cw]["reject"] += 1
            reason = (rca.get("reasoning") or "")[:120]
            all_samples.append({
                "cve_id": cve_id,
                "func_name": s.get("func_name"),
                "file": s.get("file"),
                "lang": s.get("lang"),
                "weak_signal": bool((s.get("weak_labels") or {}).get("weak_label_lines")),
                "propagated": s.get("propagated", False),
                "keep": keep,
                "label": label,
                "confidence": conf,
                "undecidable": undec,
                "rca_lines": vlines,
                "rca_iters": iters,
                "rca_backend": backend,
                "reject_reason": reject_reason,
                "reason": reason,
                "cwes": cwes,
            })
            # 控制台进度(每 20 样本)
            if (len(all_samples) % 20) == 0:
                print(f"  [进度] {len(all_samples)} 样本, "
                      f"keep={stats['keep']} reject={stats['total_samples']-stats['keep']}",
                      flush=True)
        cve_stats[cve_id] = {
            "status": "analyzed", "n_samples": len(samples),
            "keep": cve_keep, "reject": cve_reject,
        }
        dt = time.time() - t0
        print(f"  -> done: {len(samples)} samples ({dt:.1f}s)", flush=True)
        # 增量持久化: 每 SAVE_EVERY 个 CVE 写一次 JSON, 死锁不丢全部
        if (idx + 1) % SAVE_EVERY == 0:
            _partial_save({
                "config": {"n_cves_requested": n, "n_cves_fetched": len(recs),
                           "model": llm.analysis_model},
                "stats": dict(stats),
                "cve_stats": cve_stats,
                "cwe_dist": {k: v for k, v in cwe_dist.items()},
                "samples": all_samples,
            }, idx + 1)
            print(f"  [checkpoint] saved {len(all_samples)} samples after {idx+1} CVEs",
                  flush=True)

    # 输出 JSON
    out = {
        "config": {"n_cves_requested": n, "n_cves_fetched": len(recs),
                   "model": llm.analysis_model},
        "stats": dict(stats),
        "cve_stats": cve_stats,
        "cwe_dist": {k: v for k, v in cwe_dist.items()},
        "samples": all_samples,
    }
    out_path = Path("d:/my_datavul/output/diag_batch.json")
    out_path.parent.mkdir(exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print("\n" + "=" * 70, flush=True)
    print(f"输出: {out_path}", flush=True)
    print_summary(out)
    return out


def print_summary(out):
    s = out["stats"]
    total = s.get("total_samples", 0)
    keep = s.get("keep", 0)
    reject = total - keep
    print(f"\n【汇总】", flush=True)
    print(f"  CVE 请求: {out['config']['n_cves_requested']}, "
          f"抓取: {out['config']['n_cves_fetched']}", flush=True)
    print(f"  fetch_fail: {s.get('n_cves_no_patch_meta', 0)}, "
          f"pure_test: {s.get('n_cves_pure_test', 0)}, "
          f"denoise_reject: {s.get('n_cves_denoise_rejected', 0)}", flush=True)
    print(f"  CVE 有样本: {s.get('n_cves_with_samples', 0)}", flush=True)
    print(f"  总样本: {total}, KEEP: {keep} ({100*keep/max(total,1):.1f}%), "
          f"REJECT: {reject} ({100*reject/max(total,1):.1f}%)", flush=True)
    print(f"  REJECT 分布:", flush=True)
    print(f"    label≠sec: {s.get('reject_label', 0)}", flush=True)
    print(f"    undecidable: {s.get('reject_undecidable', 0)}", flush=True)
    print(f"    lowconf: {s.get('reject_lowconf', 0)}", flush=True)
    print(f"  RCA 行号定位: 成功 {s.get('rca_lines_success', 0)}, "
          f"无行号 {s.get('rca_lines_none', 0)}", flush=True)
    print(f"\n【按 CWE 分层】", flush=True)
    for cw, d in sorted(out["cwe_dist"].items(),
                        key=lambda x: -x[1]["total"]):
        kr = 100 * d["keep"] / max(d["total"], 1)
        print(f"  {cw:<12} total={d['total']:<4} keep={d['keep']:<4} "
              f"reject={d['reject']:<4} keep率={kr:.1f}%", flush=True)


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 50
    main(n)
