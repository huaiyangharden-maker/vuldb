# -*- coding: utf-8 -*-
"""ai_review.py — AI 独立复核(替代人工复核的学术合规方案)。

背景(审稿意见 P0-1):
    现有标签质量证据来自 Joern 静态参考集交叉验证, 缺少"独立第二判断者"。
    人工复核成本高, 本文改用**独立 AI 复核**: 对 Joern 可比样本做一次盲化、
    对抗式的独立判定, 报告复核者与参考集/流水线弱标签之间的一致性(κ), 并将
    结论严格限定为"与独立参考集具有一定一致性", 不称标签真实准确率已被证明。

合规设计(防"自己评自己"循环论证):
    1. 盲化: 复核 prompt 不提供原标签、来源分层与 Joern 结论, 只看代码与补丁;
    2. 对抗式: 系统指令要求"默认怀疑, 证据充分才判正", 与标注阶段的放行倾向相反;
    3. 语义对齐: 输出 is_security_fix 与 Joern 静态、pipeline 弱标签同义,
       便于三方一致性比较(而非各自定义);
    4. 保留 needs_human_review=true: AI 复核不冒充人工真值。

复核对齐的四个评判者:
    R1 Joern 静态参考集        (gold_static.jsonl, 非 LLM)
    R2 本次 AI 复核(deepseek-v4-pro, 盲化对抗 prompt)   ← 本脚本产出
    R3 独立标注器(deepseek-reasoner 预标注, 仅 300 条子集) (gold_*_prelabeled.jsonl)
    R4 流水线弱标签(deepseek-v4-flash, 数据集实际标签)     (gold_llm_pipeline.jsonl)

独立性: R2 必须与 R4(标注模型)不同源, 否则只是自一致性而非独立复核。
默认用 DeepSeek 官方 ai_review_* 通道(deepseek-v4-pro), 与 OpenCode 标注通道解耦;
未配置 ai_review_api_key 时回退到原 OpenCode 通道(此时结论只能称"模型内自一致性")。

用法:
    python -m dataset_code.vulds.ai_review --review          # 跑复核(默认全量可比集)
    python -m dataset_code.vulds.ai_review --report          # 只重算一致性报告
    python -m dataset_code.vulds.ai_review --review --limit 5  # 冒烟
"""
import argparse
import json
import os
import random
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")))

from dataset_code.vulds.config import load_config  # noqa: E402
from dataset_code.vulds import llm_filter as lf  # noqa: E402

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CONFIG_JSON = os.path.join(ROOT_DIR, "config.json")
OUT_DIR = os.path.join(ROOT_DIR, "output")
GOLD_STATIC = os.path.join(OUT_DIR, "gold_static.jsonl")
GOLD_PIPELINE = os.path.join(OUT_DIR, "gold_llm_pipeline.jsonl")
GOLD_TASK = os.path.join(OUT_DIR, "gold_task.jsonl")
GOLD_SUPP_TASK = os.path.join(OUT_DIR, "gold_supp_task.jsonl")
GOLD_REF_TASK = os.path.join(OUT_DIR, "gold_reference_task.jsonl")
PRELABEL = os.path.join(OUT_DIR, "gold_task_prelabeled.jsonl")
SUPP_PRELABEL = os.path.join(OUT_DIR, "gold_supp_prelabeled.jsonl")

REVIEW_OUT = os.path.join(OUT_DIR, "ai_review.jsonl")
REVIEW_REPORT = os.path.join(OUT_DIR, "ai_review_report.json")

DEFAULT_MODEL = "deepseek-v4-pro"  # 独立复核模型(须与标注模型 deepseek-v4-flash 不同源)

_SYSTEM = (
    "You are an independent senior security auditor performing a BLIND "
    "second-opinion review of a vulnerability-patch dataset. You do NOT know "
    "the dataset's own label. Adopt an adversarial stance: assume the sample "
    "may be a false positive until the evidence convinces you otherwise. "
    "Output ONLY valid JSON, no prose."
)

_USER_TMPL = """CVE: {cve_id}
CWE: {cwes}
Description: {description}
Language: {language}   File: {file}   Function: {function_name}
Commit message: {commit_message}

--- Function BEFORE the patch (truncated) ---
{func_before}

--- Patch changes (denoised, truncated) ---
{patch_changes}

Independently decide whether this patch fixes a REAL security vulnerability.
Conservative rubric: answer true ONLY if there is concrete evidence of a
security-relevant defect being fixed (e.g. missing bounds/validation/
authorization/sanitization check, injection, overflow), consistent with the
CVE/CWE above. Refactors, cleanups, style-only edits, tests, dependency bumps,
feature work and formatting are false. If the shown code is insufficient to
judge, set is_undecidable=true.

Output ONLY a JSON object:
{{"is_security_fix": true|false, "is_undecidable": true|false,
  "confidence": <0.0-1.0>, "reasoning": "<=2 sentences>"}}"""


def _load_jsonl(path):
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, "r", encoding="utf-8") as fh:
        for ln in fh:
            ln = ln.strip()
            if ln:
                rows.append(json.loads(ln))
    return rows


def _index_by_sid(rows, val_key=None):
    """sample_id -> 记录(或 val_key 指定的值)。"""
    out = {}
    for r in rows:
        sid = r.get("sample_id")
        if sid is None:
            continue
        out[sid] = r if val_key is None else r.get(val_key)
    return out


def _build_messages(rec):
    """构造盲化复核消息(不含原标签/来源层/Joern 结论)。"""
    user = _USER_TMPL.format(
        cve_id=rec.get("cve_id") or "?",
        cwes=", ".join(rec.get("cwes") or ["?"]) if isinstance(rec.get("cwes"), list)
        else (rec.get("cwes") or "?"),
        description=(rec.get("description") or "")[:800],
        language=rec.get("language") or "?",
        file=rec.get("file") or "?",
        function_name=rec.get("function_name") or "?",
        commit_message=(rec.get("commit_message") or "")[:600],
        func_before=(rec.get("func_before") or "")[:3000],
        patch_changes=(rec.get("patch_changes") or "")[:4000],
    )
    return [{"role": "system", "content": _SYSTEM},
            {"role": "user", "content": user}]


def _review_one(llm, rec, model):
    """复核单条: 小窗口失败自动大窗口重调; 返回 dict 或 None。"""
    msgs = _build_messages(rec)
    out = llm._chat(msgs, temperature=0.0, max_tokens=1024, model=model,
                    cache_salt=f"ai_review_v1_{model}")  # 盐含模型名: 不同复核模型缓存隔离
    obj = llm._extract_json(out) if out else None
    if not obj:
        out = llm._chat(msgs, temperature=0.0, max_tokens=4096, model=model,
                        cache_salt=f"ai_review_v1_retry_{model}")
        obj = llm._extract_json(out) if out else None
    if not obj:
        return None
    sec = obj.get("is_security_fix")
    if not isinstance(sec, bool):
        return None
    try:
        conf = float(obj.get("confidence", 0.0))
    except (TypeError, ValueError):
        conf = 0.0
    return {"is_security_fix": sec,
            "is_undecidable": bool(obj.get("is_undecidable", False)),
            "confidence": conf,
            "reasoning": str(obj.get("reasoning", ""))[:500]}


def _comparable_set():
    """构造 Joern 可比集: static 已判且 pipeline 有弱标签且能取到任务记录。"""
    tasks = {}
    for fn in (GOLD_TASK, GOLD_SUPP_TASK, GOLD_REF_TASK):
        for r in _load_jsonl(fn):
            tasks.setdefault(r["sample_id"], r)
    static = {sid: v for sid, v in _index_by_sid(
        _load_jsonl(GOLD_STATIC), "is_security_fix").items()
        if v in (True, False)}
    pipeline = {sid: v for sid, v in _index_by_sid(
        _load_jsonl(GOLD_PIPELINE), "is_security_fix").items()
        if v in (True, False)}
    sids = [s for s in static if s in pipeline and s in tasks]
    sids.sort()
    return sids, tasks, static, pipeline


def _make_llm(cfg):
    """构造复核用 LLM(与主流水线供应商解耦)。

    优先走 ai_review_* 专用通道(DeepSeek 官方, deepseek-v4-pro): 只清空其他供应商
    key, 不污染 pipeline 选路; 未配置专用 key 时回退 OpenCode 通道(仅自一致性)。
    """
    key = (cfg.get("ai_review_api_key") or "").strip()
    if key:  # 专用通道
        for k in ("zhipu_api_key", "dashscope_api_key", "opencode_api_key"):
            cfg[k] = ""
        cfg["deepseek_api_key"] = key
        cfg["deepseek_base_url"] = (cfg.get("ai_review_base_url")
                                    or "https://api.deepseek.com/v1")
    else:  # 回退: 原 OpenCode 通道
        for k in ("zhipu_api_key", "deepseek_api_key", "dashscope_api_key"):
            cfg[k] = ""
    llm = lf.MonoLLMFilter(cfg)
    if llm.mock:
        raise RuntimeError("未配置复核 key(ai_review_api_key / opencode_api_key), 无法复核")
    return llm


def run_review(model=None, workers=4, limit=None):
    """执行 AI 复核(断点续跑: 已在 ai_review.jsonl 的样本跳过)。"""
    cfg = load_config(CONFIG_JSON)
    model = model or (cfg.get("ai_review_model") or DEFAULT_MODEL)
    llm = _make_llm(cfg)
    ok, err = llm.ping()
    if not ok:
        raise RuntimeError(f"LLM API 不可达: {err} (provider={llm.provider}, "
                           f"model={model})")
    print(f"[ai_review] provider={llm.provider} base_url={llm.base_url} model={model}")

    sids, tasks, static, pipeline = _comparable_set()
    if limit:
        sids = sids[:limit]

    done = {}
    if os.path.exists(REVIEW_OUT):  # 断点续跑
        done = {r["sample_id"]: r for r in _load_jsonl(REVIEW_OUT)}

    todo = [s for s in sids if s not in done]
    print(f"[ai_review] comparable={len(sids)} done={len(done)} todo={len(todo)} "
          f"model={model}")
    lock = threading.Lock()
    fh = open(REVIEW_OUT, "a", encoding="utf-8")
    n_ok = n_fail = 0
    try:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(_review_one, llm, tasks[s], model): s for s in todo}
            for fut in as_completed(futs):
                sid = futs[fut]
                try:
                    res = fut.result()
                except Exception as e:  # 单条失败不中断
                    res = None
                    print(f"[ai_review] row {sid} crashed: {e!r}")
                with lock:
                    if res is None:
                        n_fail += 1
                        continue
                    rec = {"sample_id": sid, **res, "review_model": model,
                           "needs_human_review": True}
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    fh.flush()
                    n_ok += 1
                    if (n_ok + n_fail) % 50 == 0:
                        print(f"[ai_review] {n_ok + n_fail}/{len(todo)}")
    finally:
        fh.close()
    ur = llm.usage_report()
    print(f"[ai_review] ok={n_ok} fail={n_fail} "
          f"api_calls={ur['llm_calls']} cache_hits={ur['cache_hits']} "
          f"tokens={ur['total_tokens']}")
    return report()


def _cohen_kappa(a, b):
    n = len(a)
    if n == 0:
        return None
    import collections
    c = collections.Counter(zip(a, b))
    p0 = (c.get((True, True), 0) + c.get((False, False), 0)) / n
    pe = (((c.get((True, True), 0) + c.get((True, False), 0)) / n) *
          ((c.get((True, True), 0) + c.get((False, True), 0)) / n) +
          ((c.get((False, False), 0) + c.get((False, True), 0)) / n) *
          ((c.get((False, False), 0) + c.get((True, False), 0)) / n))
    if pe == 1:
        return None
    return (p0 - pe) / (1 - pe)


def _boot_ci(a, b, n_boot=2000, seed=42):
    """Bootstrap 95% CI(百分位法) for (κ, 一致率)。"""
    n = len(a)
    if n == 0:
        return None, None
    rng = random.Random(seed)
    ks, ag = [], []
    for _ in range(n_boot):
        idx = [rng.randrange(n) for _ in range(n)]
        aa = [a[i] for i in idx]
        bb = [b[i] for i in idx]
        k = _cohen_kappa(aa, bb)
        if k is not None:
            ks.append(k)
        ag.append(sum(1 for x, y in zip(aa, bb) if x == y) / n)
    ks.sort()
    ag.sort()

    def _pct(sorted_vals):
        # 百分位 CI; 长度自适应(κ 在 pe==1 的重采样下会被丢弃, 列表可能短于 n_boot)
        if not sorted_vals:
            return None
        m = len(sorted_vals)
        lo = max(0, int(0.025 * m) - 1)
        hi = min(m - 1, int(0.975 * m))
        return [round(sorted_vals[lo], 4), round(sorted_vals[hi], 4)]

    return _pct(ks), _pct(ag)


def _pair_report(name_a, name_b, a_map, b_map, sids):
    a, b = [], []
    for s in sids:
        if s in a_map and s in b_map:
            a.append(bool(a_map[s]))
            b.append(bool(b_map[s]))
    n = len(a)
    if n == 0:
        return None
    agree = sum(1 for x, y in zip(a, b) if x == y)
    import collections
    c = collections.Counter(zip(a, b))
    kci, aci = _boot_ci(a, b)
    return {
        "pair": f"{name_a} vs {name_b}",
        "n": n,
        "agreement_rate": round(agree / n, 4),
        "agreement_ci95": aci,
        "cohen_kappa": (round(_cohen_kappa(a, b), 4)
                        if _cohen_kappa(a, b) is not None else None),
        "kappa_ci95": kci,
        "confusion": {
            f"{name_a}_T_{name_b}_T": c.get((True, True), 0),
            f"{name_a}_T_{name_b}_F": c.get((True, False), 0),
            f"{name_a}_F_{name_b}_T": c.get((False, True), 0),
            f"{name_a}_F_{name_b}_F": c.get((False, False), 0),
        },
    }


def _review_model_name():
    """报告里记录的复核模型名(优先配置, 回退常量)。"""
    try:
        cfg = load_config(CONFIG_JSON)
    except Exception:
        return DEFAULT_MODEL
    return (cfg.get("ai_review_model") or DEFAULT_MODEL)


def report():
    """计算 R2(AI 复核) 与 R1/R3/R4 的一致性并落盘。"""
    sids, tasks, static, pipeline = _comparable_set()
    review = {sid: v for sid, v in _index_by_sid(
        _load_jsonl(REVIEW_OUT), "is_security_fix").items() if v in (True, False)}
    pre = {sid: v for sid, v in _index_by_sid(
        _load_jsonl(PRELABEL), "is_security_fix").items() if v in (True, False)}
    pre.update({sid: v for sid, v in _index_by_sid(
        _load_jsonl(SUPP_PRELABEL), "is_security_fix").items()
        if v in (True, False)})

    cov = [s for s in sids if s in review]
    pre_cov = [s for s in sids if s in pre]
    pairs = [
        _pair_report("review", "static", review, static, cov),
        _pair_report("review", "pipeline", review, pipeline, cov),
        _pair_report("review", "prelabel", review, pre, pre_cov),
        _pair_report("prelabel", "static", pre, static, pre_cov),
        _pair_report("pipeline", "static", pipeline, static, sids),
    ]
    pairs = [p for p in pairs if p]
    # 三方一致率(static/pipeline/review 同判)
    tri = [s for s in sids if s in review]
    n_tri = len(tri)
    tri_agree = sum(1 for s in tri
                    if static[s] == pipeline[s] == review[s]) if n_tri else 0
    out = {
        "review_model": _review_model_name(),
        "n_comparable": len(sids),
        "n_reviewed": len(cov),
        "n_prelabel_subset": len(pre_cov),
        "review_coverage": round(len(cov) / max(1, len(sids)), 4),
        "three_way_agree_n": tri_agree,
        "three_way_agree_rate": round(tri_agree / n_tri, 4) if n_tri else None,
        "pairs": pairs,
    }
    with open(REVIEW_REPORT, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=2)
    print(f"[ai_review] report -> {REVIEW_REPORT}")
    for p in pairs:
        print(f"  {p['pair']:24s} n={p['n']:4d} agree={p['agreement_rate']:.3f} "
              f"kappa={p['cohen_kappa']}  CIκ={p['kappa_ci95']}")
    print(f"  three-way agree = {out['three_way_agree_rate']} (n={n_tri})")
    return out


def main():
    ap = argparse.ArgumentParser(description="AI 独立复核(替代人工复核)")
    ap.add_argument("--review", action="store_true", help="执行复核")
    ap.add_argument("--report", action="store_true", help="只重算报告")
    ap.add_argument("--limit", type=int, default=None, help="只跑前 N 条(冒烟)")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--model", default=None,
                    help="复核模型(默认读 config.json 的 ai_review_model)")
    args = ap.parse_args()
    if args.review:
        run_review(model=args.model, workers=args.workers, limit=args.limit)
    else:
        report()


if __name__ == "__main__":
    main()
