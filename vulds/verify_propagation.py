# -*- coding: utf-8 -*-
"""propagated 传播样本的独立 AI 盲化核验(支持 P0-2: 传播有效性).

目的:
    对全部 propagated 样本(384)做一次盲化、对抗式的独立 AI 核验, 输出
    propagation precision(按 hop / 方向 kind / 置信度分层), 回应审稿质疑
    "这 384 个传播样本是否真的与漏洞相关?"。

合规设计(与 ai_review.py 保持一致):
    1. 盲化: prompt 不提供数据集自身标签(propagated 即正类), 不给来源分层;
    2. 对抗式: 默认怀疑, 证据充分才判 related;
    3. 保留 needs_human_review=true: 本文只称"独立 AI 核验", 不冒充人工真值;
    4. 独立通道: 复用 ai_review 的 DeepSeek 官方独立复核通道(与标注模型不同源)。

三态判定:
    related   —— 目标函数本身存在漏洞, 或因同一根因被该漏洞波及(有效传播)
    plausible —— 有合理依据但无法确证(风险候选)
    unrelated —— 与其种子漏洞无实质关联(误传播)

precision 口径:
    precision_strict   = related / n
    precision_include  = (related + plausible) / n   # 与"风险候选"定位一致

用法:
    python -m dataset_code.vulds.verify_propagation --build      # 生成核验任务
    python -m dataset_code.vulds.verify_propagation --review     # 执行 AI 核验(断点续跑)
    python -m dataset_code.vulds.verify_propagation --review --limit 5
    python -m dataset_code.vulds.verify_propagation --report     # 重算精度报告
"""
import argparse
import json
import math
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")))

from dataset_code.vulds.config import load_config  # noqa: E402
from dataset_code.vulds.ai_review import _make_llm  # noqa: E402

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CONFIG_JSON = os.path.join(ROOT_DIR, "config.json")
OUT_DIR = os.path.join(ROOT_DIR, "output")
DATASET = os.path.join(OUT_DIR, "vulds_dataset.json")

TASK_OUT = os.path.join(OUT_DIR, "prop_verify_task.jsonl")
REVIEW_OUT = os.path.join(OUT_DIR, "prop_verify.jsonl")
REPORT_OUT = os.path.join(OUT_DIR, "prop_verify_report.json")

DEFAULT_MODEL = "deepseek-v4-pro"

_SYSTEM = (
    "You are an independent senior security auditor. You are given ONE function "
    "and the metadata of a cross-procedure propagation link that points at it. "
    "You do NOT know any dataset label. Adopt an adversarial stance: assume the "
    "propagation is UNRELATED until the code evidence convinces you otherwise. "
    "Output ONLY valid JSON, no prose."
)

_USER_TMPL = """CVE context: {cve_id}
Language: {language}   File: {file}
Propagation link: {kind} (hop={hop}, confidence={confidence})
The tainted variable "{via}" flows from seed function "{from_func}" to this target function "{target}".

--- Seed vulnerability: function "{from_func}" BEFORE patch (truncated) ---
{seed_func_before}

--- Patch evidence for the seed vulnerability (CWE: {seed_cwes}) ---
Commit message: {seed_commit_message}
Description: {seed_description}
Removed lines:
{seed_removed_lines}
Vulnerable lines:
{seed_vulnerable_lines}

--- Target function body (truncated) ---
{func_before}

--- Task ---
Decide whether the propagation is valid, i.e. whether the TARGET function is
genuinely related to the same vulnerability as the seed function.
Verdict must be exactly one of:
  "related"   : the target function itself contains a vulnerability, OR is
                directly implicated by the same root cause (missing guard /
                unchecked tainted use that the patch guards elsewhere).
  "plausible" : there is a reasonable basis but the code alone cannot confirm it
                (treat as a risk candidate).
  "unrelated" : no substantive relation to the seed vulnerability (false propagation).
Return JSON only:
{{"verdict": "related|plausible|unrelated", "confidence": 0.0-1.0, "reasoning": "<=300 chars"}}"""

_VERDICTS = ("related", "plausible", "unrelated")


def _body_of(sample):
    fn = sample.get("function") or {}
    return (sample.get("func_before")
            or (fn.get("before") or {}).get("body") or "")


def _lines_text(v, limit=30):
    """removed_lines / vulnerable_lines 兼容 (行号或文本) 的渲染。"""
    if not v:
        return "(none)"
    if isinstance(v, (list, tuple)):
        v = v[:limit]
        try:
            return "\n".join(str(x) for x in v)
        except Exception:
            return str(v)
    return str(v)[:1500]


def collect_propagated():
    """从 vulds_dataset.json 抽取全部 propagated 样本 + 其种子函数的补丁证据。

    种子证据来源: 同一 commit_sha 下、函数名等于 propagation.from_func 的
    strong/anchor 记录(种子函数本身), 取其函数体与补丁行; 缺失时回退到
    propagated 记录自带的 removed_lines/vulnerable_lines。
    """
    with open(DATASET, encoding="utf-8") as f:
        data = json.load(f)
    splits = data.get("splits", {})

    # 第一遍: 建种子索引 (commit_sha, func_name) -> 种子证据
    seed_idx = {}
    for sp in ("train", "val", "test"):
        for s in splits.get(sp) or []:
            if s.get("label_provenance") not in ("strong", "anchor"):
                continue
            key = (s.get("commit_sha"), (s.get("function") or {}).get("name"))
            seed_idx.setdefault(key, {
                "seed_func_before": _body_of(s),
                "seed_removed_lines": _lines_text(s.get("removed_lines")),
                "seed_vulnerable_lines": _lines_text(s.get("vulnerable_lines")),
                "seed_commit_message": s.get("commit_message"),
                "seed_description": s.get("description"),
                "seed_cwes": s.get("cwes") or ([s.get("cwe")] if s.get("cwe") else []),
                "seed_provenance": s.get("label_provenance"),
            })

    # 第二遍: 抽 propagated 样本并挂上种子证据
    rows = []
    idx = 0
    for sp in ("train", "val", "test"):
        for s in splits.get(sp) or []:
            if s.get("label_provenance") != "propagated":
                continue
            pr = s.get("propagation") or {}
            idx += 1
            from_func = pr.get("from_func")
            key = (s.get("commit_sha"), from_func)
            seed = seed_idx.get(key) or {}
            rows.append({
                "prop_id": f"prop_{idx:04d}",
                "split": sp,
                "cve_id": s.get("cve_id"),
                "language": s.get("language"),
                "file": pr.get("from_file") or s.get("file"),
                "target": (s.get("function") or {}).get("name"),
                "from_func": from_func,
                "via": pr.get("param") or pr.get("via_var"),
                "kind": pr.get("kind"),
                "hop": pr.get("hop", 1),
                "confidence": pr.get("confidence"),
                "cross_file": bool(pr.get("cross_file") or pr.get("file")),
                "func_before": _body_of(s),
                # 种子(漏洞本身)证据: 让核验者看到同一漏洞的补丁上下文
                "seed_func_before": seed.get("seed_func_before") or "",
                "seed_removed_lines": seed.get("seed_removed_lines")
                or _lines_text(s.get("removed_lines")),
                "seed_vulnerable_lines": seed.get("seed_vulnerable_lines")
                or _lines_text(s.get("vulnerable_lines")),
                "seed_commit_message": seed.get("seed_commit_message")
                or s.get("commit_message"),
                "seed_description": seed.get("seed_description")
                or s.get("description"),
                "seed_cwes": seed.get("seed_cwes")
                or (s.get("cwes") or ([s.get("cwe")] if s.get("cwe") else [])),
                "seed_found": bool(seed),
            })
    print(f"[prop_verify] 种子证据命中 {sum(r['seed_found'] for r in rows)}/{len(rows)}")
    return rows


def build_task():
    rows = collect_propagated()
    with open(TASK_OUT, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"[prop_verify] 任务已写: {TASK_OUT}  共 {len(rows)} 条")
    return rows


def _load_jsonl(path):
    out = []
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if ln:
                out.append(json.loads(ln))
    return out


def _cwes_text(v):
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v) or "?"
    return str(v or "?")


def _build_messages(rec):
    user = _USER_TMPL.format(
        cve_id=rec.get("cve_id") or "?",
        language=rec.get("language") or "?",
        file=rec.get("file") or "?",
        kind=rec.get("kind") or "?",
        hop=rec.get("hop"),
        confidence=rec.get("confidence"),
        via=rec.get("via") or "?",
        from_func=rec.get("from_func") or "?",
        target=rec.get("target") or "?",
        func_before=(rec.get("func_before") or "")[:3000],
        # 种子(漏洞本身)证据: 让核验者看到同一漏洞的补丁上下文
        seed_func_before=(rec.get("seed_func_before") or "(not available)")[:3000],
        seed_cwes=_cwes_text(rec.get("seed_cwes")),
        seed_commit_message=(rec.get("seed_commit_message") or "(none)")[:600],
        seed_description=(rec.get("seed_description") or "(none)")[:800],
        seed_removed_lines=str(rec.get("seed_removed_lines") or "(none)")[:1500],
        seed_vulnerable_lines=str(rec.get("seed_vulnerable_lines") or "(none)")[:1500],
    )
    return [{"role": "system", "content": _SYSTEM},
            {"role": "user", "content": user}]


def _verify_one(llm, rec, model):
    msgs = _build_messages(rec)
    for salt, mt in ((f"prop_verify_v2_{model}", 1024),
                     (f"prop_verify_v2_retry_{model}", 4096)):
        out = llm._chat(msgs, temperature=0.0, max_tokens=mt, model=model,
                        cache_salt=salt)
        obj = llm._extract_json(out) if out else None
        if not obj:
            continue
        v = str(obj.get("verdict", "")).strip().lower()
        if v not in _VERDICTS:
            continue
        try:
            conf = float(obj.get("confidence", 0.0))
        except (TypeError, ValueError):
            conf = 0.0
        return {"verdict": v, "confidence": conf,
                "reasoning": str(obj.get("reasoning", ""))[:500]}
    return None


def run_review(model=None, workers=4, limit=None):
    cfg = load_config(CONFIG_JSON)
    model = model or (cfg.get("ai_review_model") or DEFAULT_MODEL)
    llm = _make_llm(cfg)
    ok, err = llm.ping()
    if not ok:
        raise RuntimeError(f"LLM API 不可达: {err} (provider={llm.provider})")
    print(f"[prop_verify] provider={llm.provider} model={model}")

    tasks = {}
    for r in _load_jsonl(TASK_OUT):
        tasks[r["prop_id"]] = r
    if not tasks:
        tasks = {r["prop_id"]: r for r in build_task()}
    ids = sorted(tasks)
    if limit:
        ids = ids[:limit]

    done = {r["prop_id"] for r in _load_jsonl(REVIEW_OUT)}
    todo = [i for i in ids if i not in done]
    print(f"[prop_verify] total={len(ids)} done={len(done)} todo={len(todo)}")

    lock = threading.Lock()
    fh = open(REVIEW_OUT, "a", encoding="utf-8")
    n_ok = n_fail = 0
    try:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(_verify_one, llm, tasks[i], model): i for i in todo}
            for fut in as_completed(futs):
                pid = futs[fut]
                try:
                    res = fut.result()
                except Exception as e:
                    res = None
                    print(f"[prop_verify] row {pid} crashed: {e!r}")
                with lock:
                    if res is None:
                        n_fail += 1
                        continue
                    rec = {"prop_id": pid, **res, "review_model": model,
                           "needs_human_review": True}
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    fh.flush()
                    n_ok += 1
                    if (n_ok + n_fail) % 50 == 0:
                        print(f"[prop_verify] {n_ok + n_fail}/{len(todo)}")
    finally:
        fh.close()
    ur = llm.usage_report()
    print(f"[prop_verify] ok={n_ok} fail={n_fail} calls={ur['llm_calls']} "
          f"cache_hits={ur['cache_hits']} tokens={ur['total_tokens']}")
    return report()


def _wilson(k, n, z=1.96):
    if n == 0:
        return (None, None)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def _rate(rows, key=None, val=None):
    sub = [r for r in rows if key is None or r.get(key) == val]
    n = len(sub)
    if n == 0:
        return {"n": 0}
    strict = sum(r["verdict"] == "related" for r in sub)
    incl = sum(r["verdict"] in ("related", "plausible") for r in sub)
    lo, hi = _wilson(strict, n)
    lo2, hi2 = _wilson(incl, n)
    return {
        "n": n,
        "related": strict,
        "plausible": sum(r["verdict"] == "plausible" for r in sub),
        "unrelated": sum(r["verdict"] == "unrelated" for r in sub),
        "precision_strict": round(strict / n, 4),
        "precision_strict_ci95": [round(lo, 4), round(hi, 4)],
        "precision_include_plausible": round(incl / n, 4),
        "precision_include_ci95": [round(lo2, 4), round(hi2, 4)],
    }


def report():
    tasks = {r["prop_id"]: r for r in _load_jsonl(TASK_OUT)}
    revs = _load_jsonl(REVIEW_OUT)
    rows = []
    for r in revs:
        t = tasks.get(r["prop_id"])
        if not t:
            continue
        rows.append({**t, "verdict": r["verdict"],
                     "ai_confidence": r.get("confidence")})
    out = {
        "review_model": (revs[0].get("review_model") if revs else None),
        "n_propagated": len(tasks),
        "n_verified": len(rows),
        "overall": _rate(rows),
        "by_hop": {str(h): _rate(rows, "hop", h)
                   for h in sorted({r["hop"] for r in rows})},
        "by_kind": {k: _rate(rows, "kind", k)
                    for k in sorted({(r["kind"] or "?") for r in rows})},
        "note": "独立 AI 核验(盲化对抗式, 与标注模型不同源); 非人工真值。",
    }
    with open(REPORT_OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    o = out["overall"]
    print(f"\n[prop_verify] 核验 {out['n_verified']}/{out['n_propagated']}")
    if o.get("n"):
        print(f"  precision(strict, related)      = {o['precision_strict']} "
              f"CI{o['precision_strict_ci95']}")
        print(f"  precision(related+plausible)    = {o['precision_include_plausible']} "
              f"CI{o['precision_include_ci95']}")
    for h, v in out["by_hop"].items():
        if v.get("n"):
            print(f"  hop={h}: n={v['n']} strict={v['precision_strict']} "
                  f"incl={v['precision_include_plausible']}")
    print(f"报告已写: {REPORT_OUT}")
    return out


def main():
    ap = argparse.ArgumentParser(description="propagated 独立 AI 盲化核验")
    ap.add_argument("--build", action="store_true", help="生成核验任务")
    ap.add_argument("--review", action="store_true", help="执行 AI 核验")
    ap.add_argument("--report", action="store_true", help="重算精度报告")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--model", default=None)
    a = ap.parse_args()
    if a.review:
        run_review(model=a.model, workers=a.workers, limit=a.limit)
    elif a.report:
        report()
    else:
        build_task()


if __name__ == "__main__":
    main()
