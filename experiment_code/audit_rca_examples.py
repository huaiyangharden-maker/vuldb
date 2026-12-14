# -*- coding: utf-8 -*-
"""方案B: 补跑 RCA 生成审计示例(附录B素材)。

从 stage1_samples.json 抽 N 条"未真正 RCA"的样本(主库 llm.llm_error=True 对齐),
用真实 DeepSeek 补跑 llm.filter(), 保存完整 classification + root_cause,
输出 results/rca_audit_examples.json (含 1 条完整示例 + 汇总).
"""
from __future__ import annotations
import json, os, sys, time, random
from pathlib import Path

sys.path.insert(0, "d:/my_datavul")
sys.path.insert(0, "d:/my_datavul/dataset_code")
from vulds.llm_filter import MonoLLMFilter
from vulds.config import load_config

BASE_DIR = Path("d:/my_datavul")
OUT = BASE_DIR / "baseline" / "results" / "rca_audit_examples.json"

# 主库中 llm_error(未真正过滤) 的 func 哈希集合 —— 方案B只补跑这些
def load_llm_error_hashes():
    ds = json.load(open(BASE_DIR / "output" / "vulds_dataset.json", encoding="utf-8"))
    hashes = set()
    for sname in ("train", "val", "test"):
        for r in ds["splits"].get(sname) or []:
            ll = r.get("llm") or {}
            if ll.get("llm_error") or ll.get("llm_unfiltered"):
                fb = r.get("func_before")
                if fb:
                    hashes.add("".join(fb.split()))
    return hashes

import hashlib
def norm(code):
    return hashlib.sha1("".join(code.split()).encode()).hexdigest()

def main(n=200, seed=42):
    cfg = load_config("d:/my_datavul/config.json")
    llm = MonoLLMFilter(cfg)
    ok, err = llm.ping()
    print(f"model={llm.analysis_model} ok={ok} err={err}", flush=True)

    err_hashes = load_llm_error_hashes()
    print(f"主库 llm_error/unfiltered func 数: {len(err_hashes)}", flush=True)

    # 直接从主库提取 llm_error 样本(filter 字段已确认齐全), 不回 stage1 对齐
    d = json.load(open(BASE_DIR / "output" / "vulds_dataset.json", encoding="utf-8"))
    err_samples = []
    for sname in ("train", "val", "test"):
        for r in d["splits"].get(sname) or []:
            ll = r.get("llm") or {}
            if (ll.get("llm_error") or ll.get("llm_unfiltered")) and r.get("func_before"):
                err_samples.append(r)
    print(f"主库中对齐到 llm_error 的样本: {len(err_samples)}", flush=True)

    rng = random.Random(seed)
    rng.shuffle(err_samples)
    picked = err_samples[:n]
    print(f"补跑 {len(picked)} 条", flush=True)

    results = []
    stats = {"ok": 0, "err": 0, "undec": 0, "rca_lines": 0}
    for i, s in enumerate(picked):
        t0 = time.time()
        try:
            res = llm.filter(s)
        except Exception as e:
            print(f"[{i+1}/{len(picked)}] {s['cve_id']} EXC {type(e).__name__}: {e}", flush=True)
            stats["err"] += 1
            continue
        rca = res.get("root_cause") or {}
        if res.get("llm_error"):
            stats["err"] += 1
        elif rca.get("undecidable"):
            stats["undec"] += 1
        if res.get("classification") is not None and not res.get("llm_error"):
            stats["ok"] += 1
        if rca.get("rca_file_lines"):
            stats["rca_lines"] += 1
        results.append({
            "cve_id": s["cve_id"],
            "file": s.get("file"),
            "func_name": (s.get("function") or {}).get("name"),
            "lang": s.get("lang") or s.get("language"),
            "keep": res.get("keep"),
            "classification": res.get("classification"),
            "root_cause": rca,
            "weak_label_lines": (s.get("weak_labels") or {}).get("weak_label_lines"),
            "time_s": round(time.time() - t0, 1),
        })
        if (i + 1) % 20 == 0:
            print(f"  ...{i+1}/{len(picked)} ok={stats['ok']} err={stats['err']}", flush=True)

    out = {
        "config": {"model": llm.analysis_model, "n_picked": n, "seed": seed},
        "stats": stats,
        "n_samples": len(results),
        "full_example": results[0] if results else None,
        "all": results,
    }
    OUT.parent.mkdir(exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(f"写回 {OUT}: ok={stats['ok']} err={stats['err']} undec={stats['undec']} "
          f"rca_lines={stats['rca_lines']} / {len(results)}", flush=True)

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    main(n=a.n, seed=a.seed)