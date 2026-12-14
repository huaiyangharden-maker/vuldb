# -*- coding: utf-8 -*-
"""跑后验收: 从数据集 JSON 提取工业级质量指标(大纲验收用)。

用法: python analyze_run.py <dataset.json>
"""
import json
import sys
from collections import Counter


def analyze(path):
    with open(path, encoding="utf-8") as f:
        ds = json.load(f)
    ps = ds.get("pipeline_stats", {})
    ss = ds.get("split_stats", {})
    dq = ds.get("data_quality", {})
    lu = ps.get("llm_usage", {})

    print("=" * 60)
    print("[1] 规模与漏斗")
    print(f"    CVEs 处理:        {ps.get('n_cves_processed', '?')}")
    print(f"    CVEs 错误:        {ps.get('n_cves_errors', '?')}")
    print(f"    原始样本:         {ps.get('n_samples_raw', '?')}")
    print(f"    预去重移除:       {ps.get('n_pre_llm_dedup_removed', '?')}")
    print(f"    LLM 后存活:       {ps.get('n_samples', '?')}")
    print(f"      - llm_errors:   {ps.get('n_llm_errors', '?')}")
    print(f"      - rejected:     {ps.get('n_llm_rejected', '?')} "
          f"(label={ps.get('n_llm_rejected_label', '?')} "
          f"undecidable={ps.get('n_llm_rejected_undecidable', '?')} "
          f"lowconf={ps.get('n_llm_rejected_lowconf', '?')})")

    print("[2] 切分审计")
    print(f"    commits:          {ss.get('n_commits', '?')}")
    print(f"    cross_commit_overlap: {ss.get('cross_commit_overlap', '?')} (必须=0)")
    print(f"    train/val/test:   {ss.get('n_train', '?')}/{ss.get('n_val', '?')}/{ss.get('n_test', '?')}")

    print("[3] LLM usage")
    if lu:
        print(f"    api calls:        {lu.get('llm_calls', '?')}")
        print(f"    cache hits:       {lu.get('cache_hits', '?')} "
              f"({lu.get('cache_hit_rate', 0)*100:.1f}%)")
        print(f"    tokens:           {lu.get('total_tokens', '?')} "
              f"(prompt={lu.get('prompt_tokens', '?')} completion={lu.get('completion_tokens', '?')})")

    print("[4] 数据质量")
    print(f"    line_label_coverage: {dq.get('line_label_coverage', '?')}")
    print(f"    label_provenance:    {dq.get('label_provenance', '?')}")

    # 抽样分布
    train = ds.get("train", [])
    val = ds.get("val", [])
    test = ds.get("test", [])
    all_s = train + val + test
    if all_s:
        langs = Counter(s.get("lang") for s in all_s)
        cwes = Counter(c for s in all_s for c in (s.get("cwes") or []))
        hops = Counter(s.get("hop", 1) for s in all_s if s.get("propagation"))
        print("[5] 分布")
        print(f"    语言: {dict(langs.most_common(8))}")
        print(f"    Top CWE: {dict(cwes.most_common(5))}")
        if hops:
            print(f"    传播跳数: {dict(hops)}")

    # 跨集泄露自检(同 commit 出现在多个集合 = 泄露)
    by_set = {}
    for name, part in (("train", train), ("val", val), ("test", test)):
        for s in part:
            sha = s.get("commit_sha")
            if sha:
                by_set.setdefault(sha, set()).add(name)
    leak = {k: v for k, v in by_set.items() if len(v) > 1}
    print(f"[6] 同 commit 跨集泄露: {len(leak)} (必须=0)")
    if leak:
        for k in list(leak)[:5]:
            print(f"      LEAK: {k} -> {leak[k]}")
    print("=" * 60)
    return 0 if not leak else 1


if __name__ == "__main__":
    sys.exit(analyze(sys.argv[1] if len(sys.argv) > 1
                     else "output/vulds_smoke.json"))
