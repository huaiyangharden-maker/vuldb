"""v3.1.2 工具脚本: v1(原始长提示) vs v2(精简提示) 分类一致性对比。

用法:
    /d/python/python.exe vulds/prompt_compare.py [--n 50] [--out output/prompt_compare.json]

原理:
    同一批样本、同一模型、同一温度下, 仅切换 use_slim_prompt(True→v2 / False→v1),
    对比 classify_patch 的 label 一致率。用于在切换精简提示前验证"不退化 ≥ 95%";
    若一致率 < 95% 则回退 v1(use_slim_prompt=False)。

样本来源: output/vulds_dataset.json 的 splits(均已被 v1 判为 Security Fix)。
这测的是"v2 是否仍保留真正的安全修复(不漏报/不退化)"——漏报是最关键风险。
注: 由于只含正样本, 该测试不覆盖"v2 误报(把非安全误判为保留)"; 误报侧由
   全量跑时的 keep 率对比间接观察。

设计:
    - n_votes 置 1(对比核心是 prompt 而非投票), 省 token。
    - 每样本跑 v1、v2 各一次, 写独立缓存(v1/v2 缓存键不同, 互不干扰)。
    - 输出每样本 {cve, lang, v1_label, v2_label, agree} + 汇总一致率。
"""
import argparse
import json
import os
import sys
import random

# 让脚本可从工程根直接运行
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulds.config import load_config  # 复用配置加载
from vulds.llm_filter import MonoLLMFilter, LABEL_SECURITY  # 复用 LLM 过滤

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def collect_samples(n_per_bucket=8, seed=42):
    """从数据集 splits 收集样本, 按语言分桶均匀取样。

    返回:
        list[dict]: 样本列表(含 cve_id/lang/llm 字段)。
    """
    ds_path = os.path.join(PROJECT, "output", "vulds_dataset.json")
    ds = json.load(open(ds_path, encoding="utf-8"))
    samples = []
    for split in ("train", "val", "test"):
        samples.extend(ds["splits"].get(split, []))
    # 按语言分桶
    buckets = {}
    for s in samples:
        lang = s.get("lang") or "unknown"
        buckets.setdefault(lang, []).append(s)
    rng = random.Random(seed)
    picked = []
    for lang, lst in sorted(buckets.items()):
        rng.shuffle(lst)
        picked.extend(lst[:n_per_bucket])  # 每语言取 n_per_bucket 个
    picked.sort(key=lambda s: s.get("cve_id", ""))  # 稳定排序
    return picked


def main():
    ap = argparse.ArgumentParser(description="v1 vs v2 prompt 一致性对比")
    ap.add_argument("--n", type=int, default=8, help="每种语言取样数(默认 8)")
    ap.add_argument("--out", default="output/prompt_compare.json",
                    help="结果输出路径(相对工程根)")
    ap.add_argument("--max-total", type=int, default=60,
                    help="最多处理的样本总数(上限保护, 默认 60)")
    args = ap.parse_args()

    cfg_path = os.path.join(PROJECT, "config.json")
    cfg = load_config(cfg_path)
    flt = MonoLLMFilter(cfg)  # 构造过滤器(qwen3.8-flash @ opencode)

    # 对比核心是 prompt 而非投票: 关投票省 token
    flt.n_votes = 1
    flt.parallel_votes = False

    samples = collect_samples(n_per_bucket=args.n)[: args.max_total]
    print(f"[compare] 样本数: {len(samples)}, 模型: {flt.analysis_model}, "
          f"provider: {flt.provider}")

    # ping 一次确认 API 可用(避免全量撞限流)
    ok, err = flt.ping()
    if not ok:
        print(f"[compare] API 不可用: {err}")
        sys.exit(2)

    results = []
    for idx, s in enumerate(samples, 1):
        cve = s.get("cve_id", "?")
        lang = s.get("lang", "?")
        # v1: 原始长提示
        flt.use_slim_prompt = False
        v1 = flt.classify_patch(s)
        v1_label = v1.get("label")
        # v2: 精简提示
        flt.use_slim_prompt = True
        v2 = flt.classify_patch(s)
        v2_label = v2.get("label")
        agree = (v1_label == v2_label)
        results.append({"cve": cve, "lang": lang,
                        "v1": v1_label, "v2": v2_label, "agree": agree})
        print(f"[{idx}/{len(samples)}] {cve} [{lang}] v1={v1_label!r} "
              f"v2={v2_label!r} {'✓' if agree else '✗ DIFF'}")

    n = len(results)
    agree_n = sum(1 for r in results if r["agree"])
    rate = (agree_n / n) if n else 0.0
    v1_sec = sum(1 for r in results if r["v1"] == LABEL_SECURITY)
    v2_sec = sum(1 for r in results if r["v2"] == LABEL_SECURITY)
    print("\n[compare] 汇总:")
    print(f"  总样本: {n}")
    print(f"  label 完全一致: {agree_n} ({rate:.1%})")
    print(f"  v1 判 Security: {v1_sec}  v2 判 Security: {v2_sec}")
    # 一致性: 一致性 ≥ 95% 视为 v2 可达标(即差异 ≤ 5%)
    passed = rate >= 0.95
    print(f"  结论: {'PASS - v2 可用(≥95% 一致)' if passed else 'FAIL - 回退 v1(<95% 一致)'}")
    print(f"  建议 use_slim_prompt: {passed}")

    # 写结果
    out_path = os.path.join(PROJECT, args.out)
    json.dump({"n": n, "agree": agree_n, "rate": rate,
               "v1_sec": v1_sec, "v2_sec": v2_sec, "passed": passed,
               "results": results},
              open(out_path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(f"\n[compare] 结果写至: {out_path}")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
