# -*- coding: utf-8 -*-
"""A2-1 消融: 无 LLM 过滤 → 端到端数据集生成(下游模型消融的数据源)。

目标(论文口径): 证明"LLM 去噪让标签更干净、模型更好"。
    full   : 经 MONO 式 LLM 多轮投票过滤的正样本(主数据集);
    A2-1   : 不过滤 —— 所有弱标签样本(启发式锚点标签)直接入库当正样本。

本脚本生成 A2-1 的数据集(与主线同 schema):
    - 读 per-CVE stage1 缓存(output/_cache/stage1/*.json)全量样本 —— 这正是
      LLM 过滤前的样本宇宙(含被主线 LLM 拒绝者)。
    - 给每个样本补"全放行"判定 llm.keep=True(语义=启发式标签直接入库)。
      不加任何 API 调用、不重跑 LLM, 纯离线零成本。
    - 复用主线切分/去重/统计/写盘, 保证与 full 口径可比。

与 ablation.py 的关键差异:
    A1 变体"固定主线 LLM 判定+排除被主线拒绝样本";
    A2-1 相反 —— 保留全部弱标签样本(含被拒者), 全部放行。因此不可复用
    build_variant_dataset, 需专用逻辑。

用法:
    python -m vulds.ablation_a21 --dataset output/vulds_dataset.json
    python -m vulds.ablation_a21 --dataset output/vulds_dataset.json --out-dir output/ablation
"""
import argparse  # 标准库: 命令行参数
import gc  # 标准库: 大数据集释放防 OOM
import json  # 标准库: 数据读写
import os  # 标准库: 路径
from datetime import datetime, timezone  # 标准库: 时间戳
from pathlib import Path  # 标准库: 路径

from .config import load_config, PROJECT_ROOT  # 配置
from .log import get_logger, setup_logging  # 统一日志
from . import pipeline as pl  # 切分/统计/写盘
from . import split as sp  # 去重
from .gold_standard import make_sample_id  # 样本对齐键

log = get_logger()  # 模块级 logger


def _expected_llm_decision():
    """A2-1 全放行的模拟 LLM 判定(语义=启发式标签直接入库)。

    字段与 pipeline.MonoLLMFilter.filter 返回 dict 对齐(仅 keep/标记不同):
    keep=True(全部保留), llm_unfiltered=True(未过真实过滤), 无 classification/
    root_cause(启发式标签不产生根因证据)。
    """
    return {"keep": True, "label_corrected": False, "undecidable": None,
            "classification": None, "root_cause": None, "llm_mock": False,
            "llm_unfiltered": True, "consistency": None}


def load_stage1_universe(cache_dir):
    """摊平 per-CVE stage1 缓存的全部样本(LLM 过滤前宇宙)。

    返回:
        (samples: list[dict], n_cve_files: int)
    """
    samples = []  # 全量 LLM 前样本
    stage1_dir = Path(cache_dir) / "stage1"
    files = sorted(stage1_dir.glob("*.json"))
    n_cve = 0
    for idx, p in enumerate(files, 1):
        try:
            obj = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # 损坏缓存跳过(不阻断)
            continue
        s = obj.get("samples") or []
        if not s:  # 零样本 CVE 跳过
            continue
        n_cve += 1
        samples.extend(s)
        if idx % 3000 == 0 or idx == len(files):
            log.info("stage1 universe: %d/%d cve-files, %d samples",
                     idx, len(files), len(samples))
    return samples, n_cve


def run_a21(main_path, cache_dir, out_root, output_dir):
    """A2-1 数据集生成主流程。"""
    with open(main_path, encoding="utf-8") as f:
        main_ds = json.load(f)
    main_ids = set()  # 主线入库样本 id(求"被主线拒绝但 A2-1 纳入"数)
    for name in ("train", "val", "test"):
        for s in (main_ds.get("splits") or {}).get(name) or []:
            main_ids.add(make_sample_id(s))
    main_n = len(main_ids)
    del main_ds
    gc.collect()

    samples, n_cve = load_stage1_universe(cache_dir)
    log.info("stage1 universe: %d samples from %d cve-files (main kept %d)",
             len(samples), n_cve, main_n)

    # 全放行判定 + 去重(与主线同参数) + 切分(与主线同口径)
    for s in samples:
        s["llm"] = _expected_llm_decision()
    n_raw = len(samples)
    samples = sp.dedup_samples(samples, load_config())
    n_dedup_removed = n_raw - len(samples)

    cfg = load_config()
    stats = {"n_cves": n_cve, "n_stage1_raw": n_raw,
             "n_pre_llm_dedup_removed": n_dedup_removed,
             "n_llm_rejected": 0, "n_llm_errors": 0}  # A2-1 无过滤
    kept_ids = {make_sample_id(s) for s in samples}
    # 被主线 LLM 拒绝但 A2-1 纳入的样本数(>=0, 支撑"不过滤引入噪声"论证)
    stats["n_main_rejected_included"] = len(kept_ids - main_ids)
    log.info("dedup removed=%d, main-rejected-but-included=%d, kept=%d",
             n_dedup_removed, stats["n_main_rejected_included"], len(samples))

    # 切分(与主线一致: 已去重, pre_deduped=True)
    splits = sp.split_dataset(samples, cfg, pre_deduped=True) if samples \
        else {"train": [], "val": [], "test": [], "stats": {}}
    final_samples = [s for name in ("train", "val", "test")
                     for s in (splits.get(name) or [])]
    stats["n_samples"] = len(final_samples)

    # raw 外置 + 统计(复用主线函数, 口径一致)
    raw_info = pl._externalize_raw(final_samples, output_dir)
    weak_stats = pl._weak_signal_stats(final_samples, splits)
    dq = pl._data_quality_report(final_samples, stats, True, raw_info)

    dataset = {
        "meta": {
            "name": "VulDS-ablation-A2-1",
            "variant": "A2-1",
            "variant_desc": "无 LLM 过滤(启发式标签直接入库)",
            "base_dataset": str(main_path),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "controlled_experiment": "跳过 LLM 过滤, 全部弱标签样本 keep=True; "
                                     "仅变过滤器开关, 弱标签机制不变",
            "method_versions": {"weak_label": "anchor_heuristic_v3.0",
                                "function_extract": "v3_multihop_propagation",
                                "llm_filter": "OFF (A2-1 unfiltered)"},
        },
        "pipeline_stats": stats,
        "split_stats": splits.get("stats", {}),
        "weak_signal_stats": weak_stats,
        "data_quality": dq,
        "splits": {"train": splits["train"], "val": splits["val"],
                   "test": splits["test"]},
    }
    pl._write_dataset(dataset, out_root, smoke=False)  # 写 A2-1/vulds_dataset.json
    return dataset


def main():
    ap = argparse.ArgumentParser(description="VulDS A2-1 消融(无 LLM 过滤)数据集生成")
    ap.add_argument("--dataset",
                    default=str(PROJECT_ROOT / "output" / "vulds_dataset.json"))
    ap.add_argument("--out-root",
                    default=str(PROJECT_ROOT / "output" / "ablation"))
    ap.add_argument("--cache-dir",
                    default=str(PROJECT_ROOT / "output" / "_cache"))
    args = ap.parse_args()
    cfg = load_config()
    setup_logging(cfg)
    output_dir = cfg.get("output_dir", str(PROJECT_ROOT / "output"))
    os.makedirs(args.out_root, exist_ok=True)
    run_a21(args.dataset, args.cache_dir, os.path.join(args.out_root, "A2-1"),
            output_dir)


if __name__ == "__main__":
    main()