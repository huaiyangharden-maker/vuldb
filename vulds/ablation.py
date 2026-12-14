"""消融实验运行器(A1 系列): 离线重跑弱标签提取, 产出变体数据集与对比表格。

原理:
    GitHub 抓取结果已全部磁盘缓存(output/_cache), 重跑提取零网络零成本;
    三个消融开关经 cfg 穿透到 function_extract/weak_label:
      A1-1  weak_label_cross_file=False      关跨文件传播
      A1-2  weak_label_anchor_on_mixed=False 关混合补丁锚点放宽
      A1-3  weak_label_arg_select="v1"       caller 传播退回 v1 首参策略
      A1-4  无弱标签(纯后处理主数据集: 剥 weak_labels + 删传播样本, 不重跑)

受控实验设计(论文口径):
    LLM 过滤判定不随 A1 变体重跑 —— 固定过滤器, 只变标签机制, 避免双重变量混淆。
    对齐规则(按 sample_id = sha1(cve|sha|file|func)[:16]):
      - id 在主数据集 → 沿用主数据集 llm 判定(keep=True 才在主数据集里);
      - id 不在主数据集但在主线 stage1 宇宙 → 主线曾被去重/LLM 拒绝 → 变体同样排除;
      - id 不在主线宇宙 → 变体新增样本(仅 A1-1 歧义 veto 释放 / A1-3 新传播目标),
        标 llm_unfiltered=True 诚实入库, 并单独计数 n_new_variant。

缓存:
    变体提取结果按 (variant, cve, sha) 缓存到 output/_cache/ablation/<variant>/,
    与主线 stage1 缓存物理隔离(绝不污染主线缓存), 中断可续跑。

用法:
    python -m vulds.ablation --variant A1-1           # 单个变体
    python -m vulds.ablation --variant all            # A1-1..A1-4 全跑 + 汇总表
    python -m vulds.ablation --report-only            # 只重建汇总对比表
"""
import argparse  # 标准库: 命令行参数
import gc  # 标准库: 大数据集逐变体释放防 OOM
import hashlib  # 标准库: 缓存键/内容寻址
import json  # 标准库: JSON 读写
import os  # 标准库: 路径/原子替换
import threading  # 标准库: 缓存未命中计数锁
import time  # 标准库: 计时
from concurrent.futures import ThreadPoolExecutor  # 标准库: 并行提取
from datetime import datetime, timezone  # 标准库: 时间戳
from pathlib import Path  # 标准库: 路径

import requests  # 第三方: 离线模式模拟网络故障(语义对齐主线原始行为)

from .config import load_config, PROJECT_ROOT  # 配置
from .log import get_logger, setup_logging  # 统一日志
from . import github_fetch as gh  # GitHub 抓取(缓存)
from . import pipeline as pl  # 主流水线复用(提取/外置/统计/写数据集)
from . import split as sp  # 去重+切分
from .gold_standard import make_sample_id  # 样本对齐键

log = get_logger()  # 模块级 logger(与 pipeline 同款约定)

# 变体 -> 配置覆盖(A1-4 不走重跑, 单独后处理)
VARIANTS = {
    "A1-1": {"weak_label_cross_file": False},  # 关跨文件传播
    "A1-2": {"weak_label_anchor_on_mixed": False},  # 关混合补丁锚点
    "A1-3": {"weak_label_arg_select": "v1"},  # 退回 v1 首参
}
VARIANT_DESC = {
    "full": "完整 v2.1 (基线: 跨文件+混合锚点+证据法)",
    "A1-1": "关跨文件传播 (cross_file=False)",
    "A1-2": "关混合补丁锚点 (anchor_on_mixed=False)",
    "A1-3": "退回 v1 首参 (arg_select=v1)",
    "A1-4": "无弱标签 (剥离 weak_labels+传播样本)",
    "A1-5": "仅高置信标签 (正样本只保留 strong+anchor)",
    "A1-6": "证据层+传播 (保留 strong+anchor+propagated, 剔除无证据 none)",
}


class _OfflineGitHubClient(gh.GitHubClient):
    """只读磁盘缓存的 GitHubClient: 缓存未命中模拟网络故障(保证消融零网络)。

    get_commit_meta/get_commit_diff/get_raw_file 都是先查缓存、未命中才走
    _request。封死 _request 即保证零网络; 未命中抛 ConnectionError 而非
    通用异常 —— 与主线原始运行中"网络失败"的语义完全一致(get_raw_file
    捕获 RequestException 返回 None, 该文件 before_raw 为 None 继续处理;
    主线原始运行对这些文件正是这个行为, 因此离线重跑结果与主线严格可比)。
    未命中仍计数留痕(n_offline_cache_miss), 供审计缓存完整性。
    """

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.n_cache_miss = 0  # 未命中计数(原始运行中这些就是网络失败的文件)
        self._miss_lock = threading.Lock()  # 计数线程安全

    def _request(self, url, headers=None, params=None, is_raw=False):
        with self._miss_lock:
            self.n_cache_miss += 1
        # ConnectionError 是 RequestException 子类: 与"网络不可达"行为一致
        raise requests.exceptions.ConnectionError(
            f"ablation offline: cache miss -> {url}")


def _recs_from_stage1_cache(cache_dir):
    """从主线 per-CVE stage1 缓存重建 NVD 记录列表 + 预去重样本宇宙。

    只重建 _do_process_one_cve 用到的 rec 字段(cve_id/cwes/cvss/description/
    repo_owner/repo_name/commit_sha/patch_url/published), 全部可从缓存样本反推。
    零样本 CVE 跳过: 前置过滤(时间/去噪/纯测试/过大)与消融开关无关, 零样本
    在任何变体下仍是零样本。

    返回:
        (recs, pre_dedup_ids): recs 为 NVD 记录列表; pre_dedup_ids 为主线
        stage1 预去重宇宙的 sample_id 集合(区分"主线曾拒绝"与"变体新增")。
    """
    recs = []  # NVD 记录列表
    pre_dedup_ids = set()  # 主线预去重宇宙
    stage1_dir = Path(cache_dir) / "stage1"
    for p in sorted(stage1_dir.glob("*.json")):  # 遍历 per-CVE 缓存
        try:
            obj = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # 损坏缓存跳过(不阻断)
            continue
        samples = obj.get("samples") or []
        if not samples:  # 零样本 CVE 跳过(见 docstring)
            continue
        s0 = samples[0]  # 该 CVE 首样本(反推 rec 用)
        owner, _, name = (s0.get("repository") or "/").partition("/")
        recs.append({
            "cve_id": s0.get("cve_id"),
            "cwes": s0.get("cwes") or s0.get("cwe") or [],
            "cvss": s0.get("cvss") or {},
            "description": s0.get("description") or "",
            "repo_owner": owner,
            "repo_name": name,
            "commit_sha": s0.get("commit_sha"),
            "patch_url": s0.get("commit_url"),
            "published": s0.get("cve_published"),
        })
        for s in samples:  # 收录宇宙 id
            pre_dedup_ids.add(make_sample_id(s))
    return recs, pre_dedup_ids


def _variant_cache_path(cache_dir, variant, rec):
    """变体 per-CVE 结果缓存路径(与主线 stage1 缓存物理隔离)。"""
    key = f"{rec.get('cve_id', '?')}|{rec.get('commit_sha', '?')}"
    h = hashlib.sha1(key.encode("utf-8")).hexdigest()
    return Path(cache_dir) / "ablation" / variant / f"{h}.json"


def _process_one_variant(rec, client, vcfg, variant):
    """单 CVE 变体提取(带变体缓存; 绕过主线 stage1 缓存防污染)。"""
    cp = _variant_cache_path(vcfg.get("cache_dir"), variant, rec)
    if cp.exists():  # 变体缓存命中(续跑)
        try:
            cached = json.loads(cp.read_text(encoding="utf-8"))
            return cached["samples"], cached["delta"]
        except Exception:
            pass  # 缓存损坏重算
    samples, delta, is_error = pl._do_process_one_cve(rec, client, vcfg)
    if not is_error:  # 异常不缓存(与主线同规约)
        try:
            cp.parent.mkdir(parents=True, exist_ok=True)
            tmp = cp.with_suffix(".tmp")
            tmp.write_text(json.dumps({"samples": samples, "delta": delta},
                                      ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, cp)  # 原子写
        except OSError:
            pass  # 缓存写失败不影响主流程
    return samples, delta


def run_extraction_variant(variant, cfg, recs, workers):
    """离线重跑某变体的 stage1 提取(零网络), 返回变体样本列表与统计增量。"""
    vcfg = dict(cfg)  # 拷贝配置
    vcfg.update(VARIANTS[variant])  # 应用消融开关
    client = _OfflineGitHubClient(  # 离线客户端(缓存未命中即报错)
        token=None, cache_dir=cfg.get("cache_dir"), delay=0)
    stats = {"n_cves_seen": len(recs), "n_cves_no_patch_meta": 0,
             "n_cves_time_rejected": 0, "n_cves_time_travel_blocked": 0,
             "n_cves_denoise_rejected": 0, "n_cves_pure_test": 0,
             "n_cves_too_large": 0, "n_cves_no_function": 0, "n_cves_errors": 0}
    samples = []  # 变体样本收集
    t0 = time.time()
    log.info("[%s] offline re-extraction: %d CVEs, workers=%d, overrides=%s",
             variant, len(recs), workers, VARIANTS[variant])
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(_process_one_variant, r, client, vcfg, variant)
                for r in recs]
        for i, fut in enumerate(futs, 1):  # 按提交序取结果(保序)
            cve_samples, delta = fut.result()
            pl._merge_stats(stats, delta)
            samples.extend(cve_samples)
            if i % 500 == 0 or i == len(recs):  # 进度日志
                log.info("[%s] %d/%d CVEs, %d samples, %.0fs",
                         variant, i, len(recs), len(samples), time.time() - t0)
    if client.n_cache_miss:  # 未命中=原始运行中网络失败的文件(返回 None 继续)
        log.info("[%s] offline cache miss x%d (原始运行中这些文件网络失败, "
                 "before_raw=None 继续处理, 与主线语义一致)",
                 variant, client.n_cache_miss)
    stats["n_offline_cache_miss"] = client.n_cache_miss  # 审计留痕
    return samples, stats


def _load_main_index(main_path):
    """加载主数据集, 返回 {sample_id: {"llm": ..., "_split": ...}} 索引。"""
    with open(main_path, "r", encoding="utf-8") as f:
        ds = json.load(f)
    index = {}  # sample_id -> llm 判定
    for name in ("train", "val", "test"):
        for s in (ds.get("splits") or {}).get(name) or []:
            index[make_sample_id(s)] = {"llm": s.get("llm"), "_split": name}
    return ds, index


def build_variant_dataset(variant, samples, stats, cfg, main_ds, main_index,
                          pre_dedup_ids, out_root):
    """变体 stage1 样本 → 去重 → 对齐主线 LLM 判定 → 切分 → 写变体数据集。

    返回:
        dict: 变体数据集(已写盘)。
    """
    n_pre = len(samples)
    samples = sp.dedup_samples(samples, cfg)  # 与主线同参数全局去重
    stats["n_pre_llm_dedup_removed"] = n_pre - len(samples)
    # ---- 对齐主线 LLM 判定(受控: 固定过滤器) ----
    kept = []  # 入库样本
    n_attach = n_excluded = n_new = 0  # 三类对齐计数
    for s in samples:
        sid = make_sample_id(s)
        hit = main_index.get(sid)
        if hit is not None:  # 主数据集在册 → 沿用 llm 判定(keep=True)
            s["llm"] = hit["llm"]
            kept.append(s)
            n_attach += 1
        elif sid in pre_dedup_ids:  # 主线曾处理但未入库(去重/LLM 拒绝) → 同口径排除
            n_excluded += 1
        else:  # 变体新增(诚实标记, 单独计数)
            s["llm"] = {"keep": True, "label_corrected": False,
                        "undecidable": None, "classification": None,
                        "root_cause": None, "llm_mock": False,
                        "llm_unfiltered": True, "ablation_new_sample": True}
            kept.append(s)
            n_new += 1
    stats["n_llm_attached"] = n_attach  # 沿用主线判定数
    stats["n_excluded_main_rejected"] = n_excluded  # 主线拒绝同口径排除数
    stats["n_new_variant"] = n_new  # 变体新增样本数(未过滤, 诚实标记)
    stats["n_samples"] = len(kept)
    log.info("[%s] attach=%d excluded=%d new=%d final=%d",
             variant, n_attach, n_excluded, n_new, len(kept))
    # ---- 切分 + raw 外置 + 统计(全复用主线函数, 口径一致) ----
    splits = sp.split_dataset(kept, cfg, pre_deduped=True) if kept \
        else {"train": [], "val": [], "test": [], "stats": {}}
    final_samples = [s for name in ("train", "val", "test")
                     for s in (splits.get(name) or [])]
    # raw 外置到主线 output/raw(内容寻址, 与主线共享不重复占盘;
    # before_raw_ref 相对引用与主数据集同基准解析)
    main_out = cfg.get("output_dir", str(PROJECT_ROOT / "output"))
    raw_info = pl._externalize_raw(final_samples, main_out)
    weak_stats = pl._weak_signal_stats(final_samples, splits)
    dq = pl._data_quality_report(final_samples, stats, True, raw_info)
    dataset = {
        "meta": {
            "name": f"VulDS-ablation-{variant}",
            "variant": variant,
            "variant_desc": VARIANT_DESC[variant],
            "variant_overrides": VARIANTS[variant] if variant in VARIANTS else {},
            "base_dataset": "output/vulds_dataset.json",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "controlled_experiment": "LLM 过滤判定固定沿用主数据集(sample_id 对齐), "
                                     "仅标签机制变化; 变体新增样本标 llm_unfiltered",
            "method_versions": dict(main_ds.get("meta", {}).get(
                "method_versions") or {}, ablation=variant),
        },
        "pipeline_stats": stats,
        "split_stats": splits.get("stats", {}),
        "weak_signal_stats": weak_stats,
        "data_quality": dq,
        "splits": {"train": splits["train"], "val": splits["val"],
                   "test": splits["test"]},
    }
    vdir = os.path.join(out_root, variant)
    pl._write_dataset(dataset, vdir, smoke=False)  # 原子写 vulds_dataset.json
    return dataset


def run_a1_4(main_ds, cfg, out_root):
    """A1-4 无弱标签: 纯后处理主数据集(剥 weak_labels + 删传播样本)。

    受控口径同其他变体: LLM 判定原样保留(只变标签机制)。
    """
    samples = []  # 处理后样本
    n_prop_dropped = 0  # 删除的传播样本数
    n_anchor_stripped = 0  # 剥离锚点弱标签数
    # 保持原切分归属(不重切: A1-4 只是删除/剥离, 切分口径不变更可比)
    splits = {"train": [], "val": [], "test": [], "stats": {}}
    for name in ("train", "val", "test"):
        for s in (main_ds.get("splits") or {}).get(name) or []:
            if s.get("propagation"):  # 传播样本整体删除
                n_prop_dropped += 1
                continue
            s = dict(s)  # 浅拷贝(不污染主数据集)
            if s.get("weak_labels"):  # 剥离锚点弱标签
                s["weak_labels"] = None
                n_anchor_stripped += 1
            # 标签证据分层重算: anchor → none(strong 不受影响)
            if s.get("label_provenance") == "anchor":
                s["label_provenance"] = "none"
            elif not s.get("label_provenance"):  # 缺失补算
                s["label_provenance"] = "strong" if s.get("vulnerable_lines") \
                    else "none"
            samples.append(s)
            splits[name].append(s)
    stats = dict(main_ds.get("pipeline_stats") or {})
    stats["n_samples"] = len(samples)
    stats["a1_4_propagated_dropped"] = n_prop_dropped
    stats["a1_4_anchor_stripped"] = n_anchor_stripped
    weak_stats = pl._weak_signal_stats(samples, splits)
    dq = pl._data_quality_report(samples, stats, True, None)
    dataset = {
        "meta": {
            "name": "VulDS-ablation-A1-4",
            "variant": "A1-4",
            "variant_desc": VARIANT_DESC["A1-4"],
            "variant_overrides": {"weak_labels": None, "propagated": "dropped"},
            "base_dataset": "output/vulds_dataset.json",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "controlled_experiment": "LLM 判定原样保留; 仅剥离弱标签与传播样本; "
                                     "切分沿用主数据集",
            "method_versions": dict(main_ds.get("meta", {}).get(
                "method_versions") or {}, ablation="A1-4"),
        },
        "pipeline_stats": stats,
        "split_stats": splits.get("stats", {}),
        "weak_signal_stats": weak_stats,
        "data_quality": dq,
        "splits": {"train": splits["train"], "val": splits["val"],
                   "test": splits["test"]},
    }
    vdir = os.path.join(out_root, "A1-4")
    pl._write_dataset(dataset, vdir, smoke=False)
    log.info("[A1-4] prop_dropped=%d anchor_stripped=%d final=%d",
             n_prop_dropped, n_anchor_stripped, len(samples))
    return dataset


def run_a1_5(main_ds, cfg, out_root):
    """A1-5 仅高置信标签: 正样本只保留强证据层(strong+anchor)。

    与 A1-4 的区别: A1-4 保留 strong+none(仅剥离弱标签与传播样本), A1-5 进一步
    删除无证据层(none)与传播层(propagated), 只用证据链直接支撑的正样本训练,
    用于回答"仅用高置信标签能否以覆盖换精度"。纯后处理, 不重跑提取; 保持原
    切分归属(不重切, 与主数据集口径可比)。LLM 判定原样保留。
    """
    samples = []  # 处理后样本
    n_keep = n_drop_prop = n_drop_none = 0  # 保留/删除计数
    splits = {"train": [], "val": [], "test": [], "stats": {}}
    for name in ("train", "val", "test"):
        for s in (main_ds.get("splits") or {}).get(name) or []:
            prov = s.get("label_provenance") or (
                "strong" if s.get("vulnerable_lines") else "none")  # 缺失补算
            if prov in ("strong", "anchor"):  # 证据链直接支撑
                samples.append(s)
                splits[name].append(s)
                n_keep += 1
            elif prov == "propagated":
                n_drop_prop += 1
            else:
                n_drop_none += 1
    stats = dict(main_ds.get("pipeline_stats") or {})
    stats["n_samples"] = len(samples)
    stats["a1_5_kept_high_conf"] = n_keep
    stats["a1_5_dropped_propagated"] = n_drop_prop
    stats["a1_5_dropped_none"] = n_drop_none
    weak_stats = pl._weak_signal_stats(samples, splits)
    dq = pl._data_quality_report(samples, stats, True, None)
    dataset = {
        "meta": {
            "name": "VulDS-ablation-A1-5",
            "variant": "A1-5",
            "variant_desc": VARIANT_DESC["A1-5"],
            "variant_overrides": {"keep_provenance": ["strong", "anchor"]},
            "base_dataset": "output/vulds_dataset.json",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "controlled_experiment": "LLM 判定原样保留; 仅按证据层筛选正样本"
                                     "(保留 strong/anchor); 切分沿用主数据集",
            "method_versions": dict(main_ds.get("meta", {}).get(
                "method_versions") or {}, ablation="A1-5"),
        },
        "pipeline_stats": stats,
        "split_stats": splits.get("stats", {}),
        "weak_signal_stats": weak_stats,
        "data_quality": dq,
        "splits": {"train": splits["train"], "val": splits["val"],
                   "test": splits["test"]},
    }
    vdir = os.path.join(out_root, "A1-5")
    pl._write_dataset(dataset, vdir, smoke=False)
    log.info("[A1-5] kept=%d drop_prop=%d drop_none=%d",
             n_keep, n_drop_prop, n_drop_none)
    return dataset


def run_a1_6(main_ds, cfg, out_root):
    """A1-6 证据层+传播: 保留 strong+anchor+propagated, 仅剔除无证据 none。

    定位: 回答审稿问题"unresolved 是否进入训练正样本集、其贡献有多大"。与
    A1-5(strong+anchor) 相比多保留 propagated; 与 Full 相比只剔除 unresolved。
    纯后处理, 不重跑提取; 保持原切分归属(不重切, 与主数据集口径可比)。
    """
    samples = []
    n_keep_strong = n_keep_anchor = n_keep_prop = n_drop_none = 0
    splits = {"train": [], "val": [], "test": [], "stats": {}}
    for name in ("train", "val", "test"):
        for s in (main_ds.get("splits") or {}).get(name) or []:
            prov = s.get("label_provenance") or (
                "strong" if s.get("vulnerable_lines") else "none")  # 缺失补算
            if prov == "none":
                n_drop_none += 1
                continue
            samples.append(s)
            splits[name].append(s)
            if prov == "strong":
                n_keep_strong += 1
            elif prov == "anchor":
                n_keep_anchor += 1
            else:
                n_keep_prop += 1
    stats = dict(main_ds.get("pipeline_stats") or {})
    stats["n_samples"] = len(samples)
    stats["a1_6_kept_strong"] = n_keep_strong
    stats["a1_6_kept_anchor"] = n_keep_anchor
    stats["a1_6_kept_propagated"] = n_keep_prop
    stats["a1_6_dropped_none"] = n_drop_none
    weak_stats = pl._weak_signal_stats(samples, splits)
    dq = pl._data_quality_report(samples, stats, True, None)
    dataset = {
        "meta": {
            "name": "VulDS-ablation-A1-6",
            "variant": "A1-6",
            "variant_desc": VARIANT_DESC["A1-6"],
            "variant_overrides": {"keep_provenance": ["strong", "anchor", "propagated"]},
            "base_dataset": "output/vulds_dataset.json",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "controlled_experiment": "LLM 判定原样保留; 仅按证据层筛选正样本"
                                     "(剔除 none, 保留 strong/anchor/propagated); "
                                     "切分沿用主数据集",
            "method_versions": dict(main_ds.get("meta", {}).get(
                "method_versions") or {}, ablation="A1-6"),
        },
        "pipeline_stats": stats,
        "split_stats": splits.get("stats", {}),
        "weak_signal_stats": weak_stats,
        "data_quality": dq,
        "splits": {"train": splits["train"], "val": splits["val"],
                   "test": splits["test"]},
    }
    vdir = os.path.join(out_root, "A1-6")
    pl._write_dataset(dataset, vdir, smoke=False)
    log.info("[A1-6] kept strong=%d anchor=%d prop=%d; drop_none=%d; final=%d",
             n_keep_strong, n_keep_anchor, n_keep_prop, n_drop_none, len(samples))
    return dataset


def _variant_row(name, ds):
    """从数据集提取汇总表的一行(主数据集与各变体同口径)。"""
    ws = ds.get("weak_signal_stats") or {}
    dq = ds.get("data_quality") or {}
    prov = (dq.get("label_provenance") or {})
    n_total = sum(len((ds.get("splits") or {}).get(k) or [])
                  for k in ("train", "val", "test"))
    # 传播样本细分(从 splits 里数, weak_signal_stats 口径外补充)
    n_prop = n_cf = n_callee = n_caller = 0
    n_mixed = 0
    for k in ("train", "val", "test"):
        for s in (ds.get("splits") or {}).get(k) or []:
            p = s.get("propagation")
            if p:
                n_prop += 1
                if p.get("cross_file"):
                    n_cf += 1
                if p.get("kind") == "callee_trust":
                    n_callee += 1
                elif p.get("kind") == "caller_taint":
                    n_caller += 1
            if (s.get("weak_labels") or {}).get("anchor_on_mixed"):
                n_mixed += 1
    ps = ds.get("pipeline_stats") or {}
    return {
        "variant": name,
        "desc": VARIANT_DESC.get(name, name),
        "n_samples": n_total,
        "n_weak_signal": ws.get("n_weak_signal"),
        "n_weak_labeled": ws.get("n_weak_labeled"),
        "weak_label_coverage": ws.get("weak_label_coverage"),
        "n_propagated": n_prop,
        "prop_callee_trust": n_callee,
        "prop_caller_taint": n_caller,
        "prop_cross_file": n_cf,
        "n_anchor_on_mixed": n_mixed,
        "prov_strong": prov.get("strong"),
        "prov_anchor": prov.get("anchor"),
        "prov_propagated": prov.get("propagated"),
        "prov_none": prov.get("none"),
        "line_label_coverage": dq.get("line_label_coverage"),
        "n_llm_attached": ps.get("n_llm_attached"),
        "n_new_variant": ps.get("n_new_variant"),
        "n_offline_cache_miss": ps.get("n_offline_cache_miss"),
    }


def _row_from_disk(out_root, name):
    """从磁盘加载某变体数据集, 提取汇总行后释放(防多份大数据集同时驻留)。"""
    p = os.path.join(out_root, name, "vulds_dataset.json")
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        ds = json.load(f)
    row = _variant_row(name, ds)
    del ds
    gc.collect()
    return row


def build_report(main_row, rows, out_root):
    """生成 A1 消融对比表(JSON + Markdown 双格式, 论文表格素材)。

    参数为预算好的行(main_row=完整基线, rows=各变体行), 调用方逐个加载
    数据集提取行后即释放, 避免多份大数据集同时驻留内存(15GB 机器 OOM 教训)。
    """
    rows = [main_row] + rows  # 首行: 完整基线
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "controlled_experiment": "LLM 过滤判定固定(沿用主数据集), 仅标签机制变化",
        "rows": rows,
    }
    os.makedirs(out_root, exist_ok=True)
    jpath = os.path.join(out_root, "ablation_A1_report.json")
    with open(jpath + ".tmp", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    os.replace(jpath + ".tmp", jpath)  # 原子写
    # Markdown 表格(论文/汇报直接用)
    cols = [("variant", "变体"), ("n_samples", "样本数"),
            ("n_weak_signal", "弱信号数"), ("n_weak_labeled", "弱标签覆盖数"),
            ("weak_label_coverage", "弱标签覆盖率"),
            ("n_propagated", "传播样本"), ("prop_callee_trust", "callee"),
            ("prop_caller_taint", "caller"), ("prop_cross_file", "跨文件"),
            ("n_anchor_on_mixed", "混合锚点"),
            ("prov_strong", "strong"), ("prov_anchor", "anchor"),
            ("prov_propagated", "propagated"), ("prov_none", "none"),
            ("line_label_coverage", "行级标签覆盖率")]
    lines = ["# A1 弱标签机制消融对比表", "",
             f"生成时间: {report['generated_at']}", "",
             f"受控口径: {report['controlled_experiment']}", "",
             "| " + " | ".join(zh for _, zh in cols) + " |",
             "|" + "---|" * len(cols)]
    for r in rows:
        lines.append("| " + " | ".join(str(r.get(k)) for k, _ in cols) + " |")
    lines += ["", "## 变体说明", ""]
    for k in ("full", "A1-1", "A1-2", "A1-3", "A1-4", "A1-5"):
        lines.append(f"- **{k}**: {VARIANT_DESC[k]}")
    mpath = os.path.join(out_root, "ablation_A1_report.md")
    with open(mpath + ".tmp", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(mpath + ".tmp", mpath)
    log.info("report written: %s / %s", jpath, mpath)
    return report


def main():
    """命令行入口: 跑变体 / 重建汇总表。"""
    ap = argparse.ArgumentParser(description="VulDS A1 消融实验运行器(离线)")
    ap.add_argument("--variant", default=None,
                    choices=list(VARIANTS) + ["A1-4", "A1-5", "A1-6", "all"],
                    help="要跑的变体; all=A1-1..A1-6 全跑并汇总")
    ap.add_argument("--report-only", action="store_true",
                    help="不跑提取, 只从已有变体数据集重建汇总对比表")
    ap.add_argument("--workers", type=int, default=None,
                    help="提取并行度(默认读配置 parallel_fetch_workers)")
    ap.add_argument("--dataset", default=None,
                    help="主数据集路径(默认 output/vulds_dataset.json)")
    ap.add_argument("--config", default=None,
                    help="配置文件路径(默认 dataset_code/config.json; 本仓库的 "
                         "config.json 在 d:/my_datavul, 需显式传入)")
    args = ap.parse_args()
    cfg = load_config(args.config)
    setup_logging(cfg)
    # 产物根目录跟随 output_dir(与 build_variant_dataset 里 raw 外置同口径)
    out_root = os.path.join(cfg.get("output_dir") or str(PROJECT_ROOT / "output"),
                            "ablation")
    main_path = args.dataset or os.path.join(
        cfg.get("output_dir") or str(PROJECT_ROOT / "output"), "vulds_dataset.json")
    workers = max(1, int(args.workers
                         or cfg.get("parallel_fetch_workers", 4)))
    # ---- report-only: 只重建汇总表 ----
    if args.report_only:
        with open(main_path, encoding="utf-8") as f:
            main_ds = json.load(f)
        main_row = _variant_row("full", main_ds)
        del main_ds
        gc.collect()
        rows = [r for r in (_row_from_disk(out_root, n)
                            for n in ("A1-1", "A1-2", "A1-3", "A1-4", "A1-5",
                                      "A1-6"))
                if r]
        build_report(main_row, rows, out_root)
        return
    if not args.variant:
        ap.error("需指定 --variant 或 --report-only")
    # ---- 跑变体 ----
    log.info("loading main dataset index: %s", main_path)
    main_ds, main_index = _load_main_index(main_path)
    cache_dir = cfg.get("cache_dir", str(PROJECT_ROOT / "output" / "_cache"))
    todo = ((list(VARIANTS) + ["A1-4", "A1-5", "A1-6"]) if args.variant == "all"
            else [args.variant])
    variant_dss = {}
    # A1-4/A1-5/A1-6 纯后处理, 不需要重跑
    if "A1-4" in todo:
        variant_dss["A1-4"] = run_a1_4(main_ds, cfg, out_root)
        todo = [v for v in todo if v != "A1-4"]
    if "A1-5" in todo:
        variant_dss["A1-5"] = run_a1_5(main_ds, cfg, out_root)
        todo = [v for v in todo if v != "A1-5"]
    if "A1-6" in todo:
        variant_dss["A1-6"] = run_a1_6(main_ds, cfg, out_root)
        todo = [v for v in todo if v != "A1-6"]
    if todo:  # 需要重跑的变体
        log.info("rebuilding recs from per-CVE stage1 cache: %s", cache_dir)
        recs, pre_dedup_ids = _recs_from_stage1_cache(cache_dir)
        log.info("recs=%d, pre-dedup universe=%d", len(recs), len(pre_dedup_ids))
        for variant in todo:
            samples, stats = run_extraction_variant(variant, cfg, recs, workers)
            variant_dss[variant] = build_variant_dataset(
                variant, samples, stats, cfg, main_ds, main_index,
                pre_dedup_ids, out_root)
            del samples, stats  # 逐变体释放(大数据集防 OOM)
            gc.collect()
    # ---- 汇总表(包含磁盘上已有的其他变体; 逐个加载提取行即释放) ----
    main_row = _variant_row("full", main_ds)
    del main_ds, main_index, variant_dss
    gc.collect()
    rows = [r for r in (_row_from_disk(out_root, n)
                        for n in ("A1-1", "A1-2", "A1-3", "A1-4", "A1-5", "A1-6"))
            if r]
    build_report(main_row, rows, out_root)


if __name__ == "__main__":
    main()
