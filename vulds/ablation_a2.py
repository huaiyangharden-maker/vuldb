"""A2 消融评估: LLM 过滤器变体在金标准上的 P/R/F1 对比。

变体定义(受控口径):
    full  : 完整过滤器(3 票自一致性 + MONO 多轮 RCA), 直接复用样本内 llm 判定;
    A2-1  : 无 LLM 过滤 —— 全部样本 keep=True(等价"启发式标签直接入库");
    A2-2  : votes=1 —— 分类只剩单票; 原 3 票按 cache_salt=vote0/1/2 分别缓存,
            单票结果可直接命中 vote0 缓存(零成本); 缓存缺失才真实调 1 次;
            RCA 结果沿用原样(消融只动投票数);
    A2-3  : max_iterations=1 —— 离线推导, 零 API 调用:
            context_rounds==0 的样本首轮即定, 结果不变;
            context_rounds>=1 的样本在 max_iter=1 下无法补上下文, 首轮
            "未判定(est=False 或 und=True)" → 按 llm_filter 归一化规则
            (und = und or not est)保守判 undecidable=True → 重算 keep。
            该推导与真实重调数学等价(首轮 prompt/参数不变, 缓存可证)。

指标(与 gold_standard.evaluate_llm_filter 同口径):
    A. 安全修复分类: 系统判 Security Fix vs 人工 is_security_fix
    B. 不可判定识别: 系统判 undecidable vs 人工 is_undecidable
    C. 端到端过滤:  系统 keep vs 人工 keep(security 且 decidable)
    llm_unfiltered 样本(API 故障/mock)在 full/A2-2/A2-3 中按基线口径排除,
    A2-1 无过滤语义下全部参与。

前置: gold JSONL 必须完成人工标注(is_security_fix/is_undecidable 均为布尔)。

用法:
    python -m vulds.ablation_a2 --gold output/gold_task.jsonl
    python -m vulds.ablation_a2 --gold output/gold_task.jsonl --no-a22-live
"""
import argparse  # 标准库: 命令行参数
import json  # 标准库: 数据读写
import os  # 标准库: 路径/原子替换
from datetime import datetime, timezone  # 标准库: 时间戳

from .config import load_config, PROJECT_ROOT  # 配置
from .log import get_logger, setup_logging  # 统一日志
from . import llm_filter as lf  # 过滤器(单票重调/规则常量)
from .gold_standard import make_sample_id, load_gold, _prf  # 对齐键/金标准/指标

log = get_logger()  # 模块级 logger

_LABEL_SEC = lf.LABEL_SECURITY  # "Security Vulnerability Fix"


def _keep_from(cls, rca, threshold):
    """由 (classification, root_cause) 复算 keep —— 与 MonoLLMFilter.filter
    的三条规则严格一致(规则改动时必须同步):

        规则1: 非安全修复 → 丢弃
        规则2: 置信度 < threshold → 丢弃
        规则3: undecidable → 丢弃, 除非高置信安全修复(propagation_candidate 例外)

    返回:
        (keep: bool, rca_status: str|None)
    """
    label = cls.get("label")
    conf = float(cls.get("confidence") or 0.0)
    keep = True
    rca_status = None
    if label is not None and label != _LABEL_SEC:
        keep = False  # 规则1
    if label is not None and conf < threshold:
        keep = False  # 规则2
    if rca.get("undecidable"):  # 规则3
        if label == _LABEL_SEC and conf >= threshold:
            keep = True
            rca_status = "propagation_candidate"
        else:
            keep = False
    return keep, rca_status


def _flat_samples(dataset):
    """摊平数据集 splits 为样本列表。"""
    return [s for name in ("train", "val", "test")
            for s in (dataset.get("splits") or {}).get(name) or []]


def _eval_variant(rows):
    """对 [(gold_sec, gold_und, sys_sec, sys_und, sys_keep)] 算 A/B/C 指标。"""
    a = [0, 0, 0, 0]  # tp, fp, fn, tn
    b = [0, 0, 0, 0]
    c = [0, 0, 0, 0]

    def _acc(cnt, pred, gold):
        if pred and gold:
            cnt[0] += 1
        elif pred and not gold:
            cnt[1] += 1
        elif not pred and gold:
            cnt[2] += 1
        else:
            cnt[3] += 1

    for g_sec, g_und, s_sec, s_und, s_keep in rows:
        _acc(a, s_sec, g_sec)
        _acc(b, s_und, g_und)
        _acc(c, s_keep, g_sec and not g_und)
    ap, ar, af = _prf(*a[:3])
    bp, br, bf = _prf(*b[:3])
    cp, cr, cf = _prf(*c[:3])
    n = len(rows)
    return {
        "n_evaluated": n,
        "A_security_fix_classification": {
            "tp": a[0], "fp": a[1], "fn": a[2], "tn": a[3],
            "precision": ap, "recall": ar, "f1": af},
        "B_undecidable_detection": {
            "tp": b[0], "fp": b[1], "fn": b[2], "tn": b[3],
            "precision": bp, "recall": br, "f1": bf},
        "C_end_to_end_filter": {
            "tp": c[0], "fp": c[1], "fn": c[2], "tn": c[3],
            "precision": cp, "recall": cr, "f1": cf,
            "accuracy": round((c[0] + c[3]) / n, 4) if n else 0.0},
    }


def _stored_view(s):
    """full 基线: 从样本内 llm 字段取 (sys_sec, sys_und, sys_keep)。"""
    llm = s.get("llm") or {}
    sec = (llm.get("classification") or {}).get("label") == _LABEL_SEC
    und = bool((llm.get("root_cause") or {}).get("undecidable"))
    return sec, und, bool(llm.get("keep"))


def _is_filtered(s):
    """样本是否经过有效 LLM 过滤(基线口径: unfiltered 不参与指标)。"""
    return not (s.get("llm") or {}).get("llm_unfiltered")


def derive_a2_3(sample, threshold):
    """A2-3 (max_iterations=1) 离线推导: 返回 (sys_sec, sys_und, sys_keep)。

    context_rounds==0 → 首轮即定, 结果不变;
    context_rounds>=1 → max_iter=1 下首轮未判定即终止, 按归一化规则
    und=True → 重算 keep。classification 不变(S1 与 RCA 迭代无关)。
    """
    llm = sample.get("llm") or {}
    cls = llm.get("classification") or {}
    rca = dict(llm.get("root_cause") or {})
    if (rca.get("context_rounds") or 0) >= 1:
        # max_iter=1: 首轮未判定 → 保守 undecidable(对齐 filter 归一化)
        rca["undecidable"] = True
        rca["established"] = False
        rca.pop("rca_status", None)  # 旧 propagation_candidate 标记失效
    keep, _ = _keep_from(cls, rca, threshold)
    sec = cls.get("label") == _LABEL_SEC
    return sec, bool(rca.get("undecidable")), keep


def derive_a2_2(sample, llm, threshold, live_fallback=True):
    """A2-2 (votes=1): 单票分类 + 原 RCA → 重算 keep。

    单票调用 cache_salt="vote0" 命中原 3 票之第 1 票缓存(零成本复现);
    缓存缺失/内容失效时(如 retry 未回写槽位)真实调 1 次(live_fallback)。
    """
    llm_d = sample.get("llm") or {}
    rca = llm_d.get("root_cause") or {}
    cls1 = llm.classify_patch(sample)  # n_votes 已被调用方置 1
    if cls1.get("label") is None and live_fallback:
        # vote0 缓存失效(旧故障内容) → 无缓存真实重调 1 次
        msgs = llm._build_classification_messages_v2(sample) \
            if llm.use_slim_prompt else llm._build_classification_messages(sample)
        out = llm._chat(msgs, temperature=0.2, no_cache=True)
        obj = llm._extract_json(out) if out else None
        if obj and obj.get("label") in lf.VALID_LABELS:
            cls1 = {"label": obj["label"], "confidence": 1.0,
                    "votes": {obj["label"]: 1},
                    "reasoning": obj.get("reasoning", "")}
    if cls1.get("label") is None:  # 仍失败 → 该样本不可判(诚实排除)
        return None
    keep, _ = _keep_from(cls1, rca, threshold)
    sec = cls1["label"] == _LABEL_SEC
    return sec, bool(rca.get("undecidable")), keep


def run_a2(dataset_path, gold_path, out_dir=None, allow_live=True,
           workers=4):
    """A2 消融评估主流程: 产出四行(full/A2-1/A2-2/A2-3)对比表。"""
    with open(dataset_path, "r", encoding="utf-8") as f:
        dataset = json.load(f)
    gold = load_gold(gold_path)
    if not gold:
        raise RuntimeError(f"金标准无完成标注记录: {gold_path} "
                           f"(is_security_fix/is_undecidable 需均为布尔)")
    samples = _flat_samples(dataset)
    by_id = {make_sample_id(s): s for s in samples}
    matched = [(gold[sid], by_id[sid]) for sid in gold if sid in by_id]
    log.info("gold matched: %d/%d", len(matched), len(gold))
    cfg = load_config()
    threshold = float(cfg.get("llm_confidence_threshold", 0.9))
    llm = lf.MonoLLMFilter(cfg)  # A2-2 用(单票分类)
    llm.n_votes = 1  # votes=1(串行单票, salt=vote0 命中原缓存)
    # ---- 逐变体收集 (gold_sec, gold_und, sys_sec, sys_und, sys_keep) ----
    rows = {"full": [], "A2-1": [], "A2-2": [], "A2-3": []}
    skip = {"full": 0, "A2-2": 0, "A2-3": 0}  # 各变体排除数(审计)
    a22_cache_hits0 = llm.usage_report()["cache_hits"]  # 基线(算增量)
    a22_live = 0
    for g, s in matched:
        g_sec, g_und = g["is_security_fix"], g["is_undecidable"]
        # A2-1 无过滤: 全部参与, 全保留/全判安全/无 undecidable 能力
        rows["A2-1"].append((g_sec, g_und, True, False, True))
        if not _is_filtered(s):  # 基线口径: 未过滤样本不进 full/A2-2/A2-3
            skip["full"] += 1
            skip["A2-2"] += 1
            skip["A2-3"] += 1
            continue
        rows["full"].append((g_sec, g_und, *_stored_view(s)))
        rows["A2-3"].append((g_sec, g_und, *derive_a2_3(s, threshold)))
        r = derive_a2_2(s, llm, threshold, live_fallback=allow_live)
        if r is None:
            skip["A2-2"] += 1
        else:
            rows["A2-2"].append((g_sec, g_und, *r))
    ur = llm.usage_report()
    a22_live = ur["llm_calls"]  # 真实调用数(缓存未命中才会 >0)
    a22_cache = ur["cache_hits"] - a22_cache_hits0
    variants = {
        "full": "完整过滤器 (votes=3 + MONO 多轮 RCA)",
        "A2-1": "无 LLM 过滤 (启发式标签直接入库)",
        "A2-2": "votes=1 单票分类 (RCA 不变)",
        "A2-3": "max_iterations=1 单轮 RCA (分类不变)",
    }
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": dataset_path,
        "gold": gold_path,
        "n_gold_annotated": len(gold),
        "n_matched": len(matched),
        "llm_confidence_threshold": threshold,
        "a2_2_cache_hits": a22_cache,
        "a2_2_live_calls": a22_live,
        "excluded_unfiltered": skip,
        "variants": {},
    }
    for name, desc in variants.items():
        m = _eval_variant(rows[name])
        m["desc"] = desc
        report["variants"][name] = m
        log.info("[%s] n=%d C: P=%.3f R=%.3f F1=%.3f acc=%.3f",
                 name, m["n_evaluated"],
                 m["C_end_to_end_filter"]["precision"],
                 m["C_end_to_end_filter"]["recall"],
                 m["C_end_to_end_filter"]["f1"],
                 m["C_end_to_end_filter"]["accuracy"])
    # ---- 写报告(JSON + Markdown 表格) ----
    out_dir = out_dir or str(PROJECT_ROOT / "output" / "ablation")
    os.makedirs(out_dir, exist_ok=True)
    jpath = os.path.join(out_dir, "ablation_A2_report.json")
    with open(jpath + ".tmp", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    os.replace(jpath + ".tmp", jpath)
    lines = [
        "# A2 LLM 过滤器消融对比表 (金标准 P/R/F1)", "",
        f"生成时间: {report['generated_at']}", "",
        f"- 数据集: `{dataset_path}`",
        f"- 金标准: `{gold_path}` (标注 {report['n_gold_annotated']} 条, "
        f"匹配 {report['n_matched']} 条)",
        f"- 置信度阈值: {threshold}",
        f"- A2-2 成本: 缓存命中 {a22_cache} 次, 真实调用 {a22_live} 次",
        f"- 未过滤样本排除(基线口径): {skip}", "",
        "| 变体 | 评估数 | A-分类 P | A-分类 R | A-分类 F1 | "
        "B-不可判定 P | B-不可判定 R | B-不可判定 F1 | "
        "C-端到端 P | C-端到端 R | C-端到端 F1 | C-准确率 |",
        "|" + "---|" * 12]
    for name in ("full", "A2-1", "A2-2", "A2-3"):
        m = report["variants"][name]
        a, b, c = (m["A_security_fix_classification"],
                   m["B_undecidable_detection"], m["C_end_to_end_filter"])
        lines.append(
            f"| {name} | {m['n_evaluated']} | {a['precision']} | {a['recall']} "
            f"| {a['f1']} | {b['precision']} | {b['recall']} | {b['f1']} "
            f"| {c['precision']} | {c['recall']} | {c['f1']} | {c['accuracy']} |")
    lines += ["", "## 变体说明", ""]
    for k, v in variants.items():
        lines.append(f"- **{k}**: {v}")
    mpath = os.path.join(out_dir, "ablation_A2_report.md")
    with open(mpath + ".tmp", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(mpath + ".tmp", mpath)
    log.info("report written: %s / %s", jpath, mpath)
    return report


def main():
    """命令行入口。"""
    ap = argparse.ArgumentParser(description="A2 LLM 过滤器消融评估")
    ap.add_argument("--dataset",
                    default=str(PROJECT_ROOT / "output" / "vulds_dataset.json"),
                    help="数据集 JSON 路径")
    ap.add_argument("--gold",
                    default=str(PROJECT_ROOT / "output" / "gold_task.jsonl"),
                    help="已标注金标准 JSONL")
    ap.add_argument("--no-a22-live", action="store_true",
                    help="A2-2 只用 vote0 缓存, 缓存失效样本不补真实调用")
    ap.add_argument("--workers", type=int, default=4, help="预留(并行扩展)")
    args = ap.parse_args()
    setup_logging(load_config())
    run_a2(args.dataset, args.gold, allow_live=not args.no_a22_live,
           workers=args.workers)


if __name__ == "__main__":
    main()
