"""人工金标准构建与 LLM 过滤质量评估模块。

动机(论文必需):
    LLM 过滤(MONO 风格)的效果目前只有"能跑通"的证据, 没有"过滤得准"的量化证据。
    学术审稿必然要求: 在人工标注的金标准子集上报告 precision/recall/F1,
    才能声称"LLM 过滤提升了标签质量"。本模块提供三步工作流:

    步骤1 采样: 从已生成的数据集按 (语言, 主CWE) 分层比例抽样 N 条(可复现种子)。
    步骤2 导出标注任务: 生成 JSONL 标注文件(只含人类判断所需信息,
        刻意不含 LLM 判定, 避免锚定偏差); 人工填 is_security_fix / is_undecidable。
    步骤3 评估: 标注完成后与 LLM 判定按 sample_id 对齐, 计算两组指标:
        A. 安全修复分类: LLM 判 Security Fix vs 人工 is_security_fix
        B. 不可判定识别: LLM 判 undecidable vs 人工 is_undecidable
        以及端到端过滤一致率(LLM keep vs 人工 keep)。

用法:
    # 步骤1+2: 抽 20 条导出标注任务(人工填完后保存回同文件)
    python -m vulds.gold_standard --dataset output/vulds_smoke.json --sample 20
    # 步骤3: 评估 LLM 过滤质量(读已标注文件)
    python -m vulds.gold_standard --dataset output/vulds_smoke.json \
        --evaluate output/gold_task.jsonl
"""
import argparse  # 标准库: 命令行参数
import hashlib  # 标准库: sample_id 生成
import json  # 标准库: 数据集/JSONL 读写
import random  # 标准库: 可复现采样
from collections import defaultdict  # 标准库: 分层统计


def make_sample_id(sample):
    """为样本生成确定性 ID(供标注文件与数据集对齐)。

    键 = cve_id|commit_sha|file|函数名 的 SHA1 前 16 位:
    同一 CVE 的同名函数(不同文件)可区分, 重跑流水线结果稳定。
    """
    key = "|".join([sample.get("cve_id") or "",
                    sample.get("commit_sha") or "",
                    sample.get("file") or "",
                    (sample.get("function") or {}).get("name") or ""])
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]  # 16 位足够


def _all_samples(dataset):
    """把数据集 dict(含 splits) 摊平成样本列表。

    参数:
        dataset: 流水线输出 dict(含 splits.train/val/test)。
    返回:
        list[dict]: 全部样本(附 _split 来源标记)。
    """
    out = []  # 收集样本
    splits = dataset.get("splits") or {}  # 取 splits 节
    for name in ("train", "val", "test"):  # 三个子集
        for s in splits.get(name) or []:  # 遍历样本
            s = dict(s)  # 浅拷贝(不污染原数据)
            s["_split"] = name  # 记录来源子集
            out.append(s)
    return out


def sample_gold(dataset, n, seed=42):
    """从数据集按 (语言, 主CWE) 分层比例抽样。

    分层保证小语种/稀有 CWE 也有代表(避免只抽到 python/cwe-79)。
    参数:
        dataset: 数据集 dict。
        n: 目标抽样数。
        seed: 随机种子(可复现)。
    返回:
        list[dict]: 抽中的样本。
    """
    samples = _all_samples(dataset)  # 摊平全部样本
    if n >= len(samples):  # 要的不比有的多 → 全要
        return samples
    rng = random.Random(seed)  # 固定种子
    groups = defaultdict(list)  # (lang, cwe) -> [样本]
    for s in samples:  # 分层
        key = (s.get("lang") or "unknown",
               (s.get("cwes") or ["CWE-Unknown"])[0])
        groups[key].append(s)
    picked = []  # 抽中的样本
    remain = n  # 剩余配额
    keys = sorted(groups.keys())  # 排序保证确定性
    # 第一轮: 按比例向下取整分配
    quotas = {}  # 层 -> 配额
    for k in keys:
        share = int(n * len(groups[k]) / len(samples))  # 比例配额(向下取整)
        quotas[k] = min(share, len(groups[k]))  # 不超过层大小
        remain -= quotas[k]
    # 第二轮: 最大余数法(按小数余量从大到小各补 1, 保证比例不失真)
    fracs = sorted(keys,
                   key=lambda k: -(n * len(groups[k]) / len(samples)
                                   - int(n * len(groups[k]) / len(samples))))
    for k in fracs:
        if remain <= 0:
            break  # 配额补满
        if quotas[k] < len(groups[k]):  # 该层还有得补
            quotas[k] += 1
            remain -= 1
    # 余数仍没完(部分层已抽满) → 轮询未满层各补 1
    while remain > 0:
        progressed = False
        for k in fracs:
            if remain <= 0:
                break
            if quotas[k] < len(groups[k]):
                quotas[k] += 1
                remain -= 1
                progressed = True
        if not progressed:
            break  # 所有层都抽满了(理论不会发生: n < len(samples))
    for k in keys:  # 层内随机抽
        pool = list(groups[k])  # 拷贝
        rng.shuffle(pool)  # 打乱
        picked.extend(pool[:quotas.get(k, 0)])  # 取配额个
    return picked[:n]  # 截断到 n(浮点配额兜底)


def export_annotation_task(samples, out_path):
    """导出人工标注任务为 JSONL(每行一个待标注样本)。

    刻意排除 LLM 判定结果: 标注者不应看到机器结论, 避免锚定偏差。
    人工需填两个字段(把 null 改为 true/false):
        is_security_fix: 该补丁是否为真正的安全漏洞修复?
        is_undecidable: 仅凭给定代码能否判定安全相关性?
            (纯测试/依赖升级/重构/需运行时信息 → true)
        notes: 可选备注。
    """
    with open(out_path, "w", encoding="utf-8") as f:  # 打开输出
        for s in samples:  # 逐样本写一行
            rec = {
                "sample_id": make_sample_id(s),  # 对齐键
                "cve_id": s.get("cve_id"),  # CVE 编号
                "description": s.get("description"),  # CVE 描述(人工参考)
                "cwes": s.get("cwes"),  # CWE 标签(人工参考)
                "language": s.get("lang"),  # 语言
                "file": s.get("file"),  # 文件路径
                "function_name": (s.get("function") or {}).get("name"),  # 函数名
                "commit_message": s.get("commit_message", ""),  # commit 信息
                "func_before": s.get("func_before", ""),  # 修复前函数体
                "patch_changes": s.get("cleaned_code_lines", ""),  # 去噪后补丁
                "commit_url": s.get("commit_url"),  # 原始 commit 链接(存疑时查证)
                # ---- 以下由人工填写 ----
                "is_security_fix": None,  # true / false
                "is_undecidable": None,  # true / false
                "notes": "",  # 可选备注
            }
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")  # 写一行
    print(f"[gold] annotation task exported: {out_path} ({len(samples)} samples)")  # 提示


def load_gold(path):
    """读入已标注的 JSONL, 返回 {sample_id: 标注记录}。

    只保留两个字段都已填(true/false)的记录(未填完的不参与评估)。
    """
    gold = {}  # sample_id -> rec
    n_skipped = 0  # 未填完计数
    with open(path, "r", encoding="utf-8") as f:  # 打开
        for ln in f:  # 逐行
            ln = ln.strip()  # 去空白
            if not ln:
                continue  # 空行跳过
            try:
                rec = json.loads(ln)  # 解析
            except json.JSONDecodeError:
                n_skipped += 1  # 坏行跳过
                continue
            # 两字段必须都已是布尔才算完成标注
            if isinstance(rec.get("is_security_fix"), bool) and \
               isinstance(rec.get("is_undecidable"), bool):
                gold[rec["sample_id"]] = rec  # 收录
            else:
                n_skipped += 1  # 未完成标注
    if n_skipped:  # 提示未完成数
        print(f"[gold] skipped {n_skipped} incomplete/broken lines")
    return gold


def _prf(tp, fp, fn):
    """由混淆计数算 precision/recall/F1(防零除)。"""
    p = tp / (tp + fp) if (tp + fp) else 0.0  # 查准率
    r = tp / (tp + fn) if (tp + fn) else 0.0  # 查全率
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0  # F1
    return round(p, 4), round(r, 4), round(f1, 4)  # 保留 4 位


def evaluate_llm_filter(dataset, gold):
    """对照金标准评估 LLM 过滤质量。

    指标:
        A. 安全修复分类(S1): 系统=LLM 判 Security Fix; 金=人工 is_security_fix。
        B. 不可判定识别(S3): 系统=LLM 判 undecidable; 金=人工 is_undecidable。
        C. 端到端过滤: 系统=LLM keep; 金=人工 keep(security 且 decidable)。
        未经 LLM 过滤的样本(llm_unfiltered)单独计数, 不进指标(否则虚高/虚低)。

    参数:
        dataset: 数据集 dict。
        gold: {sample_id: 标注记录}(来自 load_gold)。
    返回:
        dict: 指标报告。
    """
    samples = _all_samples(dataset)  # 摊平
    # 混淆计数器
    a_tp = a_fp = a_fn = a_tn = 0  # A 任务: 安全修复分类
    b_tp = b_fp = b_fn = b_tn = 0  # B 任务: 不可判定识别
    c_tp = c_fp = c_fn = c_tn = 0  # C 任务: 端到端过滤
    n_unfiltered = 0  # 未经 LLM 过滤的样本数
    n_missing = 0  # 金标准里有但数据集对不上的(不应发生)
    matched = 0  # 参与评估的样本数
    for s in samples:  # 遍历样本
        sid = make_sample_id(s)  # 对齐键
        if sid not in gold:  # 不在金标准里 → 跳过
            continue
        g = gold[sid]  # 人工标注
        llm = s.get("llm") or {}  # LLM 判定
        if llm.get("llm_unfiltered"):  # 未过滤样本不进指标
            n_unfiltered += 1
            continue
        matched += 1  # 计入评估
        # ---- A. 安全修复分类 ----
        sys_sec = (llm.get("classification") or {}).get("label") == \
            "Security Vulnerability Fix"  # 系统判定
        gold_sec = g["is_security_fix"]  # 人工判定
        if sys_sec and gold_sec:
            a_tp += 1
        elif sys_sec and not gold_sec:
            a_fp += 1
        elif not sys_sec and gold_sec:
            a_fn += 1
        else:
            a_tn += 1
        # ---- B. 不可判定识别 ----
        sys_und = bool((llm.get("root_cause") or {}).get("undecidable"))  # 系统判定
        gold_und = g["is_undecidable"]  # 人工判定
        if sys_und and gold_und:
            b_tp += 1
        elif sys_und and not gold_und:
            b_fp += 1
        elif not sys_und and gold_und:
            b_fn += 1
        else:
            b_tn += 1
        # ---- C. 端到端过滤 ----
        sys_keep = bool(llm.get("keep"))  # 系统: 最终保留
        gold_keep = gold_sec and not gold_und  # 人工: 应保留
        if sys_keep and gold_keep:
            c_tp += 1
        elif sys_keep and not gold_keep:
            c_fp += 1
        elif not sys_keep and gold_keep:
            c_fn += 1
        else:
            c_tn += 1
    # 汇总指标
    ap, ar, af = _prf(a_tp, a_fp, a_fn)  # A 指标
    bp, br, bf = _prf(b_tp, b_fp, b_fn)  # B 指标
    cp, cr, cf = _prf(c_tp, c_fp, c_fn)  # C 指标
    report = {
        "n_gold_annotated": len(gold),  # 金标准完成标注数
        "n_evaluated": matched,  # 参与评估数(排除未过滤)
        "n_unfiltered_excluded": n_unfiltered,  # 被排除的未过滤数
        "A_security_fix_classification": {  # 任务 A
            "tp": a_tp, "fp": a_fp, "fn": a_fn, "tn": a_tn,
            "precision": ap, "recall": ar, "f1": af,
        },
        "B_undecidable_detection": {  # 任务 B
            "tp": b_tp, "fp": b_fp, "fn": b_fn, "tn": b_tn,
            "precision": bp, "recall": br, "f1": bf,
        },
        "C_end_to_end_filter": {  # 任务 C
            "tp": c_tp, "fp": c_fp, "fn": c_fn, "tn": c_tn,
            "precision": cp, "recall": cr, "f1": cf,
            "accuracy": round((c_tp + c_tn) / matched, 4) if matched else 0.0,  # 一致率
        },
    }
    return report


def main():
    """命令行入口: 采样导出(--sample)或评估(--evaluate)。"""
    ap = argparse.ArgumentParser(description="人工金标准构建与 LLM 过滤评估")  # 解析器
    ap.add_argument("--dataset", required=True, help="数据集 JSON 路径")  # 数据集
    ap.add_argument("--sample", type=int, default=None,
                    help="抽样 N 条并导出标注任务")  # 步骤1+2
    ap.add_argument("--export", default=None,
                    help="标注任务输出路径(默认 output/gold_task.jsonl)")  # 导出路径
    ap.add_argument("--seed", type=int, default=42, help="采样种子")  # 种子
    ap.add_argument("--evaluate", default=None,
                    help="已标注 JSONL 路径, 给定则执行评估")  # 步骤3
    args = ap.parse_args()  # 解析
    with open(args.dataset, "r", encoding="utf-8") as f:  # 读数据集
        dataset = json.load(f)  # 解析
    if args.evaluate:  # 评估模式
        gold = load_gold(args.evaluate)  # 读金标准
        report = evaluate_llm_filter(dataset, gold)  # 算指标
        print(json.dumps(report, ensure_ascii=False, indent=2))  # 美观输出
        return
    if args.sample:  # 采样导出模式
        picked = sample_gold(dataset, args.sample, seed=args.seed)  # 分层抽样
        out = args.export or "output/gold_task.jsonl"  # 默认输出路径
        export_annotation_task(picked, out)  # 导出
        return
    ap.print_help()  # 无参数打印帮助


if __name__ == "__main__":  # 直接运行
    main()
