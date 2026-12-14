"""金标准 LLM 辅助预标注: 独立 annotator prompt 预填 gold_task, 供人工复核。

学术合规设计(防"自己评自己"循环论证):
    1. 独立 prompt: 不复用流水线 MONO 的 S1/S3 prompt, 采用单轮专家标注指令;
    2. 独立模型: 默认 deepseek-reasoner(与流水线过滤用的 deepseek-chat 不同),
       降低同源偏差; 可用 --model 覆盖;
    3. 人工复核必经: 输出文件带 needs_human_review=true, 论文报告人机一致率
       (Cohen's κ), 不直接把 LLM 标注当金标准。

用法:
    python -m vulds.gold_assist --gold output/gold_task.jsonl
    # 产出 output/gold_task_prelabeled.jsonl, 人工复核后覆盖回 gold_task.jsonl
"""
import argparse  # 标准库: 命令行参数
import json  # 标准库: JSONL 读写
import os  # 标准库: 路径/原子替换
import threading  # 标准库: 并行写结果锁
from concurrent.futures import ThreadPoolExecutor, as_completed  # 并行标注

from .config import load_config  # 配置
from .log import get_logger, setup_logging  # 统一日志
from . import llm_filter as lf  # 复用 _chat(缓存/重试/用量计量)

log = get_logger()  # 模块级 logger

_SYSTEM = (
    "You are a senior security engineer annotating a vulnerability-patch "
    "dataset. Judge each candidate patch with rigorous, conservative "
    "standards. Output ONLY valid JSON, no prose."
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

Decide two boolean fields:
1. "is_security_fix": true ONLY if this patch actually fixes a real security
   vulnerability (consistent with the CVE/CWE above). Refactors, cleanups,
   test-only changes, dependency bumps, and feature work are false.
2. "is_undecidable": true if the provided code alone is insufficient to judge
   security relevance (pure tests, dependency upgrades, semantics-free
   refactors, or runtime/configuration context required).

Output ONLY a JSON object:
{{"is_security_fix": true|false, "is_undecidable": true|false,
  "confidence": <0.0-1.0>, "reasoning": "<=2 sentences>"}}"""


def _build_messages(rec):
    """构造单样本标注消息(字段截断防超长, 与导出时的字段一致)。"""
    user = _USER_TMPL.format(
        cve_id=rec.get("cve_id") or "?",
        cwes=", ".join(rec.get("cwes") or ["?"]),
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


def _annotate_one(llm, rec, model):
    """标注单条: 优先小 max_tokens, 解析失败自动大窗口重调(对齐 RCA 规约)。

    返回:
        dict: {is_security_fix, is_undecidable, confidence, reasoning} 或 None。
    """
    msgs = _build_messages(rec)
    out = llm._chat(msgs, temperature=0.0, max_tokens=1024, model=model,
                    cache_salt="gold_prelabel")  # 独立盐: 与流水线投票缓存隔离
    obj = llm._extract_json(out) if out else None
    if not obj:  # 解析失败(截断/畸形) → 大窗口重调一次
        out = llm._chat(msgs, temperature=0.0, max_tokens=4096, model=model,
                        cache_salt="gold_prelabel_retry")
        obj = llm._extract_json(out) if out else None
    if not obj:
        return None
    sec = obj.get("is_security_fix")
    und = obj.get("is_undecidable")
    if not isinstance(sec, bool) or not isinstance(und, bool):
        return None  # 字段类型不符 → 视为失败(不猜)
    try:
        conf = float(obj.get("confidence", 0.0))
    except (TypeError, ValueError):
        conf = 0.0
    return {"is_security_fix": sec, "is_undecidable": und,
            "confidence": conf, "reasoning": str(obj.get("reasoning", ""))[:500]}


def run_prelabel(gold_path, out_path=None, model="deepseek-reasoner",
                 workers=4):
    """预标注主流程: 读 gold_task → 并行标注 → 写 prelabeled 文件。

    返回:
        dict: 统计 {n_total, n_ok, n_failed, n_low_conf}。
    """
    with open(gold_path, "r", encoding="utf-8") as f:
        recs = [json.loads(ln) for ln in f if ln.strip()]
    llm = lf.MonoLLMFilter(load_config())
    if llm.mock:  # 无 key 直接拒绝(预标注必须真实模型)
        raise RuntimeError("未配置 LLM api key, 无法预标注")
    ok, err = llm.ping()  # 启动健康检查(key 失效大声告警)
    if not ok:
        raise RuntimeError(f"LLM API 不可达: {err}")
    log.info("prelabel start: %d rows, model=%s, workers=%d",
             len(recs), model, workers)
    results = [None] * len(recs)  # 按索引回填(保序)
    lock = threading.Lock()
    n_done = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_annotate_one, llm, r, model): i
                for i, r in enumerate(recs)}
        for fut in as_completed(futs):
            i = futs[fut]
            try:
                results[i] = fut.result()
            except Exception as e:  # 单条失败不中断
                log.warning("prelabel row %d crashed: %r", i, e)
            with lock:
                n_done += 1
                if n_done % 20 == 0 or n_done == len(recs):
                    log.info("prelabel: %d/%d", n_done, len(recs))
    n_ok = n_failed = n_low = 0
    out = out_path or gold_path.replace(".jsonl", "_prelabeled.jsonl")
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        for rec, res in zip(recs, results):
            rec = dict(rec)  # 不污染原始记录
            if res is None:  # 标注失败: 保持 null, 人工必须处理
                n_failed += 1
                rec["prelabel_model"] = model
                rec["prelabel_error"] = True
            else:
                n_ok += 1
                rec["is_security_fix"] = res["is_security_fix"]
                rec["is_undecidable"] = res["is_undecidable"]
                rec["prelabel_model"] = model
                rec["prelabel_confidence"] = res["confidence"]
                rec["prelabel_reasoning"] = res["reasoning"]
                if res["confidence"] < 0.7:  # 低置信 → 重点复核
                    n_low += 1
                    rec["review_priority"] = "high"
            rec["needs_human_review"] = True  # 必经人工复核(学术合规)
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    os.replace(tmp, out)  # 原子写
    stats = {"n_total": len(recs), "n_ok": n_ok, "n_failed": n_failed,
             "n_low_confidence": n_low}
    log.info("prelabel done: %s -> %s", stats, out)
    ur = llm.usage_report()
    log.info("llm usage: api=%d cache=%d tokens=%d",
             ur["llm_calls"], ur["cache_hits"], ur["total_tokens"])
    return stats


def main():
    """命令行入口。"""
    ap = argparse.ArgumentParser(description="金标准 LLM 辅助预标注(需人工复核)")
    ap.add_argument("--gold", default="output/gold_task.jsonl",
                    help="待标注 JSONL(导出的人工标注任务)")
    ap.add_argument("--out", default=None,
                    help="输出路径(默认 <gold>_prelabeled.jsonl)")
    ap.add_argument("--model", default="deepseek-reasoner",
                    help="标注模型(默认 deepseek-reasoner, 与流水线 deepseek-chat "
                         "不同源, 降低循环论证风险)")
    ap.add_argument("--workers", type=int, default=4, help="并行度")
    args = ap.parse_args()
    setup_logging(load_config())
    stats = run_prelabel(args.gold, args.out, args.model, args.workers)
    print(json.dumps(stats, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
