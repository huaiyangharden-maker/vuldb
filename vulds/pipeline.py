"""端到端编排模块: 串联 NVD 抽取 -> GitHub 抓取 -> 去噪 -> 函数切分 ->
时间校验 -> (可选) LLM 过滤 -> 去重分层切分 -> 美观 JSON 输出。

v2 工业化升级(并行效率/正确率/数据质量三线并进):
- 两阶段并行(不改变结果, 只省墙钟时间; ex.map 保序 → 样本顺序与串行一致):
    阶段1: 并行抓取+处理 CVE(网络 I/O 型; GitHubClient 已线程安全:
           线程本地 session + 预约式全局节流 + 原子缓存写);
    阶段2: 并行 LLM 过滤(API 调用型; classify_patch 内部还有投票级并行,
           requests.post 无状态线程安全, CPG 构建有锁)。
- 传播样本(彻底解决"漏洞函数不在 diff 里"): weak_label v2 跨过程传播
  (callee_trust/caller_taint) 产出的函数也组装为独立样本,
  带 propagation 溯源元数据, LLM 过滤时注入传播上下文防系统性误判。
- raw 外置: before_raw 全文移出样本, 落盘 output/raw/(内容寻址),
  样本只存相对引用 —— 最终 JSON 体积降一个数量级, 全文仍可复现审计。
- DQ 报告(data_quality): 标签来源分层(strong/anchor/propagated/none)/
  行级覆盖率/LLM 过滤证据(一致性/行号定位率)/审计完整性, 全部可量化。

用法:
    # 冒烟测试(5 条 CVE, 不跑 LLM)
    python -m vulds.pipeline --smoke --no-llm
    # 全量(需 config.json 填好 key)
    python -m vulds.pipeline
    # 指定并行度
    python -m vulds.pipeline --workers 8
"""
import argparse  # 标准库: 命令行参数
import hashlib  # 标准库: raw 外置的内容寻址哈希
import json  # 标准库: 输出 JSON
import os  # 标准库: 路径/原子替换
import time  # 标准库: 高峰暂停 sleep
from concurrent.futures import ThreadPoolExecutor, as_completed  # 标准库: 两阶段并行
from datetime import datetime, timezone  # 标准库: 生成时间戳
from pathlib import Path  # 标准库: 路径

from .config import get_nvd_file_paths, load_config, validate_config  # 配置
from .log import get_logger, setup_logging  # 统一日志
from . import nvd_extract  # NVD 抽取
from . import github_fetch as gh  # GitHub 抓取
from . import diff_denoise as dd  # 去噪
from . import function_extract as fe  # 函数切分
from . import time_check as tc  # 时间校验
from . import split as sp  # 切分
from . import llm_filter as lf  # LLM 过滤

# 模块级 logger: _process_one_cve 等模块级函数需要访问(此前缺失导致这些
# 函数里的 log.debug 抛 NameError, 被 except 吞掉, 所有 skip 样本被误计为
# n_cves_errors —— smoke100 v3 实测 31 个 error 正是 2+1+2+26 全部拒绝之和)。
# setup_logging 幂等, 此处在 import 时取同名 logger, run_pipeline 里 setup 后
# 同一个 logger 对象会挂上 handler, 正常输出。
log = get_logger()

# raw 外置时的语言后缀(便于直接用编辑器打开)
_RAW_EXT = {"python": ".py", "c": ".c", "cpp": ".cpp", "java": ".java",
            "javascript": ".js", "go": ".go", "rust": ".rs", "csharp": ".cs",
            "php": ".php", "ruby": ".rb"}


def _label_provenance(vuln):
    """判定样本行级标签的证据来源(置信度分层, 供下游加权与论文消融)。

    strong     : 删除行(确定漏洞行, 传统方法已覆盖)
    anchor     : 锚点弱标签(source/sink 行, 启发式产出)
    propagated : 跨过程传播行(一跳限定, 中置信)
    none       : 无任何行级标签(仅函数级)
    """
    if vuln.get("vulnerable_lines"):  # 有删除行 → 强标签
        return "strong"
    if (vuln.get("weak_labels") or {}).get("weak_label_lines"):  # 锚点弱标签
        return "anchor"
    return "none"  # 无行级标签


def _build_sample(rec, meta, file_rec, vuln, fixed, cleaned_code_lines,
                  before_raw=None, n_changed_functions=0):
    """把一条漏洞函数组装成输出样本(函数级+行级)。

    参数:
        rec: NVD CVE 记录(cwe/cvss/description/published/commit_sha/...)。
        meta: GitHub commit 元数据(date/message/author)。
        file_rec: 该文件在 fetch 结果中的项(含 new_name/lang)。
        vuln: before 漏洞函数(vulnerable_funcs 之一, 含 S1 新字段)。
        fixed: 对应 after 修复函数(fixed_funcs 之一, 含 S2 match_type)。
        cleaned_code_lines: 该文件去噪后的代码改动行串(供 LLM 用)。
        before_raw: 修复前全文(供 S3 Joern CPG 过程间上下文; None 表示未取到)。
        n_changed_functions: 该 commit 改动的不同函数总数(A4 multi_func 判定用)。
    返回:
        dict: 单样本。
    """
    return {
        "cve_id": rec["cve_id"],  # CVE 编号
        "cwe": rec["cwes"],  # CWE 列表
        "primary_cwe": rec["cwes"][0] if rec["cwes"] else None,  # 主 CWE
        "cvss": rec["cvss"],  # CVSS 摘要
        "description": rec["description"],  # 英文描述
        "language": file_rec.get("lang"),  # 编程语言
        "repository": f"{rec['repo_owner']}/{rec['repo_name']}",  # 仓库
        "commit_sha": rec["commit_sha"],  # commit SHA
        "commit_url": rec["patch_url"],  # GitHub commit 链接
        "commit_date": meta.get("date"),  # commit 提交时间
        "cve_published": rec["published"],  # CVE 公布时间
        "commit_message": meta.get("message", ""),  # commit message
        "file": file_rec.get("new_name"),  # 文件路径
        "function": {  # 函数级
            "name": vuln["name"],  # 函数名
            "signature": vuln.get("signature"),  # 签名
            "before": {  # 有漏洞版本
                "body": vuln["body"],  # 函数体全文
                "start_line": vuln["start_line"],
                "end_line": vuln["end_line"],
            },
            "after": {  # 修复后版本
                "body": fixed.get("body"),
                "start_line": fixed.get("start_line"),
                "end_line": fixed.get("end_line"),
                "match_type": fixed.get("match_type"),  # S2: 匹配方式(name_pos/signature/unmatched)
            },
        },
        "vulnerable_lines": vuln.get("vulnerable_lines", []),  # 行级: 漏洞行(S1: 仅删除行)
        "removed_lines": vuln.get("removed_lines", []),  # 行级: 被删行(最强信号, 与 vulnerable 同义)
        "context_lines": vuln.get("context_lines", []),  # S1: 上下文行(未改动, 非漏洞, 供定位)
        "weak_signal": vuln.get("weak_signal", False),  # S1: 纯新增补丁(无删除行)标记
        "weak_labels": vuln.get("weak_labels"),  # 创新点1: 锚点弱标签(source/sink 行+明细)
        "label_provenance": _label_provenance(vuln),  # v2: 标签证据分层(strong/anchor/none)
        "cleaned_code_lines": cleaned_code_lines,  # 去噪后代码改动(供 LLM/复现)
        "before_raw": before_raw,  # S3: 修复前全文(供 Joern CPG 过程间上下文; 外置前)
        "n_changed_functions": n_changed_functions,  # A4: commit 改动函数总数
        "multi_func": n_changed_functions > 1,  # A4: 多函数改动标记(噪声风险高)
        "cwes": rec["cwes"],  # 兼容字段
        "lang": file_rec.get("lang"),  # 兼容字段(切分用)
        "func_before": vuln["body"],  # 兼容字段(去重哈希用)
    }


def _build_propagated_sample(rec, meta, file_rec, pf, cleaned_code_lines,
                             before_raw=None, n_changed_functions=0):
    """把一个跨过程传播函数组装成"传播样本"(漏洞函数不在 diff 里 —— 创新点1 v2)。

    与普通样本的区别:
        - function.after = None: 该函数未被补丁修改(没有修复版本);
        - vulnerable_lines = 传播弱标签行(callee_trust/caller_taint 产出);
        - propagation 元数据: 溯源(种类/形参/被检查变量/来源函数), 论文可审计;
        - label_provenance = "propagated"(置信度分层, 供下游加权/消融);
        - LLM 过滤时 RCA prompt 会注入传播上下文(防"函数不在补丁里"系统性误判)。

    参数:
        pf: propagated_funcs 之一(function_extract v2 产出)。
        其余参数同 _build_sample。
    """
    return {
        "cve_id": rec["cve_id"],  # CVE 编号
        "cwe": rec["cwes"],
        "primary_cwe": rec["cwes"][0] if rec["cwes"] else None,
        "cvss": rec["cvss"],
        "description": rec["description"],
        "language": file_rec.get("lang"),
        "repository": f"{rec['repo_owner']}/{rec['repo_name']}",
        "commit_sha": rec["commit_sha"],
        "commit_url": rec["patch_url"],
        "commit_date": meta.get("date"),
        "cve_published": rec["published"],
        "commit_message": meta.get("message", ""),
        "file": file_rec.get("new_name"),
        "function": {
            "name": pf["name"],
            "signature": pf.get("signature"),
            "before": {
                "body": pf.get("body") or "",
                "start_line": pf.get("start_line"),
                "end_line": pf.get("end_line"),
            },
            "after": None,  # 未被补丁修改, 无修复版本(与传统样本的本质区别)
        },
        "vulnerable_lines": pf.get("vulnerable_lines", []),  # 传播弱标签行
        "removed_lines": [],  # 传播函数无删除行(不在 diff 里)
        "context_lines": [],
        "weak_signal": True,  # 本质仍是弱信号(无删除行)
        "weak_labels": None,  # 锚点弱标签挂在来源样本上, 这里只有传播行
        "propagation": pf.get("propagation"),  # v2: 传播溯源(kind/param/via_var/from_func)
        "label_provenance": "propagated",  # 标签证据分层(中置信, 可单独过滤/消融)
        "cleaned_code_lines": cleaned_code_lines,
        "before_raw": before_raw,
        "n_changed_functions": n_changed_functions,
        "multi_func": n_changed_functions > 1,
        "cwes": rec["cwes"],
        "lang": file_rec.get("lang"),
        "func_before": pf.get("body") or "",  # 去重哈希用(传播函数体)
    }


def _stage1_cache_path(rec, cfg):
    """stage1 结果缓存路径: 按 (cve_id, commit_sha) + 传播参数内容寻址.

    传播参数(hop_confidence_decay / max_propagation_hops)进入缓存键 ——
    敏感性实验换参数重跑时不会误命中旧传播结果。
    """
    key = (f"{rec.get('cve_id', '?')}|{rec.get('commit_sha', '?')}"
           f"|d{cfg.get('hop_confidence_decay', 0.6)}"
           f"|h{cfg.get('max_propagation_hops', 2)}")
    h = hashlib.sha1(key.encode("utf-8")).hexdigest()
    cache_dir = Path(cfg.get("cache_dir", str(Path(__file__).parent.parent / "output" / "_cache")))
    return cache_dir / "stage1" / f"{h}.json"


def _process_one_cve(rec, client, cfg):
    """单 CVE 全流程(带 stage1 结果缓存).

    缓存命中直接返回, 跳过函数提取/弱标签等 CPU 密集计算;
    异常结果(n_cves_errors)不缓存, 避免临时错误被固化.
    """
    cache_path = _stage1_cache_path(rec, cfg)
    # 读缓存
    if cache_path.exists():
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            return cached["samples"], cached["delta"]
        except Exception:
            pass  # 缓存损坏, 重新计算

    samples, delta, is_error = _do_process_one_cve(rec, client, cfg)

    # 写缓存(异常结果不缓存)
    if not is_error:
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            cache_path.write_text(
                json.dumps({"samples": samples, "delta": delta}, ensure_ascii=False),
                encoding="utf-8")
        except Exception:
            pass  # 缓存写失败不影响主流程

    return samples, delta


def _do_process_one_cve(rec, client, cfg):
    """单 CVE 全流程(抓取→时间校验→去噪→函数切分→样本组装), 线程安全可并行。

    工业化要点:
        - 任何异常都不抛出(单 CVE 失败只计入统计, 不中断整体);
        - 无共享可变状态(GitHubClient 线程安全, 其余局部变量);
        - 返回各阶段计数增量, 由主线程合并(免锁统计)。

    参数:
        rec: NVD CVE 记录。
        client: GitHubClient(线程安全)。
        cfg: 配置。
    返回:
        (samples, delta, is_error): 样本列表 + 计数增量 + 是否异常(异常不缓存)。
    """
    delta = {"n_cves_no_patch_meta": 0, "n_cves_time_rejected": 0,
             "n_cves_time_travel_blocked": 0, "n_cves_denoise_rejected": 0,
             "n_cves_pure_test": 0, "n_cves_too_large": 0,
             "n_cves_no_function": 0, "n_cves_errors": 0}
    try:
        # 1. 抓取 commit 全量(meta+diff+before/after)
        data = gh.fetch_commit_full(rec["repo_owner"], rec["repo_name"],
                                    rec["commit_sha"], client,
                                    code_filter=lambda n: True)
        if not data:  # 抓取失败(私有/已删)
            delta["n_cves_no_patch_meta"] = 1
            log.debug("cve %s: skip (no_patch_meta: fetch failed/private/deleted)",
                      rec["cve_id"])
            return [], delta, False
        meta = data["meta"]  # commit 元数据
        files = data["files"]  # 变更文件
        # 2. 时间校验(含 time_travel 拦截: commit 晚于 CVE 公布 → 丢弃)
        tchk = tc.check_time(meta.get("date"), rec.get("published"), cfg)
        if not tchk["admissible"]:
            delta["n_cves_time_rejected"] = 1
            if tchk.get("reason") == "time_travel_blocked":
                delta["n_cves_time_travel_blocked"] = 1
            log.debug("cve %s: skip (time_rejected: %s, commit=%s)",
                      rec["cve_id"], tchk.get("reason"), meta.get("date"))
            return [], delta, False
        # 3. 测试文件剔除(纯测试 commit 拒绝; 混合 commit 只留生产代码)
        #    实测 CVE-2023-22451 全部改动在 tests/ 下: 早拒省 21 次 LLM 调用
        files, _n_test = dd.separate_test_files(files)
        if not files:  # 全为测试文件 → 不构成漏洞修复样本
            delta["n_cves_pure_test"] = 1
            log.debug("cve %s: skip (pure_test)", rec["cve_id"])
            return [], delta, False
        # 4. 去噪分类
        cls = dd.classify_commit_files(files)
        adm = dd.decide_admissibility(cls, cfg)
        if not adm["admissible"]:
            delta["n_cves_denoise_rejected"] = 1
            log.debug("cve %s: skip (denoise_rejected: %s)",
                      rec["cve_id"], adm.get("reason"))
            return [], delta, False
        # 5. 函数级/行级提取(v3: 含 BFS 多跳传播函数, 深度可配 max_propagation_hops)
        _max_hops = int(cfg.get("max_propagation_hops", 2))
        # v3.1: 每跳置信度衰减系数(敏感性实验可配; 默认 0.6 与旧行为一致)
        _hop_decay = float(cfg.get("hop_confidence_decay", 0.6))
        # 方案B(传播敏感性): 置信度阈值过滤——confidence < 阈值的传播样本不进训练集。
        # 默认 0.0 = 不过滤(与旧行为一致); decay 越小 → 高 hop 样本越易被滤, 效应可测。
        _prop_conf_thr = float(cfg.get("propagated_conf_threshold", 0.0))
        # 消融开关(默认全开, 与主线行为一致; 置 False/"v1" 即对应 A1-1/A1-2/A1-3)
        _cross_file = bool(cfg.get("weak_label_cross_file", True))  # A1-1
        _mixed_anchor = bool(cfg.get("weak_label_anchor_on_mixed", True))  # A1-2
        _arg_select = str(cfg.get("weak_label_arg_select", "v2"))  # A1-3
        results, total_fn, _n_prop = fe.extract_commit_functions(
            files, max_hops=_max_hops, cross_file=_cross_file,
            allow_mixed_anchor=_mixed_anchor, arg_select=_arg_select,
            hop_decay=_hop_decay)
        if total_fn == 0:  # 改动未落在任何函数(如纯头文件/宏)
            delta["n_cves_no_function"] = 1
            log.debug("cve %s: skip (no_function: 0 functions from %s)",
                      rec["cve_id"],
                      ",".join(f.get("new_name", "?") for f in files)[:200])
            return [], delta, False
        # 6. 大 commit 过滤
        if dd.is_too_large_commit(total_fn, cfg):
            delta["n_cves_too_large"] = 1
            log.debug("cve %s: skip (too_large: %d funcs)", rec["cve_id"], total_fn)
            return [], delta, False
        # 7. 组装样本(每漏洞函数一条 + 传播函数各一条)
        code_lines_by_file = {}  # 文件名 -> 去噪代码行串
        for pf in cls["per_file"]:
            lines_text = "\n".join(f"{l['kind']} {l['content']}" for l in pf.get("code_lines", []))
            code_lines_by_file[pf["name"]] = lines_text
        before_raw_by_file = {f.get("new_name"): f.get("before_raw")  # 文件名 -> before 全文
                              for f in files if f.get("new_name")}
        before_lang_by_file = {f.get("new_name"): f.get("lang")  # 文件名 -> 语言
                               for f in files if f.get("new_name")}
        samples = []
        for r in results:  # 遍历每文件结果
            file_rec = {"new_name": r["file"], "lang": r["lang"]}
            cleaned = code_lines_by_file.get(r["file"], "")
            before_raw = before_raw_by_file.get(r["file"])
            for vuln, fixed in zip(r["vulnerable_funcs"], r["fixed_funcs"]):
                samples.append(_build_sample(  # 普通样本
                    rec, meta, file_rec, vuln, fixed, cleaned,
                    before_raw=before_raw, n_changed_functions=total_fn))
            for pf in r.get("propagated_funcs") or []:  # v2: 传播样本
                if not pf.get("body"):  # 无函数体无法成样本
                    continue
                # v3.1 方案B: 置信度阈值过滤(传播敏感性实验用)。
                # confidence = hop_decay^hop, 由 weak_label propagate_multihop 写入
                # (顶层 pf["hop"]/pf["propagation"]["confidence"] 双份冗余)。
                if _prop_conf_thr > 0:
                    _pf_conf = (pf.get("propagation") or {}).get("confidence")
                    if _pf_conf is None or float(_pf_conf) < _prop_conf_thr:
                        continue  # 低置信传播样本不进训练集(效应可测)
                # v2.1: 跨文件传播样本 → file/before_raw 切换到目标函数所在文件
                pf_file = pf.get("file")  # 目标文件(同文件传播为 None)
                if pf_file:  # 跨文件: 用目标文件的元数据与全文
                    pf_file_rec = {"new_name": pf_file,
                                   "lang": before_lang_by_file.get(pf_file, r["lang"])}
                    pf_raw = before_raw_by_file.get(pf_file)
                else:  # 同文件
                    pf_file_rec, pf_raw = file_rec, before_raw
                samples.append(_build_propagated_sample(
                    rec, meta, pf_file_rec, pf, cleaned,
                    before_raw=pf_raw, n_changed_functions=total_fn))
        return samples, delta, False
    except Exception as e:  # 工业化: 单 CVE 任何异常不中断整体
        delta["n_cves_errors"] = 1
        delta["last_error"] = f"{rec.get('cve_id', '?')}: {type(e).__name__}: {e}"
        return [], delta, True


def _externalize_raw(samples, out_dir):
    """把 before_raw 全文移出样本, 落盘 output/raw/(内容寻址), 样本只存相对引用。

    动机: before_raw 是整文件全文(常为函数体的几十倍大), 内嵌让最终 JSON
    膨胀一个数量级; 外置后样本体积可控, 全文仍可按引用复现/审计。
    写入用临时文件 + os.replace(原子), 内容寻址(sha1)天然跨样本去重。
    时序: 必须在 LLM 过滤之后调用(LLM 的 ContextAgent 需要 before_raw)。

    返回:
        dict: {n_raw_files, total_raw_bytes, n_referenced}(供 DQ 报告)。
    """
    raw_dir = Path(out_dir) / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)  # 确保目录
    n_files = 0  # 本次新写文件数
    total_bytes = 0  # 去重后总字节
    seen = {}  # sha1 -> 相对引用(本批去重)
    for s in samples:
        raw = s.get("before_raw")
        if not raw:  # 无全文(未取到)
            continue
        h = hashlib.sha1(raw.encode("utf-8")).hexdigest()  # 内容寻址键
        rel = seen.get(h)
        if rel is None:  # 本批首次出现该全文
            ext = _RAW_EXT.get(s.get("lang"), ".txt")  # 语言后缀
            rel = f"raw/{h}{ext}"  # 相对引用(正斜杠跨平台)
            p = Path(out_dir) / rel
            if not p.exists():  # 历史批次已写过则不重写
                tmp = p.parent / (p.name + ".tmp")  # 临时文件
                tmp.write_text(raw, encoding="utf-8")
                os.replace(tmp, p)  # 原子替换
                n_files += 1
            total_bytes += len(raw.encode("utf-8"))
            seen[h] = rel
        s["before_raw_ref"] = rel  # 样本存相对引用
        s["before_raw"] = None  # 移出样本(LLM 已结束, 不再需要内嵌)
    return {"n_raw_files": n_files, "total_raw_bytes": total_bytes,
            "n_referenced": len(seen)}


def _weak_signal_stats(samples, splits):
    """创新点1: 弱信号(纯新增补丁)规模统计 —— 论文 Table 1 数据源。

    量化:
        1. 总体占比: weak_signal 样本 / 全部样本(问题规模)
        2. 按 CWE/语言分组占比(证明 missing-check 集中在 CWE-862/863/20 等)
        3. 弱标签覆盖率: 弱信号样本中锚点弱标签或传播行成功的比例(方法有效性)
        4. v2: 传播样本数与占比(跨过程覆盖规模, "不在 diff 里"问题的量化)
    """
    n_total = len(samples)
    n_weak = sum(1 for s in samples if s.get("weak_signal"))
    # 弱信号样本中成功生成行级标签(锚点弱标签 或 传播行)的比例
    n_weak_labeled = sum(1 for s in samples
                         if s.get("weak_signal")
                         and ((s.get("weak_labels") or {}).get("weak_label_lines")
                              or s.get("vulnerable_lines")))
    n_prop = sum(1 for s in samples if s.get("propagation"))  # v2: 传播样本数
    by_cwe = {}  # cwe -> {total, weak, weak_ratio}
    for s in samples:
        cwe = (s.get("cwes") or ["Unknown"])[0]
        g = by_cwe.setdefault(cwe, {"total": 0, "weak": 0})
        g["total"] += 1
        if s.get("weak_signal"):
            g["weak"] += 1
    for cwe, g in by_cwe.items():
        g["weak_ratio"] = round(g["weak"] / g["total"], 4) if g["total"] else 0.0
    by_lang = {}  # lang -> {total, weak, weak_ratio}
    for s in samples:
        lang = s.get("lang") or "unknown"
        g = by_lang.setdefault(lang, {"total": 0, "weak": 0})
        g["total"] += 1
        if s.get("weak_signal"):
            g["weak"] += 1
    for lang, g in by_lang.items():
        g["weak_ratio"] = round(g["weak"] / g["total"], 4) if g["total"] else 0.0
    per_split = {}  # split -> {total, weak, weak_labeled, propagated}
    for name in ("train", "val", "test"):
        ss = splits.get(name) or []
        per_split[name] = {
            "total": len(ss),
            "weak": sum(1 for s in ss if s.get("weak_signal")),
            "weak_labeled": sum(1 for s in ss
                                if s.get("weak_signal")
                                and ((s.get("weak_labels") or {}).get("weak_label_lines")
                                     or s.get("vulnerable_lines"))),
            "propagated": sum(1 for s in ss if s.get("propagation")),  # v2
        }
    return {
        "n_total": n_total,
        "n_weak_signal": n_weak,
        "weak_ratio": round(n_weak / n_total, 4) if n_total else 0.0,
        "n_weak_labeled": n_weak_labeled,
        "weak_label_coverage": round(n_weak_labeled / n_weak, 4) if n_weak else 0.0,
        "n_propagated": n_prop,  # v2: 传播样本数
        "propagated_ratio": round(n_prop / n_total, 4) if n_total else 0.0,  # v2
        "by_cwe": by_cwe,
        "by_lang": by_lang,
        "per_split": per_split,
    }


def _data_quality_report(samples, stats, llm_enabled, raw_info=None):
    """工业化数据质量(DQ)报告: 每个维度可量化、可追踪、可写论文。

    维度:
        1. label_provenance 分布(strong/anchor/propagated/none) —— 证据分层
        2. line_label_coverage —— 有行级标签的样本占比(核心质量指标)
        3. llm —— 判定/拒绝/故障/一致性(s1_vs_s3)/RCA 行号定位率/Jaccard
        4. audit —— 溯源字段(cve_id+commit_sha+file+func name)齐全率
    注: 一致性统计只覆盖"真实过滤且存活"的样本(被拒绝样本不在 samples 中,
        拒绝原因细分见 pipeline_stats.n_llm_rejected_*)。
    """
    n = len(samples)
    prov = {"strong": 0, "anchor": 0, "propagated": 0, "none": 0}
    for s in samples:
        prov[s.get("label_provenance") or "none"] += 1
    n_labeled = prov["strong"] + prov["anchor"] + prov["propagated"]
    # LLM 一致性统计(仅真实过滤过的样本)
    jaccards = []
    n_agree = n_judged = 0
    n_rca_lines = 0
    for s in samples:
        d = s.get("llm") or {}
        c = d.get("consistency")
        if c and not d.get("llm_error"):  # 真实判定过(非故障放行)
            n_judged += 1
            if c.get("s1_s3_agree"):
                n_agree += 1
            if c.get("rca_lines_given"):
                n_rca_lines += 1
            if c.get("rca_weak_jaccard") is not None:
                jaccards.append(c["rca_weak_jaccard"])
    n_auditable = sum(  # 溯源字段齐全
        1 for s in samples
        if s.get("cve_id") and s.get("commit_sha") and s.get("file")
        and (s.get("function") or {}).get("name"))
    dq = {
        "n_samples": n,
        "label_provenance": prov,  # 证据分层分布
        "line_label_coverage": round(n_labeled / n, 4) if n else 0.0,
        "llm": {
            "enabled": llm_enabled,
            "n_judged": n_judged,  # 真实判定数(存活样本中)
            "n_rejected": stats.get("n_llm_rejected", 0),
            "n_rejected_label": stats.get("n_llm_rejected_label", 0),
            "n_rejected_undecidable": stats.get("n_llm_rejected_undecidable", 0),
            "n_rejected_lowconf": stats.get("n_llm_rejected_lowconf", 0),
            "n_errors": stats.get("n_llm_errors", 0),
            "n_unfiltered": sum(1 for s in samples
                                if (s.get("llm") or {}).get("llm_unfiltered")),
            "s1_s3_agreement_rate": round(n_agree / n_judged, 4) if n_judged else None,
            "rca_line_localization_rate": round(n_rca_lines / n_judged, 4) if n_judged else None,
            "rca_weak_jaccard_mean": round(sum(jaccards) / len(jaccards), 4) if jaccards else None,
        },
        "audit": {
            "n_auditable": n_auditable,
            "auditability_rate": round(n_auditable / n, 4) if n else 0.0,
        },
    }
    if raw_info:  # raw 外置统计(体积优化证据)
        dq["raw_externalization"] = raw_info
    return dq


def _merge_stats(stats, delta):
    """把单 CVE 的计数增量合并进全局统计(免锁: 主线程串行合并)。"""
    for k, v in delta.items():
        if isinstance(v, int) and k in stats:
            stats[k] += v
    if delta.get("last_error"):  # 最近一次错误(诊断用, 不累加)
        stats["last_error"] = delta["last_error"]


def _is_offpeak(now=None):
    """判断当前北京时间是否空闲时段(与 deepseek 峰谷定价一致)。

    空闲: 周末全天 / 工作日 12:00-14:00 / 工作日 18:00-次日 9:00
    高峰: 工作日 9:00-12:00, 14:00-18:00
    """
    now = now or datetime.now()
    if now.weekday() >= 5:  # 周六周日全天空闲
        return True
    h = now.hour
    if h < 9 or h >= 18:
        return True
    if 12 <= h < 14:
        return True
    return False


def _next_offpeak_time(now=None):
    """计算下一个空闲时段开始时间."""
    now = now or datetime.now()
    if now.weekday() >= 5:
        return now
    h = now.hour
    if h < 9 or (12 <= h < 14) or h >= 18:
        return now
    if 9 <= h < 12:
        return now.replace(hour=12, minute=0, second=0, microsecond=0)
    # 14 <= h < 18
    return now.replace(hour=18, minute=0, second=0, microsecond=0)


def _wait_if_peak(log, batch_label=""):
    """高峰时段暂停到下一个空闲时段. 返回是否等待过."""
    if _is_offpeak():
        return False
    nxt = _next_offpeak_time()
    wait_sec = max(1, int((nxt - datetime.now()).total_seconds()))
    log.warning("peak-hours pause%s: sleeping %dh%dm until %s",
                f" [{batch_label}]" if batch_label else "",
                wait_sec // 3600, (wait_sec % 3600) // 60,
                nxt.strftime("%Y-%m-%d %H:%M"))
    # 分段 sleep, 每 5 分钟醒一次检查(避免系统休眠后漂移)
    while wait_sec > 0:
        chunk = min(wait_sec, 300)
        time.sleep(chunk)
        wait_sec -= chunk
        if _is_offpeak():
            break
    log.info("peak-hours pause over, resuming.")
    return True


def run_pipeline(cfg, smoke=False, enable_llm=None, max_cves=None, out_path=None,
                 stage="all", stage2_year_min=None,
                 stage2_year_max=None):
    """执行端到端流水线(两阶段并行), 返回最终数据集 dict。

    参数:
        cfg: 配置字典。
        smoke: 冒烟模式(限定条数)。
        enable_llm: 是否启用 LLM 阶段; None 则读 cfg。
        max_cves: 最多处理多少 CVE; None 读 cfg 或全量。
        out_path: 输出 JSON 路径; None 读 cfg.output_dir。
        stage: 执行阶段.
            'all'   : stage1 + stage1.5 去重 → 落盘 → stage2 → 输出(默认).
            'stage1': 只跑 stage1 + 去重, 全量结果落盘后退出(供后续 stage2 加载).
            'stage2': 跳过 stage1, 从磁盘加载 stage1 结果, 跑 stage2 + 输出.
            'stage2-cache': stage1 全量未落盘时, 从 per-CVE 缓存加载目标年份
                      (stage2_year_min/max)样本跑 stage2; 输出隔离到独立子目录,
                      LLM 判定缓存共享(后续全量 stage2 自动命中).
        stage2_year_min / stage2_year_max: stage2 仅处理 CVE 公布年份在此区间的样本
            (闭区间). None 表示不限制. 例: (2019, 2025) 只跑 2019-2025 年.
    返回:
        dict: 最终数据集(stage1 模式返回 None).
    """
    nvd_paths = get_nvd_file_paths(cfg)  # NVD 文件列表
    log = setup_logging(cfg)  # v3: 统一日志(控制台 + output/logs/ 按天滚动, 幂等)
    # ---------- 启动前配置校验(fail-fast: 数学上不可能的配置拒绝启动) ----------
    vres = validate_config(cfg)
    if vres["errors"]:  # 致命: 比例和≠1 / 阈值越界 / 参数下界 / NVD 缺失
        raise ValueError(
            "[VulDS] 配置校验失败, 拒绝启动:\n  - " + "\n  - ".join(vres["errors"]))
    for w in vres["warnings"]:  # 可疑: 打告警, 由人决定是否处理
        log.warning("config: %s", w)
    # ---------- 开机自检: tree-sitter 硬依赖校验(fail-fast, 不静默降级) ----------
    ts_check = fe.verify_tree_sitter_requirements()  # 核心包+全部语言包
    if not ts_check["ok"]:  # 依赖缺失 → 立即终止, 提示安装命令
        raise RuntimeError(
            f"[VulDS] 依赖自检失败, 拒绝启动: {ts_check['message']}\n"
            f"安装命令: {ts_check['install_cmd']}\n"
            f"(tree-sitter 为硬依赖: 缺失时切分质量不可保证, 历史上曾因静默降级"
            f"导致行级标签整体失效, 现一律 fail-fast)")
    log.info("%s", ts_check["message"])  # 自检通过, 记录可用语言
    limit = max_cves or (cfg.get("smoke_max_cves", 5) if smoke else None)  # 条数上限
    use_llm = cfg.get("enable_llm_stage", True) if enable_llm is None else enable_llm
    if stage == "stage1":  # stage1-only 不需要 LLM, 跳过初始化与健康检查
        use_llm = False
    out_dir = out_path or cfg.get("output_dir", "d:/my_datavul/output")  # 提前: stage2-only 加载要用
    if stage == "stage2-cache":  # 增量提前跑: 输出隔离到子目录, 不覆盖全量数据集
        suffix = f"{stage2_year_min or 'min'}_{stage2_year_max or 'max'}"
        out_dir = os.path.join(out_dir, f"stage2_cache_{suffix}")
        os.makedirs(out_dir, exist_ok=True)
        log.info("stage2-from-cache: outputs isolated to %s (LLM cache shared)", out_dir)
    n_fetch_workers = max(1, int(cfg.get("parallel_fetch_workers", 4)))  # 阶段1并行度
    n_llm_workers = max(1, int(cfg.get("parallel_llm_workers", 4)))  # 阶段2并行度
    client = gh.GitHubClient(  # GitHub 客户端(线程安全)
        token=cfg.get("github_token"), cache_dir=cfg.get("cache_dir"),
        delay=cfg.get("github_request_delay", 0.5),
        max_retries=cfg.get("github_max_retries", 3))
    llm = lf.MonoLLMFilter(cfg) if use_llm else None  # LLM 过滤器(可选)
    if llm is not None and not llm.mock:  # 真实模式先做健康检查
        ok, err = llm.ping()  # 验证 API 可达与 key 有效
        if not ok:  # 不可达 → 大声告警(样本将标 llm_error 放行, 不再静默丢弃)
            log.warning("%s; LLM filtering will be bypassed "
                        "(samples marked llm_unfiltered)", err)
        else:
            log.info("LLM backend OK: %s @ %s", llm.analysis_model, llm.base_url)
    stats = {  # 流水线统计
        "n_cves_seen": 0, "n_cves_no_patch_meta": 0, "n_cves_time_rejected": 0,
        "n_cves_time_travel_blocked": 0, "n_cves_denoise_rejected": 0,
        "n_cves_pure_test": 0,
        "n_cves_too_large": 0, "n_cves_no_function": 0, "n_cves_errors": 0,
        "n_llm_rejected": 0, "n_llm_rejected_label": 0,
        "n_llm_rejected_undecidable": 0, "n_llm_rejected_lowconf": 0,
        "n_llm_errors": 0, "n_llm_budget_stopped": 0, "n_samples": 0,
    }
    # ---------- 阶段1: 并行抓取+处理 CVE(网络 I/O 型) ----------
    if stage == "stage2":
        # stage2-only: 跳过抓取, 直接从磁盘加载 stage1 全量结果
        samples, loaded_stats = _load_stage1_result(out_dir)
        stats.update({k: v for k, v in loaded_stats.items()
                      if k in stats and isinstance(v, int)})
        n_before_dedup = len(samples)  # stage1 已做过去重, 这里标记原值
    elif stage == "stage2-cache":
        # stage2-from-cache: stage1 全量未落盘, 直接读目标年份的 per-CVE 缓存
        samples, loaded_stats = _load_stage1_from_per_cve_cache(
            nvd_paths, cfg, stage2_year_min, stage2_year_max, log)
        stats.update({k: v for k, v in loaded_stats.items()
                      if k in stats and isinstance(v, int)})
    else:
        recs = list(nvd_extract.iter_patch_cves(nvd_paths, max_count=limit))  # 物化 CVE 列表
        stats["n_cves_seen"] = len(recs)
        samples = []
        log.info("stage1 (fetch+extract): %d CVEs, fetch_workers=%d",
                 len(recs), n_fetch_workers)
        if n_fetch_workers > 1 and len(recs) > 1:  # 并行(ex.map 保序: 样本顺序与串行一致)
            with ThreadPoolExecutor(max_workers=n_fetch_workers) as ex:
                futures = [ex.submit(_process_one_cve, r, client, cfg) for r in recs]
                for i, fut in enumerate(futures, 1):  # 按提交序取结果(保序)
                    try:
                        cve_samples, delta = fut.result(timeout=300)  # 5分钟超时防 worker 挂死
                    except TimeoutError:  # 单 CVE 抓取超时 → 跳过, 不阻塞后续
                        delta = {"n_cves_errors": 1, "last_error": "stage1 timeout(300s)"}
                        cve_samples = []
                        log.warning("stage1: CVE %d timeout, skipping", i)
                    _merge_stats(stats, delta)
                    samples.extend(cve_samples)
                    if i % 10 == 0 or i > 50 or i == len(recs):  # 进度日志
                        log.info("stage1: %d/%d CVEs, %d samples", i, len(recs), len(samples))
        else:  # 串行(单 worker/单 CVE)
            for i, r in enumerate(recs, 1):
                cve_samples, delta = _process_one_cve(r, client, cfg)
                _merge_stats(stats, delta)
                samples.extend(cve_samples)
                if i % 5 == 0 or i == len(recs):
                    log.info("stage1: %d/%d CVEs, %d samples", i, len(recs), len(samples))
    # ---------- 阶段1.5: 全局去重(提前到 LLM 之前, v2 结构优化) ----------
    # 审查 P1 修复: 旧顺序是 LLM 过滤 → 去重, 重复样本白白花了 3 票 API 钱
    # 才被删掉。现在先去重, 重复样本直接出局, 只有幸存者进 LLM。
    if stage != "stage2":  # stage2-only 加载的已是去重后结果, 不重复去重
        n_before_dedup = len(samples)
        if samples:
            samples = sp.dedup_samples(samples, cfg)
        stats["n_pre_llm_dedup_removed"] = n_before_dedup - len(samples)
    # ---------- stage1-only: 全部抓取+去重完成后落盘, 退出 ----------
    if stage == "stage1":
        # 必须全部完成才写盘: 此处 samples 已是全量去重结果, 原子写入保证完整
        _save_stage1_result(samples, stats, out_dir)
        log.info("stage1-only done: %d samples dumped to %s, exiting.",
                 len(samples), _stage1_dump_path(out_dir))
        return None
    # ---------- 阶段2: 年份过滤(只处理目标年份区间, 如 2019-2025) ----------
    if stage2_year_min is not None or stage2_year_max is not None:
        samples = _filter_samples_by_year(
            samples, stage2_year_min, stage2_year_max, log)
    # ---------- 阶段2: 并行 LLM 过滤(API 调用型, 只过滤去重后的幸存样本) ----------
    if llm is not None and samples:
        log.info("stage2 (llm-filter): %d samples (pre-deduped from %d), "
                 "llm_workers=%d, votes=%d",
                 len(samples), n_before_dedup, n_llm_workers, llm.n_votes)

        def _filter_one(s):  # 单样本过滤(异常兜底: 标 llm_error 放行, 不中断)
            if llm.budget_exceeded():  # token 预算耗尽: 不调 LLM, 样本留待续跑补齐
                return {"keep": False, "budget_stopped": True,
                        "llm_unfiltered": True, "label_corrected": False,
                        "undecidable": None, "classification": None,
                        "root_cause": None, "llm_mock": False, "consistency": None}
            try:
                return llm.filter(s)
            except Exception as e:  # 兜底不中断; 但必须留痕(否则 llm_error 样本不可审计)
                log.warning("stage2: sample %s/%s LLM filter crashed: %r",
                            s.get("cve_id"), s.get("func_name"), e)
                return {"keep": True, "llm_error": True, "llm_unfiltered": True,
                        "label_corrected": False, "undecidable": None,
                        "classification": None, "root_cause": None,
                        "llm_mock": False, "consistency": None}

        n_done = 0  # 已完成数(进度日志用)
        BATCH = 50  # 分批: 每批提交后等完成, 批间检查是否高峰时段
        if n_llm_workers > 1 and len(samples) > 1:  # 并行(保序: future 与样本一一对应)
            decisions = [None] * len(samples)  # 按索引回填(保序)
            with ThreadPoolExecutor(max_workers=n_llm_workers) as ex:
                for bs in range(0, len(samples), BATCH):
                    be = min(bs + BATCH, len(samples))
                    batch_futures = {ex.submit(_filter_one, s): bs + i
                                     for i, s in enumerate(samples[bs:be])}
                    for f in as_completed(batch_futures):  # 谁先完成收谁
                        decisions[batch_futures[f]] = f.result()
                        n_done += 1
                    ur = llm.usage_report()  # 实时 usage 快照
                    log.info("stage2: %d/%d samples | api=%d cache=%d "
                             "hit=%.0f%% tokens=%dk", n_done, len(samples),
                             ur["llm_calls"], ur["cache_hits"],
                             ur["cache_hit_rate"] * 100,
                             ur["total_tokens"] // 1000)
                    # 批间高峰暂停: 只在空闲时段跑 LLM 调用
                    _wait_if_peak(log, f"stage2 @{n_done}/{len(samples)}")
        else:  # 串行
            decisions = []
            for s in samples:
                decisions.append(_filter_one(s))
                n_done += 1
                if n_done % 50 == 0 or n_done == len(samples):
                    ur = llm.usage_report()
                    log.info("stage2: %d/%d samples | api=%d cache=%d "
                             "hit=%.0f%% tokens=%dk", n_done, len(samples),
                             ur["llm_calls"], ur["cache_hits"],
                             ur["cache_hit_rate"] * 100,
                             ur["total_tokens"] // 1000)
                    _wait_if_peak(log, f"stage2 @{n_done}/{len(samples)}")
        kept = []  # 存活样本
        for s, d in zip(samples, decisions):  # 主线程串行应用判定(统计免锁)
            s["llm"] = d  # 记录判定(全量审计: 留/丢都留痕)
            if d.get("budget_stopped"):  # token 预算停止: 不进数据集, 不计 rejected
                stats["n_llm_budget_stopped"] += 1
                continue
            if d.get("llm_error"):  # API 故障: 放行但计数
                stats["n_llm_errors"] += 1
            elif not d["keep"]:  # LLM 丢弃(细分原因供审计)
                stats["n_llm_rejected"] += 1
                if d.get("label_corrected"):  # 判为非安全修复
                    stats["n_llm_rejected_label"] += 1
                elif d.get("undecidable"):  # 根因不可判定
                    stats["n_llm_rejected_undecidable"] += 1
                else:  # 置信度不足
                    stats["n_llm_rejected_lowconf"] += 1
                continue
            kept.append(s)
        samples = kept
    stats["n_samples"] = len(samples)  # LLM 过滤后存活数
    # v3: LLM usage 汇总(调用量 + token 消耗 + 缓存命中率, 成本核算与论文复现用)
    if llm is not None:
        usage = llm.usage_report()
        stats["llm_usage"] = usage
        log.info("llm usage: requests=%d, llm_calls=%d, cache_hits=%d "
                 "(hit_rate=%s), tokens=%d (prompt=%d, completion=%d)",
                 usage["requests"], usage["llm_calls"], usage["cache_hits"],
                 usage["cache_hit_rate"], usage["total_tokens"],
                 usage["prompt_tokens"], usage["completion_tokens"])
    # ---------- commit 分组分层时间序切分 + 跨集查重 ----------
    # v2: pre_deduped=True —— 阶段1.5 已做全局去重, 此处不重复算 MinHash
    splits = sp.split_dataset(samples, cfg, pre_deduped=True) if samples \
        else {"train": [], "val": [], "test": [], "stats": {}}
    # 统计口径统一: 弱信号/DQ/raw 外置均用"最终入库"样本(去重后)——
    # 旧代码对去重前的 samples 统计, weak_signal_stats.n_total 与 data_quality.n_samples
    # 会和最终数据集对不上(被去重剔除者被计入), 论文数字口径漂移
    final_samples = [s for name in ("train", "val", "test")
                     for s in (splits.get(name) or [])]
    # ---------- 后处理: raw 外置(LLM 之后; 只外置最终入库样本, 被剔除者不写盘) ----------
    raw_info = _externalize_raw(final_samples, out_dir) \
        if cfg.get("externalize_raw", True) else None
    weak_stats = _weak_signal_stats(final_samples, splits)  # 创新点1统计(Table 1 数据源)
    dq = _data_quality_report(final_samples, stats, use_llm, raw_info)  # v2: DQ 报告
    # ---------- 组装最终数据集 ----------
    dataset = {
        "meta": {
            "name": "VulDS",
            "version": "0.2.0",  # v2: 传播样本+两阶段并行+DQ 报告
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source": "NVD CVE 2.0 + GitHub patch commits",
            "description": "Function-level & line-level vulnerability dataset "
                           "with denoising, cross-procedural propagation "
                           "(functions NOT in the diff), MONO-style LLM "
                           "root-cause filtering with line localization, "
                           "deduplication, stratified-chronological split.",
            "splits_ratio": f"{cfg.get('train_ratio',0.7)}/{cfg.get('val_ratio',0.1)}/{round(1-cfg.get('train_ratio',0.7)-cfg.get('val_ratio',0.1),2)}",
            "llm_model": (cfg.get("analysis_model") if use_llm else None),
            "llm_mock": (llm.mock if llm else None),
            "method_versions": {  # v2: 方法版本(消融实验对齐)
                "weak_label": "anchor_heuristic_v3.0",  # v3: BFS 多跳传播(与样本内 method 字段一致)
                "function_extract": "v3_multihop_propagation",  # v3: max_hops 可配 + hop/path/confidence 字段
                "llm_filter": "mono_v3_cache_usage",  # v3: 磁盘缓存 + token 计量 + 阈值一致性
                "split": "v3_commit_grouped_chronological",  # v3: commit 分组防跨集泄露
                "pipeline": "v3_pre_llm_dedup",  # v3: 去重提前到 LLM 之前
            },
            "parallel": {  # v2: 并行配置(复现实验环境)
                "fetch_workers": n_fetch_workers,
                "llm_workers": n_llm_workers if use_llm else 0,
            },
        },
        "pipeline_stats": stats,  # 流水线各阶段计数
        "split_stats": splits.get("stats", {}),  # 切分统计
        "weak_signal_stats": weak_stats,  # 创新点1: 弱信号规模统计(Table 1 数据源)
        "data_quality": dq,  # v2: 数据质量报告(可量化/可追踪)
        "splits": {
            "train": splits["train"],
            "val": splits["val"],
            "test": splits["test"],
        },
    }
    _write_dataset(dataset, out_dir, smoke)
    return dataset


def _stage1_dump_path(out_dir):
    """stage1 全量结果落盘路径(供 stage2 直接加载, 避免重跑抓取)。"""
    return os.path.join(out_dir, "stage1_samples.json")


def _save_stage1_result(samples, stats, out_dir):
    """stage1 全部完成后, 把样本+统计原子写入磁盘.

    设计约束: 必须全部抓取完才写入(否则只写一部分, stage2 读到残缺数据).
    实现: 先写 .tmp 临时文件, 写完后 os.replace 原子替换 —— 中断只留下 .tmp,
    正式文件永远是完整的上一次结果.
    """
    log = get_logger()
    os.makedirs(out_dir, exist_ok=True)
    path = _stage1_dump_path(out_dir)
    tmp = path + ".tmp"
    payload = {
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "n_samples": len(samples),
        "stats": stats,
        "samples": samples,
    }
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False)
    os.replace(tmp, path)  # 原子替换: 只有全部写完才可见
    log.info("stage1 result dumped: %s (%d samples)", path, len(samples))
    return path


def _load_stage1_result(out_dir):
    """从磁盘加载 stage1 全量结果(stage2-only 模式用)."""
    log = get_logger()
    path = _stage1_dump_path(out_dir)
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"stage1 结果不存在: {path}; 请先用 --stage1-only 跑完 stage1")
    with open(path, "r", encoding="utf-8") as f:
        payload = json.load(f)
    log.info("stage1 result loaded: %s (%d samples, saved_at=%s)",
             path, len(payload["samples"]), payload.get("saved_at"))
    return payload["samples"], payload.get("stats", {})


def _load_stage1_from_per_cve_cache(nvd_paths, cfg, year_min, year_max, log):
    """从 per-CVE stage1 缓存直接组装样本(供 stage1 全量落盘前提前跑 stage2)。

    场景: stage1 全量还在后台跑, stage1_samples.json 尚未生成, 但目标年份
    (如 2019-2020)的 CVE 已处理完, per-CVE 缓存(output/_cache/stage1/*.json)
    已落盘。此时可直接读缓存提前跑 stage2, LLM 判定写共享缓存, 后续全量
    stage2 自动命中, 不重复花 API 钱。

    - 只加载文件名年份在 [year_min, year_max] 内的 NVD 文件对应 CVE;
    - 缓存缺失(stage1 尚未跑到)或解析失败(并发写入中)的 CVE 跳过,
      不报错——这些样本会在后续全量 stage2 中补上;
    - 返回 (samples, stats): samples 为原始(未去重)样本, stats 含合并后的
      各关卡计数增量。
    """
    import re as _re
    year_re = _re.compile(r"nvdcve-2\.0-(\d{4})\.json")
    target_paths = []
    for p in nvd_paths:  # 只解析目标年份的 NVD 文件
        m = year_re.search(p)
        if not m:
            continue
        y = int(m.group(1))
        if (year_min is None or y >= year_min) and \
           (year_max is None or y <= year_max):
            target_paths.append(p)
    log.info("stage2-from-cache: NVD files in [%s, %s]: %d",
             year_min, year_max, len(target_paths))
    samples = []
    stats = {}
    n_recs = 0
    n_hits = 0
    n_missing = 0
    n_badjson = 0
    for rec in nvd_extract.iter_patch_cves(target_paths):
        n_recs += 1
        cache_path = _stage1_cache_path(rec, cfg)
        if not cache_path.exists():
            n_missing += 1  # stage1 还没跑到, 后续全量补
            continue
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception:
            n_badjson += 1  # 并发写入中的半成品, 跳过
            continue
        n_hits += 1
        for k, v in (cached.get("delta") or {}).items():
            if isinstance(v, int):
                stats[k] = stats.get(k, 0) + v
        samples.extend(cached.get("samples") or [])
    stats["n_cves_seen"] = n_recs
    log.info("stage2-from-cache: %d CVE records, %d cache hits, "
             "%d missing (stage1 pending), %d unreadable; %d samples",
             n_recs, n_hits, n_missing, n_badjson, len(samples))
    return samples, stats


def _filter_samples_by_year(samples, year_min, year_max, log):
    """按 CVE 公布年份过滤样本(stage2 只处理目标年份区间).

    年份取自 cve_published 字段(ISO 字符串前 4 位). 年份缺失或解析失败的样本
    保留(避免误丢), 只过滤明确落在区间外的.
    """
    if year_min is None and year_max is None:
        return samples
    kept, dropped = [], 0
    for s in samples:
        pub = s.get("cve_published") or ""
        try:
            y = int(str(pub)[:4])
        except (ValueError, TypeError):
            kept.append(s)  # 年份缺失 → 保留
            continue
        if (year_min is not None and y < year_min) or \
           (year_max is not None and y > year_max):
            dropped += 1
            continue
        kept.append(s)
    log.info("stage2 year filter: %d → %d (dropped %d outside [%s, %s])",
             len(samples), len(kept), dropped, year_min, year_max)
    return kept


def _write_dataset(dataset, out_dir, smoke):
    """以美观缩进写出最终 JSON(indent=2, 保留 Unicode)。"""
    log = get_logger()
    os.makedirs(out_dir, exist_ok=True)  # 确保输出目录
    name = "vulds_smoke.json" if smoke else "vulds_dataset.json"  # 文件名
    path = os.path.join(out_dir, name)  # 路径
    tmp = path + ".tmp"  # 临时文件(原子写: 防中断写坏)
    with open(tmp, "w", encoding="utf-8") as f:  # 写临时文件
        json.dump(dataset, f, ensure_ascii=False, indent=2)  # 缩进2, 保留中文
    os.replace(tmp, path)  # 原子替换
    log.info("dataset written: %s", path)  # 提示
    log.info("stats: %s", {k: v for k, v in dataset["pipeline_stats"].items()
                           if k != "last_error"})  # 记录统计
    log.info("split stats: %s", dataset.get("split_stats", {}))  # 记录切分
    dq = dataset.get("data_quality", {})  # DQ 摘要
    log.info("data quality: line_label_coverage=%s, provenance=%s",
             dq.get("line_label_coverage"), dq.get("label_provenance"))


def main():
    """命令行入口。"""
    ap = argparse.ArgumentParser(description="VulDS 漏洞数据集构建流水线")  # 解析器
    ap.add_argument("--config", default=None, help="配置文件路径(默认 config.json)")  # 配置
    ap.add_argument("--smoke", action="store_true", help="冒烟模式(限定条数)")  # 冒烟
    ap.add_argument("--no-llm", action="store_true", help="跳过 LLM 阶段")  # 跳 LLM
    ap.add_argument("--max-cves", type=int, default=None, help="最多处理 CVE 数")  # 条数
    ap.add_argument("--workers", type=int, default=None,  # v2: 并行度
                    help="并行度(同时作用于抓取与 LLM 阶段; 默认读配置 4)")
    # ---- 阶段拆分: stage1 全量落盘 / stage2 从磁盘加载 ----
    g = ap.add_mutually_exclusive_group()  # 三选一: 全跑 / 只 stage1 / 只 stage2
    g.add_argument("--stage1-only", action="store_true",
                   help="只跑 stage1(抓取+去重), 全量结果落盘后退出, 供 stage2 加载")
    g.add_argument("--stage2-only", action="store_true",
                   help="跳过 stage1, 从磁盘加载 stage1 结果, 跑 stage2+输出")
    g.add_argument("--stage2-from-cache", action="store_true",
                   help="stage1 全量未落盘时, 直接读目标年份的 per-CVE 缓存跑 "
                        "stage2(需配合 --stage2-year-min/max 限定年份); "
                        "LLM 判定写共享缓存, 输出隔离在独立子目录")
    ap.add_argument("--stage2-year-min", type=int, default=None,
                    help="stage2 只处理 CVE 公布年份 >= 该值的样本(如 2019)")
    ap.add_argument("--stage2-year-max", type=int, default=None,
                    help="stage2 只处理 CVE 公布年份 <= 该值的样本(如 2025)")
    args = ap.parse_args()  # 解析
    cfg = load_config(args.config)  # 加载配置
    if args.workers:  # CLI 覆盖并行度
        cfg["parallel_fetch_workers"] = args.workers
        cfg["parallel_llm_workers"] = args.workers
    stage = ("stage1" if args.stage1_only
             else "stage2" if args.stage2_only
             else "stage2-cache" if args.stage2_from_cache
             else "all")
    run_pipeline(cfg, smoke=args.smoke, enable_llm=(not args.no_llm),
                 max_cves=args.max_cves,
                 stage=stage,
                 stage2_year_min=args.stage2_year_min,
                 stage2_year_max=args.stage2_year_max)  # 跑流水线


if __name__ == "__main__":  # 直接运行
    main()
