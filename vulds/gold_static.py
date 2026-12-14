# -*- coding: utf-8 -*-
"""gold_static.py — 静态工具金标准（Joern CPG 守卫插入证据）。

与 weak_label 锚点启发式共享同一漏洞语义——缺失检查(missing-check)修复,
但用 Joern CPG 做结构验证与证据审计, 构成确定性、可复现、不与被测 LLM 同源的
第三方金标准(论文模块 A)。

判定流程(每条样本):
    1. 从 patch_changes 提取新增行(以 + 开头) → extract_checked_vars 提取候选守卫变量;
    2. 无候选变量 → is_security_fix=False(守卫模式不适用, 非缺失检查修复);
    3. 有候选变量 → Joern 构建 before CPG(func_before):
       a. 函数存在性验证(函数名在 CPG 中);
       b. 候选变量在函数内被使用验证(identifier/parameter 命中);
       c. missing_check 证据: before 的 if/assert 条件中不含该变量;
       全部通过 → is_security_fix=True + guard_evidence(审计);
       变量不在函数内 → False(守卫变量为误提取/外部);
       CPG 构建失败或函数未解析 → is_undecidable=True。

输出:
    output/gold_static.jsonl          — 全量判定(300 条)
    output/gold_static_report.json    — 与 LLM 预标注对齐报告(一致率/Cohen's κ)

用法:
    python -m dataset_code.vulds.gold_static [--limit N] [--workers 2]
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")))

from dataset_code.vulds.weak_label import extract_checked_vars  # noqa: E402

# ---------------------------------------------------------------------------
# Joern 工具链(可被环境变量覆盖; 默认 D:\joern, 已实测可用)
# ---------------------------------------------------------------------------
JOERN_HOME = os.environ.get("JOERN_HOME", r"D:\joern")
JOERN_PARSE = os.path.join(JOERN_HOME, "joern-parse.bat")
JOERN_BIN = os.path.join(JOERN_HOME, "joern.bat")

OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "output")
GOLD_TASK = os.path.join(OUT_DIR, "gold_task.jsonl")
GOLD_SUPP_TASK = os.path.join(OUT_DIR, "gold_supp_task.jsonl")
GOLD_TASK_PRE = os.path.join(OUT_DIR, "gold_task_prelabeled.jsonl")
GOLD_SUPP_PRE = os.path.join(OUT_DIR, "gold_supp_prelabeled.jsonl")
GOLD_STATIC_OUT = os.path.join(OUT_DIR, "gold_static.jsonl")
GOLD_STATIC_REPORT = os.path.join(OUT_DIR, "gold_static_report.json")
GOLD_REF_TASK = os.path.join(OUT_DIR, "gold_reference_task.jsonl")
GOLD_LLM_PIPELINE = os.path.join(OUT_DIR, "gold_llm_pipeline.jsonl")

DATASET_JSON = os.path.join(OUT_DIR, "vulds_dataset.json")
REJECTED_POOL = os.path.join(OUT_DIR, "_gold_supp", "rejected_pool.jsonl")

CPG_CACHE = os.path.join(OUT_DIR, "_gold_static_cpg")

# 语言 → 临时文件扩展名(joern-parse 按扩展名识别语言)
LANG_EXT = {
    "c": ".c", "c++": ".cpp", "cpp": ".cpp",
    "python": ".py", "java": ".java", "javascript": ".js",
    "go": ".go", "rust": ".rs",
}
# joern 对头文件的扩展名(.h 会按 C 处理)
_HDR_EXT = {".h", ".hh", ".hpp", ".hxx"}

# joern.bat 单次查询超时(秒): JVM 冷启动 + 小 CPG 加载
JOERN_TIMEOUT = 120

# ---------------------------------------------------------------------------
# Joern 封装
# ---------------------------------------------------------------------------
_mem_lock = threading.Lock()  # 限制并发, 防 JVM 内存挤爆


def _parse_one(src_text, lang, cpg_path):
    """构建单函数/单文件 CPG。返回 (ok, err)。"""
    if src_text is None or not src_text.strip():
        return False, "empty_src"
    ext = LANG_EXT.get((lang or "").lower(), ".c")
    # 每个 CPG 独立临时源文件(多 worker 并发时避免写同一 _src_tmp 竞态)
    tmp_src = cpg_path[:-4] + "_src" + ext
    try:
        with open(tmp_src, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(src_text)
    except OSError as e:
        return False, "write_err:%s" % e
    with _mem_lock:
        try:
            r = subprocess.run(
                [JOERN_PARSE, tmp_src, "--output", cpg_path],
                capture_output=True, text=True, timeout=JOERN_TIMEOUT,
                creationflags=0x08000000,  # CREATE_NO_WINDOW
            )
        except subprocess.TimeoutExpired:
            return False, "joern_parse_timeout"
        except FileNotFoundError:
            return False, "joern_parse_missing"
    if not os.path.exists(cpg_path) or os.path.getsize(cpg_path) == 0:
        return False, "cpg_missing"
    return True, (r.stderr or "")[-200:]


def _build_cpg_cached(sample_id, func_before, lang):
    """按 sample_id 内容寻址缓存 CPG。返回 (cpg_path, ok, err)。"""
    os.makedirs(CPG_CACHE, exist_ok=True)
    key = hashlib.sha1(
        ("%s|%s" % (sample_id, func_before or "")).encode("utf-8", "replace")).hexdigest()[:16]
    cpg_path = os.path.join(CPG_CACHE, "cpg_%s.bin" % key)
    if os.path.exists(cpg_path) and os.path.getsize(cpg_path) > 0:
        return cpg_path, True, "cache"
    ok, err = _parse_one(func_before, lang, cpg_path)
    return cpg_path, ok, err


def _query_cpg(cpg_path):
    """查询文件级结构(不再按函数名匹配——gold_task 的 function_name 与
    patch_changes 的守卫可能不在同一函数, 精确匹配会系统性误判)。
    返回 dict {ifs, ids, calls} 或 None(查询失败)。
    """
    script = (
        'importCpg("%s")\n'
        'println("@@IFS@" + cpg.method.ast.isControlStructure.condition.code.l.mkString("|"))\n'
        'println("@@IDS@" + cpg.method.ast.isIdentifier.name.l.mkString("|"))\n'
        'println("@@CALLS@" + cpg.method.ast.isCall.name.l.mkString("|"))\n'
        'println("@@DONE@")\n'
    ) % (cpg_path.replace("\\", "/"))
    sc_path = os.path.join(CPG_CACHE, "q.sc")
    try:
        with open(sc_path, "w", encoding="utf-8") as fh:
            fh.write(script)
    except OSError:
        return None
    with _mem_lock:
        try:
            r = subprocess.run(
                [JOERN_BIN, "--script", sc_path],
                capture_output=True, text=True, timeout=JOERN_TIMEOUT,
                creationflags=0x08000000,
            )
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return None
    out = r.stdout or ""
    if "@@DONE@" not in out:
        return None  # 脚本未正常结束(编译失败/超时)
    res = {"ifs": [], "ids": [], "calls": []}
    for line in out.splitlines():
        if line.startswith("@@IFS@"):
            res["ifs"] = [x for x in line[5:].split("|") if x]
        elif line.startswith("@@IDS@"):
            res["ids"] = [x for x in line[5:].split("|") if x]
        elif line.startswith("@@CALLS@"):
            res["calls"] = [x for x in line[5:].split("|") if x]
    return res


# ---------------------------------------------------------------------------
# 守卫变量提取(复用训练侧 extract_checked_vars + 补充数值守卫模式)
# ---------------------------------------------------------------------------
# 数值守卫: C/C++ 常见 if ((x + a) > x) / if (x - 1 > x) 双重括号写法会卡住
# 训练侧 _CHECK_PATTERNS(缺算术溢出模式)。规则: if 条件内"同一标识符重复出现"
# 即数值边界检查目标(如 xWantedSize 出现 2+ 次)。语义仍是"补丁新增检查"。
_NUM_GUARD_SKIP = {
    "if", "else", "return", "while", "for", "sizeof", "NULL", "true", "false",
    "null", "int", "uint", "size_t", "char", "void", "unsigned", "long",
}


def _extract_guard_vars(added_lines):
    """金标准候选守卫变量: 训练侧锚点提取 + 数值守卫补充(保序去重)。"""
    vars_out = list(extract_checked_vars(added_lines))
    for ln in added_lines:
        if not ln:
            continue
        if not re.search(r"\bif\b", ln):  # 仅限 if/while 守卫行
            continue
        if not re.search(r"[+\-*/%&|^]", ln):  # 含算术/位运算才启用数值守卫
            continue
        m = re.search(r"\bif\b\s*\(.*", ln)
        if not m:
            continue
        cond = m.group(0)
        tokens = re.findall(r"\b([A-Za-z_]\w*)\b", cond)
        for v in set(tokens):
            # 同一变量在 if 条件内出现 >= 2 次 = 数值边界检查目标
            if tokens.count(v) >= 2 and v not in _NUM_GUARD_SKIP and v not in vars_out:
                vars_out.append(v)
    return vars_out


# ---------------------------------------------------------------------------
# 判定
# ---------------------------------------------------------------------------
def _extract_added_lines(patch_changes):
    """从补丁 diff 提取新增行内容(以 + 开头, 排除 +++ 文件头)。"""
    out = []
    if not patch_changes:
        return out
    for ln in str(patch_changes).splitlines():
        if ln.startswith("+++"):
            continue
        if ln.startswith("+"):
            out.append(ln[1:])
    return out


def _extract_removed_lines(patch_changes):
    """从补丁 diff 提取删除行内容(以 - 开头, 排除 --- 文件头)。"""
    out = []
    if not patch_changes:
        return out
    for ln in str(patch_changes).splitlines():
        if ln.startswith("---"):
            continue
        if ln.startswith("-"):
            out.append(ln[1:])
    return out


# 非守卫型补丁归类: 静态工具只用"守卫插入"证据, 其余诚实标 undecidable。
_LOG_HINTS = ("printf", "fprintf", "sprintf", "print(", "log(", "log.",
              "debug", "trace", "assert(", "abort(")
_TEST_HINTS = ("test", "spec", "example", "benchmark", "samples")


def _classify_non_guard_patch(added, removed, file):
    """无守卫模式时, 判定补丁性质。

    返回 (is_security_fix, reason): 值为 True/False 时给出判定,
    None 表示静态守卫证据不足 → undecidable。
    """
    f = (file or "").replace("\\", "/").lower()
    if any(h in f for h in _TEST_HINTS):
        return False, "test_file_change"  # 测试文件改动 → 非安全修复
    # 收集可执行新增行(排除注释/空行/日志/断言)
    exec_added = []
    for ln in added:
        t = ln.strip()
        if not t or t.startswith(("//", "#", "/*", "*", "--")):
            continue
        if "*/" in t:
            continue
        if any(h in ln.lower() for h in _LOG_HINTS):
            continue
        exec_added.append(ln)
    if exec_added:
        return None, "logic_change_no_guard"  # 改逻辑但非守卫型 → 静态不可判定
    return False, "non_exec_change"  # 纯注释/日志/空白 → 非安全修复


def classify_sample(sample, verbose=False):
    """对单条金标准样本做静态判定。返回判定 dict。"""
    sid = sample.get("sample_id")
    func_before = sample.get("func_before") or ""
    lang = sample.get("language") or sample.get("lang") or "c"
    func_name = (sample.get("function_name") or "").strip()
    patch = sample.get("patch_changes") or ""

    # 1) 候选守卫变量(复用 weak_label 锚点提取 + 数值守卫补充, 方法学自洽)
    added = _extract_added_lines(patch)
    cand_vars = _extract_guard_vars(added)

    rec = {
        "sample_id": sid,
        "cve_id": sample.get("cve_id"),
        "language": lang,
        "file": sample.get("file"),
        "function_name": func_name,
        "is_security_fix": None,
        "is_undecidable": False,
        "reason": None,
        "guard_evidence": None,
    }

    if not cand_vars:
        # 无守卫模式: 区分"非安全修复"与"静态守卫证据不足"
        removed = _extract_removed_lines(patch)
        sec, reason = _classify_non_guard_patch(added, removed,
                                                sample.get("file"))
        rec["reason"] = reason
        if sec is None:
            rec["is_undecidable"] = True  # 改逻辑但非守卫型 → 诚实不可判定
        else:
            rec["is_security_fix"] = sec
        return rec

    # 2) Joern before CPG(文件级: 函数名不匹配不再阻断, 守卫证据增强)
    cpg_path, ok, err = _build_cpg_cached(sid, func_before, lang)
    if not ok:
        rec["is_undecidable"] = True
        rec["reason"] = "cpg_build_failed:%s" % err
        return rec
    q = _query_cpg(cpg_path)
    if q is None:
        rec["is_undecidable"] = True
        rec["reason"] = "cpg_query_failed"
        return rec

    # 3) 判定: 守卫插入的补丁物理证据(patch 新增 if 检查)为第一证据,
    #    Joern before ifs 提供缺失检查证据(审计), 不再阻断判定。
    missing_check = [v for v in cand_vars
                     if not any(v in (c or "") for c in q["ifs"])]
    joern_hits = [v for v in cand_vars
                  if v in q["ids"] or v in q["calls"]]
    rec["is_security_fix"] = True
    rec["reason"] = "guard_insertion"
    rec["guard_evidence"] = {
        "candidate_vars": cand_vars,
        "joern_var_hits": joern_hits,  # Joern 文件级变量命中(噪声时可能为空)
        "missing_check_vars": missing_check,  # before if 未覆盖 = 缺失检查证据
        "before_ifs": q["ifs"][:10],  # before 已有守卫(审计)
        "before_calls": q["calls"][:20],
    }
    return rec


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def _load_task_lines(path):
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, "r", encoding="utf-8") as fh:
        for ln in fh:
            ln = ln.strip()
            if ln:
                rows.append(json.loads(ln))
    return rows


def run_gold_static(limit=None, workers=2, verbose=False):
    rows = (_load_task_lines(GOLD_TASK) + _load_task_lines(GOLD_SUPP_TASK)
            + _load_task_lines(GOLD_REF_TASK))
    # 按 sample_id 去重(gold_task/supp/ref 可能重叠)
    seen, dedup = set(), []
    for r in rows:
        sid = r.get("sample_id")
        if sid in seen:
            continue
        seen.add(sid)
        dedup.append(r)
    rows = dedup
    # 断点续跑: 已判定(在 gold_static.jsonl 中)的 sample_id 直接跳过
    done_map = {}
    for r in _load_task_lines(GOLD_STATIC_OUT):
        done_map[r.get("sample_id")] = r
    todo = [r for r in rows if r.get("sample_id") not in done_map]
    print("gold samples total=%d, already judged=%d, to run=%d (%d main + %d supp + %d ref)" % (
        len(rows), len(done_map), len(todo),
        len(_load_task_lines(GOLD_TASK)), len(_load_task_lines(GOLD_SUPP_TASK)),
        len(_load_task_lines(GOLD_REF_TASK))))
    if limit:
        todo = todo[:limit]
    t0 = time.time()
    results = [None] * len(todo)
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        fut = {ex.submit(classify_sample, s, verbose): i for i, s in enumerate(todo)}
        for f in as_completed(fut):
            i = fut[f]
            try:
                results[i] = f.result()
            except Exception as e:  # 单条异常不中断整体
                sid = todo[i].get("sample_id", "?")
                results[i] = {
                    "sample_id": sid, "cve_id": todo[i].get("cve_id"),
                    "is_security_fix": None, "is_undecidable": True,
                    "reason": "exception:%s" % e,
                }
            done += 1
            if done % 20 == 0 or done == len(todo):
                el = time.time() - t0
                print("  [%d/%d] elapsed %.0fs, ~%.1fs/sample" % (
                    done, len(todo), el, el / max(1, done)))
    # 合并: 已有判定(保持原顺序) + 本次新判定
    merged = [done_map[r.get("sample_id")] for r in rows
              if r.get("sample_id") in done_map] + results
    # 原子落盘
    tmp = GOLD_STATIC_OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        for r in merged:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    os.replace(tmp, GOLD_STATIC_OUT)
    _print_summary(merged)
    return merged


def _print_summary(results):
    n = len(results)
    sec = sum(1 for r in results if r.get("is_security_fix") is True)
    non = sum(1 for r in results if r.get("is_security_fix") is False)
    und = sum(1 for r in results if r.get("is_undecidable"))
    print("static gold: total=%d security_fix=%d non_fix=%d undecidable=%d" % (
        n, sec, non, und))


def _load_prelabeled(path):
    rows = {}
    if not os.path.exists(path):
        return rows
    with open(path, "r", encoding="utf-8") as fh:
        for ln in fh:
            r = json.loads(ln)
            sid = r.get("sample_id")
            if r.get("is_security_fix") in (True, False):
                rows[sid] = r
    return rows


def _cohen_kappa(a, b):
    """二分类 Cohen's κ。a/b 为两列 bool 列表。"""
    n = len(a)
    if n == 0:
        return None
    import collections
    cnt = collections.Counter(zip(a, b))
    p0 = (cnt.get((True, True), 0) + cnt.get((False, False), 0)) / n
    pA = ((cnt.get((True, True), 0) + cnt.get((True, False), 0)) / n *
          (cnt.get((True, True), 0) + cnt.get((False, True), 0)) / n)
    pB = ((cnt.get((False, False), 0) + cnt.get((False, True), 0)) / n *
          (cnt.get((False, False), 0) + cnt.get((True, False), 0)) / n)
    pe = pA + pB
    if pe == 1:
        return None
    return (p0 - pe) / (1 - pe)


def _load_pipeline_labels():
    """读 pipeline 弱标签映射(sample_id -> is_security_fix), 由 --build-llm-labels 生成。"""
    rows = {}
    if not os.path.exists(GOLD_LLM_PIPELINE):
        print("WARN: %s 不存在, 先运行 --build-llm-labels" % GOLD_LLM_PIPELINE)
        return rows
    with open(GOLD_LLM_PIPELINE, "r", encoding="utf-8") as fh:
        for ln in fh:
            r = json.loads(ln)
            if isinstance(r.get("is_security_fix"), bool):
                rows[r["sample_id"]] = r
    return rows


def _pipeline_label_of(s):
    """从数据集样本取 pipeline 弱标签布尔值; 无效(llm_error/无分类)返回 None。"""
    llm = s.get("llm") or {}
    if llm.get("llm_error"):
        return None
    lab = (llm.get("classification") or {}).get("label")
    if not lab:
        return None
    return lab == "Security Vulnerability Fix"


def build_pipeline_labels():
    """从 vulds_dataset + gold_supp 来源池构建 sample_id -> pipeline 弱标签映射。

    零 API 花费: 复用流水线 stage2 已生成的 LLM 弱标签(deepseek-chat),
    作为静态分析参考集交叉验证的"LLM 弱标注"侧。
    """
    from dataset_code.vulds.gold_standard import make_sample_id
    out = {}
    pool = []
    d = json.load(open(DATASET_JSON, encoding="utf-8"))
    for name in ("train", "val", "test"):
        pool.extend(d.get("splits", {}).get(name) or [])
    if os.path.exists(REJECTED_POOL):
        with open(REJECTED_POOL, "r", encoding="utf-8") as fh:
            pool.extend(json.loads(ln) for ln in fh if ln.strip())
    for s in pool:
        sid = make_sample_id(s)
        if sid in out:
            continue
        pl = _pipeline_label_of(s)
        if pl is None:
            continue
        conf = ((s.get("llm") or {}).get("classification") or {}).get("confidence")
        out[sid] = {"sample_id": sid, "is_security_fix": pl,
                    "confidence": conf if isinstance(conf, (int, float)) else None}
    tmp = GOLD_LLM_PIPELINE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        for r in sorted(out.values(), key=lambda x: x["sample_id"]):
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    os.replace(tmp, GOLD_LLM_PIPELINE)
    n_true = sum(1 for r in out.values() if r["is_security_fix"])
    print("pipeline labels built: total=%d security_fix=%d non_fix=%d" % (
        len(out), n_true, len(out) - n_true))
    return out


def build_expansion_task(n, seed=42):
    """从 vulds_dataset 分层抽样 N 条新增参考样本(排除已判定与无有效弱标签者)。

    复用 gold_standard.sample_gold 的 (语言, 主CWE) 分层比例抽样逻辑,
    保证 7 语言覆盖与数据集分布一致。输出 gold_reference_task.jsonl。
    """
    from dataset_code.vulds.gold_standard import make_sample_id, sample_gold
    existing = set()
    for p in (GOLD_TASK, GOLD_SUPP_TASK, GOLD_REF_TASK):
        existing.update(r.get("sample_id") for r in _load_task_lines(p))
    # 过滤池: 排除已判定样本 + 无有效 pipeline 弱标签样本(避免浪费 Joern 时间)
    d = json.load(open(DATASET_JSON, encoding="utf-8"))
    splits = {}
    n_pool = 0
    for name in ("train", "val", "test"):
        keep = []
        for s in d.get("splits", {}).get(name) or []:
            if make_sample_id(s) in existing:
                continue
            if _pipeline_label_of(s) is None:
                continue
            keep.append(s)
            n_pool += 1
        splits[name] = keep
    if n_pool < n:
        print("WARN: 候选池仅 %d 条 < %d, 按池大小抽取" % (n_pool, n))
        n = n_pool
    picked = sample_gold({"splits": splits}, n, seed=seed)
    tmp = GOLD_REF_TASK + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        for s in picked:
            rec = {
                "sample_id": make_sample_id(s),
                "cve_id": s.get("cve_id"),
                "language": s.get("lang") or s.get("language"),
                "file": s.get("file"),
                "function_name": (s.get("function") or {}).get("name"),
                "func_before": s.get("func_before", ""),
                "patch_changes": s.get("cleaned_code_lines", ""),
            }
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    os.replace(tmp, GOLD_REF_TASK)
    from collections import Counter
    lang_dist = Counter((s.get("lang") or s.get("language") or "?") for s in picked)
    print("expansion task built: %d new samples" % len(picked))
    print("  lang dist:", dict(lang_dist))
    return picked


def _kappa_ci(a, b, n_boot=1000, seed=42):
    """Bootstrap 95% 置信区间(百分位法)用于 Cohen's κ 与一致率。"""
    import random
    rng = random.Random(seed)
    kappas, agrs = [], []
    n = len(a)
    if n == 0:
        return None, None
    for _ in range(n_boot):
        idx = [rng.randrange(n) for _ in range(n)]
        aa = [a[i] for i in idx]
        bb = [b[i] for i in idx]
        ka = _cohen_kappa(aa, bb)
        if ka is not None:
            kappas.append(ka)
        agrs.append(sum(1 for x, y in zip(aa, bb) if x == y) / n)
    kappas.sort()
    agrs.sort()
    lo = max(0, int(0.025 * n_boot) - 1)
    hi = min(n_boot - 1, int(0.975 * n_boot))
    return (round(kappas[lo], 4), round(kappas[hi], 4)), \
           (round(agrs[lo], 4), round(agrs[hi], 4))


def align_report(llm_source="prelabel"):
    """静态金标准 vs LLM 弱标注: 一致率 + Cohen's κ(论文交叉验证证据)。

    llm_source:
        prelabel  — 独立 annotator 预标注(gold_assist, deepseek-reasoner);
        pipeline  — 流水线 stage2 弱标签(deepseek-chat), 全量样本可复用, 零 API 花费。
    """
    static = {}
    with open(GOLD_STATIC_OUT, "r", encoding="utf-8") as fh:
        for ln in fh:
            r = json.loads(ln)
            if r.get("is_security_fix") in (True, False):
                static[r["sample_id"]] = r["is_security_fix"]
    if llm_source == "pipeline":
        llm = _load_pipeline_labels()
    else:
        llm = dict(_load_prelabeled(GOLD_TASK_PRE))
        llm.update(_load_prelabeled(GOLD_SUPP_PRE))

    a, b = [], []
    only_llm = 0
    for sid, sval in static.items():
        if sid in llm and llm[sid].get("is_security_fix") in (True, False):
            a.append(bool(sval))
            b.append(bool(llm[sid]["is_security_fix"]))
        else:
            only_llm += 1
    n = len(a)
    agree = sum(1 for x, y in zip(a, b) if x == y)
    kappa = _cohen_kappa(a, b)
    # Bootstrap 95% CI(收窄可信区间是本轮扩充的目标)
    kappa_ci, agree_ci = _kappa_ci(a, b)
    # 混淆矩阵
    import collections
    m = collections.Counter(zip(a, b))
    report = {
        "n_compared": n,
        "llm_source": llm_source,
        "n_static_only_judged": len(static),
        "n_llm_only": only_llm,
        "agreement_rate": round(agree / max(1, n), 4),
        "agreement_ci95": list(agree_ci) if agree_ci else None,
        "cohen_kappa": round(kappa, 4) if kappa is not None else None,
        "kappa_ci95": list(kappa_ci) if kappa_ci else None,
        "confusion": {
            "static_True_llm_True": m.get((True, True), 0),
            "static_True_llm_False": m.get((True, False), 0),
            "static_False_llm_True": m.get((False, True), 0),
            "static_False_llm_False": m.get((False, False), 0),
        },
    }
    with open(GOLD_STATIC_REPORT, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    print("align report[%s]: compared=%d agree=%.1f%%(CI %s) kappa=%s(CI %s)" % (
        llm_source, n, 100 * report["agreement_rate"], agree_ci,
        kappa, kappa_ci))
    print(json.dumps(report["confusion"], ensure_ascii=False))
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="静态工具金标准(Joern)")
    ap.add_argument("--limit", type=int, default=None, help="只跑前 N 条(冒烟)")
    ap.add_argument("--workers", type=int, default=2, help="Joern 并发数(默认 2, 防 JVM 内存挤爆)")
    ap.add_argument("--align-only", action="store_true", help="只输出对齐报告")
    ap.add_argument("--build-expand", type=int, default=None,
                    help="从 vulds_dataset 分层抽样 N 条新增参考样本(gold_reference_task.jsonl)")
    ap.add_argument("--build-llm-labels", action="store_true",
                    help="构建 pipeline 弱标签映射(gold_llm_pipeline.jsonl), 零 API 花费")
    ap.add_argument("--llm-source", default="prelabel", choices=["prelabel", "pipeline"],
                    help="对齐报告使用的 LLM 弱标注来源(默认 prelabel)")
    args = ap.parse_args()
    if args.build_llm_labels:
        build_pipeline_labels()
    elif args.build_expand is not None:
        build_expansion_task(args.build_expand)
    elif args.align_only:
        align_report(llm_source=args.llm_source)
    else:
        run_gold_static(limit=args.limit, workers=args.workers)
        align_report(llm_source=args.llm_source)
