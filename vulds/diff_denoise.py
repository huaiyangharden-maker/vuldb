"""diff 去噪模块: 区分"真实代码改动"与"空白/注释/格式"改动, 并据此过滤噪声 commit。

对应需求第 1 条(标签去噪):
    1. 过滤大 commit(修改函数过多 → 丢弃);
    2. 删除 diff 里的空格/换行/缩进/注释(剔除非代码改动);
    3. commit 时间 vs CVE 时间校验(在 time_check.py)。

核心判定:
- 对每条 +/- 改动行做"代码归一化": 去掉注释 + 压缩空白后, 若为空则属非代码改动。
- 一个 commit 若"全部改动行都是非代码改动" → 纯格式/文档噪声 commit → 丢弃。
- "真实代码改动占比" = 代码改动行数 / 总改动行数, 低于阈值 → 丢弃(多见于重构噪声)。
- 大 commit 规则: 修改的不同函数数 > max_changed_functions → 丢弃(需 function_extract 给计数)。
"""
import re  # 标准库: 正则

# 各语言的注释风格: ('#')单行; ('//','/* */')c 风格; ('--')sql 等
# 用集合区分: 单行注释前缀 + 是否支持块注释
_LANG_COMMENT_STYLE = {
    # C 风格: // 单行, /* */ 块
    "c": ("//", "/*", "*/"),
    "cpp": ("//", "/*", "*/"),
    "java": ("//", "/*", "*/"),
    "javascript": ("//", "/*", "*/"),
    "go": ("//", "/*", "*/"),
    "rust": ("//", "/*", "*/"),
    "csharp": ("//", "/*", "*/"),
    "php": ("//", "/*", "*/"),  # php 也支持 #, 这里近似用 //
    "swift": ("//", "/*", "*/"),
    "kotlin": ("//", "/*", "*/"),
    "scala": ("//", "/*", "*/"),
    # # 风格: python/ruby/bash/...
    "python": ("#", None, None),
    "ruby": ("#", None, None),
    "bash": ("#", None, None),
    "perl": ("#", None, None),
    "yaml": ("#", None, None),
    "toml": ("#", None, None),
    "ini": ("#", None, None),
    # 块风格: html/xml <!-- -->
    "html": (None, "<!--", "-->"),
    "xml": (None, "<!--", "-->"),
    # SQL
    "sql": ("--", "/*", "*/"),
}

# 字符串/正则预编译: 压缩空白
_WS_RE = re.compile(r"\s+")  # 匹配连续空白


def _normalize_code_line(line, lang, in_block, in_string=None):
    """A2 修复: 去注释+压缩空白, 感知字符串字面量(不剥字符串内的 // # /*)。

    原实现逐字符扫描遇 // # 即当注释, 但字符串内的 "http://..." 会被误剥,
    导致归一化哈希错误(去重失效)、diff 去噪误判。现增加字符串状态跟踪:
        - in_string: None(不在字符串) / '"' / "'"(在对应引号字符串内)
        - 在字符串内: 只识别结束引号(处理 \\ 转义), 不识别注释标记
        - 在字符串外: 识别注释标记 + 字符串开始引号
    跨行状态: in_block 与 in_string 都需跨行传递(多行字符串/块注释)。

    参数:
        line: 原始行内容(不含 diff 的 +/- 前缀)。
        lang: 语言名。
        in_block: 进入该行前是否处于块注释中。
        in_string: 进入该行前是否处于字符串中(None 或引号字符)。
    返回:
        (norm_text, in_block_after, in_string_after)
    """
    style = _LANG_COMMENT_STYLE.get(lang)  # 取该语言注释风格
    if style is None:  # 未知语言: 仅压缩空白, 不剥离注释(保守)
        return _WS_RE.sub(" ", line).strip(), False, None
    line_comment, block_open, block_close = style  # 解包
    text = line  # 工作副本
    out = []  # 收集保留的字符
    i = 0
    n = len(text)
    while i < n:  # 逐字符扫描
        if in_block:  # 当前处于块注释中
            if block_close and text.startswith(block_close, i):  # 遇到块注释结束
                in_block = False  # 退出块注释
                i += len(block_close)  # 跳过结束符
                continue
            i += 1  # 块注释内字符全部忽略
            continue
        if in_string:  # 字符串字面量内: 只找结束引号
            ch = text[i]
            if ch == "\\" and i + 1 < n:  # 转义字符: 保留转义对, 跳过下一字符
                out.append(text[i:i + 2])  # 保留转义对(字符串内容)
                i += 2
                continue
            if ch == in_string:  # 结束引号
                out.append(ch)
                in_string = None  # 退出字符串
                i += 1
                continue
            out.append(ch)  # 字符串内容保留(是真实代码)
            i += 1
            continue
        # 不在块注释也不在字符串: 检查注释/字符串开始
        if line_comment and text.startswith(line_comment, i):  # 单行注释开始
            break  # 其后全是注释, 退出
        if block_open and text.startswith(block_open, i):  # 块注释开始
            in_block = True  # 进入块注释
            i += len(block_open)
            continue
        ch = text[i]
        if ch in ('"', "'"):  # 字符串字面量开始(双引号/单引号)
            in_string = ch  # 记录引号类型
            out.append(ch)
            i += 1
            continue
        out.append(text[i])  # 保留该字符
        i += 1
    norm = _WS_RE.sub(" ", "".join(out)).strip()  # 压缩空白并去首尾
    return norm, in_block, in_string  # 返回归一化文本与两个跨行状态


def is_code_change_line(line, lang, in_block, in_string=None):
    """判断一条 diff 改动行(+/-) 是否属于"真实代码改动"(A2: 感知字符串)。

    返回:
        (is_code, new_in_block, new_in_string): True=代码改动, False=空白或注释噪声。
    """
    norm, new_in_block, new_in_string = _normalize_code_line(line, lang, in_block, in_string)  # A2 归一化
    return (len(norm) > 0), new_in_block, new_in_string  # 归一化后非空即为代码改动


def classify_hunk(hunk, lang):
    """对一个 hunk 的所有改动行做代码/非代码分类(A2: 跟踪字符串状态跨行)。

    参数:
        hunk: parse_unified_diff 产出的 hunk dict(含 lines)。
        lang: 语言名。
    返回:
        dict: {total, code, noncode, in_block_end, in_string_end, code_lines(只含代码改动的行列表)}。
    """
    total = 0  # 总改动行(+/-)
    code_n = 0  # 代码改动行数
    noncode_n = 0  # 非代码改动行数
    code_lines = []  # 仅保留代码改动的行(给后续行级标签)
    in_block = False  # 块注释状态(跨行)
    in_string = None  # A2: 字符串字面量状态(跨行)
    for item in hunk.get("lines", []):  # 遍历 hunk 体
        kind = item.get("kind")  # ' '/-'/'+'
        if kind not in ("-", "+"):  # 只统计改动行
            # 上下文行(' ')也推进块注释/字符串状态(避免误判)
            _, in_block, in_string = _normalize_code_line(item.get("content", ""), lang, in_block, in_string)
            continue
        total += 1  # 改动行计数
        content = item.get("content", "")  # 行内容
        is_code, in_block, in_string = is_code_change_line(content, lang, in_block, in_string)  # A2 判定
        if is_code:
            code_n += 1  # 代码行++
            code_lines.append({"kind": kind, "content": content})  # 保留
        else:
            noncode_n += 1  # 非代码行++
    return {  # 返回分类摘要
        "total": total, "code": code_n, "noncode": noncode_n,
        "in_block_end": in_block, "in_string_end": in_string,
        "code_lines": code_lines,
    }


# ---------- 测试文件识别(工业级: 省 LLM 调用 + 防测试函数混入数据集) ----------
# 动机: 实测 CVE-2023-22451 的修复 commit 只改了 tests/ 下 4 个文件,
# 旧流程让 7 个测试函数走到 LLM 阶段(21 次 API 调用)才被拒 —— 既费钱又污染统计。
# 规则(保守, 只认强约定):
#   1. 路径: 任一目录段为 test/tests/__tests__/spec/specs(e2e 目录常见测试也含)
#   2. 文件名: test_* / tests_* 前缀(pytest/unittest/Go 约定)
#   3. 后缀: *_test.{go,c,cc,cpp,java,py,...} / *.test.{js,ts,...} / *.spec.{js,ts,...}
#   4. 精确名: conftest.py, test.js 等测试入口
_TEST_DIR_SEG = {"test", "tests", "__tests__", "spec", "specs", "e2e"}
_TEST_NAME_RE = re.compile(r"^tests?_", re.I)  # 前缀约定
_TEST_SUFFIX_RE = re.compile(
    r"(_test|\.test|\.spec|-test)\.(go|c|cc|cpp|cxx|java|py|js|mjs|cjs|ts|tsx|jsx|rb|php|rs|cs)$",
    re.I)  # 后缀约定(Go/Java/Jest/RSpec 等)
_TEST_EXACT_NAMES = {"conftest.py", "test.js", "test.ts", "test.jsx", "test.tsx",
                     "test_main.py"}


def is_test_file(filename):
    """判断变更文件是否测试文件(按路径与命名约定)。

    参数:
        filename: 文件路径(如 "tcms/kiwi_auth/tests/test_views.py")。
    返回:
        bool: True 表示测试文件。
    """
    if not filename:
        return False
    norm = filename.replace("\\", "/")  # 统一分隔符
    segs = [s.lower() for s in norm.split("/") if s]  # 路径段
    if len(segs) < 2:  # 只有文件名(无目录)→ 只走命名规则
        base = segs[0] if segs else ""
    else:
        if any(s in _TEST_DIR_SEG for s in segs[:-1]):  # 目录段命中
            return True
        base = segs[-1]  # 最后一段是文件名
    if base in _TEST_EXACT_NAMES:  # 精确命中
        return True
    if _TEST_NAME_RE.match(base):  # 前缀命中
        return True
    if _TEST_SUFFIX_RE.search(base):  # 后缀命中
        return True
    return False


def separate_test_files(files):
    """把变更文件列表分为(非测试文件, 测试文件数)。

    用法: pipeline 在去噪前调用 —— 全为测试文件 → 拒绝整个 commit;
    混合 commit → 剔除测试文件只留生产代码(测试改动不构成漏洞样本)。

    参数:
        files: fetch_commit_full 产出的 files 列表。
    返回:
        (kept_files, n_test_files): 非测试文件列表 + 被剔除的测试文件数。
    """
    kept = [f for f in files if not is_test_file(f.get("new_name"))]
    return kept, len(files) - len(kept)


def classify_commit_files(files):
    """对整个 commit 的所有变更文件做去噪分类。

    参数:
        files: fetch_commit_full 产出的 files 列表(含 hunks/lang)。
    返回:
        dict: {total_lines, code_lines, noncode_lines, real_ratio, pure_noncode,
               changed_code_file_count, per_file:[{name,lang,total,code,noncode,code_lines}]}
    """
    total_lines = 0  # 总改动行
    code_lines = 0  # 代码改动行
    noncode_lines = 0  # 非代码改动行
    per_file = []  # 每文件分类
    changed_code_file_count = 0  # 有代码改动的代码文件数
    for f in files:  # 遍历文件
        lang = f.get("lang")  # 语言
        hunks = f.get("hunks") or []  # 该文件的 hunks
        f_total = 0
        f_code = 0
        f_noncode = 0
        f_code_lines = []  # 本文件所有代码改动行
        for h in hunks:  # 遍历该文件的 hunks
            cls = classify_hunk(h, lang)  # 分类该 hunk
            f_total += cls["total"]
            f_code += cls["code"]
            f_noncode += cls["noncode"]
            f_code_lines.extend(cls["code_lines"])  # 汇总代码行
        per_file.append({  # 记录每文件摘要
            "name": f.get("new_name"), "lang": lang,
            "total": f_total, "code": f_code, "noncode": f_noncode,
            "code_lines": f_code_lines,
        })
        total_lines += f_total
        code_lines += f_code
        noncode_lines += f_noncode
        if lang and f_code > 0:  # 该代码文件有真实代码改动
            changed_code_file_count += 1
    real_ratio = (code_lines / total_lines) if total_lines > 0 else 0.0  # 真实代码占比
    pure_noncode = (total_lines > 0 and code_lines == 0)  # 全是非代码改动
    return {
        "total_lines": total_lines,
        "code_lines": code_lines,
        "noncode_lines": noncode_lines,
        "real_ratio": round(real_ratio, 4),
        "pure_noncode": pure_noncode,
        "changed_code_file_count": changed_code_file_count,
        "per_file": per_file,
    }


def decide_admissibility(commit_cls, cfg):
    """根据去噪分类结果与配置阈值, 决定 commit 是否准入。

    参数:
        commit_cls: classify_commit_files 的返回。
        cfg: 配置字典。
    返回:
        dict: {admissible, reasons:[...], real_ratio}。
    """
    reasons = []  # 拒绝原因列表
    admissible = True  # 默认准入
    # 规则1: 纯非代码改动(格式/注释/文档) → 丢弃
    if commit_cls["pure_noncode"]:
        admissible = False
        reasons.append("pure_noncode_change")
    # 规则2: 真实代码占比过低 → 丢弃(重构/格式噪声主导)
    min_ratio = cfg.get("min_real_code_ratio", 0.3)
    if commit_cls["total_lines"] > 0 and commit_cls["real_ratio"] < min_ratio:
        admissible = False
        reasons.append("low_real_code_ratio")
    # 规则3: 没有任何代码改动行 → 丢弃
    if commit_cls["code_lines"] == 0:
        admissible = False
        reasons.append("no_code_change")
    return {"admissible": admissible, "reasons": reasons, "real_ratio": commit_cls["real_ratio"]}


def is_too_large_commit(n_changed_functions, cfg):
    """大 commit 规则: 修改的不同函数数超过阈值 → 丢弃。

    参数:
        n_changed_functions: function_extract 统计的不同函数数。
        cfg: 配置字典。
    返回:
        bool: True 表示过大(应丢弃)。
    """
    max_fn = cfg.get("max_changed_functions", 5)  # 阈值
    return n_changed_functions > max_fn  # 超阈值即过大
