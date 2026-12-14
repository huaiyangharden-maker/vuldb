"""函数级/行级提取模块: 从 before/after 全文切出函数, 把 diff hunk 映射到函数。

产出:
- 函数级: before(有漏洞)函数体 + after(修复后)函数体(同名配对)。
- 行级: before 函数内的漏洞行号(对应 '-' 改动行的旧行号)。
- 修改的不同函数数(供大 commit 过滤)。

切分方案(MegaVul 同款): tree-sitter 语法树切分, **硬依赖, 无正则回退**。
    依赖缺失时立即抛 TreeSitterMissingError 并终止(fail-fast), 绝不静默降级 ——
    历史教训: 曾因语言包缺失静默回退正则, 导致行级标签体系整体失效且无任何告警。
匹配方案(PrimeVul-OneFunc 思想): 用 hunk 旧行号区间命中 before 函数, 标为"被改函数";
   再按函数名在 after 中找同名函数作为修复后版本。
"""
from .weak_label import generate_weak_labels  # 创新点1: 弱信号锚点弱标签
import threading  # 标准库: thread-local parser(并发安全)

# 各语言的"函数节点类型"(tree-sitter 节点名)
LANG_FUNC_NODETYPES = {
    "c": ["function_definition"],
    "cpp": ["function_definition", "struct_specifier"],  # cpp 取函数定义
    "java": ["method_declaration", "constructor_declaration"],
    "javascript": ["function_declaration", "method_definition"],
    "go": ["function_declaration", "method_declaration"],
    "rust": ["function_item"],
    "python": ["function_definition"],
    "csharp": ["method_declaration", "constructor_declaration"],
}

# tree-sitter 核心包是否已确认可用(延迟探测, 探测成功后缓存结果)
_TS_CORE = None  # None=未探测; 否则为 {"Parser":..., "Language":...}


class TreeSitterMissingError(RuntimeError):
    """tree-sitter 依赖缺失(fail-fast)。

    历史教训(P0): 语言包缺失时旧实现静默回退正则切分, Python 正则回退的
    函数区间只有 1 行, 行级锚点弱标签与跨过程传播全部静默失效。
    现在依赖缺失一律抛本异常, 由调用方(流水线启动自检/CLI)终止并提示安装。
    """

    def __init__(self, missing, install_cmd=None):
        self.missing = missing  # 缺失项描述(list[str])
        self.install_cmd = install_cmd  # 建议的安装命令(str|None)
        msg = ("tree-sitter 依赖缺失, 拒绝静默降级(fail-fast)。缺失项: "
               + "; ".join(missing))
        if install_cmd:
            msg += f"\n请先安装: {install_cmd}"
        super().__init__(msg)


def _ts_core():
    """返回 tree-sitter 核心包的 {Parser, Language} 类引用, 缺失则抛异常。

    兼容 0.21 / 0.22+ 两套 API:
        0.21: Parser() + parser.set_language(Language(lib,...))
        0.22+: Language(python_pkg.language()) + Parser(lang)
    """
    global _TS_CORE
    if _TS_CORE is not None:  # 已探测成功, 直接复用
        return _TS_CORE
    try:
        from tree_sitter import Parser, Language  # noqa
    except Exception as e:  # 核心包缺失 → 硬错误
        raise TreeSitterMissingError(
            [f"tree_sitter 核心包不可用 ({e})"],
            install_cmd="pip install tree-sitter") from e
    _TS_CORE = {"Parser": Parser, "Language": Language}  # 缓存
    return _TS_CORE


# thread-local parser 缓存: tree-sitter 的 Parser 对象**非线程安全**,
# 全局共享单例在多线程并发 parse 时会 C 层崩溃(实测 8 workers 并行抓取
# lollms 272 文件大 commit 时, 多线程抢同一 parser 导致进程静默退出, 无
# traceback)。改为每线程独立 parser 实例, 彻底隔离并发。
_PARSER_LOCAL = threading.local()


def _parser_cache():
    """取当前线程的 parser 缓存 dict(懒初始化)。"""
    cache = getattr(_PARSER_LOCAL, "cache", None)
    if cache is None:
        cache = {}
        _PARSER_LOCAL.cache = cache
    return cache


def _get_parser(lang):
    """为指定语言构造 tree-sitter parser(线程本地缓存)。

    参数:
        lang: 语言名(如 "python")。
    返回:
        parser 对象; 该语言未配置语法包(不支持的语言, 如 ruby/php)返回 None。
    异常:
        TreeSitterMissingError: 该语言配置了语法包但未安装 → 硬错误, 不回退。
    """
    cache = _parser_cache()  # 线程本地缓存(并发安全)
    if lang in cache:  # 命中缓存
        return cache[lang]
    from .config import TS_LANG_PKG  # 语言→包名映射
    pkg_name = TS_LANG_PKG.get(lang)
    if not pkg_name:  # 未配置语法包的语言(非受支持语言) → 无 parser 可建
        return None  # 上层 extract_functions 对这类语言返回空列表(样本跳过)
    ts = _ts_core()  # 核心包缺失会在此抛 TreeSitterMissingError
    try:
        mod = __import__(pkg_name)  # 导入语法包, 如 tree_sitter_python
        lang_capsule = mod.language()  # 拿语言 capsule
    except Exception as e:  # 语言包缺失 → 硬错误(不再静默回退正则!)
        raise TreeSitterMissingError(
            [f"语言 '{lang}' 的语法包 '{pkg_name}' 不可用 ({e})"],
            install_cmd=f"pip install {pkg_name.replace('_', '-')}") from e
    Parser, Language = ts["Parser"], ts["Language"]
    try:
        # 0.22+ 风格: Parser(Language(capsule))
        parser = Parser(Language(lang_capsule))  # 尝试新构造
    except Exception:
        try:
            # 0.21 风格: Parser() + set_language
            parser = Parser()
            parser.set_language(lang_capsule)
        except Exception as e:  # 两种构造都失败 → 视为依赖不可用, 硬错误
            raise TreeSitterMissingError(
                [f"语言 '{lang}' 的 parser 构造失败 ({e})"],
                install_cmd=f"pip install --upgrade tree-sitter {pkg_name.replace('_', '-')}") from e
    cache[lang] = parser  # 缓存到线程本地
    return parser


def verify_tree_sitter_requirements(required_langs=None):
    """开机自检: 核心包 + 全部(或指定)语言的语法包是否就绪。

    供流水线启动时调用, 依赖不齐时第一时间报错, 而不是跑到一半才炸。
    参数:
        required_langs: 需要校验的语言列表; None 则校验 TS_LANG_PKG 全部语言。
    返回:
        dict: {"ok": bool, "missing": [缺失项], "available": [可用语言],
               "install_cmd": str|None, "message": str}
    """
    from .config import TS_LANG_PKG
    langs = required_langs or sorted(TS_LANG_PKG)  # 待校验语言
    missing, available = [], []
    try:
        _ts_core()  # 核心包检查(失败会抛 TreeSitterMissingError)
    except TreeSitterMissingError as e:
        return {"ok": False, "missing": e.missing, "available": [],
                "install_cmd": e.install_cmd, "message": str(e)}
    for lang in langs:  # 逐语言检查语法包
        pkg = TS_LANG_PKG.get(lang)
        if not pkg:  # 未配置的语言跳过(不属于本检查范围)
            continue
        try:
            __import__(pkg)
            available.append(lang)
        except Exception:
            missing.append(f"{lang} (pip install {pkg.replace('_', '-')})")
    ok = not missing
    install_cmd = "pip install " + " ".join(
        TS_LANG_PKG[l] .replace("_", "-") for l in langs) if not ok else None
    msg = ("tree-sitter 依赖自检通过: " + ", ".join(available)) if ok else (
        "tree-sitter 依赖缺失, 拒绝启动: " + "; ".join(missing))
    return {"ok": ok, "missing": missing, "available": available,
            "install_cmd": install_cmd, "message": msg}


# ---------- 正则回退已移除 ----------
# 历史教训: 旧版此处有 _extract_functions_regex 正则回退, tree-sitter 语言包缺失时
# 静默启用, 其中 Python 分支 end_line=start_line(函数区间仅 1 行), 导致行级锚点
# 弱标签与跨过程传播整体失效且无告警(P0 事故)。现 tree-sitter 为硬依赖,
# 缺包直接抛 TreeSitterMissingError, 本模块不再包含任何正则切分路径。


def _first_identifier(node):
    """在函数节点(跳过函数体 compound_statement/body/block)内找首个 identifier。

    不同语言函数名所在位置不同:
        C: function_definition -> function_declarator -> declarator(identifier)
        Java/JS: 直接子节点 identifier
    用有限 DFS 跳过函数体, 找到首个 identifier 作为函数名。
    """
    stack = list(node.children)  # 从直接子节点开始
    while stack:  # BFS 式遍历
        n = stack.pop(0)  # 取队首
        if n.type in ("compound_statement", "body", "block", "statement_block"):
            continue  # 跳过函数体, 不在其中找名字
        if n.type in ("identifier", "name", "property_identifier"):
            return n  # 找到名字节点
        stack.extend(n.children)  # 否则继续向下
    return None  # 未找到


def _node_text_bytes(node, text):
    """安全取节点文本: 优先 node.text, 不可用则按字节切片回退。

    参数:
        node: tree-sitter 节点。
        text: 源代码 str(用于回退切片)。
    返回:
        str: 节点文本。
    """
    try:
        b = node.text  # 新版 tree-sitter 提供 bytes
        if b is not None:
            return b.decode("utf-8", errors="replace")
    except Exception:
        pass
    # 回退: 按字节切片(对纯 ASCII 安全, 多字节可能偏差, 仅兜底)
    return text[node.start_byte:node.end_byte]


# 函数体超过此行数视为切分异常(实测 smoke100: C++ 模板函数被 tree-sitter
# 误切到后续 5001 行 —— ssize_t handle_EINTR(T fn) 这类含未声明类型 T 的
# 模板签名, cpp parser 容错恢复时把 function_definition 范围吞到文件尾)。
_MAX_FUNC_LINES = 500  # 正常函数(含生成代码)几乎不可能超 500 行


def _truncate_func_body(body):
    """对切分异常的超长函数体做花括号匹配截断: 从签名后首个 '{' 截到匹配 '}'。

    跳过字符串/字符字面量、行注释、块注释、转义, 只数 '{' '}' 深度。
    无法闭合匹配时返回原 body(不冒险破坏, 交给上游超长守卫丢弃)。
    """
    first_brace = body.find("{")  # 签名后首个左花括号
    if first_brace == -1:
        return body
    depth = 0
    i = first_brace
    n = len(body)
    in_str = None  # 当前字符串引号('"')或字符("'")(含三引号近似按单字符处理)
    in_line_comment = False
    in_block_comment = False
    while i < n:
        ch = body[i]
        nxt = body[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
        elif in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 1
        elif in_str:
            if ch == "\\":  # 转义字符: 跳过下一字符
                i += 1
            elif ch == in_str:
                in_str = None
        else:
            if ch == "/" and nxt == "/":
                in_line_comment = True
                i += 1
            elif ch == "/" and nxt == "*":
                in_block_comment = True
                i += 1
            elif ch in ('"', "'"):
                in_str = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return body[:i + 1]  # 截到匹配 '}'
        i += 1
    return body  # 未闭合, 返回原 body


def _extract_functions_ts(text, lang):
    """tree-sitter 函数切分(唯一切分路径, 无回退)。

    返回:
        list[dict]: {name, start_line, end_line, body, signature, extraction_method}
    异常:
        TreeSitterMissingError: 依赖缺失(由 _get_parser 抛出)。
        RuntimeError: 解析异常(tree-sitter 对任意输入都有容错性, 正常不应发生;
                      一旦发生说明环境有深层问题, fail-fast 而非吞掉)。
    """
    parser = _get_parser(lang)  # 取 parser(缺依赖会抛 TreeSitterMissingError)
    if parser is None:  # 该语言未配置语法包(非受支持语言, 如 ruby/php)
        return None
    node_types = LANG_FUNC_NODETYPES.get(lang)  # 该语言的函数节点类型
    if not node_types:  # 该语言未配置函数节点
        return None
    try:
        tree = parser.parse(bytes(text, "utf-8"))  # 解析(需 bytes)
    except Exception as e:  # 解析异常: 不吞, 带上下文抛出
        snippet = text[:120].replace("\n", "\\n")
        raise RuntimeError(
            f"tree-sitter 解析失败 lang={lang} len={len(text)} "
            f"开头片段: {snippet!r}: {e}") from e
    funcs = []  # 收集函数
    root = tree.root_node  # 根节点
    # 深度遍历, 收集所有函数节点
    stack = [root]
    while stack:
        node = stack.pop()  # 取节点
        if node.type in node_types:  # 是函数节点
            # 取函数名: 在节点内(跳过函数体)找首个 identifier
            name_node = _first_identifier(node)
            name = _node_text_bytes(name_node, text) if name_node else None
            # 起止行(tree-sitter 行号从 0 开始, 转 1-based)
            start_line = node.start_point[0] + 1
            end_line = node.end_point[0] + 1
            body = _node_text_bytes(node, text)  # 函数整体文本
            # 超长守卫: 模板函数/复杂签名被 tree-sitter 误切到后续代码时,
            # 用花括号匹配截断; 截断后仍超长则丢弃(宁缺毋滥, 拒绝噪声样本)
            n_lines = body.count("\n") + 1
            if n_lines > _MAX_FUNC_LINES:
                body = _truncate_func_body(body)
                n_lines = body.count("\n") + 1
                if n_lines > _MAX_FUNC_LINES:  # 仍超长 → 丢弃该节点
                    continue
                end_line = start_line + n_lines - 1  # end_line 同步修正
            # 签名: 取函数体第一行作为签名近似
            signature = body.split("\n", 1)[0].strip()
            funcs.append({  # 记录
                "name": name or "<anon>", "start_line": start_line,
                "end_line": end_line, "body": body, "signature": signature,
                "extraction_method": "tree_sitter",  # 审计字段: 切分方式(可证无降级)
            })
            # 找到函数后仍需遍历其体以发现嵌套函数(JS/python lambda 内函数等)
        # 继续遍历子节点(无论是否函数节点, 因为可能嵌套)
        for child in node.children:
            stack.append(child)
    return funcs


def extract_functions(text, lang):
    """提取函数列表: tree-sitter 唯一切分路径(硬依赖, 无正则回退)。

    行为约定:
        - 受支持语言(TS_LANG_PKG 有配置, 如 python/c/cpp/...):
          依赖缺失抛 TreeSitterMissingError, 绝不静默降级。
        - 非受支持语言(未配置语法包, 如 ruby/php/csharp): 返回空列表,
          该文件样本在上游被跳过(属于"语言不受支持", 不是"依赖缺失")。

    返回:
        list[dict]: 函数列表(空列表表示无函数或语言不受支持)。
    """
    if not text or not lang:  # 无文本或无语言
        return []
    ts_funcs = _extract_functions_ts(text, lang)  # tree-sitter 切分(唯一路径)
    if ts_funcs is not None:  # 切分成功(空列表也算成功)
        return ts_funcs
    return []  # 语言不受支持(未配置语法包) → 无函数可提取


def _hunk_before_lines(hunk):
    """计算 hunk 中"before 侧"行号, 按语义拆为三层(对齐 PrimeVul 行级标签思想)。

    S1 修复: 原实现把"上下文行(' ')+删除行('-')"全部记为 vulnerable_lines,
    但上下文行是未改动行, 不是漏洞行, 会让模型学到"未改动上下文=漏洞"的错误信号。
    现拆为三层:
        - removed_lines: 被删除的旧行号('-'), 最强漏洞信号(漏洞代码被移除/替换)
        - context_lines: 上下文行(' '), 未改动, 仅作为"改动区域定位"参考
        - before_lines: removed + context, 用于"该改动落在哪个函数"的归因
    纯新增补丁(无 '-'): removed 为空, 漏洞是"缺失的检查", 标为 weak_signal。

    返回:
        (before_lines, removed_lines, context_lines)
    """
    old_lineno = hunk.get("old_start", 0)  # 旧行起始号(hunk 头解析得到)
    before_lines = []  # before 侧所有旧行号(上下文+删除, 用于函数归因)
    removed_lines = []  # 被删除行号(最强漏洞信号)
    context_lines = []  # 上下文行号(未改动, 非漏洞)
    for item in hunk.get("lines", []):
        kind = item.get("kind")
        if kind == " ":  # 上下文行: before 侧存在, 记录并前进
            before_lines.append(old_lineno)
            context_lines.append(old_lineno)
            old_lineno += 1
        elif kind == "-":  # 删除行: before 侧存在, 记录为 removed 并前进
            before_lines.append(old_lineno)
            removed_lines.append(old_lineno)
            old_lineno += 1
        elif kind == "+":  # 新增行: before 侧无对应行, 旧行号不动
            continue
    return before_lines, removed_lines, context_lines


def _line_to_func(funcs, lineno):
    """给定旧行号, 返回该行所属的函数(行号落在 [start,end] 内)。

    参数:
        funcs: 函数列表。
        lineno: 行号(1-based)。
    返回:
        dict 或 None。
    """
    for f in funcs:
        if f["start_line"] <= lineno <= f["end_line"]:  # 行落在函数区间内
            return f
    return None  # 不属于任何函数(可能在函数外)


def _hunk_insert_points(hunk):
    """计算 hunk 中每个连续 '+' 块在 before 侧的插入位置。

    纯新增补丁的漏洞行不在改动行里, 需要知道"检查被插到哪":
        above: '+' 块上方最近的 before 旧行号(1-based; 0 表示插在文件头)
        below: '+' 块下方最近的 before 旧行号(None 表示插到 hunk 末尾之后)
    弱信号标签(weak_label)依赖该插入点做 source/sink 反推。

    返回:
        list[dict]: [{"above": int|0, "below": int|None, "added_lines": [str]}]
    """
    old_lineno = hunk.get("old_start", 0)  # 旧行起始号
    insert_points = []  # 结果
    cur_added = []  # 当前 '+' 块内容
    cur_above = None  # 当前块上方旧行号
    for item in hunk.get("lines", []):  # 遍历 hunk 行
        kind = item.get("kind")
        if kind == "+":  # 新增行
            if not cur_added:  # 块开始: 记录上方行号
                cur_above = old_lineno - 1  # 上方最近旧行(可能为 0)
            cur_added.append(item.get("content", ""))  # 收集内容
        else:  # ' '(上下文)或 '-'(删除): 旧行号前进
            if cur_added:  # 有未收尾的 '+' 块 → 收尾, below=当前旧行号
                insert_points.append({"above": cur_above or 0,
                                      "below": old_lineno,
                                      "added_lines": cur_added})
                cur_added, cur_above = [], None
            if kind in (" ", "-"):  # 上下文/删除行才推进旧行号
                old_lineno += 1
    if cur_added:  # 末尾未收尾的 '+' 块
        insert_points.append({"above": cur_above or 0,
                              "below": None, "added_lines": cur_added})
    return insert_points


def _insert_point_to_func(before_funcs, ip):
    """判定插入点归属于哪个 before 函数(基于上下文行, 弱信号归因)。

    纯新增块没有旧行号, 用其上下文行(above/below)所属函数判定归属:
        1. below 行(下方上下文行)属于函数 F → 归 F(最常见: 检查插在函数体内)
        2. 否则 above 行属于 F → 归 F
        3. 都不属(如文件头部 include 区新增) → None
    返回:
        dict 或 None: 所属 before 函数。
    """
    if ip.get("below"):  # 先看下方行(插入块多在函数体内, 下方行同函数)
        f = _line_to_func(before_funcs, ip["below"])
        if f:
            return f
    if ip.get("above"):  # 再看上方行
        f = _line_to_func(before_funcs, ip["above"])
        if f:
            return f
    return None  # 无法归因(如纯头文件新增)


def _match_after_function(before_fn, after_funcs, after_by_name):
    """S2 修复: 为 before 漏洞函数匹配最可靠的 after 修复函数。

    原实现 after_by_name.setdefault(name, f) 取第一个同名函数, 问题:
        - 重载/C++多态/不同类同名方法会错配(取第一个)
        - 重命名修复(rename fix)直接找不到 after
    现三级匹配策略:
        1. 同名 + 位置最接近: 在同名候选中选 start_line 与 before 最接近者(处理重载)
        2. 签名相似: 无同名时, 按参数个数/返回类型/函数体结构相似度找最佳
        3. 仍无匹配: 返回 None, 标 rename_unmatched(后续可由 LLM 兜底)

    参数:
        before_fn: before 漏洞函数 dict。
        after_funcs: after 全部函数列表。
        after_by_name: after 函数按名字分组的 dict。
    返回:
        (after_fn or None, match_type): match_type 取 'name_pos'/'signature'/'unmatched'
    """
    name = before_fn["name"]
    candidates = after_by_name.get(name, [])  # 所有同名候选
    if candidates:  # 同名候选存在
        # 在同名候选中选 start_line 与 before 最接近者(处理重载/多态)
        b_start = before_fn.get("start_line", 0)
        best = min(candidates, key=lambda f: abs(f.get("start_line", 0) - b_start))
        return best, "name_pos"
    # 无同名: 用签名相似度兜底(处理重命名修复)
    best_fn, best_sim = None, 0.0
    b_sig = before_fn.get("signature", "") or ""
    b_param_n = b_sig.count(",") + (1 if "(" in b_sig and ")" in b_sig else 0)  # 粗估参数个数
    for af in after_funcs:  # 遍历所有 after 函数
        a_sig = af.get("signature", "") or ""
        a_param_n = a_sig.count(",") + (1 if "(" in a_sig and ")" in a_sig else 0)
        # 签名相似度: 参数个数差越小越好 + 函数体 Jaccard(粗略)
        param_sim = 1.0 - min(1.0, abs(b_param_n - a_param_n) / max(b_param_n, a_param_n, 1))
        b_tokens = set(before_fn.get("body", "").split())
        a_tokens = set(af.get("body", "").split())
        body_jac = (len(b_tokens & a_tokens) / len(b_tokens | a_tokens)) if (b_tokens or a_tokens) else 0.0
        sim = 0.5 * param_sim + 0.5 * body_jac  # 加权相似度
        if sim > best_sim:
            best_sim, best_fn = sim, af
    if best_fn and best_sim >= 0.5:  # 相似度阈值 0.5 才认
        return best_fn, "signature"
    return None, "unmatched"


def map_hunks_to_functions(before_raw, after_raw, hunks, lang,
                           cross_files=None, filename=None, max_hops=2,
                           allow_mixed_anchor=True, arg_select="v2",
                           hop_decay=0.6):
    """把 hunks 映射到 before/after 函数, 得到函数级与行级标签(S1+S2 修复版)。

    S1 修复: vulnerable_lines 只标 removed_lines(删除行, 最强信号);
             context_lines 单独记录(未改动, 不作漏洞行);
             纯新增补丁(removed 空)标 weak_signal=True。
    S2 修复: after 函数匹配用三级策略(同名位置/签名相似/未匹配), 不再取首个。

    参数:
        before_raw: 修复前全文。
        after_raw: 修复后全文。
        hunks: 该文件的 hunk 列表。
        lang: 语言。
        cross_files: 其他变更文件列表(每项含 new_name/before_raw/lang),
                     跨文件传播用; None/空则只做同文件传播。
        allow_mixed_anchor: False 时关闭 v2.1 混合补丁锚点放宽(消融 A1-2)。
        arg_select: caller 传播实参选污点变量策略, "v2"=证据法, "v1"=首参(消融 A1-3)。
    返回:
        dict: {vulnerable_funcs, fixed_funcs, n_changed_functions, line_labels}
    """
    before_funcs = extract_functions(before_raw or "", lang)  # 切 before 函数
    # v2.1: 跨文件函数索引 {文件名: {"lines": 行数组, "funcs": 函数列表}}
    cross_file_funcs = None
    if cross_files:
        cross_file_funcs = {}
        for cf in cross_files:
            cf_name = cf.get("new_name")
            cf_raw = cf.get("before_raw")
            if not cf_name or cf_raw is None:  # 无名/无全文不可用
                continue
            cf_lang = cf.get("lang") or lang  # 缺语言按同语言近似
            cross_file_funcs[cf_name] = {
                "lines": (cf_raw or "").splitlines(),
                "funcs": extract_functions(cf_raw or "", cf_lang),
            }
    after_funcs = extract_functions(after_raw or "", lang)  # 切 after 函数
    # after 函数按名字分组(同名列表, 不再取首个)
    after_by_name = {}
    for f in after_funcs:
        after_by_name.setdefault(f["name"], []).append(f)
    # 收集所有 hunk 的 before 侧行号(三层)
    all_before_lines = []  # 用于函数归因(上下文+删除)
    all_removed_lines = []  # 最强漏洞信号(删除行)
    all_context_lines = []  # 上下文行(未改动, 非漏洞)
    for h in hunks:
        bl, rl, cl = _hunk_before_lines(h)  # S1: 三层返回
        all_before_lines.extend(bl)
        all_removed_lines.extend(rl)
        all_context_lines.extend(cl)
    # 按行号所属函数聚合: 一个函数只要被任一 before 行命中即视为"被改"
    func_hits = {}  # name -> {"func": fn, "vul_lines": set, "removed_lines": set, "ctx_lines": set}
    order = []  # 保持函数首次出现顺序
    for ln in all_before_lines:  # 遍历每条 before 侧行号(用于归因)
        fn = _line_to_func(before_funcs, ln)  # 找所属 before 函数
        if not fn:  # 不属于任何函数(改动在函数外, 如全局宏/头文件)
            continue
        if fn["name"] not in func_hits:  # 首次命中该函数
            func_hits[fn["name"]] = {"func": fn, "vul_lines": set(),
                                     "removed_lines": set(), "ctx_lines": set()}
            order.append(fn["name"])
        func_hits[fn["name"]]["vul_lines"].add(ln)  # 改动区域(含上下文+删除)
    # 把删除行(最强信号)单独标注到对应函数
    for ln in all_removed_lines:
        fn = _line_to_func(before_funcs, ln)
        if fn and fn["name"] in func_hits:
            func_hits[fn["name"]]["removed_lines"].add(ln)
    # 把上下文行(未改动)单独标注
    for ln in all_context_lines:
        fn = _line_to_func(before_funcs, ln)
        if fn and fn["name"] in func_hits:
            func_hits[fn["name"]]["ctx_lines"].add(ln)
    vulnerable_funcs = []  # 被改的 before 函数
    fixed_funcs = []  # 对应的 after 函数
    line_labels = []  # 行级标签
    propagated_funcs = []  # v2: 跨过程传播出的"不在 diff 里"的漏洞函数
    seen_propagated = set()  # 传播函数去重(函数名, 变量)
    # 创新点1: 收集纯新增块的插入点并归因到函数(弱信号标签的数据来源)
    func_insert_points = {}  # func_name -> [insert_point, ...]
    for h in hunks:  # 遍历每个 hunk
        for ip in _hunk_insert_points(h):  # 每个 '+' 块插入点
            fn = _insert_point_to_func(before_funcs, ip)  # 归因到 before 函数
            if fn:  # 可归因才收集
                func_insert_points.setdefault(fn["name"], []).append(ip)
    # 本补丁已改函数名集合(跨过程传播的排除目标, 防重复样本)
    patch_func_names = set(order)
    for name in order:  # 按首次命中顺序输出
        hit = func_hits[name]
        fn = hit["func"]
        removed = sorted(hit["removed_lines"])  # 最强信号: 删除行
        ctx = sorted(hit["ctx_lines"])  # 上下文行(未改动)
        # S1: vulnerable_lines 只标 removed(删除行); removed 空(纯新增补丁)则标为 weak_signal
        vul_lines = removed  # 漏洞行 = 删除行(PrimeVul 思想)
        weak_signal = (len(removed) == 0)  # 无删除行 → 纯新增补丁, 弱信号
        # v2.1 混合补丁放宽: 旧条件 weak_signal 才生成锚点 →
        #   "加检查 + 顺手删一行旧逻辑"的补丁整体失去弱标签与跨过程传播。
        #   放宽为: 纯新增 OR (有插入点 且 删除行不多于新增行)。
        #   阈值 0.5: 删除占比过半视为重写式补丁, 锚点不可靠, 不生成。
        ips = func_insert_points.get(name, [])  # 该函数的插入点
        added_n = sum(len(ip.get("added_lines") or []) for ip in ips)  # 新增行数
        removed_n = len(removed)
        anchor_on_mixed = (not weak_signal and ips and added_n > 0
                           and removed_n / (removed_n + added_n) <= 0.5)
        anchor_eligible = (weak_signal and ips) or anchor_on_mixed
        # 创新点1: 弱信号函数生成锚点弱标签(source/sink 反推)
        weak_labels = None  # 非弱信号为 None
        if anchor_eligible:  # 纯新增 或 低删除占比混合补丁 → 锚点启发式生成
            if ips:  # 有可归因的插入点才生成
                # v3: 传入函数名/签名/全文件函数表, 启用 BFS 多跳传播
                # (callee_trust/caller_taint —— 漏洞函数不在 diff 里的解法;
                #  callee 方向 max_hops 跳, 默认 2, 可配 max_propagation_hops)
                weak_labels = generate_weak_labels(
                    before_raw, ips, fn["start_line"], fn["end_line"],
                    func_name=fn["name"], func_signature=fn.get("signature"),
                    all_funcs=before_funcs,
                    func_names_in_patch=patch_func_names,
                    cross_file_funcs=cross_file_funcs,
                    max_hops=max_hops, arg_select=arg_select,
                    hop_decay=hop_decay)
                if weak_labels and anchor_on_mixed:  # 审计标记: 混合补丁上的锚点
                    weak_labels["anchor_on_mixed"] = True
                # v3: 收集传播函数(打上来源函数标记, 供组装传播样本)
                for pr in (weak_labels or {}).get("propagated") or []:
                    g = pr.get("func") or {}  # 传播目标函数
                    key = (g.get("name"), pr.get("via_var"))  # 去重键
                    if not g.get("name") or key in seen_propagated:  # 无名/重复
                        continue
                    seen_propagated.add(key)  # 去重
                    propagated_funcs.append({
                        "name": g["name"],  # 函数名
                        "start_line": g.get("start_line"),
                        "end_line": g.get("end_line"),
                        "body": g.get("body"),
                        "signature": g.get("signature"),
                        "file": pr.get("file"),  # v2.1: 目标函数所在文件(跨文件传播时非空)
                        "vulnerable_lines": sorted(set(pr.get("lines") or [])),  # 传播弱标签行
                        "propagation": {  # 传播溯源(论文可审计)
                            "kind": pr.get("kind"),  # callee_trust / caller_taint
                            "param": pr.get("param"),  # 对应形参/污点实参
                            "via_var": pr.get("via_var"),  # 被检查变量
                            "from_func": name,  # 检查所在函数(补丁函数)
                            "from_file": filename,  # v2.1: 检查所在文件
                            "cross_file": bool(pr.get("file")),  # 是否跨文件传播
                            "hop": pr.get("hop", 1),  # v3: 第几跳(消融可分离)
                            "path": pr.get("path"),  # v3: 溯源链 F→g→h
                            "confidence": pr.get("confidence"),  # v3: 跳数衰减置信
                        },
                        "hop": pr.get("hop", 1),  # v3: 顶层冗余一份(下游过滤免嵌套取值)
                        "weak_signal": True,  # 本质仍是弱信号(无删除行)
                    })
        vulnerable_funcs.append({  # 记录漏洞函数
            "name": fn["name"], "start_line": fn["start_line"],
            "end_line": fn["end_line"], "body": fn["body"],
            "signature": fn["signature"],
            "vulnerable_lines": vul_lines,  # S1: 只含删除行
            "removed_lines": removed,  # 删除行(最强信号, 与 vulnerable 同义, 保留字段)
            "context_lines": ctx,  # S1: 上下文行单独记录
            "weak_signal": weak_signal,  # S1: 纯新增补丁标记
            "weak_labels": weak_labels,  # 创新点1: 锚点弱标签(None=非弱信号)
        })
        # S2: after 函数三级匹配
        af, match_type = _match_after_function(fn, after_funcs, after_by_name)
        fixed_funcs.append({  # 记录修复函数
            "name": af["name"] if af else fn["name"],  # 重命名时用新名
            "start_line": af["start_line"] if af else None,
            "end_line": af["end_line"] if af else None,
            "body": af["body"] if af else None,
            "signature": af["signature"] if af else None,
            "match_type": match_type,  # S2: 匹配方式(name_pos/signature/unmatched)
        })
        line_labels.append({  # 行级标签
            "func_name": fn["name"],
            "vulnerable_lines": vul_lines,  # 漏洞行(仅删除行)
            "removed_lines": removed,
            "context_lines": ctx,
            "weak_signal": weak_signal,
        })
    return {  # 返回汇总
        "vulnerable_funcs": vulnerable_funcs,
        "fixed_funcs": fixed_funcs,
        "propagated_funcs": propagated_funcs,  # v2: 跨过程传播函数(不在 diff 里)
        "n_changed_functions": len(func_hits),  # 不同函数数(供大 commit 过滤)
        "line_labels": line_labels,
    }


def extract_commit_functions(files, max_hops=2, cross_file=True,
                             allow_mixed_anchor=True, arg_select="v2",
                             hop_decay=0.6):
    """对整个 commit 的所有变更代码文件做函数级/行级提取。

    参数:
        files: fetch_commit_full 产出的 files(含 before_raw/after_raw/hunks/lang)。
        max_hops: v3 多跳传播上限(默认 2; 1 = 完全退回 v2.1 一跳行为)。
        cross_file: False 时关闭 v2.1 跨文件传播(消融 A1-1)。
        allow_mixed_anchor: False 时关闭 v2.1 混合补丁锚点放宽(消融 A1-2)。
        arg_select: caller 传播实参选污点变量策略, "v2"=证据法, "v1"=首参(消融 A1-3)。
        hop_decay: v3 每跳置信度衰减系数(默认 0.6; 敏感性实验可配)。
    返回:
        list[dict]: 每文件一项 {file, lang, vulnerable_funcs, fixed_funcs, line_labels,
                    n_changed_functions}
    """
    out = []  # 输出
    total_changed_functions = 0  # 全 commit 不同函数数
    total_propagated = 0  # v2: 全 commit 传播函数数(统计用)
    # v2.1: 预筛可用文件(有 lang/hunks/全文), 跨文件传播索引的数据源
    usable = [f for f in files
              if f.get("lang") and (f.get("hunks") or [])
              and (f.get("before_raw") is not None
                   or f.get("after_raw") is not None)]
    for f in usable:  # 遍历文件
        lang = f.get("lang")
        before_raw = f.get("before_raw")
        after_raw = f.get("after_raw")
        hunks = f.get("hunks") or []
        # v2.1: 其余可用文件作为跨文件传播候选(同 commit 内的其他变更文件)
        # A1-1: cross_file=False 时不给候选, 退化为纯同文件传播
        cross_files = [g for g in usable if g is not f] if cross_file else None
        res = map_hunks_to_functions(before_raw, after_raw, hunks, lang,
                                     cross_files=cross_files,
                                     filename=f.get("new_name"),
                                     max_hops=max_hops,
                                     allow_mixed_anchor=allow_mixed_anchor,
                                     arg_select=arg_select,
                                     hop_decay=hop_decay)  # 映射(v3 多跳+衰减透传)
        out.append({  # 每文件结果
            "file": f.get("new_name"), "lang": lang,
            "vulnerable_funcs": res["vulnerable_funcs"],
            "fixed_funcs": res["fixed_funcs"],
            "propagated_funcs": res.get("propagated_funcs", []),  # v2: 传播函数
            "line_labels": res["line_labels"],
            "n_changed_functions": res["n_changed_functions"],
        })
        total_changed_functions += res["n_changed_functions"]
        total_propagated += len(res.get("propagated_funcs") or [])
    return out, total_changed_functions, total_propagated  # 每文件结果/函数数/传播数
