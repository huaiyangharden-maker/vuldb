"""弱信号(纯新增补丁)行级弱标签生成模块 v2 —— 论文创新点 1 的核心。

问题定义:
    纯新增补丁(missing-check 类漏洞, 如 CWE-862/863/20/22)没有删除行,
    removed_lines 为空 → 所有基于 diff '-' 行的行级标注方法
    (Big-Vul/LineVD/MegaVul/PrimeVul)在这类样本上无标签可给。
    但漏洞确实存在于 before 代码中: 不是"某行写错", 而是"缺失检查" ——
    source 到 sink 的路径上缺了验证。

v2 相对 v1 的四项升级(自检发现的缺陷逐项修复):
    1. 多 sink: v1 每变量只标 1 个 sink; v2 收集全部强 sink(上限 3)+首个使用。
    2. 上方回扫: 检查若加在首次使用之后, 检查点上方的使用行才是真漏洞行
       ("检查前使用"), v2 向上补扫强 sink(上限 2)。
    3. 属性 source: 检查 x.attr 时, 源头找 x 的赋值行(v1 直接漏)。
    4. 跨过程传播(彻底解决"漏洞函数不在 diff 里"):
       - callee_trust: sink 行是调用 g(x) → g 信任了未验证输入,
         g 本身无 diff 行, 但它是漏洞数据路径的一环 → 把 g 生成为
         "传播样本"(propagated), 其参数使用行作弱标签;
       - caller_taint: 被检查变量是 F 的参数(源头在调用方) → 找同文件
         F 的调用点, 调用行作传播 source, caller 生成传播样本。

标签置信度分层(供下游训练加权与论文消融):
    strong : 删除行(确定漏洞行, 传统方法已覆盖)
    anchor : source/sink 行(启发式产出, 较高置信)
    propagated : 跨过程传播行(一跳限定, 中置信, 单独可过滤)
    region : 整个改动区域(最低置信, 仅作 fallback)

每条 label_detail 含 provenance 字段(anchor_source/anchor_sink/
sink_before_check/propagated_callee/propagated_caller), 溯源到生成规则。
"""
import re  # 标准库: 锚点/赋值/使用匹配

# ---------- 检查锚点模式: 从新增行提取"被检查的变量" ----------
# 顺序即优先级(具体在前, 通用在后); 每条 = (编译正则, 捕获组号)。
# 设计要点: 函数调用式检查 "if not f(x)" 要提取参数 x(被检查的数据),
# 而非函数名 f(检查器) —— 漏洞在"数据未被验证", 数据才是锚点。
# v2.1.2: 兼容 C/C++/Java 的 if (expr) 括号语法与 ! 取反(Python 是 not)。
_CHECK_PATTERNS = [
    # assert x, msg / assert isinstance(x, T)
    (re.compile(r"\bassert\s+(?:isinstance\s*\(\s*)?([A-Za-z_]\w*)"), 1),
    # if len(x)==0 / if not any(...) / if isinstance(x,T) 等内置函数式检查 → 参数
    # v2.1.2: C 的 if (!len(x)) 也匹配
    (re.compile(r"\b(?:if|while|assert)\s*\(?\s*(?:not\s+|!\s*)?(?:len|any|all|isinstance|"
                r"callable|hasattr|str|bool|int|float)\s*\(\s*([A-Za-z_]\w*)"), 1),
    # if not f(x) / if f(x): / if (!f(x)) 一般函数调用式检查 → 提取首个参数(被检查数据)
    # 字符类含 '[' 以支持下标参数 f(x['k'])与生成器参数 f(x for x in y)
    # v2.1.2: 兼容 C 的 if (!f(x)) / if (f(x)) 括号语法
    (re.compile(r"\bif\s*\(?\s*(?:not\s+|!\s*)?[A-Za-z_]\w*\s*\(\s*([A-Za-z_]\w*)\s*[,)=\[]"), 1),
    # for x in y → 捕获 y(迭代容器: 生成器/推导式遍历的数据集合)
    # 例: set(p['id'] for p in params) 中被检查的数据是 params
    (re.compile(r"\bfor\s+[A-Za-z_]\w*\s+in\s+([A-Za-z_]\w*)"), 1),
    # if x == y / if x is None / if x in y / if x < n / if (x == y) (比较检查) → 左操作数
    # v2.1.2: 兼容 C 的 if (x == y) / if (!x == y) 括号语法
    (re.compile(r"\bif\s*\(?\s*(?:!\s*)?([A-Za-z_]\w*)\s*(?:==|!=|is\b|in\b|not\b|<|>|<=|>=)"), 1),
    # if not x: / if x: / if (!x) / if (x) (真值检查) → 变量本身
    # v2.1.2: 兼容 C 的 if (x) / if (!x) 括号语法
    (re.compile(r"\bif\s*\(?\s*(?:not\s+|!\s*)?([A-Za-z_]\w*)\s*[\):]"), 1),
    # 卫语句风格: 行首 x == None / x is None(不带 if 前缀)
    (re.compile(r"^\s*([A-Za-z_]\w*)\s*(?:==|!=)\s*None"), 1),
    # v2.1 sanitize/转换重赋值: x = f(...x...) —— 补丁新增"对 x 的清洗/转换",
    # 修复前 x 未被清洗即被使用, x 同样是被检查数据(编码/转义/反序列化类修复)。
    # 反向引用 \1: 要求同一变量名出现在实参里, 排除 total = sum(items) 等无关赋值。
    # 例: uid = int(uid) / name = html.escape(name) / data = sanitize(data)
    (re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*[A-Za-z_][\w.]*\s*\([^()]*"
                r"\b\1\b[^()]*\)"), 1),
]

# 内置名黑名单: 这些是"检查器/容器/关键字"而非"被检查的数据", 提取到要丢弃。
# 例: if set(...) 的 set 是内置类型; if len(x) 的 len 是内置函数。
_BUILTIN_NAMES = {
    "set", "list", "dict", "tuple", "str", "int", "float", "bool", "complex",
    "len", "any", "all", "isinstance", "callable", "hasattr", "getattr",
    "sorted", "reversed", "min", "max", "sum", "abs", "print", "type",
    "range", "enumerate", "zip", "map", "filter", "open", "super",
    "not", "and", "or", "in", "is", "raise", "return", "continue", "break",
    "pass", "None", "True", "False", "self", "cls",
}

# ---------- sink 提示词表: 使用行若同时命中则优先作 sink ----------
# 这些标记暗示"该行把数据送入危险/关键操作"(执行/IO/鉴权/持久化/响应)。
_SINK_HINTS = (
    "execute", "exec", "eval", "system", "popen", "subprocess", "run(",
    "open(", "write", "read", "send", "recv", "redirect", "render", "response",
    "query", "filter", "get(", "delete", "remove", "drop", "save", "update",
    "create", "auth", "login", "permission", "privilege", "token", "session",
    "cookie", "secret", "password", "key", "hash", "encrypt", "sign",
    "url", "request", "html", "template", "return",  # return x 也是使用点
)

# 跳过这些"非检查"的新增行(纯日志/文档/装饰器), 不作锚点分析
_SKIP_ADDED = re.compile(r"^\s*(?:#|//|/\*|\*|log(?:ger)?\.|print\(|@\|\"\"\"|''')")

# 函数定义/签名行模式(声明不是数据流语句, 永不作 source/sink):
# - Python: [async] def name(...
# - C 风格: [static] [inline] Type name(args) {?$   (排除 return/if 等语句行)
_DEF_LINE_RE = re.compile(
    r"^\s*(?:async\s+)?def\s+\w+"  # Python def 行
    r"|^\s*(?!return\b|if\b|while\b|for\b|switch\b|else\b|elif\b|assert\b"
    r"|case\b|do\b|sizeof\b)"
    r"[A-Za-z_][\w\s\*&:<>,]*?\s+[A-Za-z_]\w*\s*\([^;{}]*\)\s*\{?\s*$"  # C 风格签名
)


def _is_def_line(text):
    """判断是否函数定义/签名行(声明非数据流语句, 不作 source/sink)。

    动机: 签名行天然包含形参名, 且函数名常命中 sink 词表
    (如 def save_user 含 "save"、process_request 含 "request"),
    不排除会把 def 行误标为漏洞行。
    """
    return bool(_DEF_LINE_RE.match(text or ""))

# 多 sink 收集上限(v2: 每变量最多标几个强 sink, 控噪声)
_MAX_STRONG_SINKS = 3  # 向下强 sink 上限
_MAX_PRIOR_SINKS = 2   # 向上回扫强 sink 上限

# v3 多跳传播参数(BFS 沿调用链扩散)
# 注意: 默认衰减系数现由参数 hop_decay 传入(pipeline 从 config 读 hop_confidence_decay),
# 此处常量仅作向后兼容的默认值(敏感性实验可覆盖)。
_HOP_CONFIDENCE_DECAY = 0.6  # 每跳置信度衰减系数(hop1=0.6, hop2=0.36)


def extract_checked_vars(added_lines):
    """从新增行提取被检查的变量名(去重保序, 过滤内置名)。

    参数:
        added_lines: 新增行文本列表(补丁的 '+' 行内容, 不含前缀)。
    返回:
        list[str]: 被检查变量名(按首次出现顺序, 自动去重)。
    """
    vars_out = []  # 结果(保序去重)
    for ln in added_lines:  # 遍历新增行
        if not ln or _SKIP_ADDED.match(ln):  # 空行/注释/日志跳过
            continue
        # 一行可命中多个模式(例: set(p['id'] for p in params) 同时含
        # 被检查元素 p 与数据容器 params), 全部收集而非只取首个
        for pat, grp in _CHECK_PATTERNS:  # 依优先级尝试各检查模式
            m = pat.search(ln)
            if m:  # 命中即取该变量
                v = m.group(grp)
                # 内置名(set/len/...)是检查器不是数据, 丢弃
                if v and v not in _BUILTIN_NAMES and v not in vars_out:
                    vars_out.append(v)
    return vars_out


# ---------- source 匹配: 变量定义/赋值模式 ----------
# var = ... / var: T = ... / var += ... / var, other = ... (解包)
def _assignment_re(var):
    """构造"该行对 var 赋值"的正则(行首允许缩进/关键字前缀)。"""
    v = re.escape(var)  # 变量名转义(防正则特殊字符)
    # 匹配: [缩进] [for/with 等容忍] var (= | += | := | : T =) 或解包 var, ... =
    return re.compile(
        r"^\s*(?:for\s+\w+\s*,\s*)?" + v + r"\s*(?:,\s*\w+)*\s*(?::[^=]+)?(?:=|:=|\+=|-=|\*=)(?!=)")


def _var_use_re(var):
    """构造"该行出现 var"的词边界正则(供 source/sink 扫描复用)。"""
    return re.compile(r"\b" + re.escape(var) + r"\b")


def _is_sink_line(text):
    """判断一行文本是否命中 sink 词表(危险/关键操作提示)。"""
    low = text.lower()  # 小写匹配
    return any(h in low for h in _SINK_HINTS)  # 任一提示命中


def find_source_line(before_lines, anchor_line, var, max_lookback=25):
    """向上查找 var 的定义/最后赋值行(source 弱标签)。

    v2 升级: 检查若为属性访问(x.attr), 亦匹配 x 的赋值行
    (源头是 x 的构造处, attr 通常无独立赋值行)。
    参数:
        before_lines: before 全文按行数组(索引 0 = 第 1 行)。
        anchor_line: 检查插入位置(上方最近旧行号)。
        var: 被检查变量名。
        max_lookback: 最多向上看多少行(防跨函数误配)。
    """
    assign = _assignment_re(var)  # 该变量的赋值正则
    hi = min(anchor_line, len(before_lines))  # 扫描上界(插入点上方行)
    lo = max(0, hi - max_lookback)  # 扫描下界(限回看)
    for i in range(hi - 1, lo - 1, -1):  # 从近到远向上
        if assign.search(before_lines[i]):  # 该行对 var 赋值
            return i + 1  # 返回 1-based 行号
    return None  # 函数内未找到定义(可能是参数/全局变量)


def find_sink_line(before_lines, anchor_line, var, func_end, max_lookahead=25):
    """向下查找 var 的使用行(单 sink, 保留 v1 行为供兼容/单测)。

    返回:
        (line_no, is_strong_sink): 行号(1-based)与是否强 sink; 找不到返回 (None, False)。
    """
    sinks = find_sink_lines(before_lines, anchor_line, var, func_end,
                            max_lookahead)  # v2 多 sink 收集
    if not sinks:  # 无任何使用
        return None, False  # 无 sink
    # 单 sink 语义: 优先返回首个强 sink, 否则首个一般使用
    for ln, strong in sinks:  # 按行序
        if strong:  # 首个强 sink
            return ln, True
    return sinks[0][0], False  # 无强 sink → 首个使用


def find_sink_lines(before_lines, anchor_line, var, func_end, max_lookahead=25):
    """v2: 向下收集 var 的多个 sink 使用行(强 sink 优先, 全部保留)。

    收集策略(上限控噪声):
        - 全部"含 var 且命中 sink 词表"的强 sink 行(最多 _MAX_STRONG_SINKS)
        - 若无任何强 sink: 保留首个一般使用行(弱证据好过没有)
    返回:
        list[(line_no, is_strong)]: 按行号升序。
    """
    use_re = _var_use_re(var)  # var 的使用匹配
    lo = max(anchor_line - 1, 0)  # 扫描起点(插入点下方行, 转数组索引)
    hi = min(func_end, lo + max_lookahead)  # 扫描上界(不超函数体)
    strong_sinks = []  # 强 sink 行(命中词表)
    first_use = None  # 首个一般使用行
    for i in range(lo, hi):  # 从近到远向下
        ln = before_lines[i]  # 该行文本
        if _is_def_line(ln):  # 签名行不是数据流语句
            continue
        if use_re.search(ln):  # 包含 var
            if _is_sink_line(ln):  # 命中 sink 词表 → 强 sink
                strong_sinks.append((i + 1, True))  # 记录(1-based)
                if len(strong_sinks) >= _MAX_STRONG_SINKS:  # 达上限
                    break  # 提前结束(噪声控制)
            elif first_use is None:  # 记住首个一般使用点
                first_use = i + 1
    if strong_sinks:  # 有强 sink → 只返回强 sink(精确)
        return sorted(strong_sinks)  # 行号排序
    return [(first_use, False)] if first_use else []  # 无强 sink 用首个使用


def find_prior_sink_lines(before_lines, anchor_line, var, func_start,
                          max_lookback=15):
    """v2: 向上回扫"检查点上方"的强 sink 行(sink_before_check)。

    动机: 补丁不一定把检查加在首次使用之前; 若检查加在使用之后,
    检查点上方的使用行在修复前消费了未验证数据 —— 恰是最危险的漏洞行,
    v1 完全漏掉。上限 _MAX_PRIOR_SINKS 控噪声。
    返回:
        list[int]: 上方强 sink 行号(升序, 最多 2 个)。
    """
    use_re = _var_use_re(var)  # var 的使用匹配
    hi = min(anchor_line, len(before_lines))  # 扫描上界(检查点上方行)
    # 下界: 排除函数签名行(index func_start-1 即 def 行, 声明不是数据流语句)
    lo = max(func_start, hi - 1 - max_lookback)
    out = []  # 上方强 sink 行号
    for i in range(hi - 1, lo - 1, -1):  # 从近到远向上
        ln = before_lines[i]  # 该行文本
        if _is_def_line(ln):  # 签名行不是数据流语句
            continue
        if use_re.search(ln) and _is_sink_line(ln):  # 含 var 且强 sink
            out.append(i + 1)  # 记录(1-based)
            if len(out) >= _MAX_PRIOR_SINKS:  # 达上限
                break  # 提前结束
    return sorted(out)  # 升序返回


# ---------- v2 跨过程传播: 解析辅助 ----------

def _split_top_level(s):
    """按顶层逗号切分(忽略括号/引号内逗号)。

    用途: 解析调用实参列表 g(a, f(b, c)) → ["a", " f(b", " c)"] 顶层三段,
    以及函数签名参数列表。括号深度计数 + 引号状态机, C/Python 通用。
    """
    parts = []  # 顶层分段
    depth = 0  # 括号深度
    cur = []  # 当前分段字符
    quote = None  # 当前引号字符(None=不在引号内)
    for ch in s:  # 逐字符
        if quote:  # 在引号内
            cur.append(ch)  # 原样收集
            if ch == quote:  # 引号闭合
                quote = None
            continue
        if ch in "\"'":  # 引号开启
            quote = ch  # 记录引号类型
            cur.append(ch)
            continue
        if ch in "([{":  # 括号加深
            depth += 1
        elif ch in ")]}":  # 括号变浅
            depth -= 1
        if ch == "," and depth == 0:  # 顶层逗号 → 切分
            parts.append("".join(cur))  # 收段
            cur = []  # 重开
        else:
            cur.append(ch)  # 收字符
    if cur:  # 末段
        parts.append("".join(cur))
    return parts  # 返回顶层分段


def _param_names(signature):
    """从函数签名解析参数名列表(C/Python 通用近似)。

    例: "def f(a, b=1, *args)" → ["a", "b"]
        "int f(int a, char *b)" → ["a", "b"]
    实现: 取首个括号内顶层分段, 每段取"最后一个标识符"(C 的类型在左,
    名在右; Python 的默认值在右, 名在左 —— 取段内全部标识符,
    Python 段 "b=1" 取首标识符 b, C 段 "char *b" 取尾标识符 b:
    统一策略: 段内只含 1 个标识符直接用; 多个则取首(Python)或尾(C,
    按是否含类型关键字启发)。为稳健, 优先取"最后一个纯小写标识符"。
    """
    if not signature:  # 空签名
        return []
    m = re.search(r"\(([^)]*)\)", signature)  # 首个括号组
    if not m:  # 无参数列表
        return []
    names = []  # 参数名列表
    for seg in _split_top_level(m.group(1)):  # 顶层分段
        ids = re.findall(r"[A-Za-z_]\w*", seg)  # 段内全部标识符
        if not ids:  # 空段(如 void)
            continue
        # 启发: 段内多个标识符时, 取最后一个(覆盖 "char *b" 与 "b=1" 两种主流)
        cand = ids[-1] if len(ids) > 1 else ids[0]
        if cand in _BUILTIN_NAMES and len(ids) > 1:  # 尾名是类型名(C 风格无名参)
            cand = ids[0]  # 退回首名
        names.append(cand)  # 收录
    # v2.1.1: 剥离方法隐式首参(Python self/cls, Java/C++ this)——
    # 调用侧实参不含隐式参数, 不剥离会让 arg_idx 系统性右移一位:
    # callee_trust 把污点错配到 self(其使用行遍布方法体 → 传播标签大面积误标),
    # caller_taint 则因 var_idx 超出实参数而直接失配漏传播。
    if names and names[0] in ("self", "cls", "this"):
        names = names[1:]
    return names


def _extract_call_args(line_text, func_name):
    """提取 line 中 func_name(...) 的完整实参串(括号深度配对, 支持嵌套)。

    旧正则 \\([^()]*\\) 遇到嵌套调用 F(get_uid(req)) 直接失配(整串无实参),
    本函数用深度计数取到平衡的右括号, 嵌套表达式实参可完整提取。

    返回:
        str 或 None: 实参串(去外层括号); 无调用/括号不闭合(跨行)返回 None。
    """
    m = re.search(r"\b" + re.escape(func_name) + r"\s*\(", line_text)
    if not m:  # 无调用点
        return None
    start = m.end()  # '(' 之后位置
    depth = 1  # 括号深度(已进入一层)
    i = start
    while i < len(line_text) and depth > 0:  # 深度配对扫描
        c = line_text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        i += 1
    if depth != 0:  # 不闭合(跨行调用) → 放弃
        return None
    return line_text[start:i - 1]  # 去掉外层括号


def _calls_with_var(line_text, var):
    """找出该行中"实参含 var 的函数调用"列表。

    返回:
        list[(callee_name, arg_index)]: 被调函数名与 var 所在实参位置(0-based)。
    排除: 内置名(不是同文件函数)、var 自身的属性访问。
    """
    out = []  # (callee, arg_index) 结果
    # 匹配 形如 name( ... ) 的调用点(不匹配关键字 if/for/while/return)
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(([^()]*)\)", line_text):
        callee = m.group(1)  # 被调名
        if callee in _BUILTIN_NAMES:  # 内置/关键字跳过
            continue
        if callee in ("if", "for", "while", "return", "assert", "elif",
                      "switch", "catch", "sizeof", "def", "class"):  # 关键字跳过
            continue
        args = _split_top_level(m.group(2))  # 顶层实参分段
        for idx, a in enumerate(args):  # 找 var 所在实参位置
            if _var_use_re(var).search(a):  # 该实参含 var
                out.append((callee, idx))  # 记录(名, 位置)
                break  # 每个调用只记一次
    return out


def propagate_callee(before_lines, all_funcs, func_names_in_patch,
                     sink_line, var, max_lines=4, cross_file_funcs=None):
    """v2 跨过程传播之一: callee_trust(被调函数信任未验证输入)。

    场景: 补丁在 F 中给 var 加了检查, 而 var 随后被传给同文件的 g(...) ——
    修复前 g 收到的是未验证数据, g 内部对该参数的使用即漏洞数据路径;
    g 本身没有任何 diff 行(传统数据集完全看不见它)。

    v2.1 跨文件: g 不在当前文件时, 在 cross_file_funcs(同 commit 其他变更
    文件)中解析 —— handler.py 加检查、models.py 的 save_user 信任未验证
    输入是真实项目最常见分层。防噪声约束: 目标函数名必须在全部候选文件
    中唯一(重名放弃, 防挂错函数体)。

    实现(位置匹配, 确定性一跳):
        1. sink 行解析出调用 g(...), var 是第 idx 个实参;
        2. 在 all_funcs 中找 g(排除本补丁已改函数, 避免重复样本);
        3. 用 g 的签名解析第 idx 个形参名 p;
        4. 在 g 体内找 p 的使用行: 强 sink 优先(最多 max_lines 行)。
    参数:
        before_lines: before 全文行数组。
        all_funcs: 同文件全部函数(extract_functions 产出)。
        func_names_in_patch: 本补丁已改函数名集合(传播目标排除之)。
        sink_line: sink 使用行行号(1-based)。
        var: 被检查变量名。
        max_lines: 传播标签行数上限。
        cross_file_funcs: {文件名: {"lines": 行数组, "funcs": 函数列表}},
                          跨文件传播候选; None 只做同文件传播。
    返回:
        list[dict]: [{"func": g函数dict, "lines": [行号], "param": p,
                      "kind": "callee_trust", "via_var": var,
                      "file": 文件名或None(跨文件时非空)}]
        找不到合适 callee 返回 []。
    """
    if not (1 <= sink_line <= len(before_lines)):  # 行号越界
        return []
    line_text = before_lines[sink_line - 1]  # sink 行文本
    calls = _calls_with_var(line_text, var)  # 实参含 var 的调用
    if not calls:  # 无调用(纯变量使用/属性访问)
        return []
    by_name = {f.get("name"): f for f in all_funcs if f.get("name")}  # 名→函数
    # v2.1: 跨文件名→(文件名, 函数) 索引; 重名(多文件定义)不收录(防挂错)
    cross_by_name = {}
    if cross_file_funcs:
        for fname, fc in cross_file_funcs.items():
            for f in fc.get("funcs") or []:
                n = f.get("name")
                if not n:
                    continue
                if n in cross_by_name:  # 已有 → 重名, 标记歧义
                    cross_by_name[n] = ("__ambiguous__", None)
                else:
                    cross_by_name[n] = (fname, f)
    results = []  # 传播结果
    for callee, arg_idx in calls:  # 逐调用
        g = by_name.get(callee)  # 同文件函数
        target_file = None  # 目标函数所在文件(同文件为 None)
        g_lines = before_lines  # 目标函数所在文件的行数组
        if g is None and cross_by_name.get(callee):  # v2.1: 同文件无 → 跨文件找
            fname, fg = cross_by_name[callee]
            if fname == "__ambiguous__":  # 重名歧义 → 放弃(防挂错)
                continue
            g = fg
            target_file = fname
            g_lines = cross_file_funcs[fname]["lines"]
        if g is None or callee in func_names_in_patch:  # 找不到/已在补丁里 → 跳过
            continue
        params = _param_names(g.get("signature") or "")  # g 的形参名
        if arg_idx >= len(params):  # 实参位置超出形参(默认参/可变参) → 放弃精确匹配
            continue
        p = params[arg_idx]  # 对应形参名
        # 在 g 体内找 p 的使用行(强 sink 优先)
        use_re = _var_use_re(p)  # p 的使用匹配
        g_lo, g_hi = g["start_line"], g["end_line"]  # g 的行区间
        strong, first = [], None  # 强 sink 行/首使用行
        for i in range(g_lo - 1, min(g_hi, len(g_lines))):  # 扫 g 体(目标文件的行)
            ln = g_lines[i]  # 行文本
            if _is_def_line(ln):  # 签名行不是数据流语句(g 的 def 行含形参名+函数名, 易误命中)
                continue
            if use_re.search(ln):  # 含 p
                if _is_sink_line(ln):  # 强 sink 优先
                    strong.append(i + 1)
                elif first is None:  # 记首使用
                    first = i + 1
        lines = strong[:max_lines] if strong else ([first] if first else [])  # 选行
        if lines:  # 有可标行才产出
            results.append({"func": g, "lines": sorted(set(lines)),
                            "param": p, "kind": "callee_trust",
                            "via_var": var, "file": target_file})
    return results


def propagate_caller(before_lines, all_funcs, func_names_in_patch,
                     func_name, func_signature, var, max_callers=2,
                     cross_file_funcs=None, arg_select="v2"):
    """v2 跨过程传播之二: caller_taint(调用方传入未验证数据)。

    场景: 被检查变量 var 是 F 的形参(函数体内找不到赋值源头) ——
    修复前脏数据来自 F 的调用方: 调用行传入的实参即污点源头,
    caller 函数是漏洞数据路径上游(同样无 diff 行, 传统方法看不见)。

    v2.1 升级:
        - 表达式实参: F(get_uid(req)) 这类实参, 旧版只标调用行;
          现在提取实参里的候选变量, 并回扫 caller 体内的赋值源头行
          (污点流从"入口"延伸到"源头")。
        - 跨文件调用点: F 的调用方在 commit 内其他变更文件时同样传播
          (防噪声: 调用点所在文件的所有函数名须与 F 无重名歧义)。

    arg_select(消融 A1-3):
        "v2"(默认): 表达式实参用证据法选污点变量(体内有赋值源头者优先),
                     并回扫 caller 体内污点源头行(extra_lines)。
        "v1": 退回 v1 首参策略 —— 直接取实参第一个非内置标识符,
              不做证据选择, 也不回扫源头行(只标调用行)。

    实现(确定性一跳):
        1. 在同文件 + 跨文件候选中找 F 的调用点(排除 def 行与 F 体内自递归);
        2. 用形参位置匹配出 caller 侧的污点实参变量名;
        3. 标 caller 的调用行(污点入口), 表达式实参再回扫源头行;
          上限 max_callers 个 caller。
    返回:
        list[dict]: [{"func": caller函数dict, "lines": [行号], "param": 污点实参名,
                      "kind": "caller_taint", "via_var": var,
                      "file": 文件名或None(跨文件时非空)}]
    """
    params = _param_names(func_signature or "")  # F 的形参名
    if var not in params:  # var 不是 F 的形参 → 不适用本传播
        return []
    var_idx = params.index(var)  # var 的形参位置
    call_re = re.compile(r"\b" + re.escape(func_name) + r"\s*\(")  # F 调用点
    results = []  # 传播结果
    # v2.1: 扫描域 = 同文件 + 跨文件候选(同文件优先, 顺序保证确定性)
    scan_domains = [(None, before_lines, all_funcs)]
    if cross_file_funcs:
        for fname, fc in cross_file_funcs.items():
            scan_domains.append((fname, fc.get("lines") or [],
                                 fc.get("funcs") or []))
    for target_file, dom_lines, dom_funcs in scan_domains:  # 逐扫描域
        if len(results) >= max_callers:  # 总上限(控噪声)
            break
        for i, ln in enumerate(dom_lines, 1):  # 域内全文找调用点
            if len(results) >= max_callers:  # 上限(控噪声)
                break
            if call_re.search(ln):  # 该行调用了 F
                # 排除定义行(def F(...)/返回类型行)
                if re.search(r"\bdef\s+" + re.escape(func_name) + r"\b", ln):  # def 行
                    continue
                caller = None  # 该行所属函数
                for f in dom_funcs:  # 行号归属
                    if f["start_line"] <= i <= f["end_line"]:
                        caller = f
                        break
                if not caller or caller.get("name") == func_name:  # 不在函数内/自递归
                    continue
                if caller.get("name") in func_names_in_patch:  # caller 已在补丁里 → 跳过
                    continue
                # 解析调用实参, 取第 var_idx 个 → caller 侧污点变量名
                # v2.1: 括号深度配对提取(支持 F(get_uid(req)) 嵌套实参)
                argstr = _extract_call_args(ln, func_name)
                taint_var = None  # 污点实参名
                extra_lines = []  # v2.1: 表达式实参的源头行
                if argstr is not None:  # 有实参列表
                    args = _split_top_level(argstr)  # 顶层分段
                    if var_idx < len(args):  # 位置可匹配
                        ids = re.findall(r"[A-Za-z_]\w*", args[var_idx])  # 实参标识符
                        cands = [x for x in ids if x not in _BUILTIN_NAMES]  # 非内置候选
                        if arg_select == "v1":  # A1-3: v1 首参策略
                            # 直接取第一个非内置标识符, 不做证据选择/源头回扫
                            taint_var = cands[0] if cands else None
                        elif len(ids) == 1 and ids[0] not in _BUILTIN_NAMES:
                            taint_var = ids[0]  # 纯变量实参 → 污点变量名
                            # v2.1: 回扫 caller 体内 taint_var 的赋值源头
                            src = find_source_line(dom_lines, i, taint_var,
                                                   max_lookback=15)
                            if (src and caller["start_line"] <= src
                                    <= caller["end_line"]):  # 源头在 caller 体内
                                extra_lines.append(src)  # 污点源头行
                        elif ids:  # v2.1: 表达式实参 → 证据法选候选变量
                            # 候选 = 非内置标识符; 优先取"体内有赋值源头"的
                            # (函数名 get_uid/属性名 name 通常无赋值行, 被自然淘汰)
                            for cand in cands:  # 逐候选找证据
                                src = find_source_line(dom_lines, i, cand,
                                                       max_lookback=15)
                                if (src and caller["start_line"] <= src
                                        <= caller["end_line"]):  # 有源头 → 采纳
                                    taint_var = cand
                                    extra_lines.append(src)  # 污点源头行
                                    break
                            if not taint_var and cands:  # 都无源头 → 退回首候选
                                taint_var = cands[0]
                lines = sorted(set([i] + extra_lines))  # 调用行 + 源头行
                results.append({"func": caller, "lines": lines,  # 污点入口+源头
                                "param": taint_var or "(expr)",
                                "kind": "caller_taint", "via_var": var,
                                "file": target_file})
    return results


def _build_func_index(before_lines, all_funcs, cross_file_funcs):
    """v3 多跳: 统一的函数名解析索引。

    返回:
        dict: 名字 -> (文件名|None, 函数dict, 该文件的行数组)
    规则(与 v2.1 一跳传播相同, 供 BFS 全程复用):
        - 同文件函数优先(同名覆盖跨文件);
        - 跨文件重名(多文件定义)不收录(防挂错函数体);
        - 解析不到的名字不在索引里(调用点放弃)。
    """
    index = {}  # 名字 -> (file|None, func, lines)
    for f in (all_funcs or []):  # 同文件全部收录
        n = f.get("name")
        if n and n not in index:
            index[n] = (None, f, before_lines)
    if cross_file_funcs:  # 跨文件候选
        cross_names = {}  # 名字 -> 条目(重名标记歧义)
        for fname, fc in cross_file_funcs.items():
            for f in fc.get("funcs") or []:
                n = f.get("name")
                if not n:
                    continue
                if n in cross_names:  # 多文件重名 → 歧义
                    cross_names[n] = ("__ambiguous__", None, None)
                else:
                    cross_names[n] = (fname, f, fc.get("lines") or [])
        for n, entry in cross_names.items():  # 不覆盖同文件, 歧义丢弃
            if n not in index and entry[0] != "__ambiguous__":
                index[n] = entry
    return index


def _scan_param_uses(g_lines, g, param, strong_only):
    """v3 多跳: 扫描目标函数体内 param 的使用行。

    参数:
        g_lines: 目标函数所在文件行数组。
        g: 目标函数 dict(start_line/end_line)。
        param: 形参名。
        strong_only: True 只收强 sink 行(hop>=2 的控噪声模式);
                     False 兼容旧一跳行为(强 sink 优先, 无则首使用)。
    返回:
        (strong_lines, first_use): 强 sink 行列表与首个一般使用行(1-based)。
    """
    use_re = _var_use_re(param)
    strong, first = [], None
    for i in range(g["start_line"] - 1, min(g["end_line"], len(g_lines))):
        ln = g_lines[i]
        if _is_def_line(ln):  # 签名行不是数据流语句
            continue
        if use_re.search(ln):
            if _is_sink_line(ln):
                strong.append(i + 1)
            elif first is None:
                first = i + 1
    return strong, first


def propagate_multihop(before_lines, all_funcs, func_names_in_patch,
                       sink_line, var, max_hops=2, max_results=4,
                       max_lines=4, cross_file_funcs=None, hop_decay=0.6):
    """v3: BFS 多跳跨过程传播(callee 方向, 论文创新点1的覆盖面扩展)。

    动机: v2.1 的 callee_trust 只做一跳 —— F 加检查, var 传给 g 就停;
    但真实项目分层常见 handler → service → dao 三层, 污点要传两跳才到
    执行点(handler.py 加检查, models.py 转手, db.py 才是真 sink)。

    传播过程(BFS, 每跳参数位置匹配):
        hop1: F 的 sink 行调用 g(...), var 是第 idx 实参 → g 的第 idx 形参
              使用行(与 v2.1 propagate_callee 等价, 完全兼容);
        hop2: g 体内形参又被传给 h(...) → h 的形参使用行(新增收获)。

    四道噪声闸门(没有它们多跳误报会爆炸):
        1. 深度上限 max_hops(默认 2, 可配 max_propagation_hops);
        2. 每跳置信度 ×_HOP_CONFIDENCE_DECAY 衰减, hop 字段写入样本
           (下游可按 hop 独立过滤, 论文消融实验直接用);
        3. hop>=2 只认强 sink 行(命中 _SINK_HINTS 词表), 一般使用行
           不再作标签(只作下一跳的种子线索);
        4. visited 集合防环(自递归/互相调用不重复访问);
           同 (文件,函数,形参) 去重; max_results 总量上限;
           补丁已改函数不参与(防重复样本)。

    参数:
        before_lines: before 全文行数组。
        all_funcs: 同文件全部函数。
        func_names_in_patch: 本补丁已改函数名集合(排除目标)。
        sink_line: 锚点 sink 使用行(1-based)。
        var: 被检查变量名。
        max_hops: 最大跳数(默认 2)。
        max_results: 传播结果总量上限。
        max_lines: 每函数标签行数上限。
        hop_decay: 每跳置信度衰减系数(默认 0.6; 敏感性实验可配)。
        cross_file_funcs: 跨文件传播候选(v2.1 同款结构)。
    返回:
        list[dict]: 每项 {func, lines, param, kind, via_var, file,
                          hop, path, confidence}
        path 为溯源链 [{"func": 名, "file": 文件|None, "var": 变量}, ...]
    """
    if not (1 <= sink_line <= len(before_lines)):  # 行号越界
        return []
    index = _build_func_index(before_lines, all_funcs, cross_file_funcs)  # 解析索引
    results = []  # 传播结果
    visited = set()  # 已访问 (文件, 函数名, 形参) —— 防环/去重
    # BFS 队列: (callee 名, 实参位置, 当前携带变量, hop, 溯源链前缀)
    seeds = _calls_with_var(before_lines[sink_line - 1], var)  # 第 1 跳种子
    frontier = [(callee, arg_idx, var, 1,
                 [{"func": None, "file": None, "var": var}])  # 锚点起点
                for callee, arg_idx in seeds]
    while frontier and len(results) < max_results:  # 逐层扩散
        callee, arg_idx, carry_var, hop, path = frontier.pop(0)
        entry = index.get(callee)  # 名字解析
        if entry is None:  # 解析不到(内置/外部库函数) → 放弃
            continue
        target_file, g, g_lines = entry
        if callee in (func_names_in_patch or set()):  # 补丁已改 → 跳过
            continue
        params = _param_names(g.get("signature") or "")  # g 的形参
        if arg_idx >= len(params):  # 位置超形参(默认参/可变参) → 放弃
            continue
        p = params[arg_idx]  # 对应形参
        vkey = (target_file, callee, p)
        if vkey in visited:  # 环/重复 → 跳过
            continue
        visited.add(vkey)
        # 扫描 g 体内 p 的使用行(hop>=2 只认强 sink 控噪声)
        strong, first = _scan_param_uses(g_lines, g, p, strong_only=(hop >= 2))
        if hop == 1:  # 一跳兼容旧行为: 强 sink 优先, 无则首使用
            lines = strong[:max_lines] if strong else ([first] if first else [])
        else:  # 多跳: 只标强 sink
            lines = strong[:max_lines]
        if lines:  # 有可标行才产出
            results.append({
                "func": g, "lines": sorted(set(lines)),
                "param": p, "kind": "callee_trust",
                "via_var": carry_var,  # 本跳携带变量(hop1=锚点变量, hop2=上一跳形参)
                "file": target_file, "hop": hop,
                "path": path + [{"func": callee, "file": target_file, "var": p}],
                "confidence": round(hop_decay ** hop, 3),  # 每跳 ×hop_decay 衰减(敏感性实验可配)
            })
        # 下一跳种子: g 体内含 p 的行上"实参含 p 的调用"
        if hop < max_hops and len(results) < max_results:
            use_re = _var_use_re(p)
            next_path = path + [{"func": callee, "file": target_file, "var": p}]
            for i in range(g["start_line"] - 1, min(g["end_line"], len(g_lines))):
                ln = g_lines[i]
                if _is_def_line(ln) or not use_re.search(ln):
                    continue
                for callee2, idx2 in _calls_with_var(ln, p):
                    frontier.append((callee2, idx2, p, hop + 1, next_path))
    return results


def generate_weak_labels(before_raw, insert_points, func_start, func_end,
                         func_name=None, func_signature=None, all_funcs=None,
                         func_names_in_patch=None, max_propagated=2,
                         cross_file_funcs=None, max_hops=2, arg_select="v2",
                         hop_decay=0.6):
    """对弱信号函数生成行级弱标签 v2(锚点 + 多 sink + 上方回扫 + 跨过程传播)。

    v2.1: 跨文件传播(cross_file_funcs) + sanitize 重赋值锚点。
    v3: callee 方向升级为 BFS 多跳(max_hops, 默认 2), 每跳置信衰减,
        hop/path/confidence 字段写入传播结果(论文消融可分离)。
        caller 方向维持一跳(上游传播噪声更高, 多跳留作后续工作)。
    (详见各 propagate_* 与 _CHECK_PATTERNS 的注释)

    参数:
        before_raw: 修复前全文(str)。
        insert_points: 该函数关联的插入点列表, 每项形如
            {"above": int|None, "below": int|None, "added_lines": [str]}。
        func_start / func_end: 函数起止行(1-based, 用于限制扫描范围)。
        func_name / func_signature: 当前函数名/签名(caller 传播用)。
        all_funcs: 同文件全部函数(跨过程传播用; None 则不传播)。
        func_names_in_patch: 本补丁已改函数名集合(传播排除, 防重复)。
        max_propagated: 每函数最多产出几个传播函数(控噪声)。
        cross_file_funcs: {文件名: {"lines": 行数组, "funcs": 函数列表}},
                          v2.1 跨文件传播候选; None 只做同文件传播。
        max_hops: v3 多跳上限(默认 2; 1 = 完全退回 v2.1 一跳行为)。
        hop_decay: v3 每跳置信度衰减系数(默认 0.6; 敏感性实验可配)。
    返回:
        dict: {checked_vars, source_lines, sink_lines, weak_label_lines,
               label_detail, propagated, method}
        - label_detail 每条含 provenance(溯源到生成规则)
        - propagated: 跨过程传播出的函数列表(每项含 func/lines/kind/file/
          hop/path/confidence), 由 function_extract 进一步组装成独立"传播样本"
        找不到任何锚点时各列表为空(propagated 也为空)。
    """
    lines = (before_raw or "").splitlines()  # before 全文行数组(索引=行号-1)
    checked = []  # 全部被检查变量(跨插入点去重)
    detail = []  # 行级来源明细(含 provenance)
    propagated = []  # 跨过程传播结果
    seen_prop = set()  # 已传播(函数名,变量)去重
    no_source_vars = []  # 找不到函数内源头的变量(caller 传播候选)
    for ip in insert_points:  # 遍历该函数的每个插入点
        added = ip.get("added_lines") or []  # 该点新增行
        vars_here = extract_checked_vars(added)  # 提取被检查变量
        for v in vars_here:
            if v not in checked:  # 跨插入点去重
                checked.append(v)
            # 插入位置: 用上方行定位(anchor=above); above 为 None 用 below-1
            # 注意 above=0(文件头插入)是合法值, 必须用 is not None 判空——
            # 旧写法 `or` 会把 0 当 falsy 吞掉, 锚点错位到 below-1
            above = ip.get("above")
            anchor = above if above is not None else \
                ((ip.get("below") or func_start) - 1)
            anchor = max(anchor, func_start)  # 不越函数上界
            # ---- source: 向上找定义/赋值行 ----
            src = find_source_line(lines, anchor, v)
            if src and func_start <= src <= func_end:  # 确认在函数体内
                detail.append({"line": src, "role": "source", "var": v,
                               "strong_sink": False,
                               "provenance": "anchor_source"})  # v2: 溯源标注
            else:  # v2: 无函数内源头 → caller 传播候选
                no_source_vars.append((v, anchor))
            # ---- sink: 向下收集多个使用行(v2 升级) ----
            below = ip.get("below") or func_end  # 下方定位起点
            if below:
                for ln, strong in find_sink_lines(lines, below, v, func_end):
                    if func_start <= ln <= func_end:  # 函数体内
                        detail.append({"line": ln, "role": "sink", "var": v,
                                       "strong_sink": strong,
                                       "provenance": "anchor_sink"})  # v2: 溯源
                        # v3: sink 行若是调用 → BFS 多跳传播(callee 方向)
                        # hop1 与 v2.1 一跳行为完全兼容, hop2+ 为新增收获
                        # v2.1: 同文件优先, 找不到再跨文件(cross_file_funcs)
                        if all_funcs is not None and len(propagated) < max_propagated:
                            for pr in propagate_multihop(
                                    lines, all_funcs,
                                    func_names_in_patch or set(),
                                    ln, v, max_hops=max_hops,
                                    cross_file_funcs=cross_file_funcs,
                                    hop_decay=hop_decay):
                                key = (pr["func"].get("name"), pr.get("via_var"))  # 去重键
                                if key not in seen_prop:  # 未传播过
                                    seen_prop.add(key)
                                    propagated.append(pr)  # 收录
            # ---- v2: 向上回扫"检查点上方"的强 sink(sink_before_check) ----
            for ln in find_prior_sink_lines(lines, anchor, v, func_start):
                detail.append({"line": ln, "role": "sink", "var": v,
                               "strong_sink": True,
                               "provenance": "sink_before_check"})  # v2: 新增
    # v2: caller 传播 —— 源头在调用方的形参变量
    # v2.1: 调用点也扫跨文件候选(cross_file_funcs)
    if all_funcs is not None and func_name and no_source_vars:
        for v, _anchor in no_source_vars:  # 逐个无源头变量
            if len(propagated) >= max_propagated:  # 传播上限
                break
            for pr in propagate_caller(lines, all_funcs,
                                       func_names_in_patch or set(),
                                       func_name, func_signature, v,
                                       cross_file_funcs=cross_file_funcs,
                                       arg_select=arg_select):
                key = (pr["func"].get("name"), v)  # 去重键
                if key not in seen_prop:  # 未传播过
                    seen_prop.add(key)
                    propagated.append(pr)  # 收录
    # 汇总: source/sink 行号列表(去重排序)
    source_lines = sorted({d["line"] for d in detail if d["role"] == "source"})
    sink_lines = sorted({d["line"] for d in detail if d["role"] == "sink"})
    weak = sorted({d["line"] for d in detail})  # 全部弱标签行
    return {
        "checked_vars": checked,  # 被检查变量
        "source_lines": source_lines,  # source 弱标签行
        "sink_lines": sink_lines,  # sink 弱标签行
        "weak_label_lines": weak,  # 最终弱标签(= source ∪ sink)
        "label_detail": detail,  # 逐行来源明细(含 provenance 溯源)
        "propagated": propagated,  # v3: 跨过程传播函数(含 hop/path/confidence)
        "method": "anchor_heuristic_v3.0",  # 版本(消融实验对齐用; v3 BFS 多跳)
    }
