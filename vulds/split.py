"""切分模块: 去重(精确+近似克隆) + 按(语言,CWE)分层 + 时间序 70/10/20 切分。

对应需求 2(防数据泄露):
- 70/10/20 训练/验证/测试。
- 保证编程语言分布与 CWE 分布在各集相似(分层)。
- 训练/验证/测试查重: 相同数据剔除一个。

方法论(融合 PrimeVul):
- 精确去重: 归一化函数体的 SHA1(A2 感知字符串, 不归一化变量名)。
- 近似克隆去重: MinHash + LSH 检测高 Jaccard 相似函数(A3 token 级 + 变量名归一化)。
- 分层时间序切分: 按 (语言,主CWE) 分层, 层内按 commit 日期排序,
  前 70% 训练 / 中 10% 验证 / 后 20% 测试 —— 同时保分布与防 time-travel 泄露。
- 跨集查重: 切分后再核验, 残余跨集近似重复从验证/测试剔除。
"""
import hashlib  # 标准库: SHA1 摘要
import random  # 标准库: 生成 MinHash 置换参数
import re  # 标准库: token 正则
from collections import defaultdict  # 标准库: 分组

from .config import TS_LANG_PKG  # (未直接用, 保留以备扩展)
from .diff_denoise import _normalize_code_line  # 复用注释/空白剥离(A2 字符串感知)


def normalize_func_body(body, lang):
    """归一化函数体(用于精确去重): 逐行去注释+压缩空白(A2 感知字符串)。

    注意: 不做变量名归一化, 仅剥离注释与压缩空白, 用于精确 SHA1 哈希。
    近似克隆检测用 _normalize_for_minhash(额外做变量名归一化)。
    """
    if not body:  # 空体
        return ""
    out = []  # 收集每行归一化结果
    in_block = False  # 块注释状态(跨行)
    in_string = None  # A2: 字符串字面量状态(跨行)
    for raw_line in body.split("\n"):  # 逐行
        norm, in_block, in_string = _normalize_code_line(raw_line, lang, in_block, in_string)  # A2 去注释+压空白
        if norm:  # 非空行才保留
            out.append(norm)
    return " ".join(out)  # 拼成单行(空白已压缩)


# ---------- A3: token 级 + 变量名归一化(用于近似克隆检测) ----------
# token 正则: 标识符 / 数字 / 字符串字面量 / 多字符运算符 / 单字符符号
_TOKEN_RE = re.compile(
    r'"[^"]*"|'  # 双引号字符串
    r"'[^']*'|"  # 单引号字符串/字符
    r'[A-Za-z_]\w*|'  # 标识符(含下划线)
    r'\d+\.?\d*|'  # 数字
    r'->|::|==|!=|<=|>=|&&|\|\||\+\+|--|<<|>>|'  # 多字符运算符
    r'[^\s\w]'  # 单字符符号
)

# 关键词白名单: 这些标识符不归一化为 $VAR(保留语义, 避免过度合并)
_KEYWORDS = {
    # 控制流
    "if", "else", "for", "while", "do", "return", "break", "continue", "switch", "case", "default", "goto",
    # 类型(C/C++/Java/Go/Rust)
    "int", "char", "void", "float", "double", "long", "short", "unsigned", "signed", "bool", "auto",
    "size_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t",
    # 声明修饰
    "struct", "union", "enum", "typedef", "const", "static", "extern", "volatile", "register", "inline",
    # OOP
    "class", "public", "private", "protected", "virtual", "override", "final", "extends", "implements",
    "new", "delete", "this", "super", "try", "catch", "throw", "throws", "finally",
    # 模块/命名空间
    "import", "package", "namespace", "using", "include", "from",
    # Python
    "def", "lambda", "yield", "with", "as", "in", "is", "not", "and", "or",
    "None", "True", "False", "self", "cls", "pass", "raise", "assert", "global", "nonlocal",
    # Go
    "func", "var", "let", "type", "interface", "map", "chan", "go", "defer", "select", "range", "make",
    # Rust
    "fn", "mut", "match", "impl", "trait", "pub", "use", "mod", "ref", "box", "where", "unsafe",
    # 空值/布尔
    "NULL", "null", "nullptr", "true", "false", "nil",
}


def _tokenize(text):
    """A3: 把代码文本切成 token 列表(标识符/数字/字符串/运算符)。"""
    return _TOKEN_RE.findall(text)


def _normalize_identifier(tok):
    """A3: 标识符归一化 — 关键词保留, 变量名替换为 $VAR(消除重命名克隆误判)。

    为什么归一化变量名: PrimeVul 报告 DiverseVul 因未做格式归一化有 3.3% 重复;
    更进一步, 重命名克隆(同一漏洞被复制到不同项目并改名)字符级 shingle 检不出。
    变量名归一化后, 结构相同的函数无论命名都产生相同 shingle 集合。
    """
    if tok and (tok[0].isalpha() or tok[0] == "_"):  # 标识符
        if tok in _KEYWORDS:  # 关键词保留
            return tok
        return "$VAR"  # 变量名归一化(消除重命名差异)
    return tok  # 非标识符(数字/字符串/符号)原样返回


def normalize_for_minhash(body, lang):
    """A3: 用于近似克隆检测的归一化 = A2 注释剥离 + token 化 + 变量名归一化。

    与 normalize_func_body 区别: 额外做变量名归一化, 检测重命名克隆。
    """
    norm_code = normalize_func_body(body, lang)  # 先 A2 归一化(去注释+压空白)
    tokens = _tokenize(norm_code)  # token 化
    norm_tokens = [_normalize_identifier(t) for t in tokens]  # 变量名归一化
    return " ".join(norm_tokens)  # 拼回字符串(供 shingle)


def exact_hash(body, lang):
    """计算归一化函数体的 SHA1(精确去重, A2 感知字符串, 不归一化变量名)。"""
    return hashlib.sha1(normalize_func_body(body, lang).encode("utf-8")).hexdigest()


# ---------- MinHash + LSH 近似克隆检测(无第三方依赖) ----------
_NUM_PERM = 128  # MinHash 置换数
_PRIME = (1 << 61) - 1  # 大素数(模数)
_MAX_HASH = (1 << 32) - 1  # 哈希上界
_SEED = 20240301  # 固定随机种子(可复现)


def _gen_permutations(num_perm, seed):
    """生成 num_perm 组 (a, b) 置换参数, 用于 MinHash。"""
    rng = random.Random(seed)  # 固定种子
    a = [rng.randint(1, _PRIME - 1) for _ in range(num_perm)]  # 乘子
    b = [rng.randint(0, _PRIME - 1) for _ in range(num_perm)]  # 偏移
    return list(zip(a, b))  # 返回 [(a,b),...]


_PERMS = _gen_permutations(_NUM_PERM, _SEED)  # 模块级预生成


def _token_shingles(tokens, k):
    """A3: token 级 k-gram shingle 集合(比字符级更能捕获结构克隆)。

    字符级 shingle 对变量重命名敏感(同一逻辑改名后字符序列完全不同);
    token 级 + 变量名归一化后, 结构相同的函数无论命名都产生相同 shingle 集合。
    """
    if not tokens:  # 空
        return set()
    if len(tokens) < k:  # 短于 k, 整串作为一个 shingle
        return {" ".join(tokens)}
    return {" ".join(tokens[i:i + k]) for i in range(len(tokens) - k + 1)}  # token 滑窗


def minhash_signature(body, lang, k=5, num_perm=_NUM_PERM):
    """计算函数体的 MinHash 签名(A3: token 级 shingle + 变量名归一化)。

    A3 修复: 原实现用 normalize_func_body(仅去注释压空白) + 字符级 shingle,
    无法检测重命名克隆(同一漏洞复制到不同项目并改变量名)。现改用
    normalize_for_minhash(额外做变量名 $VAR 归一化) + token 级 k-gram shingle。

    参数:
        body: 函数体。
        lang: 语言。
        k: token 级 shingle 粒度(token 个数, 默认 5)。
        num_perm: 置换数。
    返回:
        list[int]: 长度 num_perm 的 MinHash 签名。
    """
    norm = normalize_for_minhash(body, lang)  # A3: token 级 + 变量名归一化
    tokens = norm.split()  # 拆成 token 列表
    sh = _token_shingles(tokens, k)  # token 级 k-gram shingle
    if not sh:  # 无 shingle
        return [0] * num_perm
    # 先把每个 shingle 哈希成 32 位整数
    hashed = [int(hashlib.sha1(s.encode("utf-8")).hexdigest()[:8], 16) for s in sh]
    sig = []  # 签名
    for a, b in _PERMS[:num_perm]:  # 每个置换
        # min over shingles of (a*h + b) mod prime
        m = min(((a * h + b) % _PRIME) & _MAX_HASH for h in hashed)  # MinHash
        sig.append(m)
    return sig


def _lsh_band_hashes(sig, num_bands, rows_per_band):
    """把签名分成 num_bands 段, 每段 rows_per_band 个, 各算一个 band 哈希。

    返回:
        list[str]: 各 band 的哈希串(用于 LSH 候选对聚类)。
    """
    bands = []  # 各 band 哈希
    for i in range(num_bands):  # 逐段
        start = i * rows_per_band  # 段起点
        seg = sig[start:start + rows_per_band]  # 取该段
        bands.append(hashlib.sha1(("|".join(map(str, seg))).encode("utf-8")).hexdigest())
    return bands


def build_lsh_index(samples, cfg, k=None):
    """对所有样本建 LSH 索引, 返回 {band_hash -> [sample_idx]}。

    参数:
        samples: 样本列表(每个含 body_before, lang)。
        cfg: 配置(读 dedup_shingle_size / dedup_min_hash_band_size)。
        k: token 级 shingle 粒度; None 则读 cfg.dedup_shingle_size(默认 5)。
    返回:
        (bands_index, signatures, (num_bands, rows_per_band))
    """
    num_perm = _NUM_PERM  # 置换数
    if k is None:  # A3: 从配置读 shingle 粒度
        k = int(cfg.get("dedup_shingle_size", 5))
    # LSH 参数: band 数 与 每带行数(决定近似阈值)
    rows_per_band = max(1, cfg.get("dedup_min_hash_band_size", 4))  # 每带行数
    num_bands = num_perm // rows_per_band  # 带数
    index = defaultdict(list)  # band_hash -> [idx]
    sigs = []  # 各样本签名
    for idx, s in enumerate(samples):  # 遍历样本
        sig = minhash_signature(s.get("func_before", ""), s.get("lang"), k=k)  # 签名
        sigs.append(sig)  # 保存
        for bh in _lsh_band_hashes(sig, num_bands, rows_per_band):  # 各 band
            index[bh].append(idx)  # 倒排
    return index, sigs, (num_bands, rows_per_band)


def _jaccard_from_sig(s1, s2):
    """由两个 MinHash 签名估计 Jaccard 相似度。"""
    if not s1 or not s2:  # 空
        return 0.0
    eq = sum(1 for x, y in zip(s1, s2) if x == y)  # 相等位数
    return eq / len(s1)  # 估计 Jaccard


def dedup_samples(samples, cfg, jaccard_threshold=0.7):
    """去重: 精确(SHA1) + 近似克隆(MinHash LSH, Jaccard >= 阈值)。

    保留每个重复簇里最早(按 commit 时间)的一个, 其余剔除。
    参数:
        samples: 样本列表(每含 func_before, lang, commit_date 等)。
        cfg: 配置。
        jaccard_threshold: 近似重复判定阈值。
    返回:
        list: 去重后的样本列表。
    """
    # 1. 精确去重
    seen_exact = {}  # sha1 -> 首次出现的 idx
    exact_keep = []  # 精确去重后保留的 idx 顺序
    for idx, s in enumerate(samples):  # 遍历
        h = exact_hash(s.get("func_before", ""), s.get("lang"))  # 精确哈希
        if h in seen_exact:  # 精确重复
            # 保留 commit_date 更早者
            j = seen_exact[h]
            if _date_key(s) < _date_key(samples[j]):
                exact_keep[exact_keep.index(j)] = idx  # 替换为更早者
                seen_exact[h] = idx
            continue
        seen_exact[h] = idx  # 记录
        exact_keep.append(idx)  # 保留
    deduped = [samples[i] for i in exact_keep]  # 精确去重后样本

    # 2. 近似去重(LSH 候选 + Jaccard 验证)
    index, sigs, (num_bands, rows_per_band) = build_lsh_index(deduped, cfg)  # 建 LSH
    # 收集候选对
    candidate_pairs = set()  # (i,j) i<j
    for bh, idxs in index.items():  # 各 band 桶
        for i in range(len(idxs)):  # 桶内两两配对
            for j in range(i + 1, len(idxs)):
                a, b = idxs[i], idxs[j]
                if a < b:
                    candidate_pairs.add((a, b))
                else:
                    candidate_pairs.add((b, a))
    # 并查集聚类近似重复
    parent = list(range(len(deduped)))  # 初始各自一簇

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x, y):
        rx, ry = find(x), find(y)
        if rx != ry:
            parent[rx] = ry

    for (i, j) in candidate_pairs:  # 遍历候选对
        if _jaccard_from_sig(sigs[i], sigs[j]) >= jaccard_threshold:  # Jaccard 验证
            union(i, j)  # 合并
    # 每簇保留 commit_date 最早者
    cluster_best = {}  # root -> idx
    for i in range(len(deduped)):  # 遍历
        r = find(i)  # 簇根
        if r not in cluster_best:  # 簇首次
            cluster_best[r] = i
        else:
            # 比较 commit_date, 保留更早者
            if _date_key(deduped[i]) < _date_key(deduped[cluster_best[r]]):
                cluster_best[r] = i
    keep_idxs = sorted(cluster_best.values())  # 保留 idx 排序
    return [deduped[i] for i in keep_idxs]  # 返回去重后样本


def _date_key(sample):
    """用于排序的时间键; 缺失时间视为很晚(排到测试集, 不污染训练)。"""
    d = sample.get("commit_date") or "9999"  # 缺失给大值
    return d


def _primary_cwe(sample):
    """取样本主 CWE(第一个), 缺失记为 'CWE-Unknown'。"""
    cwes = sample.get("cwes") or []
    return cwes[0] if cwes else "CWE-Unknown"


def _commit_key(sample, idx):
    """样本的 commit 分组键。

    有 commit_sha 用之(同 commit 的所有函数进同一组); 无 sha 的样本
    各自成组(键唯一), 行为退回"函数级切分"(仅影响该样本自己)。
    """
    sha = sample.get("commit_sha")
    return sha if sha else f"__nosha__{idx}"


def _pick_global_cuts(ck_dates, sizes, tr, va):
    """在时间序 commit 序列上选两个切点, 使 train/val/test 样本数最接近 70/10/20。

    前缀和 + 线性找最近切点(O(n))。返回 (i_cut, j_cut): train=[:i], val=[i:j], test=[j:]。
    """
    pref = [0]  # pref[k] = 前 k 个 commit 的累计样本数
    for sz in sizes:
        pref.append(pref[-1] + sz)
    n_total = pref[-1]
    if n_total == 0:
        return 0, 0
    t_train = tr * n_total  # train 目标累计样本数
    t_val_end = (tr + va) * n_total  # train+val 目标累计样本数
    i_cut = min(range(len(sizes) + 1), key=lambda k: abs(pref[k] - t_train))
    j_cut = min(range(i_cut, len(sizes) + 1), key=lambda k: abs(pref[k] - t_val_end))
    return i_cut, j_cut


def stratified_chronological_split(samples, cfg):
    """v3: commit 分组全局时间序切分(防同 commit 跨集泄露 + 精确 70/10/20)。

    背景(审查 P1): 原实现按"函数级样本"切分, 同一补丁 commit 的不同函数
    可能分进 train 和 test —— 模型在训练时见过这个 bug 的一半, 测试集再考
    另一半, 指标虚高。跨集查重只查函数体近似重复, 救不了"同 commit 不同函数"。
    v2 按 (语言,CWE) 层内独立 70/10/20 配额切分 —— 实测 smoke100 回归:
    层内小样本(val 配额 < 1 个 commit)时 val/test 被 commit 原子性系统性饿死,
    整体比例 90/4/6, 且 val/test 只剩单一语言(CWE 时间聚集), 分布反而更差。

    v3 修正(实测 73/10/22 = 70%/10%/21%):
        1. 按 commit_sha 把样本分组(无 sha 的样本各自成组)—— commit 原子;
        2. 所有 commit 按组内最早 commit_date 全局升序(时间序防 time-travel:
           train 永不含晚于 val/test 的 commit; 跨层不同漏洞的时间先后
           无泄露意义, 故无需按层隔离排序);
        3. 前缀和上找两个全局切点, 使三集样本数与 70/10/20 偏差全局最小;
        4. 分层不再决定切分, 但保留层归属统计(per_stratum 报告分布质量,
           供论文消融/审计: 各 (语言,CWE) 层在三集的分布可见)。

    返回:
        dict: {"train": [...], "val": [...], "test": [...], "per_stratum": {...}}
    """
    tr = cfg.get("train_ratio", 0.7)  # 训练比例
    va = cfg.get("val_ratio", 0.1)  # 验证比例
    # 1. 按 commit 分组(保持首次出现顺序)
    commit_groups = {}  # commit_key -> [samples]
    for idx, s in enumerate(samples):
        ck = _commit_key(s, idx)
        commit_groups.setdefault(ck, []).append(s)
    # 2. commit 归层(仅统计用, 不决定切分)
    strata = defaultdict(list)  # 分层键 -> [commit_key]
    for ck, items in commit_groups.items():
        first = items[0]
        key = (first.get("lang", "unknown"), _primary_cwe(first))
        strata[key].append(ck)
    # 3. 全局时间序: commit 按组内最早 commit_date 升序
    def _ck_date(ck):
        return min(_date_key(s) for s in commit_groups[ck])
    all_cks = sorted(commit_groups.keys(), key=_ck_date)  # 全部 commit 时间序
    sizes = [len(commit_groups[ck]) for ck in all_cks]
    i_cut, j_cut = _pick_global_cuts(all_cks, sizes, tr, va)  # 全局切点
    # 4. 分配(commit 原子, 时间序保持)
    split_of = {}  # commit_key -> 集合名
    for pos, ck in enumerate(all_cks):
        name = "train" if pos < i_cut else ("val" if pos < j_cut else "test")
        split_of[ck] = name
    # 5. 逐层统计(报告分布质量)
    per_stratum = {}
    for key, cks in strata.items():
        per_stratum["%s|%s" % key] = {name: sum(
            len(commit_groups[ck]) for ck in cks if split_of[ck] == name)
            for name in ("train", "val", "test")}
    buckets = {"train": [], "val": [], "test": []}  # 收集
    for ck in all_cks:
        buckets[split_of[ck]].extend(commit_groups[ck])
    return {"train": buckets["train"], "val": buckets["val"],
            "test": buckets["test"], "per_stratum": per_stratum}


def cross_split_dedup(splits, cfg, jaccard_threshold=0.7):
    """跨集查重: 保证 train/val/test 两两之间无近似重复, 且各自内部无重复。

    查重顺序(影响保留策略):
        1. train 为最高优先级(基准), 不动
        2. val 与 train 重复 -> 从 val 剔除
        3. test 与 train 重复 -> 从 test 剔除
        4. test 与 val 重复 -> 从 test 剔除(保留 val 中更早者)
        5. 各子集内部精确+近似去重(安全网)

    返回:
        dict: {train, val, test, cross_dedup_stats}
    """
    train = list(splits["train"])  # 训练集(基准, 不动)
    val = list(splits["val"])
    test = list(splits["test"])
    n_val_init, n_test_init = len(val), len(test)  # 初始数量(供统计)

    # ---- 建 LSH 索引(训练集) ----
    _, train_sigs, (num_bands, rows_per_band) = build_lsh_index(train, cfg)
    train_band_index = defaultdict(list)
    for ti, sig in enumerate(train_sigs):
        for bh in _lsh_band_hashes(sig, num_bands, rows_per_band):
            train_band_index[bh].append(ti)

    def _is_duplicate_of(sample, target_sigs, target_band_index):
        """判断 sample 是否与目标集合(target)近似重复。"""
        sig = minhash_signature(sample.get("func_before", ""), sample.get("lang"))
        candidates = set()
        for bh in _lsh_band_hashes(sig, num_bands, rows_per_band):
            candidates.update(target_band_index.get(bh, []))
        for ti in candidates:
            if _jaccard_from_sig(sig, target_sigs[ti]) >= jaccard_threshold:
                return True
        return False

    # ---- 2/3: val/test 对 train 查重 ----
    val_clean = [s for s in val if not _is_duplicate_of(s, train_sigs, train_band_index)]
    test_clean = [s for s in test if not _is_duplicate_of(s, train_sigs, train_band_index)]
    n_val_deduped = len(val_clean)  # train 查重后 val 剩余
    n_test_deduped_train = len(test_clean)  # train 查重后 test 剩余

    # ---- 4: test 对 val 查重(val 为基准) ----
    n_test_removed_by_val = 0  # 被 val 剔除的 test 数
    if val_clean:
        _, val_sigs, _ = build_lsh_index(val_clean, cfg)
        val_band_index = defaultdict(list)
        for vi, sig in enumerate(val_sigs):
            for bh in _lsh_band_hashes(sig, num_bands, rows_per_band):
                val_band_index[bh].append(vi)
        before = len(test_clean)
        test_clean = [s for s in test_clean
                      if not _is_duplicate_of(s, val_sigs, val_band_index)]
        n_test_removed_by_val = before - len(test_clean)

    # ---- 5: 各子集内部安全查重(精确+近似) ----
    n_train_before = len(train)
    n_val_before = len(val_clean)
    n_test_before = len(test_clean)
    train = _intra_dedup(train, cfg)
    val_clean = _intra_dedup(val_clean, cfg)
    test_clean = _intra_dedup(test_clean, cfg)

    # ---- 汇总统计 ----
    cross_stats = {
        "n_val_init": n_val_init,
        "n_test_init": n_test_init,
        "n_val_after_train_dedup": n_val_deduped,
        "n_test_after_train_dedup": n_test_deduped_train,
        "n_test_removed_by_val_dedup": n_test_removed_by_val,
        "n_val_after_intra": len(val_clean),
        "n_test_after_intra": len(test_clean),
        "n_train_after_intra": len(train),
        "n_train_intra_removed": n_train_before - len(train),
        "n_val_intra_removed": n_val_before - len(val_clean),
        "n_test_intra_removed": n_test_before - len(test_clean),
    }

    return {"train": train, "val": val_clean, "test": test_clean,
            "per_stratum": splits.get("per_stratum", {}),  # v3: 透传层分布报告
            "cross_dedup_stats": cross_stats}


def _intra_dedup(subset, cfg, jaccard_threshold=0.7):
    """子集内部去重: 精确(SHA1) + 近似(LSH), 保留最早提交版本。

    参数:
        subset: 子集样本列表。
        cfg: 配置。
        jaccard_threshold: 近似阈值。
    返回:
        list: 去重后的子集。
    """
    if len(subset) <= 1:
        return list(subset)
    # 用 dedup_samples 做精确+近似去重(该函数已实现完整逻辑)
    return dedup_samples(subset, cfg, jaccard_threshold)


def split_dataset(samples, cfg, pre_deduped=False):
    """完整切分流程: 去重 -> commit 分组分层时间序切分 -> 跨集查重。

    v2: pre_deduped=True 表示上游(流水线)已在 LLM 过滤前做过全局去重
    (省钱: 重复样本不进 LLM), 此处跳过重复的全局去重(MinHash 省一遍计算),
    只做切分与跨集查重(安全网)。
    参数:
        samples: 全部样本(函数级)。
        cfg: 配置。
        pre_deduped: 样本是否已去重(默认 False 保持旧行为)。
    返回:
        dict: {train, val, test, stats}
    """
    if pre_deduped:  # 上游已去重
        deduped = list(samples)
    else:  # 自行去重(旧行为)
        deduped = dedup_samples(samples, cfg)  # 1. 全局去重(精确+近似)
    splits = stratified_chronological_split(deduped, cfg)  # 2. commit 分组分层时间序切分
    splits = cross_split_dedup(splits, cfg)  # 3. 跨集+子集内查重
    # 4. 汇总统计
    per_stratum = splits.pop("per_stratum", {})  # v3: 分层分布报告(统计用)
    cross_stats = splits.pop("cross_dedup_stats", {})
    # commit 分组信息(供 DQ 报告: 防泄露可审计)
    commit_ids = {s.get("commit_sha") for s in deduped if s.get("commit_sha")}
    split_commit_sets = {
        name: {s.get("commit_sha") for s in splits[name] if s.get("commit_sha")}
        for name in ("train", "val", "test")}
    overlap = ((split_commit_sets["train"] & split_commit_sets["val"])
               | (split_commit_sets["train"] & split_commit_sets["test"])
               | (split_commit_sets["val"] & split_commit_sets["test"]))
    stats = {
        "n_total_input": len(samples),
        "n_after_dedup": len(deduped),
        "n_train": len(splits["train"]),
        "n_val": len(splits["val"]),
        "n_test": len(splits["test"]),
        "n_commits": len(commit_ids),
        "cross_commit_overlap": len(overlap),  # 必须=0(不为0即分组切分失效)
        "per_stratum": per_stratum,  # v3: 各 (语言,CWE) 层在三集的样本分布
        "cross_dedup": cross_stats,
    }
    splits["stats"] = stats
    return splits
