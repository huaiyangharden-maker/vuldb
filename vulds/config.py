"""配置模块: 统一读取 config.json, 并提供全局常量与语言映射表。

设计要点:
1. 密钥优先读环境变量(VULDS_GITHUB_TOKEN / VULDS_DASHSCOPE_API_KEY), 其次读 config.json,
   两者都没有则返回 None, 上游模块据此降级(GitHub 走 raw 慢速、LLM 走 mock)。
2. 语言映射表 LANG_MAP 决定 tree-sitter 用哪种语法, 以及文件后缀到语言的推断。
"""
import json  # 标准库: 解析 config.json
import os  # 标准库: 读取环境变量、拼接路径
from pathlib import Path  # 标准库: 跨平台路径处理

# 工程根目录: config.py 位于 vulds/ 下, 根目录是其上一级
PROJECT_ROOT = Path(__file__).resolve().parent.parent  # 工程根目录绝对路径

# 默认配置文件路径: 根目录下的 config.json
CONFIG_PATH = PROJECT_ROOT / "config.json"  # 配置文件绝对路径


def load_config(config_path=None):
    """加载配置: 环境变量 > config.json > 内置默认值。

    参数:
        config_path: 可选, 自定义配置文件路径; 默认用 CONFIG_PATH。
    返回:
        dict: 合并后的配置字典。
    """
    path = Path(config_path) if config_path else CONFIG_PATH  # 确定配置文件路径
    if path.exists():  # 配置文件存在则读取
        with open(path, "r", encoding="utf-8") as f:  # 以 UTF-8 打开
            cfg = json.load(f)  # 解析为字典
    else:  # 配置文件不存在时用空字典, 全部走默认
        cfg = {}
    # 环境变量覆盖: 优先级最高, 方便 CI/服务器部署
    if os.environ.get("VULDS_GITHUB_TOKEN"):  # 环境变量里有 GH token
        cfg["github_token"] = os.environ["VULDS_GITHUB_TOKEN"]  # 覆盖
    if os.environ.get("VULDS_DASHSCOPE_API_KEY"):  # 环境变量里有千问 key
        cfg["dashscope_api_key"] = os.environ["VULDS_DASHSCOPE_API_KEY"]  # 覆盖
    if os.environ.get("VULDS_ZHIPU_API_KEY"):  # 环境变量里有智谱 key
        cfg["zhipu_api_key"] = os.environ["VULDS_ZHIPU_API_KEY"]  # 覆盖
    if os.environ.get("VULDS_DEEPSEEK_API_KEY"):  # 环境变量里有 DeepSeek key
        cfg["deepseek_api_key"] = os.environ["VULDS_DEEPSEEK_API_KEY"]  # 覆盖
    if os.environ.get("VULDS_OPENCODE_API_KEY"):  # 环境变量里有 OpenCode key
        cfg["opencode_api_key"] = os.environ["VULDS_OPENCODE_API_KEY"]  # 覆盖
    return cfg  # 返回最终配置


def validate_config(cfg):
    """配置校验(审查 P1-3 修复): 在流水线启动前拦截"数学上不可能/自相矛盾"的配置。

    分两级:
        errors   —— 必须修(流水线拒绝启动, fail-fast);
        warnings —— 可疑但不阻断(打日志提醒, 由人决定)。

    校验项:
        1. train/val/test 比例和 = 1.0(否则切分配额必然漂移);
        2. llm_confidence_threshold 与投票数的数学关系:
           n 票得票率只有 k/n (k=1..n) 这些离散取值,
           门槛 > (n-1)/n 时多数票永远过不了(等价全票制) —— 这是本次审查
           发现的实锤 bug(0.9 门槛 + 3 票 = 只有全票才通过);
           门槛在 ((n-1)/n, (n-1)/n+0.01] 区间时大概率是浮点坑
           (如 0.67 > 2/3=0.6667), 同样告警;
        3. 各并行度/投票数/去重参数/传播深度的下界;
        4. NVD 输入文件至少存在一个(否则空跑)。

    参数:
        cfg: 配置字典。
    返回:
        dict: {"errors": [str], "warnings": [str]}。
    """
    errors = []  # 致命: 拒绝启动
    warnings = []  # 可疑: 打日志提醒

    # ---- 1. 切分比例 ----
    tr = float(cfg.get("train_ratio", 0.7))
    va = float(cfg.get("val_ratio", 0.1))
    te = float(cfg.get("test_ratio", 0.2))
    if abs(tr + va + te - 1.0) > 1e-6:  # 浮点容差(0.7+0.1+0.2 未必精确等于 1)
        errors.append(
            f"train_ratio({tr}) + val_ratio({va}) + test_ratio({te}) "
            f"= {round(tr + va + te, 6)} != 1.0 — 切分配额会系统性漂移")
    for name, v in (("train_ratio", tr), ("val_ratio", va), ("test_ratio", te)):
        if not (0.0 < v < 1.0):
            errors.append(f"{name}={v} 必须在 (0, 1) 开区间内")

    # ---- 2. 投票阈值数学(本次审查的核心 bug 家族) ----
    n_votes = int(cfg.get("llm_self_consistency_n", 3))
    if n_votes < 1:
        errors.append(f"llm_self_consistency_n={n_votes} 必须 >= 1")
    else:
        threshold = float(cfg.get("llm_confidence_threshold", 0.66))
        if threshold <= 0.0 or threshold > 1.0:
            errors.append(
                f"llm_confidence_threshold={threshold} 必须在 (0, 1] 内")
        else:
            majority = (n_votes - 1) / n_votes  # 多数票线: (n-1)/n
            if threshold > majority + 1e-9:  # 高于多数票线
                if threshold >= 1.0:  # 门槛 = 1.0: 只有全票(比例恰为 1.0)可通过
                    warnings.append(
                        f"llm_confidence_threshold={threshold} 要求全票通过"
                        f"(n={n_votes} 时得票率最大恰为 1.0), 多数票一律被拒")
                else:
                    warnings.append(
                        f"llm_confidence_threshold={threshold} 高于多数票线 "
                        f"{round(majority, 4)}(n={n_votes}) — 多数票永远过不了门槛, "
                        f"等价全票制; 若是浮点误差(如 0.67 > 2/3=0.6667)请降到 "
                        f"{round(majority - 0.005, 3)} 以下")

    # ---- 3. 参数下界 ----
    if int(cfg.get("parallel_fetch_workers", 4)) < 1:
        errors.append("parallel_fetch_workers 必须 >= 1")
    if int(cfg.get("parallel_llm_workers", 4)) < 1:
        errors.append("parallel_llm_workers 必须 >= 1")
    if int(cfg.get("llm_max_iterations", 8)) < 1:
        errors.append("llm_max_iterations 必须 >= 1")
    if int(cfg.get("dedup_min_hash_band_size", 4)) < 1:
        errors.append("dedup_min_hash_band_size 必须 >= 1(值 <= 0 会让 LSH 永不命中)")
    if int(cfg.get("dedup_shingle_size", 5)) < 2:
        errors.append("dedup_shingle_size 必须 >= 2(1-gram shingle 会让所有样本近似)")
    hops = int(cfg.get("max_propagation_hops", 2))
    if hops < 1:
        errors.append("max_propagation_hops 必须 >= 1(0 等于关闭传播, 请显式配置)")
    elif hops > 3:
        warnings.append(
            f"max_propagation_hops={hops} — 每跳置信度 ×0.6 衰减, "
            f"3 跳后置信度只剩 0.216, 标签噪声风险高(论文口径建议 <= 3)")

    # ---- 4. NVD 输入 ----
    if not get_nvd_file_paths(cfg):
        errors.append(
            "NVD 输入文件不存在(get_nvd_file_paths 返回空) — "
            "检查 nvd_dir / nvd_years / nvd_file_pattern")

    # ---- 5. 供应商 key(仅提醒, 留空是合法的降级路径) ----
    has_key = any((cfg.get(k) or "").strip() for k in
                  ("zhipu_api_key", "deepseek_api_key", "dashscope_api_key",
                   "opencode_api_key"))
    if cfg.get("enable_llm_stage", True) and not has_key:
        warnings.append(
            "enable_llm_stage=true 但未配置任何 LLM api key — "
            "LLM 阶段将以 mock 模式运行(样本标 llm_unfiltered 直接放行)")

    return {"errors": errors, "warnings": warnings}


# 语言 -> 文件后缀列表: 用于从 diff 文件名推断编程语言
LANG_BY_EXT = {
    ".py": "python",  # Python
    ".js": "javascript",  # JavaScript
    ".mjs": "javascript",  # ES Module
    ".cjs": "javascript",  # CommonJS
    ".ts": "javascript",  # TypeScript(按 js 近似处理)
    ".java": "java",  # Java
    ".c": "c",  # C
    ".h": "c",  # C 头文件
    ".cpp": "cpp",  # C++
    ".cc": "cpp",  # C++
    ".cxx": "cpp",  # C++
    ".hpp": "cpp",  # C++ 头文件
    ".go": "go",  # Go
    ".rs": "rust",  # Rust
    ".cs": "csharp",  # C#(tree-sitter 同名)
    ".rb": "ruby",  # Ruby
    ".php": "php",  # PHP
}

# 语言 -> tree-sitter 模块导入名(硬依赖: 缺失时 function_extract 抛 TreeSitterMissingError)
# 注意: 未在此表的语言(如 ruby/php/csharp)属于"不受支持的语言", 上层返回空列表跳过,
# 与"包缺失"不同 —— 包缺失是环境错误必须 fail-fast, 语言不受支持是能力边界。
TS_LANG_PKG = {
    "python": "tree_sitter_python",  # Python 语法包名
    "javascript": "tree_sitter_javascript",  # JavaScript 语法包名
    "java": "tree_sitter_java",  # Java 语法包名
    "c": "tree_sitter_c",  # C 语法包名
    "cpp": "tree_sitter_cpp",  # C++ 语法包名
    "go": "tree_sitter_go",  # Go 语法包名
    "rust": "tree_sitter_rust",  # Rust 语法包名
}

# 非"源代码"文件后缀: 这些文件即便出现在 diff 里, 也视为非代码改动(配置/文档)
NON_CODE_EXTS = {
    ".md", ".txt", ".rst", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg",
    ".xml", ".lock", ".sh", ".bat", ".ps1", ".dockerfile", ".gitignore",
    ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
}


def detect_language(filename):
    """根据文件后缀推断编程语言。

    参数:
        filename: 文件名, 如 "src/main.c"。
    返回:
        str 或 None: 语言名(如 'c'); 无法识别返回 None。
    """
    ext = os.path.splitext(filename)[1].lower()  # 取后缀并转小写
    return LANG_BY_EXT.get(ext)  # 查表返回语言名


def is_code_file(filename):
    """判断文件是否为源代码(用于过滤纯文档/配置 commit)。

    参数:
        filename: 文件名。
    返回:
        bool: True 表示源代码文件。
    """
    ext = os.path.splitext(filename)[1].lower()  # 取后缀并转小写
    if ext in NON_CODE_EXTS:  # 命中非代码后缀
        return False
    return ext in LANG_BY_EXT  # 在语言表里即为代码文件


def get_nvd_file_paths(cfg):
    """根据配置生成 NVD JSON 文件的绝对路径列表。

    参数:
        cfg: 配置字典。
    返回:
        list[str]: 实际存在的 NVD 文件路径。
    """
    nvd_dir = Path(cfg.get("nvd_dir", str(PROJECT_ROOT)))  # NVD 数据根目录
    years = cfg.get("nvd_years", ["2023", "2024", "2025", "2026"])  # 年份列表
    pattern = cfg.get("nvd_file_pattern", "nvdcve-2.0-{year}.json/nvdcve-2.0-{year}.json")
    paths = []  # 收集实际存在的文件路径
    for y in years:  # 遍历每个年份
        rel = pattern.format(year=y)  # 渲染相对路径
        p = nvd_dir / rel  # 拼成绝对路径
        if p.exists():  # 文件存在才加入
            paths.append(str(p))
    return paths  # 返回路径列表
