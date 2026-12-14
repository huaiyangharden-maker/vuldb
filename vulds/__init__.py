"""vulds: 自建漏洞数据集构建包。

模块构成:
    config          配置与语言映射
    nvd_extract     NVD CVE 解析 + GitHub patch 映射提取
    github_fetch    GitHub commit diff 抓取
    diff_denoise    diff 规范化与去噪
    function_extract 函数级/行级前后代码提取(tree-sitter)
    time_check      commit 时间 vs CVE 时间校验
    split           分层去重切分
    llm_filter      MONO 风格 LLM 根因分析与不可判定过滤
    pipeline        端到端编排与 JSON 输出
"""
__version__ = "0.1.0"  # 版本号
