# -*- coding: utf-8 -*-
"""供应商配对选择回归测试: key 与 base_url 必须配对, 不能各自独立 or 链。

背景: 原实现 api_key 与 base_url 各自独立 or 链选择, 而 zhipu_base_url
常驻 config(即使 zhipu_api_key 已清空), 导致填 dashscope key 时 base_url
仍选中智谱 → "dashscope key + 智谱 url" 错配, 请求 401(实测换 key 事故)。
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from vulds.llm_filter import MonoLLMFilter


def test_dashscope_only_pairs_dashscope_url():
    """只填 dashscope key(zhipu/deepseek 都空): 必须选中 dashscope 的 url。"""
    cfg = {"dashscope_api_key": "sk-test-dashscope",
           "zhipu_base_url": "https://open.bigmodel.cn/api/paas/v4",
           "deepseek_base_url": "https://api.deepseek.com/v1",
           "dashscope_base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
           "analysis_model": "qwen-plus", "context_model": "qwen-plus",
           "llm_confidence_threshold": 0.66, "llm_self_consistency_n": 3}
    f = MonoLLMFilter(cfg)
    assert f.provider == "dashscope", f.provider
    assert "dashscope" in f.base_url, f.base_url
    assert "bigmodel" not in f.base_url, "base_url 不应落在智谱"


def test_zhipu_priority_when_all_filled():
    """三个都填: 优先智谱(链序 zhipu→deepseek→dashscope)。"""
    cfg = {"zhipu_api_key": "zhipu-key", "deepseek_api_key": "ds-key",
           "dashscope_api_key": "ds-key",
           "zhipu_base_url": "https://open.bigmodel.cn/api/paas/v4",
           "deepseek_base_url": "https://api.deepseek.com/v1",
           "dashscope_base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
           "analysis_model": "glm-4.6"}
    f = MonoLLMFilter(cfg)
    assert f.provider == "zhipu" and "bigmodel" in f.base_url


def test_deepseek_mid_priority():
    """zhipu 空、deepseek 填: 选 deepseek。"""
    cfg = {"zhipu_api_key": "", "deepseek_api_key": "ds-key",
           "dashscope_api_key": "dash-key",
           "zhipu_base_url": "https://open.bigmodel.cn/api/paas/v4",
           "deepseek_base_url": "https://api.deepseek.com/v1",
           "dashscope_base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
           "analysis_model": "deepseek-chat"}
    f = MonoLLMFilter(cfg)
    assert f.provider == "deepseek" and "deepseek" in f.base_url


def test_no_key_is_mock():
    """全部空: mock 模式(不选任何供应商)。"""
    cfg = {"zhipu_api_key": "", "deepseek_api_key": "", "dashscope_api_key": "",
           "analysis_model": "x"}
    f = MonoLLMFilter(cfg)
    assert f.mock and f.provider is None


if __name__ == "__main__":
    n = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("PASS:", name)
            n += 1
    print("ALL %d TESTS PASSED" % n)
