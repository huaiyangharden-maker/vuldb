# -*- coding: utf-8 -*-
"""OpenCode Go 多模型 fallback 行为单测。

背景: OpenCode Go 在同一端点上跑多模型(同一 key), 但不同模型有不同的
区域限制和价格档位。同一 key 下 qwen3.8-flash 可能 RegionError,
deepseek-v4-flash 可能 GoUsageLimitError, 等等。MonoLLMFilter 必须能
自动换下一模型, 不让用户每次手动改 cfg。

验证(全部离线, 桩掉 requests.post):
  1. 首选模型 GoUsageLimitError -> 自动换 fallback 模型
  2. 首选模型 RegionError -> 自动换 fallback 模型
  3. 首选模型正常 200 -> 不换(只打 1 次 API)
  4. 所有模型都失败 -> 返回 None, caller 标 llm_error
  5. 自一致性投票(显式 model=None 时)锁定首选模型不换 —
     即 _chat(messages, ..., model=None) 时走 fallback 链,
     但 classify_patch 内部用 cache_salt 投票时 model 还是 None,
     需要确认 3 票都打到同一首选模型上(否则投票语义崩了)
  6. usage 计量: fallback 成功时记一次 fallback_hits

运行(项目惯例):
    python tests/test_opencode_fallback.py
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulds.llm_filter import MonoLLMFilter  # noqa: E402

_BASE = {
    "opencode_api_key": "sk-test-opencode",
    "opencode_base_url": "https://opencode.ai/zen/go/v1",
    "opencode_model": "qwen3.8-flash",
    "opencode_model_fallbacks": ["deepseek-v4-flash"],
    "analysis_model": "qwen3.8-flash",
    "llm_enable_cache": False,  # 测试不落盘, 不走缓存
    "llm_parallel_votes": False,
}


class _StubResp:
    """按 seq 返回预定义的 JSON 体(模拟不同模型的不同错误)。"""

    def __init__(self, status, body):
        self.status_code = status
        self._body = body

    def json(self):
        return self._body


def _install_stub(monkeypatch, responses):
    """把 requests.post 替换成按调用顺序返回 responses 列表里的桩响应。

    responses: list[(status, body)]; 调用次数超出则返回最后一份。
    """
    counter = {"n": 0}

    def fake_post(url, headers=None, json=None, timeout=None):
        i = min(counter["n"], len(responses) - 1)
        counter["n"] += 1
        status, body = responses[i]
        return _StubResp(status, body)

    monkeypatch.setattr("vulds.llm_filter.requests.post", fake_post)
    return counter


def _ok(content, prompt=10, comp=5):
    return (200, {
        "choices": [{"message": {"content": content}}],
        "usage": {"prompt_tokens": prompt, "completion_tokens": comp},
    })


def _go_limit_err(msg="5-hour usage limit reached. Resets in 1hr"):
    return (200, {"error": {"type": "GoUsageLimitError", "message": msg}})


def _region_err(msg="China-only opt-in required"):
    return (200, {"error": {"type": "RegionError", "message": msg}})


def _ok_or_err_factory(seq):
    """把哨兵序列转成 (status, body) 列表。

    哨兵: 字符串 -> 正常返回; "@limit" -> GoUsageLimitError;
    "@region" -> RegionError。
    """
    out = []
    for x in seq:
        if x == "@limit":
            out.append(_go_limit_err())
        elif x == "@region":
            out.append(_region_err())
        elif isinstance(x, str):
            out.append(_ok(x))
        else:
            raise ValueError(x)
    return out


class _Mon:
    """简易 monkeypatch 替身: 记录 setattr 列表, 一次性恢复。"""

    def __init__(self):
        self._saved = []

    def setattr(self, target, name, value):
        mod_name, _, attr = target.rpartition(".")
        mod = sys.modules.get(mod_name) or __import__(mod_name)
        old = getattr(mod, attr, None)
        setattr(mod, attr, value)
        self._saved.append((mod, attr, old))

    def undo(self):
        for mod, attr, old in reversed(self._saved):
            if old is None:
                try:
                    delattr(mod, attr)
                except AttributeError:
                    pass
            else:
                setattr(mod, attr, old)


def _mp_install(mp, responses):
    """桩掉 requests.post。requests 是被 import 进 vulds.llm_filter 的模块,
    必须直接改 sys.modules["requests"].post(不是 vulds.llm_filter.requests,
    因为后者是模块引用, setattr 不影响 import 缓存)。
    """
    counter = {"n": 0}

    def fake_post(url, headers=None, json=None, timeout=None):
        i = min(counter["n"], len(responses) - 1)
        counter["n"] += 1
        status, body = responses[i]
        return _StubResp(status, body)

    import requests as _real_requests  # noqa: WPS433
    mp._saved.append((_real_requests, "post", _real_requests.post))
    _real_requests.post = fake_post
    return counter


def _new_f(cfg=None, tmp=None):
    """构造一个走 opencode 通道、关闭缓存、关闭 budget 的 filter。"""
    cfg = {**_BASE, **(cfg or {})}
    if tmp is None:
        tmp = tempfile.mkdtemp(prefix="vulds-fbtest-")
    cfg["cache_dir"] = tmp
    return MonoLLMFilter(cfg)


def test_fallback_on_go_usage_limit():
    """首选模型 GoUsageLimitError -> 自动换 deepseek-v4-flash, 拿到结果。"""
    mp = _Mon()
    tmp = tempfile.mkdtemp(prefix="vulds-fbtest-")
    f = _new_f(tmp=tmp)
    responses = _ok_or_err_factory(["@limit", "ok-from-deepseek"])
    counter = _mp_install(mp, responses)
    try:
        r = f._chat([{"role": "user", "content": "hi"}], no_cache=True)
        assert r == "ok-from-deepseek", r
        # 用了 2 次: 首选失败 + fallback 成功
        assert counter["n"] == 2, counter
        # 记了一次 fallback
        assert f._usage.get("fallback_hits") == 1, f._usage
        # 错误统计
        me = f._usage.get("model_errors", {})
        assert "GoUsageLimitError" in me, me
        assert me["GoUsageLimitError"]["last_model"] == "qwen3.8-flash", me
    finally:
        mp.undo()


def test_fallback_on_region_error():
    """首选模型 RegionError -> 自动换 fallback, 拿到结果。"""
    mp = _Mon()
    tmp = tempfile.mkdtemp(prefix="vulds-fbtest-")
    f = _new_f(tmp=tmp)
    responses = _ok_or_err_factory(["@region", "ok-from-deepseek"])
    counter = _mp_install(mp, responses)
    try:
        r = f._chat([{"role": "user", "content": "hi"}], no_cache=True)
        assert r == "ok-from-deepseek", r
        assert counter["n"] == 2, counter
        assert f._usage.get("fallback_hits") == 1
        me = f._usage.get("model_errors", {})
        assert "RegionError" in me, me
    finally:
        mp.undo()


def test_no_fallback_when_primary_ok():
    """首选模型正常返回: 不换模型, 只打 1 次 API。"""
    mp = _Mon()
    tmp = tempfile.mkdtemp(prefix="vulds-fbtest-")
    f = _new_f(tmp=tmp)
    responses = _ok_or_err_factory(["ok-from-qwen"])
    counter = _mp_install(mp, responses)
    try:
        r = f._chat([{"role": "user", "content": "hi"}], no_cache=True)
        assert r == "ok-from-qwen", r
        assert counter["n"] == 1, counter
        # fallback 没动
        assert f._usage.get("fallback_hits", 0) == 0, f._usage
        assert "model_errors" not in f._usage, f._usage
    finally:
        mp.undo()


def test_all_models_fail_returns_none():
    """所有模型都失败 -> 返回 None(供 caller 标 llm_error)。"""
    mp = _Mon()
    tmp = tempfile.mkdtemp(prefix="vulds-fbtest-")
    f = _new_f(tmp=tmp)
    # 3 个 fallback 都失败: 首选 limit, fallback1 region, fallback2 limit
    cfg = {**_BASE, "opencode_model_fallbacks":
           ["deepseek-v4-flash", "glm-5.3-flash"]}
    f = _new_f(cfg, tmp)
    responses = _ok_or_err_factory(["@limit", "@region", "@limit"])
    counter = _mp_install(mp, responses)
    try:
        r = f._chat([{"role": "user", "content": "hi"}], no_cache=True)
        assert r is None, r
        assert counter["n"] == 3, counter  # 试遍所有模型
        me = f._usage.get("model_errors", {})
        # 限流和区域两类错误都记到
        assert "GoUsageLimitError" in me and "RegionError" in me, me
    finally:
        mp.undo()


def test_explicit_model_locks_no_fallback():
    """caller 显式传 model=... 时锁定该模型, 不走 fallback 链。

    这是自一致性投票的关键: 3 票必须各自打到同一首选模型, 否则投票崩了。
    """
    mp = _Mon()
    tmp = tempfile.mkdtemp(prefix="vulds-fbtest-")
    f = _new_f(tmp=tmp)
    # 首选模型错误, 但 caller 显式锁定首选 -> 不换, 返回 None
    responses = _ok_or_err_factory(["@limit"])
    counter = _mp_install(mp, responses)
    try:
        r = f._chat([{"role": "user", "content": "hi"}], model="qwen3.8-flash",
                    no_cache=True)
        assert r is None, r
        assert counter["n"] == 1, counter  # 只打 1 次(锁定不换)
        assert f._usage.get("fallback_hits", 0) == 0
    finally:
        mp.undo()


def test_chain_construction_dedup():
    """_opencode_model_chain 构造: 首选 + fallbacks 去重。"""
    tmp = tempfile.mkdtemp(prefix="vulds-fbtest-")
    cfg = {**_BASE, "opencode_model": "qwen3.8-flash",
           "opencode_model_fallbacks": ["deepseek-v4-flash",
                                       "qwen3.8-flash"]}  # 重复项
    f = _new_f(cfg, tmp)
    # 重复项要去掉
    assert f._opencode_model_chain == ["qwen3.8-flash", "deepseek-v4-flash"], \
        f._opencode_model_chain


def test_non_opencode_provider_ignores_chain():
    """非 opencode 通道(zhipu 等): _opencode_model_chain 为空, 走非 fallback 路径。"""
    tmp = tempfile.mkdtemp(prefix="vulds-fbtest-")
    cfg = {"zhipu_api_key": "k", "zhipu_base_url":
           "https://open.bigmodel.cn/api/paas/v4",
           "opencode_model": "qwen3.8-flash",  # 设了也不生效
           "opencode_model_fallbacks": ["deepseek-v4-flash"]}
    f = MonoLLMFilter(cfg)
    assert f.provider == "zhipu"
    assert f._opencode_model_chain == [], f._opencode_model_chain
    # analysis_model 还是用 cfg 显式值或默认, 不被 opencode_model 覆盖
    assert f.analysis_model == "deepseek-chat", f.analysis_model


if __name__ == "__main__":
    n = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("PASS:", name)
            n += 1
    print("ALL %d TESTS PASSED" % n)
