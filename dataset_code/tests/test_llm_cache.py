# -*- coding: utf-8 -*-
"""v3 Task #7 回归测试: LLM 响应磁盘缓存 + token 计量 + 投票阈值一致性。

全部离线(桩掉 requests.post, 不打真实 API), 验证:
1. 首次调用打 API 并落盘; 相同 prompt 二次调用命中缓存不再打 API
2. cache_salt 区分自一致性投票: 3 票各自独立采样/独立缓存
3. no_cache=True 绕过缓存(ping 健康检查场景)
4. usage 计量(requests / llm_calls / cache_hits / prompt+completion tokens)
5. 缓存键不含 api_key: 换 key(同供应商同模型)后旧缓存仍命中(续跑不重复花钱)
6. 投票阈值一致性: 2/3 多数票(conf=0.667) >= 0.66 门槛必须放行

运行(项目惯例, 无 pytest 依赖):
    python tests/test_llm_cache.py
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import vulds.llm_filter as lf  # noqa: E402

BASE_CFG = {
    "zhipu_api_key": "k-test",
    "zhipu_base_url": "https://open.bigmodel.cn/api/paas/v4",
    "analysis_model": "glm-4.6",
    "llm_confidence_threshold": 0.66,
    "llm_self_consistency_n": 3,
    "llm_parallel_votes": False,  # 测试里串行, 计数可精确断言
    "llm_enable_cache": True,
}


class _FakeResp:
    """requests.post 的桩响应: 每次返回可区分的内容与固定 usage。"""

    def __init__(self, seq):
        self.status_code = 200
        self._seq = seq

    def json(self):
        return {
            "choices": [{"message": {"content": "pong-%d" % self._seq}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        }


def _make_stub(counter):
    def fake_post(url, headers=None, json=None, timeout=None):
        counter["n"] += 1
        return _FakeResp(counter["n"])
    return fake_post


def test_cache_hit_skips_api():
    """同 prompt 二次调用命中缓存, 不重复打 API。"""
    counter = {"n": 0}
    lf.requests.post = _make_stub(counter)
    with tempfile.TemporaryDirectory() as tmp:
        f = lf.MonoLLMFilter(dict(BASE_CFG, cache_dir=tmp))
        msgs = [{"role": "user", "content": "hello"}]
        out1 = f._chat(msgs, 0.2)
        assert out1 == "pong-1" and counter["n"] == 1, (out1, counter)
        out2 = f._chat(msgs, 0.2)
        assert out2 == "pong-1" and counter["n"] == 1, (out2, counter)
        assert f.usage_report()["cache_hits"] == 1


def test_vote_salt_independent():
    """不同 salt 各自独立缓存; 同 salt 复跑命中。"""
    counter = {"n": 0}
    lf.requests.post = _make_stub(counter)
    with tempfile.TemporaryDirectory() as tmp:
        f = lf.MonoLLMFilter(dict(BASE_CFG, cache_dir=tmp))
        msgs = [{"role": "user", "content": "hello"}]
        a = f._chat(msgs, 0.2, cache_salt="vote0")
        b = f._chat(msgs, 0.2, cache_salt="vote1")
        assert counter["n"] == 2, counter
        assert a != b, "不同 salt 应产生独立响应(各自真实采样)"
        a2 = f._chat(msgs, 0.2, cache_salt="vote0")
        assert a2 == a and counter["n"] == 2, (a2, counter)


def test_no_cache_bypass():
    """no_cache=True 完全绕过缓存(ping 场景: 必须打真实 API)。"""
    counter = {"n": 0}
    lf.requests.post = _make_stub(counter)
    with tempfile.TemporaryDirectory() as tmp:
        f = lf.MonoLLMFilter(dict(BASE_CFG, cache_dir=tmp))
        msgs = [{"role": "user", "content": "hello"}]
        f._chat(msgs, 0.2)  # 落盘一份缓存
        out = f._chat(msgs, 0.2, no_cache=True)
        assert counter["n"] == 2 and out == "pong-2", (counter, out)
        ok, _err = f.ping()
        assert ok and counter["n"] == 3, (counter,)


def test_usage_accounting():
    """usage 计量: requests/llm_calls/cache_hits/token 数精确。"""
    counter = {"n": 0}
    lf.requests.post = _make_stub(counter)
    with tempfile.TemporaryDirectory() as tmp:
        f = lf.MonoLLMFilter(dict(BASE_CFG, cache_dir=tmp))
        msgs = [{"role": "user", "content": "hello"}]
        f._chat(msgs, 0.2)                       # 真实调用 #1
        f._chat(msgs, 0.2)                       # 缓存命中 #1
        f._chat(msgs, 0.2, cache_salt="s")       # 真实调用 #2
        f._chat(msgs, 0.2, cache_salt="s")       # 缓存命中 #2
        rep = f.usage_report()
        assert rep["requests"] == 2, rep
        assert rep["llm_calls"] == 2, rep
        assert rep["cache_hits"] == 2, rep
        assert rep["prompt_tokens"] == 20, rep
        assert rep["completion_tokens"] == 10, rep
        assert rep["total_tokens"] == 30, rep
        assert rep["cache_hit_rate"] == 0.5, rep


def test_api_key_rotation_reuses_cache():
    """缓存键不含 api_key: 换 key(同供应商同模型)后旧缓存仍命中, 不重复花钱。

    背景: 曾因 api_key 入缓存键, 换 key 续跑时已处理样本缓存全部失效、
    重新花钱。现改为键不含 api_key —— 换 key 续跑可复用旧缓存,
    这是"断点续传换 key 不重复花钱"的关键保障。健康检查由 ping(no_cache)
    保证打真实 API, 不依赖缓存键隔离。
    """
    counter = {"n": 0}
    lf.requests.post = _make_stub(counter)
    with tempfile.TemporaryDirectory() as tmp:
        msgs = [{"role": "user", "content": "hello"}]
        f1 = lf.MonoLLMFilter(dict(BASE_CFG, cache_dir=tmp))
        out1 = f1._chat(msgs, 0.2)
        assert counter["n"] == 1
        f2 = lf.MonoLLMFilter(dict(BASE_CFG, cache_dir=tmp,
                                   zhipu_api_key="k-rotated"))
        out = f2._chat(msgs, 0.2)
        assert counter["n"] == 1 and out == out1, (counter, out)  # 命中缓存, 不打 API


def test_two_of_three_votes_pass_066():
    """投票-阈值数学: 2/3 多数票 confidence=0.667 >= 0.66 必须通过。

    背景: 旧阈值 0.9 时 3 票得票率只有 1.0/0.667/0.333 三种取值,
    0.9 门槛下多数票(0.667)永远过不了, 等价于全票制 —— 本测试锁死回归。
    """
    with tempfile.TemporaryDirectory() as tmp:
        f = lf.MonoLLMFilter(dict(BASE_CFG, cache_dir=tmp))
        assert f.confidence == 0.66, f.confidence

        def vote_chat(self, messages, temperature=0.7, max_tokens=1024,
                      model=None, cache_salt=None, no_cache=False):
            i = int((cache_salt or "vote0")[4:])
            lab = lf.LABEL_SECURITY if i < 2 else lf.LABEL_DEFECT
            return json.dumps({"label": lab, "confidence": 0.9,
                               "reasoning": "stub"})
        orig = lf.MonoLLMFilter._chat
        lf.MonoLLMFilter._chat = vote_chat
        try:
            cls = f.classify_patch({"commit_message": "m",
                                    "cleaned_code_lines": "c",
                                    "file": "a.c"})
        finally:
            lf.MonoLLMFilter._chat = orig
        assert cls["label"] == lf.LABEL_SECURITY, cls
        assert abs(cls["confidence"] - 0.667) < 1e-9, cls
        assert cls["confidence"] >= f.confidence, "2/3 多数票必须过 0.66 门槛"


def test_cache_disabled():
    """llm_enable_cache=false: 每次都打真实 API, 不读写缓存目录。"""
    counter = {"n": 0}
    lf.requests.post = _make_stub(counter)
    with tempfile.TemporaryDirectory() as tmp:
        f = lf.MonoLLMFilter(dict(BASE_CFG, cache_dir=tmp,
                                  llm_enable_cache=False))
        msgs = [{"role": "user", "content": "hello"}]
        f._chat(msgs, 0.2)
        f._chat(msgs, 0.2)
        assert counter["n"] == 2, counter
        assert not os.listdir(tmp), "禁用缓存时不应产生缓存文件"


def test_token_budget_guard():
    """token 预算熔断: 累计达预算即置 budget_exceeded(防余额耗尽污染数据)。"""
    with tempfile.TemporaryDirectory() as tmp:
        f = lf.MonoLLMFilter(dict(BASE_CFG, cache_dir=tmp,
                                  llm_token_budget=100))
        assert f.token_budget == 100 and not f.budget_exceeded()
        # 累计 token 未达预算: 不熔断
        f._record_usage(llm_call=True, usage={"prompt_tokens": 60, "completion_tokens": 30})
        assert not f.budget_exceeded(), "90 < 100 不应熔断"
        # 达预算: 熔断
        f._record_usage(llm_call=True, usage={"prompt_tokens": 10, "completion_tokens": 1})
        assert f.budget_exceeded(), "累计 101 >= 100 应熔断"


def test_token_budget_zero_means_unlimited():
    """llm_token_budget=0: 不限(默认行为)。"""
    f = lf.MonoLLMFilter(dict(BASE_CFG, llm_token_budget=0))
    f._record_usage(llm_call=True, usage={"prompt_tokens": 10 ** 9, "completion_tokens": 0})
    assert not f.budget_exceeded(), "预算 0 应永不熔断"


TESTS = [
    test_cache_hit_skips_api,
    test_vote_salt_independent,
    test_no_cache_bypass,
    test_usage_accounting,
    test_api_key_rotation_reuses_cache,
    test_two_of_three_votes_pass_066,
    test_cache_disabled,
    test_token_budget_guard,
    test_token_budget_zero_means_unlimited,
]

if __name__ == "__main__":
    for t in TESTS:
        t()
        print("PASS: %s" % t.__name__)
    print("ALL %d TESTS PASSED" % len(TESTS))
