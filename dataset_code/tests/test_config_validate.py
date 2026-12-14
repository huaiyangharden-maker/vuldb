# -*- coding: utf-8 -*-
"""v3 Task #9 回归测试: 配置校验 validate_config(fail-fast 门卫)。

验证:
1. 正式 config.json 通过校验(无 error 无 warning);
2. 投票-阈值数学: 门槛 0.9/0.67 高于多数票线 2/3 → 告警(审查核心 bug);
3. 比例和 != 1 → error;
4. 参数下界(投票数/去重参数/传播深度) → error;
5. 传播深度 > 3 → 噪声告警;
6. 无 LLM key 但开了 LLM 阶段 → mock 降级提醒。

运行(项目惯例, 无 pytest 依赖):
    python tests/test_config_validate.py
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulds.config import load_config, validate_config  # noqa: E402

_PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _base_cfg():
    """以正式 config.json 为底本(保证校验项与真实配置口径一致)。"""
    cfg = load_config(os.path.join(_PROJECT, "config.json"))
    return cfg


def test_real_config_clean():
    """正式 config.json 应无 error 无 warning。"""
    res = validate_config(_base_cfg())
    assert res["errors"] == [], res["errors"]
    assert res["warnings"] == [], res["warnings"]


def test_threshold_09_blocks_majority():
    """0.9 门槛 + 3 票: 多数票(0.667)永远过不了, 等价全票制 → 告警。"""
    cfg = _base_cfg()
    cfg["llm_confidence_threshold"] = 0.9
    res = validate_config(cfg)
    assert not res["errors"], res["errors"]  # 数学上合法, 只是过严
    assert any("多数票" in w for w in res["warnings"]), res["warnings"]


def test_threshold_float_trap_067():
    """浮点坑: 0.67 > 2/3=0.6667, 同样挡住多数票 → 告警。"""
    cfg = _base_cfg()
    cfg["llm_confidence_threshold"] = 0.67
    res = validate_config(cfg)
    assert any("多数票" in w for w in res["warnings"]), res["warnings"]


def test_threshold_066_clean():
    """0.66 门槛 + 3 票: 多数票可通过, 无告警(当前正式取值)。"""
    cfg = _base_cfg()
    cfg["llm_confidence_threshold"] = 0.66
    res = validate_config(cfg)
    assert not any("多数票" in w for w in res["warnings"]), res["warnings"]


def test_ratio_sum_not_one_is_error():
    """train+val+test != 1.0 → error(切分配额必然漂移)。"""
    cfg = _base_cfg()
    cfg["train_ratio"] = 0.8  # 0.8+0.1+0.2 = 1.1
    res = validate_config(cfg)
    assert any("train_ratio" in e for e in res["errors"]), res["errors"]


def test_ratio_out_of_range_is_error():
    """比例越界(0 或负数)→ error。"""
    cfg = _base_cfg()
    cfg["val_ratio"] = 0.0
    res = validate_config(cfg)
    assert any("val_ratio" in e for e in res["errors"]), res["errors"]


def test_param_lower_bounds():
    """参数下界: 投票数/去重参数/并行度 → error。"""
    for key, bad in (("llm_self_consistency_n", 0),
                     ("dedup_shingle_size", 1),
                     ("dedup_min_hash_band_size", 0),
                     ("max_propagation_hops", 0),
                     ("parallel_llm_workers", 0)):
        cfg = _base_cfg()
        cfg[key] = bad
        res = validate_config(cfg)
        assert any(key in e for e in res["errors"]), (key, res["errors"])


def test_deep_hops_warning():
    """传播深度 > 3: 置信度衰减后标签噪声高 → 告警(不阻断)。"""
    cfg = _base_cfg()
    cfg["max_propagation_hops"] = 5
    res = validate_config(cfg)
    assert not res["errors"], res["errors"]
    assert any("max_propagation_hops" in w for w in res["warnings"]), \
        res["warnings"]


def test_missing_nvd_files_is_error():
    """NVD 输入文件不存在 → error(空跑防呆)。"""
    cfg = _base_cfg()
    cfg["nvd_years"] = ["1999"]  # 不存在的年份
    res = validate_config(cfg)
    assert any("NVD" in e for e in res["errors"]), res["errors"]


def test_no_llm_key_mock_warning():
    """开了 LLM 阶段但没填任何 key → mock 降级提醒。"""
    cfg = _base_cfg()
    for k in ("zhipu_api_key", "deepseek_api_key", "dashscope_api_key",
              "opencode_api_key"):
        cfg[k] = ""
    cfg["enable_llm_stage"] = True
    res = validate_config(cfg)
    assert any("mock" in w for w in res["warnings"]), res["warnings"]


TESTS = [
    test_real_config_clean,
    test_threshold_09_blocks_majority,
    test_threshold_float_trap_067,
    test_threshold_066_clean,
    test_ratio_sum_not_one_is_error,
    test_ratio_out_of_range_is_error,
    test_param_lower_bounds,
    test_deep_hops_warning,
    test_missing_nvd_files_is_error,
    test_no_llm_key_mock_warning,
]

if __name__ == "__main__":
    for t in TESTS:
        t()
        print("PASS: %s" % t.__name__)
    print("ALL %d TESTS PASSED" % len(TESTS))
