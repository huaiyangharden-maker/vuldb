# -*- coding: utf-8 -*-
"""v3 Task #9 回归测试: BFS 多跳跨过程传播(callee 方向)。

场景(handler → service → dao 三层, 多跳传播的典型形态):
    补丁在 handler 里给 user_id 加了检查(锚点), 修复前 user_id 未验证
    就传给 service, service 又转手传给 dao_query, dao_query 里才是真 sink
    (db.execute)。一跳传播(v2.1)只能看到 service, 两跳才能覆盖 dao_query。

验证:
1. hop1 与 v2.1 一跳行为兼容(service 被标出, 置信度 0.6);
2. hop2 新增收获(dao_query 被标出, 置信度 0.36 = 0.6^2);
3. 溯源链 path 完整(锚点 → service → dao_query);
4. max_hops=1 退回一跳行为(dao_query 不再被标);
5. 补丁已改函数不参与传播(防重复样本);
6. 互相调用成环不死循环(visited 防环);
7. generate_weak_labels 端到端集成(propagated 携带 hop 字段)。

运行(项目惯例, 无 pytest 依赖):
    python tests/test_multihop_propagation.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulds.weak_label import (  # noqa: E402
    generate_weak_labels,
    propagate_multihop,
)

# 三层调用链: handler(锚点所在) → service(一跳) → dao_query(两跳, 真 sink)
_SRC = (
    "def handler(req):\n"             # 1
    "    user_id = req.get(\"uid\")\n"  # 2
    "    if not user_id:\n"           # 3 (补丁新增的检查, 弱信号锚点)
    "        return None\n"           # 4
    "    return service(user_id)\n"   # 5 (sink 行, 调用 service)
    "\n"
    "def service(user_id):\n"         # 7
    "    return dao_query(user_id)\n"  # 8 (转手传给 dao_query)
    "\n"
    "def dao_query(user_id):\n"       # 10
    "    return db.execute(\"SELECT\", user_id)\n"  # 11 (真 sink: execute)
)

_LINES = _SRC.splitlines()

_FUNCS = [
    {"name": "handler", "signature": "def handler(req)",
     "start_line": 1, "end_line": 5},
    {"name": "service", "signature": "def service(user_id)",
     "start_line": 7, "end_line": 8},
    {"name": "dao_query", "signature": "def dao_query(user_id)",
     "start_line": 10, "end_line": 11},
]


def test_hop1_and_hop2_both_found():
    """两跳深度下 service(hop1) 与 dao_query(hop2) 都被标出。"""
    res = propagate_multihop(_LINES, _FUNCS, set(), sink_line=5,
                             var="user_id", max_hops=2)
    by_name = {r["func"]["name"]: r for r in res}
    assert "service" in by_name, res
    assert "dao_query" in by_name, res
    # hop1: 兼容旧行为, service 体内首使用/强 sink 行
    r1 = by_name["service"]
    assert r1["hop"] == 1, r1
    assert r1["lines"] == [8], r1  # "return dao_query(user_id)" 行
    assert r1["confidence"] == 0.6, r1
    assert r1["kind"] == "callee_trust", r1
    # hop2: 只认强 sink, dao_query 体内的 execute 行
    r2 = by_name["dao_query"]
    assert r2["hop"] == 2, r2
    assert r2["lines"] == [11], r2  # db.execute 行
    assert r2["confidence"] == 0.36, r2  # 0.6^2 每跳衰减
    assert r2["via_var"] == "user_id", r2


def test_path_trace_chain():
    """溯源链 path: 锚点起点 → service → dao_query。"""
    res = propagate_multihop(_LINES, _FUNCS, set(), sink_line=5,
                             var="user_id", max_hops=2)
    r2 = next(r for r in res if r["func"]["name"] == "dao_query")
    path = r2["path"]
    assert len(path) == 3, path  # 锚点 + 两跳
    assert path[0]["func"] is None and path[0]["var"] == "user_id", path
    assert path[1]["func"] == "service", path
    assert path[2]["func"] == "dao_query" and path[2]["var"] == "user_id", path


def test_max_hops_1_back_compat():
    """max_hops=1 完全退回 v2.1 一跳行为(dao_query 不可见)。"""
    res = propagate_multihop(_LINES, _FUNCS, set(), sink_line=5,
                             var="user_id", max_hops=1)
    names = {r["func"]["name"] for r in res}
    assert "service" in names, res
    assert "dao_query" not in names, "一跳模式下不应出现第二跳函数"


def test_patched_function_excluded():
    """补丁已改函数(service)不参与传播, 且其下游(dao_query)也随链断开。"""
    res = propagate_multihop(_LINES, _FUNCS, {"service"}, sink_line=5,
                             var="user_id", max_hops=2)
    names = {r["func"]["name"] for r in res}
    assert "service" not in names, res
    assert "dao_query" not in names, \
        "service 被排除后, dao_query 只能经 service 到达, 不应出现"


def test_cycle_termination():
    """互相调用成环不死循环(visited 防环), 结果仍正确。"""
    src = (
        "def a(x):\n"       # 1
        "    return b(x)\n"  # 2
        "\n"
        "def b(x):\n"       # 4
        "    return a(x)\n"  # 5
    )
    lines = src.splitlines()
    funcs = [
        {"name": "a", "signature": "def a(x)", "start_line": 1, "end_line": 2},
        {"name": "b", "signature": "def b(x)", "start_line": 4, "end_line": 5},
    ]
    # max_hops 给大(5), 若无防环这里会死循环
    res = propagate_multihop(lines, funcs, set(), sink_line=2,
                             var="x", max_hops=5)
    names = [r["func"]["name"] for r in res]
    assert names.count("b") == 1 and names.count("a") == 1, res  # 各一次
    hops = sorted(r["hop"] for r in res)
    assert hops == [1, 2], res  # a 在环上被访问一次后不再重复


def test_generate_weak_labels_integration():
    """端到端: generate_weak_labels 的 propagated 携带 hop/path/confidence。"""
    wl = generate_weak_labels(
        _SRC,
        insert_points=[{"above": 2, "below": 4,
                        "added_lines": ["    if not user_id:"]}],
        func_start=1, func_end=5,
        func_name="handler", func_signature="def handler(req)",
        all_funcs=_FUNCS, func_names_in_patch={"handler"},
        max_hops=2)
    assert wl["method"] == "anchor_heuristic_v3.0", wl["method"]
    assert wl["checked_vars"] == ["user_id"], wl["checked_vars"]
    assert 2 in wl["source_lines"], wl  # user_id 的赋值行
    assert 5 in wl["sink_lines"], wl    # 调用 service 的行
    names = {p["func"]["name"] for p in wl["propagated"]}
    assert "service" in names and "dao_query" in names, wl["propagated"]
    hops = {p["func"]["name"]: p["hop"] for p in wl["propagated"]}
    assert hops["service"] == 1 and hops["dao_query"] == 2, hops
    confs = {p["func"]["name"]: p["confidence"]
             for p in wl["propagated"]}
    assert confs["service"] == 0.6 and confs["dao_query"] == 0.36, confs


TESTS = [
    test_hop1_and_hop2_both_found,
    test_path_trace_chain,
    test_max_hops_1_back_compat,
    test_patched_function_excluded,
    test_cycle_termination,
    test_generate_weak_labels_integration,
]

if __name__ == "__main__":
    for t in TESTS:
        t()
        print("PASS: %s" % t.__name__)
    print("ALL %d TESTS PASSED" % len(TESTS))
