# -*- coding: utf-8 -*-
"""v2/v2.1 合成测试: 跨过程传播(漏洞函数不在 diff 里)+ 集成链路验证。

场景构造(纯新增补丁, 无删除行 → weak_signal):
    callee_trust: 补丁在 handler 给 user_id 加检查, user_id 被传给
                  save_user(不在补丁里) → save_user 应被传播,
                  其体内使用未验证参数的行(db.execute, L5)是弱标签行。
    caller_taint: 补丁在 process_request 给形参 user_id 加检查
                  (源头在调用方) → 调用方 route 应被传播,
                  调用行(L22)是污点入口行。

v2.1 场景(盲区修复):
    mixed_patch : 加检查 + 删 1 行旧日志 → anchor_on_mixed 仍生成锚点与传播。
    cross_file  : 检查在 routes.py、save_user 在 models.py → 跨文件传播,
                  目标样本 file 切换到 models.py, propagation.cross_file=True。
    sanitize    : 新增 uid = int(uid) 重赋值行 → uid 被提取为被检查变量。
    expr_arg    : 调用方传 F(get_uid(req)) 表达式实参 → 污点变量=req,
                  并回扫到 req 的赋值源头行。

同时验证:
    - def/签名行不被误标为 sink(save_user 的 def 行含 "save" 词表命中)
    - weak_label method=anchor_heuristic_v2.1, provenance 溯源字段齐全
    - extract_commit_functions 返回三元组(含传播函数)

运行:
    python -m tests.test_v2_propagation
"""
import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vulds import function_extract as fe  # noqa: E402
from vulds.weak_label import extract_checked_vars  # noqa: E402

BEFORE = '''import db


def save_user(uid, data):
    db.execute("UPDATE users SET data=%s WHERE id=%s", (data, uid))


def handler(req):
    user_id = req.params.get("id")
    data = req.json
    save_user(user_id, data)
    return {"ok": True}


def process_request(user_id):
    db.delete("sessions", user_id)
    return True


def route(req):
    uid = req.query.get("uid")
    process_request(uid)
    return "done"
'''

AFTER = '''import db


def save_user(uid, data):
    db.execute("UPDATE users SET data=%s WHERE id=%s", (data, uid))


def handler(req):
    user_id = req.params.get("id")
    if not user_id:
        return {"error": "invalid id"}
    data = req.json
    save_user(user_id, data)
    return {"ok": True}


def process_request(user_id):
    if user_id is None:
        return False
    db.delete("sessions", user_id)
    return True


def route(req):
    uid = req.query.get("uid")
    process_request(uid)
    return "done"
'''

# hunk 格式与 github_fetch 解析产出一致: {old_start, lines:[{kind,content}]}
HUNKS = [
    {   # handler 内插入 user_id 检查(纯新增, 无 '-')
        "old_start": 8,
        "lines": [
            {"kind": " ", "content": "def handler(req):"},
            {"kind": " ", "content": "    user_id = req.params.get(\"id\")"},
            {"kind": "+", "content": "    if not user_id:"},
            {"kind": "+", "content": "        return {\"error\": \"invalid id\"}"},
            {"kind": " ", "content": "    data = req.json"},
            {"kind": " ", "content": "    save_user(user_id, data)"},
            {"kind": " ", "content": "    return {\"ok\": True}"},
        ],
    },
    {   # process_request 内插入 user_id(None) 检查
        "old_start": 15,
        "lines": [
            {"kind": " ", "content": "def process_request(user_id):"},
            {"kind": "+", "content": "    if user_id is None:"},
            {"kind": "+", "content": "        return False"},
            {"kind": " ", "content": "    db.delete(\"sessions\", user_id)"},
            {"kind": " ", "content": "    return True"},
        ],
    },
]


def test_checked_vars():
    """新增检查行 → 被检查变量提取。"""
    vs = extract_checked_vars(["    if not user_id:",
                               "        return {\"error\": \"x\"}"])
    assert "user_id" in vs, f"checked vars: {vs}"
    vs2 = extract_checked_vars(["    if user_id is None:"])
    assert "user_id" in vs2, f"checked vars2: {vs2}"
    print("[PASS] extract_checked_vars")


def test_map_hunks():
    """核心: hunk → 函数映射 + 弱标签 + 跨过程传播。"""
    res = fe.map_hunks_to_functions(BEFORE, AFTER, HUNKS, "python")
    names = [f["name"] for f in res["vulnerable_funcs"]]
    assert "handler" in names and "process_request" in names, f"vuln funcs: {names}"
    by_name = {f["name"]: f for f in res["vulnerable_funcs"]}
    # 两个补丁函数均为弱信号(纯新增)
    assert by_name["handler"]["weak_signal"] is True
    assert by_name["process_request"]["weak_signal"] is True
    # handler: source=L9(赋值), sink=L11(save_user 调用), method=v3.0
    # (v3: callee 方向升级 BFS 多跳, 版本号随方法演进更新; 行为兼容 v2.1)
    wl = by_name["handler"]["weak_labels"]
    assert wl is not None and wl["method"] == "anchor_heuristic_v3.0"
    assert 9 in wl["source_lines"], f"handler source_lines={wl['source_lines']}"
    assert 11 in wl["sink_lines"], f"handler sink_lines={wl['sink_lines']}"
    # provenance 溯源字段
    provs = {d.get("provenance") for d in wl["label_detail"]}
    assert "anchor_source" in provs and "anchor_sink" in provs, f"provs={provs}"
    # process_request: 形参无函数内源头 → 无 source; sink=L16(db.delete)
    wl2 = by_name["process_request"]["weak_labels"]
    assert wl2 is not None
    assert 16 in wl2["sink_lines"], f"process sink_lines={wl2['sink_lines']}"
    # def 行(L15)不得被误标(签名行排除验证)
    assert 15 not in wl2["weak_label_lines"], \
        f"def line leaked: {wl2['weak_label_lines']}"
    # ---- 跨过程传播(核心创新) ----
    props = {p["name"]: p for p in res["propagated_funcs"]}
    assert "save_user" in props, f"propagated: {list(props)}"
    assert "route" in props, f"propagated: {list(props)}"
    # callee_trust: save_user 信任未验证输入, 漏洞行=L5(db.execute 用 uid)
    ps = props["save_user"]
    assert ps["propagation"]["kind"] == "callee_trust"
    assert ps["propagation"]["from_func"] == "handler"
    assert ps["propagation"]["via_var"] == "user_id"
    assert 5 in ps["vulnerable_lines"], f"save_user lines={ps['vulnerable_lines']}"
    assert 4 not in ps["vulnerable_lines"], \
        f"def line leaked in callee: {ps['vulnerable_lines']}"  # def 行排除
    # caller_taint: route 传入未验证数据, 污点入口=L22(调用行)
    pr = props["route"]
    assert pr["propagation"]["kind"] == "caller_taint"
    assert pr["propagation"]["from_func"] == "process_request"
    assert 22 in pr["vulnerable_lines"], f"route lines={pr['vulnerable_lines']}"
    print("[PASS] map_hunks_to_functions (callee_trust + caller_taint)")
    return res


def test_extract_commit():
    """集成: extract_commit_functions 三元组返回 + 传播函数透传。"""
    files = [{"new_name": "app.py", "lang": "python",
              "before_raw": BEFORE, "after_raw": AFTER, "hunks": HUNKS}]
    results, total_fn, n_prop = fe.extract_commit_functions(files)
    assert total_fn == 2, f"total_fn={total_fn}"  # handler + process_request
    assert n_prop == 2, f"n_prop={n_prop}"  # save_user + route
    assert len(results) == 1
    assert len(results[0]["propagated_funcs"]) == 2
    print("[PASS] extract_commit_functions (3-tuple + propagated)")


# ---------------- v2.1 盲区修复测试 ----------------

# 场景1: 混合补丁 —— 加检查 + 顺手删 1 行旧日志(removed 占比低)
MIXED_BEFORE = '''import db


def handler(req):
    user_id = req.params.get("id")
    db.log("old debug line")
    save_user(user_id, req.json)
    return {"ok": True}


def save_user(uid, data):
    db.execute("UPDATE users SET data=%s WHERE id=%s", (data, uid))
'''

MIXED_AFTER = '''import db


def handler(req):
    user_id = req.params.get("id")
    if not user_id:
        return {"error": "invalid id"}
    save_user(user_id, req.json)
    return {"ok": True}


def save_user(uid, data):
    db.execute("UPDATE users SET data=%s WHERE id=%s", (data, uid))
'''

MIXED_HUNKS = [{
    "old_start": 5,
    "lines": [
        {"kind": " ", "content": "def handler(req):"},
        {"kind": " ", "content": "    user_id = req.params.get(\"id\")"},
        {"kind": "+", "content": "    if not user_id:"},
        {"kind": "+", "content": "        return {\"error\": \"invalid id\"}"},
        {"kind": "-", "content": "    db.log(\"old debug line\")"},
        {"kind": " ", "content": "    save_user(user_id, req.json)"},
        {"kind": " ", "content": "    return {\"ok\": True}"},
    ],
}]


def test_mixed_patch():
    """v2.1: 混合补丁(加检查+删日志)不再整体失去锚点与传播。"""
    res = fe.map_hunks_to_functions(MIXED_BEFORE, MIXED_AFTER, MIXED_HUNKS,
                                    "python")
    by_name = {f["name"]: f for f in res["vulnerable_funcs"]}
    h = by_name["handler"]
    assert h["weak_signal"] is False, "有删除行 → 仍非弱信号(统计语义不变)"
    wl = h["weak_labels"]
    assert wl is not None, "v2.1: 低删除占比混合补丁应生成锚点弱标签"
    assert wl.get("anchor_on_mixed") is True, "审计标记 anchor_on_mixed"
    assert "user_id" in wl["checked_vars"], f"checked={wl['checked_vars']}"
    # 传播也应工作: save_user 仍是 callee_trust 目标
    props = {p["name"]: p for p in res["propagated_funcs"]}
    assert "save_user" in props, f"mixed propagated: {list(props)}"
    assert props["save_user"]["propagation"]["kind"] == "callee_trust"
    print("[PASS] v2.1 mixed_patch (anchor_on_mixed + propagation)")


# 场景2: 跨文件 —— 检查在 routes.py, 漏洞函数 save_user 在 models.py
ROUTES_BEFORE = '''from models import save_user


def handler(req):
    user_id = req.params.get("id")
    save_user(user_id, req.json)
    return {"ok": True}
'''

ROUTES_AFTER = '''from models import save_user


def handler(req):
    user_id = req.params.get("id")
    if not user_id:
        return {"error": "invalid id"}
    save_user(user_id, req.json)
    return {"ok": True}
'''

ROUTES_HUNKS = [{
    "old_start": 4,
    "lines": [
        {"kind": " ", "content": "def handler(req):"},
        {"kind": " ", "content": "    user_id = req.params.get(\"id\")"},
        {"kind": "+", "content": "    if not user_id:"},
        {"kind": "+", "content": "        return {\"error\": \"invalid id\"}"},
        {"kind": " ", "content": "    save_user(user_id, req.json)"},
        {"kind": " ", "content": "    return {\"ok\": True}"},
    ],
}]

MODELS_BEFORE = '''import db


def save_user(uid, data):
    db.execute("UPDATE users SET data=%s WHERE id=%s", (data, uid))
'''


def test_cross_file():
    """v2.1: callee 在其他变更文件 → 跨文件传播, file 指向目标文件。"""
    files = [
        {"new_name": "routes.py", "lang": "python",
         "before_raw": ROUTES_BEFORE, "after_raw": ROUTES_AFTER,
         "hunks": ROUTES_HUNKS},
        {"new_name": "models.py", "lang": "python",
         "before_raw": MODELS_BEFORE, "after_raw": MODELS_BEFORE,
         "hunks": [{"old_start": 1, "lines": [
             {"kind": " ", "content": "import db"}]}]},
    ]
    results, _n, n_prop = fe.extract_commit_functions(files)
    assert n_prop >= 1, f"cross-file propagation missing: n_prop={n_prop}"
    # 找到跨文件传播的 save_user
    all_props = [p for r in results for p in r.get("propagated_funcs") or []]
    su = [p for p in all_props if p["name"] == "save_user"]
    assert su, f"save_user not propagated: {[p['name'] for p in all_props]}"
    su = su[0]
    assert su["file"] == "models.py", f"target file={su.get('file')}"
    assert su["propagation"]["cross_file"] is True
    assert su["propagation"]["from_file"] == "routes.py"
    # 漏洞行: models.py 的 L5(db.execute 用 uid)
    assert 5 in su["vulnerable_lines"], f"lines={su['vulnerable_lines']}"
    print("[PASS] v2.1 cross_file (callee_trust → models.py)")


def test_sanitize_anchor():
    """v2.1: sanitize 重赋值 uid = int(uid) → uid 被检查。"""
    # 正例: 转换/清洗重赋值
    pos = [
        "    uid = int(uid)",
        "    name = html.escape(name)",
        "    data = sanitize(data)",
        "    raw = decode(raw, charset)",
    ]
    for line in pos:
        vs = extract_checked_vars([line])
        assert vs, f"sanitize anchor missed: {line!r} → {vs}"
    # 反例: 无关赋值不得误报
    neg = [
        "    total = sum(items)",
        "    x = x + 1",
        "    y = f(other)",
        "    result = process(a, b)",
    ]
    for line in neg:
        vs = extract_checked_vars([line])
        # 反例行允许被其他模式命中(如 if 前缀), 但 sanitize 模式本身不应产出
        # 这里直接验证这些具体行不产出变量(均无 if/for/比较结构)
        assert not vs, f"false positive on: {line!r} → {vs}"
    print("[PASS] v2.1 sanitize_anchor (x = f(...x...) 反向引用)")


# 场景4: 表达式实参 —— 调用方传 F(get_uid(req))
EXPR_BEFORE = '''import db


def process_request(user_id):
    db.delete("sessions", user_id)
    return True


def route(req):
    req = parse_body(raw_request)
    process_request(get_uid(req))
    return "done"
'''

EXPR_AFTER = '''import db


def process_request(user_id):
    if user_id is None:
        return False
    db.delete("sessions", user_id)
    return True


def route(req):
    req = parse_body(raw_request)
    process_request(get_uid(req))
    return "done"
'''

EXPR_HUNKS = [{
    "old_start": 4,
    "lines": [
        {"kind": " ", "content": "def process_request(user_id):"},
        {"kind": "+", "content": "    if user_id is None:"},
        {"kind": "+", "content": "        return False"},
        {"kind": " ", "content": "    db.delete(\"sessions\", user_id)"},
        {"kind": " ", "content": "    return True"},
    ],
}]


def test_expr_arg():
    """v2.1: 表达式实参 get_uid(req) → 污点变量=req + 源头行回扫。"""
    res = fe.map_hunks_to_functions(EXPR_BEFORE, EXPR_AFTER, EXPR_HUNKS,
                                    "python")
    props = {p["name"]: p for p in res["propagated_funcs"]}
    rt = props.get("route")
    assert rt, f"route not propagated: {list(props)}"
    assert rt["propagation"]["kind"] == "caller_taint"
    # v2.1: 污点变量应为 req(有赋值源头), 而非旧版的 "(expr)"
    assert rt["propagation"]["param"] == "req", \
        f"param={rt['propagation']['param']!r} (期望 'req')"
    # 污点入口 = 调用行 L11; 源头 = req 的赋值行 L10
    assert 11 in rt["vulnerable_lines"], f"lines={rt['vulnerable_lines']}"
    assert 10 in rt["vulnerable_lines"], \
        f"source line 10 missing: {rt['vulnerable_lines']}"
    print("[PASS] v2.1 expr_arg (taint=req + source L10)")


def main():
    tests = [test_checked_vars, test_map_hunks, test_extract_commit,
             test_mixed_patch, test_cross_file, test_sanitize_anchor,
             test_expr_arg]
    failed = 0
    for t in tests:
        try:
            t()
        except AssertionError:
            failed += 1
            print(f"[FAIL] {t.__name__}")
            traceback.print_exc()
    if failed:
        print(f"\n{failed}/{len(tests)} FAILED")
        sys.exit(1)
    print(f"\nAll {len(tests)} tests passed.")


if __name__ == "__main__":
    main()
