# -*- coding: utf-8 -*-
"""超长函数守卫回归测试: tree-sitter 对模板函数/复杂签名的误切防御。

背景: smoke100 实测 CVE-2026-21428 的 C++ 模板函数
`ssize_t handle_EINTR(T fn)` 被 cpp parser 误切到后续 5001 行,
污染函数级样本。修复: 函数体 > _MAX_FUNC_LINES 时花括号匹配截断,
截断后仍超长则丢弃。
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from vulds.function_extract import _truncate_func_body, _MAX_FUNC_LINES


def test_truncate_simple():
    """两个函数粘连: 应截到第一个函数的匹配 } 为止。"""
    src = "int f(int x) {\n  return x + 1;\n}\nint g() {\n  return 2;\n}\n"
    got = _truncate_func_body(src)
    assert got == "int f(int x) {\n  return x + 1;\n}", got


def test_truncate_skips_strings_comments():
    """花括号在字符串/注释/字符字面量内不应计数。"""
    src = ('void s(const char* p) {\n'
           '  // comment with { brace\n'
           '  char c = p[0]; /* { */\n'
           '  if (c == "{" && c == \'{\') {\n'
           '    printf("{");\n'
           '  }\n'
           '}\nMORE')
    got = _truncate_func_body(src)
    assert got.endswith("}"), got  # 截到匹配 '}'(不含其后的 \n)
    assert "MORE" not in got, got


def test_truncate_no_brace_returns_original():
    """无花括号则原样返回(不破坏)。"""
    src = "int f;\n"
    assert _truncate_func_body(src) == src


def test_truncate_unclosed_returns_original():
    """未闭合返回原 body(交给上游守卫丢弃)。"""
    src = "int f() {\n  return 1;\n"
    assert _truncate_func_body(src) == src


def test_oversized_guard_logic():
    """守卫语义: 截断后仍超长 -> 丢弃(icCLutFromXml 1966 行场景)。"""
    body = "int huge() {\n" + "x = 1;\n" * 3000 + "}\n"
    trunc = _truncate_func_body(body)
    assert (trunc.count("\n") + 1) > _MAX_FUNC_LINES  # 仍超长 -> 上游应 continue


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("PASS:", name)
    print("ALL %d TESTS PASSED" % len([n for n in globals() if n.startswith("test_")]))
