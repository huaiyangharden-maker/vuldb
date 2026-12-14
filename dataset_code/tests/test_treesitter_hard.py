"""tree-sitter 硬依赖(fail-fast)回归测试。

背景(P0 事故): 旧版 tree-sitter 语言包缺失时静默回退正则切分, Python 正则回退的
end_line=start_line(函数区间仅 1 行), 导致行级锚点弱标签与跨过程传播整体失效且无告警。
现 tree-sitter 为硬依赖, 本测试保证三件事永远成立:
    1. 依赖缺失 → 抛 TreeSitterMissingError(绝不静默降级)
    2. 正常环境 → extraction_method == "tree_sitter"(可审计, 证无降级)
    3. 非受支持语言(ruby/php 等) → 返回空列表(跳过, 不报错也不切分)

运行: python tests/test_treesitter_hard.py  (无 pytest 依赖)
"""
import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # 工程根入 path

from vulds import function_extract as fe  # noqa: E402
from vulds.config import TS_LANG_PKG  # noqa: E402

PY_CODE = """import db

def get_user(req):
    user = db.query(req.args.get("id"))
    return user

def save_user(u):
    return db.save(u)
"""


def test_missing_pkg_raises():
    """模拟语言包缺失: 必须抛 TreeSitterMissingError, 不允许返回空列表蒙混过关。"""
    saved = dict(TS_LANG_PKG)  # 备份真实映射
    saved_cache = dict(fe._parser_cache())  # 备份当前线程 parser 缓存
    try:
        # 把 python 指向一个不存在的包名, 模拟"包未安装"
        TS_LANG_PKG["python"] = "tree_sitter_not_installed"
        fe._parser_cache().clear()
        try:
            funcs = fe.extract_functions(PY_CODE, "python")
            # 走到这里说明没抛错 —— 静默降级复辟, 严重回归
            raise AssertionError(
                f"语言包缺失却未抛 TreeSitterMissingError, 返回了 {len(funcs)} 个函数"
                f"(静默降级复辟! 历史P0事故重演)")
        except fe.TreeSitterMissingError as e:
            assert "tree_sitter_not_installed" in str(e), f"报错应含缺失包名: {e}"
            assert "pip install" in str(e), f"报错应含安装指引: {e}"
    finally:
        TS_LANG_PKG.clear()  # 恢复
        TS_LANG_PKG.update(saved)
        fe._parser_cache().clear()
        fe._parser_cache().update(saved_cache)


def test_extraction_method_field():
    """正常环境: 每个函数必须带 extraction_method='tree_sitter'(审计可证无降级)。"""
    funcs = fe.extract_functions(PY_CODE, "python")
    assert len(funcs) == 2, f"应切出 2 个函数, 实得 {len(funcs)}: {[f['name'] for f in funcs]}"
    for f in funcs:
        assert f.get("extraction_method") == "tree_sitter", \
            f"extraction_method 应为 tree_sitter: {f.get('name')}"
    # 区间必须覆盖函数体(旧正则回退的 end_line==start_line 事故不许重演)
    for f in funcs:
        assert f["end_line"] > f["start_line"], \
            f"{f['name']} 区间仅 1 行({f['start_line']}=={f['end_line']}), " \
            f"疑似正则回退复辟"


def test_unsupported_lang_returns_empty():
    """非受支持语言(ruby/php/csharp 无语法包配置): 返回空列表, 不报错。"""
    for lang in ("ruby", "php", "csharp"):
        funcs = fe.extract_functions("def foo; end", lang)
        assert funcs == [], f"{lang} 应返回空列表(不受支持), 实得 {funcs}"


def test_verify_requirements():
    """开机自检: 正常环境 ok=True; 映射到坏包名时 ok=False 且给出安装命令。"""
    report = fe.verify_tree_sitter_requirements()
    assert report["ok"] is True, f"当前环境自检应通过: {report}"
    assert "python" in report["available"], report
    # 模拟缺失
    saved = dict(TS_LANG_PKG)
    try:
        TS_LANG_PKG["python"] = "tree_sitter_not_installed"
        report = fe.verify_tree_sitter_requirements(["python"])
        assert report["ok"] is False, report
        assert report["install_cmd"], "缺失时应给出安装命令"
        assert report["missing"], "缺失时应列出缺失项"
    finally:
        TS_LANG_PKG.clear()
        TS_LANG_PKG.update(saved)


def test_pipeline_guards(monkeypatch=None):
    """流水线自检入口存在且可调用(接线检查, 不真正跑流水线)。"""
    from vulds import pipeline  # noqa: F401  导入即可验证无语法错误
    assert hasattr(fe, "verify_tree_sitter_requirements")
    # run_pipeline 源码里应引用了自检(fail-fast 接线防回归)
    import inspect
    src = inspect.getsource(pipeline.run_pipeline)
    assert "verify_tree_sitter_requirements" in src, \
        "run_pipeline 必须在启动时调用 verify_tree_sitter_requirements"


if __name__ == "__main__":
    tests = [test_missing_pkg_raises, test_extraction_method_field,
             test_unsupported_lang_returns_empty, test_verify_requirements,
             test_pipeline_guards]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"[PASS] {t.__name__}")
        except Exception:
            failed += 1
            print(f"[FAIL] {t.__name__}")
            traceback.print_exc()
    if failed:
        print(f"\n{failed}/{len(tests)} FAILED")
        sys.exit(1)
    print(f"\nAll {len(tests)} tests passed.")
