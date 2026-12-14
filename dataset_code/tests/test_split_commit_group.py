# -*- coding: utf-8 -*-
"""v3 Task #9 回归测试: commit 分组分层时间序切分(防同 commit 跨集泄露)。

背景(审查 P1): 旧实现按函数级样本切分, 同一 commit 的不同函数可能分进
train 和 test —— 模型训练时见过这个 bug 的一半, 测试集再考另一半。

验证:
1. 原子性: 同一 commit 的样本永不跨集(cross_commit_overlap == 0);
2. 时间序: 层内 train 的 commit 日期全部 <= val <= test(防 time-travel);
3. 配额: 70/10/20 按样本数累计分配, commit 不拆开;
4. 分层: (语言, 主CWE) 各层独立切分, 层间不串;
5. 无 sha 样本各自成组(退回函数级, 不丢样本);
6. pre_deduped=True 跳过全局去重(去重已提前到 LLM 之前)。

运行(项目惯例, 无 pytest 依赖):
    python tests/test_split_commit_group.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulds.split import (  # noqa: E402
    split_dataset,
    stratified_chronological_split,
)

CFG = {"train_ratio": 0.7, "val_ratio": 0.1, "test_ratio": 0.2,
       "dedup_min_hash_band_size": 4, "dedup_shingle_size": 5}


def _mk_samples(n_commits=10, per_commit=3, lang="c", cwe="CWE-79",
                date_fmt="2024-01-%02d"):
    """构造 n_commits 个 commit、每个 per_commit 个函数样本。

    函数体刻意各不相同(不同数字/结构), 避免被 MinHash 近似去重误删;
    不同 lang 的函数体在数值上也要可区分(否则跨层"结构相同+数字相同"
    会被去重安全网正确地当作精确重复删除 —— 那是去重在工作, 不是切分 bug)。
    """
    tag = len(lang) * 7  # 语言相关常数: c=7, python=42(进函数体数字, 层间可区分)
    samples = []
    for c in range(n_commits):
        sha = "commit%03d" % c
        date = date_fmt % (c + 1)  # 日期随 commit 序号递增
        for j in range(per_commit):
            body = (f"int vuln_{c}_{j}(int x) {{\n"
                    f"    int t{j} = x * {c + 1} + {j} + {tag};\n"
                    f"    return t{j} + {c * 10 + j} + {tag};\n"
                    f"}}\n")
            samples.append({
                "cve_id": "CVE-2024-%04d" % (c * 10 + j),
                "cwes": [cwe], "lang": lang,
                "commit_sha": sha, "commit_date": date,
                "func_before": body,
            })
    return samples


def _commit_sets(splits):
    """各 split 的 commit_sha 集合。"""
    return {name: {s["commit_sha"] for s in splits[name]}
            for name in ("train", "val", "test")}


def test_commit_never_spans_splits():
    """同一 commit 的样本全部落在同一个 split(原子性)。"""
    samples = _mk_samples()
    splits = split_dataset(samples, CFG, pre_deduped=True)
    cs = _commit_sets(splits)
    assert not (cs["train"] & cs["val"]), "train/val 出现同 commit 泄露"
    assert not (cs["train"] & cs["test"]), "train/test 出现同 commit 泄露"
    assert not (cs["val"] & cs["test"]), "val/test 出现同 commit 泄露"
    stats = splits["stats"]
    assert stats["cross_commit_overlap"] == 0, stats  # 审计断言字段本身
    # 每个样本恰好出现一次(不丢不重)
    total = sum(len(splits[n]) for n in ("train", "val", "test"))
    assert total == len(samples), (total, len(samples))


def test_chronological_order():
    """时间序: train 的 commit 日期整体早于 val, val 早于 test。"""
    samples = _mk_samples()
    splits = split_dataset(samples, CFG, pre_deduped=True)

    def _dates(name):
        return sorted(s["commit_date"] for s in splits[name])

    tr, va, te = _dates("train"), _dates("val"), _dates("test")
    assert tr and va and te, {n: len(splits[n]) for n in splits}
    assert max(tr) <= min(va), (max(tr), min(va))  # train 全部早于 val
    assert max(va) <= min(te), (max(va), min(te))  # val 全部早于 test


def test_ratio_quota_with_commit_atomicity():
    """配额: 10 commit × 3 样本 = 30, 70/10/20 → 21/3/6(commit 不拆开)。"""
    samples = _mk_samples(n_commits=10, per_commit=3)
    splits = split_dataset(samples, CFG, pre_deduped=True)
    assert len(splits["train"]) == 21, len(splits["train"])  # 7 个 commit
    assert len(splits["val"]) == 3, len(splits["val"])       # 1 个 commit
    assert len(splits["test"]) == 6, len(splits["test"])     # 2 个 commit


def test_stratification_independent():
    """分层: 不同 (语言, CWE) 层独立切分, 互不影响配额。"""
    c_samples = _mk_samples(n_commits=6, per_commit=2, lang="c",
                            cwe="CWE-79", date_fmt="2024-02-%02d")
    py_samples = _mk_samples(n_commits=4, per_commit=2, lang="python",
                             cwe="CWE-89", date_fmt="2024-03-%02d")
    splits = split_dataset(c_samples + py_samples, CFG, pre_deduped=True)
    # 每层内部都要有 train 样本(层独立切分, 不会一层全进 test)
    for lang in ("c", "python"):
        tr = [s for s in splits["train"] if s["lang"] == lang]
        assert tr, "层 %s 没分到任何 train 样本" % lang
    # 原子性在混合层下依然成立
    cs = _commit_sets(splits)
    assert not (cs["train"] & cs["test"]), "混合分层下出现跨集 commit"


def test_no_sha_samples_form_own_groups():
    """无 commit_sha 的样本各自成组(退回函数级切分, 不丢样本)。"""
    samples = _mk_samples(n_commits=3, per_commit=2)
    for s in samples:
        s["commit_sha"] = None  # 全部去掉 sha
    splits = split_dataset(samples, CFG, pre_deduped=True)
    total = sum(len(splits[n]) for n in ("train", "val", "test"))
    assert total == len(samples), (total, len(samples))


def test_pre_deduped_flag():
    """pre_deduped=True 跳过全局去重; False(旧行为)会去重。"""
    samples = _mk_samples(n_commits=3, per_commit=1)
    dup = dict(samples[0])  # 精确重复(commit 不同)
    dup["commit_sha"] = "commit_dup"
    dup["cve_id"] = "CVE-2024-9999"
    both = samples + [dup]
    # pre_deduped=True: 不去重, 全部进入切分流程(跨集查重安全网除外)
    splits_kept = stratified_chronological_split(both, CFG)
    n_kept = sum(len(splits_kept[n]) for n in ("train", "val", "test"))
    assert n_kept == len(both), (n_kept, len(both))
    # pre_deduped=False: 全局去重把精确重复删掉
    splits_dedup = split_dataset(both, CFG, pre_deduped=False)
    stats = splits_dedup["stats"]
    assert stats["n_after_dedup"] < len(both), stats  # 重复被删
    assert stats["n_total_input"] == len(both), stats


TESTS = [
    test_commit_never_spans_splits,
    test_chronological_order,
    test_ratio_quota_with_commit_atomicity,
    test_stratification_independent,
    test_no_sha_samples_form_own_groups,
    test_pre_deduped_flag,
]

if __name__ == "__main__":
    for t in TESTS:
        t()
        print("PASS: %s" % t.__name__)
    print("ALL %d TESTS PASSED" % len(TESTS))
