"""按单轮 resolution 结果生成修复版数据集快照（不修改原始 vulds_dataset.json）。

标签分层沿用四层口径 strong / anchor / propagated / unresolved：
- keep == False            -> 从正样本中移除（改判为负样本）
- keep == True             -> 保留，归入 'anchor'（一次判定成功的函数级证据，不单列 resolved 层）
- undecidable == True      -> 'unresolved'
- 未进入 resolution 的 none 层样本 -> 同样落到 'unresolved'
"""
import io
import json
import hashlib
from collections import Counter, defaultdict

SRC = r"d:\my_datavul\output\vulds_dataset.json"
ANN = r"d:\my_datavul\output\resolution_v2.jsonl"
IDX = r"d:\my_datavul\output\resolved_index.jsonl"
OUT = r"d:\my_datavul\output\vulds_dataset_repaired.json"
STATS = r"d:\my_datavul\output\repaired_stats.json"


def sid_of(s):
    body = s.get("func_before") or ""
    if isinstance(body, list):
        body = "\n".join(map(str, body))
    h = hashlib.sha1(body.encode("utf-8", "ignore")).hexdigest()[:12]
    return f"{s.get('cve_id')}|{s.get('file')}|{h}"


def year_of(s):
    d = s.get("commit_date") or s.get("cve_published") or ""
    return d[:4] if len(d) >= 4 else "(unknown)"


idx = {}
for ln in io.open(ANN, encoding="utf-8"):
    ln = ln.strip()
    if not ln:
        continue
    r = json.loads(ln)
    keep = r["keep"] in ("True", True)
    is_und = r.get("undecidable") in ("True", True)
    if is_und:
        idx[r["sample_id"]] = "unresolved"
    else:
        idx[r["sample_id"]] = "anchor" if keep else "reassigned_negative"

print(f"[ann] total={len(idx)} "
      f"anchor={sum(1 for v in idx.values() if v=='anchor')} "
      f"reassigned_negative={sum(1 for v in idx.values() if v=='reassigned_negative')} "
      f"unresolved={sum(1 for v in idx.values() if v=='unresolved')}")

with io.open(IDX, "w", encoding="utf-8") as f:
    for sid, t in idx.items():
        f.write(json.dumps({"sid": sid, "new_tier": t}, ensure_ascii=False) + "\n")

data = json.load(io.open(SRC, encoding="utf-8"))

before = Counter()
after = Counter()
after_year = defaultdict(Counter)
dropped = defaultdict(Counter)
matched = 0
n0 = 0
for split, items in data["splits"].items():
    out = []
    for s in items:
        n0 += 1
        y = year_of(s)
        t = s.get("label_provenance") or "none"
        before[t] += 1
        nt = idx.get(sid_of(s))
        if nt is not None:
            matched += 1
        if nt == "reassigned_negative":
            dropped[y][split] += 1
            after["reassigned_negative"] += 1
            after_year[y]["reassigned_negative"] += 1
            continue
        if nt == "anchor":
            tier = "anchor"
        elif t == "none":
            # no diff-level evidence and no decisive one-pass verdict
            tier = "unresolved"
        else:
            tier = t
        if tier != t:
            s = dict(s)
            s["label_provenance"] = tier
        after[tier] += 1
        after_year[y][tier] += 1
        out.append(s)
    data["splits"][split] = out

data["version"] = "repaired_v1"
data["label_policy"] = "single-pass resolution; non-fix verdicts removed"
json.dump(data, io.open(OUT, "w", encoding="utf-8"), ensure_ascii=False)

n1 = sum(len(v) for v in data["splits"].values())
stats = {
    "n_positive_before": n0,
    "n_positive_after": n1,
    "n_dropped": n0 - n1,
    "n_annotation_matched": matched,
    "tier_before": dict(before),
    "tier_after": dict(after),
    "split_after": {k: len(v) for k, v in data["splits"].items()},
    "dropped_by_year_split": {y: dict(c) for y, c in dropped.items()},
}
json.dump(stats, io.open(STATS, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print(json.dumps(stats, ensure_ascii=False, indent=2))
print("\nby year (after):")
for y in sorted(after_year):
    print(f"  {y}: {dict(after_year[y])}")
