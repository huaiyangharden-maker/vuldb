# -*- coding: utf-8 -*-
"""Same-origin exclusion with an explicit, reproducible rule.

Rule: a directed pair (target <- training source) is excluded when the two
training corpora share exact duplicates covering >= tau of the smaller corpus,
or when one corpus is a documented subset of the other (VulDS-CCPP).
The exclusion is applied symmetrically, so means are not inflated by pairs that
share provenance.  We report tau = 5% (primary) and tau = 1% (sensitivity).
"""
import json
import os

BASE = r"d:\my_datavul"
OUT = os.path.join(BASE, r"revision\out")
matrix = json.load(open(os.path.join(OUT, "matrix_audit.json"), encoding="utf-8"))
ov = json.load(open(os.path.join(OUT, "exact_overlap.json"), encoding="utf-8"))

SOURCES = ["bigvul", "devign", "reveal", "primevul", "vulds", "vulds_ccpp",
           "titanvul", "icvul"]
MODELS = ["codebert", "codeberta", "graphcodebert", "plbart", "codet5"]
auc = matrix["auc"]

# exact duplicate counts on the training splits, both directions
dup = {}
for r in ov["rows"]:
    if r["a_split"] != "train" or r["b_split"] != "train":
        continue
    dup[(r["a"], r["b"])] = r["n"]

# training sizes (from the audit snapshot)
TRAIN_N = {"vulds": 32011, "vulds_ccpp": 10119, "bigvul": 148911,
           "devign": 21788, "reveal": 17974, "primevul": 176509,
           "titanvul": 60422, "icvul": 6105}


def share(a, b):
    n = dup.get((a, b), 0)
    return n / min(TRAIN_N[a], TRAIN_N[b])


def pairs_at(tau):
    p = set()
    for a in SOURCES:
        for b in SOURCES:
            if a >= b:
                continue
            s = share(a, b)
            if s >= tau:
                p.add((a, b))
                p.add((b, a))
    # documented subset relation: VulDS-CCPP is contained in VulDS
    p.add(("vulds", "vulds_ccpp"))
    p.add(("vulds_ccpp", "vulds"))
    return p


def clean_mean(model, src, pairs):
    row = auc[model].get(src, {})
    vals = [v for t, v in row.items() if t != src and (src, t) not in pairs]
    return sum(vals) / len(vals) if vals else None


def pairs_documented():
    """Pairs named by provenance evidence in the manuscript / review."""
    p = {("vulds", "vulds_ccpp"), ("vulds_ccpp", "vulds"),
         ("primevul", "bigvul"), ("bigvul", "primevul"),
         ("primevul", "reveal"), ("reveal", "primevul")}
    return p


RULES = {"documented": pairs_documented(), "tau0.05": pairs_at(0.05)}
try:
    RULES["tau0.01"] = pairs_at(0.01)
except Exception:
    pass

print("== same-origin pairs by rule ==")
res = {}
for name, pairs in RULES.items():
    res[name] = {"pairs": sorted(pairs), "means": {}}
    print("\n-- rule = %s (%d directed pairs) --" % (name, len(pairs)))
    for s in SOURCES:
        ms = [clean_mean(m, s, pairs) for m in MODELS]
        ms = [v for v in ms if v is not None]
        kept = [t for t in SOURCES if t != s and (s, t) not in pairs]
        res[name]["means"][s] = {
            "clean_mean": (sum(ms) / len(ms)) if ms else None,
            "n_targets": len(kept), "kept": kept}
        print("%-11s clean=%s  targets=%d  %s" % (
            s, ("%.3f" % (sum(ms) / len(ms))) if ms else "n/a",
            len(kept), ",".join(kept)))

with open(os.path.join(OUT, "same_origin_means.json"), "w", encoding="utf-8") as f:
    json.dump({"rule": "exact-duplicate share of the smaller training corpus",
               "train_sizes": TRAIN_N, "results": res}, f, indent=1)
