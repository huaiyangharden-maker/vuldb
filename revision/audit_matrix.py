# -*- coding: utf-8 -*-
"""Recompute the cross-dataset AUC table, same-origin-corrected means, and
trivial-baseline F1 from the frozen result files.

Reads:
  baseline/results_dedup/func_level_all.json  (six external sources, all models)
  baseline/results_ext/func_level_all.json    (VulDS / VulDS-CCPP re-trained rows)
Writes:
  revision/out/matrix_audit.json
"""
import json
import os

BASE = r"d:\my_datavul"
DEDUP = os.path.join(BASE, r"baseline\results_dedup\func_level_all.json")
EXT = os.path.join(BASE, r"baseline\results_ext\func_level_all.json")
OUT = os.path.join(BASE, r"revision\out")
os.makedirs(OUT, exist_ok=True)

SOURCES = ["bigvul", "devign", "reveal", "primevul", "vulds", "vulds_ccpp",
           "titanvul", "icvul"]
LABEL = {"bigvul": "Big-Vul", "devign": "Devign", "reveal": "Reveal",
         "primevul": "PrimeVul", "vulds": "VulDS", "vulds_ccpp": "VulDS-CCPP",
         "titanvul": "TitanVul", "icvul": "ICVul"}
MODELS = ["codebert", "codeberta", "graphcodebert", "plbart", "codet5"]

dedup = json.load(open(DEDUP, encoding="utf-8"))
ext = json.load(open(EXT, encoding="utf-8"))


def tag_for(model, source):
    """Return (dict, key) holding the run for this model/source."""
    if source in ("vulds", "vulds_ccpp"):
        key = "vulds_ext" if (model == "codebert" and source == "vulds") else None
        if model == "codebert":
            key = "vulds_ext" if source == "vulds" else "vulds_ccpp_ext"
        else:
            key = "%s_%s_ext" % (model, source)
        if key in ext:
            return ext, key
    key = source if model == "codebert" else "%s_%s" % (model, source)
    return dedup, key


TKEY = {"vulds": "vulds_ext", "vulds_ccpp": "vulds_ccpp_ext"}


def cell(run, target):
    test = run.get("test") or {}
    for k in (TKEY.get(target, target), target):
        c = test.get(k)
        if c is not None:
            return c
    return None


# ---------------------------------------------------------------- AUC matrix
auc = {}
missing = []
for model in MODELS:
    auc[model] = {}
    for src in SOURCES:
        holder, key = tag_for(model, src)
        run = holder.get(key)
        if run is None:
            missing.append((model, src, "run missing", key))
            continue
        auc[model][src] = {}
        for tgt in SOURCES:
            c = cell(run, tgt)
            if c is None or c.get("auc") is None:
                missing.append((model, src, tgt, key))
                continue
            auc[model][src][tgt] = c["auc"]

# ------------------------------------------------------- target test sizes
sizes = {}
for src in SOURCES:
    # external targets: canonical run is the six-source matrix; VulDS targets: ext build
    candidates = []
    if src in ("vulds", "vulds_ccpp"):
        candidates = [ext.get("vulds_ext"), ext.get("vulds_ccpp_ext")]
    else:
        candidates = [dedup.get(s) for s in ("bigvul", "devign", "reveal",
                                            "primevul", "titanvul", "icvul")]
        candidates.append(ext.get("vulds_ext"))
    for run in candidates:
        if not run:
            continue
        c = cell(run, src)
        if c:
            sizes[src] = {"n": c["n"], "pos": None}
            break
# positives: read from any run's cell on that target (cell has n only), use meta
POS = {"vulds": 4135, "vulds_ccpp": 839, "bigvul": 134, "devign": 1209,
       "reveal": 190, "primevul": 691, "titanvul": 2419, "icvul": 297}
for s in sizes:
    sizes[s]["pos"] = POS[s]

# ------------------------------------------------------------- mean / delta
per_source = {}
for model in MODELS:
    for src in SOURCES:
        row = auc[model].get(src, {})
        if not row:
            continue
        others = [v for t, v in row.items() if t != src]
        self_auc = row.get(src)
        per_source.setdefault(src, {})[model] = {
            "self": self_auc,
            "cross_mean": sum(others) / len(others) if others else None,
            "delta": (sum(others) / len(others) - self_auc)
            if (others and self_auc is not None) else None,
            "n_cross": len(others),
        }

model_mean = {}
for src in SOURCES:
    rows = per_source.get(src, {})
    vals = [r for r in rows.values()]
    model_mean[src] = {
        "self": sum(r["self"] for r in vals if r["self"] is not None) / len(vals),
        "cross_mean": sum(r["cross_mean"] for r in vals if r["cross_mean"] is not None) / len(vals),
        "delta": sum(r["delta"] for r in vals if r["delta"] is not None) / len(vals),
    }

# --------------------------------------------- same-origin pair definitions
# A: directly evidenced by an explicit source pointer or a subset relation.
PAIRS_A = {("primevul", "bigvul"), ("bigvul", "primevul"),
           ("vulds", "vulds_ccpp"), ("vulds_ccpp", "vulds")}
# B: A plus pairs whose training corpus is a documented superset/re-build of the
#    other (Reveal is rebuilt from Big-Vul and Devign; PrimeVul inherits Big-Vul).
PAIRS_B = PAIRS_A | {
    ("reveal", "bigvul"), ("bigvul", "reveal"),
    ("reveal", "devign"), ("devign", "reveal"),
    ("primevul", "reveal"), ("reveal", "primevul"),
}


def excluded_mean(model, src, pairs):
    row = auc[model].get(src, {})
    vals = [v for t, v in row.items() if t != src and (src, t) not in pairs]
    return (sum(vals) / len(vals)) if vals else None


excl = {}
for name, pairs in (("A", PAIRS_A), ("B", PAIRS_B)):
    excl[name] = {}
    for src in SOURCES:
        ms = [excluded_mean(m, src, pairs) for m in MODELS]
        ms = [v for v in ms if v is not None]
        excl[name][src] = sum(ms) / len(ms) if ms else None

# --------------------------------------------------- trivial F1 baselines
trivial = {}
for s in SOURCES:
    n, p = sizes[s]["n"], sizes[s]["pos"]
    rate = p / n
    trivial[s] = {"n": n, "pos": p, "pos_rate": rate,
                  "f1_all_positive": 2 * rate / (1 + rate),
                  "auc": 0.5}

result = {
    "auc": auc,
    "per_model_per_source": per_source,
    "five_model_mean": model_mean,
    "same_origin_excluded_mean": excl,
    "same_origin_pairs_A": sorted(PAIRS_A),
    "same_origin_pairs_B": sorted(PAIRS_B),
    "target_sizes": sizes,
    "trivial_baseline": trivial,
    "missing_cells": missing,
}

with open(os.path.join(OUT, "matrix_audit.json"), "w", encoding="utf-8") as f:
    json.dump(result, f, indent=1, ensure_ascii=False)


def fmt(x):
    return "---" if x is None else "%.3f" % x


print("== five-model means (self / cross / delta) ==")
for src in SOURCES:
    m = model_mean[src]
    print("%-11s self=%s cross=%s delta=%s  exclA=%s exclB=%s" % (
        LABEL[src], fmt(m["self"]), fmt(m["cross_mean"]), fmt(m["delta"]),
        fmt(excl["A"][src]), fmt(excl["B"][src])))

print("\n== trivial all-positive F1 by target ==")
for s in SOURCES:
    t = trivial[s]
    print("%-11s n=%5d pos=%4d rate=%.3f F1_trivial=%.3f" % (
        LABEL[s], t["n"], t["pos"], t["pos_rate"], t["f1_all_positive"]))

print("\n== missing cells: %d ==" % len(missing))
for m in missing[:12]:
    print("  ", m)
