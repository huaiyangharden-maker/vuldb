# -*- coding: utf-8 -*-
"""Operating-point audit from the stored per-sample probabilities.

For every (training source, model, target) cell we recompute threshold-free and
low-FPR metrics so that F1 at a 46% positive rate can be read against a trivial
all-positive predictor.  No model is retrained; this only re-scores frozen
probability files.
"""
import json
import os

import numpy as np
from scipy.stats import rankdata

BASE = r"d:\my_datavul"
PROB = os.path.join(BASE, r"experiment_results\ext_probs")
OUT = os.path.join(BASE, r"revision\out")
os.makedirs(OUT, exist_ok=True)

SOURCES = ["bigvul", "devign", "reveal", "primevul", "vulds", "vulds_ccpp",
           "titanvul", "icvul"]
TAGKEY = {"vulds": "vulds_ext", "vulds_ccpp": "vulds_ccpp_ext"}
MODELS = ["codebert", "codeberta", "graphcodebert", "plbart", "codet5"]
TAG = {}
for m in MODELS:
    for s in SOURCES:
        if s in ("vulds", "vulds_ccpp"):
            TAG[(m, s)] = TAGKEY[s] if m == "codebert" else "%s_%s" % (m, TAGKEY[s])
        else:
            TAG[(m, s)] = s if m == "codebert" else "%s_%s" % (m, s)


DIRNAME = {"vulds": "vulds_ext", "vulds_ccpp": "vulds_ccpp_ext"}


def labels_of(target):
    p = os.path.join(BASE, r"baseline\data_ext\%s\test.jsonl"
                     % DIRNAME.get(target, target))
    y = []
    with open(p, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                y.append(int(json.loads(line)["label"]))
    return np.asarray(y, dtype=np.int8)


LAB = {t: labels_of(t) for t in SOURCES}


def auc_mw(p, y):
    pos, neg = p[y == 1], p[y == 0]
    r = rankdata(np.concatenate([pos, neg]))
    return float((r[:len(pos)].sum() - len(pos) * (len(pos) + 1) / 2) /
                 (len(pos) * len(neg)))


def pr_auc(p, y):
    """Average precision (step-wise)."""
    order = np.argsort(-p)
    y = y[order]
    tp = np.cumsum(y)
    fp = np.cumsum(1 - y)
    prec = tp / np.maximum(tp + fp, 1)
    rec = tp / max(tp[-1], 1)
    return float(np.sum(np.diff(np.concatenate([[0.0], rec])) * prec))


def tpr_at_fpr(p, y, fpr):
    neg = np.sort(p[y == 0])[::-1]
    if len(neg) == 0:
        return None
    k = max(1, int(round(fpr * len(neg))))
    thr = neg[k - 1]
    return float((p[y == 1] >= thr).mean())


def at_thr(p, y, thr):
    pred = (p >= thr).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    den = np.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / den if den else 0.0
    tpr = rec
    tnr = tn / (tn + fp) if tn + fp else 0.0
    prec_neg = tn / (tn + fn) if tn + fn else 0.0
    f1_neg = (2 * prec_neg * tnr / (prec_neg + tnr)) if (prec_neg + tnr) else 0.0
    return {"f1": f1, "mcc": float(mcc), "bacc": (tpr + tnr) / 2,
            "precision": prec, "recall": rec, "macro_f1": (f1 + f1_neg) / 2}


rows = []
for m in MODELS:
    for s in SOURCES:
        tag = TAG[(m, s)]
        for t in SOURCES:
            fp = os.path.join(PROB, "%s__%s.npy" % (tag, TAGKEY.get(t, t)))
            if not os.path.exists(fp):
                continue
            p = np.load(fp).astype(np.float64)
            y = LAB[t]
            if len(p) != len(y):
                print("  [skip] %s __ %s: %d vs %d" % (tag, t, len(p), len(y)))
                continue
            rate = float(y.mean())
            rec = {
                "model": m, "source": s, "target": t,
                "n": int(len(y)), "pos": int(y.sum()),
                "auc": auc_mw(p, y),
                "pr_auc": pr_auc(p, y),
                "pr_auc_trivial": rate,
                "tpr_at_fpr5": tpr_at_fpr(p, y, 0.05),
                "tpr_at_fpr10": tpr_at_fpr(p, y, 0.10),
                "f1_trivial": 2 * rate / (1 + rate),
            }
            rec.update({"at0p5_" + k: v for k, v in at_thr(p, y, 0.5).items()})
            rows.append(rec)

with open(os.path.join(OUT, "operating_points.json"), "w", encoding="utf-8") as f:
    json.dump(rows, f, indent=1)

# compact summary: each source -> VulDS test, five-model mean
print("== training source -> VulDS test (5-model mean) ==")
print("%-11s %6s %6s %6s %6s %6s %6s" % ("source", "AUC", "PR-AUC", "TPR@5", "F1@.5", "MCC", "F1triv"))
for s in SOURCES:
    sel = [r for r in rows if r["source"] == s and r["target"] == "vulds"]
    if not sel:
        continue
    mean = lambda k: np.mean([r[k] for r in sel])
    print("%-11s %.3f  %.3f  %.3f  %.3f  %.3f  %.3f" % (
        s, mean("auc"), mean("pr_auc"), mean("tpr_at_fpr5"),
        mean("at0p5_f1"), mean("at0p5_mcc"), mean("f1_trivial")))

print("\n== self-test on VulDS targets (5-model mean) ==")
print("%-11s %5s %6s %6s %6s %6s %6s %6s %6s %6s" % (
    "target", "n", "AUC", "PR-AUC", "TPR@5", "TPR@10", "F1@.5", "MacroF1", "MCC", "F1triv"))
for t in ("vulds", "vulds_ccpp"):
    sel = [r for r in rows if r["source"] == t and r["target"] == t]
    if not sel:
        continue
    mean = lambda k: np.mean([r[k] for r in sel])
    n = sel[0]["n"]
    rate = sel[0]["pos"] / n
    print("%-11s %5d %6.3f %6.3f %6.3f %6.3f %6.3f %6.3f %6.3f %6.3f" % (
        t, n, mean("auc"), mean("pr_auc"), mean("tpr_at_fpr5"),
        mean("tpr_at_fpr10"), mean("at0p5_f1"), mean("at0p5_macro_f1"),
        mean("at0p5_mcc"), mean("f1_trivial")))
    print("   trivial all-positive: macro-F1=%.3f  MCC=0.000  bacc=%.3f" % (
        0.5 * mean("f1_trivial"), 0.5))
print("\ncells:", len(rows))
