# -*- coding: utf-8 -*-
"""Clustered bootstrap CIs and per-language metrics on the frozen test split.

For a given checkpoint and test split this script:
  1. runs inference once (no training) and dumps per-sample probabilities;
  2. computes AUC / MCC / BACC at the arm's frozen threshold;
  3. computes per-language P/R/F1 (for the language table);
  4. computes a CVE-clustered bootstrap CI (1,000 resamples of CVEs) for AUC,
     MCC and BACC, so that correlated functions from the same CVE are not
     treated as independent observations.

Output: baseline/results_rep/_ci/<tag>.json

Usage:
  python experiment_code/_bootstrap_ci.py --ckpt rep_codebert_vulds \
      --results func_level_rep_codebert_vulds.json --split vulds --tag rep_codebert_vulds
"""
import argparse
import json
import os
import sys
from collections import defaultdict

import numpy as np
import torch
from sklearn.metrics import roc_auc_score, matthews_corrcoef, balanced_accuracy_score

BASE = r"d:\my_datavul\baseline"
sys.path.insert(0, "d:/my_datavul")
sys.path.insert(0, BASE)

from eval_per_cwe import infer_probs  # noqa: E402

OUT = os.path.join(BASE, "results_rep", "_ci")
LANGS = ["c", "cpp", "go", "java", "javascript", "python", "rust"]


def prf(probs, labels, thr):
    pred = (probs >= thr).astype(int)
    tp = int(((pred == 1) & (labels == 1)).sum())
    fp = int(((pred == 1) & (labels == 0)).sum())
    fn = int(((pred == 0) & (labels == 1)).sum())
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f = 2 * p * r / (p + r) if (p + r) else 0.0
    return {"n": int(len(labels)), "n_pos": int(labels.sum()),
            "precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4)}


def metrics(probs, labels, thr):
    pred = (probs >= thr).astype(int)
    return (float(roc_auc_score(labels, probs)),
            float(matthews_corrcoef(labels, pred)),
            float(balanced_accuracy_score(labels, pred)))


def clustered_ci(probs, labels, cves, thr, reps=1000, seed=7):
    rng = np.random.default_rng(seed)
    groups = defaultdict(list)
    for i, c in enumerate(cves):
        groups[c or "NA"].append(i)
    keys = np.array(list(groups.keys()))
    idxs = {k: np.array(v) for k, v in groups.items()}
    out = {"auc": [], "mcc": [], "bacc": []}
    for _ in range(reps):
        pick = rng.choice(keys, size=len(keys), replace=True)
        idx = np.concatenate([idxs[k] for k in pick])
        y = labels[idx]
        if len(np.unique(y)) < 2:
            continue
        a, m, b = metrics(probs[idx], y, thr)
        out["auc"].append(a)
        out["mcc"].append(m)
        out["bacc"].append(b)
    def ci(v):
        return [round(float(np.percentile(v, 2.5)), 4), round(float(np.percentile(v, 97.5)), 4)]
    return {k: ci(v) for k, v in out.items()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ckpt", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--data_root", default=os.path.join(BASE, "data_rep"))
    ap.add_argument("--split", default="vulds")
    ap.add_argument("--tag", required=True)
    ap.add_argument("--task", default="vulds")   # key in results["test"]
    args = ap.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    ddir = os.path.join(args.data_root, args.split)
    recs = [json.loads(l) for l in open(os.path.join(ddir, "test.jsonl"), encoding="utf-8")]
    metas = [json.loads(l) for l in open(os.path.join(ddir, "meta_test.jsonl"), encoding="utf-8")]
    assert len(recs) == len(metas), (len(recs), len(metas))
    with open(os.path.join(BASE, "results_rep", args.results), encoding="utf-8") as f:
        thr = json.load(f).get("threshold") or 0.5

    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    ck = os.path.join(BASE, "ckpt_rep", args.ckpt)
    tok = AutoTokenizer.from_pretrained(ck)
    model = AutoModelForSequenceClassification.from_pretrained(ck)
    model.eval().to(device)
    probs = np.asarray(infer_probs(model, tok, recs, device, 512, 32))
    labels = np.array([r["label"] for r in recs])
    cves = [m.get("cve_id") for m in metas]

    auc, mcc, bacc = metrics(probs, labels, thr)
    print(f"[{args.tag}] n={len(labels)} pos={int(labels.sum())} thr={thr:.4f} "
          f"AUC={auc:.4f} MCC={mcc:.4f} BACC={bacc:.4f}", flush=True)
    print(f"[{args.tag}] cluster bootstrap (CVE), 1000 reps ...", flush=True)
    ci = clustered_ci(probs, labels, cves, thr)

    lang = {}
    for lg in LANGS:
        sel = np.array([m.get("lang") == lg for m in metas])
        if sel.sum():
            lang[lg] = prf(probs[sel], labels[sel], thr)

    os.makedirs(OUT, exist_ok=True)
    res = {"tag": args.tag, "ckpt": args.ckpt, "split": args.split,
           "threshold": thr, "n": int(len(labels)), "n_pos": int(labels.sum()),
           "auc": round(auc, 4), "mcc": round(mcc, 4), "bacc": round(bacc, 4),
           "ci95_cluster_bootstrap": ci, "language": lang}
    with open(os.path.join(OUT, f"{args.tag}.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    np.savez(os.path.join(OUT, f"{args.tag}.npz"), probs=probs, labels=labels)
    print(f"[{args.tag}] saved. AUC CI={ci['auc']} MCC CI={ci['mcc']}", flush=True)


if __name__ == "__main__":
    main()
