# -*- coding: utf-8 -*-
"""Evaluate the propagation-configuration arms on the frozen VulDS test set."""
import json
import os
import sys

import numpy as np
import torch
from sklearn.metrics import average_precision_score, roc_auc_score

BASE = r"d:\my_datavul\baseline"
sys.path.insert(0, BASE)
sys.path.insert(0, r"d:\my_datavul\experiment_code")
from run_prop_multimetric import load_model, load_rows, metrics, score  # noqa: E402

TEST = os.path.join(BASE, "data_rep", "vulds", "test.jsonl")
OUT = r"d:\my_datavul\experiment_results\prop_sensitivity.json"
ROWS = [
    ("No propagation", "codeberta", "codeberta_lay_layer_sar",
     os.path.join(BASE, "results_ablation", "func_level_codeberta_lay_layer_sar.json")),
    ("No propagation", "graphcodebert", "graphcodebert_lay_layer_sar",
     os.path.join(BASE, "results_ablation", "func_level_graphcodebert_lay_layer_sar.json")),
    ("Two-hop (default)", "codeberta", "codeberta_lay_layer_sarp",
     os.path.join(BASE, "results_ablation", "func_level_codeberta_lay_layer_sarp.json")),
    ("Two-hop (default)", "graphcodebert", "graphcodebert_lay_layer_sarp",
     os.path.join(BASE, "results_ablation", "func_level_graphcodebert_lay_layer_sarp.json")),
]
for arm in ("caller", "callee", "onehop"):
    for mk in ("codeberta", "graphcodebert"):
        tag = f"{mk}_prop_{arm}"
        ROWS.append((arm, mk, tag, os.path.join(BASE, "results_sens",
                                                f"func_level_{tag}.json")))


def main():
    rows = load_rows(TEST)
    codes = [r["code"] for r in rows]
    labels = np.array([int(r["label"]) for r in rows], dtype=np.int8)
    print(f"test n={len(labels)} pos={labels.sum()}", flush=True)
    out = []
    for setup, mk, tag, res_p in ROWS:
        ckpt = os.path.join(BASE, "ckpt", tag)
        if not (os.path.exists(res_p) and
                os.path.exists(os.path.join(ckpt, "best_state.pt"))):
            print(f"[skip] {tag}", flush=True)
            continue
        rd = json.load(open(res_p, encoding="utf-8"))
        thr = float(rd["threshold"])
        model, tok = load_model(ckpt, mk)
        probs = score(model, tok, codes)
        auc = float(roc_auc_score(labels, probs))
        ap = float(average_precision_score(labels, probs))
        m = metrics(probs, labels, thr)
        m50 = metrics(probs, labels, 0.5)
        rec = {"setup": setup, "model": mk, "tag": tag, "threshold": thr,
               "auc": auc, "pr_auc": ap, "f1": m["f1"], "mcc": m["mcc"],
               "bacc": m["bacc"], "f1_at_0p5": m50["f1"],
               "mcc_at_0p5": m50["mcc"], "bacc_at_0p5": m50["bacc"],
               "n_train": rd.get("n_train"), "n": m["n"], "pos": m["pos"]}
        out.append(rec)
        print(f"{setup:<20} {mk:<14} n_train={rec['n_train']} thr={thr:.2f} "
              f"AUC={auc:.4f} AP={ap:.4f} F1@.5={m50['f1']:.4f} "
              f"MCC@.5={m50['mcc']:.4f}", flush=True)
        del model
        torch.cuda.empty_cache()
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    json.dump(out, open(OUT, "w", encoding="utf-8"), indent=2)
    print(f"[saved] {OUT}", flush=True)


if __name__ == "__main__":
    main()
