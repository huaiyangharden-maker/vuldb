# -*- coding: utf-8 -*-
"""Aggregate the supplementary runs into one JSON for writing back to the paper.

Covers:
  1. multi-seed main matrix (seeds 42/43/44, 4 Stage-2 models, VulDS + VulDS-CCPP);
  2. semantic near-duplicate sensitivity (2 models, 2 epochs, Full 2-ep reference);
  3. CVE-clustered bootstrap CIs and per-language metrics (5 models).

Missing files are reported, not fatal, so the script can be re-run as the
queues drain. Output: baseline/results_rep/_summary_final.json
"""
import json
import os

import numpy as np

BASE = r"d:\my_datavul\baseline"
RES = os.path.join(BASE, "results_rep")
ABL = os.path.join(BASE, "results_ablation")
CI = os.path.join(RES, "_ci")
OUT = os.path.join(RES, "_summary_final.json")

MODELS = ["codeberta", "graphcodebert", "plbart", "codet5"]
SEEDS = [42, 43, 44]
SPLITS = ["vulds", "vulds_ccpp"]


def load(path):
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def auc_of(d, split):
    if d is None:
        return None
    t = d.get("test", {}).get(split)
    return None if t is None else round(float(t["auc"]), 4)


def multiseed():
    out = {}
    for m in MODELS:
        per_split = {}
        for sp in SPLITS:
            vals = []
            for s in SEEDS:
                fn = f"func_level_rep_{m}_vulds.json" if s == 42 else \
                     f"func_level_rep_{m}_vulds_seed{s}.json"
                a = auc_of(load(os.path.join(RES, fn)), sp)
                if a is not None:
                    vals.append((s, a))
            if not vals:
                continue
            xs = [v for _, v in vals]
            per_split[sp] = {
                "pairs": vals,
                "mean": round(float(np.mean(xs)), 4),
                "std": round(float(np.std(xs)), 4),
                "range": round(float(max(xs) - min(xs)), 4),
                "n": len(xs),
            }
        out[m] = per_split
    return out


def neardup():
    # Full 2-epoch reference arm lives in results_match (AUC .6288 / .6367)
    ref = {}
    for m in ["codeberta", "graphcodebert"]:
        full = load(os.path.join(BASE, "results_match", f"func_level_{m}_match_vulds.json"))
        ref[m] = auc_of(full, "vulds")
    out = {}
    for m in ["codeberta", "graphcodebert"]:
        d = load(os.path.join(ABL, f"func_level_{m}_neardup.json"))
        nd = auc_of(d, "vulds")
        f = ref[m]
        out[m] = {"full_2ep": f, "neardup": nd,
                  "delta": None if (f is None or nd is None) else round(nd - f, 4),
                  "n_train": None if d is None else d.get("n_train")}
    return out


def cis():
    out = {}
    for m in ["codebert", "codeberta", "graphcodebert", "plbart", "codet5"]:
        for sp in SPLITS:
            d = load(os.path.join(CI, f"ci_{m}_{sp}.json"))
            if d:
                out[f"ci_{m}_{sp}"] = {
                    "auc": d["auc"], "mcc": d["mcc"], "bacc": d["bacc"],
                    "auc_ci": d["ci95_cluster_bootstrap"]["auc"],
                    "mcc_ci": d["ci95_cluster_bootstrap"]["mcc"],
                    "bacc_ci": d["ci95_cluster_bootstrap"]["bacc"],
                    "n": d["n"], "n_pos": d["n_pos"],
                }
    return out


def language():
    d = load(os.path.join(CI, "ci_codebert_vulds.json"))
    return {} if d is None else d.get("language", {})


def main():
    res = {"multiseed": multiseed(), "neardup": neardup(),
           "ci": cis(), "language": language()}
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)

    print("=== multi-seed AUC (seeds 42/43/44) ===")
    for m, per in res["multiseed"].items():
        for sp, v in per.items():
            print(f"{m:<14} {sp:<11} n={v['n']} mean={v['mean']:.4f} "
                  f"std={v['std']:.4f} range={v['range']:.4f} pairs={v['pairs']}")
    print("=== near-duplicate sensitivity (VulDS test, 2 epochs) ===")
    for m, v in res["neardup"].items():
        print(f"{m:<14} full={v['full_2ep']} neardup={v['neardup']} "
              f"delta={v['delta']} n_train={v['n_train']}")
    print("=== CVE-clustered bootstrap 95% CI ===")
    for k, v in res["ci"].items():
        print(f"{k:<22} AUC={v['auc']} {v['auc_ci']} MCC={v['mcc']} {v['mcc_ci']} "
              f"BACC={v['bacc']} {v['bacc_ci']} n={v['n']}")
    print("=== per-language (CodeBERT, VulDS test) ===")
    for k, v in res["language"].items():
        print(f"{k:<11} n={v['n']:<5} pos={v['n_pos']:<5} P={v['precision']:.4f} "
              f"R={v['recall']:.4f} F1={v['f1']:.4f}")
    print(f"\nwrote {OUT}")


if __name__ == "__main__":
    main()
