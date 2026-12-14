# -*- coding: utf-8 -*-
"""Regenerate the propagation-sensitivity table (AUC and Delta-AUC).

Reads experiment_results/prop_sensitivity.json (all five arms on the 9,307-row
Full test set) and experiment_results/prop_multimetric.json (the Strict and
Extended default arms re-scored on the canonical 9,031-row Extended test set).
"""
import json
import os

BASE = r"d:\my_datavul"
OUT = os.path.join(BASE, r"audit\out")
os.makedirs(OUT, exist_ok=True)

sens = json.load(open(os.path.join(BASE, r"experiment_results\prop_sensitivity.json"),
                     encoding="utf-8"))
multi = json.load(open(os.path.join(BASE, r"experiment_results\prop_multimetric.json"),
                      encoding="utf-8"))

by_setup = {}
for r in sens:
    by_setup.setdefault(r["setup"], {})[r["model"]] = r

default = by_setup["Two-hop (default)"]
rows = []
for setup, models in by_setup.items():
    rows.append({
        "setup": setup,
        "n": models["codeberta"]["n"],
        "codeberta_auc": models["codeberta"]["auc"],
        "codeberta_delta": models["codeberta"]["auc"] - default["codeberta"]["auc"],
        "graphcodebert_auc": models["graphcodebert"]["auc"],
        "graphcodebert_delta": models["graphcodebert"]["auc"] - default["graphcodebert"]["auc"],
    })

canonical = {}
for r in multi:
    canonical["%s/%s" % (r["setup"], r["model"])] = r["ext_test"]

with open(os.path.join(OUT, "prop_table.json"), "w", encoding="utf-8") as f:
    json.dump({"auxiliary_9307": rows, "canonical_9031": canonical}, f, indent=1)

print("%-20s %6s %6s %8s %6s %8s" % ("setup", "CB", "dCB", "GC", "dGC", "n"))
for r in rows:
    print("%-20s %.4f %+.4f %.4f %+.4f %d" % (
        r["setup"], r["codeberta_auc"], r["codeberta_delta"],
        r["graphcodebert_auc"], r["graphcodebert_delta"], r["n"]))
print("\ncanonical 9,031 (Strict -> Extended)")
for k, v in canonical.items():
    print("  %-28s n=%d auc=%.4f" % (k, v["n"], v["auc"]))
