# -*- coding: utf-8 -*-
"""Two-directional exact-duplicate audit between VulDS and the six external sets.

The manuscript's Table 7 audit was one-directional (external training vs VulDS).
Reviewers asked whether VulDS itself also leaks into external dev/test splits, so
we recompute literal (whitespace-stripped SHA1) overlap in *both* directions on a
single frozen snapshot (data_dedup8).
"""
import hashlib
import itertools
import json
import os
import re

BASE = r"d:\my_datavul\baseline\data_dedup8"
OUT = r"d:\my_datavul\revision\out"
os.makedirs(OUT, exist_ok=True)

SETS = ["vulds", "vulds_ccpp", "bigvul", "devign", "reveal", "primevul",
        "titanvul", "icvul"]
SPLITS = ["train", "test"]
WS = re.compile(r"\s+")


def hashes(path):
    s = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            code = rec.get("func") or rec.get("code") or ""
            if not code:
                continue
            s.add(hashlib.sha1(WS.sub("", code).encode("utf-8", "ignore")).hexdigest())
    return s


H = {}
for d in SETS:
    for sp in SPLITS:
        p = os.path.join(BASE, d, sp + ".jsonl")
        H[(d, sp)] = hashes(p)
        print("hashed %-11s %-5s %6d unique" % (d, sp, len(H[(d, sp)])))

rows = []
for a, b in itertools.permutations(SETS, 2):
    for sa in SPLITS:
        for sb in SPLITS:
            inter = len(H[(a, sa)] & H[(b, sb)])
            if inter:
                rows.append({"a": a, "a_split": sa, "b": b, "b_split": sb,
                             "n": inter,
                             "frac_of_a": inter / max(len(H[(a, sa)]), 1)})

rows.sort(key=lambda r: -r["n"])
with open(os.path.join(OUT, "exact_overlap.json"), "w", encoding="utf-8") as f:
    json.dump({"sets": SETS, "rows": rows}, f, indent=1)

print("\n== largest cross-dataset exact overlaps ==")
for r in rows[:18]:
    print("%-10s %-5s -> %-10s %-5s  %6d  (%.2f%% of source)" % (
        r["a"], r["a_split"], r["b"], r["b_split"], r["n"], 100 * r["frac_of_a"]))

print("\n== VulDS rows ==")
for r in rows:
    if r["a"] == "vulds":
        print("  vulds %-5s -> %-9s %-5s %6d (%.2f%%)" % (
            r["a_split"], r["b"], r["b_split"], r["n"], 100 * r["frac_of_a"]))
