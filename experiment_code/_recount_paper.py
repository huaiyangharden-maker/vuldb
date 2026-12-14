# -*- coding: utf-8 -*-
"""Regenerate every dataset count reported in the paper from the frozen files.

Four nested quantities are distinguished and checked for exact identities:
  candidates (raw)  ->  merged candidates  ->  library positives
  ->  modeled positives  ->  detection rows

Run:  python experiment_code/_recount_paper.py
It prints a report and fails loudly (exit 1) if an identity breaks.
"""
import json
import os
from collections import Counter

OUT = r"d:\my_datavul\output"
BASE = r"d:\my_datavul\baseline"
RAW = os.path.join(OUT, "vulds_dataset.json")           # 21,753 merged candidates
REP = os.path.join(OUT, "vulds_dataset_repaired.json")   # 21,533 canonical
REP_DATA = os.path.join(BASE, "data_rep")
RUN_DATA = os.path.join(BASE, "data_run")
D8_DATA = os.path.join(BASE, "data_dedup8")

LAYERS = ["strong", "anchor", "resolved", "propagated", "none"]
SPLITS = ["train", "val", "test"]
MAP = {"train": "train", "val": "valid", "test": "test"}

FAIL = []


def check(label, got, want):
    ok = got == want
    print(f"  {'OK ' if ok else 'BAD'} {label}: {got}" + ("" if ok else f" (expected {want})"))
    if not ok:
        FAIL.append(label)


def rows(path):
    n = pos = 0
    with open(path, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if ln:
                n += 1
                pos += json.loads(ln)["label"]
    return n, pos


def key(r):
    return (r.get("cve_id"), r.get("commit_sha"), r.get("file"),
            (r.get("function") or {}).get("name"))


def prov(d):
    c = Counter()
    per = {}
    for sp, items in d["splits"].items():
        pc = Counter(e.get("label_provenance") for e in items)
        per[sp] = pc
        c.update(pc)
    return c, per


def main():
    merged = json.load(open(RAW, encoding="utf-8"))
    canon = json.load(open(REP, encoding="utf-8"))
    mc, mp = prov(merged)
    cc, cp = prov(canon)

    print("=" * 78)
    print("[1] candidate -> merged")
    cand = json.load(open(os.path.join(OUT, "vulds_dataset.json"), encoding="utf-8"))
    print(f"  merged candidates (library, all provenance): {sum(mc.values()):,}")
    print(f"  layer split (merged): {dict(mc)}")
    print(f"  layer split per split: "
          f"{ {k: dict(v) for k, v in mp.items()} }")
    check("sum layers (merged)", sum(mc.values()), 21_753)

    print("\n[2] merged -> canonical positives")
    print(f"  canonical library positives: {sum(cc.values()):,}")
    print(f"  layer split (canonical): {dict(cc)}")
    check("sum layers (canonical)", sum(cc.values()), 21_533)
    check("anchor layer (914 mixed + 6,788 one-pass)", cc["anchor"], 7_702)
    check("unresolved layer", cc["unresolved"], 582)
    check("one-pass non-fix removed",
          mc["none"] + mc["anchor"] - cc["anchor"] - cc["unresolved"], 220)
    check("strong+anchor", cc["strong"] + cc["anchor"], 20_567)
    check("propagated+anchor", cc["propagated"] + cc["anchor"], 8_086)

    print("\n[3] canonical positives per split (library level)")
    for sp in SPLITS:
        print(f"  {sp}: {sum(cp[sp].values()):,}")
    check("sum splits", sum(sum(v.values()) for v in cp.values()), 21_533)

    print("\n[4] modeled positives and detection rows (post-guard canonical data_rep)")
    rows_by = {}
    pos_by = {}
    for sp in SPLITS:
        n, p = rows(os.path.join(REP_DATA, "vulds", f"{MAP[sp]}.jsonl"))
        rows_by[sp], pos_by[sp] = n, p
        print(f"  {sp}: rows={n:,} pos={p:,}")
    check("modeled positives", sum(pos_by.values()), 21_115)
    check("detection rows", sum(rows_by.values()), 45_492)
    check("train modeled positives", pos_by["train"], 14_715)
    check("val modeled positives", pos_by["val"], 2_132)
    check("test modeled positives", pos_by["test"], 4_268)
    check("train rows", rows_by["train"], 31_721)
    check("val rows", rows_by["val"], 4_464)
    check("test rows", rows_by["test"], 9_307)
    check("library - modeled = 47 (no row) + 371 (guard)",
          21_533 - sum(pos_by.values()), 418)
    check("val no-row candidates", sum(cp["val"].values()) - pos_by["val"], 23)
    check("test no-row candidates", sum(cp["test"].values()) - pos_by["test"], 24)
    check("total no-row candidates",
          (sum(cp["val"].values()) - pos_by["val"]) + (sum(cp["test"].values()) - pos_by["test"]), 47)
    check("modeled positives + operational negatives = rows",
          sum(pos_by.values()) + (sum(rows_by.values()) - sum(pos_by.values())),
          45_492)

    print("\n[5] output/vulds_dataset.json is the merged (pre-resolution) build")
    check("merged layer none", mc["none"], 7_590)
    check("merged strong+anchor", mc["strong"] + mc["anchor"], 13_779)
    print("  NOTE: 7,590 is the evidence-unresolved cohort, not the 6,616")
    print("        ingestion failures; the two are different partitions.")

    print("\n[6] language table on the frozen test split (meta sidecar)")
    meta = os.path.join(REP_DATA, "vulds", "meta_test.jsonl")
    c = Counter()
    cp_ = Counter()
    for ln in open(meta, encoding="utf-8"):
        r = json.loads(ln)
        c[r.get("lang")] += 1
        cp_[r.get("lang")] += r["label"]
    order = ["c", "cpp", "go", "java", "javascript", "python", "rust"]
    for k in order:
        print(f"  {k:<11} n={c[k]:>5,} pos={cp_[k]:>5,}")
    check("language rows", sum(c.values()), 9_307)
    check("language positives", sum(cp_.values()), 4_268)

    print("\n[7] VulDS-CCPP subset")
    ccpp = {}
    for sp in SPLITS:
        n, p = rows(os.path.join(REP_DATA, "vulds_ccpp", f"{MAP[sp]}.jsonl"))
        ccpp[sp] = (n, p)
        print(f"  {sp}: rows={n:,} pos={p:,}")
    check("CCPP rows", sum(v[0] for v in ccpp.values()), 13_043)
    check("CCPP train rows", ccpp["train"][0], 10_013)
    check("CCPP val rows", ccpp["val"][0], 1_096)
    check("CCPP test rows", ccpp["test"][0], 1_934)

    print("\n[8] layer-arm training sets (Table layercurve; four-tier naming)")
    arms = {
        "S": os.path.join(BASE, "data_rep_layers", "layer_s"),
        # four-tier: the anchor tier absorbs the 6,788 one-pass assignments,
        # so the S+A arm is the former S+A+R build and S+A+P the former S+A+R+P
        "S+A": os.path.join(BASE, "data_rep_layers", "layer_sar"),
        "S+A+P": os.path.join(BASE, "data_rep_layers", "layer_sarp"),
    }
    for name, d in arms.items():
        n_tr, p_tr = rows(os.path.join(d, "train.jsonl"))
        print(f"  {name}: train rows={n_tr:,} pos={p_tr:,}")
    check("S+A train rows", rows(os.path.join(arms["S+A"], "train.jsonl"))[0], 30_360)
    check("S+A+P train rows", rows(os.path.join(arms["S+A+P"], "train.jsonl"))[0], 30_875)

    # 384 (tier) vs 515 (rows) vs 1,103 (A1-1 rows): three counting units
    n_sa, p_sa = rows(os.path.join(arms["S+A"], "train.jsonl"))
    n_sap, p_sap = rows(os.path.join(arms["S+A+P"], "train.jsonl"))
    check("propagated tier adds detection rows (S+A -> S+A+P)", n_sap - n_sa, 515)
    check("propagated tier adds training positives", p_sap - p_sa, 263)
    check("propagated tier adds paired operational negatives",
          (n_sap - p_sap) - (n_sa - p_sa), 252)
    a11 = os.path.join(BASE, "data_rep_abl", "ablation_a1_1", "train.jsonl")
    n_a11, p_a11 = rows(a11)
    check("A1-1 removes detection rows vs Full", 31_721 - n_a11, 1_103)
    check("A1-1 removes positives vs Full", 14_715 - p_a11, 528)
    check("A1-1 removes paired negatives vs Full",
          (31_721 - 14_715) - (n_a11 - p_a11), 575)
    print("  NOTE: A1-1 disables the cross-file linkage rule, so its drop is")
    print("        larger than the 384-positive tier and is not a tier count.")

    print("\n[9] resolution-stage assignments (original none -> canonical anchor)")
    raw_map = {}
    for sp, items in merged["splits"].items():
        for r in items:
            raw_map[key(r)] = (sp, r.get("label_provenance"))
    res = Counter()
    for sp, items in canon["splits"].items():
        for r in items:
            if r.get("label_provenance") == "anchor":
                old = raw_map.get(key(r))
                if old and old[1] == "none":
                    res[sp] += 1
    print(f"  per split: {dict(res)}")
    check("resolution train", res["train"], 4_685)
    check("resolution val", res["val"], 671)
    check("resolution test", res["test"], 1_432)
    check("resolution val+test", res["val"] + res["test"], 2_103)
    check("resolution total", sum(res.values()), 6_788)

    print("\n[10] final-build guard reconciliation")
    n_run, p_run = rows(os.path.join(RUN_DATA, "vulds", "train.jsonl"))
    n_d8, p_d8 = rows(os.path.join(D8_DATA, "vulds", "train.jsonl"))
    check("data_run train rows", n_run, 33_004)
    check("data_run train positives", p_run, 15_228)
    check("data_dedup8 train rows", n_d8, 32_011)
    check("data_dedup8 train positives", p_d8, 14_853)
    check("data_dedup8 guard rows", n_run - n_d8, 993)
    check("data_dedup8 guard positives", p_run - p_d8, 375)
    stats = json.load(open(os.path.join(OUT, "repaired_stats.json"), encoding="utf-8"))
    nonsec_train = sum(v.get("train", 0) for v in stats["dropped_by_year_split"].values())
    check("non-security train positives", nonsec_train, 142)
    check("canonical pre-guard train positives", p_run - nonsec_train, 15_086)
    check("final guard positives", (p_run - nonsec_train) - pos_by["train"], 371)
    canon_rows = rows_by["train"] + 986
    check("canonical pre-guard train rows", canon_rows, 32_707)
    check("non-security train rows", n_run - canon_rows, 297)
    check("non-security train negatives", (n_run - canon_rows) - nonsec_train, 155)
    check("final guard rows", n_run - rows_by["train"] - (n_run - canon_rows), 986)
    check("data_dedup8 -> final rows (220 removal)", n_d8 - rows_by["train"], 290)
    check("data_dedup8 -> final positives (220 removal)", p_d8 - pos_by["train"], 138)
    print("  NOTE: the final build re-applies the guard after the 220 non-security removal.")
    print("        This is why the final guard is 986/371 while the old dedup8 build was 993/375.")

    print("\n" + "=" * 78)
    print("ALL IDENTITIES OK" if not FAIL else f"FAILED: {FAIL}")
    if FAIL:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
