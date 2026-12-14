# -*- coding: utf-8 -*-
"""Build the semantic near-duplicate sensitivity dataset (N3 guard).

Removes VulDS training functions whose token-level Jaccard similarity to any
evaluation function (VulDS val/test) is >= 0.9. This isolates the effect of the
residual semantic overlap that the deterministic SHA1 audit does not remove.

Output: baseline/data_rep_neardup/{vulds,vulds_ccpp}/...
  train.jsonl   = VulDS train minus near-duplicate rows
  valid/test    = copies of the frozen files (evaluation is unchanged)
"""
import hashlib
import json
import os
import re
import shutil
from collections import Counter, defaultdict

BASE = r"d:\my_datavul\baseline"
SRC = os.path.join(BASE, "data_rep")
DST = os.path.join(BASE, "data_rep_neardup")
TOK = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+|\S")
K = 4
JACCARD = 0.9


def shingles(code):
    toks = [t.lower() for t in TOK.findall(code or "")]
    if len(toks) < K:
        return frozenset(["\x1f".join(toks)]) if toks else frozenset()
    return frozenset("\x1f".join(toks[i:i + K]) for i in range(len(toks) - K + 1))


def main():
    evals = []
    for sp in ("valid", "test"):
        p = os.path.join(SRC, "vulds", f"{sp}.jsonl")
        for ln in open(p, encoding="utf-8"):
            ln = ln.strip()
            if ln:
                evals.append(shingles(json.loads(ln)["code"]))
    print(f"[eval] {len(evals):,} evaluation functions", flush=True)

    df = Counter()
    for s in evals:
        df.update(s)
    post = defaultdict(list)
    for j, s in enumerate(evals):
        for g in s:
            post[g].append(j)
    print(f"[index] {len(df):,} distinct shingles", flush=True)

    def near_dups(s):
        """Return evaluation ids with Jaccard(s, e) >= JACCARD."""
        if not s:
            return []
        # rarest shingles are guaranteed to be shared under high Jaccard
        rare = sorted(s, key=lambda g: df.get(g, 0))[:200]
        cnt = Counter()
        for g in rare:
            for j in post.get(g, ()):          # bounded by rare-shingle posting lists
                cnt[j] += 1
        thr = 0.8 * len(rare)
        out = []
        for j, c in cnt.items():
            if c < thr:
                continue
            e = evals[j]
            inter = len(s & e)
            if inter and inter / len(s | e) >= JACCARD:
                out.append(j)
        return out

    for sub in ("vulds", "vulds_ccpp"):
        for sp, fn in (("valid", "valid.jsonl"), ("test", "test.jsonl"),
                       ("valid", "meta_valid.jsonl"), ("test", "meta_test.jsonl")):
            sd = os.path.join(SRC, sub, fn)
            dd = os.path.join(DST, sub, fn)
            if os.path.exists(sd):
                os.makedirs(os.path.dirname(dd), exist_ok=True)
                shutil.copyfile(sd, dd)

    src_tr = os.path.join(SRC, "vulds", "train.jsonl")
    dst_tr = os.path.join(DST, "vulds", "train.jsonl")
    os.makedirs(os.path.dirname(dst_tr), exist_ok=True)
    n = kept = removed_pos = removed_neg = 0
    hit_pairs = 0
    with open(src_tr, encoding="utf-8") as f, open(dst_tr, "w", encoding="utf-8") as g:
        for ln in f:
            ln = ln.strip()
            if not ln:
                continue
            r = json.loads(ln)
            n += 1
            hits = near_dups(shingles(r["code"]))
            hit_pairs += len(hits)
            if hits:
                if r["label"] == 1:
                    removed_pos += 1
                else:
                    removed_neg += 1
                continue
            kept += 1
            g.write(json.dumps(r, ensure_ascii=False) + "\n")
            if n % 5000 == 0:
                print(f"  scanned {n:,} kept {kept:,}", flush=True)

    summary = {"train_rows_before": n, "train_rows_after": kept,
               "removed_rows": n - kept, "removed_pos": removed_pos,
               "removed_neg": removed_neg, "hit_pairs": hit_pairs,
               "jaccard": JACCARD, "k": K}
    with open(os.path.join(DST, "neardup_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1)
    print(json.dumps(summary, indent=1), flush=True)


if __name__ == "__main__":
    main()
