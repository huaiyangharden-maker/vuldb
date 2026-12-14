# -*- coding: utf-8 -*-
"""Resolution step of the single-pass labeling: assign candidates without diff-level evidence.

Each candidate is examined once inside the same labeling pass; this is not a
resubmission of a failed request, and the ordinary response cache is used.

Usage:
  python experiment_code/resolve_unlabeled.py --dry-run
  python experiment_code/resolve_unlabeled.py --years 2022,2023,2024,2025 --limit 5
  python experiment_code/resolve_unlabeled.py --years 2022,2023,2024,2025
"""
from __future__ import annotations

import io
import json
import os
import sys
import time
import hashlib
import threading
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, "d:/my_datavul")
from vulds.llm_filter import MonoLLMFilter, LABEL_SECURITY
from vulds.config import load_config

DS = "d:/my_datavul/output/vulds_dataset.json"
CFG = "d:/my_datavul/config.json"
OUT = "d:/my_datavul/output/resolution_v2.jsonl"
CALL_TIMEOUT = 300                          # s per sample (matches diag script)


class _Timeout(Exception):
    pass


def _call_with_timeout(fn, args=(), kwargs=None, timeout=CALL_TIMEOUT):
    kwargs = kwargs or {}
    holder = {}

    def _worker():
        try:
            holder["r"] = fn(*args, **kwargs)
        except Exception as e:  # noqa: BLE001
            holder["e"] = e

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise _Timeout(f"timeout {timeout}s")
    if "e" in holder:
        raise holder["e"]
    return holder["r"]


def load_ds():
    with io.open(DS, encoding="utf-8") as f:
        return json.load(f)


def year_of(s):
    d = s.get("commit_date") or s.get("cve_published") or ""
    return d[:4] if len(d) >= 4 else ""


def sid_of(s):
    """Stable per-function key: cve|file|sha1(function body).

    cve_id+file alone is NOT unique (several patched functions can live in the
    same file), so a code fingerprint is required for a lossless merge.
    """
    body = s.get("func_before") or s.get("function") or s.get("before_raw") or ""
    if isinstance(body, list):
        body = "\n".join(map(str, body))
    h = hashlib.sha1(body.encode("utf-8", "ignore")).hexdigest()[:12]
    return f"{s.get('cve_id')}|{s.get('file')}|{h}"


def select_targets(data, years, dry_run=False):
    """evidence-unresolved ('none' provenance) positives in the target commit years."""
    rows = []
    for split, items in data.get("splits", {}).items():
        for s in items:
            if s.get("label_provenance") != "none":
                continue
            y = year_of(s)
            if years and y not in years:
                continue
            rows.append((split, y, s))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--years", default="2022,2023,2024,2025",
                    help="comma list of commit years to re-annotate")
    ap.add_argument("--limit", type=int, default=0, help="max samples (0=all)")
    ap.add_argument("--workers", type=int, default=1)
    args = ap.parse_args()
    years = {y.strip() for y in args.years.split(",") if y.strip()}

    data = load_ds()
    rows = select_targets(data, years)
    per_year = Counter(y for _, y, _ in rows)
    print(f"evidence-unresolved samples {len(rows)}  by year: "
          f"{dict(sorted(per_year.items()))}")

    if args.dry_run:
        # per-year success estimate uses the paper's audit-layer rates
        return

    cfg = load_config(CFG)
    llm = MonoLLMFilter(cfg)
    ok, err = llm.ping()
    print(f"LLM {llm.provider} {llm.analysis_model} ok={ok} err={err}", flush=True)
    if not ok:
        sys.exit("LLM ping failed, abort.")
    # 1 vote, sequential votes
    llm.n_votes = 1
    llm.parallel_votes = False

    done = set()
    if os.path.exists(OUT):
        for ln in io.open(OUT, encoding="utf-8"):
            ln = ln.strip()
            if ln:
                done.add(json.loads(ln)["sample_id"])
    print(f"already done: {len(done)}", flush=True)

    fout = io.open(OUT, "a", encoding="utf-8")
    write_lock = threading.Lock()
    stats = Counter()
    by_year = defaultdict(Counter)
    done_n = len(done)

    def process(s):
        split, y, s = s
        sid = sid_of(s)
        t0 = time.time()
        try:
            r = _call_with_timeout(llm.filter, args=(s,))
            rec = {
                "sample_id": sid, "split": split, "year": y,
                "cve_id": s.get("cve_id"), "file": s.get("file"),
                "lang": s.get("lang") or s.get("language"),
                "keep": bool(r.get("keep")),
                "label": (r.get("classification") or {}).get("label"),
                "confidence": (r.get("classification") or {}).get("confidence"),
                "undecidable": bool(r.get("undecidable")),
                "llm_error": bool(r.get("llm_error")),
                "llm_timeout": False,
                "rca_status": (r.get("root_cause") or {}).get("rca_status"),
                "reasoning": ((r.get("root_cause") or {}).get("reasoning") or "")[:200],
            }
        except _Timeout:
            rec = {"sample_id": sid, "split": split, "year": y,
                   "cve_id": s.get("cve_id"), "file": s.get("file"),
                   "llm_timeout": True, "keep": None}
        except Exception as e:  # noqa: BLE001
            rec = {"sample_id": sid, "split": split, "year": y,
                   "cve_id": s.get("cve_id"), "file": s.get("file"),
                   "llm_error": True, "keep": None, "err": str(e)[:200]}
        with write_lock:
            fout.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fout.flush()
            k = "keep" if rec.get("keep") else ("reject" if rec.get("keep") is False
                                                 else ("timeout" if rec.get("llm_timeout")
                                                       else "error"))
            stats[k] += 1
            by_year[y][k] += 1
            n_done = done_n + sum(stats.values())
            if n_done % 20 == 0:
                print(f"  [{n_done}] {dict(stats)} ({time.time()-t0:.0f}s/last)",
                      flush=True)
        return rec

    pending = []
    seen = set()
    for split, y, s in rows:
        k = sid_of(s)
        if k in done or k in seen:
            continue
        seen.add(k)
        pending.append((split, y, s))
    if args.limit:
        pending = pending[: args.limit]
    print(f"to process: {len(pending)}  distinct keys: {len(seen)}", flush=True)

    if args.workers > 1:
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            for _ in as_completed([ex.submit(process, p) for p in pending]):
                pass
    else:
        for p in pending:
            process(p)

    fout.close()
    print("\nDONE", dict(stats))
    for y in sorted(by_year):
        print(f"  {y}: {dict(by_year[y])}", flush=True)


if __name__ == "__main__":
    main()
