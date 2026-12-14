# -*- coding: utf-8 -*-
"""RQ4 tier ablation under the MAIN protocol (6 epochs).

Trains layer_s / layer_sar / layer_sarp with CodeBERTa and GraphCodeBERT on
baseline/data_rep_layers, evaluating on the common VulDS test set
(9,307 rows / 4,268 positives).  The Full arm already exists in
results_rep (rep_*_vulds), so it is not retrained.

Resume-safe: a run is skipped when its func_level_*.json already exists.
"""
import json
import os
import subprocess
import sys
import time

BASE = r"d:\my_datavul\baseline"
DATA = os.path.join(BASE, "data_rep_layers")
RES = os.path.join(BASE, "results_rq4_main")
CKPT = os.path.join(BASE, "ckpt_rq4_main")
LOGS = os.path.join(BASE, "logs_rq4_main")
for _d in (RES, CKPT, LOGS):
    os.makedirs(_d, exist_ok=True)

COMMON = [
    "--epochs", "6", "--bs", "8", "--grad_accum", "4", "--lr", "2e-5",
    "--max_len", "512", "--max_train", "80000", "--seed", "42",
    "--data_dir", DATA, "--results_dir", RES, "--num_workers", "0",
]

ARMS = ["layer_s", "layer_sar", "layer_sarp"]
MODELS = ["codeberta", "graphcodebert"]

t_all = time.time()
for arm in ARMS:
    for model in MODELS:
        tag = f"rq4_{model}_{arm}"
        out_json = os.path.join(RES, f"func_level_{tag}.json")
        if os.path.exists(out_json):
            print(f"[skip] {tag} already done", flush=True)
            continue
        log = os.path.join(LOGS, tag + ".log")
        cmd = [
            sys.executable, os.path.join(BASE, "train_stage2.py"),
            "--model", model, "--train", arm, "--eval", "vulds",
            "--tag", tag, "--out_dir", os.path.join(CKPT, tag),
        ] + COMMON
        t0 = time.time()
        print(f"[run] {tag} start {time.strftime('%H:%M:%S')}", flush=True)
        with open(log, "w", encoding="utf-8") as f:
            p = subprocess.run(cmd, cwd=BASE, stdout=f, stderr=subprocess.STDOUT)
        ok = os.path.exists(out_json)
        print(f"[run] {tag} rc={p.returncode} ok={ok} "
              f"{(time.time() - t0) / 60:.1f}min", flush=True)

print("\n===== summary (VulDS test) =====", flush=True)
for arm in ARMS:
    for model in MODELS:
        p = os.path.join(RES, f"func_level_rq4_{model}_{arm}.json")
        if not os.path.exists(p):
            print(f"{arm:12s} {model:14s} MISSING", flush=True)
            continue
        m = json.load(open(p, encoding="utf-8"))["test"]["vulds"]
        print(f"{arm:12s} {model:14s} auc={m['auc']:.4f} "
              f"f1={m['f1']:.4f} f1@0.5={m['f1_at_0p5']:.4f} n={m['n']}",
              flush=True)
print(f"[all] {(time.time() - t_all) / 3600:.2f}h", flush=True)
