"""修复标签后重训主矩阵两行（VulDS / VulDS-CCPP，5 个模型）。"""
import os
import subprocess
import sys
import time

BASE = r"d:\my_datavul\baseline"
DATA = os.path.join(BASE, "data_rep")
RES = os.path.join(BASE, "results_rep")
CKPT = os.path.join(BASE, "ckpt_rep")
LOGS = os.path.join(BASE, "logs_rep")
os.makedirs(RES, exist_ok=True)
os.makedirs(CKPT, exist_ok=True)
os.makedirs(LOGS, exist_ok=True)

EVAL = "bigvul,devign,icvul,primevul,reveal,titanvul,vulds,vulds_ccpp"
COMMON = ["--epochs", "6", "--bs", "8", "--grad_accum", "4", "--lr", "2e-5",
          "--max_len", "512", "--max_train", "80000", "--seed", "42",
          "--data_dir", DATA, "--results_dir", RES]

RUNS = [(m, s) for s in ("vulds", "vulds_ccpp")
        for m in ("codeberta", "graphcodebert", "plbart", "codet5")]

t_all = time.time()
for model, src in RUNS:
    tag = f"rep_{model}_{src}"
    log = os.path.join(LOGS, tag + ".log")
    cmd = [sys.executable, os.path.join(BASE, "train_stage2.py"),
           "--model", model, "--train", src, "--eval", EVAL,
           "--tag", tag, "--out_dir", os.path.join(CKPT, tag),
           "--num_workers", "0"] + COMMON
    t0 = time.time()
    print(f"[run] {tag} start", flush=True)
    with open(log, "w", encoding="utf-8") as f:
        p = subprocess.run(cmd, cwd=BASE, stdout=f, stderr=subprocess.STDOUT)
    ok = os.path.exists(os.path.join(RES, f"func_level_{tag}.json"))
    print(f"[run] {tag} done rc={p.returncode} ok={ok} "
          f"{(time.time()-t0)/60:.1f}min", flush=True)

# codebert 走独立脚本
for src in ("vulds", "vulds_ccpp"):
    tag = f"rep_codebert_{src}"
    log = os.path.join(LOGS, tag + ".log")
    cmd = [sys.executable, os.path.join(BASE, "train_codebert.py"),
           "--train", src, "--eval", EVAL,
           "--tag", tag, "--out_dir", os.path.join(CKPT, tag),
           "--num_workers", "0"] + COMMON
    t0 = time.time()
    print(f"[run] {tag} start", flush=True)
    with open(log, "w", encoding="utf-8") as f:
        p = subprocess.run(cmd, cwd=BASE, stdout=f, stderr=subprocess.STDOUT)
    ok = os.path.exists(os.path.join(RES, f"func_level_{tag}.json"))
    print(f"[run] {tag} done rc={p.returncode} ok={ok} "
          f"{(time.time()-t0)/60:.1f}min", flush=True)

print(f"[all] total {(time.time()-t_all)/3600:.1f}h", flush=True)
