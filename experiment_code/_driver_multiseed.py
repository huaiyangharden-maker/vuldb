# -*- coding: utf-8 -*-
"""Multi-seed robustness runs on the frozen post-guard canonical build.

Seeds 43 and 44 supplement the seed-42 main matrix; all other settings are
identical to the main matrix (6 epochs, bs 8, grad-accum 4, lr 2e-5, max_len 512,
max_train 80,000). CodeBERT-base is not included because it was trained by the
separate train_codebert.py entry point; the four Stage-2 models cover the claim.

Usage: python experiment_code/_driver_multiseed.py [seed43|seed44|all]
Done markers: baseline/results_rep/_done/<tag>
"""
import os
import subprocess
import sys

BASE = r"d:\my_datavul\baseline"
PY = r"D:\anaconda_envs\envs\py311gpu\python.exe"
SCRIPT = os.path.join(BASE, "train_stage2.py")
DATA = os.path.join(BASE, "data_rep")
RES = os.path.join(BASE, "results_rep")
MODELS = ["codeberta", "graphcodebert", "plbart", "codet5"]
SEEDS = [43, 44]


def main():
    only = sys.argv[1] if len(sys.argv) > 1 else "all"
    jobs = []
    for seed in SEEDS:
        for m in MODELS:
            tag = f"rep_{m}_vulds_seed{seed}"
            if only != "all" and only != f"seed{seed}":
                continue
            jobs.append((m, seed, tag))
    failed = []
    for m, seed, tag in jobs:
        marker = os.path.join(RES, "_done", tag)
        if os.path.exists(marker):
            print(f"[skip] {tag}", flush=True)
            continue
        cmd = [PY, SCRIPT, "--model", m, "--train", "vulds",
               "--eval", "vulds,vulds_ccpp", "--epochs", "6", "--bs", "8",
               "--grad_accum", "4", "--lr", "2e-5", "--max_len", "512",
               "--max_train", "80000", "--num_workers", "0",
               "--seed", str(seed), "--patience", "2", "--tag", tag,
               "--data_dir", DATA, "--results_dir", RES]
        env = dict(os.environ)
        env["PYTHONPATH"] = r"d:\my_datavul\.pyfix" + os.pathsep + BASE
        print(f"\n[run] {tag}", flush=True)
        r = subprocess.run(cmd, env=env, cwd=BASE)
        if r.returncode != 0 or not os.path.exists(
                os.path.join(RES, f"func_level_{tag}.json")):
            print(f"[FAIL] {tag} rc={r.returncode}", flush=True)
            failed.append(tag)
            continue
        os.makedirs(os.path.dirname(marker), exist_ok=True)
        open(marker, "w", encoding="utf-8").write("ok\n")
        print(f"[done] {tag}", flush=True)
    print(f"[all done] failed={failed or 'none'}", flush=True)


if __name__ == "__main__":
    main()
