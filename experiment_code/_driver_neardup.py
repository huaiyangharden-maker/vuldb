# -*- coding: utf-8 -*-
"""Semantic near-duplicate sensitivity: retrain on the N3-guarded VulDS train.

Waits until the multi-seed runs release the GPU, then runs two 2-epoch models
under exactly the layer-arm protocol (bs 4, grad-accum 8), so the result is
comparable with the Full arm of Table layercurve.

Usage: python experiment_code/_driver_neardup.py
"""
import json
import os
import subprocess
import time

BASE = r"d:\my_datavul\baseline"
PY = r"D:\anaconda_envs\envs\py311gpu\python.exe"
SCRIPT = os.path.join(BASE, "train_stage2.py")
DATA = os.path.join(BASE, "data_rep_neardup")
RES = os.path.join(BASE, "results_ablation")
MODELS = ["codeberta", "graphcodebert"]
SEEDS = [42, 43, 44]
TAGS = [f"rep_{m}_vulds_seed{s}" for s in SEEDS for m in
        ("codeberta", "graphcodebert", "plbart", "codet5")]


def wait_gpu():
    t0 = time.time()
    while True:
        done = [os.path.exists(os.path.join(BASE, "results_rep", "_done", t)) for t in TAGS]
        if all(done):
            return
        if time.time() - t0 > 14 * 3600:
            raise RuntimeError("multi-seed wait timeout")
        time.sleep(120)


def main():
    assert os.path.exists(os.path.join(DATA, "vulds", "train.jsonl")), DATA
    wait_gpu()
    print("[gpu] multi-seed finished", flush=True)
    for m in MODELS:
        tag = f"{m}_neardup"
        marker = os.path.join(RES, "_done", tag)
        if os.path.exists(marker):
            print(f"[skip] {tag}", flush=True)
            continue
        cmd = [PY, SCRIPT, "--model", m, "--train", "vulds", "--eval", "vulds",
               "--epochs", "2", "--bs", "4", "--grad_accum", "8", "--lr", "2e-5",
               "--max_len", "512", "--max_train", "80000", "--num_workers", "0",
               "--seed", "42", "--patience", "0", "--tag", tag,
               "--data_dir", DATA, "--results_dir", RES]
        env = dict(os.environ)
        env["PYTHONPATH"] = r"d:\my_datavul\.pyfix" + os.pathsep + BASE
        print(f"\n[run] {tag}", flush=True)
        r = subprocess.run(cmd, env=env, cwd=BASE)
        if r.returncode != 0:
            print(f"[FAIL] {tag} rc={r.returncode}", flush=True)
            continue
        os.makedirs(os.path.dirname(marker), exist_ok=True)
        open(marker, "w", encoding="utf-8").write("ok\n")
        d = json.load(open(os.path.join(RES, f"func_level_{tag}.json"), encoding="utf-8"))
        print(f"[done] {tag} {d['test']['vulds']}", flush=True)


if __name__ == "__main__":
    main()
