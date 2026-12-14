# -*- coding: utf-8 -*-
"""Run clustered-bootstrap CI + language breakdown for the five models.

Waits until the multi-seed and near-duplicate runs have released the GPU,
then performs inference only (no training) on the frozen VulDS and VulDS-CCPP
test splits.

Usage: python experiment_code/_driver_ci.py
"""
import json
import os
import subprocess
import sys
import time

BASE = r"d:\my_datavul\baseline"
PY = r"D:\anaconda_envs\envs\py311gpu\python.exe"
SCRIPT = r"d:\my_datavul\experiment_code\_bootstrap_ci.py"
RES = os.path.join(BASE, "results_rep")
OUT = os.path.join(RES, "_ci")
MODELS = ["codebert", "codeberta", "graphcodebert", "plbart", "codet5"]
MS = [f"rep_{m}_vulds_seed{s}" for s in (43, 44)
      for m in ("codeberta", "graphcodebert", "plbart", "codet5")]
ND = ["codeberta_neardup", "graphcodebert_neardup"]


def ready(marker):
    return os.path.exists(os.path.join(RES, "_done", marker))


def wait_all():
    t0 = time.time()
    while not (all(ready(t) for t in MS) and
               all(os.path.exists(os.path.join(BASE, "results_ablation", "_done", t))
                   for t in ND)):
        if time.time() - t0 > 16 * 3600:
            raise RuntimeError("wait timeout")
        time.sleep(180)


def main():
    wait_all()
    print("[gpu] training queues finished", flush=True)
    for m in MODELS:
        for split, task in (("vulds", "vulds"), ("vulds_ccpp", "vulds_ccpp")):
            tag = f"ci_{m}_{split}"
            if os.path.exists(os.path.join(OUT, f"{tag}.json")):
                print(f"[skip] {tag}", flush=True)
                continue
            cmd = [PY, SCRIPT, "--ckpt", f"rep_{m}_vulds",
                   "--results", f"func_level_rep_{m}_vulds.json",
                   "--split", split, "--tag", tag, "--task", task]
            env = dict(os.environ)
            env["PYTHONPATH"] = r"d:\my_datavul\.pyfix" + os.pathsep + BASE
            print(f"\n[ci] {tag}", flush=True)
            r = subprocess.run(cmd, env=env, cwd=BASE)
            if r.returncode != 0:
                print(f"[FAIL] {tag} rc={r.returncode}", flush=True)


if __name__ == "__main__":
    main()
