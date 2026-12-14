# -*- coding: utf-8 -*-
"""串行编排 A（证据层级累积臂）与 B（规模/语言匹配迁移）两个实验。

A: 4 臂 × 2 模型, 2ep/bs4/accum8/seed42, 统一评估 vulds 测试集
B: 6 数据臂 × 2 模型, 10k 臂 7ep 以匹配 VulDS-native 的优化步数(≈1,984)

用法: python _driver_lm.py both|layers|match
"""
import json
import os
import shutil
import subprocess
import sys
import time

BASE = r"d:\my_datavul\baseline"
PY = sys.executable
SCRIPT = os.path.join(BASE, "train_stage2.py")
MODELS = ["codeberta", "graphcodebert"]

# ---------------- A ----------------
LAY_DATA = os.path.join(BASE, "data_rep_layers")
LAY_ARMS = ["layer_s", "layer_sa", "layer_sar", "layer_sarp"]
RES_ABL = os.path.join(BASE, "results_ablation")

# ---------------- B ----------------
REP_DATA = os.path.join(BASE, "data_rep")
MATCH_DATA = os.path.join(BASE, "data_rep_match")
RES_MATCH = os.path.join(BASE, "results_match")
MATCH_ARMS = [
    ("vulds", REP_DATA, "vulds", "vulds,vulds_ccpp", 2),
    ("vulds_10k", MATCH_DATA, "vulds_10k", "vulds,vulds_ccpp", 7),
    ("vulds_ccpp", REP_DATA, "vulds_ccpp", "vulds,vulds_ccpp", 7),
    ("bigvul_10k", MATCH_DATA, "bigvul_10k", "bigvul,vulds,vulds_ccpp", 7),
    ("primevul_10k", MATCH_DATA, "primevul_10k", "primevul,vulds,vulds_ccpp", 7),
    ("titanvul_10k", MATCH_DATA, "titanvul_10k", "titanvul,vulds,vulds_ccpp", 7),
]


def ensure_eval_copies():
    """把 vulds / vulds_ccpp 的 valid+test 复制进新数据根, 供统一评估目标读取。"""
    for root in (LAY_DATA, MATCH_DATA):
        for tgt in ("vulds", "vulds_ccpp"):
            for sp in ("valid", "test"):
                s = os.path.join(REP_DATA, tgt, f"{sp}.jsonl")
                d = os.path.join(root, tgt, f"{sp}.jsonl")
                if os.path.exists(s) and not os.path.exists(d):
                    os.makedirs(os.path.dirname(d), exist_ok=True)
                    shutil.copyfile(s, d)
                    print(f"[copy] {tgt}/{sp} -> {root}", flush=True)


def wait_ready():
    t0 = time.time()
    while not all(os.path.exists(os.path.join(LAY_DATA, a, "_layers.ok"))
                  for a in LAY_ARMS):
        if time.time() - t0 > 6 * 3600:
            raise RuntimeError("等待 layer 臂构建超时")
        time.sleep(60)
    for d in (os.path.join(MATCH_DATA, f"{n}_10k") for n in ("vulds", "bigvul",
                                                             "primevul", "titanvul")):
        assert os.path.exists(os.path.join(d, "train.jsonl")), d


def run_train(res_dir, data_dir, model, train, evald, epochs, seed, tag, patience=2):
    cmd = [PY, SCRIPT, "--model", model, "--train", train, "--eval", evald,
           "--epochs", str(epochs), "--bs", "4", "--grad_accum", "8",
           "--lr", "2e-5", "--max_len", "512", "--max_train", "80000",
           "--num_workers", "0", "--seed", str(seed), "--patience", str(patience),
           "--tag", tag, "--data_dir", data_dir, "--results_dir", res_dir]
    env = dict(os.environ)
    env["PYTHONPATH"] = r"d:\my_datavul\.pyfix" + os.pathsep + BASE
    print(f"\n[run] {tag} data={os.path.basename(data_dir)} train={train} "
          f"eval={evald} ep={epochs}", flush=True)
    r = subprocess.run(cmd, env=env, cwd=BASE)
    if r.returncode != 0:
        raise RuntimeError(f"[job-fail] {tag} rc={r.returncode}")
    if not os.path.exists(os.path.join(res_dir, f"func_level_{tag}.json")):
        raise RuntimeError(f"[job-fail] {tag} 无结果文件")
    print(f"[done] {tag}", flush=True)


def run_jobs(jobs, res_dir, desc):
    failed = []
    for i, (model, tag, data_dir, train, evald, epochs) in enumerate(jobs, 1):
        mark = os.path.join(res_dir, "_done", tag)
        if os.path.exists(mark):
            print(f"[skip] {tag} 已完成", flush=True)
            continue
        print(f"\n===== {desc} {i}/{len(jobs)} =====", flush=True)
        try:
            run_train(res_dir, data_dir, model, train, evald, epochs, 42, tag,
                      patience=(0 if epochs > 2 else 2))
        except Exception as e:
            print(f"[WARN] {tag}: {e} —— 继续下一个", flush=True)
            failed.append(tag)
            continue
        os.makedirs(os.path.dirname(mark), exist_ok=True)
        open(mark, "w", encoding="utf-8").write("ok\n")
    print(f"\n===== {desc} 结束, 未完成: {failed if failed else '无'} =====", flush=True)
    return failed


def main():
    stage = sys.argv[1] if len(sys.argv) > 1 else "both"
    wait_ready()
    ensure_eval_copies()

    if stage in ("both", "layers"):
        jobs = [(m, f"{m}_lay_{a}", LAY_DATA, a, "vulds", 2)
                for m in MODELS for a in LAY_ARMS]
        run_jobs(jobs, RES_ABL, "A-证据层级")

    if stage in ("both", "match"):
        jobs = [(m, f"{m}_match_{n}", d, t, e, ep)
                for m in MODELS for (n, d, t, e, ep) in MATCH_ARMS]
        os.makedirs(RES_MATCH, exist_ok=True)
        run_jobs(jobs, RES_MATCH, "B-规模语言匹配")


if __name__ == "__main__":
    main()
