# -*- coding: utf-8 -*-
"""Phase-2 串行重训编排(修复版标签): 消融12 + 滚动6 + 稳健16 = 34 run。

前置
----
- 主矩阵(10 run)由 run_rep_matrix.py 在跑, 本驱动等
  results_rep/func_level_rep_*.json 齐 10 个后开跑(GPU 串行复用)。
- 消融臂由 build_a1_arms.py 产出 data_rep_abl/ablation_a1_1..6,
  等 6 个 _migrated.ok 标记; 稳健变体由本驱动 build_variants() 现造。

数据根 baseline/data_rep_abl/
    vulds                 = data_rep/vulds 拷贝 (guarded Full)
    ablation_a1_1..6      = 集合迁移重建臂 (guarded)
    vulds_roll2024/25/26  = data_rep/ 拷贝 (guarded)
    noise05/noise10/scale8k/scale16k/vulds_hcneg/vulds_hcnegctl = 派生变体

协议: train_stage2.py --epochs 2 --bs 4 --grad_accum 8 --lr 2e-5
      --max_len 512 --max_train 80000 --num_workers 0 (seed 组换 seed)
评估: 消融/稳健统一 --eval vulds (共同测试集); 滚动折 --eval 本折。
结果: results_ablation(消融+滚动) / results_robust(稳健); done 标记断点续跑。
"""
import json
import os
import random
import subprocess
import sys
import time

BASE = r"d:\my_datavul\baseline"
PY = sys.executable
SCRIPT = os.path.join(BASE, "train_stage2.py")
SRC_DATA = os.path.join(BASE, "data_rep", "vulds")   # 新 Full (guarded)
DATA_DIR = os.path.join(BASE, "data_rep_abl")
RES_ABL = os.path.join(BASE, "results_ablation")
RES_ROB = os.path.join(BASE, "results_robust")
RES_REP = os.path.join(BASE, "results_rep")

MODELS = ["codeberta", "graphcodebert"]
ARMS = [f"ablation_a1_{i}" for i in range(1, 7)]
ROLLS = ["vulds_roll2024", "vulds_roll2025", "vulds_roll2026"]
SEEDS = [43, 44]
NOISE = [("noise05", 0.05), ("noise10", 0.10)]
SCALE = [("scale8k", 8000), ("scale16k", 16000)]
HC_DANGER = ("strcpy", "strcat", "sprintf", "vsprintf", "gets", "memcpy",
             "memmove", "scanf", "sscanf", "alloca", "system", "popen",
             "execl", "execv", "execve", "strncpy", "strncat", "snprintf")
HC_BADNAME = ("unsafe", "todo", "fixme", "hack", "xxx", "bug", "vuln",
              "overflow", "inject", "unsanitiz", "unvalidat")
HC_MIN_BODY = 120
POLL_TIMEOUT_H = 48


def _load(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if ln:
                rows.append(json.loads(ln))
    return rows


def _write(rows, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def wait_for(pred, desc, timeout_h=POLL_TIMEOUT_H):
    t0 = time.time()
    while not pred():
        if time.time() - t0 > timeout_h * 3600:
            raise RuntimeError(f"等待超时: {desc}")
        time.sleep(120)
    print(f"[wait] {desc} 就绪", flush=True)


def wait_inputs():
    n_rep = len([f for f in os.listdir(RES_REP)
                 if f.startswith("func_level_rep_") and f.endswith(".json")])
    wait_for(lambda: len([f for f in os.listdir(RES_REP)
                          if f.startswith("func_level_rep_")
                          and f.endswith(".json")]) >= 10,
             f"主矩阵 10 run (当前 {n_rep})")
    wait_for(lambda: all(os.path.exists(
        os.path.join(DATA_DIR, a, "_migrated.ok")) for a in ARMS),
        "a1_1..6 臂构建")


def _is_hc_neg(code):
    if len(code) < HC_MIN_BODY:
        return False
    if any(t in code for t in HC_DANGER):
        return False
    low = code.lower()
    if any(t in low for t in HC_BADNAME):
        return False
    return True


def build_variants():
    """noise/scale/hcneg/hcnegctl 变体(源=新 Full train, 幂等)。"""
    train = _load(os.path.join(SRC_DATA, "train.jsonl"))
    valid = _load(os.path.join(SRC_DATA, "valid.jsonl"))
    n_pos = sum(1 for r in train if r.get("label") == 1)
    ratio = n_pos / len(train)
    print(f"[build] 源 train={len(train)} pos={n_pos} ratio={ratio:.3f}", flush=True)

    for name, frac in NOISE:
        out = os.path.join(DATA_DIR, name)
        if os.path.exists(os.path.join(out, "train.jsonl")):
            print(f"[build] {name} 已存在, 跳过", flush=True)
            continue
        rng = random.Random(42)
        flip = set(rng.sample(range(len(train)),
                              int(round(len(train) * frac))))
        noisy, n_flip = [], 0
        for i, r in enumerate(train):
            r = dict(r)
            if i in flip:
                r["label"] = 0 if r.get("label") == 1 else 1
                n_flip += 1
            noisy.append(r)
        _write(noisy, os.path.join(out, "train.jsonl"))
        _write(valid, os.path.join(out, "valid.jsonl"))
        print(f"[build] {name}: train {len(train)} (翻转 {n_flip})", flush=True)

    for name, size in SCALE:
        out = os.path.join(DATA_DIR, name)
        if os.path.exists(os.path.join(out, "train.jsonl")):
            print(f"[build] {name} 已存在, 跳过", flush=True)
            continue
        if size >= len(train):
            raise RuntimeError(f"{name} 目标 {size} >= 源 {len(train)}")
        rng = random.Random(42)
        pos = [r for r in train if r.get("label") == 1]
        neg = [r for r in train if r.get("label") != 1]
        n_p = int(round(size * ratio))
        sub = rng.sample(pos, n_p) + rng.sample(neg, size - n_p)
        rng.shuffle(sub)
        _write(sub, os.path.join(out, "train.jsonl"))
        _write(valid, os.path.join(out, "valid.jsonl"))
        print(f"[build] {name}: train {len(sub)} (pos={n_p})", flush=True)

    pos = [r for r in train if r.get("label") == 1]
    neg = [r for r in train if r.get("label") != 1]
    hc = [r for r in neg if _is_hc_neg(r["code"])]
    n_keep = len(hc)
    print(f"[build] HC-neg: 负样本 {len(neg)} -> 高置信 {n_keep} "
          f"({n_keep/len(neg)*100:.1f}%)", flush=True)
    for name, pool in (("vulds_hcneg", hc),
                       ("vulds_hcnegctl", None)):
        out = os.path.join(DATA_DIR, name)
        if os.path.exists(os.path.join(out, "train.jsonl")):
            print(f"[build] {name} 已存在, 跳过", flush=True)
            continue
        if pool is None:
            rng = random.Random(42)
            pool = rng.sample(neg, n_keep)
        sub = pos + list(pool)
        random.Random(42).shuffle(sub)
        _write(sub, os.path.join(out, "train.jsonl"))
        _write(valid, os.path.join(out, "valid.jsonl"))
        print(f"[build] {name}: train={len(sub)} (pos={len(pos)} neg={n_keep})",
              flush=True)


def jobs():
    out = []
    for m in MODELS:                                   # 消融臂 -> 共同测试集
        for arm in ARMS:
            out.append(("results_ablation", m, arm, "vulds", 42,
                        f"{m}_abl_{arm}"))
    for m in MODELS:                                   # 滚动折 -> 本折 test
        for fold in ROLLS:
            out.append(("results_ablation", m, fold, fold, 42, f"{m}_{fold}"))
    for m in MODELS:                                   # A. multi-seed
        for s in SEEDS:
            out.append(("results_robust", m, "vulds", "vulds", s,
                        f"{m}_vulds_seed{s}"))
    for m in MODELS:                                   # B/C/D. noise/scale/hcneg
        for name, _ in NOISE + SCALE:
            out.append(("results_robust", m, name, "vulds", 42,
                        f"{m}_vulds_{name}"))
        for name in ("vulds_hcneg", "vulds_hcnegctl"):
            out.append(("results_robust", m, name, "vulds", 42,
                        f"{m}_vulds_{name}"))
    return out


def run_train(res_dir, model, train, evald, seed, tag):
    cmd = [PY, SCRIPT, "--model", model, "--train", train, "--eval", evald,
           "--epochs", "2", "--bs", "4", "--grad_accum", "8", "--lr", "2e-5",
           "--max_len", "512", "--max_train", "80000", "--num_workers", "0",
           "--seed", str(seed), "--tag", tag,
           "--data_dir", DATA_DIR, "--results_dir", res_dir]
    env = dict(os.environ)
    env["PYTHONPATH"] = r"d:\my_datavul\.pyfix" + os.pathsep + BASE
    print(f"\n[run] {model} train={train} eval={evald} seed={seed} tag={tag} ...",
          flush=True)
    r = subprocess.run(cmd, env=env, cwd=BASE)
    if r.returncode != 0:
        raise RuntimeError(f"[job-fail] {tag} rc={r.returncode}")
    res = os.path.join(res_dir, f"func_level_{tag}.json")
    if not os.path.exists(res):
        raise RuntimeError(f"[job-fail] {tag} 无结果文件")
    print(f"[done] {tag}", flush=True)


def main():
    wait_inputs()
    build_variants()
    failed = []
    for res_dir, model, train, evald, seed, tag in jobs():
        done_dir = os.path.join(res_dir, "_done")
        mark = os.path.join(done_dir, tag)
        if os.path.exists(mark):
            print(f"[skip] {tag} 已完成", flush=True)
            continue
        try:
            run_train(res_dir, model, train, evald, seed, tag)
        except Exception as e:
            print(f"[WARN] {tag}: {e} —— 跳过续跑", flush=True)
            failed.append(tag)
            continue
        os.makedirs(done_dir, exist_ok=True)
        open(mark, "w", encoding="utf-8").write("ok\n")
    print("\n===== phase-2 批次结束 =====", flush=True)
    print(f"[未完成] {failed}" if failed else "34/34 全部完成", flush=True)


if __name__ == "__main__":
    main()
