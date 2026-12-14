# -*- coding: utf-8 -*-
"""构建“规模匹配 / 语言匹配”迁移实验的数据变体。

设计:
  10k 变体 = 从源 train 按类比例分层抽样 10,000 行（seed 42），
             valid/test 保持源自身（模型选择与自测口径不变）。
  语言匹配 = VulDS 的 C/C++ 子集（data_rep/vulds_ccpp, 10,013 行≈10k）,
             其余外部源本身即 C/C++。
输出 baseline/data_rep_match/<name>/{train,valid,test}.jsonl,
并复制 vulds / vulds_ccpp 的 valid/test 供统一评估目标使用。
"""
import json
import os
import random
import shutil

BASE = r"d:\my_datavul\baseline"
SRC = os.path.join(BASE, "data_rep")
DST = os.path.join(BASE, "data_rep_match")
N = 10000
SEED = 42
SCALE_SRC = ["vulds", "bigvul", "primevul", "titanvul"]


def load(p):
    rows = []
    with open(p, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if ln:
                rows.append(json.loads(ln))
    return rows


def write(rows, p):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        for i, r in enumerate(rows):
            r = dict(r)
            r["idx"] = i
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


for name in SCALE_SRC:
    dst = os.path.join(DST, f"{name}_10k")
    if os.path.exists(os.path.join(dst, "train.jsonl")):
        print(f"[skip] {name}_10k 已存在", flush=True)
        continue
    src = os.path.join(SRC, name)
    train = load(os.path.join(src, "train.jsonl"))
    pos = [r for r in train if r["label"] == 1]
    neg = [r for r in train if r["label"] == 0]
    ratio = len(pos) / len(train)
    n_pos = min(len(pos), int(round(N * ratio)))
    n_neg = N - n_pos
    rng = random.Random(SEED)
    sub = rng.sample(pos, n_pos) + rng.sample(neg, min(n_neg, len(neg)))
    rng.shuffle(sub)
    write(sub, os.path.join(dst, "train.jsonl"))
    for sp in ("valid", "test"):
        p = os.path.join(src, f"{sp}.jsonl")
        if os.path.exists(p):
            write(load(p), os.path.join(dst, f"{sp}.jsonl"))
    print(f"[build] {name}_10k train={len(sub)} pos={n_pos} "
          f"(源 {len(train)} pos={len(pos)} ratio={ratio:.3f})", flush=True)

# 统一评估目标的 valid/test 副本
for tgt in ("vulds", "vulds_ccpp"):
    for sp in ("valid", "test"):
        s = os.path.join(SRC, tgt, f"{sp}.jsonl")
        d = os.path.join(DST, tgt, f"{sp}.jsonl")
        if os.path.exists(d):
            continue
        os.makedirs(os.path.dirname(d), exist_ok=True)
        shutil.copyfile(s, d)
        print(f"[copy] {tgt}/{sp}", flush=True)

print("[done]", flush=True)
