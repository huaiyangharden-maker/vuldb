# -*- coding: utf-8 -*-
r"""RQ1 Extended 8x8x5 全量重跑驱动（严格按专家要求）。

标签体系修正（Extended 主设置）：
  strong+anchor+propagated = Extended 正样本（20,951），Unknown(582) 排除于
  默认监督训练与二分类评价。VulDS-EXT 训练集 = data_rep_layers/layer_sarp
  (train 30,875 / valid 4,369 / test 9,031；pos 14,319/2,084/4,135)。

流程：
  [0] 构建 data_ext：
      vulds_ext        = 复制 layer_sarp 三份 split
      vulds_ccpp_ext   = layer_sarp 按 lang∈{c,cpp} 过滤（lang 取自
                         data_rep/vulds/meta_{train,valid,test}.jsonl 按 idx 映射）
      外部 6 源          = 复制 data_dedup8/<src>/{valid,test}.jsonl
                         （已做过 dedup8 双向污染治理，冻结阈值不变）
      noise5/10、scale8k/16k = 按 _driver_32k_robust.py 的语义构建
  [1] 矩阵重训（2-epoch, seed42, bs8/grad4）：
      {vulds_ext, vulds_ccpp_ext} x {codebert-base, codeberta, graphcodebert,
      plbart, codet5}，eval 全部 8 目标 -> results_ext / ckpt_ext。
  [2] 三随机种子（专家要求）：vulds_ext x 5 模型 x seed {43,44}（seed42 见 [1]）。
  [3] 外部 6 源 x 5 模型在 vulds_ext 测试集上的评估-only（复用 results_dedup 冻结阈值）。
  [4] RQ4 鲁棒性（6-epoch, codeberta+graphcodebert, vulds_ext）：
      种子 43/44、noise5/10、scale8k/16k；clean(seed42) 复用 rq4_<m>_layer_sarp。

GPU 串行；每步幂等（func_level_<tag>.json 存在即跳过）；等待实验1(传播敏感性)
完成后才开始训练。日志写 .tmp/rq1_ext.log。
"""
import json
import os
import random
import shutil
import subprocess
import sys
import time

BASE = r"d:\my_datavul\baseline"
PY = sys.executable
EXT_DATA = os.path.join(BASE, "data_ext")
EXT_RES = os.path.join(BASE, "results_ext")
EXT_CKPT = os.path.join(BASE, "ckpt_ext")
EXT_LOG = os.path.join(BASE, "logs_ext")
SENS_DONE = os.path.join(BASE, "results_sens",
                        "func_level_graphcodebert_prop_onehop.json")
for _d in (EXT_DATA, EXT_RES, EXT_CKPT, EXT_LOG):
    os.makedirs(_d, exist_ok=True)

SRC_SARP = os.path.join(BASE, "data_rep_layers", "layer_sarp")
META_DIR = os.path.join(BASE, "data_rep", "vulds")
DEDUP8 = os.path.join(BASE, "data_dedup8")

SOURCES = ["vulds_ext", "vulds_ccpp_ext"]
EXTERNAL = ["bigvul", "devign", "reveal", "primevul", "titanvul", "icvul"]
TARGETS = SOURCES + EXTERNAL
STAGE2 = ["codeberta", "graphcodebert", "plbart", "codet5"]
MATRIX2E = ["--epochs", "2", "--bs", "8", "--grad_accum", "4", "--lr", "2e-5",
            "--max_len", "512", "--max_train", "80000", "--seed", "42"]
SEEDS = [43, 44]
ROBUST_MODELS = ["codeberta", "graphcodebert"]
ROBUST6E = ["--epochs", "6", "--bs", "8", "--grad_accum", "4", "--lr", "2e-5",
            "--max_len", "512", "--max_train", "80000"]


def log(*a):
    print(*a, flush=True)


def load_jsonl(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if ln:
                out.append(json.loads(ln))
    return out


def write_jsonl(rows, path):
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def count(path):
    rows = load_jsonl(path)
    pos = sum(1 for r in rows if r.get("label") == 1)
    return len(rows), pos


# ---------------------------------------------------------------- [0] data
def build_data():
    # vulds_ext = layer_sarp copy
    os.makedirs(os.path.join(EXT_DATA, "vulds_ext"), exist_ok=True)
    for sp in ("train", "valid", "test"):
        src = os.path.join(SRC_SARP, f"{sp}.jsonl")
        dst = os.path.join(EXT_DATA, "vulds_ext", f"{sp}.jsonl")
        if not os.path.exists(dst):
            shutil.copyfile(src, dst)
    n, p = count(os.path.join(EXT_DATA, "vulds_ext", "train.jsonl"))
    log(f"[data] vulds_ext train n={n} pos={p}")

    # vulds_ccpp_ext = lang in {c,cpp}
    lang_map = {}
    for sp in ("train", "valid", "test"):
        mp = os.path.join(META_DIR, f"meta_{sp}.jsonl")
        if os.path.exists(mp):
            for ln in open(mp, encoding="utf-8"):
                o = json.loads(ln)
                lang_map[o["idx"]] = o.get("lang")
    log(f"[data] lang_map={len(lang_map)}")
    out_dir = os.path.join(EXT_DATA, "vulds_ccpp_ext")
    os.makedirs(out_dir, exist_ok=True)
    for sp in ("train", "valid", "test"):
        dst = os.path.join(out_dir, f"{sp}.jsonl")
        if os.path.exists(dst):
            continue
        rows = [r for r in load_jsonl(os.path.join(SRC_SARP, f"{sp}.jsonl"))
                if lang_map.get(r.get("idx")) in ("c", "cpp")]
        write_jsonl(rows, dst)
        log(f"[data] vulds_ccpp_ext/{sp} n={len(rows)} "
            f"pos={sum(1 for r in rows if r['label']==1)}")

    # external test/valid copies from dedup8 (guarded, frozen thresholds)
    for src in EXTERNAL:
        d = os.path.join(EXT_DATA, src)
        os.makedirs(d, exist_ok=True)
        for sp in ("valid", "test"):
            srcf = os.path.join(DEDUP8, src, f"{sp}.jsonl")
            dst = os.path.join(d, f"{sp}.jsonl")
            if not os.path.exists(dst) and os.path.exists(srcf):
                shutil.copyfile(srcf, dst)

    # noise / scale variants on vulds_ext train (protocol of _driver_32k_robust)
    base_train = load_jsonl(os.path.join(EXT_DATA, "vulds_ext", "train.jsonl"))
    base_valid = load_jsonl(os.path.join(EXT_DATA, "vulds_ext", "valid.jsonl"))
    rng = random.Random(42)
    for name, frac in (("noise5", 0.05), ("noise10", 0.10)):
        out = os.path.join(EXT_DATA, f"vulds_ext_{name}")
        os.makedirs(out, exist_ok=True)
        if not os.path.exists(os.path.join(out, "train.jsonl")):
            idxs = set(rng.sample(range(len(base_train)),
                                  int(round(len(base_train) * frac))))
            noisy = []
            for i, r in enumerate(base_train):
                r = dict(r)
                if i in idxs:
                    r["label"] = 0 if r.get("label") == 1 else 1
                noisy.append(r)
            write_jsonl(noisy, os.path.join(out, "train.jsonl"))
            write_jsonl(base_valid, os.path.join(out, "valid.jsonl"))
            shutil.copyfile(os.path.join(EXT_DATA, "vulds_ext", "test.jsonl"),
                            os.path.join(out, "test.jsonl"))
            log(f"[data] {name} built (flip {frac})")
    n_pos = sum(1 for r in base_train if r["label"] == 1)
    ratio = n_pos / len(base_train)
    for name, size in (("scale8k", 8000), ("scale16k", 16000)):
        out = os.path.join(EXT_DATA, f"vulds_ext_{name}")
        os.makedirs(out, exist_ok=True)
        if not os.path.exists(os.path.join(out, "train.jsonl")):
            rng2 = random.Random(42)
            pos = [r for r in base_train if r["label"] == 1]
            neg = [r for r in base_train if r["label"] != 1]
            n_p = int(round(size * ratio))
            sub = rng2.sample(pos, n_p) + rng2.sample(neg, size - n_p)
            rng2.shuffle(sub)
            write_jsonl(sub, os.path.join(out, "train.jsonl"))
            write_jsonl(base_valid, os.path.join(out, "valid.jsonl"))
            shutil.copyfile(os.path.join(EXT_DATA, "vulds_ext", "test.jsonl"),
                            os.path.join(out, "test.jsonl"))
            log(f"[data] {name} built pos={n_p} neg={size-n_p}")


# ------------------------------------------------------------ train helpers
def train(default_model, model_key, train_name, eval_names, tag, extra):
    out_json = os.path.join(EXT_RES, f"func_level_{tag}.json")
    if os.path.exists(out_json):
        log(f"[skip] {tag}")
        return True
    cmd = ([PY, os.path.join(BASE, "train_codebert.py" if default_model
                             else "train_stage2.py")]
           + ([] if default_model else ["--model", model_key])
           + ["--train", train_name, "--eval", ",".join(eval_names),
              "--tag", tag, "--out_dir", os.path.join(EXT_CKPT, tag),
              "--data_dir", EXT_DATA, "--results_dir", EXT_RES,
              "--num_workers", "0"] + extra)
    logf = os.path.join(EXT_LOG, f"{tag}.log")
    t0 = time.time()
    log(f"[train] {tag} start {time.strftime('%H:%M:%S')}")
    with open(logf, "w", encoding="utf-8") as f:
        p = subprocess.run(cmd, cwd=BASE, stdout=f, stderr=subprocess.STDOUT)
    ok = os.path.exists(out_json)
    log(f"[train] {tag} rc={p.returncode} ok={ok} "
        f"{(time.time()-t0)/60:.1f}min")
    return ok


def run_matrix(seed=42, seed_tag=""):
    # 专家要求：三随机种子仅针对核心迁移方向（VulDS -> 外部目标），
    # 故种子 43/44 只重训 vulds_ext，不重训 vulds_ccpp_ext。
    extra = MATRIX2E[:]
    for i in range(len(extra)):
        if extra[i] == "--seed":
            extra[i + 1] = str(seed)
    srcs = SOURCES if seed_tag == "" else ["vulds_ext"]
    for src in srcs:
        for mk in STAGE2:
            tag = f"{mk}_{src}{seed_tag}"
            if not train(False, mk, src, TARGETS, tag, extra):
                log(f"[FATAL] {tag} failed")
                return False
        tag = f"{src}{seed_tag}"
        if not train(True, None, src, TARGETS, tag, extra):
            log(f"[FATAL] {tag} failed")
            return False
    return True


def run_robust():
    # clean(seed42, 6-epoch) 已存在于 rq4_<m>_layer_sarp，不再重训
    for mk in ROBUST_MODELS:
        for seed in SEEDS:
            tag = f"rq4e_{mk}_s{seed}"
            if not train(False, mk, "vulds_ext", ["vulds_ext"], tag,
                         ROBUST6E + ["--seed", str(seed)]):
                return False
        for name in ("noise5", "noise10", "scale8k", "scale16k"):
            tag = f"rq4e_{mk}_{name}"
            if not train(False, mk, f"vulds_ext_{name}", ["vulds_ext"], tag,
                         ROBUST6E + ["--seed", "42"]):
                return False
    return True


# ------------------------------------------------------------- [3] eval-only
def eval_external_on_vulds_ext():
    """外部 6 源 x 5 模型在 vulds_ext 测试集上评估（只推理，不重训）。"""
    sys.path.insert(0, BASE)
    sys.path.insert(0, r"d:\my_datavul\experiment_code")
    import evaluate_rq1_ext as EV
    rows = EV.load_rows(os.path.join(EXT_DATA, "vulds_ext", "test.jsonl"))
    codes = [r["code"] for r in rows]
    import numpy as _np
    labels = _np.array([int(r["label"]) for r in rows], dtype=_np.int8)
    for src in EXTERNAL:
        for mk in [None] + STAGE2:
            tag = src if mk is None else f"{mk}_{src}"
            rd = os.path.join(BASE, "results_dedup", f"func_level_{tag}.json")
            ck = os.path.join(BASE, "ckpt", tag)
            if not (os.path.exists(rd) and (
                    os.path.exists(os.path.join(ck, "best_state.pt")) or
                    os.path.exists(os.path.join(ck, "model.safetensors")))):
                log(f"[skip] ext eval {tag} (missing)")
                continue
            thr = float(json.load(open(rd, encoding="utf-8"))["threshold"])
            out_p = os.path.join(EXT_RES, f"ext2vulds_{tag}.json")
            if os.path.exists(out_p):
                continue
            log(f"[eval] ext {tag} -> vulds_ext (thr={thr:.2f})")
            probs = EV.infer_probs(ck, mk, codes)
            m = EV.full_metrics(probs, labels, thr)
            json.dump({"tag": tag, "threshold": thr, **m},
                      open(out_p, "w", encoding="utf-8"),
                      ensure_ascii=False, indent=2)


# ------------------------------------------------------------------- main
def main():
    build_data()
    # 等待实验1 完成（传播敏感性 6 个臂）
    t0 = time.time()
    while not os.path.exists(SENS_DONE):
        if time.time() - t0 > 6 * 3600:
            log("[FATAL] 等待实验1超时")
            return 1
        log("[wait] 实验1 仍在训练...")
        time.sleep(60)
    if not run_matrix(42, ""):
        return 1
    for sd in SEEDS:
        if not run_matrix(sd, f"_s{sd}"):
            return 1
    eval_external_on_vulds_ext()
    run_robust()
    log("[all done]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
