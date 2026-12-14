# -*- coding: utf-8 -*-
r"""RQ1 Extended 评估/汇总：推理缓存 + 多指标 + Bootstrap CI + 配对检验 + 泛化差距。

概率缓存集合（全部在 GPU 串行推理，幂等复用）：
  A. 矩阵主表：seed42 训练 tag（vulds_ext / vulds_ccpp_ext x 5 模型 = 10 个）
     x 8 目标 = 80 对。
  B. 三种子：vulds_ext（5 模型）x seed{43,44} x 6 外部目标 = 60 对。
输出：
  experiment_results/ext_probs/<tag>__<target>.npy
  experiment_results/rq1_ext_summary.json
指标：AUC、PR-AUC、F1/MCC/BACC @0.5（固定操作点）；F1/MCC/BACC @τ*（冻结阈值，
来自各 tag 训练 json 的 threshold）。Bootstrap 重采样 1000 次；配对检验在同一
重采样下标下做 AUC 差值分布。
"""
import json
import os
import sys

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

BASE = r"d:\my_datavul\baseline"
sys.path.insert(0, BASE)
sys.path.insert(0, r"d:\my_datavul\experiment_code")
from run_prop_multimetric import load_model, load_rows, metrics, score  # noqa: E402
from _stage2_models import MODEL_LOCAL_DIR, load_tokenizer  # noqa: E402

EXT_DATA = os.path.join(BASE, "data_ext")
EXT_RES = os.path.join(BASE, "results_ext")
EXT_CKPT = os.path.join(BASE, "ckpt_ext")
PROB_DIR = r"d:\my_datavul\experiment_results\ext_probs"
OUT_SUM = r"d:\my_datavul\experiment_results\rq1_ext_summary.json"

SOURCES = ["vulds_ext", "vulds_ccpp_ext"]
EXTERNAL = ["bigvul", "devign", "reveal", "primevul", "titanvul", "icvul"]
TARGETS = SOURCES + EXTERNAL
STAGE2 = ["codeberta", "graphcodebert", "plbart", "codet5"]
SEEDS = [42, 43, 44]
N_BOOT = 1000
os.makedirs(PROB_DIR, exist_ok=True)


def load_default(ckpt_dir):
    import torch
    from transformers import (AutoConfig, AutoModelForSequenceClassification,
                              AutoTokenizer)
    local = os.path.join(BASE, "model", "codebert-base")
    tok = AutoTokenizer.from_pretrained(local)
    cfg = AutoConfig.from_pretrained(local, num_labels=2)
    model = AutoModelForSequenceClassification.from_pretrained(
        local, config=cfg, attn_implementation="eager")
    sd_path = os.path.join(ckpt_dir, "best_state.pt")
    if os.path.exists(sd_path):
        sd = torch.load(sd_path, map_location="cpu", weights_only=True)
        model.load_state_dict(sd, strict=False)
    else:
        # 部分 baseline 直接以 HF 格式保存（config.json + model.safetensors）
        model = AutoModelForSequenceClassification.from_pretrained(
            ckpt_dir, config=cfg, attn_implementation="eager")
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    return model.to(dev).eval(), tok


def _legacy_seq2seq(ckpt_dir, model_key):
    """加载 2026-09-23 旧版 wrapper 的 plbart/codet5 ckpt（键为 base.* + classify.*）。

    旧版训练接口为: 全量 AutoModel(base) + encoder 末层 hidden 的 mask 均值池化
    + 线性分类头(classify)。这里按 state_dict 原样重建，保证与原基线一致。
    """
    import torch
    import torch.nn as nn
    from transformers import AutoConfig, AutoModel
    local = MODEL_LOCAL_DIR(model_key)
    tok = load_tokenizer(local, model_key)
    cfg = AutoConfig.from_pretrained(local)
    base = AutoModel.from_pretrained(local)
    hidden = getattr(cfg, "d_model", None) or cfg.hidden_size

    class _Out:
        __slots__ = ("logits",)

        def __init__(self, logits):
            self.logits = logits

    class LegacyCls(nn.Module):
        def __init__(self):
            super().__init__()
            self.base = base
            self.classify = nn.Linear(hidden, 2)

        def forward(self, input_ids=None, attention_mask=None, **kw):
            o = self.base.encoder(input_ids=input_ids,
                                  attention_mask=attention_mask,
                                  return_dict=True)
            h = o.last_hidden_state
            m = attention_mask.unsqueeze(-1).to(h.dtype)
            pooled = (h * m).sum(1) / m.sum(1).clamp(min=1e-9)
            return _Out(self.classify(pooled))

    model = LegacyCls()
    sd = torch.load(os.path.join(ckpt_dir, "best_state.pt"),
                    map_location="cpu", weights_only=True)
    # 旧 ckpt 可能省略 decoder（codet5）或保留（plbart）；inference 只用 encoder，
    # 因此只要求 encoder/classify 参数齐全，其余按 strict=False 忽略。
    need = [k for k in model.state_dict()
            if k.startswith("base.encoder.") or k.startswith("classify.")]
    lack = [k for k in need if k not in sd]
    assert not lack, f"ckpt 缺少 encoder/classify 参数: {lack[:3]}"
    model.load_state_dict(sd, strict=False)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    return model.to(dev).eval(), tok


def _load_newformat(ckpt_dir, model_key):
    """加载本次 RQ1 重训 ckpt（键为 encoder.* + classifier.*，EncoderSeqCls）。"""
    import torch
    from _stage2_models import build_model
    model, _cfg = build_model(model_key, MODEL_LOCAL_DIR(model_key), 2)
    sd = torch.load(os.path.join(ckpt_dir, "best_state.pt"),
                    map_location="cpu", weights_only=True)
    need = [k for k in model.state_dict()
            if k.startswith("encoder.") or k.startswith("classifier.")]
    lack = [k for k in need if k not in sd]
    assert not lack, f"ckpt 缺少 encoder/classifier 参数: {lack[:3]}"
    model.load_state_dict(sd, strict=False)
    tok = load_tokenizer(MODEL_LOCAL_DIR(model_key), model_key)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    return model.to(dev).eval(), tok


def infer_probs(ckpt, model_key, codes):
    sd_path = os.path.join(ckpt, "best_state.pt")
    keys = None
    if model_key in ("plbart", "codet5") and os.path.exists(sd_path):
        import torch
        keys = list(torch.load(sd_path, map_location="cpu",
                               weights_only=True).keys())[:3]
    if keys and keys[0].startswith("base."):
        model, tok = _legacy_seq2seq(ckpt, model_key)
    elif keys and keys[0].startswith("encoder."):
        model, tok = _load_newformat(ckpt, model_key)
    elif model_key is None:
        model, tok = load_default(ckpt)
    else:
        model, tok = load_model(ckpt, model_key)
    out = score(model, tok, codes)
    del model
    import torch
    torch.cuda.empty_cache()
    return out


def model_key_of(tag):
    for m in STAGE2:
        if tag.startswith(m + "_"):
            return m
    return None


def matrix_tags():
    """seed42 的 10 个矩阵训练 tag。"""
    tags = []
    for src in SOURCES:
        for mk in STAGE2:
            tags.append(f"{mk}_{src}")
        tags.append(src)
    return tags


def seed_tags():
    """vulds_ext 三种子 5 模型的 tag。"""
    tags = []
    for sd in SEEDS:
        for mk in STAGE2:
            tags.append(f"{mk}_vulds_ext" if sd == 42 else f"{mk}_vulds_ext_s{sd}")
        tags.append("vulds_ext" if sd == 42 else f"vulds_ext_s{sd}")
    return tags


def need_pairs():
    pairs = {}
    for tag in matrix_tags():
        for t in TARGETS:
            pairs[(tag, t)] = True
    for tag in seed_tags():
        if tag in ("vulds_ext",) or tag.endswith("_s42"):
            continue          # seed42 已在矩阵集合
        for t in EXTERNAL:
            pairs[(tag, t)] = True
        pairs[(tag, "vulds_ext")] = True   # 种子鲁棒性自测
    return pairs


def thr_of(tag):
    p = os.path.join(EXT_RES, f"func_level_{tag}.json")
    if os.path.exists(p):
        return float(json.load(open(p, encoding="utf-8"))["threshold"])
    return 0.5


def full_metrics(probs, labels, thr):
    m_tau = metrics(probs, labels, thr)
    m50 = metrics(probs, labels, 0.5)
    return {"n": int(len(labels)), "pos": int(labels.sum()),
            "auc": float(roc_auc_score(labels, probs)),
            "pr_auc": float(average_precision_score(labels, probs)),
            "f1_tau": m_tau["f1"], "mcc_tau": m_tau["mcc"],
            "bacc_tau": m_tau["bacc"],
            "f1_0p5": m50["f1"], "mcc_0p5": m50["mcc"], "bacc_0p5": m50["bacc"]}


def bootstrap_auc(probs, labels, n=N_BOOT, seed=20261202):
    rng = np.random.default_rng(seed)
    probs = np.asarray(probs); labels = np.asarray(labels)
    aucs = np.empty(n)
    for i in range(n):
        idx = rng.integers(0, len(labels), len(labels))
        la = labels[idx]
        if la.sum() == 0 or la.sum() == len(la):
            aucs[i] = np.nan
            continue
        a = probs[idx]
        p = a[la == 1]; q = a[la == 0]
        r = np.argsort(np.argsort(np.concatenate([p, q]))) + 1.0
        aucs[i] = (r[:len(p)].sum() - len(p) * (len(p) + 1) / 2) / (len(p) * len(q))
    aucs = aucs[~np.isnan(aucs)]
    return (float(aucs.mean()), float(aucs.std()),
            float(np.percentile(aucs, 2.5)), float(np.percentile(aucs, 97.5)))


def paired_delta(pa, pb, labels, n=N_BOOT, seed=7):
    rng = np.random.default_rng(seed)
    pa = np.asarray(pa); pb = np.asarray(pb); labels = np.asarray(labels)
    d = np.empty(n)
    for i in range(n):
        idx = rng.integers(0, len(labels), len(labels))
        la = labels[idx]
        if la.sum() == 0 or la.sum() == len(la):
            d[i] = np.nan
            continue
        a = pa[idx]; b = pb[idx]
        def _auc(x):
            p = x[la == 1]; q = x[la == 0]
            r = np.argsort(np.argsort(np.concatenate([p, q]))) + 1.0
            return (r[:len(p)].sum() - len(p) * (len(p) + 1) / 2) / (len(p) * len(q))
        d[i] = _auc(a) - _auc(b)
    d = d[~np.isnan(d)]
    return (float(d.mean()), float(np.percentile(d, 2.5)),
            float(np.percentile(d, 97.5)))


def cache_probs(codes_of):
    for (tag, t) in need_pairs():
        ck = os.path.join(EXT_CKPT, tag)
        if not (os.path.exists(os.path.join(ck, "best_state.pt")) or
                os.path.exists(os.path.join(ck, "model.safetensors"))):
            print(f"[skip] {tag} ckpt missing", flush=True)
            continue
        npf = os.path.join(PROB_DIR, f"{tag}__{t}.npy")
        if os.path.exists(npf):
            continue
        print(f"[infer] {tag}->{t} n={len(codes_of[t])}", flush=True)
        probs = infer_probs(ck, model_key_of(tag), codes_of[t])
        np.save(npf, probs)


def main():
    labels_of, codes_of = {}, {}
    for t in TARGETS:
        rows = load_rows(os.path.join(EXT_DATA, t, "test.jsonl"))
        codes_of[t] = [r["code"] for r in rows]
        labels_of[t] = np.array([int(r["label"]) for r in rows], dtype=np.int8)
        print(f"[tgt] {t}: n={len(rows)} pos={int(labels_of[t].sum())}",
              flush=True)

    cache_probs(codes_of)

    MET = {}
    for (tag, t) in need_pairs():
        npf = os.path.join(PROB_DIR, f"{tag}__{t}.npy")
        if not os.path.exists(npf):
            continue
        MET[(tag, t)] = full_metrics(np.load(npf), labels_of[t], thr_of(tag))

    sumd = {"matrix": {}, "seed_stats": {}, "paired": {},
            "gap": {}, "robust": {}, "ext2vulds": {}, "meta": {}}

    # ---- 矩阵主表（seed42，5 模型均值）+ 每模型
    auc_mean, per_model = {}, {}
    for src in SOURCES:
        auc_mean[src], per_model[src] = {}, {}
        for t in TARGETS:
            cells = {}
            for mk in [None] + STAGE2:
                tag = src if mk is None else f"{mk}_{src}"
                c = MET.get((tag, t))
                if c:
                    cells["codebert" if mk is None else mk] = c
            if not cells:
                continue
            auc_mean[src][t] = float(np.mean([c["auc"] for c in cells.values()]))
            per_model[src][t] = cells
    sumd["matrix"] = {"auc_mean": auc_mean, "per_model": per_model}

    for src in SOURCES:
        self_auc = auc_mean[src].get(src)
        trans = [v for t, v in auc_mean[src].items() if t != src]
        if trans and self_auc is not None:
            sumd["gap"][src] = {"self_auc": self_auc,
                                "transfer_mean": float(np.mean(trans)),
                                "gap": float(self_auc - np.mean(trans))}

    # ---- 三种子统计 + Bootstrap CI + 配对检验（vulds_ext -> 6 外部目标）
    for t in EXTERNAL:
        per = {}
        for mk in [None] + STAGE2:
            nm = "codebert" if mk is None else mk
            tags = ["vulds_ext", "vulds_ext_s43", "vulds_ext_s44"] if mk is None \
                else [f"{mk}_vulds_ext", f"{mk}_vulds_ext_s43",
                      f"{mk}_vulds_ext_s44"]
            vals = [MET[(tag, t)]["auc"] for tag in tags if (tag, t) in MET]
            if len(vals) == 3:
                c42 = MET[(tags[0], t)]
                mean, std, lo, hi = bootstrap_auc(
                    np.load(os.path.join(PROB_DIR, f"{tags[0]}__{t}.npy")),
                    labels_of[t])
                per[nm] = {"mean": float(np.mean(vals)), "std": float(np.std(vals)),
                           "ci95": [lo, hi], "seeds": vals}
            elif vals:
                per[nm] = {"mean": float(np.mean(vals)), "std": float(np.std(vals)),
                           "seeds": vals}
        sumd["seed_stats"][t] = per
        prs = {}
        for mk in [None] + STAGE2:
            tag = "vulds_ext" if mk is None else f"{mk}_vulds_ext"
            npf = os.path.join(PROB_DIR, f"{tag}__{t}.npy")
            if os.path.exists(npf):
                prs["codebert" if mk is None else mk] = np.load(npf)
        names = list(prs)
        pd = {}
        for i in range(len(names)):
            for j in range(i + 1, len(names)):
                dmean, dlo, dhi = paired_delta(prs[names[i]], prs[names[j]],
                                               labels_of[t])
                pd[f"{names[i]} vs {names[j]}"] = {"delta_mean": dmean,
                                                   "ci95": [dlo, dhi]}
        sumd["paired"][t] = pd

    # ---- 鲁棒性（6-epoch，codeberta/graphcodebert，vulds_ext 自测）
    for mk in ["codeberta", "graphcodebert"]:
        rows = {}
        clean_p = os.path.join(EXT_RES, f"func_level_rq4e_{mk}_clean.json")
        if os.path.exists(clean_p):
            j = json.load(open(clean_p, encoding="utf-8"))
            if "vulds_ext" in (j.get("test") or {}):
                rows["clean(seed42)"] = j["test"]["vulds_ext"]
        for nm in ("s43", "s44", "noise5", "noise10", "scale8k", "scale16k"):
            p = os.path.join(EXT_RES, f"func_level_rq4e_{mk}_{nm}.json")
            if os.path.exists(p):
                rows[nm] = json.load(open(p, encoding="utf-8"))["test"]["vulds_ext"]
        sumd["robust"][mk] = {k: ({"auc": v["auc"], "f1_tau": v["f1"],
                                   "f1_0p5": v.get("f1_at_0p5")} if v else None)
                              for k, v in rows.items()}

    # ---- ext -> vulds_ext（评估-only）
    for src in EXTERNAL:
        for mk in [None] + STAGE2:
            tag = src if mk is None else f"{mk}_{src}"
            p = os.path.join(EXT_RES, f"ext2vulds_{tag}.json")
            if os.path.exists(p):
                sumd["ext2vulds"][tag] = json.load(open(p, encoding="utf-8"))

    sumd["meta"] = {"n_target": {t: int(len(labels_of[t])) for t in TARGETS},
                    "n_pos": {t: int(labels_of[t].sum()) for t in TARGETS}}
    json.dump(sumd, open(OUT_SUM, "w", encoding="utf-8"), ensure_ascii=False,
              indent=2)
    print(f"[saved] {OUT_SUM}", flush=True)


if __name__ == "__main__":
    main()
