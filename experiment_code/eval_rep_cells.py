"""在修复版测试集上重评 6 个外部源的已有 ckpt（只推理，不训练）。

输出 results_rep/_cells/<tag>__<target>.json，口径与 train_*.py 一致：
τ* 冻结自 results_dedup/func_level_<tag>.json 的 threshold。
"""
import io
import json
import os
import sys

import numpy as np
import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

BASE = r"d:\my_datavul\baseline"
sys.path.insert(0, BASE)
from _stage2_models import MODEL_LOCAL_DIR, build_model, load_tokenizer  # noqa: E402

DATA = os.path.join(BASE, "data_rep")
RD_OLD = os.path.join(BASE, "results_dedup")
RD_NEW = os.path.join(BASE, "results_rep")
CELLS = os.path.join(RD_NEW, "_cells")
CKPT = os.path.join(BASE, "ckpt")
os.makedirs(CELLS, exist_ok=True)

EXT = ["bigvul", "devign", "reveal", "primevul", "titanvul", "icvul"]
STAGE2 = ["codeberta", "graphcodebert", "plbart", "codet5"]
TARGETS = ["vulds", "vulds_ccpp"]
MAXLEN, BS = 512, 32
DEV = "cuda" if torch.cuda.is_available() else "cpu"


def load_jsonl(p):
    out = []
    with open(p, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def prf_at(probs, labels, thr):
    preds = (probs >= thr).astype(int)
    n = len(labels)
    acc = float((preds == labels).mean()) if n else 0.0
    tp = int(((preds == 1) & (labels == 1)).sum())
    fp = int(((preds == 1) & (labels == 0)).sum())
    fn = int(((preds == 0) & (labels == 1)).sum())
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f = 2 * p * r / (p + r) if (p + r) else 0.0
    return acc, p, r, f


def auc_mw(probs, labels):
    from scipy.stats import rankdata
    pos, neg = probs[labels == 1], probs[labels == 0]
    if len(pos) == 0 or len(neg) == 0:
        return None
    r = rankdata(np.concatenate([pos, neg]))
    return float((r[:len(pos)].sum() - len(pos) * (len(pos) + 1) / 2)
                 / (len(pos) * len(neg)))


def load_model(tag_ckpt, model_key):
    p = os.path.join(CKPT, tag_ckpt)
    best = os.path.join(p, "best_state.pt")
    if os.path.exists(best):
        local = MODEL_LOCAL_DIR(model_key)
        tok = load_tokenizer(local, model_key)
        model, _ = build_model(model_key, local, num_labels=2)
        sd = torch.load(best, map_location="cpu", weights_only=True)
        if model_key in ("plbart", "codet5"):
            # 历史 ckpt 两种键形（已逐 ckpt 验证映射后 miss/unexp 均空）:
            #  (a) base.encoder.* + base.decoder.* + base.shared.weight + classify.*
            #      （旧协议, 263/102 键; decoder/shared 与本模型无关, 丢弃）
            #  (b) encoder.* + classifier.*（新协议直接存）
            out = {}
            for k, v in sd.items():
                if k.startswith("base.encoder."):
                    out["encoder." + k[len("base.encoder."):]] = v
                elif k.startswith("encoder."):
                    out[k] = v
                elif k == "classify.weight":
                    out["classifier.weight"] = v
                elif k == "classify.bias":
                    out["classifier.bias"] = v
                elif k.startswith("classifier."):
                    out[k] = v
        else:
            out = sd  # roberta 系: 键名与 AutoModelForSequenceClassification 一致
        r = model.load_state_dict(out, strict=False)
        assert not r.unexpected_keys, f"{tag_ckpt} unexpected: {r.unexpected_keys[:5]}"
        if r.missing_keys:
            raise RuntimeError(f"{tag_ckpt} 键缺失: {r.missing_keys[:5]}")
    else:
        tok = AutoTokenizer.from_pretrained(p)
        model = AutoModelForSequenceClassification.from_pretrained(p)
    return model.to(DEV).eval(), tok


@torch.no_grad()
def score(model, tok, codes):
    out = []
    for i in range(0, len(codes), BS):
        batch = codes[i:i + BS]
        enc = tok(batch, padding="max_length", truncation=True,
                  max_length=MAXLEN, return_tensors="pt")
        enc = {k: v.to(DEV) for k, v in enc.items()}
        logits = model(**enc).logits
        out.append(torch.softmax(logits, -1)[:, 1].float().cpu().numpy())
    return np.concatenate(out)


texts = {t: load_jsonl(os.path.join(DATA, t, "test.jsonl")) for t in TARGETS}
labels = {t: np.array([int(r["label"]) for r in texts[t]], dtype=np.int8)
          for t in TARGETS}
print(f"[targets] {{k: len(v) for k, v in texts.items()}}", flush=True)

runs = [(m, s) for s in EXT for m in STAGE2] + [(None, s) for s in EXT]

for model_key, src in runs:
    tag = src if model_key is None else f"{model_key}_{src}"
    mk = "codebert" if model_key is None else model_key
    todo = [t for t in TARGETS
            if not os.path.exists(os.path.join(CELLS, f"{tag}__{t}.json"))]
    if not todo:
        print(f"[skip] {tag} 完成", flush=True)
        continue
    try:
        with open(os.path.join(RD_OLD, f"func_level_{tag}.json"), encoding="utf-8") as f:
            thr = json.load(f)["threshold"]
        model, tok = load_model(tag, mk)
        for t in todo:
            probs = score(model, tok, [r["code"] for r in texts[t]])
            a, p, r, f1 = prf_at(probs, labels[t], thr)
            a5, _, _, f5 = prf_at(probs, labels[t], 0.5)
            cell = {"threshold": thr, "acc": a, "precision": p, "recall": r,
                    "f1": f1, "acc_at_0p5": a5, "f1_at_0p5": f5,
                    "auc": auc_mw(probs, labels[t]), "n": int(len(labels[t]))}
            with open(os.path.join(CELLS, f"{tag}__{t}.json"), "w", encoding="utf-8") as f:
                json.dump(cell, f, ensure_ascii=False, indent=2)
            print(f"  [cell] {tag}__{t} auc={cell['auc']:.4f} f1={f1:.4f} "
                  f"n={cell['n']}", flush=True)
        del model
        torch.cuda.empty_cache()
    except Exception as e:
        print(f"[ERR] {tag}: {type(e).__name__} {e}", flush=True)

print("[done]", flush=True)
