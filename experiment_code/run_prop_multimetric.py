# -*- coding: utf-8 -*-
"""Recompute AUC / PR-AUC / F1 / MCC / BACC for propagation On/Off arms.

Inference only: uses the 2-epoch checkpoints of results_ablation on the frozen
VulDS test set. No retraining. Also reports the Extended-test (unknown excluded)
AUC/AP as a labelling sensitivity check.
"""
import json
import os
import sys

import numpy as np
import torch
from sklearn.metrics import average_precision_score, roc_auc_score

BASE = r"d:\my_datavul\baseline"
sys.path.insert(0, BASE)
from _stage2_models import MODEL_LOCAL_DIR, load_tokenizer  # noqa: E402

MAXLEN, BS = 512, 16
DEV = "cuda" if torch.cuda.is_available() else "cpu"
TEST = os.path.join(BASE, "data_rep", "vulds", "test.jsonl")
TEST_EXT = os.path.join(BASE, "data_rep_layers", "layer_sarp", "test.jsonl")
OUT = r"d:\my_datavul\experiment_results\prop_multimetric.json"

RUNS = [
    ("Strict (S+A)", "codeberta", "codeberta_lay_layer_sar"),
    ("Strict (S+A)", "graphcodebert", "graphcodebert_lay_layer_sar"),
    ("Extended (S+A+P)", "codeberta", "codeberta_lay_layer_sarp"),
    ("Extended (S+A+P)", "graphcodebert", "graphcodebert_lay_layer_sarp"),
]


def load_rows(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if ln:
                rows.append(json.loads(ln))
    return rows


def load_model(ckpt_dir, model_key):
    local = MODEL_LOCAL_DIR(model_key)
    tok = load_tokenizer(local, model_key)
    from transformers import AutoConfig, AutoModelForSequenceClassification
    cfg = AutoConfig.from_pretrained(local, num_labels=2)
    model = AutoModelForSequenceClassification.from_pretrained(
        local, config=cfg, attn_implementation="eager")
    sd = torch.load(os.path.join(ckpt_dir, "best_state.pt"),
                    map_location="cpu", weights_only=True)
    model.load_state_dict(sd, strict=False)
    return model.to(DEV).eval(), tok


@torch.no_grad()
def score(model, tok, codes):
    out = []
    for i in range(0, len(codes), BS):
        enc = tok(codes[i:i + BS], padding="max_length", truncation=True,
                  max_length=MAXLEN, return_tensors="pt")
        enc = {k: v.to(DEV) for k, v in enc.items()}
        logits = model(**enc).logits
        out.append(torch.softmax(logits, -1)[:, 1].float().cpu().numpy())
    return np.concatenate(out)


def metrics(probs, labels, thr):
    pred = (probs >= thr).astype(int)
    tp = int(((pred == 1) & (labels == 1)).sum())
    fp = int(((pred == 1) & (labels == 0)).sum())
    fn = int(((pred == 0) & (labels == 1)).sum())
    tn = int(((pred == 0) & (labels == 0)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    den = np.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / den if den > 0 else 0.0
    bacc = 0.5 * (r + (tn / (tn + fp) if tn + fp else 0.0))
    return {"n": len(labels), "pos": int(labels.sum()), "precision": p,
            "recall": r, "f1": f1, "mcc": mcc, "bacc": bacc}


def main():
    rows = load_rows(TEST)
    codes = [r["code"] for r in rows]
    labels = np.array([int(r["label"]) for r in rows], dtype=np.int8)
    rows_ext = load_rows(TEST_EXT)
    codes_ext = [r["code"] for r in rows_ext]
    labels_ext = np.array([int(r["label"]) for r in rows_ext], dtype=np.int8)
    print(f"test n={len(labels)} pos={labels.sum()}; "
          f"extended n={len(labels_ext)} pos={labels_ext.sum()}", flush=True)

    out = []
    for setup, mk, ckpt_name in RUNS:
        ckpt = os.path.join(BASE, "ckpt", ckpt_name)
        res_p = os.path.join(BASE, "results_ablation",
                             f"func_level_{ckpt_name}.json")
        if not os.path.exists(os.path.join(ckpt, "best_state.pt")):
            print(f"[skip] {ckpt}", flush=True)
            continue
        rd = json.load(open(res_p, encoding="utf-8"))
        thr = float(rd["threshold"])
        model, tok = load_model(ckpt, mk)
        probs = score(model, tok, codes)
        auc = float(roc_auc_score(labels, probs))
        ap = float(average_precision_score(labels, probs))
        m = metrics(probs, labels, thr)
        m50 = metrics(probs, labels, 0.5)
        probs_e = score(model, tok, codes_ext)
        auc_e = float(roc_auc_score(labels_ext, probs_e))
        ap_e = float(average_precision_score(labels_ext, probs_e))
        rec = {"setup": setup, "model": mk, "ckpt": ckpt_name,
               "threshold": thr, "auc": auc, "pr_auc": ap, **m,
               "f1_at_0p5": m50["f1"], "mcc_at_0p5": m50["mcc"],
               "ext_test": {"n": len(labels_ext), "pos": int(labels_ext.sum()),
                            "auc": auc_e, "pr_auc": ap_e}}
        out.append(rec)
        print(f"{setup:<18} {mk:<14} thr={thr:.2f} AUC={auc:.4f} "
              f"AP={ap:.4f} F1={m['f1']:.4f} MCC={m['mcc']:.4f} "
              f"BACC={m['bacc']:.4f} | extAUC={auc_e:.4f} extAP={ap_e:.4f}",
              flush=True)
        del model
        torch.cuda.empty_cache()

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(f"[saved] {OUT}", flush=True)


if __name__ == "__main__":
    main()
