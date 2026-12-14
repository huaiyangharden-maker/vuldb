"""Quickly compute MCC and BACC for tab:labelset (Full + A1-5 + A1-6 × 2 models × vulds test)."""
import json, os, sys
import numpy as np
import torch

BASE = r'd:\my_datavul\baseline'
sys.path.insert(0, BASE)
from _stage2_models import MODEL_LOCAL_DIR, build_model, load_tokenizer  # noqa: E402
import dedup_global as dg  # noqa: E402

DATA = os.path.join(BASE, 'data_rep', 'vulds', 'test.jsonl')
MAXLEN, BS = 512, 32
DEV = 'cuda' if torch.cuda.is_available() else 'cpu'


def load_model(ckpt_dir, model_key):
    local = MODEL_LOCAL_DIR(model_key)
    tok = load_tokenizer(local, model_key)
    from transformers import AutoConfig, AutoModelForSequenceClassification
    config = AutoConfig.from_pretrained(local, num_labels=2)
    model = AutoModelForSequenceClassification.from_pretrained(
        local, config=config, attn_implementation='eager')
    sd = torch.load(os.path.join(ckpt_dir, 'best_state.pt'),
                    map_location='cpu', weights_only=True)
    model.load_state_dict(sd, strict=False)
    return model.to(DEV).eval(), tok


@torch.no_grad()
def score(model, tok, codes):
    out = []
    for i in range(0, len(codes), BS):
        batch = codes[i:i + BS]
        enc = tok(batch, padding='max_length', truncation=True,
                  max_length=MAXLEN, return_tensors='pt')
        enc = {k: v.to(DEV) for k, v in enc.items()}
        logits = model(**enc).logits
        out.append(torch.softmax(logits, -1)[:, 1].detach().float().cpu().numpy())
    return np.concatenate(out)


def mcc_bacc_from_counts(tp, tn, fp, fn):
    den = np.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / den if den > 0 else 0.0
    bacc = (tp / (tp + fn) if (tp + fn) else 0.0 + tn / (tn + fp) if (tn + fp) else 0.0) / 2.0
    return mcc, bacc


def eval_at(probs, labels, thr):
    preds = (probs >= thr).astype(int)
    tp = int(((preds == 1) & (labels == 1)).sum())
    fp = int(((preds == 1) & (labels == 0)).sum())
    fn = int(((preds == 0) & (labels == 1)).sum())
    tn = int(((preds == 0) & (labels == 0)).sum())
    return mcc_bacc_from_counts(tp, tn, fp, fn)


lines = []
with open(DATA, encoding='utf-8') as f:
    for line in f:
        line = line.strip()
        if line:
            lines.append(json.loads(line))
codes = [r['code'] for r in lines]
labels = np.array([int(r['label']) for r in lines], dtype=np.int8)
print(f"test: n={len(labels)} pos={labels.sum()}", flush=True)

# map tag → ckpt_dir / result_dir
RUNS = [
    ('Full',       'codeberta',       os.path.join(BASE, 'ckpt_rep', 'rep_codeberta_vulds'),         os.path.join(BASE, 'results_rep', 'func_level_rep_codeberta_vulds.json'), 'codeberta'),
    ('A1-5 (S+A)', 'codeberta',       os.path.join(BASE, 'ckpt', 'codeberta_abl_ablation_a1_5'),     os.path.join(BASE, 'results_ablation', 'func_level_codeberta_abl_ablation_a1_5.json'), 'codeberta'),
    ('A1-6 (S+A+P)', 'codeberta',   os.path.join(BASE, 'ckpt', 'codeberta_abl_ablation_a1_6'),     os.path.join(BASE, 'results_ablation', 'func_level_codeberta_abl_ablation_a1_6.json'), 'codeberta'),
    ('Full',       'graphcodebert',   os.path.join(BASE, 'ckpt_rep', 'rep_graphcodebert_vulds'),    os.path.join(BASE, 'results_rep', 'func_level_rep_graphcodebert_vulds.json'), 'graphcodebert'),
    ('A1-5 (S+A)', 'graphcodebert',   os.path.join(BASE, 'ckpt', 'graphcodebert_abl_ablation_a1_5'), os.path.join(BASE, 'results_ablation', 'func_level_graphcodebert_abl_ablation_a1_5.json'), 'graphcodebert'),
    ('A1-6 (S+A+P)', 'graphcodebert', os.path.join(BASE, 'ckpt', 'graphcodebert_abl_ablation_a1_6'), os.path.join(BASE, 'results_ablation', 'func_level_graphcodebert_abl_ablation_a1_6.json'), 'graphcodebert'),
]

print(f"{'setup':<20} {'model':<15} | {'thr':>6} {'AUC':>7} | MCC@τ  BACC@τ | MCC@0.5  BACC@0.5 | F1@0.5", flush=True)
for setup, mk, ckpt, res_p, key in RUNS:
    if not os.path.exists(os.path.join(ckpt, 'best_state.pt')):
        print(f"[skip] no best_state.pt: {ckpt}")
        continue
    rd = json.load(open(res_p, encoding='utf-8'))
    thr = rd['threshold']
    auc = rd['test']['vulds']['auc']
    model, tok = load_model(ckpt, mk)
    probs = score(model, tok, codes)
    mcc_t, bacc_t = eval_at(probs, labels, thr)
    mcc5, bacc5 = eval_at(probs, labels, 0.5)
    f15 = rd['test']['vulds'].get('f1_at_0p5', 0)
    print(f"{setup:<20} {mk:<15} | {thr:>6.3f} {auc:>7.4f} | {mcc_t:>6.3f} {bacc_t:>6.3f} | {mcc5:>6.3f} {bacc5:>6.3f} | {f15:.4f}", flush=True)
    del model; torch.cuda.empty_cache()

print("[done]", flush=True)
