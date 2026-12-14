"""从修复版数据全部结果文件抽取论文表格所需数值。"""
import json, os, glob, re
import numpy as np

BASE = r'd:\my_datavul\baseline'
NEW_REP = os.path.join(BASE, 'results_rep')
ABL = os.path.join(BASE, 'results_ablation')
ROB = os.path.join(BASE, 'results_robust')
CELLS = os.path.join(NEW_REP, '_cells')

def load(p):
    return json.load(open(p, encoding='utf-8'))

def prf_from_scores(probs, labels, thr):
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

# ================ 1. 主矩阵 ================
print("=" * 80)
print("1. MAIN MATRIX")
print("=" * 80)
print(f"{'run':<28} {'n_train':>7} {'thr':>6} | vulds n={9307} F1={'test':>7} AUC={'test':>7} | ccpp n={1934} F1={'test':>7}")
for p in sorted(glob.glob(os.path.join(NEW_REP, 'func_level_rep_*.json'))):
    k = os.path.basename(p)[len('func_level_'):-5]
    d = load(p)
    v, c = d['test']['vulds'], d['test']['vulds_ccpp']
    print(f"{k:<28} {d['n_train']:>7} {d['threshold']:>6.3f} | vulds F1={v['f1']:.4f} AUC={v['auc']:.4f} | ccpp F1={c['f1']:.4f}")

# ================ 2. 外部源重评（8 源 × 5 模型 × vulds/ccpp） ================
print("\n" + "=" * 80)
print("2. EXTERNAL SOURCE RE-EVAL (on repaired test sets)")
print("=" * 80)

EXT = ["bigvul", "devign", "reveal", "primevul", "titanvul", "icvul"]
STAGE2 = ["codeberta", "graphcodebert", "plbart", "codet5"]

print(f"{'tag':<28} {'thr':>6} | vulds F1={'test':>7} AUC={'test':>7} n={'test':>5} | ccpp F1={'test':>7} AUC={'test':>7}")
for src in EXT:
    for mk in STAGE2 + [None]:
        tag = src if mk is None else f"{mk}_{src}"
        v = os.path.join(CELLS, f"{tag}__vulds.json")
        c = os.path.join(CELLS, f"{tag}__vulds_ccpp.json")
        if not os.path.exists(v):
            continue
        dv = load(v)
        dc = load(c) if os.path.exists(c) else {}
        print(f"{tag:<28} {dv['threshold']:>6.3f} | vulds F1={dv['f1']:.4f} AUC={dv['auc']:.4f} n={dv['n']:>5} | ccpp F1={dc.get('f1', 0):.4f} AUC={dc.get('auc', 0):.4f}")

# ================ 3. 消融 6 臂 ================
print("\n" + "=" * 80)
print("3. ABLATION (eval on vulds)")
print("=" * 80)
full = {}
for m in ('codeberta', 'graphcodebert'):
    fp = os.path.join(NEW_REP, f'func_level_rep_{m}_vulds.json')
    full[m] = load(fp)['test']['vulds']['f1']
    row = f"{m} Full={full[m]:.4f}  "
    for i in range(1, 7):
        p = os.path.join(ABL, f'func_level_{m}_abl_ablation_a1_{i}.json')
        d = load(p)
        f = d['test']['vulds']['f1']
        n = d['n_train']
        row += f"a1_{i}(n={n},F1={f:.4f},Δ={f-full[m]:+.4f})  "
    print(row)

# ================ 4. 滚动外推 ================
print("\n" + "=" * 80)
print("4. ROLLING EXTRAPOLATION")
print("=" * 80)
for m in ('codeberta', 'graphcodebert'):
    for y in (2024, 2025, 2026):
        fold = f'vulds_roll{y}'
        d = load(os.path.join(ABL, f'func_level_{m}_{fold}.json'))
        t = d['test'][fold]
        print(f"{m} {y}: n_train={d['n_train']} n_test={t['n']} F1={t['f1']:.4f} AUC={t['auc']:.4f}")

# ================ 5. 稳健性 ================
print("\n" + "=" * 80)
print("5. ROBUSTNESS")
print("=" * 80)
for m in ('codeberta', 'graphcodebert'):
    full_f = load(os.path.join(NEW_REP, f'func_level_rep_{m}_vulds.json'))['test']['vulds']['f1']
    print(f"{m} full={full_f:.4f}")
    for tag in ('seed43', 'seed44', 'noise05', 'noise10', 'scale8k', 'scale16k',
                'vulds_hcneg', 'vulds_hcnegctl'):
        d = load(os.path.join(ROB, f'func_level_{m}_vulds_{tag}.json'))
        f = d['test']['vulds']['f1']
        print(f"  {tag}: n={d['n_train']} F1={f:.4f} Δ={f-full_f:+.4f}")

# ================ 6. 数据集分层 ================
print("\n" + "=" * 80)
print("6. DATASET STRATA")
print("=" * 80)
import io
ds = json.load(io.open(r'd:\my_datavul\output\vulds_dataset_repaired.json', encoding='utf-8'))
from collections import Counter
for sp in ('train', 'val', 'test'):
    items = ds['splits'][sp]
    prov = Counter(s.get('label_provenance') or 'none' for s in items)
    print(f"{sp}={len(items)}: {dict(prov)}")

print("\n[done]")
