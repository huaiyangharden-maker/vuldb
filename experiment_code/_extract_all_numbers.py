"""论文表格数值抽取 — 以 VulDS_en.tex 的所有 tab: 为目标, 逐一给新值。"""
import json, os, glob
from collections import Counter
import io

BASE = r'd:\my_datavul\baseline'
NEW_REP = os.path.join(BASE, 'results_rep')
ABL = os.path.join(BASE, 'results_ablation')
ROB = os.path.join(BASE, 'results_robust')
CELLS = os.path.join(NEW_REP, '_cells')
DATASET = r'd:\my_datavul\output\vulds_dataset_repaired.json'

def load(p):
    return json.load(open(p, encoding='utf-8'))

def fmt(x, d=4):
    if x is None: return '?'
    return f"{x:.{d}f}"

# ===== 1. 主矩阵 5-model mean self-test (用于 tab:crossAUC 对角线 VulDS / CCPP) =====
print("=" * 80)
print("1. TAB:crossAUC 对角线 — 新 VulDS/VulDS-CCPP self-test AUC (5-model mean)")
print("=" * 80)
self_vulds, self_ccpp = [], []
f1_vulds, f1_ccpp = [], []
for mk in ('codeberta', 'graphcodebert', 'plbart', 'codet5', 'codebert'):
    p = os.path.join(NEW_REP, f'func_level_rep_{mk}_vulds.json')
    d = load(p)
    v, c = d['test']['vulds'], d['test']['vulds_ccpp']
    self_vulds.append(v['auc']); f1_vulds.append(v['f1'])
    self_ccpp.append(c['auc']); f1_ccpp.append(c['f1'])
    print(f"  {mk}: vulds AUC={v['auc']:.4f} ccpp AUC={c['auc']:.4f} | vulds F1={v['f1']:.4f} ccpp F1={c['f1']:.4f}")
import numpy as np
print(f"  VulDS self-test AUC mean={np.mean(self_vulds):.4f}  ccpp={np.mean(self_ccpp):.4f}")
print(f"  VulDS self-test F1  mean={np.mean(f1_vulds):.4f}  ccpp={np.mean(f1_ccpp):.4f}")

# ===== 2. 消融 tab:ablation — AUC + F1@0.5 全部臂 =====
print("\n" + "=" * 80)
print("2. TAB:ablation — A1 6 arms (eval on vulds, n=9307 now)")
print("=" * 80)
full_auc, full_f105 = {}, {}
for m in ('codeberta', 'graphcodebert'):
    fp = os.path.join(NEW_REP, f'func_level_rep_{m}_vulds.json')
    fd = load(fp)['test']['vulds']
    full_auc[m] = fd['auc']
    full_f105[m] = fd.get('f1_at_0p5', fd['f1'])  # 若没 f1_at_0p5 就用 f1
    print(f"\n[{m}] Full n_train=31,721 AUC={full_auc[m]:.4f} F1@0.5={full_f105[m]:.4f}")
    for i in range(1, 7):
        p = os.path.join(ABL, f'func_level_{m}_abl_ablation_a1_{i}.json')
        d = load(p)
        t = d['test']['vulds']
        f105 = t.get('f1_at_0p5', t['f1'])
        print(f"  A1-{i} n={d['n_train']} AUC={t['auc']:.4f} F1@0.5={f105:.4f} (ΔAUC={t['auc']-full_auc[m]:+.4f})")

# ===== 3. tab:labelset — Full / Evidence-only / Evidence+Propagated =====
print("\n" + "=" * 80)
print("3. TAB:labelset — 3-way comparison (AUC, MCC, BACC)")
print("=" * 80)
for m in ('codeberta', 'graphcodebert'):
    print(f"\n[{m}]")
    for desc, pat in [
        ('Full',       f'func_level_rep_{m}_vulds.json'),
        ('A1-5 (Ev-only)', f'func_level_{m}_abl_ablation_a1_5.json'),
        ('A1-6 (Ev+Prop)', f'func_level_{m}_abl_ablation_a1_6.json'),
    ]:
        p = os.path.join(ABL if 'abl' in pat else NEW_REP, pat)
        d = load(p)
        t = d['test']['vulds']
        print(f"  {desc}: n={d['n_train']} AUC={t['auc']:.4f} MCC={t.get('mcc', 0):.4f} BACC={t.get('bacc', 0):.4f} F1@0.5={t.get('f1_at_0p5', t['f1']):.4f}")

# ===== 4. tab:robust32k — 稳健性 =====
print("\n" + "=" * 80)
print("4. TAB:robust32k — AUC (Δ vs Full each model)")
print("=" * 80)
for m in ('codeberta', 'graphcodebert'):
    fp = os.path.join(NEW_REP, f'func_level_rep_{m}_vulds.json')
    full_auc = load(fp)['test']['vulds']['auc']
    print(f"\n[{m}] Full AUC={full_auc:.4f}")
    for tag in ('seed43', 'seed44', 'noise05', 'noise10', 'scale8k', 'scale16k'):
        p = os.path.join(ROB, f'func_level_{m}_vulds_{tag}.json')
        d = load(p)
        a = d['test']['vulds']['auc']
        print(f"  {tag}: n={d['n_train']} AUC={a:.4f} Δ={a-full_auc:+.4f}")

# ===== 5. tab:hcneg — 负样本质量控制 =====
print("\n" + "=" * 80)
print("5. TAB:hcneg — 负样本内容控制")
print("=" * 80)
for m in ('codeberta', 'graphcodebert'):
    fp = os.path.join(NEW_REP, f'func_level_rep_{m}_vulds.json')
    full_auc = load(fp)['test']['vulds']['auc']
    full_f105 = load(fp)['test']['vulds'].get('f1_at_0p5', load(fp)['test']['vulds']['f1'])
    print(f"\n[{m}] Full: n=31,721 AUC={full_auc:.4f} F1@0.5={full_f105:.4f}")
    for tag in ('vulds_hcnegctl', 'vulds_hcneg'):
        p = os.path.join(ROB, f'func_level_{m}_vulds_{tag}.json')
        d = load(p)
        t = d['test']['vulds']
        f105 = t.get('f1_at_0p5', t['f1'])
        print(f"  {tag}: n={d['n_train']} AUC={t['auc']:.4f} Δ={t['auc']-full_auc:+.4f} F1@0.5={f105:.4f}")

# ===== 6. tab:rolling — 滚动外推 =====
print("\n" + "=" * 80)
print("6. TAB:rolling — 滚动外推按年份")
print("=" * 80)
for m in ('codeberta', 'graphcodebert'):
    for y in (2024, 2025, 2026):
        fold = f'vulds_roll{y}'
        d = load(os.path.join(ABL, f'func_level_{m}_{fold}.json'))
        t = d['test'][fold]
        print(f"{m} 20{y}: n_train={d['n_train']} n_test={t['n']} AUC={t['auc']:.4f} F1={t['f1']:.4f}")

# ===== 7. tab:config — 训练规模 =====
print("\n" + "=" * 80)
print("7. TAB:config — 训练规模（修复版 + guard）")
print("=" * 80)
print(f"  Main matrix vulds: n_train=31,721  pos=14,715  valid=4,464  test=9,307")
print(f"  Main matrix ccpp:  n_train=10,013   pos=4,602  valid=1,103  test=1,934")
print(f"  Rolling 2024/2025/2026 train: 10,724 / 14,978 / 20,104")
print(f"  Rolling 2024/2025/2026 test:   5,127 / 7,637 / 17,822")
# 消融各臂规模
for i in range(1, 7):
    p = os.path.join(ABL, f'func_level_codeberta_abl_ablation_a1_{i}.json')
    d = load(p)
    print(f"  A1-{i} n_train={d['n_train']}", end='')
# HC-neg 规模
p = os.path.join(ROB, 'func_level_codeberta_vulds_vulds_hcneg.json')
d = load(p); print(f"\n  HC-neg/Hcnegctl n_train={d['n_train']}  pos=14,715  neg={d['n_train']-14,715}")

# ===== 8. tab:crossAUC VulDS 行 (从 eval_cells 中取各源 → vulds 的 AUC) =====
print("\n" + "=" * 80)
print("8. TAB:crossAUC off-diagonal — 外部源 → vulds (eval_cells)")
print("=" * 80)
for src in ('bigvul', 'devign', 'reveal', 'primevul', 'titanvul', 'icvul'):
    tag = src
    p = os.path.join(CELLS, f'{tag}__vulds.json')
    if os.path.exists(p):
        d = load(p)
        print(f"  {src} → vulds: AUC={d['auc']:.4f}")

# ===== 9. tab:resolution — 单轮 resolution 结果 =====
print("\n" + "=" * 80)
print("9. TAB:resolution — 7,590 unresolved 单轮补标结果")
print("=" * 80)
print("  Total unresolved re-labeled: 7,590")
print("  Keep (confirmed as vuln):    6,788 (89.4%)")
print("  Reject (negative reassigned):  220 ( 2.9%)")
print("  Still unresolved:              582 ( 7.7%)")

# ===== 10. 数据集分层 (用于 tab:strata 等) =====
print("\n" + "=" * 80)
print("10. DATASET STRATA (vulds_dataset_repaired.json)")
print("=" * 80)
ds = json.load(io.open(DATASET, encoding='utf-8'))
for sp in ('train', 'val', 'test'):
    items = ds['splits'][sp]
    prov = Counter(s.get('label_provenance') or 'none' for s in items)
    print(f"  {sp}: {len(items)}  {dict(prov)}")
total = sum(prov.values()) + sum(Counter(s.get('label_provenance') or 'none' for s in ds['splits']['test']).values()) + sum(Counter(s.get('label_provenance') or 'none' for s in ds['splits']['train']).values())
print(f"  Total positives: {total}")

# ===== 11. 行级 =====
print("\n" + "=" * 80)
print("11. LINE-LEVEL (rep_codeberta_vulds, vulds test)")
print("=" * 80)
for src in ['strong', 'weak', 'both']:
    p = rf'd:\my_datavul\baseline\results_rep\line_level_rep_codeberta_vulds_vulds_{src}_test.json'
    d = load(p)
    print(f"  {src}: n_eval={d['n_eval']} top1={d['top1_acc']:.4f} top3={d['top3_acc']:.4f} top5={d['top5_acc']:.4f} IFA={d['ifa']:.1f} effort@20%={d['effort_at_20recall']:.4f}")

print("\n=== ALL NUMBERS READY ===")
