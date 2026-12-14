import json, glob, os

def load(p):
    return json.load(open(p, encoding='utf-8'))

def vf1(d, t):
    return d.get('test', {}).get(t, {}).get('f1', 0)

print("=== ablation (eval on vulds) ===")
base = {m: vf1(load(rf'd:\my_datavul\baseline\results_rep\func_level_rep_{m}_vulds.json'), 'vulds')
        for m in ('codeberta', 'graphcodebert')}
for m in ('codeberta', 'graphcodebert'):
    print(f"[{m}] Full={base[m]:.4f}", end='  ')
    for i in range(1, 7):
        p = rf'd:\my_datavul\baseline\results_ablation\func_level_{m}_abl_ablation_a1_{i}.json'
        f = vf1(load(p), 'vulds')
        print(f"a1_{i}={f:.4f}({f-base[m]:+.4f})", end=' ')
    print()

print("\n=== rolling (eval on own fold test) ===")
for m in ('codeberta', 'graphcodebert'):
    for y in (2024, 2025, 2026):
        fold = f'vulds_roll{y}'
        d = load(rf'd:\my_datavul\baseline\results_ablation\func_level_{m}_{fold}.json')
        print(f"{m} {y}: F1={vf1(d, fold):.4f} AUC={d['test'][fold].get('auc',0):.4f} n={d['test'][fold].get('n', '?')}")

print("\n=== robust ===")
for m in ('codeberta', 'graphcodebert'):
    full = vf1(load(rf'd:\my_datavul\baseline\results_rep\func_level_rep_{m}_vulds.json'), 'vulds')
    line = []
    for tag in ('seed43', 'seed44', 'noise05', 'noise10', 'scale8k', 'scale16k',
                'vulds_hcneg', 'vulds_hcnegctl'):
        p = rf'd:\my_datavul\baseline\results_robust\func_level_{m}_vulds_{tag}.json'
        line.append(f"{tag}={vf1(load(p), 'vulds'):.4f}")
    print(f"{m} full={full:.4f}  " + "  ".join(line))
