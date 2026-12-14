import json, glob, os
for p in sorted(glob.glob(r'd:\my_datavul\baseline\results_rep\func_level_rep_*.json')):
    d = json.load(open(p, encoding='utf-8'))
    k = os.path.basename(p)[len('func_level_'):-5]
    t = d.get('test', {}).get('vulds', {})
    cc = d.get('test', {}).get('vulds_ccpp', {})
    print(f"{k}: n_train={d.get('n_train')} thr={d.get('threshold'):.3f} "
          f"vulds F1={t.get('f1', 0):.4f} (AUC={t.get('auc', 0):.4f}) | "
          f"ccpp F1={cc.get('f1', 0):.4f} (AUC={cc.get('auc', 0):.4f})")
