import json, glob, os
BK = r'd:\my_datavul\baseline\results_rep\_unguarded_bk'
NEW = r'd:\my_datavul\baseline\results_rep'

def get(d, name):
    return d.get('test', {}).get(name, {})

def row(path):
    d = json.load(open(path, encoding='utf-8'))
    v, c = get(d, 'vulds'), get(d, 'vulds_ccpp')
    return dict(f1=v.get('f1', 0), auc=v.get('auc', 0),
                cf1=c.get('f1', 0), cauc=c.get('auc', 0),
                n=d.get('n_train'))

print(f"{'run':<28} {'n_old':>6} {'n_new':>6} | {'F1 old':>7} {'F1 new':>7} {'dF1':>7} | {'AUC old':>7} {'AUC new':>7} {'dAUC':>7}")
f1s, aucs = [], []
for p in sorted(glob.glob(os.path.join(NEW, 'func_level_rep_*.json'))):
    k = os.path.basename(p)[len('func_level_'):-5]
    new = row(p)
    oldp = os.path.join(BK, f'func_level_{k}.json')
    if not os.path.exists(oldp):
        print(f'{k:<28} (no old backup)')
        continue
    old = row(oldp)
    df1, dauc = new['f1'] - old['f1'], new['auc'] - old['auc']
    f1s.append(df1); aucs.append(dauc)
    print(f"{k:<28} {old['n']:>6} {new['n']:>6} | {old['f1']:.4f}  {new['f1']:.4f} {df1:+.4f} | {old['auc']:.4f}  {new['auc']:.4f} {dauc:+.4f}")
if f1s:
    print(f"\nmean dF1={sum(f1s)/len(f1s):+.4f}  mean dAUC={sum(aucs)/len(aucs):+.4f}  n={len(f1s)}")
    print(f"dF1 up/flat/down: {sum(1 for x in f1s if x>0.001)}/{sum(1 for x in f1s if abs(x)<=0.001)}/{sum(1 for x in f1s if x<-0.001)}")
