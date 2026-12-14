import json
for src in ['strong', 'weak', 'both']:
    p = rf'd:\my_datavul\baseline\results_rep\line_level_rep_codeberta_vulds_vulds_{src}_test.json'
    d = json.load(open(p, encoding='utf-8'))
    print(f"{src}: n_eval={d['n_eval']}  top1={d['top1_acc']:.4f} top3={d['top3_acc']:.4f} top5={d['top5_acc']:.4f}  ifa={d['ifa']:.2f}  effort@20%={d['effort_at_20recall']:.4f}  skip_no_truth={d['skipped_no_truth']}  skip_trunc={d['skipped_truncated']}")
