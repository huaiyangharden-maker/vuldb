# Reproducing the tables

All commands run from the artifact root. Paths in the scripts are absolute by
default (`d:\my_datavul\...`) for the authors' machine; change the `BASE`
constant at the top of each script to the artifact root before running.

| Table | Script | Reads | Writes |
|---|---|---|---|
| `tab:crossAUC` (5-model means, self/cross/delta) | `audit/audit_matrix.py` | `results_dedup/func_level_all.json`, `results_ext/func_level_all.json` | `audit/out/matrix_audit.json` |
| `tab:cleanmeans` | `audit/audit_same_origin.py` | `matrix_audit.json`, `exact_overlap.json` | `audit/out/same_origin_means.json` |
| `tab:overlap` | `audit/audit_overlap.py` | `data_dedup8/*/{train,test}.jsonl` | `audit/out/exact_overlap.json` |
| `tab:operating`, all-positive row of `tab:crossF1` | `audit/audit_ops.py` | `ext_probs/*.npy`, `data_ext/*/test.jsonl` | `audit/out/operating_points.json` |
| `tab:propsens` | `audit/audit_prop.py` | `prop_sensitivity.json`, `prop_multimetric.json` | `audit/out/prop_table.json` |
| build funnel (§5.1 numbers) | `audit/audit_build.py` | `vulds_dataset_repaired.json` (top-level blocks) | `audit/out/build_stats.json` |

Checks:

```
python audit/check_consistency.py      # scans the manuscript for stale counts and phrases
```

Raw result files used by the scripts are listed in `SHA256SUMS`.
