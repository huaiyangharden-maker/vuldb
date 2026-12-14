import json
from collections import Counter
ds = json.load(open(r'd:\my_datavul\output\vulds_dataset_repaired.json', encoding='utf-8'))
for sp in ['train', 'val', 'test']:
    labels = Counter(s.get('label') for s in ds['splits'][sp])
    prov = Counter((s.get('label_provenance') or 'none') for s in ds['splits'][sp])
    print(f"{sp}: {len(ds['splits'][sp])}  labels={labels}  prov_top5={prov.most_common(5)}")
print()
smp = ds['splits']['test'][0]
print("test[0]:")
print("  label:", smp.get('label'))
print("  provenance:", smp.get('label_provenance'))
print("  func_before present:", bool(smp.get('func_before')))
print("  vulnerable_lines:", smp.get('vulnerable_lines'))
fb = (smp.get('function') or {}).get('before') or {}
print("  function.before keys:", list(fb.keys()))
print("  function.before.start_line:", fb.get('start_line'))
print("  weak_label_lines:", ((smp.get('weak_labels') or {}).get('weak_label_lines')))
