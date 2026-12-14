# -*- coding: utf-8 -*-
"""构建证据层级累积训练臂: S / S+A / S+A+P（四层口径）。

anchor 层吸收 6,788 条一次判定样本，因此 S+A 沿用既有 layer_sar 构建，
S+A+P 沿用既有 layer_sarp 构建；旧 layer_sa（未含一次判定）已废弃。
Full 臂直接复用 data_rep/vulds（post-guard canonical, 31,721 行）。

层级质量口径（来自独立核验产物）:
  strong 0.899 (静态参照一致率)
  anchor 0.901 (614 条 mixed-patch 0.957 + 4,685 条一次判定 0.894 的加权)
  propagated 0.313 (prop_verify: related 120/384)
  unresolved 0.000 (582 条仍无法判定)
"""
import json
import os
import subprocess
import time

BASE = r"d:\my_datavul\baseline"
REP = r"d:\my_datavul\output\vulds_dataset_repaired.json"
RAW = os.path.join(BASE, "data_rep_run")
OUT = os.path.join(BASE, "data_rep_layers")
PREP = os.path.join(BASE, "prepare_vulds.py")
DEDUP = os.path.join(BASE, "ablation_dedup.py")
PREP_PY = r"D:\anaconda_envs\envs\py311gpu\python.exe"

ARMS = [
    ("layer_s", ["strong"]),
    # four-tier: anchor already contains the 6,788 one-pass assignments
    ("layer_sar", ["strong", "anchor"]),
    ("layer_sarp", ["strong", "anchor", "propagated"]),
]
SPLITS = ("train", "val", "test")


def main():
    t0 = time.time()
    rep = json.load(open(REP, encoding="utf-8"))
    print("[source] layer counts per split:", flush=True)
    for sp in SPLITS:
        from collections import Counter
        print(f"  {sp}: {dict(Counter(e.get('label_provenance') for e in rep['splits'][sp]))}",
              flush=True)

    for arm, layers in ARMS:
        out_json = os.path.join(os.path.dirname(REP), f"vulds_dataset_{arm}.json")
        marker = os.path.join(OUT, arm, "_layers.ok")
        keep = set(layers)
        new = dict(rep)
        new["splits"] = {sp: [e for e in rep["splits"][sp]
                              if (e.get("label_provenance") or "none") in keep]
                         for sp in SPLITS}
        if os.path.exists(marker):
            print(f"[skip] {arm} 已完成", flush=True)
            continue
        json.dump(new, open(out_json, "w", encoding="utf-8"), ensure_ascii=False)
        print(f"[{arm}] layers={layers} pos_entries=" +
              str({sp: len(new["splits"][sp]) for sp in SPLITS}), flush=True)

        os.makedirs(RAW, exist_ok=True)
        r = subprocess.run([PREP_PY, PREP, "--dataset", out_json,
                            "--variant", arm, "--out_dir", RAW], cwd=BASE)
        if r.returncode != 0:
            raise RuntimeError(f"prepare {arm} rc={r.returncode}")

        os.makedirs(OUT, exist_ok=True)
        r = subprocess.run([PREP_PY, DEDUP, arm,
                            "--src_dir", RAW, "--out_dir", OUT], cwd=BASE)
        if r.returncode != 0:
            raise RuntimeError(f"ablation_dedup {arm} rc={r.returncode}")

        for sp in ("train", "valid", "test"):
            p = os.path.join(OUT, arm, f"{sp}.jsonl")
            n = pos = 0
            with open(p, encoding="utf-8") as f:
                for ln in f:
                    ln = ln.strip()
                    if ln:
                        n += 1
                        pos += json.loads(ln)["label"]
            print(f"  [{arm}/{sp}] n={n} pos={pos}", flush=True)
        open(marker, "w", encoding="utf-8").write("ok\n")

    print(f"[all done] {(time.time()-t0)/60:.1f} min", flush=True)


if __name__ == "__main__":
    main()
