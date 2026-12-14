# -*- coding: utf-8 -*-
"""Model-level propagation-configuration sensitivity (2-epoch protocol).

Arms: caller-only, callee-only, one-hop. The default two-hop arm and the
no-propagation arm already exist (layer_sarp / layer_sar). Training rows are the
canonical Extended train set with propagated positives outside the configuration
removed; negatives, validation and the test set are held fixed.
"""
import collections
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

BASE = r"d:\my_datavul\baseline"
PY = sys.executable
SRC_JSON = r"d:\my_datavul\output\vulds_dataset_layer_sarp.json"
SRC_TRAIN = os.path.join(BASE, "data_rep_layers", "layer_sarp", "train.jsonl")
FIXED = os.path.join(BASE, "data_rep_abl", "vulds")
DATA_DIR = os.path.join(BASE, "data_rep_abl")
RES = os.path.join(BASE, "results_sens")
WAIT_JSON = r"d:\my_datavul\experiment_results\prop_multimetric.json"
MODELS = ["codeberta", "graphcodebert"]
ARMS = ["caller", "callee", "onehop"]


def nhash(code):
    return hashlib.sha1("".join(code.split()).encode("utf-8")).hexdigest()


def keep_rule(cfg, kind, hop):
    if cfg == "caller":
        return kind == "caller_taint"
    if cfg == "callee":
        return kind == "callee_trust"
    if cfg == "onehop":
        return int(hop or 9) <= 1
    raise ValueError(cfg)


def build_variants():
    print("[build] loading provenance ...", flush=True)
    data = json.load(open(SRC_JSON, encoding="utf-8"))
    info = collections.defaultdict(list)
    for e in data["splits"]["train"]:
        if not e.get("func_before"):
            continue
        pr = e.get("propagation") or {}
        info[nhash(e["func_before"])].append(
            (e.get("label_provenance"), pr.get("kind"), pr.get("hop")))
    del data
    print(f"[build] train hashes={len(info)}", flush=True)

    src = [json.loads(x) for x in open(SRC_TRAIN, encoding="utf-8") if x.strip()]
    print(f"[build] source train rows={len(src)} "
          f"pos={sum(r['label'] for r in src)}", flush=True)

    for cfg in ARMS:
        out_dir = os.path.join(DATA_DIR, f"prop_{cfg}")
        os.makedirs(out_dir, exist_ok=True)
        kept, dropped = [], 0
        for r in src:
            if r["label"] == 0:
                kept.append(r)
                continue
            occ = info.get(nhash(r["code"]))
            if not occ or all(o[0] != "propagated" for o in occ):
                kept.append(r)
                continue
            if any(o[0] == "propagated" and keep_rule(cfg, o[1], o[2])
                   for o in occ):
                kept.append(r)
            else:
                dropped += 1
        with open(os.path.join(out_dir, "train.jsonl"), "w",
                  encoding="utf-8") as f:
            for r in kept:
                f.write(json.dumps({"code": r["code"], "label": r["label"],
                                    "idx": r["idx"]}, ensure_ascii=False) + "\n")
        for sp in ("valid", "test"):
            shutil.copyfile(os.path.join(FIXED, f"{sp}.jsonl"),
                            os.path.join(out_dir, f"{sp}.jsonl"))
        print(f"[build] prop_{cfg}: rows={len(kept)} "
              f"pos={sum(r['label'] for r in kept)} dropped_pos={dropped}",
              flush=True)


def wait_metrics():
    t0 = time.time()
    while not os.path.exists(WAIT_JSON):
        if time.time() - t0 > 3 * 3600:
            raise RuntimeError("metrics job timeout")
        time.sleep(30)
    print("[wait] multimetric done", flush=True)


def run_train(model, arm):
    tag = f"{model}_prop_{arm}"
    res = os.path.join(RES, f"func_level_{tag}.json")
    if os.path.exists(res):
        print(f"[skip] {tag}", flush=True)
        return
    cmd = [PY, os.path.join(BASE, "train_stage2.py"),
           "--model", model, "--train", f"prop_{arm}", "--eval", "vulds",
           "--epochs", "2", "--bs", "4", "--grad_accum", "8", "--lr", "2e-5",
           "--max_len", "512", "--max_train", "80000", "--num_workers", "0",
           "--seed", "42", "--tag", tag,
           "--data_dir", DATA_DIR, "--results_dir", RES]
    env = dict(os.environ)
    env["PYTHONPATH"] = r"d:\my_datavul\.pyfix" + os.pathsep + BASE
    print(f"[run] {tag} ...", flush=True)
    with open(os.path.join(RES, f"{tag}.log"), "w", encoding="utf-8") as f:
        p = subprocess.run(cmd, cwd=BASE, env=env, stdout=f,
                           stderr=subprocess.STDOUT)
    if p.returncode != 0:
        raise RuntimeError(f"{tag} rc={p.returncode}")
    print(f"[done] {tag}", flush=True)


def main():
    os.makedirs(RES, exist_ok=True)
    build_variants()
    wait_metrics()
    for arm in ARMS:
        for model in MODELS:
            run_train(model, arm)
    print("[all done]", flush=True)


if __name__ == "__main__":
    main()
