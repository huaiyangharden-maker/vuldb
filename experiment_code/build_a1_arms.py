# -*- coding: utf-8 -*-
"""集合迁移法重建 a1_1..6 消融臂（基于修复版数据集）。

原理
----
旧臂 = 旧 Full 数据集 JSON 按臂级规则删条目（splits 只含正样本条目）。
旧臂 JSON 已丢失, 但旧训练数据可精确恢复每臂"被删正样本"的身份:

    removed[arm] = {key: record 是 Full 有而 Arm 无的正样本}
      a1_1..a1_5: Full=data_run/vulds  (pre-guard,  meta 旁车有 cve_id)
      a1_6:       Full=data_dedup8/vulds (post-guard, 无 meta;
                  cve 由旧 JSON 的 hash->cve 唯一映射补全)
    key = (cve_id, norm_hash(func_before)); 补全失败退化为 (hash,)

迁移: output/vulds_dataset_a1_X.json = vulds_dataset_repaired.json 删掉
      命中 removed[X] 的条目(三个 split 全删, 与旧臂规则语义一致)。
然后: prepare_vulds --dataset a1_X.json --variant ablation_a1_X --out_dir data_rep_run
      ablation_dedup.py <arm> --src_dir data_rep_run --out_dir data_rep_abl
      (子进程 CLI, 施加同一 dedup8 guard)

说明: flips(1->0) 是 prepare 负采样把被删正样本函数当负样本捞回的副作用,
     自动复现, 不迁移; added 为版本漂移, 忽略。
注意: 本脚本不 import dedup_global/ablation_dedup —— 它们模块级对 sys.stdout
     双重 TextIOWrapper 包装, 垃圾回收旧 wrapper 会关掉底层 buffer。
     norm_hash 本地内联(与 dedup_global/prepare_vulds 一致: sha1(去空白 code))。
"""
import hashlib
import json
import os
import subprocess
import sys
import time

BASE = r"d:\my_datavul\baseline"
DR = os.path.join(BASE, "data_run")
DD8 = os.path.join(BASE, "data_dedup8")
DABL = os.path.join(BASE, "data_ablation")
REP = r"d:\my_datavul\output\vulds_dataset_repaired.json"
OLD = r"d:\my_datavul\output\vulds_dataset.json"
RAW = os.path.join(BASE, "data_rep_run")
OUT = os.path.join(BASE, "data_rep_abl")
PREP = os.path.join(BASE, "prepare_vulds.py")
DEDUP_CLI = os.path.join(BASE, "ablation_dedup.py")
# prepare 负样本开采依赖 tree-sitter 语言包 —— 只有 py311gpu 环境装齐
# (D:\anaconda 缺包会 fail-fast, 产出纯负样本=0 的坏数据, 见 2026-11-02 事故)
PREP_PY = r"D:\anaconda_envs\envs\py311gpu\python.exe"
ARMS = [f"ablation_a1_{i}" for i in range(1, 7)]
SPLITS = ("train", "valid", "test")


def norm_hash(code: str) -> str:
    return hashlib.sha1("".join(code.split()).encode("utf-8")).hexdigest()


def load(p):
    out = []
    with open(p, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def cve_column(p):
    """meta_{split}.jsonl 逐行对齐的 cve_id 列。"""
    return [m["cve_id"] for m in load(p)]


def removed_keys(full_dir, arm_dir, use_meta):
    """Full 有而 Arm 无的正样本 key 集。元素: ("cve", cve, h) 或 ("hash", h)。"""
    keys = set()
    for sp in SPLITS:
        recs = load(os.path.join(full_dir, f"{sp}.jsonl"))
        arm_h = {norm_hash(r["code"]) for r in
                 load(os.path.join(arm_dir, f"{sp}.jsonl"))}
        metas = (cve_column(os.path.join(full_dir, f"meta_{sp}.jsonl"))
                 if use_meta else None)
        if metas is not None and len(metas) != len(recs):
            raise RuntimeError(f"meta 未对齐: {full_dir}/{sp} "
                               f"{len(metas)} != {len(recs)}")
        for i, r in enumerate(recs):
            if r.get("label") != 1:
                continue
            h = norm_hash(r["code"])
            if h in arm_h:
                continue
            if metas is not None:
                keys.add(("cve", metas[i], h))
            else:
                keys.add(("hash", h))
    return keys


def enrich_with_old_json(keys, old_json):
    """把 ("hash", h) key 尽量补全成 ("cve", cve, h)（旧 JSON hash->cve 唯一映射）。"""
    h2cve = {}
    for items in old_json["splits"].values():
        for e in items:
            fb = e.get("func_before") or ""
            if isinstance(fb, list):
                fb = "\n".join(map(str, fb))
            h2cve.setdefault(norm_hash(fb), set()).add(e.get("cve_id") or "")
    out = set()
    n_enriched = 0
    for k in keys:
        if k[0] == "hash":
            cves = h2cve.get(k[1])
            if cves and len(cves) == 1:
                out.add(("cve", next(iter(cves)), k[1]))
                n_enriched += 1
                continue
        out.add(k)
    return out, n_enriched


def entry_hash(e):
    fb = e.get("func_before") or ""
    if isinstance(fb, list):
        fb = "\n".join(map(str, fb))
    return norm_hash(fb)


def filter_dataset(rep, keys):
    """按 key 集删条目, 返回 (新 JSON, 每 split 删除数, 未命中 key 数)。"""
    new = {k: (dict(v) if k == "splits" else v) for k, v in rep.items()}
    dropped = {}
    unmatched = set(keys)
    for sp, items in rep["splits"].items():
        keep = []
        for e in items:
            h = entry_hash(e)
            for k in (("cve", e.get("cve_id") or "", h), ("hash", h)):
                unmatched.discard(k)
            if ("cve", e.get("cve_id") or "", h) in keys or ("hash", h) in keys:
                continue
            keep.append(e)
        dropped[sp] = len(items) - len(keep)
        new["splits"][sp] = keep
    return new, dropped, unmatched


def main():
    t0 = time.time()
    print("[load] 修复版/旧版数据集 ...", flush=True)
    rep = json.load(open(REP, encoding="utf-8"))
    old = json.load(open(OLD, encoding="utf-8"))
    rep_pos = {sp: len(v) for sp, v in rep["splits"].items()}
    print(f"[repaired] pos entries: {rep_pos}", flush=True)

    for i, arm in enumerate(ARMS, 1):
        out_json = os.path.join(os.path.dirname(REP), f"vulds_dataset_{arm}.json")
        marker = os.path.join(OUT, arm, "_migrated.ok")
        if os.path.exists(marker):
            print(f"[skip] {arm} 已完成", flush=True)
            continue
        if i <= 5:
            keys = removed_keys(os.path.join(DR, "vulds"),
                                os.path.join(DR, arm), use_meta=True)
        else:
            keys = removed_keys(os.path.join(DD8, "vulds"),
                                os.path.join(DABL, arm), use_meta=False)
            keys, n_enr = enrich_with_old_json(keys, old)
            print(f"[{arm}] hash-only key 补全 cve: {n_enr}/{len(keys)}", flush=True)
        new, dropped, unmatched = filter_dataset(rep, keys)
        json.dump(new, open(out_json, "w", encoding="utf-8"),
                  ensure_ascii=False)
        after = {sp: len(v) for sp, v in new["splits"].items()}
        print(f"[{arm}] keys={len(keys)} dropped={dropped} "
              f"pos_after={after} unmatched_keys={len(unmatched)}", flush=True)

        # ---- prepare (负样本开采需要 tree-sitter, 用 py311gpu) ----
        os.makedirs(RAW, exist_ok=True)
        r = subprocess.run([PREP_PY, PREP, "--dataset", out_json,
                            "--variant", arm, "--out_dir", RAW], cwd=BASE)
        if r.returncode != 0:
            raise RuntimeError(f"prepare {arm} rc={r.returncode}")

        # ---- 同一 dedup8 guard (子进程 CLI) ----
        os.makedirs(OUT, exist_ok=True)
        r = subprocess.run([PREP_PY, DEDUP_CLI, arm,
                            "--src_dir", RAW, "--out_dir", OUT], cwd=BASE)
        if r.returncode != 0:
            raise RuntimeError(f"ablation_dedup {arm} rc={r.returncode}")
        open(marker, "w", encoding="utf-8").write("ok\n")

    # ---- 汇总: 新臂(guard 后) vs 旧臂(pre-guard) 规模对照 ----
    print("\n===== 对照 =====", flush=True)
    for arm in ARMS:
        row = [arm]
        for tag, d in (("new", OUT), ("old", DR if arm != "ablation_a1_6"
                                     else DABL)):
            for sp in ("train", "valid"):
                p = os.path.join(d, arm, f"{sp}.jsonl")
                if os.path.exists(p):
                    recs = load(p)
                    row.append(f"{tag}.{sp}={len(recs)}(pos="
                               f"{sum(r['label'] for r in recs)})")
        print("  ".join(row), flush=True)
    print(f"[all done] {(time.time()-t0)/60:.1f}min", flush=True)


if __name__ == "__main__":
    main()
