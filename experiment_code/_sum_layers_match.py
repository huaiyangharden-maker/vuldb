# -*- coding: utf-8 -*-
"""汇总 A（证据层级累积）与 B（规模/语言匹配迁移）结果, 并计算 MCC/BACC。

MCC/BACC 由结果文件中的 precision/recall 与测试集正样本数反解混淆矩阵得到,
无需重新推理。A 统一用 vulds test (n=9307, pos=4268); B 同时报 vulds test、
vulds_ccpp test (n=1934, pos=809) 与各源自身 test。
"""
import json
import os

BASE = r"d:\my_datavul\baseline"
REP_DATA = os.path.join(BASE, "data_rep")
LAY_DATA = os.path.join(BASE, "data_rep_layers")
RES_ABL = os.path.join(BASE, "results_ablation")
RES_MATCH = os.path.join(BASE, "results_match")
CELLS = os.path.join(BASE, "results_rep", "_cells")
RD_OLD = os.path.join(BASE, "results_dedup")

MODELS = ["codeberta", "graphcodebert"]
# 四层口径: anchor 层吸收 6,788 条一次判定样本，故 S+A 用原 layer_sar 构建，
# S+A+P 用原 layer_sarp 构建（数据文件与结果文件沿用旧名，语义已对齐）
LAY_ARMS = [("S", "layer_s"), ("S+A", "layer_sar"),
            ("S+A+P", "layer_sarp"), ("Full", None)]

# 训练集库级正样本数与逐层独立核验确认率(均来自本文已有审计产物)
LAYER_STATS = {
    "strong": (9118, 0.899),      # 静态参照一致率 (n=356)
    "anchor": (5299, 0.901),      # 614 条 mixed-patch (0.957) + 4,685 条一次判定 (0.894) 的加权
    "propagated": (271, 0.3125),  # 盲化独立核验 strict (120/384)
    "unresolved": (398, 0.000),   # 仍无法判定 (0/582 确认)
}


def load(p):
    return json.load(open(p, encoding="utf-8"))


def counts(path):
    n = pos = 0
    with open(path, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if ln:
                n += 1
                pos += json.loads(ln)["label"]
    return n, pos


def confusion(precision, recall, n, pos):
    tp = recall * pos
    fp = tp * (1 - precision) / precision if precision > 0 else 0.0
    fn = pos - tp
    tn = (n - pos) - fp
    return tp, tn, max(fp, 0.0), max(fn, 0.0)


def mcc_bacc(precision, recall, n, pos):
    tp, tn, fp, fn = confusion(precision, recall, n, pos)
    den = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
    mcc = (tp * tn - fp * fn) / den if den > 0 else 0.0
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    tnr = tn / (tn + fp) if (tn + fp) else 0.0
    return mcc, (tpr + tnr) / 2


def quality(arm):
    if arm is None:
        layers = ["strong", "anchor", "propagated", "unresolved"]
    else:
        layers = arm.replace("layer_", "").split("_")
        layers = {"s": ["strong"], "sar": ["strong", "anchor"],
                  "sarp": ["strong", "anchor", "propagated"]}[layers[0]]
    tot = sum(LAYER_STATS[l][0] for l in layers)
    q = sum(LAYER_STATS[l][0] * LAYER_STATS[l][1] for l in layers) / tot
    return q, tot


def prf_cell(d):
    return d["precision"], d["recall"], d["f1"], d["auc"], d["n"]


def section_a():
    print("=" * 96)
    print("A. 证据层级累积: 覆盖率 / 标签确认率 / 性能 (vulds test n=9307 pos=4268)")
    print("=" * 96)
    n_test, pos_test = counts(os.path.join(REP_DATA, "vulds", "test.jsonl"))
    print(f"{'arm':<10} {'n_train':>8} {'pos%':>6} {'qual':>6} | "
          f"{'CB AUC':>8} {'CB F1@.5':>9} {'CB MCC':>7} {'CB BACC':>8} | "
          f"{'GCB AUC':>8} {'GCB F1@.5':>9} {'GCB MCC':>7} {'GCB BACC':>8}")
    rows = {}
    for label, arm in LAY_ARMS:
        if arm is None:
            data = os.path.join(REP_DATA, "vulds")
        else:
            data = os.path.join(LAY_DATA, arm)
        n_tr, pos_tr = counts(os.path.join(data, "train.jsonl"))
        q, libpos = quality(arm)
        vals = {}
        for m in MODELS:
            tag = f"{m}_lay_{arm}" if arm else f"{m}_layFull"
            p = os.path.join(RES_ABL if arm else RES_MATCH, f"func_level_{tag}.json")
            if arm is None:
                p = os.path.join(RES_MATCH, f"func_level_{m}_match_vulds.json")
            if not os.path.exists(p):
                vals[m] = None
                continue
            d = load(p)
            t = d["test"]["vulds"]
            mcc, bacc = mcc_bacc(t["precision"], t["recall"], n_test, pos_test)
            vals[m] = (t["auc"], t["f1_at_0p5"], mcc, bacc, d["n_train"])
        cb, gcb = vals.get("codeberta"), vals.get("graphcodebert")
        def fmt(v):
            return "   --   " if v is None else (f"{v[0]:8.4f} {v[1]:9.4f} "
                                                f"{v[2]:7.3f} {v[3]:8.3f}")
        print(f"{label:<10} {n_tr:>8} {pos_tr/n_tr*100:5.1f}% {q:6.3f} | "
              f"{fmt(cb)} | {fmt(gcb)}")
        rows[label] = {"n_train": n_tr, "pos": pos_tr, "quality": q,
                       "cb": cb, "gcb": gcb}
    return rows


def section_b():
    print("\n" + "=" * 96)
    print("B. 规模/语言匹配迁移 (10k = 同 10,000 行, 7ep 匹配 ~1,984 优化步)")
    print("=" * 96)
    n_v, pos_v = counts(os.path.join(REP_DATA, "vulds", "test.jsonl"))
    n_c, pos_c = counts(os.path.join(REP_DATA, "vulds_ccpp", "test.jsonl"))
    print(f"{'source':<22} {'model':<13} {'n_train':>8} | "
          f"{'VulDS AUC':>9} {'C/C++ AUC':>9} {'own AUC':>8}")

    specs = [
        ("VulDS (native)", "vulds", "vulds"),
        ("VulDS (10k)", "vulds_10k", "vulds"),
        ("VulDS-CCPP (10k)", "vulds_ccpp", "vulds_ccpp"),
        ("Big-Vul (native)", "bigvul", "bigvul"),
        ("Big-Vul (10k)", "bigvul_10k", "bigvul"),
        ("PrimeVul (native)", "primevul", "primevul"),
        ("PrimeVul (10k)", "primevul_10k", "primevul"),
        ("TitanVul (native)", "titanvul", "titanvul"),
        ("TitanVul (10k)", "titanvul_10k", "titanvul"),
    ]
    out = {}
    for name, key, own in specs:
        for m in MODELS:
            native = "(native)" in name
            if key.startswith("vulds"):
                native = False
            if native:
                p = os.path.join(RES_MATCH, f"func_level_{m}_match_{key}.json")
                vals = None
                if os.path.exists(p):
                    d = load(p)
                    vals = (d["n_train"], d["test"]["vulds"]["auc"],
                            d["test"]["vulds_ccpp"]["auc"],
                            d["test"].get(own, {}).get("auc"))
                # 外部源 native: 用已有 2ep ckpt 的重评 cell + 自身 test
                else:
                    cv = load(os.path.join(CELLS, f"{m}_{key}__vulds.json"))
                    cc = load(os.path.join(CELLS, f"{m}_{key}__vulds_ccpp.json"))
                    old = load(os.path.join(RD_OLD, f"func_level_{m}_{key}.json"))
                    own_auc = old["test"].get(own, {}).get("auc")
                    vals = (old["n_train"], cv["auc"], cc["auc"], own_auc)
            else:
                p = os.path.join(RES_MATCH, f"func_level_{m}_match_{key}.json")
                if not os.path.exists(p):
                    vals = None
                else:
                    d = load(p)
                    vals = (d["n_train"], d["test"]["vulds"]["auc"],
                            d["test"]["vulds_ccpp"]["auc"],
                            d["test"].get(own, {}).get("auc"))
            if vals is None:
                print(f"{name:<22} {m:<13} {'--':>8} |   pending")
                out[f"{name}|{m}"] = None
                continue
            n_tr, av, ac, ao = vals
            ao_s = f"{ao:8.4f}" if ao is not None else "    --  "
            print(f"{name:<22} {m:<13} {n_tr:>8} | {av:9.4f} {ac:9.4f} {ao_s}")
            out[f"{name}|{m}"] = vals
    return out


if __name__ == "__main__":
    section_a()
    section_b()
    print("\n[done]")
