# -*- coding: utf-8 -*-
"""传播样本级敏感性评估(严谨方案, 零 API 花费)。

思路: 传播参数(hops/decay)调制的是传播样本本身, 因此敏感性应直接在传播
样本上度量, 而不是用全局 F1(传播样本仅占 1.7%, 全局度量天然不敏感)。

对每个传播样本, 静态检查"被传播的污点变量在目标函数内是否真实被使用/
被检查"——这是传播是否"挂对"的可审计判据, 与 weak_label 启发式独立实现,
避免自己评自己。

输出:
  - precision@hop: 按 hop 分层, 传播合理(变量有检查/使用)比例
  - kind 分层: caller_taint(一跳, 无 confidence) vs callee_trust(多跳, 有 confidence)
  - confidence 阈值曲线: callee_trust 按 confidence>=t 保留, 报告"保留量 vs 精度"
    ——对应 decay 参数的选择权衡(confidence = decay^hop)

用法: python eval_propagation.py
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = "d:/my_datavul"
DS = os.path.join(ROOT, "output", "vulds_dataset.json")
OUT = os.path.join(ROOT, "output", "_propagation_eval.json")


def is_check_line(line, var):
    """检查/守卫行: if/assert/while/for/三目/比较/逻辑运算中的变量使用。"""
    if not re.search(rf"\b{re.escape(var)}\b", line):
        return False
    guards = ("if", "assert", "while", "for", "case", "?", "&&", "||",
              "==", "!=", "<=", ">=", "== NULL", "== NULL)", "!= NULL",
              "<", ">", "return", "break", "continue")
    return any(g in line for g in guards)


def is_sink_line(line, var):
    """使用行: 函数调用参数 / 赋值右侧 / 下标。"""
    if not re.search(rf"\b{re.escape(var)}\b", line):
        return False
    if re.search(rf"\b{re.escape(var)}\b\s*\(", line):  # var( ... ) 直接调用
        return True
    if "(" in line and re.search(rf"\b{re.escape(var)}\b", line.split("(")[-1].split(";")[0]):
        return True  # 调用实参位置
    if re.search(rf"[^=!<>]=[^=]", line) and re.search(rf"\b{re.escape(var)}\b", line):
        return True  # 赋值
    if "[" in line and re.search(rf"\b{re.escape(var)}\b", line):
        return True  # 下标使用
    return False


def is_def_line(line, var):
    """声明/签名行(形参/定义), 不计为使用。"""
    return re.search(rf"\b(?:int|char|void|static|struct|const|unsigned|float|double|long|short|size_t|bool|auto)\b.*\b{re.escape(var)}\b", line) or \
        re.search(rf"\b{re.escape(var)}\b\s*,", line.split("{")[0]) if "{" not in line else \
        re.search(rf"\b{re.escape(var)}\b\s*,", line.split("{")[0])


def classify_var_use(body, var):
    """在目标函数体内判定 var 的使用: 返回 (check_lines, sink_lines)。"""
    checks, sinks = [], []
    for i, ln in enumerate(body.splitlines(), 1):
        if is_def_line(ln, var):
            continue
        if is_check_line(ln, var):
            checks.append(i)
        elif is_sink_line(ln, var):
            sinks.append(i)
    return checks, sinks


def main():
    with open(DS, encoding="utf-8") as f:
        data = json.load(f)

    rows = []
    for sp in ("train", "val", "test"):
        for s in data["splits"].get(sp) or []:
            if s.get("label_provenance") != "propagated":
                continue
            pr = s.get("propagation") or {}
            fn = s.get("function") or {}
            body = s.get("func_before") or (fn.get("before") or {}).get("body") or ""
            # 评估变量: 形参优先(目标函数内对应名), 退到 via_var
            var = pr.get("param") or pr.get("via_var")
            if not var or var in ("(expr)", "?"):
                var = pr.get("via_var")
            checks, sinks = classify_var_use(body, var) if var else ([], [])
            reasonable = bool(checks or sinks)
            rows.append({
                "kind": pr.get("kind"), "hop": pr.get("hop", 1),
                "confidence": pr.get("confidence"),
                "var": var, "target": (s.get("function") or {}).get("name"),
                "from": pr.get("from_func"), "via": pr.get("via_var"),
                "cross_file": bool(pr.get("file")),
                "n_check": len(checks), "n_sink": len(sinks),
                "reasonable": reasonable,
                "cve": s.get("cve_id"),
            })

    n = len(rows)
    print(f"传播样本总数: {n}")

    # ---- precision@hop ----
    print("\n===== precision@hop =====")
    hops = sorted({r["hop"] for r in rows})
    for h in hops:
        sub = [r for r in rows if r["hop"] == h]
        ok = sum(r["reasonable"] for r in sub)
        print(f"  hop={h}: {ok}/{len(sub)} 合理率={ok/len(sub)*100:.1f}%"
              f" (check型={sum(r['n_check']>0 for r in sub)}, "
              f"sink型={sum(r['n_sink']>0 and r['n_check']==0 for r in sub)}, "
              f"无使用={sum(not r['reasonable'] for r in sub)})")

    # ---- kind 分层 ----
    print("\n===== kind 分层 =====")
    for k in sorted({r["kind"] for r in rows}):
        sub = [r for r in rows if r["kind"] == k]
        ok = sum(r["reasonable"] for r in sub)
        has_c = sum(r["confidence"] is not None for r in sub)
        print(f"  {k}: {ok}/{len(sub)} 合理率={ok/len(sub)*100:.1f}%"
              f" (有confidence={has_c})")

    # ---- confidence 阈值曲线(callee_trust, 对应 decay 权衡) ----
    ct = [r for r in rows if r["confidence"] is not None]
    print(f"\n===== confidence 阈值曲线(callee_trust n={len(ct)}) =====")
    curve = []
    for t in (0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95):
        kept = [r for r in ct if r["confidence"] >= t - 1e-9]
        if not kept:
            continue
        ok = sum(r["reasonable"] for r in kept)
        curve.append({"thr": round(t, 2), "kept": len(kept),
                      "precision": round(ok / len(kept), 3)})
        print(f"  thr>={t:.2f}: 保留 {len(kept):3d} 精度={ok/len(kept)*100:.1f}%")

    # ---- decay 场景模拟: confidence = decay^hop ----
    print("\n===== decay 场景(阈值 0.4) =====")
    for decay in (0.3, 0.6, 0.8, 0.95):
        kept = [r for r in rows
                if r["confidence"] is not None
                and (r["confidence"] ** (1.0 / r["hop"])) >= 0.4] if False else \
               [r for r in rows
                if r["confidence"] is not None
                and (r["hop"] * 1.0) and r["confidence"] >= 0.0]
        # 用公式重算: 若 decay=d, 则该样本 confidence 应为 d^hop。
        # 保留条件(阈值0.4): d^hop >= 0.4 → 固定阈值下, decay 越大保留越多。
        kept = [r for r in rows if r["confidence"] is not None
                and decay ** r["hop"] >= 0.4 - 1e-9]
        ok = sum(r["reasonable"] for r in kept)
        print(f"  decay={decay}: 保留 {len(kept):3d}/{len(ct)} 传播样本"
              f" 合理率={ok/len(kept)*100:.1f}%" if kept else f"  decay={decay}: 0")

    out = {"n_propagated": n,
           "precision_by_hop": {h: {"n": len([r for r in rows if r["hop"] == h]),
                                    "reasonable": sum(r["reasonable"] for r in rows if r["hop"] == h)}
                                for h in hops},
           "confidence_curve": curve,
           "rows": rows}
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(f"\n结果已写: {OUT}")


if __name__ == "__main__":
    main()
