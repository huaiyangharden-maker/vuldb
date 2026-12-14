# -*- coding: utf-8 -*-
"""创新点(锚点弱标签)评估: 捕获量 / 完整性 / 正确率.

口径说明(无人工行级金标准, 采用双参照):
  参照A 补丁diff行: removed=漏洞代码(强证据), added=修复检查;
  参照B LLM RCA 行定位(rca_file_lines): 独立模型证据, 与弱标签互不为金标准,
        交集率视为 precision 的代理下界, 差集双向解读(弱标签补RCA漏 / 弱标签误报)。
"""
import json, sys, collections
sys.stdout.reconfigure(encoding="utf-8")

DS = r"d:\my_datavul\output\vulds_dataset.json"
with open(DS, "r", encoding="utf-8") as f:
    ds = json.load(f)

all_s = [x for arr in ds["splits"].values() for x in arr]
N = len(all_s)
print(f"样本总数 N={N}  generated_at={ds.get('meta',{}).get('generated_at')}")

ps = ds.get("pipeline_stats", {})
print(f"n_llm_errors={ps.get('n_llm_errors')}  n_samples={ps.get('n_samples')}")

# ---------- 1. 捕获量 ----------
print("\n===== 1. 捕获量 =====")
prov = collections.Counter(x.get("label_provenance") or "none" for x in all_s)
print("provenance:", dict(prov))
n_wl = sum(1 for x in all_s if x.get("weak_labels"))
n_wl_lines = sum(1 for x in all_s if (x.get("weak_labels") or {}).get("weak_label_lines"))
print(f"weak_labels 非空: {n_wl} ({n_wl/N*100:.1f}%)")
print(f"weak_label_lines 非空(行级标签): {n_wl_lines} ({n_wl_lines/N*100:.1f}%)")
ws = ds.get("weak_signal_stats", {})
print(f"weak_signal(纯新增锚点补丁): {ws.get('n_weak_signal')} (ratio={ws.get('weak_ratio')})")
print(f"  其中弱信号样本被锚点法打标 n_weak_labeled={ws.get('n_weak_labeled')} "
      f"(coverage={ws.get('weak_label_coverage')})")
print(f"  跨文件传播 n_propagated={ws.get('n_propagated')} (ratio={ws.get('propagated_ratio')})")
dq = ds.get("data_quality", {})
print(f"行级标签总覆盖 line_label_coverage={dq.get('line_label_coverage')}")

# ---------- 坐标系探查: 取一个 anchor 样本看字段 ----------
ex = next((x for x in all_s if (x.get("weak_labels") or {}).get("weak_label_lines")
           and x.get("llm", {}).get("root_cause", {}).get("rca_file_lines")), None)
if ex:
    wl = ex["weak_labels"]; rc = ex["llm"]["root_cause"]
    print("\n--- 坐标系统一性检查(样本", ex.get("cve_id"), ex.get("func_name") or ex.get("function"), ")")
    print("weak_label_lines:", wl.get("weak_label_lines")[:10])
    print("rca_file_lines:", rc.get("rca_file_lines")[:10])
    print("line_overlap_with_weak:", rc.get("line_overlap_with_weak"))
    print("vulnerable_lines:", str(ex.get("vulnerable_lines"))[:120])
    print("removed_lines:", str(ex.get("removed_lines"))[:120])
    print("context_lines:", str(ex.get("context_lines"))[:120])
    print("weak_labels keys:", list(wl.keys()))

# ---------- 2&3. 行级: 弱标签行 vs diff 行 / RCA 行 ----------
print("\n===== 2. 行级位置分布(弱标签行落在 diff 哪一区) =====")

def to_lineset(v):
    """vulnerable_lines/removed_lines/context_lines 可能是 list[int] 或 list[dict]."""
    out = set()
    if not v:
        return out
    for e in v:
        if isinstance(e, (int, float)):
            out.add(int(e))
        elif isinstance(e, dict):
            for k in ("line", "line_no", "lineno", "old_line", "new_line", "num"):
                if k in e and isinstance(e[k], (int, float)):
                    out.add(int(e[k])); break
        elif isinstance(e, str) and e.isdigit():
            out.add(int(e))
    return out

# 汇总: 弱标签行角色 × 所在 diff 区
role_zone = collections.Counter()       # (role, zone)
zone_tot = collections.Counter()
# RCA 参照
n_rca_has_lines = 0
n_weak_and_rca = 0      # 两者都有行
inter_total = 0         # 交集行总数
weak_total = 0          # 弱标签行总数(仅在有RCA行的样本内)
rca_total = 0
weak_only_lines = 0     # 弱标签有但RCA没有
rca_only_lines = 0
jaccards = []
# 完整性: RCA 有行的样本里, 弱标签完全没行的(RCA 有定位而弱标签漏)
n_rca_but_no_weak = 0
# 弱信号样本中无任何行标签的漏标
n_weaksig_no_lines = 0
weaksig_total = 0

for x in all_s:
    wl = x.get("weak_labels") or {}
    wlines = set(wl.get("weak_label_lines") or [])
    removed = to_lineset(x.get("removed_lines")) | to_lineset(x.get("vulnerable_lines"))
    context = to_lineset(x.get("context_lines"))
    # 角色明细
    roles = collections.defaultdict(set)
    for d in (wl.get("label_detail") or []):
        if isinstance(d, dict) and d.get("line"):
            roles[d.get("role", "?")].add(int(d["line"]))
    if not roles and wlines:
        roles["weak"] = wlines
    for role, lns in roles.items():
        for ln in lns:
            if ln in removed:
                z = "removed(diff漏洞行)"
            elif ln in context:
                z = "context(hunk邻接)"
            else:
                z = "outside(函数内远离diff)"
            role_zone[(role, z)] += 1
            zone_tot[z] += 1
    # RCA 参照
    rc = (x.get("llm") or {}).get("root_cause") or {}
    rlines = set(rc.get("rca_file_lines") or [])
    if rlines:
        n_rca_has_lines += 1
        if wlines:
            n_weak_and_rca += 1
            inter = wlines & rlines
            inter_total += len(inter)
            weak_total += len(wlines)
            rca_total += len(rlines)
            weak_only_lines += len(wlines - rlines)
            rca_only_lines += len(rlines - wlines)
            j = len(inter) / len(wlines | rlines) if (wlines | rlines) else 0
            jaccards.append(j)
        else:
            n_rca_but_no_weak += 1
    if x.get("weak_signal"):
        weaksig_total += 1
        if not wlines:
            n_weaksig_no_lines += 1

print("弱标签行 × diff 区 (role, zone):")
for (r, z), n in sorted(role_zone.items(), key=lambda kv: -kv[1])[:12]:
    print(f"  {r:12s} {z:22s} {n}")
print("按区汇总:", dict(zone_tot))
in_diff = zone_tot.get("removed(diff漏洞行)", 0)
in_ctx = zone_tot.get("context(hunk邻接)", 0)
outside = zone_tot.get("outside(函数内远离diff)", 0)
tot_lines = sum(zone_tot.values())
print(f"  → diff 漏洞行内: {in_diff} ({in_diff/tot_lines*100:.1f}%); "
      f"hunk 邻接: {in_ctx} ({in_ctx/tot_lines*100:.1f}%); "
      f"远离 diff 的传播路径: {outside} ({outside/tot_lines*100:.1f}%)")
print(f"  → 不在 diff 行内合计: {in_ctx+outside} ({(in_ctx+outside)/tot_lines*100:.1f}%)")

print("\n===== 3. 正确率/完整性(以 LLM RCA 行定位为独立参照) =====")
print(f"RCA 有行定位样本: {n_rca_has_lines}")
print(f"  其中弱标签也有行: {n_weak_and_rca} ({n_weak_and_rca/max(n_rca_has_lines,1)*100:.1f}%)")
print(f"  RCA 有行但弱标签完全无行(弱标签漏): {n_rca_but_no_weak}")
if n_weak_and_rca:
    prec = inter_total / weak_total if weak_total else 0
    rec = inter_total / rca_total if rca_total else 0
    print(f"  行级 precision(弱标签行∩RCA/弱标签行) = {prec:.3f}")
    print(f"  行级 recall(弱标签行∩RCA/RCA行)     = {rec:.3f}")
    print(f"  弱标签独有行(RCA未标): {weak_only_lines}; RCA独有行(弱标签未标): {rca_only_lines}")
    print(f"  Jaccard 均值 = {sum(jaccards)/len(jaccards):.3f} (data_quality 报告值 {dq.get('llm',{}).get('rca_weak_jaccard_mean')})")
print(f"\n弱信号样本(weak_signal=True)总数 {weaksig_total}, 其中完全无行级弱标签: {n_weaksig_no_lines} "
      f"({n_weaksig_no_lines/max(weaksig_total,1)*100:.1f}% 漏标)")

# ---------- 4. provenance × 弱标签行存在性 ----------
print("\n===== 4. 各 provenance 的行标签覆盖 =====")
for p in ("strong", "anchor", "propagated", "none"):
    grp = [x for x in all_s if (x.get("label_provenance") or "none") == p]
    has = sum(1 for x in grp if (x.get("weak_labels") or {}).get("weak_label_lines"))
    rca = sum(1 for x in grp if ((x.get("llm") or {}).get("root_cause") or {}).get("rca_file_lines"))
    print(f"  {p:11s} n={len(grp):5d}  行级弱标签 {has:5d} ({has/max(len(grp),1)*100:.1f}%)  RCA行定位 {rca:5d}")
