"""时间校验模块: 核对 commit 提交时间与 CVE 公布时间, 差距过大视为映射错误丢弃。

对应需求 1.3 + PrimeVul "time travel" 防护思想:
- 正常顺序: commit 提交时间 <= CVE 公布时间(漏洞先被修复后, CVE 才公布)。
- 时间旅行(Time Travel): commit 时间晚于 CVE 公布时间 → 若放入训练集,
  模型等于"事后诸葛亮", 是数据泄漏的一种(PrimeVul 用 chronological split 缓解)。
- 映射错误: |gap| 过大(无论正负) → 很可能 patch 映射到错误的 CVE → 丢弃。

返回:
    {admissible, gap_days, time_travel, reason}
"""
from datetime import datetime, timezone  # 标准库: 时间解析


def _parse_iso(ts):
    """把 ISO8601 字符串解析为 aware datetime(带时区)。

    NVD 形如 '2023-01-04T12:15:08.613'; GitHub 形如 '2023-01-04T14:31:49Z'。
    参数:
        ts: ISO 时间字符串。
    返回:
        datetime 或 None(解析失败)。
    """
    if not ts:  # 空值
        return None
    s = ts.strip()  # 去首尾空白
    # 兼容 'Z' 后缀: 替换为 +00:00 以便 fromisoformat 解析
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)  # 解析
    except ValueError:
        return None  # 解析失败
    if dt.tzinfo is None:  # 无时区则按 UTC 处理
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def check_time(commit_date_str, cve_published_str, cfg):
    """校验 commit 时间与 CVE 公布时间。

    参数:
        commit_date_str: commit 提交时间(meta["date"])。
        cve_published_str: CVE 公布时间(rec["published"])。
        cfg: 配置字典(block_time_travel: 是否拦截时间旅行样本)。
    返回:
        dict: {admissible, gap_days, time_travel, reason}
        admissible: True 保留; False 丢弃。
        gap_days: published - commit 的天数(正=commit 早于公布)。
        time_travel: bool, commit 晚于公布(时间旅行)。
        reason: 拒绝原因字符串(无则空)。
    """
    commit_dt = _parse_iso(commit_date_str)  # 解析 commit 时间
    pub_dt = _parse_iso(cve_published_str)  # 解析公布时间
    if commit_dt is None or pub_dt is None:  # 任一解析失败 → 无法校验, 保守丢弃
        return {"admissible": False, "gap_days": None, "time_travel": False,
                "reason": "unparseable_time"}
    delta = pub_dt - commit_dt  # published - commit
    gap_days = delta.total_seconds() / 86400.0  # 转成天数(可正可负)
    time_travel = gap_days < 0  # commit 晚于公布 → 时间旅行
    max_gap = cfg.get("commit_cve_max_gap_days", 365)  # 对称阈值
    if abs(gap_days) > max_gap:  # 差距过大(任一方向) → 映射可疑, 丢弃
        return {"admissible": False, "gap_days": round(gap_days, 2),
                "time_travel": time_travel,
                "reason": "gap_too_large"}
    # 时间旅行拦截: commit 晚于 CVE 公布的映射高度可疑(NVD 补录/映射错误),
    # 且即便为真也会破坏时间序切分的防泄露假设 → 默认直接丢弃(可配置关闭)
    if time_travel and cfg.get("block_time_travel", True):
        return {"admissible": False, "gap_days": round(gap_days, 2),
                "time_travel": True,
                "reason": "time_travel_blocked"}
    # 未开启拦截时仅标记(保留旧行为, 供切分阶段参考)
    return {"admissible": True, "gap_days": round(gap_days, 2),
            "time_travel": time_travel, "reason": ""}
