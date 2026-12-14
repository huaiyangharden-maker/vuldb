# -*- coding: utf-8 -*-
"""等待 opencode 配额恢复 + 仅在空闲时段启动分年 pipeline.

空闲时段(北京时间, 与 deepseek 峰谷定价一致):
  - 周一至周五: 12:00-14:00, 18:00-次日 9:00
  - 周末: 全天
高峰时段:
  - 周一至周五 9:00-12:00, 14:00-18:00

逻辑: 每 5 分钟探测配额; 恢复后若当前是空闲时段则立即启动,
否则等到下一个空闲时段再启动. pipeline 启动后连续跑完(缓存保证不浪费).
"""
import requests, subprocess, sys, time, datetime
sys.stdout.reconfigure(encoding="utf-8")

KEY = "sk-OBCehFc5pofhoLnysFXK2poyj19v00SHmer91eS9CHGLV6YfP1iF6RJ03a3EcX5i"
BASE = "https://opencode.ai/zen/go/v1/chat/completions"
PYTHON = r"D:\python\python.exe"
SCRIPT = r"d:\my_datavul\run_by_year.py"
LOG = r"d:\my_datavul\output\run_by_year_master.log"
YEARS = ["2019", "2020", "2021", "2022", "2023", "2024", "2025"]


def is_quota_ok():
    try:
        r = requests.post(BASE, headers={"Authorization": f"Bearer {KEY}"},
                          json={"model": "deepseek-v4-flash", "max_tokens": 8,
                                "messages": [{"role": "user", "content": "hi"}]},
                          timeout=30)
        if r.status_code == 200:
            return True, "OK"
        err = r.json().get("error", {})
        return False, f"HTTP{r.status_code} {err.get('type')}: {(err.get('message') or '')[:80]}"
    except Exception as e:
        return False, f"ERR {e}"


def is_offpeak(now=None):
    """判断当前北京时间是否空闲时段."""
    now = now or datetime.datetime.now()
    weekday = now.weekday()  # 0=周一, 6=周日
    hour = now.hour
    if weekday >= 5:  # 周六周日全天空闲
        return True, "周末全天空闲"
    # 工作日
    if hour < 9 or hour >= 18:
        return True, "夜间空闲(18:00-次日9:00)"
    if 12 <= hour < 14:
        return True, "午间空闲(12:00-14:00)"
    return False, f"高峰时段({hour}:00)"


def next_offpeak_time(now=None):
    """计算下一个空闲时段开始时间."""
    now = now or datetime.datetime.now()
    weekday = now.weekday()
    hour = now.hour
    if weekday >= 5:
        return now  # 已在空闲
    if hour < 9:
        return now  # 已在空闲
    if 9 <= hour < 12:
        # 等到 12:00
        nxt = now.replace(hour=12, minute=0, second=0, microsecond=0)
        return nxt
    if 12 <= hour < 14:
        return now  # 已在空闲
    if 14 <= hour < 18:
        nxt = now.replace(hour=18, minute=0, second=0, microsecond=0)
        return nxt
    # hour >= 18
    return now  # 已在空闲


def start_pipeline():
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] 启动分年 pipeline (2019-2025)...",
          flush=True)
    with open(LOG, "w", encoding="utf-8") as f:
        proc = subprocess.Popen(
            [PYTHON, "-u", SCRIPT] + YEARS,
            stdout=f, stderr=subprocess.STDOUT,
            cwd=r"d:\my_datavul")
    print(f"已启动 PID={proc.pid}, 日志: {LOG}", flush=True)
    return proc


def main():
    print("等待 opencode 配额恢复 + 仅空闲时段启动...", flush=True)
    checks = 0
    quota_ok = False
    while True:
        checks += 1
        now = datetime.datetime.now()
        off, off_reason = is_offpeak(now)

        if not quota_ok:
            ok, msg = is_quota_ok()
            print(f"[{now:%Y-%m-%d %H:%M:%S}] 探测 #{checks}: {msg}", flush=True)
            if ok:
                quota_ok = True
                print(f"[{now:%Y-%m-%d %H:%M:%S}] 配额已恢复!", flush=True)
            else:
                time.sleep(300)
                continue

        # 配额已恢复, 检查时段
        if off:
            print(f"[{now:%Y-%m-%d %H:%M:%S}] 当前空闲({off_reason}), 启动!", flush=True)
            start_pipeline()
            break
        else:
            nxt = next_offpeak_time(now)
            wait_sec = int((nxt - now).total_seconds())
            print(f"[{now:%Y-%m-%d %H:%M:%S}] {off_reason}, 等到 {nxt:%Y-%m-%d %H:%M} "
                  f"({wait_sec//3600}h{(wait_sec%3600)//60}m) 再启动", flush=True)
            # 睡到下一个空闲时段(最多睡 300 秒再检查, 防止漂移)
            time.sleep(min(wait_sec, 300))


if __name__ == "__main__":
    main()
