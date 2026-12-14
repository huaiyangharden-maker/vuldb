# -*- coding: utf-8 -*-
"""分年运行 pipeline: 每年独立输出到 output/{year}/vulds_dataset.json.

用法:
    D:\\python\\python.exe run_by_year.py            # 跑 2019-2025
    D:\\python\\python.exe run_by_year.py 2023 2024  # 只跑指定年份
"""
import json, os, sys, copy, logging, argparse
sys.path.insert(0, r"d:\my_datavul")
sys.stdout.reconfigure(encoding="utf-8")

from vulds.config import load_config
from vulds.pipeline import run_pipeline, _wait_if_peak


def run_one_year(cfg, year, log_path):
    """跑单一年份, 输出到 output/{year}/."""
    ycfg = copy.deepcopy(cfg)
    ycfg["nvd_years"] = [str(year)]
    out_dir = os.path.join(cfg.get("output_dir", "d:/my_datavul/output"), str(year))
    os.makedirs(out_dir, exist_ok=True)
    ycfg["output_dir"] = out_dir

    # 日志按年份分文件
    log_file = os.path.join(out_dir, "pipeline.log")
    fh = logging.FileHandler(log_file, encoding="utf-8")
    fh.setLevel(logging.INFO)
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    root = logging.getLogger("vulds")
    root.addHandler(fh)

    # 每年开始前检查时段: 高峰则等到空闲再开始
    _wait_if_peak(root, f"before year {year}")

    print(f"\n{'='*60}\n=== 开始处理 {year} 年 (输出: {out_dir}) ===\n{'='*60}", flush=True)
    try:
        run_pipeline(ycfg)
        print(f"=== {year} 年完成 ===", flush=True)
    except Exception as e:
        print(f"!!! {year} 年出错: {e}", flush=True)
    finally:
        root.removeHandler(fh)
        fh.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("years", nargs="*", type=int,
                    default=list(range(2019, 2026)),
                    help="要跑的年份(默认 2019-2025)")
    args = ap.parse_args()

    cfg = load_config(None)
    for y in args.years:
        run_one_year(cfg, y, None)

    print(f"\n全部完成: {args.years}", flush=True)


if __name__ == "__main__":
    main()
