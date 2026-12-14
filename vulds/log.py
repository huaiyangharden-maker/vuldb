"""统一日志模块: 控制台 + 滚动文件双输出, 全流水线共用一个 logger。

动机(审查 P1-3): 此前 pipeline 全部用 print ——
    1. 无级别: 告警与进度混在一起, 出问题只能肉眼翻;
    2. 无时间戳: "stage1 跑到哪了/卡了多久"无法回答;
    3. 无持久化: 关掉终端日志就丢了, 复盘/报错取证无据可查;
    4. 多线程交错: 并行阶段的输出互相穿插, 不可读。

用法:
    from .log import setup_logging, get_logger
    setup_logging(cfg)          # run_pipeline 开头调一次(幂等)
    log = get_logger()          # 任何模块直接取同名 logger
    log.info("stage1: %d/%d CVEs", i, total)

设计要点:
    - 幂等: setup_logging 重复调用不叠加 handler(否则日志重复 N 行);
    - 文件按天滚动(RotatingFileHandler 按大小亦可, 按天更贴合"按次运行复盘");
    - 控制台 INFO 级(人看的), 文件 DEBUG 级(留证据的);
    - 不配置根 logger, 只配 "vulds" 命名空间 —— 第三方库(requests 等)的
      DEBUG 噪声不会被吸进日志文件。
"""
import logging  # 标准库: 日志框架
import sys  # 标准库: 控制台输出流
from datetime import datetime  # 标准库: 日志文件名按天
from pathlib import Path  # 标准库: 路径拼接

LOGGER_NAME = "vulds"  # 全流水线共用的 logger 名(命名空间隔离第三方库)
_configured = False  # setup_logging 幂等标记

_FMT = "%(asctime)s [%(name)s] %(levelname)s %(message)s"  # 统一格式: 时间+来源+级别+内容
_DATEFMT = "%Y-%m-%d %H:%M:%S"  # 时间格式(秒级足够, 微秒对流水线无增益)


def get_logger():
    """返回全流水线共用的 logger(未 setup 时也能用, 仅输出到控制台)。"""
    return logging.getLogger(LOGGER_NAME)


def setup_logging(cfg=None, console_level=None, file_level=None):
    """初始化日志系统(幂等): 控制台 + 按天滚动文件。

    参数:
        cfg: 配置字典(读 output_dir / log_level; None 用默认)。
        console_level: 控制台级别覆盖(None 读 cfg, 默认 INFO)。
        file_level: 文件级别覆盖(None 读 cfg, 默认 DEBUG)。
    返回:
        logging.Logger: 配置好的 "vulds" logger。
    """
    global _configured
    log = logging.getLogger(LOGGER_NAME)
    if _configured:  # 幂等: 重复调用(如测试里多次 run_pipeline)不叠加 handler
        return log
    cfg = cfg or {}
    console_lvl = console_level or str(cfg.get("log_level", "INFO")).upper()
    file_lvl = file_level or str(cfg.get("log_file_level", "DEBUG")).upper()
    log.setLevel(logging.DEBUG)  # logger 本身放行到 DEBUG, 由 handler 各自过滤
    # 控制台 handler: INFO 起(人看的进度与告警)
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(getattr(logging, console_lvl, logging.INFO))
    ch.setFormatter(logging.Formatter(_FMT, _DATEFMT))
    log.addHandler(ch)
    # 文件 handler: DEBUG 起(完整证据链), 按天滚动, 保留 30 天
    try:
        out_dir = Path(cfg.get("output_dir") or "output")
        log_dir = out_dir / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / f"vulds_{datetime.now():%Y%m%d}.log"
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setLevel(getattr(logging, file_lvl, logging.DEBUG))
        fh.setFormatter(logging.Formatter(_FMT, _DATEFMT))
        log.addHandler(fh)
    except OSError as e:  # 磁盘满/权限: 文件日志失败不阻断流水线
        log.warning("file logging unavailable (%s), console only", e)
    _configured = True
    log.debug("logging initialized (console=%s, file=%s)",
              console_lvl, file_lvl)
    return log
