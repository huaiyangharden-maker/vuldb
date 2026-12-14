"""LLM 驱动过滤模块(MONO 风格): 语义补丁分类 + 根因分析 + 不可判定过滤 + 自一致性。

对应需求 4: 用 Mono 的 LLM 驱动框架(接千问 Qwen3-32B)模拟专家推理,
系统性根因分析, 识别/过滤"不可判定"补丁, 辅助纠正标签错误。

设计(对齐 MONO arXiv:2506.03651 三组件):
- S1 语义感知补丁分类(四分类): 刻意不喂 CVE 描述(防标签偏置), 自一致性 N 路投票,
  多数票阈值 llm_confidence_threshold(v3: 由 0.9 降至 0.66 — 3 票下 0.9 等价全票制,
  多数票永远过不了; 详见 config.json 注释)。
- S2 ContextAgent(双后端): Joern CPG 过程间查询(可选) + 文本检索降级
  (从 before_raw 提取缺口符号的函数体/出现行), 始终可用。
- S3 根因分析(真实迭代循环): AnalysisAgent 输出 information_gaps 缺口 →
  ContextAgent 补上下文 → 再分析, 循环至判定/无新上下文/达 max_iter 上限;
  仍无判定 -> undecidable -> 丢弃。迭代轮数/补上下文轮数全程记录(论文可报告)。
- 标签纠正: 若 LLM 判为非 Security Fix -> 丢弃(纠正误标)。

降级: 无 API key 时进入 mock 模式(默认放行, 标 llm_mock=True),
保证 pipeline 端到端可跑; 接入 key 后即真实推理。
"""
import hashlib  # 标准库: S3 Joern CPG 缓存键哈希
import json  # 标准库: 解析 LLM JSON 输出
import os  # 标准库: S3 Joern 工作区/临时文件管理
import re  # 标准库: 从文本中抽取 JSON
import subprocess  # 标准库: S3 调用 joern-parse / joern-cli 子进程
import tempfile  # 标准库: S3 写临时源码文件供 joern-parse
import threading  # 标准库: CPG 构建锁(样本级并行时防并发写坏 CPG)
import time  # 标准库: API 限流重试退避
from concurrent.futures import ThreadPoolExecutor  # 标准库: S1 自一致性并行投票

import requests  # 第三方: 调用 OpenAI 兼容接口

from .function_extract import extract_functions  # 文本 ContextAgent: 从 before_raw 提取函数

# MONO 四分类标签
LABEL_SECURITY = "Security Vulnerability Fix"  # 真正安全漏洞修复(保留)
LABEL_TESTING = "Testing & Validation Updates"  # 测试变更(丢弃)
LABEL_SUPPORT = "Supporting & Non-Core Improvements"  # 文档/构建/CI(丢弃)
LABEL_DEFECT = "Defect Remediation & Feature Upgrades"  # 普通 bug/功能(丢弃)
VALID_LABELS = {LABEL_SECURITY, LABEL_TESTING, LABEL_SUPPORT, LABEL_DEFECT}  # 合法标签集


class MonoLLMFilter:
    """MONO 风格 LLM 过滤器。"""

    def __init__(self, cfg):
        """从配置构造过滤器。

        参数:
            cfg: 配置字典(读 dashscope_api_key/base_url/model/阈值等)。
        """        # LLM 后端选择(均为 OpenAI 兼容协议): 智谱 GLM → DeepSeek → DashScope(千问)
        # 按"key 非空"的第一个供应商**配对**选择 base_url。此前 api_key 与
        # base_url 各自独立 or 链, 而 zhipu_base_url 常驻 config(即使 key 已清空),
        # 导致 base_url 永远选中智谱 —— 填 dashscope key 时错配成
        # "dashscope 的 key + 智谱的 url", 请求 401(实测 2026-09-03 换 key 事故)。
        self.api_key = ""
        self.base_url = ""
        self.provider = None
        for prov, key_f, url_f in (
                ("zhipu", "zhipu_api_key", "zhipu_base_url"),
                ("deepseek", "deepseek_api_key", "deepseek_base_url"),
                ("dashscope", "dashscope_api_key", "dashscope_base_url"),
                ("opencode", "opencode_api_key", "opencode_base_url")):
            k = (cfg.get(key_f) or "").strip()
            if k:  # 找到第一个填了 key 的供应商
                self.api_key = k
                self.base_url = (cfg.get(url_f) or "").strip()
                self.provider = prov
                break
        if not self.base_url:  # 兜底(有 key 必有 url, 理论不可达)
            self.base_url = "https://open.bigmodel.cn/api/paas/v4"
        # OpenCode Go: 多模型 fallback 链(同一 key, 不同 model id 走同一端点,
        # 端点协议相同 — OpenAI /chat/completions)。命中限流/区域限制/余额时
        # 自动换下一模型(优先 qwen3.8-flash 便宜 + 千问擅长中文补丁分析,
        # 回退 deepseek-v4-flash 通用代码能力强)。非 opencode 通道忽略此配置。
        self.opencode_model = (cfg.get("opencode_model") or "qwen3.8-flash").strip()
        self.opencode_fallbacks = [
            m.strip() for m in (
                cfg.get("opencode_model_fallbacks")
                or ["deepseek-v4-flash"]
            ) if m.strip()
        ]
        # 模型回退链(完整顺序): 首选 + fallback。仅 OpenCode 用。
        if self.provider == "opencode":
            self._opencode_model_chain = [self.opencode_model] + [
                m for m in self.opencode_fallbacks if m != self.opencode_model
            ]
        else:
            self._opencode_model_chain = []
        # analysis_model: OpenCode 通道默认用首选模型; 其他通道沿用 cfg。
        # 用户也可显式 cfg["analysis_model"]="xxx" 覆盖(此时不再走回退链 —
        # 用户的偏好优先)。
        user_model = (cfg.get("analysis_model") or "").strip()
        if user_model:
            self.analysis_model = user_model
        elif self.provider == "opencode":
            self.analysis_model = self.opencode_model
        else:
            self.analysis_model = "deepseek-chat"
        self.context_model = cfg.get("context_model", self.analysis_model)  # ContextAgent 模型(MONO 双 Agent 可异构)
        self.confidence = float(cfg.get("llm_confidence_threshold", 0.9))  # 置信度阈值
        self.n_votes = int(cfg.get("llm_self_consistency_n", 3))  # 自一致性投票数
        self.max_iter = int(cfg.get("llm_max_iterations", 8))  # 根因分析最大迭代
        self.mock = not bool(self.api_key)  # 无 key 则 mock
        self.delay = 0.0  # 调用间隔(可在 cfg 扩展)
        self._headers = {"Content-Type": "application/json"}  # 请求头
        if self.api_key:  # 有 key 加授权头
            self._headers["Authorization"] = f"Bearer {self.api_key}"
        # OpenCode Zen 端点 2026-09 起强制要求 x-opencode-session 头,
        # 缺失返回 400 MissingSessionID("cannot be routed efficiently"),
        # 会导致 ping 失败、整轮 LLM 被静默绕过。进程级稳定 UUID 即可。
        if self.provider == "opencode":
            import uuid as _uuid
            self._headers["x-opencode-session"] = str(_uuid.uuid4())
        # S3: Joern CPG 配置(过程间上下文补全, 默认关闭)
        self.joern_enabled = bool(cfg.get("enable_joern_context", False))  # 是否启用
        self.joern_parse_path = cfg.get("joern_parse_path", "joern-parse")  # 解析器
        self.joern_cli_path = cfg.get("joern_cli_path", "joern-cli")  # 查询器
        self.joern_workspace = cfg.get("joern_workspace", "")  # CPG 缓存目录
        self.joern_max_funcs = int(cfg.get("joern_max_context_funcs", 5))  # 最多补几个函数
        self.joern_max_lines = int(cfg.get("joern_max_context_lines", 200))  # 上下文行数上限
        self._cpg_cache = {}  # CPG 路径缓存: cache_key -> cpg_path(同 commit+file 不重复解析)
        self._cpg_lock = threading.Lock()  # CPG 构建锁(样本并行时防并发写坏同一 CPG)
        # S1 并行投票: 自一致性 N 路调用相互独立, 可并行(不改变结果, 只省墙钟时间)
        self.parallel_votes = bool(cfg.get("llm_parallel_votes", True))  # 默认开
        # v3: LLM 响应磁盘缓存(内容寻址) — 同一 prompt 重复调用直接读盘,
        # 复跑/调试/换 key 续跑都不重复花钱(缓存键不含 api_key)
        self.enable_cache = bool(cfg.get("llm_enable_cache", True))
        _cd = (cfg.get("cache_dir") or "").strip()  # 与 github_fetch 共用配置键
        self.cache_dir = os.path.join(_cd, "llm") if _cd else os.path.join(
            "output", "_cache", "llm")  # 未配置时的兜底路径(工程根相对)
        # v3: token/成本计量(线程安全: 样本级并行 + 投票并行都会调 _chat)
        self._usage_lock = threading.Lock()
        self._usage = {"requests": 0, "llm_calls": 0, "cache_hits": 0,
                       "prompt_tokens": 0, "completion_tokens": 0}
        # v3: token 预算保护 —— 余额/额度不足时避免"跑到底标 llm_error 污染数据"。
        # 累计 total_tokens 达预算即置 _budget_exceeded, 上游停止提交新样本,
        # 未处理的样本不进数据集(留待换 key/充值续跑补齐), 而非混入未过滤噪声。
        self.token_budget = int(cfg.get("llm_token_budget", 0) or 0)  # 0 = 不限
        self._budget_exceeded = False
        # v3.1.1: 按语言裁剪 prompt 块(参见 _build_classification_messages_v2)。
        # 旧版把 6 种语言模式全部塞进 system 提示 → 单次调用 ~12.5k token,
        # 其中 94.6% 是 system。新版只塞样本语言对应的段 + 公共头部,
        # 平均降到 ~2.4k token。缓存键含该提示, 旧缓存全部失效(可控: smoke
        # 验证一致率 ≥ 95% 后再切)。
        # 默认 False: 保留原 12k version(零风险); 切 True 走 v2 精简(~2.4k)。
        # 缓存键随 use_slim_prompt 区分, 两种模式可独立运行。
        self.use_slim_prompt = bool(cfg.get("llm_use_slim_prompt", False))
        self._lang_blocks = self._build_lang_blocks_v2()
        self._system_common_v2 = self._build_system_common_v2()

    def budget_exceeded(self):
        """token 预算是否已耗尽(供上游决定是否停止提交新样本)。"""
        return self._budget_exceeded

    def _chat(self, messages, temperature=0.7, max_tokens=1024, model=None,
              cache_salt=None, no_cache=False, validator=None):
        """调用 chat/completions 接口; mock 时返回占位 JSON 字符串。

        参数:
            messages: OpenAI 消息列表。
            temperature: 采样温度。
            max_tokens: 输出上限。
            model: 指定模型(None 用 analysis_model; ContextAgent 可传 context_model)。
            cache_salt: 缓存盐(可选)。相同 prompt 但语义上需要独立结果的场景
                (如自一致性 N 路投票)必须传不同盐, 否则 N 票命中同一份缓存,
                自一致性退化成"1 次调用复制 N 份"。盐不同 → 缓存键不同 → 各自真实采样。
            no_cache: 完全绕过缓存(读和写都不做), 供 ping() 等健康检查使用 —
                健康检查必须打真实 API, 命中缓存会掩盖 key 失效/网络故障。
        返回:
            str: 模型输出的 content 文本; 失败返回 None。

        OpenCode 通道特殊行为: 当 caller 未传 model(即 model=None, 用默认
        analysis_model)且 provider=opencode, 内部按 _opencode_model_chain
        依次尝试, 遇 GoUsageLimitError/RegionError 自动换下一模型;
        caller 显式传 model(如自一致性投票)则锁定该模型不换。
        """
        if self.mock:  # mock 模式: 返回"安全修复, 中置信"占位, 让样本放行
            return json.dumps({"label": LABEL_SECURITY, "confidence": 0.5,
                               "reasoning": "mock mode: no API key, default pass-through"})
        # OpenCode 多模型回退: 仅在 caller 未指定 model 时启用。
        # caller 传 model 通常是投票/指定子任务模型 — 必须锁定。
        use_fallback = (model is None
                        and self.provider == "opencode"
                        and len(self._opencode_model_chain) > 1)
        if use_fallback:
            return self._chat_with_model_fallback(
                messages, temperature, max_tokens, cache_salt, no_cache, validator)
        return self._chat_one(
            messages, temperature, max_tokens, model, cache_salt, no_cache, validator)

    def _chat_with_model_fallback(self, messages, temperature, max_tokens,
                                  cache_salt, no_cache, validator=None):
        """OpenCode 通道专用: 依次尝试 _opencode_model_chain, 遇可恢复错误换模型。

        触发换模型的错误类型(从 200 body 的 error.type 字段读):
          - GoUsageLimitError: 5h 用量限 → 换更便宜/不同档位的模型
          - RegionError:      模型区域限制 → 换非受限模型
          - AuthError:         key 鉴权失败(端点协议差异等) → 仍尝试下一模型
            (不同模型可能在后端走不同鉴权路径, 偶尔能恢复; 主要用于诊断)
        不可恢复(直接返回 None): 401/403/400 等 HTTP 错误、其他 JSON 异常。
        """
        for idx, m in enumerate(self._opencode_model_chain):
            r = self._chat_one(messages, temperature, max_tokens, model=m,
                               cache_salt=cache_salt, no_cache=no_cache,
                               validator=validator)
            if r is not None:  # 成功(包括空字符串 — 视为真响应)
                if idx > 0:
                    self._record_fallback(idx)  # 记一次回退事件, 便于诊断
                return r
        # 所有模型都失败 — 上层 caller 拿 None, 标 llm_error。
        return None

    def _chat_one(self, messages, temperature, max_tokens, model,
                  cache_salt, no_cache, validator=None):
        """单次 chat/completions 调用(不换模型); 网络抖动内循环重试 3 次。"""
        url = self.base_url.rstrip("/") + "/chat/completions"  # 端点
        payload = {  # OpenAI 兼容请求体
            "model": model or self.analysis_model,  # 模型(可指定 ContextAgent 模型)
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        # 千问专属参数: 关闭思考模式省 token(作为顶层字段传;
        # DeepSeek 无此参数, 传了会 400, 故仅 dashscope 端点附加)
        if "dashscope" in self.base_url:
            payload["enable_thinking"] = False
        # 智谱 GLM-4.5/4.6 默认开思考模式, 分类任务不需要长推理,
        # 关掉省 token + 提速(thinking 参数仅 4.5+ 系列支持, 旧模型不传)
        if "bigmodel" in self.base_url and any(
                k in (model or self.analysis_model) for k in ("4.5", "4.6")):
            payload["thinking"] = {"type": "disabled"}
        # OpenCode Go/Zen 端点: qwen 系列默认开思考(把输出塞 reasoning_content,
        # content 为空), 必须显式关闭; deepseek-v4-flash 默认也开思考模式,
        # 分类/RCA 不需要长推理, 关掉省 output token + 提速
        if "opencode" in self.base_url and any(
                k in (model or self.analysis_model) for k in ("qwen", "deepseek")):
            payload["thinking"] = {"type": "disabled"}
        # DeepSeek 官方端点: deepseek-v4-pro 等推理型模型默认开思考, 长 prompt 下
        # reasoning_content 会耗尽 max_tokens(finish_reason=length)导致 content
        # 为空、调用白花钱。分类/复核无需长推理, 显式关闭直接产答案(实测官方端点
        # 接受 thinking 参数, flash/pro 均 200)。
        if "api.deepseek.com" in self.base_url and "deepseek" in (
                model or self.analysis_model):
            payload["thinking"] = {"type": "disabled"}
        # v3: 缓存查询(内容寻址; 键不含 api_key, 换 key 续跑可复用旧缓存)
        cache_path = None if no_cache else self._cache_path(payload, cache_salt)
        if cache_path:
            cached = self._read_cache(cache_path)
            if cached is not None:  # 命中: 不打 API, 直接复用上次响应
                # v4: 缓存命中前先过 validator — 坏缓存(内容在但当时业务层解析失败)
                # 命中后直接删除缓存文件, 当作未命中真实重调(存量坏缓存自愈)
                if validator is not None and not validator(cached):
                    try: os.remove(cache_path)
                    except OSError: pass  # 删除失败也无妨, 下次还会校验到
                else:
                    self._record_usage(cache_hit=True)
                    return cached
        self._record_usage(request=True)  # 未命中(或绕过), 记一次真实请求
        try:
            for attempt in range(3):  # 最多 3 次(限流 429/网络抖动重试)
                try:
                    resp = requests.post(url, headers=self._headers,
                                         json=payload, timeout=120)  # 发请求
                    if resp.status_code == 200:  # 成功
                        j = resp.json()  # 解析
                        # OpenCode 在 200 body 里塞 error 时表示逻辑失败
                        # (GoUsageLimitError / RegionError / AuthError);
                        # 解析成功但应换模型/报错。
                        err = (j.get("error") or {})
                        if err.get("type"):
                            self._record_model_error(
                                err.get("type"), model, err.get("message", ""))
                            return None  # 让外层 fallback 决定换模型
                        content = (j.get("choices") or [{}])[0].get(
                            "message", {}).get("content")
                        usage = j.get("usage") or {}  # v3: OpenAI 兼容 usage 字段
                        self._record_usage(llm_call=True, usage=usage)
                        # v4: 成功拿到内容后先过 validator(校验业务层是否能解析),
                        # 不过则不写缓存(坏响应不入缓存, 避免被后续重跑读到)
                        if content is not None and cache_path:
                            if validator is not None and not validator(content):
                                pass  # 坏响应不写缓存(但 usage 已计费, 如实记录)
                            else:
                                self._write_cache(cache_path, content, usage)
                        return content
                    if resp.status_code == 429:  # 限流: 退避后重试
                        time.sleep(2 * (attempt + 1))
                        continue
                    # 其他 HTTP 错误(401/403/400 等): 不重试, 也不换模型 —
                    # 这些是配置/参数错误, 换模型不解决问题。
                    self._record_model_error(
                        f"HTTP{resp.status_code}", model,
                        (resp.text or "")[:200])
                    return None
                except (requests.RequestException, ValueError):  # 网络或 JSON 异常
                    time.sleep(1)  # 短暂等待后重试
                    continue
            return None  # 重试耗尽
        except Exception:
            return None  # 兜底: 任何异常不中断流水线

    def _record_model_error(self, err_type, model, message):
        """记录单次模型调用错误(供 _record_fallback 统计用)。"""
        with self._usage_lock:
            bucket = self._usage.setdefault("model_errors", {})
            entry = bucket.setdefault(err_type, {"count": 0, "last_model": "",
                                                 "last_msg": ""})
            entry["count"] += 1
            entry["last_model"] = model or self.analysis_model
            entry["last_msg"] = message[:200]

    def _record_fallback(self, idx):
        """记录一次成功的 fallback(从第 idx 个模型拿到结果)。"""
        with self._usage_lock:
            self._usage["fallback_hits"] = self._usage.get("fallback_hits", 0) + 1
            self._usage["last_fallback_chain_idx"] = idx

    # ---------- v3: LLM 响应磁盘缓存 + token/成本计量 ----------

    def _cache_path(self, payload, cache_salt):
        """计算缓存文件路径(内容寻址); 未启用缓存返回 None。

        键材料 = model + base_url + messages + 采样参数 + thinking + salt,
        sha1 后映射到 <cache_dir>/<hash>.json。**不含 api_key**:
        api_key 入键会导致"换 key 续跑时已处理样本缓存全部失效、重新花钱"。
        同一供应商同模型下, 换 key 不改变响应内容, 复用缓存是安全的;
        健康检查的 key 有效性由 ping() 的 no_cache=True 保证(始终打真实 API),
        不需要靠缓存键隔离来防欺骗。
        """
        if not self.enable_cache:
            return None
        material = json.dumps({
            "model": payload.get("model"),
            "base_url": self.base_url,
            "messages": payload.get("messages"),
            "temperature": payload.get("temperature"),
            "max_tokens": payload.get("max_tokens"),
            "thinking": payload.get("thinking"),
            "enable_thinking": payload.get("enable_thinking"),
            "salt": cache_salt or "",
        }, sort_keys=True, ensure_ascii=False)
        h = hashlib.sha1(material.encode("utf-8")).hexdigest()
        return os.path.join(self.cache_dir, h + ".json")

    def _read_cache(self, path):
        """读缓存; 未命中/文件损坏返回 None(损坏视为未命中, 走真实调用)。"""
        try:
            with open(path, "r", encoding="utf-8") as f:
                obj = json.load(f)
            if isinstance(obj, dict) and "content" in obj:
                return obj["content"]
        except (OSError, ValueError):
            pass
        return None

    def _write_cache(self, path, content, usage):
        """原子写缓存(先写 tmp 再 os.replace, 并发下不会出现半截文件)。

        缓存是非关键路径: 磁盘满/权限问题一律静默跳过, 不影响主流程。
        """
        tmp = None
        try:
            os.makedirs(self.cache_dir, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self.cache_dir, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"content": content, "usage": usage}, f,
                          ensure_ascii=False)
            os.replace(tmp, path)  # 原子替换(Windows 上也保证原子性)
            tmp = None
        except OSError:
            pass  # 写失败不重试(下次未命中会再尝试真实调用)
        finally:
            if tmp:  # 清理残留临时文件(replace 失败时)
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def _record_usage(self, request=False, llm_call=False, cache_hit=False,
                      usage=None):
        """线程安全累加 usage 计数器(投票并行 + 样本并行都会调到这里)。"""
        with self._usage_lock:
            if request:
                self._usage["requests"] += 1  # 未命中缓存、进入真实 API 路径的次数
            if llm_call:
                self._usage["llm_calls"] += 1  # 成功拿到响应的次数
            if cache_hit:
                self._usage["cache_hits"] += 1  # 缓存命中次数(省钱次数)
            u = usage or {}
            try:
                self._usage["prompt_tokens"] += int(u.get("prompt_tokens") or 0)
                self._usage["completion_tokens"] += int(
                    u.get("completion_tokens") or 0)
            except (TypeError, ValueError):
                pass  # 供应商返回异常格式: 跳过计量, 不影响主流程
            # token 预算检查(累计达预算即熔断): 只数真实新消费, 缓存命中不加 token
            if self.token_budget > 0:
                total = self._usage["prompt_tokens"] + self._usage["completion_tokens"]
                if total >= self.token_budget:
                    self._budget_exceeded = True

    def usage_report(self):
        """返回 usage 快照, 供 pipeline 汇总与成本核算。

        返回:
            dict: {requests, llm_calls, cache_hits, prompt_tokens,
                   completion_tokens, total_tokens, cache_hit_rate}
        """
        with self._usage_lock:
            rep = dict(self._usage)
        rep["total_tokens"] = rep["prompt_tokens"] + rep["completion_tokens"]
        served = rep["cache_hits"] + rep["llm_calls"]  # 所有被服务的响应
        rep["cache_hit_rate"] = (round(rep["cache_hits"] / served, 3)
                                 if served else 0.0)
        return rep

    @staticmethod
    def _extract_json(text):
        """从模型输出文本中抽取第一个 JSON 对象(容忍前后说明文字)。

        返回:
            dict 或 None。
        """
        if not text:  # 空输出
            return None
        # 优先找 ```json ... ``` 代码块
        m = re.search(r"```json\s*(\{.*?\})\s*```", text, re.DOTALL)
        if m:  # 命中代码块
            try:
                return json.loads(m.group(1))
            except json.JSONDecodeError:
                pass
        # 退而求其次: 找首个 {...}
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if m:
            try:
                return json.loads(m.group(0))
            except json.JSONDecodeError:
                pass
        # v3.2: 截断兜底 — 输出超 max_tokens 被掐断时 JSON 没有收尾(无尾 }),
        # 上面两条正则都不匹配, 尝试括号配平修复。
        return MonoLLMFilter._salvage_truncated_json(text)

    @staticmethod
    def _salvage_truncated_json(text):
        """修复尾部截断的 JSON(模型输出超 max_tokens 被掐断时的兜底)。

        场景: 模型先写分析散文再输出 JSON, 或把 chain/reasoning 写成长文,
        token 耗尽时 JSON 只写了一半(括号/字符串未闭合, 末尾无 "}")。
        策略: 从每个 '{' 起点扫描, 跟踪字符串/转义/括号栈; 结束时栈非空或
        字符串未闭合即判定截断 → 从最后一个完整断点(逗号/闭合引号/括号)
        丢弃残缺尾部, 闭合未关字符串并按栈补全括号, 逐级回退直到可解析。
        保守原则:
          - 结构本完整(栈空且字符串闭合)却解析失败 → 语法错误而非截断, 不修;
          - 修复结果缺 root_cause_established/undecidable 关键字段 → 无有效
            判定, 返回 None(交上层按输出故障 llm_error 处理, 不伪造判定)。
        """
        if not text:
            return None

        def _scan(s):
            """扫描 s, 返回 (括号栈, 是否停在字符串内, 安全断点位置列表)。

            安全断点 = 该位置之后截断不会破坏已闭合结构(逗号/闭合引号/括号)。
            """
            stack = []
            in_str = False
            esc = False
            safe = []
            for i, ch in enumerate(s):
                if in_str:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        in_str = False
                        safe.append(i)  # 字符串刚闭合
                else:
                    if ch == '"':
                        in_str = True
                    elif ch in "{[":
                        stack.append(ch)
                        safe.append(i)  # 开括号(空对象/数组也合法)
                    elif ch in "}]":
                        if stack:
                            stack.pop()
                        safe.append(i)  # 闭括号
                    elif ch == ",":
                        safe.append(i)  # 元素边界
            return stack, in_str, safe

        for m in re.finditer(r"\{", text):  # 散文中可能有杂散 '{', 逐个起点尝试
            s = text[m.start():]
            stack, in_str, safe = _scan(s)
            if not stack and not in_str:
                continue  # 结构完整却不可解析 → 非截断, 不 salvage
            for cut in reversed(safe):  # 从最后一个断点往前试
                head = s[:cut + 1]
                st2, is2, _ = _scan(head)
                tail = '"' if is2 else ""  # 字符串中途断 → 先闭合字符串
                head = head.rstrip()
                if head.endswith(","):  # 丢悬空逗号(其后元素已被截掉)
                    head = head[:-1].rstrip()
                for ch in reversed(st2):  # 按栈补全括号
                    tail += "}" if ch == "{" else "]"
                try:
                    obj = json.loads(head + tail)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict) and (
                        "root_cause_established" in obj or "undecidable" in obj):
                    return obj
        return None


    def _build_classification_messages(self, sample):
        """构造 S1 分类 prompt: 刻意不含 CVE 描述(防标签偏置, MONO 关键技巧)。

        参数:
            sample: 含 commit_message / cleaned_code_lines / file_names。
        返回:
            list[dict]: OpenAI 消息列表。
        """
        commit_msg = sample.get("commit_message", "") or ""  # commit 信息
        # v2.1.3: file_names 在 sample 里缺失时回退到 file 字段(单文件场景)
        # 之前 _build_sample 没设置 file_names, LLM 看到 (unknown) 无法从路径推断
        # 安全语义(如 pisi/archive.py 处理归档 → path-traversal 高概率)
        files_list = sample.get("file_names") or []
        if not files_list:
            f = sample.get("file")
            if f:
                files_list = [f]
        files = ", ".join(files_list) or "(unknown)"  # 改动文件
        code_lines = sample.get("cleaned_code_lines") or ""  # 去噪后的代码改动
        system = (  # 系统提示: 角色与四分类定义
            "You are a security patch analyst. Classify the patch into exactly one of:\n"
            f"1. {LABEL_SECURITY}\n"
            f"2. {LABEL_TESTING}\n"
            f"3. {LABEL_SUPPORT}\n"
            f"4. {LABEL_DEFECT}\n"
            "Do NOT assume the patch is security-related; judge only from the code & commit message.\n"
            # v2.1.3: commit_message 里的安全关键词是开发者意图的强信号 —— 路径规范化
            # (normpath) 看似普通功能改进, 但 commit_message="fix-path-traversal" 明确说
            # 是修复路径穿越漏洞; 不读 commit 语义会系统性漏报 missing-check 类修复。
            "IMPORTANT: When the commit message contains security-explicit terms "
            "(e.g., 'path traversal', 'injection', 'auth', 'xss', 'csrf', 'ssrf', "
            "'rce', 'overflow', 'oob', 'uaf', 'privilege', 'bypass', 'sanitize', "
            "'validate', 'untrusted', 'cve-', 'security fix', 'vulnerability'), "
            "weigh that as strong evidence toward 'Security Vulnerability Fix' unless "
            "the code clearly shows a non-security change.\n"
            # v2.1.5: C/C++ 内存安全代码模式强信号 —— C/C++ 仓库 commit 常为空(不写 msg)
            # 纯看代码: `if (!pBuf)` null-check / `nNum = min(size-pos, nNum)` bounds-clamp
            # / `if (idx < cnt)` bounds-guard 是 OOB/null-deref 经典安全修复(对应
            # CWE-125/787/476/190/1284)。之前全误判成普通 Defect, 系统性损失 ~30 样本。
            "C/C++ MEMORY-SAFETY CODE PATTERNS (treat as SECURITY FIX evidence when "
            "the ADDED lines introduce these guards):\n"
            "  - Null-pointer check added: `if (!ptr)` / `if (ptr == nullptr)` "
            "/ `if (!ptr || !other)` / `if (ptr && ...)` around dereference sites\n"
            "  - Bounds / size clamp added: `n = min(size-pos, n)` / `n = __min(...)` "
            "/ `if (idx >= count) return` / `if (offset < limit)` around buffer IO\n"
            "  - Integer overflow guard: `if (a > MAX-b)` / overflow-detect checks "
            "before arithmetic / allocation\n"
            "  - Multiple read/write/parse helper functions (Read8/Read16/Read32/... / "
            "Write8/Write16/... / ParseXml) each adding the SAME guard pattern in one "
            "commit: this is a bulk memory-safety hardening patch → Security.\n"
            "  - Integer-width hardening (CWE-190/787/122 UAF companion): changing "
            "`icUInt32Number` → `size_t` / `icUInt64Number`, adding casts like "
            "`(icUInt64Number)var`, introducing `nNeededSize >= 0x100000000` (4GB) "
            "or `>= UINT_MAX` boundary checks, or widening calculation locals from "
            "32-bit → 64-bit before allocation / byte-size arithmetic. These are "
            "classic integer-overflow → heap-overflow fixes → Security.\n"
            # v2.1.6: C 经典不安全→安全函数替换(C keep 率 61.1%, 此前全误判 Defect)
            # 对应 CWE-120/170/787/252, 是 C 库漏洞修复的常见形态。
            "C CLASSIC UNSAFE→SAFE FUNCTION REPLACEMENTS (treat as SECURITY when ADDED "
            "lines replace a classic unsafe call with a bounded/checked equivalent):\n"
            "  - `strcpy(dst, src)` → `strncpy(dst, src, size)` / `strlcpy` / "
            "`memcpy(dst, src, size)` with explicit size bound on destination\n"
            "  - `strcat(dst, src)` → `strncat(dst, src, size)` / `strlcat` with bound\n"
            "  - `sprintf(buf, fmt, ...)` / `vsprintf` → `snprintf(buf, size, fmt, ...)`"
            " / `vsnprintf(buf, size, ...)` with destination size\n"
            "  - `gets(buf)` → `fgets(buf, size, stdin)` (gets() is removed in C11)\n"
            "  - `malloc(count * sz)` → `calloc(count, sz)` or adding overflow check "
            "like `if (count > MAX/sz) goto err;` before malloc / allocation size\n"
            "  - use-after-free defense: adding `ptr = NULL;` immediately after a "
            "`free(ptr)` on a pointer that is later re-checked or re-accessed, or "
            "moving free() to the final owner rather than freeing mid-function when "
            "aliases still live.\n"
            # v2.1.6: Python 安全代码模式(Python keep 率 67.5%, 38 reject = 50.7% 总 reject)
            # 此前 LLM 系统性把 path/normpath、shell=True→False、yaml.safe_load 等判
            # Defect/Supporting, 损失极大。按 CWE 家族分类列出强信号规则:
            "PYTHON SECURITY CODE PATTERNS (treat as SECURITY FIX evidence when ADDED "
            "lines introduce these controls — applies to .py files ONLY):\n"
            "  - Path-traversal (CWE-22) defense: wrapping file-open / archive-extract "
            "paths with `os.path.normpath()` / `os.path.realpath()` / "
            "`pathlib.Path.resolve()`; rejecting `..` in user-supplied filenames; "
            "checking `resolved.startswith(base_dir)` after normalize; introducing "
            "a safe_join() helper before touching filesystem.\n"
            "  - Command-injection (CWE-78) defense: changing `subprocess.run(..., "
            "shell=True)` → `shell=False` with list arguments; adding "
            "`shlex.quote()` / `shlex.split()` before passing user input to "
            "subprocess / os.system / os.popen; removing shell=True on any call "
            "path that touches external data.\n"
            "  - Deserialization / code-injection (CWE-502/94) defense: changing "
            "`yaml.load(stream)` → `yaml.safe_load(stream)`; adding a "
            "`RestrictedUnpickler` that forbids dangerous classes; removing "
            "`eval(user_input)` / `exec(user_input)` or wrapping with an AST "
            "whitelist sanitizer; replacing format-string template eval with "
            "safe string substitution.\n"
            "  - SQL-injection (CWE-89) defense: replacing string-concatenated "
            "SQL `f\"SELECT WHERE id={user}\"` with parameterized queries "
            "`cursor.execute(\"WHERE id=?\", (user,))` using `?` / `%s` / `$1` "
            "placeholders; switching to ORM methods `.filter(id=user)` instead "
            "of raw SQL concat.\n"
            "  - Input-validation hardening (CWE-20): replacing runtime "
            "`assert cond` on externally-controlled data with explicit "
            "`if not cond: raise ValueError(...)`; adding regex / validator "
            "checks (ipaddress / urllib.parse.urlparse / email-validator) on "
            "hostnames, URLs, IDs, file-upload names before consumption.\n"
            "  - Auth / session hardening (CWE-287/522/613): adding "
            "login_required / permission decorators around HTTP handlers; "
            "introducing token expiry / session invalidation on logout; "
            "upgrading password hash from MD5 / SHA1 plain → PBKDF2 / "
            "Argon2 / bcrypt / werkzeug.security; replacing string-equal on "
            "tokens with `hmac.compare_digest()`; fixing JWT `alg: none` "
            "bypass by enforcing algorithm allow-list.\n"
            "  - XXE / XML hardening (CWE-611): setting `load_external_dtd=False` "
            "/ `resolve_entities=False` in lxml / defusedxml / xml.etree "
            "parsers; switching stdlib XML → defusedxml for untrusted input.\n"
            "  - SSRF defense (CWE-918): adding protocol allow-list (http/https "
            "only) before urlopen / requests.get / httpx.get; rejecting "
            "private/reserved IP ranges (10/8, 172.16/12, 192.168/16, 127/8, "
            "169.254/16, [::1], fc00::/7) in user-supplied URLs; adding DNS "
            "rebinding guard (resolve → compare → block).\n"
            "  - XSS defense (CWE-79): wrapping user output with `html.escape()` "
            "/ `markupsafe.escape()` / enabling jinja2 autoescape; removing the "
            "`| safe` filter on untrusted data; sanitizing HTML input with "
            "`bleach.clean()` / custom tag allow-list.\n"
            "  - CRLF / header-injection (CWE-113/93): stripping `\\r\\n` from "
            "header values before httplib / requests / HTTP header set calls; "
            "sanitizing Location / Set-Cookie values.\n"
            # v2.1.6 续: DoS 家族(CWE-772/400)——NVD 中大量 DoS CVE 补丁从纯代码看
            # 就像 "加清理/加限制"的普通 bug, LLM 系统性误判成 Defect。
            # 严格闭包: 只纳入"外部输入可控资源消耗"的改动(不包含纯内部重构)。
            "  - DoS / Missing-Release (CWE-772): explicit resource-release "
            "paths added on externally-triggered object lifetimes, e.g. "
            "a new `async def close_tab(tab_id)` method that closes a per-tab "
            "persistent dict/listener when a client disconnects; switching a "
            "boolean `_should_listen` flag to a cancellable `asyncio.Task` with "
            "`.cancel()` / `await task` on teardown; wrapping a resource in "
            "`contextlib.closing(...)` / try-finally `f.close()`; calling "
            "`.close()` / `.dispose()` / `.release()` on DB cursors / HTTP "
            "clients / Redis connections / file handles inside request handlers "
            "that previously leaked them.\n"
            "  - DoS / Uncontrolled-Consumption (CWE-400): explicit resource "
            "caps added on externally-accessible resource pools, e.g. "
            "`pool_size` / `max_overflow` / `pool_pre_ping` on SQLAlchemy "
            "engines; introducing `scoped_session` for thread/request-scoped "
            "connection isolation; `max_request_body_size` / upload-size caps; "
            "rate-limiting middleware (slowapi / flask-limiter / FastAPI "
            "dependencies with token buckets); Redis listener task bounds; "
            "cache size TTLs; page-size upper bounds in paginated APIs; "
            "dropping `check_same_thread=False` in SQLAlchemy sqlite setups "
            "only when combined with pool size limits — by itself it's a "
            "concurrency helper, not security.\n"
            # v2.1.6: Go 安全代码模式(200 CVE 中 9 reject = 12% 总 reject,
            # 全部误判 Defect; 2019-2026 全量中 Go CVE 占 ~15%, 必须覆盖)
            # 每条约对应一个 NVD CWE Top10 家族 + 1 DoS。
            "GO SECURITY CODE PATTERNS (treat as SECURITY FIX evidence when ADDED "
            "lines introduce these controls — applies to .go files ONLY):\n"
            "  - Nil-pointer / interface-nil (CWE-476/682) guard: adding "
            "`if req == nil || req.Body == nil { return err }` / "
            "`if ctx.Value(key) == nil` / `v, ok := m.(ConcreteType); !ok` "
            "type-assert ok-check around dereference or method-call sites that "
            "previously panicked with nil interface.\n"
            "  - Context lifecycle / goroutine leak (CWE-772/400 DoS): wrapping "
            "long ops with `ctx, cancel := context.WithTimeout(parent, 5*time.Second)`"
            " / adding `defer cancel()` on every spawned goroutine; replacing "
            "bare `go func(){}` with errgroup / signal.NotifyContext; calling "
            "`rows.Close()` / `resp.Body.Close()` in defer inside HTTP handlers "
            "that previously leaked DB cursors / HTTP bodies.\n"
            "  - Unbounded read → bounded read (CWE-400/789 OOM DoS): replacing "
            "`io.ReadAll(r)` / `ioutil.ReadAll` with `io.CopyN(dst, r, 1<<20)` "
            "/ `io.LimitReader(r, 10<<20)` / `http.MaxBytesReader` on untrusted "
            "request bodies, WebSocket messages, multipart uploads.\n"
            "  - Path-traversal (CWE-22): wrapping user-supplied file paths with "
            "`filepath.Clean(p)` / `filepath.Base(p)` before `os.Open` / "
            "`os.Create`; rejecting strings containing `filepath.Separator` in "
            "archive-extraction entry names; checking `strings.Contains(p, \"..\")`"
            " or verifying `rel, _ := filepath.Rel(baseDir, target); "
            "!strings.HasPrefix(rel, \"..\")`.\n"
            "  - Integer / index OOB (CWE-190/125/193): adding `if idx < 0 || idx "
            ">= len(slice)` range checks; `if n < 0 { n = 0 }` clamp before slice "
            "reslicing; `if total > max` reject before `make([]byte, total)`; "
            "replacing bare `int` index cast with `strconv.Atoi(s)` then err-check +"
            " bounds-check before using as slice offset.\n"
            "  - Command-injection (CWE-78): changing `exec.Command(\"bash\", \"-c\""
            ", userCmd)` → `exec.Command(\"/bin/prog\", arg1, arg2)` with args "
            "array; wrapping user args in `shellescape.Quote()`; refusing to run "
            "shell on any call path that touches external data.\n"
            "  - SQL-injection (CWE-89): replacing string-concat SQL "
            "`fmt.Sprintf(\"SELECT * FROM t WHERE id=%s\", id)` → parameterized "
            "`db.Query(\"WHERE id = ?\", id)` with `?` / `$1` placeholders; "
            "switching from raw SQL to GORM `.Where(\"id = ?\", id)` methods.\n"
            "  - Auth / session hardening (CWE-287/613): adding `auth.Required()` "
            "middleware / Gin `ctx.Get(\"user_id\")` nil-checks before private "
            "routes; `session.Options{Secure: true, HttpOnly: true, SameSite: "
            "http.SameSiteStrictMode}` tightening; JWT parser `ParseWithClaims` "
            "enforcing signing method allow-list (block `alg: none`).\n"
            "  - SSRF (CWE-918): adding URL scheme allow-list (http/https only) "
            "before `http.Get(url)`; rejecting private/reserved IPv4/IPv6 ranges "
            "after DNS resolution; `httputil.ReverseProxy` blocking loopback / "
            "link-local destinations in the Director rewrite.\n"
            # v2.1.6: Rust 安全代码模式(4 reject = 5.3% 总 reject)
            # Rust 漏洞补丁常见形态: 收缩 unsafe 块、去掉 get_unchecked() 等
            # 优化版绕过安全抽象的调用。出现率虽低但 100% 都是高危, 必须认。
            "RUST SECURITY CODE PATTERNS (treat as SECURITY FIX evidence when ADDED "
            "lines introduce these controls — applies to .rs files ONLY):\n"
            "  - unsafe boundary contraction (CWE-242 Use of Inherently Dangerous "
            "Function): REMOVING the `unsafe` keyword from a block / fn entirely; "
            "shrinking an `unsafe { ... }` block to cover ONLY the raw pointer "
            "operation with safe checks extracted outside; replacing an `unsafe "
            "impl Trait for T` with a safe impl using trusted abstractions.\n"
            "  - Bypassed safe abstraction → safe API (CWE-119/787 memory safety): "
            "replacing `.get_unchecked(i)` / `.get_unchecked_mut(i)` with "
            "`.get(i).unwrap_or(...)` / `.get_mut(i)`; removing an `as *mut T` "
            "cast that was being written to without bounds; `Vec::from_raw_parts`"
            " → `Vec::with_capacity` + safe `.push()`.\n"
            "  - Use-after-free / double-free (CWE-416/415): removing calls to "
            "`std::mem::forget(x)` that were skipping destructors; replacing "
            "`ManuallyDrop::new(x)` with a normal owned binding; adding `Arc::"
            "make_mut(&mut x)` to avoid shared-mutable aliasing where the old "
            "code mutated via a raw pointer through `&T`.\n"
            "  - Integer casting / truncation (CWE-190/681): replacing `n as u32` "
            "with `u32::try_from(n).expect(\"overflow\")` or `.unwrap_or(MAX)` on "
            "truncating casts (usize→u32, i64→usize, ...); adding "
            "`checked_mul` / `checked_add` + `.unwrap_or(0)` before `Vec::"
            "with_capacity` / `alloc::alloc` size arguments; widening locals "
            "from 32-bit to usize/64-bit before byte arithmetic.\n"
            "  - Locking / atomic correctness (CWE-362/412/667): replacing unsync "
            "`&mut` shared across threads via `unsafe impl Send` with `Mutex<...>`"
            " / `RwLock<...>`; adding `.compare_exchange` loops instead of racy "
            "`.load` + `.store` on atomic counters / state flags; inserting "
            "`Ordering::Acquire` / `Ordering::Release` fences where previous code "
            "used `Ordering::Relaxed` in a producer-consumer pattern.\n"
            "  - Uninitialized-memory reads (CWE-457/908): replacing `MaybeUninit"
            "::<T>::uninit().assume_init()` with explicit `.zeroed()` or safe "
            "constructor; `read_initialized()` instead of `.read()` on buffers "
            "that the kernel / FFI side may not have written to fully; removing "
            "`#[repr(packed)]` from structs that are then borrowed by reference "
            "(creating unaligned references = UB).\n"
            "  - Panic-in-drop / unwind safety (CWE-248/754 DoS): wrapping "
            "destructor logic in `std::panic::catch_unwind(|| ...)`; removing "
            "`.unwrap()`/`.expect(...)` in Drop impls / async drop guards that "
            "would abort when panicking inside a `mutex.lock().unwrap()` poison-"
            "free scenario; `AssertUnwindSafe` removed and replaced by explicit "
            "PoisonError handling in `Mutex` / `RwLock` reads.\n"
            "  - DoS / Resource exhaustion (CWE-400): `read_to_end(reader)` → "
            "`.take(MAX_BYTES).read_to_end()` on untrusted input; `loop { recv() "
            "}` without length cap → capped `recv_exact(buf)`; introducing "
            "`Semaphore::new(MAX_CONN)` before `tokio::spawn`ing per-request "
            "tasks; adding `.timeout()` / `.with_deadline()` to every future that "
            "waits on external I/O (DB, HTTP, gRPC, channel).\n"
            # v2.1.6: JavaScript / TypeScript 安全代码模式(.js reject=3,
            # .ts reject=2; 体量小但全部是注入类高危)
            # 典型误判: child_process.exec→execFile 被当普通重构
            "JAVASCRIPT / TYPESCRIPT SECURITY CODE PATTERNS (treat as SECURITY FIX "
            "evidence when ADDED lines introduce these — applies to .js/.jsx/.ts/"
            ".tsx/.mjs/.cjs files):\n"
            "  - Command-injection (CWE-78): changing `child_process.exec(cmdStr)"
            " / `execSync(cmd)` → `execFile(prog, [arg1, arg2])` / `spawn(prog, "
            "[args])`; using shell-escape / `shlex` quote on user args; removing "
            "`shell: true` option from spawn/exec calls that take external data.\n"
            "  - Code-injection (CWE-94/95): replacing `eval(userInput)` / "
            "`new Function(userInput)` / `vm.runInThisContext(code)` with a "
            "safe parser / AST interpreter; dynamic `require(userModule)` → "
            "allow-list map; `setTimeout(userFnStr, 100)` → real function ref.\n"
            "  - Path-traversal (CWE-22): `path.resolve(baseDir, userFile)` → "
            "checking `!resolved.startsWith(baseDir + path.sep)` AFTER resolve; "
            "`serve-static` / `express.static` adding `dotfiles: 'ignore'`; "
            "blocking filenames containing `/../` before `fs.createReadStream` /"
            " `tar.extract` / `unzipper.Parse`.\n"
            "  - NoSQL / SQL-injection (CWE-89/943): `db.query(\"SELECT ...\" + "
            "user)` → parameterized `db.query(sql, [user])`; MongoDB `find({user:"
            " user})` instead of string-where; adding mongo-sanitize on req.body "
            "to strip $ / . operator keys before ORM queries.\n"
            "  - XSS (CWE-79): React dangerouslySetInnerHTML removed / replaced "
            "by text content; adding `DOMPurify.sanitize(userHtml)` before "
            "innerHTML; template literals in `res.write(\\`<h1>${userName}</h1>\\`)`"
            " → `escapeHtml(userName)` interpolation; enabling Helmet.js "
            "Content-Security-Policy middleware / setting `response.setHeader("
            "'X-Content-Type-Options', 'nosniff')`.\n"
            "  - Auth / cookie hardening (CWE-287/613/1004): `res.cookie('sess', v,"
            " { httpOnly: true, secure: true, sameSite: 'strict' })` flags added;"
            " switching JWT `algorithm: 'none'` block → `algorithms: ['HS256']` "
            "allow-list; `bcrypt.hash(pw, 10)` replacing MD5/SHA1; `csrfToken()"
            " middleware` added to state-changing routes.\n"
            "  - SSRF / HTTP-request forgery (CWE-918): `axios.get(userUrl)` → "
            "url hostname private-IP blacklist before request; `http.request` "
            "stripping `@` authority tricks; `node-fetch` agent configured to "
            "block loopback / IPv6 link-local / ULA ranges; adding `dns.lookup`"
            " hook that rejects non-public resolved IPs.\n"
            "  - ReDoS / Regex injection (CWE-1333/400): replacing unbounded "
            "backtracking regexes like `^(a+)+$` with bounded `RE2` bindings "
            "or linear patterns; escaping user strings before interpolating "
            "into regex literals via `escape-string-regexp(userPortion)`; "
            "adding timeouts around `String.match` / `RegExp.test` calls on "
            "untrusted inputs.\n"
            # v2.1.6: Java 安全代码模式(200 CVE 中 Java keep=100%, 0 reject,
            # 体量小, 只补最高频的 3 类做保底即可, 不占 attention)
            "JAVA SECURITY CODE PATTERNS (treat as SECURITY FIX evidence when ADDED "
            "lines introduce these — applies to .java/.kt/.groovy files ONLY):\n"
            "  - SQL-injection (CWE-89): `Statement.executeQuery(sql + user)` → "
            "`PreparedStatement ps = conn.prepareStatement(sql_with_qmark); ps."
            "setString(1, user);`; JPA string-concat where-clause `'WHERE name = "
            "' + user_var` → `.createQuery(\"WHERE name = :u\")"
            ".setParameter(\"u\", u)` parameter bind; MyBatis `${user}` (string "
            "concat) → `#{user}` (parameter-bind) syntax.\n"
            "  - Password-hash / auth hardening (CWE-916/287): `MessageDigest."
            "getInstance(algorithm)` with algorithm in {MD5, SHA-1} plain text "
            "→ `BCrypt.checkpw(pw, hash)` / `PBKDF2WithHmacSHA256` rounds "
            "increase; `Base64.getEncoder().encodeToString(pw.getBytes())` as "
            "password storage → algorithm-based `PasswordEncoder`; adding "
            "`@PreAuthorize(\"hasRole('ADMIN')\")` annotations on admin REST "
            "endpoints that previously had no RBAC gate.\n"
            "  - Path-traversal / unzip-slip (CWE-22/37): "
            "`new FileInputStream(baseDir + File.separator + entry.getName())` "
            "→ checking `Paths.get(baseDir).resolve(entry.getName()).normalize()"
            ".startsWith(baseDir.normalize())` BEFORE writing; rejecting Zip/"
            "Jar entries getName() that starts with `/` or contains `..`; "
            "replacing `new java.io.File(userSuppliedPath)` → "
            "`java.nio.file.Files.createTempFile(...)` or safe `getCanonical"
            "Path()` containment checks.\n"
            # v2.2: Supporting 仅保留正例闭包, 删除 N1-N5 反例规则(用户要求)
            "SUPPORTING vs SECURITY DISCRIMINATOR.\n"
            "  A change is Supporting ONLY when ALL changed files fall into one of:\n"
            "    (a) Pure CI / build / lint config with NO runtime code touched: "
            "      .github/workflows/*, .github/actions/*, Makefile, Dockerfile "
            "      with ONLY base-image bumps, setup.cfg/pyproject.toml/tox.ini "
            "      with ONLY formatting/linter options, .gitignore, .editorconfig, "
            "      pre-commit config, linter-only settings.\n"
            "    (b) Pure documentation / comment-only changes: .md/.rst files OR "
            "      source files where every diff line is a docstring / comment, "
            "      with ZERO runtime code behavior change.\n"
            "    (c) Pure dependency version bumps WITHOUT security linkage: "
            "      e.g. \"chore(deps): bump foo 1.2.3 → 1.2.4\" with plain "
            "      changelog about bugs/features, no CVE/security word.\n"
            "Treat all above C/C++/Python security patterns, plus the C "
            "unsafe→safe replacements, as SECURITY unless the surrounding code "
            "(not just the guard) clearly changes non-security logic: feature flags, "
            "UI labels, pure documentation, pure logging messages, pure renames/"
            "refactors like fixing a typo in a class name, with zero behavioral "
            "change on pointers, sizes, input shape, or control flow."
        )
        user = (  # 用户提示: 只给 commit message + 改动文件 + 代码改动(不给 CVE 描述)
            f"Commit message:\n{commit_msg[:1000]}\n\n"
            f"Changed files: {files}\n\n"
            f"Code changes (non-comment, non-whitespace):\n{code_lines[:4000]}\n\n"
            "Output ONLY a JSON object: "
            '{"label": "<one of the 4>", "confidence": <0-1>, "reasoning": "<short>"}'
        )
        return [{"role": "system", "content": system},
                {"role": "user", "content": user}]

    def _build_system_common_v2(self):
        """v3.1.1 精简版系统公共头部: 角色 + 四分类 + commit 关键词 + 闭包原则。

        所有语言共用。Token 数 < 250。
        """
        return (
            "Role: security patch analyst. Classify into EXACTLY one:\n"
            f"1. {LABEL_SECURITY} (real CVE/CWE fix — KEEP)\n"
            f"2. {LABEL_TESTING} (tests-only — drop)\n"
            f"3. {LABEL_SUPPORT} (CI/docs/deps with NO security linkage — drop)\n"
            f"4. {LABEL_DEFECT} (regular bug/feature — drop)\n"
            "Judge from code & commit; don't assume security unless evidence present.\n"
            "STRONG SIGNAL — commit message security keywords (incl. 'CVE-/CWE-', "
            "'path traversal', 'injection', 'xss/csrf/ssrf/rce', 'overflow/oob/uaf', "
            "'privilege/bypass/sanitize/validate/untrusted', 'security fix', "
            "'vulnerability') → SECURITY unless code clearly non-security.\n"
            "STRONG SIGNAL — Supporting ONLY when ALL files are: (a) pure CI/build/"
            "lint config, (b) pure doc/comments, (c) pure dep version bumps with no "
            "security linkage.\n"
            "STRONG SIGNAL — apply language-specific patterns (sent separately) WHEN "
            "the ADDED lines introduce the listed controls.\n"
        )

    def _build_lang_blocks_v2(self):
        """v3.1.1 精简版语言专属信号块: 每块压缩到原版 1/4-1/3。

        dict[lang → str] —— 根据 sample["lang"] 选取对应块拼接。
        未匹配的 lang 兜底为空字符串(回退到仅公共头部, LLM 仍可基于
        commit 关键词 + 代码粗略分类)。
        """
        return {
            "python": (
                "PYTHON PATTERNS (apply when ADDED lines introduce):\n"
                "- CWE-22 path-traversal: os.path.normpath/realpath, resolved.startswith"
                "(base_dir), safe_join(), reject '..'\n"
                "- CWE-78 cmd-injection: subprocess shell=True→False with list args; "
                "shlex.quote() on user input to subprocess/os.system\n"
                "- CWE-502/94 deserialization: yaml.load→yaml.safe_load; replace "
                "eval/exec with AST whitelist; RestrictedUnpickler\n"
                "- CWE-89 SQL-injection: parameterized cursor.execute('...=?', (...)); "
                "ORM .filter() vs raw SQL; .setString(i, user)\n"
                "- CWE-20 input validation: replace runtime assert on external data → "
                "raise ValueError; regex/validator (ipaddress/urlparse) on user input\n"
                "- CWE-287/522/613 auth: login_required decorator; PBKDF2/Argon2/bcrypt "
                "vs MD5/SHA1; hmac.compare_digest; JWT alg allow-list (block 'none')\n"
                "- CWE-611 XXE: defusedxml; load_external_dtd=False\n"
                "- CWE-918 SSRF: protocol allow-list (http/https); reject private/loopback/"
                "link-local IPs in urlopen/requests.get\n"
                "- CWE-79 XSS: html.escape/markupsafe; remove |safe on untrusted; "
                "bleach.clean()\n"
                "- CWE-113/93 CRLF: strip \\r\\n from header values before httplib set\n"
                "- CWE-772/400 DoS: explicit close()/release() on externally-triggered "
                "resources; pool_size/scoped_session caps; rate-limit middleware; "
                "max_request_body_size"
            ),
            "c": (
                "C/C++ PATTERNS (apply when ADDED lines introduce):\n"
                "- Memory-safety: null-check `if (!p)` / `if (p == nullptr)` around "
                "deref; bounds/size clamp `n = min(rem, n)`; OOB guard `if (idx >= "
                "cnt) return`; integer overflow `if (a > MAX-b) return err` before "
                "alloc\n"
                "- Integer-width hardening: icUInt32Number→size_t/icUInt64Number; "
                "`(size_t)var` casts; `>= UINT_MAX`/`>= 0x100000000` 4GB caps\n"
                "- Unsafe→safe: strcpy→strncpy(dst, src, size)/strlcpy; sprintf→"
                "snprintf(buf, size, ...); gets→fgets(buf, size, stdin); malloc("
                "count * sz)→calloc(count, sz) or overflow check `if (count > MAX/sz) goto err`\n"
                "- Use-after-free defense (CWE-416): `ptr = NULL` immediately after "
                "free(ptr) when alias later re-used; move free() to final owner; "
                "avoid ManuallyDrop-style mid-function free\n"
                "- Bulk hardening: many Read*/Parse*/Write* helpers all adding same "
                "guard → memory-safety hardening patch → SECURITY"
            ),
            "go": (
                "GO PATTERNS (apply when ADDED lines introduce):\n"
                "- Nil/interface-nil (CWE-476/682): `if req == nil || req.Body == nil "
                "{ return err }`; `v, ok := m.(T); !ok` type-assert check\n"
                "- CWE-772/400 DoS: ctx, cancel := context.WithTimeout(parent, 5*time.Second)"
                "+ defer cancel() on goroutines; use errgroup/signal.NotifyContext; "
                "rows.Close()/resp.Body.Close() in defer\n"
                "- CWE-400/789 OOM: io.ReadAll(r)→io.LimitReader(r, 10<<20)/"
                "http.MaxBytesReader on untrusted bodies/messages\n"
                "- CWE-22 path-traversal: filepath.Clean(p)/filepath.Base(p) before "
                "os.Open; check rel, _ := filepath.Rel(baseDir, target); "
                "!strings.HasPrefix(rel, '..')\n"
                "- CWE-190/125/193 OOB: bounds `if idx < 0 || idx >= len(slice)`; "
                "`if total > max` reject before make([]byte, total)\n"
                "- CWE-78 cmd-injection: exec.Command('bash','-c',...)→"
                "exec.Command(prog, arg1, arg2) with args; shellescape.Quote\n"
                "- CWE-89 SQL-injection: fmt.Sprintf concat→db.Query('WHERE id=?', id); "
                "GORM .Where('id=?', id)\n"
                "- CWE-287/613 auth: auth.Required() middleware; session "
                "{Secure:true, HttpOnly:true, SameSite:Strict}; JWT alg allow-list"
            ),
            "rust": (
                "RUST PATTERNS (apply when ADDED lines introduce):\n"
                "- CWE-242 unsafe contraction: REMOVE `unsafe { ... }` or shrink to "
                "cover only raw pointer ops with safe checks outside\n"
                "- CWE-119/787 safe-API: `.get_unchecked(i)` → `.get(i).unwrap_or(...)`/"
                ".get_mut(i); Vec::from_raw_parts→Vec::with_capacity+.push(); remove "
                "unbounded `as *mut T` writes\n"
                "- CWE-416/415 UAF: remove std::mem::forget(x) skipping dtor; "
                "ManuallyDrop::new(x)→owned binding; Arc::make_mut(&mut x) for "
                "shared-mutable avoidance\n"
                "- CWE-190/681 int cast: `n as u32`→u32::try_from(n).expect('overflow')/"
                ".unwrap_or(MAX); checked_mul/checked_add on alloc sizes; widen locals "
                "32-bit→usize before byte arithmetic\n"
                "- CWE-362/412/667 concurrency: unsync &mut→Mutex/RwLock; `.load`+"
                "`.store`→`.compare_exchange` loop; add Ordering::Acquire/Release\n"
                "- CWE-457/908 uninit: MaybeUninit::<T>::uninit().assume_init()→"
                ".zeroed()/.assume_init() only after explicit zeroing\n"
                "- CWE-400 DoS: read_to_end→.take(MAX_BYTES).read_to_end(); bounded "
                "recv_exact(buf); Semaphore::new(MAX_CONN) on tokio::spawn; .timeout()/"
                ".with_deadline() on external I/O"
            ),
            "javascript": (
                "JS/TS PATTERNS (apply when ADDED lines introduce):\n"
                "- CWE-78 cmd-injection: child_process.exec/execSync→execFile/"
                "spawn(prog, [args]); remove shell:true; shell-escape / shlex.quote "
                "on user args\n"
                "- CWE-94/95 code-injection: eval(new Function(vm.run→safe parser/AST; "
                "remove setTimeout(userFnStr, 100); dynamic require→allow-list map\n"
                "- CWE-22 path-traversal: path.resolve(baseDir, userFile)→"
                "!resolved.startsWith(baseDir + sep); fs.createReadStream/tar.extract "
                "blocks '/../'\n"
                "- CWE-89/943 NoSQL/SQL: db.query('SELECT ...'+user)→db.query(sql, "
                "[user]); mongo-sanitize on req.body to strip $/.\n"
                "- CWE-79 XSS: remove dangerouslySetInnerHTML on untrusted; "
                "DOMPurify.sanitize before innerHTML; Helmet.js CSP; "
                "res.setHeader('X-Content-Type-Options','nosniff')\n"
                "- CWE-287/613/1004 auth: res.cookie(httpOnly,secure,sameSite strict); "
                "JWT algorithm:'none'→algorithms:['HS256'] allow-list; bcrypt.hash vs "
                "MD5; csrfToken() on state-changing routes\n"
                "- CWE-918 SSRF: URL hostname private-IP blacklist; http.request "
                "strip '@' authority; dns.lookup hook blocking loopback/ULA\n"
                "- CWE-1333/400 ReDoS: bounded backtracking regex → RE2/linear; "
                "escape-string-regexp on user portions; timeout on String.match"
            ),
            "java": (
                "JAVA/KOTLIN PATTERNS (apply when ADDED lines introduce):\n"
                "- CWE-89 SQL-injection: Statement.executeQuery(sql+user)→"
                "PreparedStatement + setString(i, user); JPA string-concat where→"
                ".setParameter('u', u) bind; MyBatis ${user}→#{user}\n"
                "- CWE-916/287 password-hash: MD5/SHA1 plain→BCrypt.checkpw/"
                "PBKDF2WithHmacSHA256; Base64.encode(pw.getBytes())→"
                "PasswordEncoder; @PreAuthorize('hasRole(ADMIN)') on admin routes\n"
                "- CWE-22/37 path-traversal/unzip-slip: new FileInputStream(baseDir+"
                "entry.getName())→Paths.get(baseDir).resolve(entry.getName()).normalize()"
                ".startsWith(baseDir.normalize()) BEFORE write; reject Zip/Jar entries "
                "starting with '/' or containing '..'"
            ),
        }

    def _build_classification_messages_v2(self, sample):
        """v3.1.1: 按 sample.lang 动态裁剪 system 提示的精简版本。

        平均 ~2.4k tokens/single-call（vs 旧版 12.5k），token 节省 ~80%。
        质量假设: LLM 在看到语言专属模式后判断同质性 ≥ 95%(smoke 验证)。

        返回:
            list[dict]: OpenAI 消息列表。
        """
        commit_msg = sample.get("commit_message", "") or ""
        files_list = sample.get("file_names") or []
        if not files_list:
            f = sample.get("file")
            if f:
                files_list = [f]
        files = ", ".join(files_list) or "(unknown)"
        code_lines = sample.get("cleaned_code_lines") or ""
        lang = (sample.get("lang") or "").lower().strip()
        # v3.1.2: 语言块归一化 —— detect_language 把 .cpp/.cc/.cxx/.hpp 映射为
        # "cpp", 但 _lang_blocks_v2 只有 "c" 键; 若不映射, C++ 样本会丢语言块
        # 回退到仅公共头部, v2 在 C++ 上系统性退化(实测 C++ 占数据 ~19%)。
        # 把 cpp 及常见变体映射到 c 块(C/C++ 内存安全模式高度重叠, 共享够用)。
        _lang_key = {"cpp": "c", "c++": "c", "cxx": "c", "cc": "c",
                     "csharp": "", "cs": "", "ruby": "", "php": ""}.get(lang, lang)
        lang_block = self._lang_blocks.get(_lang_key, "")  # 未匹配→空(回退到仅公共)
        system = self._system_common_v2 + "\n" + lang_block
        user = (
            f"Commit message:\n{commit_msg[:1000]}\n\n"
            f"Changed files: {files}\n\n"
            f"Code changes (non-comment, non-whitespace):\n{code_lines[:4000]}\n\n"
            "Output ONLY a JSON object: "
            '{"label": "<one of the 4>", "confidence": <0-1>, "reasoning": "<short>"}'
        )
        return [{"role": "system", "content": system},
                {"role": "user", "content": user}]

    def ping(self):
        """启动健康检查: 发一条最小请求验证 API 可达性与 key 有效性。

        返回:
            (ok: bool, err: str): ok=True 可用; 否则 err 给出原因(供日志)。
        """
        if self.mock:  # mock 模式无需检查
            return True, "mock"
        # no_cache=True: 健康检查必须打真实 API, 命中缓存会掩盖 key 失效/断网
        out = self._chat([{"role": "user", "content": 'Reply with exactly {"ok": true}'}],
                         temperature=0.0, max_tokens=20, no_cache=True)  # 最小请求
        if out is None:  # API 级失败(key 无效/网络不通/限流耗尽)
            return False, f"LLM API unreachable ({self.base_url}) — check api key"
        return True, ""  # 正常

    def classify_patch(self, sample):
        """S1: 语义补丁分类(自一致性 N 路投票, 可并行)。

        并行化说明(不改变判定结果, 只省墙钟时间):
            N 路投票相互独立(同 prompt 独立采样), 天然可并行;
            requests.post 每次调用独立连接, 无共享可变状态, 线程安全。
            n_votes<=1 或显式关闭 parallel_votes 时退回串行。

        返回:
            dict: {label, confidence, votes, reasoning}
        """
        votes = {}  # 标签票数
        last_reason = ""  # 保留最后一次理由
        last_conf = 0.0
        # v3.1.1: 按 use_slim_prompt 选 v1(原始 12k)或 v2(精简 ~2.4k)builder。
        # 两种 system 文本不同 → 缓存键天然区分 → 旧缓存不失效且新缓存独立计数。
        builder = (self._build_classification_messages_v2
                   if self.use_slim_prompt
                   else self._build_classification_messages)
        msgs = builder(sample)  # 构造 prompt
        # v2.1.3: 分类投票温度 0.7 → 0.2(分类任务应稳定; 自一致性投票的语义是
        # "抗输出格式抖动"而非"抗语义不确定"; 高温导致同一补丁 2-1-0 与 1-2-0 横跳)
        vote_temp = 0.2
        # v3: 每票传不同 cache_salt — 首跑 3 票各自真实采样并分别落盘,
        # 复跑 3 票各自命中自己的缓存(结果可复现且不重复花钱);
        # 若不加盐, 3 票会命中同一份缓存, 自一致性退化为"1 次调用复制 3 份"
        if self.n_votes > 1 and self.parallel_votes:  # 并行投票
            with ThreadPoolExecutor(max_workers=min(self.n_votes, 4)) as ex:
                outs = [f.result() for f in  # 收集各路输出(异常按 None 处理)
                        [ex.submit(self._chat, msgs, vote_temp,
                                   cache_salt=f"vote{i}")
                         for i in range(self.n_votes)]]
        else:  # 串行(单票/显式关闭)
            outs = [self._chat(msgs, temperature=vote_temp,
                               cache_salt=f"vote{i}")
                    for i in range(self.n_votes)]
        for out in outs:  # 计票(与串行版逐票逻辑一致)
            obj = self._extract_json(out)  # 解析
            if not obj:  # 解析失败跳过
                continue
            lab = obj.get("label")  # 标签
            if lab in VALID_LABELS:  # 合法标签
                votes[lab] = votes.get(lab, 0) + 1  # 计票
                last_reason = obj.get("reasoning", "")  # 理由
                try:
                    last_conf = float(obj.get("confidence", 0))  # 置信度
                except (TypeError, ValueError):
                    last_conf = 0.0
        if not votes:  # 全部失败
            return {"label": None, "confidence": 0.0, "votes": {}, "reasoning": "llm_no_valid_output"}
        # 多数票
        label = max(votes, key=votes.get)  # 得票最高
        # 置信度 = 同意票 / 有效票: 解析失败的一路是"未表态"而非"反对",
        # 旧分母用 n_votes 会把传输故障票当反对票, 3 票 2 有效全同意
        # 也只算 0.667 < 阈值而被丢(系统性过严, 正确率损失)
        n_valid = sum(votes.values())  # 有效票数
        confidence = votes[label] / n_valid if n_valid else 0.0
        return {"label": label, "confidence": round(confidence, 3),
                "votes": votes, "reasoning": last_reason}

    # ---------- S2: ContextAgent(双后端: Joern CPG / 文本检索) ----------

    def _fetch_context(self, sample, gaps):
        """S2 ContextAgent: 按 AnalysisAgent 报告的信息缺口按需补上下文。

        MONO 原版: AnalysisAgent 遇到未解析符号/跨过程数据流时, 用自然语言向
        ContextAgent 请求, 后者调 Joern 的 func_info/caller_info/value_info。

        双后端实现(自动降级):
            1. Joern 后端(enable_joern_context=true 且 Joern 可用):
               对每个缺口符号查 method/caller/callee, 拿过程间上下文。
            2. 文本后端(始终可用, Joern 不可用时的降级):
               从 before_raw(修复前全文)用 tree-sitter/正则提取缺口符号的
               函数定义体; 非函数符号则收集其出现行(调用点/定义点)作参考。

        参数:
            sample: 样本(含 function.name/language/before_raw/func_before)。
            gaps: AnalysisAgent 报告的缺口列表 [{"symbol":..., "reason":...}]。
        返回:
            (str, str): (补充上下文, 实际使用的后端 joern/text/none)。
            上下文空串表示无新上下文可补(分析循环终止)。
        """
        if not gaps:  # 无缺口
            return "", "none"
        symbols = []  # 提取去重后的符号名(过滤空值与目标函数自身)
        target = ""
        fobj = sample.get("function")
        if isinstance(fobj, dict):  # 目标函数名(自身不用再补)
            target = fobj.get("name") or ""
        for g in gaps:
            if isinstance(g, dict):  # 标准缺口格式 {symbol, reason}
                sym = (g.get("symbol") or "").strip()
            else:  # 容错: 纯字符串缺口
                sym = str(g).strip()
            if sym and sym != target and sym not in symbols:
                symbols.append(sym)
        if not symbols:  # 无有效符号
            return "", "none"
        symbols = symbols[:self.joern_max_funcs]  # 限制单轮补的符号数(控成本)
        # 后端1: Joern CPG(过程间)
        if self.joern_enabled:
            ctx = self._fetch_context_joern(sample, symbols)
            if ctx:
                return ctx, "joern"  # Joern 成功, 直接用
        # 后端2: 文本检索(同文件函数体/出现行) — Joern 关闭或失败时降级
        return self._fetch_context_text(sample, symbols), "text"

    def _fetch_context_joern(self, sample, symbols):
        """ContextAgent-Joern 后端: 用 CPG 查缺口符号的过程间上下文。

        参数:
            sample: 样本。
            symbols: 缺口符号名列表。
        返回:
            str: 格式化上下文; Joern 不可用/失败返回 ""(由上层降级到文本后端)。
        """
        lang = sample.get("language") or sample.get("lang")
        code = sample.get("before_raw") or sample.get("func_before") or ""
        if not code:  # 无源码建不了 CPG
            return ""
        chunks = []  # 各符号的上下文片段
        for sym in symbols:  # 逐符号查询
            cpg_path = self._build_cpg(code, lang, sample)  # 建 CPG(带缓存)
            if not cpg_path:  # CPG 构建失败(Joern 未安装等) → 整体降级
                return ""
            ctx = self._query_joern_context(cpg_path, sym)  # 查该符号
            if ctx:
                chunks.append(ctx)
        return "\n\n".join(chunks)  # 拼接各符号上下文

    def _fetch_context_text(self, sample, symbols):
        """ContextAgent-文本后端: 从 before_raw 提取缺口符号的函数体/出现行。

        参数:
            sample: 样本。
            symbols: 缺口符号名列表。
        返回:
            str: 格式化上下文(空串=同文件也找不到, 循环应终止)。
        """
        before_raw = sample.get("before_raw") or ""  # 修复前全文
        lang = sample.get("language") or sample.get("lang") or "c"
        if not before_raw:  # 无全文(只有函数体)无法补
            return ""
        lines = []  # 收集上下文行
        try:  # 提取全文所有函数(tree-sitter 硬依赖; 此处仅辅助补上下文, 异常按空处理)
            funcs = extract_functions(before_raw, lang)
        except Exception:
            funcs = []  # 提取异常按空处理
        func_by_name = {f.get("name"): f for f in funcs if f.get("name")}
        for sym in symbols:  # 逐符号补
            f = func_by_name.get(sym)
            if f and f.get("body"):  # 是同文件函数: 补整个函数体
                lines.append(f"// ---- function '{sym}' (same file, before patch) ----")
                body_lines = f["body"].splitlines()
                lines.extend(body_lines[:60])  # 每函数最多 60 行(控 token)
                if len(body_lines) > 60:
                    lines.append(f"// ... ({len(body_lines) - 60} more lines truncated)")
            else:  # 非函数符号(变量/类型/外部函数): 补出现行(调用点/定义点)
                hits = []  # 符号出现行
                pat = re.compile(r"\b" + re.escape(sym) + r"\b")
                for i, ln in enumerate(before_raw.splitlines(), 1):
                    if pat.search(ln):
                        hits.append(f"// L{i}: {ln.strip()[:120]}")
                    if len(hits) >= 8:  # 最多 8 个出现点
                        break
                if hits:
                    lines.append(f"// ---- occurrences of symbol '{sym}' (before patch) ----")
                    lines.extend(hits)
        return "\n".join(lines)

    def _build_cpg(self, code, lang, sample):
        """S3: 用 joern-parse 把源码构建成 CPG(带缓存, 同 commit+file 不重复)。

        参数:
            code: 源码全文。
            lang: 语言(决定临时文件后缀, 影响 joern-parse 语言识别)。
            sample: 样本(取 commit_sha/file 生成缓存键)。
        返回:
            str: CPG 文件路径; 失败返回 ""。
        """
        # CPG 缓存键: commit_sha + file + func(同 commit 同文件只解析一次)
        sha = sample.get("commit_sha") or ""
        fname = sample.get("file") or ""
        fobj = sample.get("function")
        fmethod = fobj.get("name", "") if isinstance(fobj, dict) else ""
        cache_key = f"{sha}|{fname}|{fmethod}|{lang or ''}"
        if cache_key in self._cpg_cache:  # 命中内存缓存
            return self._cpg_cache[cache_key]
        if not self.joern_workspace:  # 无工作区目录
            return ""
        os.makedirs(self.joern_workspace, exist_ok=True)  # 确保目录存在
        cpg_path = os.path.join(  # CPG 路径(哈希命名避免特殊字符)
            self.joern_workspace,
            hashlib.sha1(cache_key.encode("utf-8")).hexdigest() + ".bin")
        if os.path.exists(cpg_path):  # 磁盘缓存命中
            self._cpg_cache[cache_key] = cpg_path
            return cpg_path
        # v2: 样本级并行时多个线程可能同时构建同一 CPG → 锁内双检+构建,
        # 防止并发写坏 cpg.bin(joern-parse 无原子写保证)
        with self._cpg_lock:
            if cache_key in self._cpg_cache:  # 拿锁后再查内存缓存(双检)
                return self._cpg_cache[cache_key]
            if os.path.exists(cpg_path):  # 拿锁后再查磁盘(双检)
                self._cpg_cache[cache_key] = cpg_path
                return cpg_path
            # 文件后缀(影响 joern-parse 语言识别)
            ext = {"python": ".py", "c": ".c", "cpp": ".cpp", "java": ".java",
                   "javascript": ".js", "go": ".go", "rust": ".rs",
                   "csharp": ".cs", "php": ".php", "kotlin": ".kt",
                   "ruby": ".rb"}.get(lang, ".txt")
            # 写临时源码文件
            with tempfile.NamedTemporaryFile(mode="w", suffix=ext, delete=False,
                                              encoding="utf-8") as tf:
                tf.write(code)
                src_path = tf.name
            try:  # 调 joern-parse 生成 CPG
                r = subprocess.run(
                    [self.joern_parse_path, src_path, "--output", cpg_path],
                    capture_output=True, timeout=120)
                if r.returncode != 0:  # 解析失败
                    return ""
                self._cpg_cache[cache_key] = cpg_path  # 缓存
                return cpg_path
            except (subprocess.SubprocessError, FileNotFoundError, OSError):
                return ""  # joern-parse 未安装或执行异常
            finally:
                try:
                    os.unlink(src_path)  # 清理临时源码
                except OSError:
                    pass

    def _query_joern_context(self, cpg_path, func_name):
        """S3: 用 joern-cli 脚本查询目标函数的调用者/被调用者, 格式化为上下文。

        参数:
            cpg_path: CPG 文件路径。
            func_name: 目标函数名。
        返回:
            str: 格式化的过程间上下文(调用者函数体片段); 失败返回 ""。
        """
        # 生成 Joern 查询脚本(.sc): 查 method / caller / callee 的 JSON
        script = (
            f'importCpg("{cpg_path}")\n'
            f'println("===METHOD===")\n'
            f'println(cpg.method("{func_name}").toJsonPretty)\n'
            f'println("===CALLERS===")\n'
            f'println(cpg.method("{func_name}").caller.toJsonPretty)\n'
            f'println("===CALLEES===")\n'
            f'println(cpg.method("{func_name}").callee.toJsonPretty)\n'
        )
        # 写查询脚本到临时文件
        with tempfile.NamedTemporaryFile(mode="w", suffix=".sc", delete=False,
                                          encoding="utf-8") as tf:
            tf.write(script)
            sc_path = tf.name
        try:
            r = subprocess.run(
                [self.joern_cli_path, "--script", sc_path],
                capture_output=True, timeout=120, text=True)
            if r.returncode != 0:  # 查询失败
                return ""
            out = r.stdout or ""
        except (subprocess.SubprocessError, FileNotFoundError, OSError):
            return ""
        finally:
            try:
                os.unlink(sc_path)  # 清理脚本
            except OSError:
                pass
        return self._format_joern_output(out, func_name)  # 解析并格式化

    @staticmethod
    def _format_joern_output(output, func_name):
        """S3: 解析 joern-cli 输出, 截取调用者函数体作为上下文(限行数/函数数)。

        joern 输出按 ===METHOD=== / ===CALLERS=== / ===CALLEES=== 分段;
        每段为 JSON 数组(method 对象含 name/fullName/code 等字段)。
        """
        import json as _json  # 局部导入避免与模块 json 冲突
        lines = []  # 收集上下文行
        # 按 === 标记分段
        parts = {"METHOD": "", "CALLERS": "", "CALLEES": ""}
        cur = None
        for ln in output.splitlines():
            if ln.strip() == "===METHOD===":
                cur = "METHOD"
            elif ln.strip() == "===CALLERS===":
                cur = "CALLERS"
            elif ln.strip() == "===CALLEES===":
                cur = "CALLEES"
            elif cur:
                parts[cur] += ln + "\n"
        # 解析调用者(过程间上下文核心: 谁调用了漏洞函数)
        callers_raw = parts["CALLERS"].strip()
        callers = []
        if callers_raw and callers_raw not in ("", "[]"):
            try:
                callers = _json.loads(callers_raw)
            except _json.JSONDecodeError:
                callers = []
        if callers:  # 有调用者
            lines.append(f"// Callers of vulnerable function '{func_name}':")
            for c in callers[:5]:  # 最多 5 个调用者
                if isinstance(c, dict):
                    cn = c.get("name") or c.get("fullName") or "<unknown>"
                    code = c.get("code") or c.get("body") or ""
                    if code:  # 有函数体
                        lines.append(f"// --- caller: {cn} ---")
                        lines.extend(code.splitlines()[:40])  # 每个最多 40 行
        # 解析被调用者(数据流线索: 漏洞函数调了什么)
        callees_raw = parts["CALLEES"].strip()
        callees = []
        if callees_raw and callees_raw not in ("", "[]"):
            try:
                callees = _json.loads(callees_raw)
            except _json.JSONDecodeError:
                callees = []
        if callees:
            lines.append(f"// Functions called by '{func_name}':")
            for c in callees[:10]:  # 列名即可
                if isinstance(c, dict):
                    cn = c.get("name") or c.get("fullName") or "<unknown>"
                    lines.append(f"//   - {cn}")
        return "\n".join(lines) if lines else ""

    def root_cause_analysis(self, sample):
        """S3 根因分析: 真实 MONO 式迭代循环(AnalysisAgent ↔ ContextAgent) + 行号定位。

        v2 增强(正确率/可审计性):
            - 行号定位: 函数体带行号展示(1-based 函数内相对行号), 要求输出
              vulnerable_line_numbers; 换算为文件级行号(相对行号+函数起始行-1)
              并与锚点弱标签(weak_labels)交叉验证 —— 两套独立方法对同一漏洞
              行级定位的一致性是标签可信度的直接证据(论文可报告)。
            - 传播样本感知: 样本带 propagation 元数据(函数不在 diff 里)时,
              在 prompt 中说明传播上下文, 防止 LLM 因"函数未被补丁改动"
              而系统性误判 undecidable。

        迭代协议(对齐 MONO arXiv:2506.03651):
            1. AnalysisAgent 分析当前证据(漏洞函数+补丁+已补上下文),
               若可建立触发链 → 返回判定;
               若信息不足 → 输出 information_gaps=[{symbol, reason}]。
            2. ContextAgent 按缺口取上下文(Joern CPG 优先, 文本检索降级),
               有新上下文 → 追加进对话, 回到 1; 无新上下文 → 终止判定。
            3. 达 max_iter 仍无判定 → undecidable(对齐 MONO: 失败即不可判定)。

        返回:
            dict: {established, undecidable, chain, reasoning,
                   iterations, context_rounds, context_symbols, context_backend,
                   rca_rel_lines, rca_file_lines, line_overlap_with_weak}
        """
        before = sample.get("func_before", "") or ""  # 漏洞函数体
        patch = sample.get("cleaned_code_lines", "") or ""  # 补丁改动
        if not before or not patch:  # 信息不足 -> 不可判定
            return {"established": False, "undecidable": True,
                    "chain": [], "reasoning": "insufficient_context",
                    "iterations": 0, "context_rounds": 0,
                    "context_symbols": [], "context_backend": "none",
                    "rca_rel_lines": [], "rca_file_lines": [],
                    "line_overlap_with_weak": []}
        # v2: 带行号展示函数体(行号定位前提): 每行前缀 "N| "
        before_lines = before.splitlines()  # 函数体行数组
        numbered = "\n".join(f"{i}| {ln}" for i, ln in enumerate(before_lines, 1))
        # 函数在文件中的起始行(相对行号 → 文件级行号换算用)
        fobj = sample.get("function") or {}
        func_start = ((fobj.get("before") or {}).get("start_line")) or 0
        # 锚点弱标签行(交叉验证参照; 非弱信号样本无此数据)
        wl_lines = (sample.get("weak_labels") or {}).get("weak_label_lines") or []
        # v2: 传播样本说明(函数不在 diff 里 —— 不说明会被系统性判 undecidable)
        prop = sample.get("propagation")
        prop_note = ""
        if prop:
            prop_note = (
                f"\n\nContext: this function itself is NOT modified by the patch. "
                f"The patch adds a validation for variable '{prop.get('via_var')}' "
                f"in function '{prop.get('from_func')}' (propagation kind: "
                f"{prop.get('kind')}). Judge whether THIS function participates in "
                f"the vulnerable data path (e.g., it receives/trusts the unvalidated "
                f"input, or passes it onward to a sink).")
        system = (  # 系统提示: 根因分析专家(含迭代协议说明)
            "You are a vulnerability root-cause analyst. Given the vulnerable function (before patch) "
            "and the code changes, determine whether you can establish a concrete vulnerability "
            "trigger chain (input -> sink -> impact). Judge using BOTH the before-code and the patch: "
            "the patch typically REVEALS the missing check or dangerous pattern (e.g., a missing "
            "ownership/validation check, a missing bounds check, taint reaching a sink), so a "
            "vulnerability that becomes clear only after reading the patch is still decidable. "
            "A chain is established if you can identify: (1) attacker-controlled input, "
            "(2) the dangerous sink or the missing security check, and (3) the security impact. "
            "Mark undecidable ONLY if the security relevance cannot be verified from the given code "
            "(e.g., pure test/documentation changes, dependency or version bumps, refactors without "
            "security semantics), or the impact depends entirely on unprovided runtime/external state.\n\n"
            "ITERATIVE PROTOCOL: If your verdict depends on code NOT shown (e.g., a callee whose "
            "implementation you need, a caller that passes the input, a helper/type definition), "
            "do NOT guess. Instead set \"undecidable\": true AND list what you need in "
            "\"information_gaps\": [{\"symbol\": \"<function/type/variable name>\", \"reason\": \"...\"}]. "
            "The system will fetch that context and ask you again. Only mark undecidable WITHOUT gaps "
            "when no additional code could change your verdict."
        )
        user = (  # 用户提示: 带行号的 before 函数 + 补丁改动(+传播说明)
            f"Vulnerable function (before; each line prefixed 'N| ' where N is its "
            f"1-based line number within the function):\n{numbered[:7000]}\n\n"
            f"Patch changes:\n{patch[:3000]}\n"
            f"{prop_note}\n\n"
            "CRITICAL OUTPUT FORMAT: Output the JSON object FIRST — absolutely no "
            "prose, analysis, markdown, or code fences before or after it. Keep each "
            "'chain' step to ONE short sentence and 'reasoning' to one sentence. "
            "Output ONLY JSON: "
            '{"root_cause_established": <bool>, "undecidable": <bool>, '
            '"information_gaps": [{"symbol": "<name>", "reason": "<short>"}], '
            '"chain": ["<step1>", "..."], '
            '"vulnerable_line_numbers": [<N>, ...], "reasoning": "<short>"}\n'
            "vulnerable_line_numbers: 1-based line numbers N (within the function) of the "
            "lines that participate in the vulnerability (taint source, sink, or the "
            "location where a check is missing)."
        )
        msgs = [{"role": "system", "content": system},
                {"role": "user", "content": user}]
        context_rounds = 0  # 已补上下文的轮数
        context_symbols = []  # 已补过的符号(避免重复补)
        context_backend = "none"  # 使用的后端(joern/text/none)
        parsed_any = False  # 是否曾成功解析过模型 JSON(区分"输出故障"与"判定不可判定")

        def _finalize(est, und, chain, reasoning, it, rel_lines):
            """收尾(所有判定终止路径共用): 相对行号→文件级行号+弱标签交叉验证。"""
            file_lines = sorted({func_start + n - 1 for n in rel_lines}) \
                if (func_start and rel_lines) else []  # 文件级行号
            overlap = sorted(set(file_lines) & set(wl_lines)) \
                if (file_lines and wl_lines) else []  # 与弱标签交集
            return {"established": est, "undecidable": und,
                    "chain": chain, "reasoning": reasoning,
                    "iterations": it + 1, "context_rounds": context_rounds,
                    "context_symbols": context_symbols,
                    "context_backend": context_backend,
                    "rca_rel_lines": rel_lines,  # 函数内相对行号
                    "rca_file_lines": file_lines,  # 文件级行号
                    "line_overlap_with_weak": overlap}  # 与弱标签交集行

        for it in range(self.max_iter):  # 迭代上限(真实多轮)
            # v3.2: 分段输出窗口 — 首轮 max_tokens=1024 与历史缓存键一致,
            # 已成功样本直接命中旧缓存(零成本); 首轮解析失败(实测 91% 是
            # 输出超长被 1024 截断) → 后续轮次用 2500 大窗口重调。缓存键材料
            # 含 max_tokens, 大窗口调用自动 miss 走真实 API, 无需清缓存。
            rca_max_tokens = 1024 if it == 0 else 2500
            # v4: validator 校验 RCA 响应是否可被业务层解析(JSON 合法性),
            # 坏响应不写缓存 + 坏缓存命中时删除并重调(存量坏缓存自愈)
            out = self._chat(msgs, temperature=0.2,
                             max_tokens=rca_max_tokens,
                             validator=lambda c: bool(self._extract_json(c)))
            if out is None:  # API 级故障(401/网络/限流耗尽) ≠ 不可判定
                # 返回 undecidable=None(状态未知), 由 filter() 放行并标 llm_error,
                # 防止基础设施故障伪装成"LLM 判定"而静默丢弃整个数据集
                return {"established": False, "undecidable": None,
                        "chain": [], "reasoning": "llm_api_error",
                        "iterations": it + 1, "context_rounds": context_rounds,
                        "context_symbols": context_symbols,
                        "context_backend": context_backend,
                        "rca_rel_lines": [], "rca_file_lines": [],
                        "line_overlap_with_weak": []}
            obj = self._extract_json(out)  # 解析
            if not obj:  # 有输出但解析失败 → 再给一轮(重试一次仍失败则终止)
                continue
            parsed_any = True  # 至少成功解析过一次(后续耗尽才可信为"判定")
            est = bool(obj.get("root_cause_established", False))
            und = bool(obj.get("undecidable", True))
            chain = obj.get("chain", []) or []
            reasoning = obj.get("reasoning", "")
            gaps = obj.get("information_gaps", []) or []  # AnalysisAgent 报告的缺口
            # v2: 解析行号(函数内相对行号; 越界/非整数丢弃)
            rel_lines = []
            for x in (obj.get("vulnerable_line_numbers") or []):
                try:
                    n = int(x)  # 转 int
                except (TypeError, ValueError):
                    continue  # 非法值丢弃
                if 1 <= n <= len(before_lines):  # 函数体内
                    rel_lines.append(n)
            rel_lines = sorted(set(rel_lines))  # 去重排序
            # 已判定且无缺口 → 直接返回(成功路径)
            if (not und) and est:
                return _finalize(True, False, chain, reasoning, it, rel_lines)
            # 未判定且有缺口 → ContextAgent 补上下文后继续迭代
            new_syms = []  # 本轮待补符号(过滤已补过的)
            for g in gaps if isinstance(gaps, list) else []:
                sym = (g.get("symbol") if isinstance(g, dict) else str(g)) or ""
                sym = sym.strip()
                if sym and sym not in context_symbols:
                    new_syms.append(g)
            if new_syms and it < self.max_iter - 1:  # 还有迭代余量
                ctx, backend = self._fetch_context(sample, new_syms)  # S2 取上下文
                if ctx:  # 拿到新上下文 → 追加对话, 进入下一轮
                    for g in new_syms:  # 记录已补符号
                        sym = (g.get("symbol") if isinstance(g, dict) else str(g)) or ""
                        if sym:
                            context_symbols.append(sym)
                    context_rounds += 1  # 补上下文轮数
                    context_backend = backend  # 实际后端(Joern 失败降级 text 时如实记录)
                    msgs.append({"role": "assistant", "content": out})  # 保留分析轨迹
                    msgs.append({"role": "user", "content":
                                 f"Additional context (fetched for your gaps):\n{ctx[:4000]}\n\n"
                                 "Now re-analyze with this context and output the same JSON format."})
                    continue
            # 无缺口/无新上下文/明确不可判定 → 以当前判定终止
            # 归一化: 未建立触发链(est=False)本质上即不可判定, 保守按 undecidable 处理
            und = und or (not est)
            return _finalize(est, und, chain, reasoning, it, rel_lines)
        # 迭代耗尽仍无果:
        #   - 曾成功解析过 → 真实"迭代耗尽", 对齐 MONO 视为 undecidable
        #   - 全程未解析成功 → 模型输出畸形/截断(输出质量故障 ≠ 判定不可判定),
        #     标 undecidable=None 交由 filter() 放行并记 llm_error,
        #     防止基础设施故障伪装成"LLM 判定"而静默丢样本(与 API 故障同语义)
        if not parsed_any:
            return {"established": False, "undecidable": None,
                    "chain": [], "reasoning": "llm_output_unparseable",
                    "iterations": self.max_iter, "context_rounds": context_rounds,
                    "context_symbols": context_symbols, "context_backend": context_backend,
                    "rca_rel_lines": [], "rca_file_lines": [],
                    "line_overlap_with_weak": []}
        return {"established": False, "undecidable": True,
                "chain": [], "reasoning": "iteration_exhausted",
                "iterations": self.max_iter, "context_rounds": context_rounds,
                "context_symbols": context_symbols, "context_backend": context_backend,
                "rca_rel_lines": [], "rca_file_lines": [],
                "line_overlap_with_weak": []}

    def filter(self, sample):
        """对单样本做完整 LLM 过滤判定。

        A1 修复: mock 模式诚实化 — 无 API key 时不假装做了 S1 分类/S3 根因分析,
        直接标注 llm_unfiltered=True 放行(keep=True), classification/root_cause 置 None,
        让下游与论文读者明确知道"该样本未经 LLM 过滤"。原实现 mock 会返回伪造的
        "Security Fix / confidence=0.5" 占位, 误导以为做过分析。

        返回:
            dict: {keep, label_corrected, undecidable, classification,
                   root_cause, llm_mock, llm_unfiltered}
            keep=True 表示保留该样本。
        """
        # A1: mock 模式诚实化 — 不调用真实分类/根因, 直接标注未过滤并放行
        if self.mock:
            return {
                "keep": True,  # 放行(pipeline 端到端可跑)
                "label_corrected": False,  # 未做分类, 不纠正
                "undecidable": None,  # 未做根因分析, 状态未知(非 True/False)
                "classification": None,  # 未做 S1 语义分类
                "root_cause": None,  # 未做 S3 根因分析
                "llm_mock": True,
                "llm_unfiltered": True,  # 诚实标注: 该样本未经任何 LLM 过滤
            }
        cls = self.classify_patch(sample)  # S1 分类
        rca = self.root_cause_analysis(sample)  # S3 根因
        # API 级故障检测: 分类无有效输出 或 根因分析报 llm_api_error
        # → 不做任何丢弃判定(故障≠判定), 放行并诚实标注 llm_error/llm_unfiltered
        api_error = (cls["label"] is None) or (rca.get("undecidable") is None)
        if api_error:
            return {
                "keep": True,  # 故障放行(不能因基础设施故障丢数据)
                "label_corrected": False,  # 未做成判定
                "undecidable": None,  # 状态未知
                "classification": cls,  # 原样返回(供诊断)
                "root_cause": rca,
                "llm_mock": False,
                "llm_unfiltered": True,  # 诚实标注: 该样本未经有效 LLM 过滤
                "llm_error": True,  # API 故障标记(区分 mock 与故障)
                "consistency": None,  # 故障时无法做一致性验证
            }
        keep = True  # 默认保留
        # 规则1: 非安全修复 -> 丢弃(纠正误标)
        if cls["label"] is not None and cls["label"] != LABEL_SECURITY:
            keep = False
        # 规则2: 置信度过低(有判定但不稳) -> 丢弃(避免噪声标签); mock 已在上面早返, 不会走到这
        if cls["label"] is not None and cls["confidence"] < self.confidence:
            keep = False
        # 规则3: 不可判定 -> 丢弃(对齐 MONO)
        # v2.1.4: 传播样本例外 —— 当 LLM 高置信判 Security(多数票一致,
        # conf≥llm_confidence_threshold) 但 RCA 因"函数本身不直接含漏洞行"判
        # undecidable 时, 这是传播函数的典型场景(漏洞在调用方/路由层).
        # 直接丢弃会系统性损失 missing-auth 类样本.
        # 保留为 rca_status=propagation_candidate, 行号可能为空但样本是安全修复.
        # v3: 硬编码 0.9 → self.confidence — 与规则2 用同一把尺子,
        # 避免"规则2 已降到 0.66、规则3 仍要求 0.9 全票"的隐性双标准
        if rca["undecidable"]:
            sec_high_conf = (cls["label"] == LABEL_SECURITY and
                             cls["confidence"] >= self.confidence)
            if sec_high_conf:
                keep = True  # 传播候选: 保留, 但标记 RCA 未定位行号
                rca = dict(rca)  # 复制避免修改原 dict
                rca["rca_status"] = "propagation_candidate"
                rca["undecidable"] = False  # 不再标记不可判定
            else:
                keep = False
        # v2: 一致性验证(S1 分类 vs S3 根因; RCA 行号 vs 锚点弱标签) ——
        # 只记录证据不改判定(判定规则不变, 保证与 v1 结果可比, 消融实验可分离)
        s1_security = (cls["label"] == LABEL_SECURITY)  # S1 判为安全修复
        s3_security = bool(rca.get("established"))  # S3 建立触发链
        s1_s3 = (s1_security == s3_security)  # 两 Agent 结论一致
        # RCA 行号 vs 弱标签: Jaccard 一致率(两套独立方法行级定位的交叉证据)
        rca_fl = rca.get("rca_file_lines") or []
        wl = (sample.get("weak_labels") or {}).get("weak_label_lines") or []
        if rca_fl and wl:  # 双方都有行级定位才可算
            union = set(rca_fl) | set(wl)  # 并集
            inter = set(rca_fl) & set(wl)  # 交集
            jaccard = round(len(inter) / len(union), 3) if union else None
        else:
            jaccard = None  # 不可计算(非弱信号样本或 RCA 未给行号)
        return {
            "keep": keep,
            "label_corrected": cls["label"] != LABEL_SECURITY if cls["label"] else False,
            "undecidable": rca["undecidable"],
            "classification": cls,
            "root_cause": rca,
            "llm_mock": False,
            "llm_unfiltered": False,  # 真实过滤过
            "llm_error": False,  # 无 API 故障
            "consistency": {  # v2: 一致性证据(供 DQ 报告/论文)
                "s1_s3_agree": s1_s3,  # 分类与根因结论一致(True/False)
                "rca_weak_jaccard": jaccard,  # RCA 行号与弱标签 Jaccard(None=不可算)
                "rca_lines_given": bool(rca_fl),  # RCA 是否给出了行级定位
            },
        }
