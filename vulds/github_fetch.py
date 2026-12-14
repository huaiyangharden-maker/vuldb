"""GitHub 抓取模块: 获取 commit 元数据与 unified diff, 并解析出 before/after 文件内容。

三条数据通路:
1. API: GET /repos/{owner}/{repo}/commits/{sha}        -> commit 元数据(时间/作者/parents)
2. API: GET /repos/{owner}/{repo}/commits/{sha}(.diff)  -> unified diff 文本
3. RAW: https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{path}  -> 该 sha 下整文件全文

为什么 RAW 全文: 函数级 before/after 需要文件完整函数边界, 仅靠 diff hunk 无法切函数。
为什么走 raw.githubusercontent: 它对匿名公开仓库更宽松, 不占用 api.github.com 配额。

工程要点:
- 磁盘缓存(cache_dir): 同一 (owner,repo,sha) 多 CVE 共用(如 usememos 多 CVE 同 commit)。
- 限流感知: 读 X-RateLimit-Remaining, 不足则 sleep 到 reset。
- 重试退避: 403/429/5xx 指数退避 max_retries 次。
"""
import base64  # 标准库: 解码 API contents 端点返回的 base64
import hashlib  # 标准库: 生成缓存键
import json  # 标准库: 读写缓存 JSON
import os  # 标准库: 路径操作/原子替换
import threading  # 标准库: 并行抓取时的线程安全(节流锁/线程本地 session)
import time  # 标准库: sleep
from pathlib import Path  # 标准库: 路径

import requests  # 第三方: HTTP 请求

from .config import PROJECT_ROOT  # 工程根目录(用于默认缓存路径)

GITHUB_API = "https://api.github.com"  # GitHub REST API 根地址
RAW_BASE = "https://raw.githubusercontent.com"  # GitHub raw 文件根地址


class GitHubClient:
    """GitHub 客户端: 封装认证/限流/重试/缓存(线程安全, 支持并行抓取)。

    线程安全设计(并行化前提, 不降低正确率):
    - session 线程本地化: requests.Session 官方不保证线程安全,
      每线程独立 session(连接池隔离, 无共享可变状态)。
    - 预约式节流: 锁内只"预约"全局时间片(sleep 在锁外),
      保证全局请求间隔 >= delay 的同时让网络传输真正并行。
    - 原子缓存写: 先写临时文件再 os.replace, 并发写同键不损坏。
    """

    def __init__(self, token=None, cache_dir=None, delay=0.5, max_retries=3):
        """构造客户端。

        参数:
            token: GitHub 个人访问令牌(可选, 无则匿名, 配额 60/小时)。
            cache_dir: 缓存目录(可选, 默认工程根/output/_cache)。
            delay: 每次请求最小间隔秒(礼貌限流, 全局生效)。
            max_retries: 失败重试次数。
        """
        self.token = (token or "").strip() or None  # 去空白, 空则 None
        self.delay = delay  # 请求间最小间隔(全局)
        self.max_retries = max_retries  # 最大重试次数
        self.cache_dir = Path(cache_dir or (PROJECT_ROOT / "output" / "_cache"))
        self.cache_dir.mkdir(parents=True, exist_ok=True)  # 确保缓存目录存在
        self._last_request_ts = 0.0  # 上次请求的"预约时间片"(全局)
        self._throttle_lock = threading.Lock()  # 节流锁(保护预约时间片)
        self._local = threading.local()  # 线程本地存储(每线程独立 session)
        # 基础请求头模板: 各线程 session 初始化时拷贝
        self._base_headers = {"User-Agent": "vulds-dataset-builder",
                              "Accept": "application/vnd.github+json"}
        if self.token:  # 有 token 则加上授权头
            self._base_headers["Authorization"] = f"Bearer {self.token}"

    def _session(self):
        """获取当前线程的 session(懒初始化, 线程隔离)。

        requests.Session 非线程安全 → 每线程一份(连接池独立)。
        """
        sess = getattr(self._local, "session", None)  # 取本线程 session
        if sess is None:  # 尚未初始化
            sess = requests.Session()  # 新建
            sess.headers.update(self._base_headers)  # 拷贝基础头
            self._local.session = sess  # 存入线程本地
        return sess  # 返回本线程 session

    def _cache_key(self, *parts):
        """根据多个字符串生成缓存文件路径(用 sha1 摘要避免文件名超长/非法字符)。

        参数:
            *parts: 拼接成键的各部分(如 'commit', owner, repo, sha)。
        返回:
            Path: 缓存文件路径(.json 扩展名)。
        """
        raw = "|".join(str(p) for p in parts)  # 用竖线拼接
        h = hashlib.sha1(raw.encode("utf-8")).hexdigest()  # sha1 摘要
        return self.cache_dir / f"{h}.json"  # 返回 .json 路径

    def _load_cache(self, key):
        """读取缓存; 命中返回 dict, 未命中返回 None。"""
        if not key.exists():  # 缓存文件不存在
            return None
        try:
            with open(key, "r", encoding="utf-8") as f:  # 读取
                return json.load(f)
        except Exception:
            return None  # 缓存损坏则当未命中

    def _save_cache(self, key, data):
        """写入缓存(原子写); 失败静默(缓存非关键)。

        原子性: 先写临时文件再 os.replace —— 并发写同键时,
        读者要么看到旧值要么看到完整新值, 不会读到半截 JSON。
        """
        try:
            tmp = key.with_suffix(".tmp")  # 临时文件路径
            with open(tmp, "w", encoding="utf-8") as f:  # 先写临时文件
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, key)  # 原子替换(Windows/Linux 均原子)
        except Exception:
            pass  # 缓存写失败不影响主流程

    def _throttle(self):
        """预约式节流: 全局请求间隔 >= delay, 且 sleep 在锁外(传输可并行)。

        实现: 锁内计算本请求应执行的时间片并"预约"(推进全局时间戳),
        锁外 sleep 到预约点 —— 多线程同时到达时各自领到不同时间片,
        网络传输阶段互不阻塞(并行收益), 全局速率仍受控(不降正确率)。
        """
        with self._throttle_lock:  # 领取全局时间片
            now = time.time()  # 当前时刻
            scheduled = max(self._last_request_ts + self.delay, now)  # 本请求预约时刻
            self._last_request_ts = scheduled  # 推进全局时间片
        wait = scheduled - now  # 需要等待的时长
        if wait > 0:  # 有等待 → 锁外睡(不阻塞其他线程领片)
            time.sleep(wait)

    def _request(self, url, headers=None, params=None, is_raw=False):
        """带重试退避与限流感知的 GET 请求。

        参数:
            url: 请求 URL。
            headers: 额外请求头(覆盖默认)。
            params: 查询参数。
            is_raw: True 表示走 raw.githubusercontent(不解析限流头, 返回文本)。
        返回:
            requests.Response 对象。
        """
        merged = {}  # 合并头
        if headers:  # 调用方额外头
            merged.update(headers)
        attempt = 0  # 重试计数
        while True:  # 重试循环
            self._throttle()  # 节流(预约式, 锁外睡)
            try:
                resp = self._session().get(url, headers=merged, params=params, timeout=10)  # 本线程 session
            except requests.RequestException as e:  # 网络异常
                attempt += 1
                if attempt > self.max_retries:  # 超出重试上限
                    raise
                time.sleep(2 ** attempt * 0.5)  # 指数退避
                continue
            # 限流感知(仅 API 主机): 若剩余配额为 0, 睡到 reset 时间
            if not is_raw:  # API 请求才看限流头
                remaining = resp.headers.get("X-RateLimit-Remaining")
                if remaining is not None and int(remaining) <= 1 and resp.status_code in (200, 403):
                    reset = int(resp.headers.get("X-RateLimit-Reset") or 0)
                    wait = max(0, reset - int(time.time()) + 1)
                    # 受重试上限约束并计入 attempt: 匿名配额耗尽(403+remaining=0)
                    # 时旧代码不计重试数, 会无限"睡到 reset→再 403→再睡"挂死线程
                    if 0 < wait < 3700 and attempt < self.max_retries:
                        time.sleep(wait)
                        attempt += 1
                        continue  # 等待后重试
            if resp.status_code in (403, 429) and attempt < self.max_retries:
                # 二级限流(如二次限流/abuse): 退避重试
                time.sleep(2 ** attempt)
                attempt += 1
                continue
            if 500 <= resp.status_code < 600 and attempt < self.max_retries:
                # 服务器错误: 退避重试
                time.sleep(2 ** attempt)
                attempt += 1
                continue
            return resp  # 正常或不可恢复则返回

    def get_commit_meta(self, owner, repo, sha):
        """获取 commit 元数据(时间/message/parents)。带缓存。

        返回:
            dict: {sha, date, message, parent_sha, author} 或 None(失败/不存在)。
        """
        key = self._cache_key("meta", owner, repo, sha)  # 缓存键
        cached = self._load_cache(key)  # 读缓存
        if cached is not None:
            return cached  # 命中直接返回
        url = f"{GITHUB_API}/repos/{owner}/{repo}/commits/{sha}"  # API 地址
        resp = self._request(url)  # 发请求
        if resp.status_code != 200:  # 失败
            return None
        j = resp.json()  # 解析 JSON
        # commit 提交时间(committer.date)最贴近代码落地时间
        commit_obj = j.get("commit") or {}
        cdate = (commit_obj.get("committer") or {}).get("date")
        parent_sha = None  # 父 commit sha
        parents = j.get("parents") or []
        if parents:  # 普通 commit 有 1 个父; merge 有多个(本数据集多收普通 commit)
            parent_sha = parents[0].get("sha")
        meta = {
            "sha": j.get("sha"),  # 完整 sha
            "date": cdate,  # commit 提交时间 ISO 字符串
            "message": (commit_obj.get("message") or "").strip(),  # commit message
            "parent_sha": parent_sha,  # 父 commit sha(用于取 before 全文)
            "author": (commit_obj.get("author") or {}).get("name"),  # 作者名
        }
        self._save_cache(key, meta)  # 写缓存
        return meta

    def get_commit_diff(self, owner, repo, sha):
        """获取该 commit 的 unified diff 文本(.diff 媒体类型)。带缓存。

        返回:
            str: unified diff 文本; 失败返回 None。
        """
        key = self._cache_key("diff", owner, repo, sha)  # 缓存键
        cached = self._load_cache(key)  # 读缓存
        if cached is not None and "text" in cached:
            return cached.get("text")
        url = f"{GITHUB_API}/repos/{owner}/{repo}/commits/{sha}"  # 同一端点
        # 用 Accept 头请求 .diff 媒体类型, 直接拿到 unified diff 文本
        resp = self._request(url, headers={"Accept": "application/vnd.github.v3.diff"})
        if resp.status_code != 200:  # 失败
            return None
        text = resp.text  # unified diff 全文
        self._save_cache(key, {"text": text})  # 写缓存
        return text

    def get_raw_file(self, owner, repo, sha, path):
        """获取某 sha 下指定路径的整文件全文。

        双通路: 先 raw.githubusercontent(快、不耗 API 配额); 失败回退 API contents 端点
        (走 api.github.com, 沙箱可达, 但耗配额)。任何网络异常均返回 None(不抛异常)。

        参数:
            sha: commit sha(或父 sha, 用于取 before)。
            path: 文件在仓库内的相对路径。
        返回:
            str: 文件全文; 失败返回 None。
        """
        key = self._cache_key("raw", owner, repo, sha, path)  # 缓存键
        cached = self._load_cache(key)
        if cached is not None and "text" in cached:
            return cached.get("text")
        # 通路1: raw.githubusercontent
        try:
            url = f"{RAW_BASE}/{owner}/{repo}/{sha}/{path}"  # raw 地址
            resp = self._request(url, is_raw=True)  # raw 请求
            if resp.status_code == 200:  # 成功
                text = resp.text  # 文件全文
                self._save_cache(key, {"text": text})  # 写缓存
                return text
        except requests.RequestException:  # 网络异常(如 DNS 解析失败)
            pass  # 落到通路2
        # 通路2: API contents 端点(返回 JSON, content 字段为 base64)
        try:
            url = f"{GITHUB_API}/repos/{owner}/{repo}/contents/{path}"
            resp = self._request(url, params={"ref": sha})  # 带 ref 查询参数
            if resp.status_code == 200:  # 成功
                j = resp.json()  # 解析 JSON
                b64 = j.get("content")  # base64 内容
                if b64:  # 有内容
                    text = base64.b64decode(b64).decode("utf-8", errors="replace")  # 解码
                    self._save_cache(key, {"text": text})  # 写缓存
                    return text
        except (requests.RequestException, ValueError):  # 网络或 JSON 异常
            pass
        return None  # 两条通路均失败


def parse_unified_diff(diff_text):
    """解析 unified diff 文本为结构化文件+hunk 列表。

    返回:
        list[dict]: 每项形如:
            {old_path, new_path, old_name, new_name, hunks:[{old_start,old_len,new_start,new_len,lines}]}
        lines 中每条: {'kind':' '|'-'|'+', 'content':原始行文本}
    """
    files = []  # 结果列表
    cur_file = None  # 当前正在处理的文件
    cur_hunk = None  # 当前正在处理的 hunk
    if not diff_text:  # 空 diff
        return files
    lines = diff_text.split("\n")  # 按行切
    i = 0
    n = len(lines)
    while i < n:  # 逐行扫描
        line = lines[i]
        if line.startswith("diff --git "):  # 新文件块开始
            if cur_file:  # 收尾上一个文件
                if cur_hunk:
                    cur_file["hunks"].append(cur_hunk)
                    cur_hunk = None
                files.append(cur_file)
            cur_file = {"old_path": None, "new_path": None,
                        "old_name": None, "new_name": None, "hunks": []}
            i += 1
            continue
        if cur_file is None:  # 还没进入文件块(跳过头部)
            i += 1
            continue
        if line.startswith("--- "):  # old 文件名行
            cur_file["old_path"] = line[4:].strip()
            # 去除 a/ b/ 前缀
            cur_file["old_name"] = cur_file["old_path"][2:] if cur_file["old_path"].startswith(("a/", "b/")) else cur_file["old_path"]
            i += 1
            continue
        if line.startswith("+++ "):  # new 文件名行
            cur_file["new_path"] = line[4:].strip()
            cur_file["new_name"] = cur_file["new_path"][2:] if cur_file["new_path"].startswith(("a/", "b/")) else cur_file["new_path"]
            i += 1
            continue
        if line.startswith("@@"):  # hunk 头: @@ -old_start,old_len +new_start,new_len @@
            if cur_hunk:  # 收尾上一个 hunk
                cur_file["hunks"].append(cur_hunk)
            # 解析两段范围
            import re as _re
            m = _re.search(r"-(\d+)(?:,(\d+))?\s*\+(\d+)(?:,(\d+))?", line)
            old_start = int(m.group(1)) if m else 0
            old_len = int(m.group(2)) if m and m.group(2) else 1
            new_start = int(m.group(3)) if m else 0
            new_len = int(m.group(4)) if m and m.group(4) else 1
            cur_hunk = {"old_start": old_start, "old_len": old_len,
                        "new_start": new_start, "new_len": new_len, "lines": []}
            i += 1
            continue
        if cur_hunk is not None and line:  # hunk 体内容行
            kind = line[0]  # 首字符: ' '/'-'/'+'
            if kind in (" ", "-", "+"):  # 正常 diff 行
                cur_hunk["lines"].append({"kind": kind, "content": line[1:]})
            elif line.startswith("\\"):  # \ No newline at end of file
                cur_hunk["lines"].append({"kind": "\\", "content": line[1:]})
            i += 1
            continue
        i += 1  # 其他行跳过
    if cur_file:  # 收尾最后一个文件
        if cur_hunk:
            cur_file["hunks"].append(cur_hunk)
        files.append(cur_file)
    return files


def fetch_commit_full(owner, repo, sha, client, code_filter=None):
    """一站式获取: commit 元数据 + diff + 每个变更代码文件的 before/after 全文。

    参数:
        owner/repo/sha: 仓库与 commit。
        client: GitHubClient 实例。
        code_filter: 可选函数(filename)->bool, True 才抓取该文件的 before/after 全文。
    返回:
        dict: {meta, files:[{old_name,new_name,lang,hunks, before_raw, after_raw}]}
              抓取失败返回 None。
    """
    meta = client.get_commit_meta(owner, repo, sha)  # 元数据
    if not meta:  # 元数据拿不到(可能是私有仓库/已删)
        return None
    diff_text = client.get_commit_diff(owner, repo, sha)  # diff 文本
    if not diff_text:  # diff 拿不到
        return None
    parsed = parse_unified_diff(diff_text)  # 解析 diff
    parent_sha = meta.get("parent_sha")  # 父 sha(用于 before)
    out_files = []  # 输出文件列表
    from .config import detect_language  # 延迟导入避免循环
    for pf in parsed:  # 遍历每个变更文件
        new_name = pf.get("new_name") or pf.get("new_path") or ""
        old_name = pf.get("old_name") or pf.get("old_path") or new_name
        lang = detect_language(new_name)  # 推断语言
        rec = {
            "old_name": old_name, "new_name": new_name,
            "lang": lang, "hunks": pf.get("hunks") or [],
            "before_raw": None, "after_raw": None,
        }
        # 仅对"代码文件"且通过过滤器才抓取全文(节省配额)
        if lang and (code_filter is None or code_filter(new_name)):
            if parent_sha and old_name:  # 修改/删除: before 取父版本
                rec["before_raw"] = client.get_raw_file(owner, repo, parent_sha, old_name)
            if new_name:  # 新增/修改: after 取本版本
                rec["after_raw"] = client.get_raw_file(owner, repo, sha, new_name)
        out_files.append(rec)
    return {"meta": meta, "files": out_files}
