"""NVD 解析模块: 从本地 NVD JSON 中筛选"带 GitHub patch 补丁"的 CVE, 并提取元数据。

输出每条记录包含:
    cve_id / published / cvss(version,score,severity,vector) / cwes / description
    repo_owner / repo_name / commit_sha / patch_url / all_refs

设计要点:
1. 优先选取"直连 commit SHA"的链接(最稳), 其次 PR 内的 commit, 再 compare/release。
   参考 BigVul/MegaVul: 它们都用 CVE references 里的 GitHub commit 链接定位 diff。
2. 大文件(约 250MB/年)按年逐个解析并提取子集, 控制峰值内存。
"""
import json  # 标准库: 解析 JSON
import re  # 标准库: 正则解析 GitHub URL
from pathlib import Path  # 标准库: 路径

from .config import detect_language  # 复用语言推断(用于初步统计)

# GitHub commit 直链正则: owner/repo/commit/<sha> 或 owner/repo/pull/N/commits/<sha>
#   - 兼容 pull request 内单 commit 链接(含 sha 最稳)
#   - compare 链接单独处理
#   - 注意 commits? 兼容单/复数: GitHub PR 内 commit 的标准形式是
#     /pull/N/commits/<sha>(复数), 旧正则只认 /commit/ 会让这类引用全部失配漏收
_COMMIT_RE = re.compile(
    r"github\.com/(?P<owner>[^/\s]+)/(?P<repo>[^/\s]+)"
    r"(?:/(?:pull|prs)/\d+)?/commits?/(?P<sha>[0-9a-fA-F]{7,40})"
)
# GitHub compare 直链正则: owner/repo/compare/<base>...<head> 取 head 为 patch sha
_COMPARE_RE = re.compile(
    r"github\.com/(?P<owner>[^/\s]+)/(?P<repo>[^/\s]+)/compare/(?P<base>[0-9a-fA-F]+)\.{2,3}(?P<head>[0-9a-fA-F]+)"
)


def parse_github_commit_url(url):
    """从一条 GitHub URL 中解析出 (owner, repo, sha, url_type)。

    参数:
        url: references 里的某条 URL 字符串。
    返回:
        dict 或 None: 解析成功返回 {owner,repo,sha,type}; 失败返回 None。
        type 取值: 'commit'(直连) / 'pr_commit'(PR 内 commit) / 'compare'(对比链接)。
    """
    if not url or "github.com" not in url:  # 非 GitHub 链接直接跳过
        return None
    m = _COMMIT_RE.search(url)  # 尝试匹配 commit 直链
    if m:  # 命中 commit 链接
        # 若 URL 里出现 /pull/, 归为 pr_commit, 否则为 commit
        utype = "pr_commit" if "/pull/" in url or "/prs/" in url else "commit"
        return {  # 返回解析结果
            "owner": m.group("owner"),
            "repo": m.group("repo"),
            "sha": m.group("sha"),
            "type": utype,
        }
    m = _COMPARE_RE.search(url)  # 尝试匹配 compare 链接
    if m:  # 命中 compare 链接: 取 head(修复后) sha
        return {
            "owner": m.group("owner"),
            "repo": m.group("repo"),
            "sha": m.group("head"),  # 用 head 作为 patch commit
            "type": "compare",
        }
    return None  # 都不匹配(如 issue/PR 主页/release 无 sha)


def _pick_best_patch(refs):
    """从一组 references 里挑选"最可靠"的 GitHub patch 链接。

    可靠性排序: commit 直链 > pr_commit > compare > release。
    参数:
        refs: 单条 CVE 的 references 列表(每个含 url/tags)。
    返回:
        dict 或 None: 解析出的 patch 信息。
    """
    candidates = []  # 收集所有可解析的候选
    for r in refs or []:  # 遍历每条引用
        tags = r.get("tags") or []  # 该引用的标签列表
        if "Patch" not in tags and "Vendor Advisory" not in tags:  # 非补丁/非厂商公告跳过
            # 宽松一点: 即便没标 Patch, 若是 commit 直链也尝试(很多 NVD 没打 tag)
            pass
        parsed = parse_github_commit_url(r.get("url", ""))  # 解析 URL
        if parsed:  # 解析成功
            # 优先级权重: commit=3, pr_commit=2, compare=1
            weight = {"commit": 3, "pr_commit": 2, "compare": 1}.get(parsed["type"], 0)
            has_patch_tag = 1 if "Patch" in tags else 0  # 有 Patch 标签额外加权
            candidates.append((weight + has_patch_tag, parsed))
    if not candidates:  # 没有可解析的 GitHub 链接
        return None
    # 按权重降序, 取最高者(并列取第一个)
    candidates.sort(key=lambda x: x[0], reverse=True)
    return candidates[0][1]


def _extract_cvss(cve_obj):
    """从 CVE 对象的 metrics 字段提取最优先的 CVSS 向量与分数。

    优先级: CVSS v3.1 > v3.0 > v2。返回字典含 version/score/severity/vector。
    参数:
        cve_obj: 单条 CVE 的 dict(即 vulnerabilities[i]["cve"])。
    返回:
        dict: CVSS 摘要。
    """
    metrics = cve_obj.get("metrics") or {}  # 取 metrics 字段
    # 各版本字段名: v3.1/v3.0/v2, 取第一个非空列表的第一个元素
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        arr = metrics.get(key) or []  # 该版本的指标列表
        if arr:  # 存在该版本
            first = arr[0]  # 取第一条
            cvss_data = first.get("cvssData", {})  # CVSS 数据
            return {  # 返回摘要
                "version": ver,
                "base_score": cvss_data.get("baseScore"),
                "base_severity": (cvss_data.get("baseSeverity")
                                  or first.get("baseSeverity")),
                "vector": cvss_data.get("vectorString"),
                "source": first.get("source"),
                "type": first.get("type"),
            }
    return {"version": None, "base_score": None, "base_severity": None, "vector": None}


def _extract_cwes(cve_obj):
    """提取该 CVE 关联的 CWE 列表(去重, 保留顺序)。

    参数:
        cve_obj: 单条 CVE 的 dict。
    返回:
        list[str]: 如 ['CWE-79', 'CWE-20']; 无则空列表。
    """
    seen = []  # 去重保序容器
    for w in cve_obj.get("weaknesses") or []:  # 遍历 weaknesses 数组
        for d in w.get("description") or []:  # 每个 weakness 有多语言描述
            val = (d.get("value") or "").strip()  # 取值, 如 "CWE-79"
            if val and val not in seen and val.upper() != "NVD-CWE-OTHER":
                # 过滤掉 NVD 占位符 NVD-CWE-OTHER(无具体 CWE 含义)
                seen.append(val)
    return seen  # 返回去重后的 CWE 列表


def _extract_description(cve_obj):
    """提取英文描述(NVD 的 en 描述是规范来源)。

    参数:
        cve_obj: 单条 CVE 的 dict。
    返回:
        str 或 None: 英文描述文本。
    """
    for d in cve_obj.get("descriptions") or []:  # 遍历多语言描述
        if d.get("lang") == "en":  # 取英文
            return (d.get("value") or "").strip()
    return None  # 没有英文则返回 None


def cve_to_record(cve_obj):
    """把单条 NVD CVE 对象转成我们需要的记录(不含 patch 解析)。

    参数:
        cve_obj: vulnerabilities[i]["cve"]。
    返回:
        dict: 基础记录(待补 patch 字段)。
    """
    return {
        "cve_id": cve_obj.get("id"),  # CVE 编号, 如 CVE-2023-0028
        "published": cve_obj.get("published"),  # CVE 公布时间 ISO 字符串
        "last_modified": cve_obj.get("lastModified"),  # 最后修改时间
        "vuln_status": cve_obj.get("vulnStatus"),  # 漏洞状态
        "cvss": _extract_cvss(cve_obj),  # CVSS 摘要
        "cwes": _extract_cwes(cve_obj),  # CWE 列表
        "description": _extract_description(cve_obj),  # 英文描述
        "all_refs": [r.get("url") for r in (cve_obj.get("references") or [])],  # 全部引用 URL
    }


def iter_patch_cves(nvd_paths, max_count=None):
    """流式遍历多个 NVD JSON 文件, 产出"带 GitHub patch"的 CVE 记录。

    参数:
        nvd_paths: NVD 文件路径列表。
        max_count: 可选, 最多产出多少条(冒烟测试用)。
    生成:
        dict: 已补 patch 字段的完整记录。
    """
    yielded = 0  # 已产出计数
    for path in nvd_paths:  # 逐个文件解析
        p = Path(path)
        if not p.exists():  # 文件不存在跳过
            continue
        with open(p, "r", encoding="utf-8") as f:  # 打开(整文件读入内存, 约 250MB/年)
            data = json.load(f)  # 解析整文件
        vulns = data.get("vulnerabilities") or []  # 取 vulnerabilities 数组
        for v in vulns:  # 遍历每条漏洞
            cve_obj = v.get("cve") or {}  # 取 cve 字段
            patch = _pick_best_patch(cve_obj.get("references") or [])  # 选最佳 patch 链接
            if not patch:  # 没有 GitHub patch 链接则跳过(本数据集只收带补丁的)
                continue
            rec = cve_to_record(cve_obj)  # 转基础记录
            rec["repo_owner"] = patch["owner"]  # 补: 仓库 owner
            rec["repo_name"] = patch["repo"]  # 补: 仓库名
            rec["commit_sha"] = patch["sha"]  # 补: commit SHA
            rec["patch_url"] = f"https://github.com/{patch['owner']}/{patch['repo']}/commit/{patch['sha']}"
            rec["patch_ref_type"] = patch["type"]  # 补: 链接类型
            yield rec  # 产出该记录(生成器, 节省内存)
            yielded += 1
            if max_count and yielded >= max_count:  # 达到上限则停止
                return
        del data  # 显式释放该年份数据内存
