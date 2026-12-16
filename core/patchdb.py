"""CVE-2026-142748 官方补丁数据库与修复版本基线。

数据来源：
- Microsoft Learn 2026-12 累积更新摘要表（learn.microsoft.com/dotnet/framework/release-notes/2026/12-08-december-cumulative-update）
- Microsoft Update Catalog（catalog.update.microsoft.com）
- Microsoft 支持文档（support.microsoft.com）
- 国内高校/CERT 安全通告（郑州轻工业大学、上海科技大学、上海师范大学、华为云）

每个 KB 包含：编号、适用操作系统、修复的 .NET 分支、Microsoft Update Catalog 搜索链接。
"""

# ---- 修复版本基线（System.Web.dll 文件版本） ----
FIXED_BASE = {
    "3.5":          (2, 0, 50727, 9192),
    "3.5_s2019":    (2, 0, 50727, 9077),
    "3.5_s2016":    (2, 0, 50727, 8990),
    "4.6-4.7":      (4, 7, 4152, 0),
    "4.8":          (4, 8, 4813, 0),
    "4.8.1":        (4, 8, 9366, 0),
    "4.8.1_26h2":   (4, 8, 10011, 0),
}

BRANCH_LABEL = {
    "3.5":          ".NET Framework 3.5",
    "3.5_s2019":    ".NET Framework 3.5 (Server 2019/Win10 1809)",
    "3.5_s2016":    ".NET Framework 3.5 (Server 2016/Win10 1607)",
    "4.6-4.7":      ".NET Framework 4.6.2 / 4.7 / 4.7.1 / 4.7.2",
    "4.8":          ".NET Framework 4.8",
    "4.8.1":        ".NET Framework 4.8.1",
    "4.8.1_26h2":   ".NET Framework 4.8.1 (Win11 26H2)",
}

# ---- KB 补丁包清单 ----
# key = (os_family, dotnet_branches)   值 = KB 信息
# os_family: "win11_26h2" / "win11_26h1" / "win11_25h2_24h2_srv2025" / "srv2022" /
#            "win10_22h2" / "win10_21h2" / "srv2019_win10_1809" / "srv2016_win10_1607"
# dotnet_branches: 覆盖的 .NET 分支列表

KB_DATABASE = {
    # ---- Windows 11 26H2 ----
    "KB5137299": {
        "os_family": "win11_26h2",
        "os_label": "Windows 11 26H2",
        "dotnet": ["3.5", "4.8.1_26h2"],
        "dotnet_label": ".NET Framework 3.5 和 4.8.1",
        "fixed_versions": {"3.5": (2, 0, 50727, 9192), "4.8.1_26h2": (4, 8, 10011, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137299",
        "support_url": "https://support.microsoft.com/help/5137299",
        "size_approx": "约 100 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows 11 26H1 ----
    "KB5137297": {
        "os_family": "win11_26h1",
        "os_label": "Windows 11 26H1",
        "dotnet": ["4.8.1"],
        "dotnet_label": ".NET Framework 4.8.1",
        "fixed_versions": {"4.8.1": (4, 8, 9366, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137297",
        "support_url": "https://support.microsoft.com/help/5137297",
        "size_approx": "约 90 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows 11 25H2 / 24H2 + Server 2025 ----
    "KB5137282": {
        "os_family": "win11_25h2_24h2_srv2025",
        "os_label": "Windows 11 25H2 / 24H2 / Server 2025",
        "dotnet": ["3.5", "4.8.1"],
        "dotnet_label": ".NET Framework 3.5 和 4.8.1",
        "fixed_versions": {"3.5": (2, 0, 50727, 9192), "4.8.1": (4, 8, 9366, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137282",
        "support_url": "https://support.microsoft.com/help/5137282",
        "size_approx": "约 95 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows Server 2022 (.NET 3.5 + 4.8) ----
    "KB5137287": {
        "os_family": "srv2022",
        "os_label": "Windows Server 2022",
        "dotnet": ["3.5", "4.8"],
        "dotnet_label": ".NET Framework 3.5 和 4.8",
        "fixed_versions": {"3.5": (2, 0, 50727, 9192), "4.8": (4, 8, 4813, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137287",
        "support_url": "https://support.microsoft.com/help/5137287",
        "size_approx": "约 80 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows Server 2022 (.NET 3.5 + 4.8.1) ----
    "KB5137284": {
        "os_family": "srv2022",
        "os_label": "Windows Server 2022",
        "dotnet": ["3.5", "4.8.1"],
        "dotnet_label": ".NET Framework 3.5 和 4.8.1",
        "fixed_versions": {"3.5": (2, 0, 50727, 9192), "4.8.1": (4, 8, 9366, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137284",
        "support_url": "https://support.microsoft.com/help/5137284",
        "size_approx": "约 95 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows Server 2022 组合包 ----
    "KB5139776": {
        "os_family": "srv2022",
        "os_label": "Windows Server 2022（组合）",
        "dotnet": ["3.5", "4.8", "4.8.1"],
        "dotnet_label": ".NET Framework 3.5, 4.8 和 4.8.1",
        "fixed_versions": {"3.5": (2, 0, 50727, 9192), "4.8": (4, 8, 4813, 0), "4.8.1": (4, 8, 9366, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5139776",
        "support_url": "https://support.microsoft.com/help/5139776",
        "size_approx": "约 175 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows 10 22H2 (.NET 3.5 + 4.8) ----
    "KB5137288": {
        "os_family": "win10_22h2",
        "os_label": "Windows 10 22H2",
        "dotnet": ["3.5", "4.8"],
        "dotnet_label": ".NET Framework 3.5 和 4.8",
        "fixed_versions": {"3.5": (2, 0, 50727, 9192), "4.8": (4, 8, 4813, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137288",
        "support_url": "https://support.microsoft.com/help/5137288",
        "size_approx": "约 79 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows 10 22H2 (.NET 3.5 + 4.8.1) ----
    "KB5137285": {
        "os_family": "win10_22h2",
        "os_label": "Windows 10 22H2",
        "dotnet": ["3.5", "4.8.1"],
        "dotnet_label": ".NET Framework 3.5 和 4.8.1",
        "fixed_versions": {"3.5": (2, 0, 50727, 9192), "4.8.1": (4, 8, 9366, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137285",
        "support_url": "https://support.microsoft.com/help/5137285",
        "size_approx": "约 93 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows 10 22H2 组合包 ----
    "KB5139773": {
        "os_family": "win10_22h2",
        "os_label": "Windows 10 22H2（组合）",
        "dotnet": ["3.5", "4.8", "4.8.1"],
        "dotnet_label": ".NET Framework 3.5, 4.8 和 4.8.1",
        "fixed_versions": {"3.5": (2, 0, 50727, 9192), "4.8": (4, 8, 4813, 0), "4.8.1": (4, 8, 9366, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5139773",
        "support_url": "https://support.microsoft.com/help/5139773",
        "size_approx": "约 172 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows 10 21H2 (.NET 3.5 + 4.8) → 同 KB5137288 ----
    # Windows 10 21H2 (.NET 3.5 + 4.8.1) → 同 KB5137285
    # Windows 10 21H2 组合包
    "KB5139806": {
        "os_family": "win10_21h2",
        "os_label": "Windows 10 21H2（组合）",
        "dotnet": ["3.5", "4.8", "4.8.1"],
        "dotnet_label": ".NET Framework 3.5, 4.8 和 4.8.1",
        "fixed_versions": {"3.5": (2, 0, 50727, 9192), "4.8": (4, 8, 4813, 0), "4.8.1": (4, 8, 9366, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5139806",
        "support_url": "https://support.microsoft.com/help/5139806",
        "size_approx": "约 172 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows Server 2019 / Win10 1809 (.NET 3.5 + 4.7.2) ----
    "KB5137290": {
        "os_family": "srv2019_win10_1809",
        "os_label": "Windows Server 2019 / Windows 10 1809",
        "dotnet": ["3.5_s2019", "4.6-4.7"],
        "dotnet_label": ".NET Framework 3.5 和 4.7.2",
        "fixed_versions": {"3.5_s2019": (2, 0, 50727, 9077), "4.6-4.7": (4, 7, 4152, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137290",
        "support_url": "https://support.microsoft.com/help/5137290",
        "size_approx": "约 75 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows Server 2019 / Win10 1809 (.NET 3.5 + 4.8) ----
    "KB5137289": {
        "os_family": "srv2019_win10_1809",
        "os_label": "Windows Server 2019 / Windows 10 1809",
        "dotnet": ["3.5_s2019", "4.8"],
        "dotnet_label": ".NET Framework 3.5 和 4.8",
        "fixed_versions": {"3.5_s2019": (2, 0, 50727, 9077), "4.8": (4, 8, 4813, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137289",
        "support_url": "https://support.microsoft.com/help/5137289",
        "size_approx": "约 80 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows Server 2019 / Win10 1809 组合包 ----
    "KB5139772": {
        "os_family": "srv2019_win10_1809",
        "os_label": "Windows Server 2019 / Windows 10 1809（组合）",
        "dotnet": ["3.5_s2019", "4.6-4.7", "4.8"],
        "dotnet_label": ".NET Framework 3.5, 4.7.2 和 4.8",
        "fixed_versions": {"3.5_s2019": (2, 0, 50727, 9077), "4.6-4.7": (4, 7, 4152, 0), "4.8": (4, 8, 4813, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5139772",
        "support_url": "https://support.microsoft.com/help/5139772",
        "size_approx": "约 155 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows Server 2016 / Win10 1607 (.NET 3.5 + 4.6.2~4.7.2) ----
    "KB5134786": {
        "os_family": "srv2016_win10_1607",
        "os_label": "Windows Server 2016 / Windows 10 1607",
        "dotnet": ["3.5_s2016", "4.6-4.7"],
        "dotnet_label": ".NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2",
        "fixed_versions": {"3.5_s2016": (2, 0, 50727, 8990), "4.6-4.7": (4, 7, 4152, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5134786",
        "support_url": "https://support.microsoft.com/help/5134786",
        "size_approx": "约 70 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
    # ---- Windows Server 2016 / Win10 1607 (.NET 4.8) ----
    "KB5137295": {
        "os_family": "srv2016_win10_1607",
        "os_label": "Windows Server 2016 / Windows 10 1607",
        "dotnet": ["4.8"],
        "dotnet_label": ".NET Framework 4.8",
        "fixed_versions": {"4.8": (4, 8, 4813, 0)},
        "catalog_url": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137295",
        "support_url": "https://support.microsoft.com/help/5137295",
        "size_approx": "约 78 MB",
        "release_date": "2026-12-08",
        "restart_required": True,
    },
}

# ---- OS Build → os_family 映射 ----
OS_FAMILY_MAP = {
    14393: "srv2016_win10_1607",
    17763: "srv2019_win10_1809",
    19044: "win10_21h2",
    19045: "win10_22h2",
    20348: "srv2022",
    22000: "win11_21h2",
    22621: "win11_22h2",
    22631: "win11_23h2",
    26100: "win11_25h2_24h2_srv2025",
    26200: "win11_25h2_24h2_srv2025",
    26300: "win11_26h2",
    28000: "win11_26h1",
}

# Server 2025 与 Win11 24H2 同 build 26100，但补丁包同为 KB5137282

def os_family_for(os_build):
    """根据 Windows Build 号返回补丁族标识。"""
    if os_build in OS_FAMILY_MAP:
        return OS_FAMILY_MAP[os_build]
    # 近似匹配
    if os_build >= 28000:
        return "win11_26h1"
    if os_build >= 26300:
        return "win11_26h2"
    if os_build >= 26100:
        return "win11_25h2_24h2_srv2025"
    if os_build >= 22631:
        return "win11_23h2"
    if os_build >= 22621:
        return "win11_22h2"
    if os_build >= 22000:
        return "win11_21h2"
    if os_build >= 20348:
        return "srv2022"
    if os_build >= 19045:
        return "win10_22h2"
    if os_build >= 19044:
        return "win10_21h2"
    if os_build >= 17763:
        return "srv2019_win10_1809"
    if os_build >= 14393:
        return "srv2016_win10_1607"
    return None


def find_required_kbs(os_build, unpatched_branches):
    """根据 OS build 与未修复分支，返回需要安装的 KB 列表（优先组合包）。"""
    family = os_family_for(os_build)
    if not family:
        return []
    candidates = []
    for kb_id, kb in KB_DATABASE.items():
        if kb["os_family"] != family:
            continue
        covered = set(kb["dotnet"]) & set(unpatched_branches)
        if covered:
            candidates.append((kb_id, kb, len(covered)))
    # 按覆盖分支数降序（组合包优先）
    candidates.sort(key=lambda x: -x[2])
    # 去重：同一分支不重复推荐
    seen_branches = set()
    result = []
    for kb_id, kb, _ in candidates:
        new = set(kb["dotnet"]) & set(unpatched_branches) - seen_branches
        if new:
            result.append({"id": kb_id, "info": kb, "covers": sorted(new)})
            seen_branches |= new
    return result


# ---- .NET Framework 最新安装包（离线安装器） ----
DOTNET_INSTALLERS = {
    "4.8.1": {
        "label": ".NET Framework 4.8.1 离线安装包",
        "url": "https://go.microsoft.com/fwlink/?LinkId=2203304",
        "size": "约 130 MB",
        "note": "适用于 Win10 21H2+ / Win11 / Server 2022+；安装后自动包含最新安全更新",
    },
    "4.8": {
        "label": ".NET Framework 4.8 离线安装包",
        "url": "https://go.microsoft.com/fwlink/?LinkId=2088631",
        "size": "约 120 MB",
        "note": "适用于 Win10 1607~22H2 / Server 2016~2022",
    },
    "3.5": {
        "label": ".NET Framework 3.5（Windows 功能）",
        "url": "",
        "size": "-",
        "note": "通过 DISM 或「启用或关闭 Windows 功能」安装：DISM /Online /Enable-Feature /FeatureName:NetFx3 /All",
    },
}

# ---- 国内官方安全通告与修复指引 ----
CN_ADVISORIES = [
    {
        "title": "华为云 — Microsoft .NET Framework 远程代码执行漏洞预警",
        "url": "https://www.huaweicloud.com/notice/20261210160412631.html",
        "org": "华为云",
    },
    {
        "title": "上海科技大学 — 关于 Microsoft IIS ASP.NET 存在远程代码执行漏洞的风险预警",
        "url": "https://it.shanghaitech.edu.cn/2026/1210/c8406a1130646/page.htm",
        "org": "上海科技大学信息化服务",
    },
    {
        "title": "上海师范大学 — 关于 Microsoft IIS ASP.NET 远程代码执行漏洞的风险提示",
        "url": "https://xxb.shnu.edu.cn/2d/31/c32489a863537/page.htm",
        "org": "上海师范大学信息化办公室",
    },
    {
        "title": "郑州轻工业大学 — 关于 Microsoft IIS ASP.NET Framework 远程代码执行漏洞的安全通告",
        "url": "https://ic.zzuli.edu.cn/2026/1210/c8910a365847/page.htm",
        "org": "郑州轻工业大学信息化管理中心",
    },
]

# ---- 国际官方情报源 ----
INTL_ADVISORIES = [
    {
        "title": "Microsoft Learn — .NET Framework 2026 年 12 月累积更新",
        "url": "https://learn.microsoft.com/zh-cn/dotnet/framework/release-notes/2026/12-08-december-cumulative-update",
        "org": "Microsoft",
    },
    {
        "title": "MSRC — CVE-2026-142748 安全更新指南",
        "url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748",
        "org": "Microsoft Security Response Center",
    },
    {
        "title": "Qualys — NemesIIS 漏洞分析与修复指南",
        "url": "https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now",
        "org": "Qualys",
    },
    {
        "title": "Bitdefender — NemesIIS 技术公告",
        "url": "https://www.bitdefender.com/en-au/blog/businessinsights/technical-advisory-nemesiis-rce-in-iis-and-aspnet-framework-cve-2026-142748",
        "org": "Bitdefender",
    },
]


def get_all_kbs():
    """返回完整 KB 清单。"""
    return KB_DATABASE


def summary():
    """返回补丁数据库概要统计。"""
    return {
        "total_kbs": len(KB_DATABASE),
        "os_families": list(set(kb["os_family"] for kb in KB_DATABASE.values())),
        "fix_base": {"%s" % k: "%d.%d.%d.%d" % v for k, v in FIXED_BASE.items()},
        "advisories_cn": len(CN_ADVISORIES),
        "advisories_intl": len(INTL_ADVISORIES),
    }
