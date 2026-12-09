# -*- coding: utf-8 -*-
"""本机（Windows / Windows Server）补丁与暴露面核查。

判定依据：System.Web.dll 的文件版本是否达到微软 2026-12-08 更新后的修复基线，
而不是"已安装补丁列表"——后续累积更新会替换该 DLL。
"""

import ctypes
import ctypes.wintypes  # noqa: F401
import os
import platform
import winreg
import xml.etree.ElementTree as ET

# (分支) -> 修复基线（System.Web.dll 文件版本）
FIXED_BASE = {
    "3.5": (2, 0, 50727, 9192),
    "3.5_s2019": (2, 0, 50727, 9077),
    "3.5_s2016": (2, 0, 50727, 8990),
    "4.6-4.7": (4, 7, 4152, 0),
    "4.8": (4, 8, 4813, 0),
    "4.8.1": (4, 8, 9366, 0),
    "4.8.1_26h2": (4, 8, 10011, 0),
}

VERDICT_TEXT = {
    "PATCHED": ("已修复", "ok"),
    "PATCHED_PENDING_RESTART": ("已打补丁但未重启", "warn"),
    "VULNERABLE_UNPATCHED": ("存在漏洞（未打补丁）", "bad"),
    "NOT_AFFECTED_PLATFORM": ("不受影响", "ok"),
    "NO_FIX_AVAILABLE_REVIEW": ("微软未发布修复，需人工处置", "warn"),
    "UNKNOWN": ("无法判定", "warn"),
}


# ---------------------------------------------------------------- 文件版本

class _VS_FIXEDFILEINFO(ctypes.Structure):
    _fields_ = [
        ("dwSignature", ctypes.c_uint32),
        ("dwStrucVersion", ctypes.c_uint32),
        ("dwFileVersionMS", ctypes.c_uint32),
        ("dwFileVersionLS", ctypes.c_uint32),
        ("dwProductVersionMS", ctypes.c_uint32),
        ("dwProductVersionLS", ctypes.c_uint32),
        ("dwFileFlagsMask", ctypes.c_uint32),
        ("dwFileFlags", ctypes.c_uint32),
        ("dwFileOS", ctypes.c_uint32),
        ("dwFileType", ctypes.c_uint32),
        ("dwFileSubtype", ctypes.c_uint32),
        ("dwFileDateMS", ctypes.c_uint32),
        ("dwFileDateLS", ctypes.c_uint32),
    ]


def file_version(path):
    """读取 PE 文件版本，返回四元组；失败返回 None。"""
    if not os.path.isfile(path):
        return None
    try:
        size = ctypes.windll.version.GetFileVersionInfoSizeW(path, None)
        if not size:
            return None
        buf = ctypes.create_string_buffer(size)
        if not ctypes.windll.version.GetFileVersionInfoW(path, 0, size, buf):
            return None
        ptr = ctypes.c_void_p()
        length = ctypes.c_uint()
        if not ctypes.windll.version.VerQueryValueW(buf, "\\", ctypes.byref(ptr),
                                                   ctypes.byref(length)):
            return None
        info = ctypes.cast(ptr, ctypes.POINTER(_VS_FIXEDFILEINFO)).contents
        ms, ls = info.dwFileVersionMS, info.dwFileVersionLS
        return (ms >> 16 & 0xFFFF, ms & 0xFFFF, ls >> 16 & 0xFFFF, ls & 0xFFFF)
    except Exception:
        return None


def _reg(path, name, root=winreg.HKEY_LOCAL_MACHINE):
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def _reg_exists(path, root=winreg.HKEY_LOCAL_MACHINE):
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
            return True
    except OSError:
        return False


def os_info():
    windir = os.environ.get("WINDIR", r"C:\Windows")
    name = _reg(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName") or platform.system()
    edition = _reg(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID") or ""
    display = _reg(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion") or ""
    build = _reg(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber") or ""
    ubr = _reg(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR")
    build_int = int(build) if str(build).isdigit() else 0
    label = "%s%s %s" % (name, (" " + edition) if edition else "", display)
    label = "%s (Build %s.%s)" % (label.strip(), build, ubr if ubr is not None else "?")
    return {"name": name, "edition": edition, "display": display,
            "build": build_int, "build_str": str(build), "ubr": ubr,
            "label": label, "windir": windir}


def branch_for(version, os_build):
    """根据 System.Web.dll 版本判断属于哪条修复基线。"""
    v = tuple(version) + (0, 0, 0, 0)
    if v[0] == 2:
        if os_build == 17763:
            return "3.5_s2019"
        if os_build == 14393:
            return "3.5_s2016"
        return "3.5"
    if v[0] == 4:
        if v[1] == 8 and v[2] >= 9000:
            return "4.8.1_26h2" if os_build >= 26300 else "4.8.1"
        if v[1] == 8:
            return "4.8"
        if v[1] <= 7:
            return "4.6-4.7"
    return None


def system_web_copies(windir):
    """枚举 System.Web.dll 副本，并区分"会被加载"与"仅作组件仓存储"。"""
    rel = [
        (r"Microsoft.NET\Framework64\v4.0.30319\System.Web.dll", "framework"),
        (r"Microsoft.NET\Framework\v4.0.30319\System.Web.dll", "framework"),
        (r"Microsoft.NET\Framework64\v2.0.50727\System.Web.dll", "framework"),
        (r"Microsoft.NET\Framework\v2.0.50727\System.Web.dll", "framework"),
        (r"Microsoft.NET\assembly\GAC_MSIL\System.Web\v4.0___b03f5f7f11d50a3a\System.Web.dll", "gac"),
        (r"Microsoft.NET\assembly\GAC_MSIL\System.Web\v2.0___b03f5f7f11d50a3a\System.Web.dll", "gac"),
        (r"Microsoft.NET\assembly\GAC_64\System.Web\v4.0___b03f5f7f11d50a3a\System.Web.dll", "gac"),
        (r"Microsoft.NET\assembly\GAC_32\System.Web\v4.0___b03f5f7f11d50a3a\System.Web.dll", "gac"),
    ]
    out = []
    for r, kind in rel:
        p = os.path.join(windir, r)
        ver = file_version(p)
        if ver:
            out.append({"path": p, "version": ver, "kind": kind})
    # WinSxS 里的历史版本不会被 IIS 加载，单独归类，避免误判为"未打补丁"
    winsxs = os.path.join(windir, "WinSxS")
    if os.path.isdir(winsxs):
        try:
            for name in os.listdir(winsxs):
                low = name.lower()
                if low.startswith("msil_system.web_") or low.startswith("amd64_system.web_") \
                        or low.startswith("x86_system.web_"):
                    p = os.path.join(winsxs, name, "System.Web.dll")
                    ver = file_version(p)
                    if ver and all(c["path"] != p for c in out):
                        out.append({"path": p, "version": ver, "kind": "winsxs"})
        except OSError:
            pass
    return out


def iis_installed():
    major = _reg(r"SOFTWARE\Microsoft\InetStp", "MajorVersion")
    return bool(major)


def aspnet_enabled(windir):
    cands = [
        os.path.join(windir, r"Microsoft.NET\Framework64\v4.0.30319\aspnet_filter.dll"),
        os.path.join(windir, r"Microsoft.NET\Framework\v4.0.30319\aspnet_filter.dll"),
        os.path.join(windir, r"Microsoft.NET\Framework64\v2.0.50727\aspnet_filter.dll"),
        os.path.join(windir, r"Microsoft.NET\Framework\v2.0.50727\aspnet_filter.dll"),
    ]
    return any(os.path.isfile(p) for p in cands)


def pending_reboot():
    checks = [
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending", None),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired", None),
    ]
    for path, _ in checks:
        if _reg_exists(path):
            return True, path.split("\\")[-1]
    val = _reg(r"SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations")
    if val:
        return True, "PendingFileRenameOperations"
    return False, ""


def iis_sites(windir):
    """解析 applicationHost.config，列出站点、物理路径与 targetFramework / 默认语言。"""
    cfg = os.path.join(windir, r"System32\inetsrv\config\applicationHost.config")
    sites = []
    if not os.path.isfile(cfg):
        return sites
    try:
        root = ET.parse(cfg).getroot()
    except Exception:
        return sites

    def local(tag):
        return tag.split("}")[-1]

    for el in root.iter():
        if local(el.tag) != "site":
            continue
        name = el.get("name", "?")
        bindings = []
        physical = ""
        for sub in el.iter():
            if local(sub.tag) == "binding":
                bindings.append(sub.get("bindingInformation", ""))
            if local(sub.tag) == "virtualDirectory" and sub.get("path") == "/":
                physical = (sub.get("physicalPath") or "").replace("%SystemDrive%", os.environ.get("SystemDrive", "C:"))
        info = {"name": name, "binding": ", ".join(b for b in bindings if b) or "-",
                "physical": physical or "-", "target": "-", "language": "-"}
        webconfig = os.path.join(physical, "web.config") if physical and physical != "-" else ""
        if webconfig and os.path.isfile(webconfig):
            try:
                wroot = ET.parse(webconfig).getroot()
                for sub in wroot.iter():
                    if local(sub.tag) == "httpRuntime" and sub.get("targetFramework"):
                        info["target"] = sub.get("targetFramework")
                    if local(sub.tag) == "compilation" and sub.get("defaultLanguage"):
                        info["language"] = sub.get("defaultLanguage")
            except Exception:
                info["target"] = "解析失败"
        elif physical and physical != "-":
            info["target"] = "无 web.config（默认旧版行为）"
        sites.append(info)
    return sites


def check_host():
    """执行完整本机核查，返回结构化结果。"""
    info = os_info()
    windir = info["windir"]
    rows = []

    rows.append({"item": "操作系统", "result": info["label"], "detail": "Windows 版本与内部版本号", "level": "info"})

    iis = iis_installed()
    rows.append({"item": "IIS 是否安装", "result": "已安装" if iis else "未安装",
                 "detail": "注册表 InetStp\\MajorVersion", "level": "info" if iis else "muted"})

    aspnet = aspnet_enabled(windir)
    rows.append({"item": "ASP.NET 4 过滤驱动", "result": "存在" if aspnet else "未找到",
                 "detail": "aspnet_filter.dll 存在即说明无 Cookie 会话改写链路在位（该滤器默认对所有 ASP.NET 4 站点生效）",
                 "level": "info" if aspnet else "muted"})

    copies = system_web_copies(windir)
    active_raw = [c for c in copies if c["kind"] in ("framework", "gac")]
    winsxs = [c for c in copies if c["kind"] == "winsxs"]
    # 同一版本可能同时存在于 Framework64 与 Framework，合并为一行展示
    merged = {}
    for c in active_raw:
        key = (c["version"], c["kind"])
        merged.setdefault(key, []).append(c["path"])
    active = [{"version": k[0], "kind": k[1], "path": "\n".join(v)} for k, v in merged.items()]
    active.sort(key=lambda c: (0 if c["kind"] == "framework" else 1, [-x for x in c["version"]]))
    if not active:
        rows.append({"item": "System.Web.dll", "result": "未找到", "detail": "无法读取 ASP.NET 引擎版本", "level": "warn"})

    branch_name = {"3.5": ".NET Framework 3.5", "3.5_s2019": ".NET Framework 3.5 (17763)",
                   "3.5_s2016": ".NET Framework 3.5 (14393)", "4.6-4.7": ".NET Framework 4.6.2–4.7.2",
                   "4.8": ".NET Framework 4.8", "4.8.1": ".NET Framework 4.8.1",
                   "4.8.1_26h2": ".NET Framework 4.8.1 (26H2)"}
    worst = None
    for c in active:
        branch = branch_for(c["version"], info["build"])
        ver_text = "%d.%d.%d.%d" % c["version"]
        tag = "Framework" if c["kind"] == "framework" else "GAC"
        if not branch:
            rows.append({"item": "System.Web.dll", "result": ver_text,
                         "detail": "%s\n%s，版本不在受影响分支或无法判定" % (c["path"], tag),
                         "level": "info"})
            continue
        base = FIXED_BASE[branch]
        patched = tuple(c["version"]) >= base
        rows.append({
            "item": "System.Web.dll（%s）" % tag,
            "result": ver_text + ("  已修复" if patched else "  低于基线"),
            "detail": "%s\n分支 %s，修复基线 %d.%d.%d.%d（KB 于 2026-12-08 发布）" % (
                c["path"], branch_name.get(branch, branch), base[0], base[1], base[2], base[3]),
            "level": "ok" if patched else "bad",
        })
        if not patched:
            worst = worst or "unpatched"

    if winsxs:
        rows.append({"item": "WinSxS 组件仓副本", "result": "%d 个历史版本" % len(winsxs),
                     "detail": "组件仓中的旧版本不会被 IIS 加载，仅作参考，不参与补丁判定",
                     "level": "muted"})

    reboot, why = pending_reboot()
    rows.append({"item": "待重启状态", "result": "存在待重启" if reboot else "无",
                 "detail": why or "未发现挂起重启标记（w3wp.exe 未重启仍可能加载旧 DLL）",
                 "level": "warn" if reboot else "ok"})

    if info["build"] in (9200, 9600):
        verdict = "NO_FIX_AVAILABLE_REVIEW"
    elif not iis or not aspnet:
        verdict = "NOT_AFFECTED_PLATFORM"
    elif worst == "unpatched":
        verdict = "VULNERABLE_UNPATCHED"
    elif not active:
        verdict = "UNKNOWN"
    elif reboot:
        verdict = "PATCHED_PENDING_RESTART"
    else:
        verdict = "PATCHED"

    sites = iis_sites(windir) if iis else []
    legacy_sites = [s for s in sites if s["target"] in ("-", "无 web.config（默认旧版行为）")
                    or (s["target"] not in ("-",) and _older_than_462(s["target"]))]

    if verdict == "NOT_AFFECTED_PLATFORM":
        reason = ("IIS 未安装" if not iis else "未检测到 ASP.NET 4 组件") + \
                 "，当前不具备触发条件"
        if worst == "unpatched":
            reason += "；但 System.Web.dll 低于修复基线，一旦启用 IIS + ASP.NET 立即暴露，仍建议立即更新"
    elif verdict == "VULNERABLE_UNPATCHED":
        reason = "存在低于修复基线的 System.Web.dll 副本，且 IIS + ASP.NET 在位，可被单个请求利用"
    elif verdict == "PATCHED_PENDING_RESTART":
        reason = "磁盘上已达标，但存在待重启标记；w3wp.exe 未重启会继续加载内存中的旧 System.Web.dll"
    elif verdict == "PATCHED":
        reason = "所有生效副本均达到修复基线，且无待重启标记"
    elif verdict == "NO_FIX_AVAILABLE_REVIEW":
        reason = "Server 2012 / 2012 R2 微软未发布该 CVE 的修复，必须迁移或网络层隔离"
    else:
        reason = "信息不足，请以 KB 安装记录与文件版本人工复核"
    rows.append({"item": "暴露面结论", "result": reason.split("；")[0], "detail": reason,
                 "level": "bad" if verdict == "VULNERABLE_UNPATCHED" else
                          ("warn" if verdict in ("PATCHED_PENDING_RESTART", "NO_FIX_AVAILABLE_REVIEW", "UNKNOWN") else "ok")})

    return {
        "os": info,
        "iis": iis,
        "aspnet": aspnet,
        "copies": copies,
        "rows": rows,
        "sites": sites,
        "legacy_sites": [s["name"] for s in legacy_sites],
        "pending_reboot": reboot,
        "verdict": verdict,
    }


def _older_than_462(text):
    try:
        parts = [int(x) for x in str(text).split(".")]
    except ValueError:
        return False
    return (parts + [0, 0, 0])[:3] < [4, 6, 2]
