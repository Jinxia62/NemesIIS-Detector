"""CVE-2026-142748 修复引擎：配置加固 + 补丁安装 + 修复验证。

三层修复策略：
1. 配置加固（立即生效）— web.config 三板斧：targetFramework / cookieless / debug
2. 补丁安装（根本修复）— 检测缺失 KB → 调用 Windows Update Agent 自动下载安装
3. 修复验证 — 重新比对 System.Web.dll 版本，确认达到修复基线

补丁来源均为微软官方（Microsoft Update Catalog / Windows Update），
国内镜像与安全通告作为辅助参考。
"""

import ctypes
import os
import subprocess
import xml.etree.ElementTree as ET

from . import hostcheck, patchdb

# ============================================================
# 一、配置加固（web.config 三板斧）
# ============================================================

def harden_webconfig(webconfig_path, target_ver="4.6.2"):
    """加固单个 web.config：
    - httpRuntime.targetFramework 提升至 4.6.2+
    - compilation.debug 置 false、targetFramework 同步
    - sessionState.cookieless 置 UseCookies
    返回 (success, changes_list)。
    """
    changes = []
    if not os.path.isfile(webconfig_path):
        return False, ["文件不存在：%s" % webconfig_path]

    try:
        tree = ET.parse(webconfig_path)
        root = tree.getroot()
    except ET.ParseError as exc:
        return False, ["XML 解析失败：%s" % exc]

    def local(tag):
        return tag.split("}")[-1]

    def ensure_attr(parent, tag_name, attr, value):
        """确保 parent 下 tag_name 节点存在且 attr=value。"""
        found = None
        for child in parent:
            if local(child.tag) == tag_name:
                found = child
                break
        if found is None:
            found = ET.SubElement(parent, tag_name)
        old = found.get(attr)
        if old == value:
            return False
        found.set(attr, value)
        return True

    # 1. <httpRuntime targetFramework="4.6.2" />
    changed = False
    for el in root.iter():
        if local(el.tag) == "httpRuntime":
            old = el.get("targetFramework", "")
            if not old or _older_than(old, target_ver):
                el.set("targetFramework", target_ver)
                changed = True
                changes.append("httpRuntime.targetFramework: %s → %s" % (old or "(未设置)", target_ver))
            break
    else:
        # 不存在 httpRuntime 节点 → 加到 system.web 下
        sysweb = None
        for el in root.iter():
            if local(el.tag) == "system.web":
                sysweb = el
                break
        if sysweb is not None:
            hr = ET.SubElement(sysweb, "httpRuntime")
            hr.set("targetFramework", target_ver)
            changes.append("新增 httpRuntime targetFramework=%s" % target_ver)
            changed = True

    # 2. <compilation debug="false" targetFramework="4.6.2" />
    for el in root.iter():
        if local(el.tag) == "compilation":
            old_debug = el.get("debug", "")
            if old_debug.lower() != "false":
                el.set("debug", "false")
                changes.append("compilation.debug: %s → false" % (old_debug or "(未设置)"))
                changed = True
            old_tf = el.get("targetFramework", "")
            if not old_tf or _older_than(old_tf, target_ver):
                el.set("targetFramework", target_ver)
                changes.append("compilation.targetFramework: %s → %s" % (old_tf or "(未设置)", target_ver))
                changed = True
            break
    else:
        sysweb = None
        for el in root.iter():
            if local(el.tag) == "system.web":
                sysweb = el
                break
        if sysweb is not None:
            comp = ET.SubElement(sysweb, "compilation")
            comp.set("debug", "false")
            comp.set("targetFramework", target_ver)
            changes.append("新增 compilation debug=false targetFramework=%s" % target_ver)
            changed = True

    # 3. <sessionState cookieless="UseCookies" />
    for el in root.iter():
        if local(el.tag) == "sessionState":
            old = el.get("cookieless", "")
            if old != "UseCookies":
                el.set("cookieless", "UseCookies")
                changes.append("sessionState.cookieless: %s → UseCookies" % (old or "(未设置)"))
                changed = True
            break
    else:
        sysweb = None
        for el in root.iter():
            if local(el.tag) == "system.web":
                sysweb = el
                break
        if sysweb is not None:
            ss = ET.SubElement(sysweb, "sessionState")
            ss.set("cookieless", "UseCookies")
            changes.append("新增 sessionState cookieless=UseCookies")
            changed = True

    if changed:
        # 备份原文件
        backup = webconfig_path + ".bak_nemesiis"
        if not os.path.exists(backup):
            try:
                import shutil
                shutil.copy2(webconfig_path, backup)
                changes.append("原文件已备份至 %s" % os.path.basename(backup))
            except Exception:
                pass
        try:
            tree.write(webconfig_path, encoding="utf-8", xml_declaration=True)
        except Exception as exc:
            return False, changes + ["写入失败：%s" % exc]

    return changed, changes if changes else ["配置已是安全状态，无需修改"]


def harden_all_sites(windir=None):
    """加固本机所有 IIS 站点的 web.config。"""
    if windir is None:
        windir = hostcheck.os_info()["windir"]
    sites = hostcheck.iis_sites(windir)
    results = []
    for site in sites:
        physical = site.get("physical", "")
        if not physical or physical == "-":
            results.append({"site": site["name"], "ok": False, "changes": ["站点物理路径未知，跳过"]})
            continue
        wc = os.path.join(physical, "web.config")
        ok, changes = harden_webconfig(wc)
        results.append({"site": site["name"], "path": wc, "ok": ok, "changes": changes})
    return results


def _older_than(text, target):
    try:
        a = [int(x) for x in str(text).split(".")]
        b = [int(x) for x in str(target).split(".")]
    except ValueError:
        return True
    return (a + [0] * 4)[:4] < (b + [0] * 4)[:4]


# ============================================================
# 二、补丁检测与安装
# ============================================================

def detect_missing_patches():
    """检测当前 OS 缺失的 KB 补丁，返回推荐安装列表。"""
    info = hostcheck.os_info()
    os_build = info["build"]
    windir = info["windir"]

    # 识别当前安装的 .NET 分支
    copies = hostcheck.system_web_copies(windir)
    active = [c for c in copies if c["kind"] in ("framework", "gac")]

    unpatched = []
    patched = []
    for c in active:
        branch = hostcheck.branch_for(c["version"], os_build)
        if not branch:
            continue
        base = patchdb.FIXED_BASE.get(branch)
        if not base:
            continue
        if tuple(c["version"]) >= base:
            patched.append(branch)
        else:
            unpatched.append(branch)

    unpatched = sorted(set(unpatched))
    patched = sorted(set(patched))

    # 查找需要安装的 KB
    required_kbs = patchdb.find_required_kbs(os_build, unpatched)
    os_family = patchdb.os_family_for(os_build)
    all_kbs = {kb_id: kb for kb_id, kb in patchdb.KB_DATABASE.items()
               if kb["os_family"] == os_family}

    covered = set()
    for kb in required_kbs:
        covered.update(kb.get("covers") or [])
    missing = [b for b in unpatched if b not in covered]
    kb_note = ""
    if missing:
        if not all_kbs:
            kb_note = ("当前系统版本（%s）不在内置补丁库的 2026-12 更新覆盖范围内"
                       "（如 Windows 11 21H2/22H2/23H2、Windows Server 2012/2012 R2），没有可推荐的 KB。"
                       "请升级到受支持的系统版本，或通过 Windows Update 检查 .NET Framework 累积更新，并配合 WAF/网络层缓解。"
                       % info.get("label", ""))
        else:
            kb_note = ("分支 %s 未匹配到内置 KB 数据，请通过 Windows Update 或 Microsoft Update Catalog 手动查找对应更新，"
                       "或安装 .NET Framework 离线安装包覆盖旧分支。" % "、".join(missing))

    return {
        "os": info,
        "os_build": os_build,
        "os_family": os_family,
        "unpatched_branches": unpatched,
        "patched_branches": patched,
        "required_kbs": required_kbs,
        "all_kbs": all_kbs,
        "kb_note": kb_note,
        "installers": patchdb.DOTNET_INSTALLERS,
        "advisories": {"cn": patchdb.CN_ADVISORIES, "intl": patchdb.INTL_ADVISORIES},
    }


def check_kb_installed(kb_id):
    """检查指定 KB 是否已安装（通过 Get-HotFix 查询）。"""
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-HotFix -Id %s -ErrorAction SilentlyContinue | Select-Object -ExpandProperty HotFixID" % kb_id],
            capture_output=True, text=True, timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        return kb_id.lower() in proc.stdout.lower()
    except Exception:
        return False


def _parse_wua_result_code(output):
    """解析 Windows Update Agent 输出的 RESULT_CODE（2 成功 / 3 部分成功 / 4 失败 / 5 中止）。"""
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("RESULT_CODE="):
            return line.split("=", 1)[1].strip()
    return ""


def install_patches_via_wua(kb_ids=None):
    """通过 Windows Update Agent (WUA) 自动下载并安装补丁。

    使用 PowerShell 调用 Microsoft.Update.Session COM 接口，
    这是微软官方推荐的离线/自动化补丁安装方式。
    返回 (success, message)。
    """
    if not kb_ids:
        return False, "未指定要安装的 KB"

    kb_filter = " or ".join("$_.Title -match '%s'" % kb for kb in kb_ids)
    ps_script = """
$ErrorActionPreference = 'Stop'
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$pr=New-Object Security.Principal.WindowsPrincipal($id)
if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'NOT_ADMIN'; exit 2 }
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
Write-Host '正在搜索可用更新...'
$results = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
$toInstall = @()
foreach ($update in $results.Updates) {
    if (%s) {
        Write-Host ("找到: " + $update.Title)
        $toInstall += $update
    }
}
if ($toInstall.Count -eq 0) {
    Write-Host 'NO_UPDATE_FOUND: 未找到待安装的更新（可能已安装或需要通过 Windows Update 检查）'
    exit 1
}
Write-Host ("待安装更新数: " + $toInstall.Count)
$downloader = $session.CreateUpdateDownloader()
$downloader.Updates = $toInstall
Write-Host '正在下载...'
$downloader.Download()
Write-Host '下载完成，正在安装...'
$installer = $session.CreateUpdateInstaller()
$installer.Updates = $toInstall
$result = $installer.Install()
Write-Host ("RESULT_CODE=" + $result.ResultCode)
if ($result.RebootRequired) { Write-Host 'REBOOT_REQUIRED' }
Write-Host 'INSTALL_DONE'
""" % kb_filter

    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            capture_output=True, text=True, timeout=1800,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        output = proc.stdout + proc.stderr
        if "NOT_ADMIN" in output:
            return False, "未以管理员身份运行：Windows Update 安装需要管理员权限，请右键『以管理员身份运行』工具后重试，或手动下载 MSU 安装"
        if "INSTALL_DONE" in output:
            code = _parse_wua_result_code(output)
            if code not in ("2", "3"):
                return False, "补丁安装失败（Windows Update 结果码 %s），请检查 Windows Update 服务或手动下载 MSU 安装" % (code or "未知")
            reboot = "REBOOT_REQUIRED" in output
            msg = "补丁安装完成"
            if code == "3":
                msg = "补丁安装完成（部分更新返回错误，建议重新检测确认）"
            if reboot:
                msg += "，需要重启服务器才能生效"
            return True, msg
        elif "NO_UPDATE_FOUND" in output:
            return False, ("Windows Update 未找到待安装的更新：可能已修复、Windows Update 被策略/安全软件禁用，"
                           "或当前系统版本已停止支持（如 Windows 10 22H2 家庭版/专业版，无 ESU 时 Windows Update "
                           "不再推送 2026-12 更新）。请点击下方补丁下载表中的『下载』前往 Microsoft Update Catalog "
                           "手动下载安装，或以管理员身份重试")
        else:
            return False, "安装过程异常：%s" % output[-500:]
    except subprocess.TimeoutExpired:
        return False, "安装超时（30 分钟），请检查网络连接后重试"
    except Exception as exc:
        return False, "安装失败：%s" % exc


def install_msu(msu_path):
    """安装本地 MSU 补丁包（wusa.exe）。"""
    if not os.path.isfile(msu_path):
        return False, "MSU 文件不存在：%s" % msu_path
    try:
        proc = subprocess.run(
            ["wusa.exe", msu_path, "/quiet", "/norestart"],
            capture_output=True, text=True, timeout=1800,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        if proc.returncode == 0:
            return True, "MSU 补丁安装成功"
        elif proc.returncode == 3010:
            return True, "MSU 补丁安装成功，需要重启"
        else:
            return False, "wusa.exe 返回码 %d：%s" % (proc.returncode, proc.stderr[-300:])
    except Exception as exc:
        return False, "MSU 安装失败：%s" % exc


# ============================================================
# 三、修复验证
# ============================================================

def verify_fix():
    """修复后验证：重新检查 System.Web.dll 版本是否达到基线。"""
    result = hostcheck.check_host()
    verdict = result["verdict"]
    text, level = hostcheck.VERDICT_TEXT[verdict]
    reboot = result.get("pending_reboot", False)

    detail = {
        "verdict": verdict,
        "verdict_text": text,
        "level": level,
        "pending_reboot": reboot,
        "rows": result["rows"],
        "sites": result.get("sites", []),
    }

    if verdict == "PATCHED":
        detail["message"] = "验证通过：所有 .NET Framework 副本均已达到修复基线"
    elif verdict == "PATCHED_PENDING_RESTART":
        detail["message"] = "补丁已安装但尚未重启，请重启服务器并回收 IIS 应用程序池后再验证"
    elif verdict == "VULNERABLE_UNPATCHED":
        if reboot:
            detail["message"] = ("检测到系统存在待重启标记，且 System.Web.dll 尚未更新到基线版本："
                                 "补丁可能需要重启后才落盘生效，请先重启服务器并回收 IIS 应用程序池，再重新验证")
        else:
            detail["message"] = "仍有低于基线的副本存在，请确认补丁与系统版本/分支匹配并已正确安装"
    else:
        detail["message"] = text

    return detail


# ============================================================
# 四、一键修复主入口
# ============================================================

def full_repair(action="config", kb_ids=None, msu_path=None):
    """一键修复主入口。

    action:
      "config"     — 仅配置加固（web.config）
      "patch"      — 仅补丁安装（WUA 自动 / wusa 本地 MSU）
      "all"        — 配置加固 + 补丁安装 + 修复验证
    """
    steps = []

    if action in ("config", "all"):
        steps.append({"step": "配置加固", "status": "running"})
        try:
            results = harden_all_sites()
            ok_count = sum(1 for r in results if r["ok"])
            steps[-1].update({
                "status": "done",
                "ok": ok_count > 0,
                "detail": "加固 %d/%d 个站点" % (ok_count, len(results)),
                "sites": results,
            })
        except Exception as exc:
            steps[-1].update({"status": "error", "ok": False, "detail": str(exc)})

    if action in ("patch", "all"):
        steps.append({"step": "补丁安装", "status": "running"})
        try:
            if msu_path:
                ok, msg = install_msu(msu_path)
            else:
                if not kb_ids:
                    det = detect_missing_patches()
                    kb_ids = [k["id"] for k in (det.get("required_kbs") or []) if k.get("id")]
                    if not kb_ids:
                        ok, msg = False, "本机未检测到需要安装的补丁（可能已修复、系统版本不在补丁库覆盖范围，或缺少对应分支 KB 数据）"
                        if det.get("kb_note"):
                            msg += "：" + det["kb_note"]
                if kb_ids:
                    ok, msg = install_patches_via_wua(kb_ids)
            steps[-1].update({"status": "done", "ok": ok, "detail": msg})
        except Exception as exc:
            steps[-1].update({"status": "error", "ok": False, "detail": str(exc)})

    if action in ("all", "verify"):
        steps.append({"step": "修复验证", "status": "running"})
        try:
            detail = verify_fix()
            steps[-1].update({
                "status": "done",
                "ok": detail["level"] == "ok",
                "detail": detail["message"],
                "verify": detail,
            })
        except Exception as exc:
            steps[-1].update({"status": "error", "ok": False, "detail": str(exc)})

    return {"steps": steps, "timestamp": hostcheck.os_info()}
