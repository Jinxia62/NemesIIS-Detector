# -*- coding: utf-8 -*-
"""远程指纹识别：判断目标是否为 IIS + ASP.NET(.NET Framework) 站点。"""

import re

from .payload import build_request, send_raw, parse_response, header_value

VERDICTS = {
    "LIKELY_EXPOSED": ("疑似暴露", "ASP.NET(.NET Framework) 在该地址响应，需按未打补丁对待"),
    "POSSIBLE_ASPNET": ("可能为 ASP.NET", "有弱 ASP.NET 特征但无 IIS 提示，可能位于 WAF/代理之后"),
    "ASPNET_CORE": ("ASP.NET Core", "ASP.NET Core / .NET 5+ 不受 CVE-2026-142748 影响"),
    "IIS_ONLY": ("仅 IIS", "IIS 在响应但该路径未出现 ASP.NET 特征，其它路径可能不同"),
    "NOT_DETECTED": ("未识别", "未见 IIS 或 ASP.NET 特征"),
    "UNREACHABLE": ("不可达", "无 HTTP 响应"),
    "BLOCKED": ("被拦截", "请求被 WAF/CDN 拦截，指纹不可信"),
}


def _headers_text(resp):
    return {k.lower(): v for k, v in resp["headers"]}


def probe(url, timeout=8.0, verify_tls=False):
    """对单个目标做两轮普通 GET，返回指纹与判定。"""
    result = {
        "target": url,
        "status": None,
        "server": "-",
        "aspnet_version": "-",
        "powered_by": "-",
        "cookies": "-",
        "runtime": "-",
        "verdict": "UNREACHABLE",
        "note": "",
        "elapsed": 0.0,
    }
    import time
    started = time.monotonic()
    try:
        host, port, tls, raw = build_request(url, "/")
        resp = parse_response(send_raw(host, port, tls, raw, timeout, verify_tls))
    except OSError as exc:
        result["note"] = "连接失败：%s" % exc
        result["elapsed"] = time.monotonic() - started
        return result
    finally:
        pass

    result["elapsed"] = round(time.monotonic() - started, 2)
    if not resp["status_line"]:
        result["note"] = "无 HTTP 响应"
        return result

    h = _headers_text(resp)
    result["status"] = resp["code"]
    result["server"] = h.get("server", "-")
    result["aspnet_version"] = h.get("x-aspnet-version", "-")
    result["powered_by"] = h.get("x-powered-by", "-")
    cookie_names = ",".join(
        c.split("=", 1)[0].strip() for k, v in resp["headers"] if k.lower() == "set-cookie"
        for c in [v]
    )
    result["cookies"] = cookie_names or "-"

    server = result["server"].lower()
    powered = result["powered_by"].lower()
    aspver = result["aspnet_version"]
    is_iis = "microsoft-iis" in server
    is_core = ("kestrel" in server) or ("asp.net core" in powered) or ("aspnetcore" in cookie_names.lower())
    has_fw_aspnet = (aspver not in ("-", "")) or ("asp.net" in powered and not is_core)
    session_cookie = "asp.net_sessionid" in cookie_names.lower()

    # 第二轮：请求一个不存在的 .aspx，若站点回详细错误页，可读出 ASP.NET 运行时版本
    try:
        host, port, tls, raw = build_request(url, "/a%22b.aspx")
        r2 = parse_response(send_raw(host, port, tls, raw, timeout, verify_tls))
        m = re.search(rb"ASP\.NET Version:\s*([\d.]+)", r2["body"])
        if m:
            result["runtime"] = m.group(1).decode("ascii", "ignore")
        else:
            h2 = _headers_text(r2)
            if h2.get("x-aspnet-version"):
                result["runtime"] = h2["x-aspnet-version"]
    except OSError:
        pass

    if is_core:
        result["verdict"] = "ASPNET_CORE"
    elif is_iis and (has_fw_aspnet or session_cookie):
        result["verdict"] = "LIKELY_EXPOSED"
    elif has_fw_aspnet or session_cookie:
        result["verdict"] = "POSSIBLE_ASPNET"
    elif is_iis:
        result["verdict"] = "IIS_ONLY"
    else:
        result["verdict"] = "NOT_DETECTED"

    if resp["code"] in (403, 406, 429) and not is_iis:
        result["verdict"] = "BLOCKED"
    result["note"] = VERDICTS[result["verdict"]][1]
    if result["runtime"] != "-":
        result["note"] += "；详细错误页/响应头显示 ASP.NET 版本 %s" % result["runtime"]
    return result


def fingerprint_rows(res):
    """把探测结果转成 UI 表格行。"""
    label, _ = VERDICTS.get(res["verdict"], ("未知", ""))
    server = res["server"] if res["server"] != "-" else "-"
    asp = res["aspnet_version"] if res["aspnet_version"] != "-" else res["runtime"]
    return (res["target"], label, server, asp, res["status"] if res["status"] else "-",
            "%.2fs" % res["elapsed"])
