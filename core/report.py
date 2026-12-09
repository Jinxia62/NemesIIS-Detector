# -*- coding: utf-8 -*-
"""检测结果 HTML 报告生成。"""

import html
import os
import time


def _e(text):
    return html.escape(str(text if text is not None else "-").replace("\r\n", "\n").replace("\r", "\n"))


CSS = """
:root{--bg:#f6f7f7;--panel:#ffffff;--panel2:#fafbfb;--line:#e6e8e8;--text:#14181a;
--muted:#8a9492;--red:#d93a38;--amber:#b4741a;--green:#0f9d78;--blue:#2563c9;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:"Microsoft YaHei UI","Segoe UI",sans-serif;
font-size:14px;line-height:1.65;-webkit-font-smoothing:antialiased}
.wrap{max-width:1160px;margin:0 auto;padding:36px 26px 80px}
header{border-bottom:1px solid var(--line);padding-bottom:22px;margin-bottom:26px}
.brand{color:var(--green);font-size:12px;letter-spacing:.16em;text-transform:uppercase;font-weight:600}
h1{margin:8px 0 12px;font-size:27px;font-weight:700;letter-spacing:-.02em}
.meta{color:var(--muted);font-size:13px}
.meta span{margin-right:18px}
.badge{display:inline-block;padding:2px 10px;border-radius:20px;font-size:12px;font-weight:600;
border:1px solid;margin-left:6px}
.b-red{color:#b3261e;border-color:#f3d3d0;background:#fdf1f0}
.b-amber{color:#8a5a00;border-color:#f1e2c0;background:#fef7e8}
.b-green{color:#0b8563;border-color:#cdeae0;background:#effaf6}
.b-blue{color:#1d4ed8;border-color:#d6e1fa;background:#eff4fe}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:24px 0 30px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px;
box-shadow:0 1px 2px rgba(16,24,40,.04)}
.card .k{color:var(--muted);font-size:12px;letter-spacing:.06em}
.card .v{font-size:22px;font-weight:700;margin-top:6px}
.card .s{color:var(--muted);font-size:12px;margin-top:4px}
section{margin:34px 0}
h2{font-size:18px;margin:0 0 14px;padding-left:11px;border-left:3px solid var(--green)}
h3{font-size:15px;margin:22px 0 8px;color:#2a3234}
p{margin:8px 0}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);
border-radius:10px;overflow:hidden;font-size:13px}
th,td{padding:9px 12px;text-align:left;border-bottom:1px solid #f0f2f2;vertical-align:top}
th{background:var(--panel2);color:#5d6664;font-weight:600;font-size:12px;letter-spacing:.04em}
tr:last-child td{border-bottom:none}
td.mono,th.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:12px;word-break:break-all}
.high{color:#b3261e}.medium{color:#8a5a00}.low{color:#1f5fa8}.ok{color:#0b8563}.warn{color:#8a5a00}.bad{color:#b3261e}
pre{background:#fbfcfc;border:1px solid var(--line);border-radius:10px;padding:14px;overflow-x:auto;
font-family:Consolas,monospace;font-size:12px;color:#38413f;white-space:pre-wrap;word-break:break-all}
.note{background:#f4f9fe;border-left:3px solid var(--blue);padding:12px 16px;border-radius:0 8px 8px 0;
color:#3d4a57;font-size:13px;margin:14px 0}
ul{margin:8px 0 8px 20px;padding:0}li{margin:5px 0}
code{background:#f1f4f3;border:1px solid #e6e8e8;border-radius:4px;padding:1px 5px;font-size:12.5px;
font-family:Consolas,monospace;color:#1b2224}
a{color:#1f5fa8;text-decoration:none}a:hover{text-decoration:underline}
footer{margin-top:46px;padding-top:18px;border-top:1px solid var(--line);color:var(--muted);font-size:12px}
.tag{display:inline-block;background:var(--panel2);border:1px solid var(--line);border-radius:6px;
padding:1px 7px;margin:2px 4px 2px 0;font-size:11px;color:#5d6664}
@media print{body{background:#fff}.wrap{padding:0}}
"""


def _level_class(text):
    return {"高危": "high", "中危": "medium", "低危": "low",
            "ok": "ok", "warn": "warn", "bad": "bad", "info": ""}.get(text, "")


def build(scan_results, poc_result, host_result, log_findings, log_stats, out_path,
          chain_result=None):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    total = len(scan_results)
    exposed = sum(1 for r in scan_results if r["verdict"] == "LIKELY_EXPOSED")
    core = sum(1 for r in scan_results if r["verdict"] == "ASPNET_CORE")

    # 目标排查表
    scan_rows = "".join(
        "<tr><td class='mono'>%s</td><td class='%s'>%s</td><td class='mono'>%s</td>"
        "<td class='mono'>%s</td><td>%s</td><td>%s</td></tr>" % (
            _e(r["target"]), _level_class("bad" if r["verdict"] == "LIKELY_EXPOSED" else
                                          ("ok" if r["verdict"] in ("ASPNET_CORE", "IIS_ONLY") else "warn")),
            _e(r["verdict"]), _e(r["server"]), _e(r["aspnet_version"]),
            _e(r["status"]), _e(r["elapsed"]))
        for r in scan_results) or "<tr><td colspan='6' class='low'>无目标扫描记录</td></tr>"

    # PoC 区块
    if poc_result:
        verdict = poc_result.get("verdict", "未验证")
        cls = "bad" if verdict == "已验证（可执行代码）" else ("ok" if verdict in ("不受影响（400 拒绝）",) else "warn")
        cmds = poc_result.get("cmdlog") or []
        if cmds:
            cmd_rows = "".join(
                "<tr><td class='mono' style='width:40px'>%d</td>"
                "<td class='mono' style='width:210px;word-break:normal;overflow-wrap:anywhere'>%s</td>"
                "<td><pre style='margin:0;white-space:pre-wrap'>%s</pre></td></tr>" % (
                    i, _e(c.get("cmd")), _e(c.get("output") or "（无输出）"))
                for i, c in enumerate(cmds, 1))
            cmd_html = ("<h3>命令执行记录（%d 条）</h3>"
                        "<table><tr><th style='width:40px'>#</th><th style='width:210px'>命令</th>"
                        "<th>回显</th></tr>%s</table>" % (len(cmds), cmd_rows))
        else:
            cmd_html = ""
        poc_html = """
        <table>
          <tr><th style="width:150px">验证目标</th><td class="mono">%s</td></tr>
          <tr><th>验证模式</th><td>%s</td></tr>
          <tr><th>验证结论</th><td class="%s">%s</td></tr>
          <tr><th>命中证据</th><td class="mono">%s</td></tr>
          <tr><th>HTTP 状态</th><td class="mono">%s</td></tr>
          <tr><th>组件目录</th><td class="mono">%s</td></tr>
          <tr><th>响应时间</th><td>%s</td></tr>
        </table>
        %s
        <h3>PoC 请求包（原始报文）</h3><pre>%s</pre>
        <h3>PoC 响应包（原始报文）</h3><pre>%s</pre>
        """ % (_e(poc_result.get("target")), _e(poc_result.get("mode")), cls, _e(verdict),
               _e(poc_result.get("evidence") or "-"), _e(poc_result.get("status")),
               _e(poc_result.get("winsxs") or "-"), _e(poc_result.get("elapsed")),
               cmd_html,
               _e(poc_result.get("request")), _e(poc_result.get("response")))
    else:
        if chain_result:
            poc_html = ("<p class='low'>本目标未采用组件遍历式 PoC，"
                        "验证结论以下方分层验证为准。</p>")
        else:
            poc_html = "<p class='low'>未执行 PoC 验证。</p>"

    # 分层验证（L2 路径穿越 / L3 代码注入）
    if chain_result:
        l2 = chain_result.get("level2_traversal") or {}
        l3 = chain_result.get("level3_injection") or {}
        l2_ok = bool(l2.get("ok"))
        l2_rows = "".join(
            "<tr><td class='mono'>%s</td><td class='mono'>%d</td>"
            "<td class='%s'>%s</td><td>%s</td></tr>" % (
                _e(a.get("dir")), a.get("path_len") or 0,
                _level_class("ok" if a.get("state") == "traversed" else "warn"),
                _e(a.get("state")), _e(a.get("note")))
            for a in (l2.get("attempts") or []))
        l3_map = {
            "executed": ("bad", "已执行（拿到命令回显）"),
            "rejected_by_compiler": ("warn", "被编译器拒绝"),
            "path_not_found": ("warn", "路径未解析到目标文件"),
            "url_too_long": ("warn", "被 maxUrlLength 拦截"),
            "failed": ("warn", "未成功"),
        }
        l3_cls, l3_txt = l3_map.get(l3.get("state", ""), ("warn", "未判定"))
        l3_out = (l3.get("output") or "").strip()
        l3_out = _e(" ⏎ ".join(l3_out.splitlines()[:6]) if l3_out else "-")
        chain_html = """
        <h3>分层验证（L2 路径穿越 · L3 代码注入）</h3>
        <table>
          <tr><th style="width:170px">L2 路径穿越</th><td class="%s">%s</td></tr>
          <tr><th>L2 说明</th><td>%s</td></tr>
          <tr><th>L3 代码注入</th><td class="%s">%s</td></tr>
          <tr><th>L3 注入宿主页</th><td class="mono">%s</td></tr>
          <tr><th>L3 命令回显</th><td class="mono">%s</td></tr>
          <tr><th>综合结论</th><td><b>%s</b></td></tr>
        </table>
        <h3>L2 探测明细</h3>
        <table><tr><th>WinSxS 组件目录</th><th style="width:110px">物理路径长度</th>
        <th style="width:100px">状态</th><th>说明</th></tr>%s</table>
        """ % ("ok" if l2_ok else "warn", "已复现" if l2_ok else "未复现",
               _e(l2.get("note") or "-"), l3_cls, _e(l3_txt),
               _e(l3.get("page") or "-"), l3_out,
               _e(chain_result.get("summary") or "-"), l2_rows)
    else:
        chain_html = ""

    # 主机核查
    if host_result:
        host_rows = "".join(
            "<tr><td>%s</td><td class='%s'>%s</td><td class='mono'>%s</td></tr>" % (
                _e(r["item"]), _level_class(r.get("level", "")), _e(r["result"]), _e(r["detail"]))
            for r in host_result["rows"])
        sites = host_result.get("sites") or []
        site_rows = "".join(
            "<tr><td>%s</td><td class='mono'>%s</td><td class='mono'>%s</td><td>%s</td><td>%s</td></tr>" % (
                _e(s["name"]), _e(s["binding"]), _e(s["physical"]), _e(s["target"]), _e(s["language"]))
            for s in sites) or "<tr><td colspan='5' class='low'>未采集到站点</td></tr>"
        vtext = {"PATCHED": "已修复", "PATCHED_PENDING_RESTART": "已打补丁但未重启",
                 "VULNERABLE_UNPATCHED": "存在漏洞（未打补丁）", "NOT_AFFECTED_PLATFORM": "不受影响",
                 "NO_FIX_AVAILABLE_REVIEW": "微软未发布修复，需人工处置", "UNKNOWN": "无法判定"}.get(
            host_result["verdict"], "无法判定")
        host_html = """
        <p>本机结论：<span class="badge %s">%s</span></p>
        <table>%s</table>
        <h3>IIS 站点与框架目标版本</h3>
        <table><tr><th>站点</th><th>绑定</th><th>物理路径</th><th>targetFramework</th><th>默认语言</th></tr>%s</table>
        """ % ("b-red" if host_result["verdict"] == "VULNERABLE_UNPATCHED" else "b-green",
               _e(vtext), host_rows, site_rows)
    else:
        host_html = "<p class='low'>未执行本机核查。</p>"

    # 日志
    if log_findings:
        log_rows = "".join(
            "<tr><td class='mono'>%s</td><td class='mono'>%s</td><td>%s</td><td class='%s'>%s</td>"
            "<td class='mono'>%s</td><td>%s</td></tr>" % (
                _e(f["time"]), _e(f["client"]), _e(f["status"]), _level_class(f["level"]),
                _e(f["level"]), _e(f["uri"][:220] + ("…" if len(f["uri"]) > 220 else "")), _e(f["rules"]))
            for f in log_findings[:400])
        log_html = """
        <p>共扫描 %d 个日志文件、%d 行记录，命中 %d 条（高危 %d / 中危 %d / 低危 %d）。</p>
        <table><tr><th>时间</th><th>源 IP</th><th>状态</th><th>等级</th><th>请求 URI</th><th>命中规则</th></tr>%s</table>
        """ % (log_stats.get("files", 0), log_stats.get("lines", 0), log_stats.get("hits", 0),
               log_stats.get("high", 0), log_stats.get("medium", 0), log_stats.get("low", 0), log_rows)
    else:
        log_html = "<p class='low'>未执行日志狩猎，或未发现命中。</p>"

    doc = """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<title>NemesIIS(CVE-2026-142748) 检测报告</title><style>%s</style></head><body><div class="wrap">
<header>
  <div class="brand">NEMES-IIS · VULNERABILITY ASSESSMENT</div>
  <h1>NemesIIS（CVE-2026-142748）检测与验证报告</h1>
  <div class="meta"><span>生成时间：%s</span><span>报告编号：NMS-%s</span>
  <span class="badge b-red">CVSS 9.8 严重</span><span class="badge b-amber">在野利用中</span></div>
</header>
<div class="cards">
  <div class="card"><div class="k">扫描目标</div><div class="v">%d</div><div class="s">个 URL / 站点</div></div>
  <div class="card"><div class="k">疑似暴露</div><div class="v" style="color:#b3261e">%d</div><div class="s">IIS + ASP.NET Framework</div></div>
  <div class="card"><div class="k">不受影响</div><div class="v" style="color:#0b8563">%d</div><div class="s">ASP.NET Core / 其它</div></div>
  <div class="card"><div class="k">日志命中</div><div class="v" style="color:#8a5a00">%d</div><div class="s">高危 %d 条</div></div>
</div>

<section><h2>一、漏洞要点</h2>
<p>CVE-2026-142748（代号 NemesIIS）是 <b>.NET Framework 上 ASP.NET 运行时编译管道</b>的代码注入缺陷
（CWE-94），位于平台而非某个应用，因此<b>默认配置的 IIS + ASP.NET 站点即是攻击面</b>，
无需认证、无需用户交互，单个 HTTP GET 请求即可在 w3wp.exe 中以应用程序池身份执行任意代码。
攻击链由三个逻辑缺陷串联：旧版路径处理的三点回溯、无 Cookie 会话改写中的查询指针失效、
VB.NET 代码生成器未转义页面物理路径。</p>
<div class="note">关键判断：<b>System.Web.dll 的文件版本</b>才是补丁状态的可靠依据；
站点是否声明 <code>targetFramework &gt;= 4.6.2</code> 决定旧版路径处理是否启用，
而 ASP.NET Core / .NET 5+ 完全不受影响。</div>
</section>

<section><h2>二、目标排查结果</h2>
<table><tr><th>目标</th><th>判定</th><th>Server</th><th>X-AspNet-Version</th><th>状态码</th><th>耗时</th></tr>%s</table>
</section>

<section><h2>三、PoC 验证</h2>%s%s</section>

<section><h2>四、本机补丁核查</h2>%s</section>

<section><h2>五、日志狩猎</h2>%s</section>

<section><h2>六、处置建议</h2>
<ul>
<li><b>立即安装 2026-12-08 的 .NET Framework 安全更新</b>（KB5137282/5137284/5137287/5137288/5137289/5137295 等，按操作系统与框架版本选择），并<b>重启整机</b>——w3wp.exe 未重启会继续加载内存中的旧 System.Web.dll。</li>
<li>对 12 月 8 日之后仍未打补丁且对外暴露的服务器，按<b>已失陷</b>做排查：w3wp.exe 拉起 vbc.exe / cmd.exe / powershell.exe / sqlps.exe、Temporary ASP.NET Files 下异常程序集、Cobalt Strike 内存注入、Mallox 勒索迹象。</li>
<li>临时缓解：Azure WAF 自定义规则 <code>CVE2026142748</code>、Akamai Rapid Rule 3000993、Check Point CPAI-2026-19574；将站点 <code>httpRuntime targetFramework</code> 提升至 4.6.2 以上可关闭旧版路径分支（需回归测试）。<b>把 cookieless 设为 UseCookies 不是缓解措施。</b></li>
<li>轮换应用程序池身份可读的所有凭据：web.config 连接串、machineKey、服务账号口令。</li>
<li>Server 2012 / 2012 R2 微软未发布修复，必须迁移或做网络层隔离。</li>
</ul>
</section>

<footer>本报告由「NemesIIS 漏洞检测与验证平台」生成，仅限已获授权的资产使用。
数据来源：Microsoft MSRC、Searchlight Cyber、VulnCheck、Bitdefender、Unit 42、CISA/CERT-EU。</footer>
</div></body></html>""" % (CSS, now, time.strftime("%Y%m%d%H%M%S"), total, exposed, core,
                          log_stats.get("hits", 0), log_stats.get("high", 0),
                          scan_rows, poc_html, chain_html, host_html, log_html)

    with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(doc.replace("\r\n", "\n"))
    return out_path
