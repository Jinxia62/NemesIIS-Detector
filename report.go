// HTML 取证报告生成。
package main

import (
	"fmt"
	"html"
	"os"
	"strings"
	"time"
)

const reportCSS = `:root{--bg:#f6f7f7;--panel:#ffffff;--line:#e6e8e8;--text:#14181a;--muted:#8a9492;--red:#d93a38;--amber:#b4741a;--green:#0f9d78;}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:"Microsoft YaHei UI","Segoe UI",sans-serif;font-size:14px;line-height:1.65}
.wrap{max-width:1160px;margin:0 auto;padding:36px 26px 80px}header{border-bottom:1px solid var(--line);padding-bottom:22px;margin-bottom:26px}
.brand{color:var(--green);font-size:12px;letter-spacing:.16em;text-transform:uppercase;font-weight:600}
h1{margin:8px 0 12px;font-size:27px;font-weight:700}.meta{color:var(--muted);font-size:13px}.meta span{margin-right:18px}
.badge{display:inline-block;padding:2px 10px;border-radius:20px;font-size:12px;font-weight:600;border:1px solid;margin-left:6px}
.b-red{color:#b3261e;border-color:#f3d3d0;background:#fdf1f0}.b-amber{color:#8a5a00;border-color:#f1e2c0;background:#fef7e8}.b-green{color:#0b8563;border-color:#cdeae0;background:#effaf6}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:24px 0 30px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.card .k{color:var(--muted);font-size:12px}.card .v{font-size:22px;font-weight:700;margin-top:6px}.card .s{color:var(--muted);font-size:12px;margin-top:4px}
section{margin:34px 0}h2{font-size:18px;margin:0 0 14px;padding-left:11px;border-left:3px solid var(--green)}
h3{font-size:15px;margin:22px 0 8px}table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden;font-size:13px}
th,td{padding:9px 12px;text-align:left;border-bottom:1px solid #f0f2f2;vertical-align:top}th{background:#fafbfb;color:#5d6664;font-weight:600;font-size:12px}
tr:last-child td{border-bottom:none}td.mono{font-family:Consolas,monospace;font-size:12px;word-break:break-all}
.high{color:#b3261e}.medium{color:#8a5a00}.low{color:#1f5fa8}.ok{color:#0b8563}.warn{color:#8a5a00}.bad{color:#b3261e}
pre{background:#fbfcfc;border:1px solid var(--line);border-radius:10px;padding:14px;overflow-x:auto;font-family:Consolas,monospace;font-size:12px;white-space:pre-wrap;word-break:break-all}
.note{background:#f4f9fe;border-left:3px solid #2563c9;padding:12px 16px;border-radius:0 8px 8px 0;margin:14px 0}
ul{margin:8px 0 8px 20px;padding:0}li{margin:5px 0}code{background:#f1f4f3;border:1px solid #e6e8e8;border-radius:4px;padding:1px 5px;font-size:12.5px;font-family:Consolas,monospace}
footer{margin-top:46px;padding-top:18px;border-top:1px solid var(--line);color:var(--muted);font-size:12px}
@media print{body{background:#fff}.wrap{padding:0}}`

func esc(s string) string {
	return html.EscapeString(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n"))
}

func levelClass(text string) string {
	switch text {
	case "高危", "bad":
		return "high"
	case "中危", "warn":
		return "medium"
	case "低危":
		return "low"
	case "ok":
		return "ok"
	}
	return ""
}

func buildReport(scan []ProbeResult, poc map[string]interface{}, host *HostCheckResult,
	logFindings []LogFinding, logStats LogStats, outPath string, chain *ChainResult) error {

	now := time.Now().Format("2006-01-02 15:04:05")
	total := len(scan)
	exposed := 0
	coreCount := 0
	for _, r := range scan {
		if r.Verdict == "LIKELY_EXPOSED" {
			exposed++
		}
		if r.Verdict == "ASPNET_CORE" {
			coreCount++
		}
	}

	// 扫描表
	var scanRows string
	for _, r := range scan {
		cls := "warn"
		if r.Verdict == "LIKELY_EXPOSED" {
			cls = "bad"
		} else if r.Verdict == "ASPNET_CORE" || r.Verdict == "IIS_ONLY" {
			cls = "ok"
		}
		scanRows += fmt.Sprintf("<tr><td class='mono'>%s</td><td class='%s'>%s</td><td class='mono'>%s</td><td class='mono'>%s</td><td>%d</td><td>%.2fs</td></tr>",
			esc(r.Target), cls, esc(r.Verdict), esc(r.Server), esc(r.AspNetVer), r.Status, r.Elapsed)
	}
	if scanRows == "" {
		scanRows = "<tr><td colspan='6' class='low'>无目标扫描记录</td></tr>"
	}

	// PoC 部分
	pocHTML := "<p class='low'>未执行 PoC 验证。</p>"
	if poc != nil {
		verdict, _ := poc["verdict"].(string)
		cls := "warn"
		if verdict == "已验证（可执行代码）" {
			cls = "bad"
		}
		pocHTML = fmt.Sprintf(`<table>
<tr><th>验证目标</th><td class="mono">%v</td></tr>
<tr><th>验证结论</th><td class="%s">%s</td></tr>
<tr><th>命中证据</th><td class="mono">%v</td></tr>
<tr><th>HTTP 状态</th><td>%v</td></tr>
</table><h3>PoC 请求包</h3><pre>%v</pre><h3>PoC 响应包</h3><pre>%v</pre>`,
			esc(fmt.Sprintf("%v", poc["target"])), cls, esc(verdict),
			esc(fmt.Sprintf("%v", poc["evidence"])),
			esc(fmt.Sprintf("%v", poc["status"])),
			esc(fmt.Sprintf("%v", poc["request"])),
			esc(fmt.Sprintf("%v", poc["response"])))
	}

	// 主机部分
	hostHTML := "<p class='low'>未执行本机核查。</p>"
	if host != nil {
		vtext := map[string]string{
			"PATCHED": "已修复", "PATCHED_PENDING_RESTART": "已打补丁但未重启",
			"VULNERABLE_UNPATCHED": "存在漏洞（未打补丁）", "NOT_AFFECTED_PLATFORM": "不受影响",
		}[host.Verdict]
		if vtext == "" {
			vtext = host.Verdict
		}
		badge := "b-green"
		if host.Verdict == "VULNERABLE_UNPATCHED" {
			badge = "b-red"
		}
		var hostRows string
		for _, r := range host.Rows {
			hostRows += fmt.Sprintf("<tr><td>%s</td><td class='%s'>%v</td><td class='mono'>%v</td></tr>",
				esc(fmt.Sprintf("%v", r["item"])),
				levelClass(fmt.Sprintf("%v", r["level"])),
				esc(fmt.Sprintf("%v", r["result"])),
				esc(fmt.Sprintf("%v", r["detail"])))
		}
		hostHTML = fmt.Sprintf("<p>本机结论：<span class='badge %s'>%s</span></p><table>%s</table>", badge, esc(vtext), hostRows)
	}

	// 日志部分
	logHTML := "<p class='low'>未执行日志狩猎，或未发现命中。</p>"
	if len(logFindings) > 0 {
		var logRows string
		for i, f := range logFindings {
			if i >= 400 {
				break
			}
			logRows += fmt.Sprintf("<tr><td class='mono'>%s</td><td class='mono'>%s</td><td>%s</td><td class='%s'>%s</td><td class='mono'>%s</td><td>%s</td></tr>",
				esc(f.Time), esc(f.Client), esc(f.Status), levelClass(f.Level), esc(f.Level), esc(f.URI), esc(f.Rules))
		}
		logHTML = fmt.Sprintf("<p>共扫描 %d 个日志文件、%d 行记录，命中 %d 条（高危 %d / 中危 %d / 低危 %d）。</p><table><tr><th>时间</th><th>源 IP</th><th>状态</th><th>等级</th><th>请求 URI</th><th>命中规则</th></tr>%s</table>",
			logStats.Files, logStats.Lines, logStats.Hits, logStats.High, logStats.Medium, logStats.Low, logRows)
	}

	doc := fmt.Sprintf(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<title>NemesIIS(CVE-2026-142748) 检测报告</title><style>%s</style></head><body><div class="wrap">
<header><div class="brand">NEMES-IIS · VULNERABILITY ASSESSMENT</div>
<h1>NemesIIS（CVE-2026-142748）检测与验证报告</h1>
<div class="meta"><span>生成时间：%s</span><span>报告编号：NMS-%s</span>
<span class="badge b-red">CVSS 9.8 严重</span><span class="badge b-amber">在野利用中</span></div></header>
<div class="cards">
<div class="card"><div class="k">扫描目标</div><div class="v">%d</div></div>
<div class="card"><div class="k">疑似暴露</div><div class="v" style="color:#b3261e">%d</div></div>
<div class="card"><div class="k">不受影响</div><div class="v" style="color:#0b8563">%d</div></div>
<div class="card"><div class="k">日志命中</div><div class="v" style="color:#8a5a00">%d</div></div>
</div>
<section><h2>一、目标排查结果</h2>
<table><tr><th>目标</th><th>判定</th><th>Server</th><th>X-AspNet-Version</th><th>状态码</th><th>耗时</th></tr>%s</table></section>
<section><h2>二、PoC 验证</h2>%s</section>
<section><h2>三、本机补丁核查</h2>%s</section>
<section><h2>四、日志狩猎</h2>%s</section>
<section><h2>五、处置建议</h2><ul>
<li><b>立即安装 2026-12-08 的 .NET Framework 安全更新</b>，并<b>重启整机</b>。</li>
<li>对未打补丁且对外暴露的服务器，按<b>已失陷</b>做排查。</li>
<li>临时缓解：将站点 <code>targetFramework</code> 提升至 4.6.2 以上。</li>
<li>轮换应用程序池身份可读的所有凭据。</li>
<li>Server 2012 / 2012 R2 微软未发布修复，必须迁移或隔离。</li>
</ul></section>
<footer>本报告由「NemesIIS 漏洞检测与验证平台」生成，仅限已获授权的资产使用。</footer>
</div></body></html>`,
		reportCSS, now, time.Now().Format("20060102150405"),
		total, exposed, coreCount, logStats.Hits,
		scanRows, pocHTML, hostHTML, logHTML)

	return os.WriteFile(outPath, []byte(strings.ReplaceAll(doc, "\r\n", "\n")), 0644)
}
