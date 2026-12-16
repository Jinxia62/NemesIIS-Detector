// 补丁数据库与修复引擎。
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// ---- 补丁数据库 ----

type KBInfo struct {
	OSFamily     string         `json:"os_family"`
	OSLabel      string         `json:"os_label"`
	Dotnet       []string       `json:"dotnet"`
	DotnetLabel  string         `json:"dotnet_label"`
	FixedVer     map[string][4]uint16 `json:"-"`
	CatalogURL   string         `json:"catalog_url"`
	SupportURL   string         `json:"support_url"`
	SizeApprox   string         `json:"size_approx"`
	ReleaseDate  string         `json:"release_date"`
	RestartReq   bool           `json:"restart_required"`
}

var kbDatabase = map[string]KBInfo{
	"KB5137299": {"win11_26h2", "Windows 11 26H2", []string{"3.5", "4.8.1_26h2"}, ".NET Framework 3.5 和 4.8.1",
		map[string][4]uint16{"3.5": {2, 0, 50727, 9192}, "4.8.1_26h2": {4, 8, 10011, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137299", "https://support.microsoft.com/help/5137299", "约 100 MB", "2026-12-08", true},
	"KB5137297": {"win11_26h1", "Windows 11 26H1", []string{"4.8.1"}, ".NET Framework 4.8.1",
		map[string][4]uint16{"4.8.1": {4, 8, 9366, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137297", "https://support.microsoft.com/help/5137297", "约 90 MB", "2026-12-08", true},
	"KB5137282": {"win11_25h2_24h2_srv2025", "Windows 11 25H2 / 24H2 / Server 2025", []string{"3.5", "4.8.1"}, ".NET Framework 3.5 和 4.8.1",
		map[string][4]uint16{"3.5": {2, 0, 50727, 9192}, "4.8.1": {4, 8, 9366, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137282", "https://support.microsoft.com/help/5137282", "约 95 MB", "2026-12-08", true},
	"KB5137287": {"srv2022", "Windows Server 2022", []string{"3.5", "4.8"}, ".NET Framework 3.5 和 4.8",
		map[string][4]uint16{"3.5": {2, 0, 50727, 9192}, "4.8": {4, 8, 4813, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137287", "https://support.microsoft.com/help/5137287", "约 80 MB", "2026-12-08", true},
	"KB5137284": {"srv2022", "Windows Server 2022", []string{"3.5", "4.8.1"}, ".NET Framework 3.5 和 4.8.1",
		map[string][4]uint16{"3.5": {2, 0, 50727, 9192}, "4.8.1": {4, 8, 9366, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137284", "https://support.microsoft.com/help/5137284", "约 95 MB", "2026-12-08", true},
	"KB5139776": {"srv2022", "Windows Server 2022（组合）", []string{"3.5", "4.8", "4.8.1"}, ".NET Framework 3.5, 4.8 和 4.8.1",
		map[string][4]uint16{"3.5": {2, 0, 50727, 9192}, "4.8": {4, 8, 4813, 0}, "4.8.1": {4, 8, 9366, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5139776", "https://support.microsoft.com/help/5139776", "约 175 MB", "2026-12-08", true},
	"KB5137288": {"win10_22h2", "Windows 10 22H2", []string{"3.5", "4.8"}, ".NET Framework 3.5 和 4.8",
		map[string][4]uint16{"3.5": {2, 0, 50727, 9192}, "4.8": {4, 8, 4813, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137288", "https://support.microsoft.com/help/5137288", "约 79 MB", "2026-12-08", true},
	"KB5137285": {"win10_22h2", "Windows 10 22H2", []string{"3.5", "4.8.1"}, ".NET Framework 3.5 和 4.8.1",
		map[string][4]uint16{"3.5": {2, 0, 50727, 9192}, "4.8.1": {4, 8, 9366, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137285", "https://support.microsoft.com/help/5137285", "约 93 MB", "2026-12-08", true},
	"KB5139773": {"win10_22h2", "Windows 10 22H2（组合）", []string{"3.5", "4.8", "4.8.1"}, ".NET Framework 3.5, 4.8 和 4.8.1",
		map[string][4]uint16{"3.5": {2, 0, 50727, 9192}, "4.8": {4, 8, 4813, 0}, "4.8.1": {4, 8, 9366, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5139773", "https://support.microsoft.com/help/5139773", "约 172 MB", "2026-12-08", true},
	"KB5139806": {"win10_21h2", "Windows 10 21H2（组合）", []string{"3.5", "4.8", "4.8.1"}, ".NET Framework 3.5, 4.8 和 4.8.1",
		map[string][4]uint16{"3.5": {2, 0, 50727, 9192}, "4.8": {4, 8, 4813, 0}, "4.8.1": {4, 8, 9366, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5139806", "https://support.microsoft.com/help/5139806", "约 172 MB", "2026-12-08", true},
	"KB5137290": {"srv2019_win10_1809", "Windows Server 2019 / Win10 1809", []string{"3.5_s2019", "4.6-4.7"}, ".NET Framework 3.5 和 4.7.2",
		map[string][4]uint16{"3.5_s2019": {2, 0, 50727, 9077}, "4.6-4.7": {4, 7, 4152, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137290", "https://support.microsoft.com/help/5137290", "约 75 MB", "2026-12-08", true},
	"KB5137289": {"srv2019_win10_1809", "Windows Server 2019 / Win10 1809", []string{"3.5_s2019", "4.8"}, ".NET Framework 3.5 和 4.8",
		map[string][4]uint16{"3.5_s2019": {2, 0, 50727, 9077}, "4.8": {4, 8, 4813, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137289", "https://support.microsoft.com/help/5137289", "约 80 MB", "2026-12-08", true},
	"KB5139772": {"srv2019_win10_1809", "Windows Server 2019 / Win10 1809（组合）", []string{"3.5_s2019", "4.6-4.7", "4.8"}, ".NET Framework 3.5, 4.7.2 和 4.8",
		map[string][4]uint16{"3.5_s2019": {2, 0, 50727, 9077}, "4.6-4.7": {4, 7, 4152, 0}, "4.8": {4, 8, 4813, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5139772", "https://support.microsoft.com/help/5139772", "约 155 MB", "2026-12-08", true},
	"KB5134786": {"srv2016_win10_1607", "Windows Server 2016 / Win10 1607", []string{"3.5_s2016", "4.6-4.7"}, ".NET Framework 3.5, 4.6.2–4.7.2",
		map[string][4]uint16{"3.5_s2016": {2, 0, 50727, 8990}, "4.6-4.7": {4, 7, 4152, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5134786", "https://support.microsoft.com/help/5134786", "约 70 MB", "2026-12-08", true},
	"KB5137295": {"srv2016_win10_1607", "Windows Server 2016 / Win10 1607", []string{"4.8"}, ".NET Framework 4.8",
		map[string][4]uint16{"4.8": {4, 8, 4813, 0}},
		"https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137295", "https://support.microsoft.com/help/5137295", "约 78 MB", "2026-12-08", true},
}

var osFamilyMap = map[int]string{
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

func osFamilyFor(build int) string {
	if f, ok := osFamilyMap[build]; ok {
		return f
	}
	if build >= 28000 {
		return "win11_26h1"
	}
	if build >= 26300 {
		return "win11_26h2"
	}
	if build >= 26100 {
		return "win11_25h2_24h2_srv2025"
	}
	if build >= 22631 {
		return "win11_23h2"
	}
	if build >= 22621 {
		return "win11_22h2"
	}
	if build >= 22000 {
		return "win11_21h2"
	}
	if build >= 20348 {
		return "srv2022"
	}
	if build >= 19045 {
		return "win10_22h2"
	}
	if build >= 19044 {
		return "win10_21h2"
	}
	if build >= 17763 {
		return "srv2019_win10_1809"
	}
	if build >= 14393 {
		return "srv2016_win10_1607"
	}
	return ""
}

func findRequiredKBs(osBuild int, unpatched []string) []map[string]interface{} {
	family := osFamilyFor(osBuild)
	if family == "" {
		return []map[string]interface{}{}
	}
	type candidate struct {
		id      string
		kb      KBInfo
		covered int
	}
	var cands []candidate
	for id, kb := range kbDatabase {
		if kb.OSFamily != family {
			continue
		}
		count := 0
		for _, b := range kb.Dotnet {
			for _, u := range unpatched {
				if b == u {
					count++
					break
				}
			}
		}
		if count > 0 {
			cands = append(cands, candidate{id, kb, count})
		}
	}
	// 按覆盖数降序
	for i := 0; i < len(cands); i++ {
		for j := i + 1; j < len(cands); j++ {
			if cands[j].covered > cands[i].covered {
				cands[i], cands[j] = cands[j], cands[i]
			}
		}
	}
	var result []map[string]interface{}
	seen := map[string]bool{}
	for _, c := range cands {
		var covers []string
		for _, b := range c.kb.Dotnet {
			for _, u := range unpatched {
				if b == u && !seen[b] {
					covers = append(covers, b)
					seen[b] = true
					break
				}
			}
		}
		if len(covers) > 0 {
			result = append(result, map[string]interface{}{
				"id": c.id, "info": c.kb, "covers": covers,
			})
		}
	}
	return result
}

// ---- 配置加固 ----

type HardenResult struct {
	Site    string   `json:"site"`
	Path    string   `json:"path"`
	OK      bool     `json:"ok"`
	Changes []string `json:"changes"`
}

func hardenWebconfig(wcPath, targetVer string) (bool, []string) {
	if _, err := os.Stat(wcPath); err != nil {
		return false, []string{fmt.Sprintf("文件不存在：%s", wcPath)}
	}
	data, err := os.ReadFile(wcPath)
	if err != nil {
		return false, []string{fmt.Sprintf("读取失败：%s", err)}
	}
	var changes []string
	content := string(data)
	changed := false

	// 简单的文本替换方式处理 web.config（避免完整 XML round-trip 丢失格式）
	re := regexp.MustCompile(`(?s)<compilation([^>]*?)/?>`)
	if m := re.FindStringSubmatch(content); m != nil {
		attrs := m[1]
		orig := m[0]
		newAttrs := attrs
		if !strings.Contains(newAttrs, `debug="false"`) {
			newAttrs = regexp.MustCompile(`debug="[^"]*"`).ReplaceAllString(newAttrs, `debug="false"`)
			if !strings.Contains(newAttrs, "debug=") {
				newAttrs += ` debug="false"`
			}
			changes = append(changes, "compilation.debug → false")
			changed = true
		}
		if !strings.Contains(newAttrs, `targetFramework="`+targetVer+`"`) {
			newAttrs = regexp.MustCompile(`targetFramework="[^"]*"`).ReplaceAllString(newAttrs, `targetFramework="`+targetVer+`"`)
			if !strings.Contains(newAttrs, "targetFramework=") {
				newAttrs += ` targetFramework="` + targetVer + `"`
			}
			changes = append(changes, "compilation.targetFramework → "+targetVer)
			changed = true
		}
		if changed {
			content = strings.Replace(content, orig, "<compilation"+newAttrs+"/>", 1)
		}
	}

	re2 := regexp.MustCompile(`(?s)<httpRuntime([^>]*?)/?>`)
	if m := re2.FindStringSubmatch(content); m != nil {
		orig := m[0]
		newAttrs := m[1]
		if !strings.Contains(newAttrs, `targetFramework="`+targetVer+`"`) {
			newAttrs = regexp.MustCompile(`targetFramework="[^"]*"`).ReplaceAllString(newAttrs, `targetFramework="`+targetVer+`"`)
			if !strings.Contains(newAttrs, "targetFramework=") {
				newAttrs += ` targetFramework="` + targetVer + `"`
			}
			changes = append(changes, "httpRuntime.targetFramework → "+targetVer)
			changed = true
			content = strings.Replace(content, orig, "<httpRuntime"+newAttrs+"/>", 1)
		}
	} else {
		// 不存在则在 </system.web> 前插入
		if strings.Contains(content, "</system.web>") {
			content = strings.Replace(content, "</system.web>",
				"  <httpRuntime targetFramework=\""+targetVer+"\"/>\n</system.web>", 1)
			changes = append(changes, "新增 httpRuntime targetFramework="+targetVer)
			changed = true
		}
	}

	re3 := regexp.MustCompile(`(?s)<sessionState([^>]*?)/?>`)
	if m := re3.FindStringSubmatch(content); m != nil {
		orig := m[0]
		newAttrs := m[1]
		if !strings.Contains(newAttrs, `cookieless="UseCookies"`) {
			newAttrs = regexp.MustCompile(`cookieless="[^"]*"`).ReplaceAllString(newAttrs, `cookieless="UseCookies"`)
			if !strings.Contains(newAttrs, "cookieless=") {
				newAttrs += ` cookieless="UseCookies"`
			}
			changes = append(changes, "sessionState.cookieless → UseCookies")
			changed = true
			content = strings.Replace(content, orig, "<sessionState"+newAttrs+"/>", 1)
		}
	} else {
		if strings.Contains(content, "</system.web>") {
			content = strings.Replace(content, "</system.web>",
				"  <sessionState cookieless=\"UseCookies\"/>\n</system.web>", 1)
			changes = append(changes, "新增 sessionState cookieless=UseCookies")
			changed = true
		}
	}

	if changed {
		// 备份
		bak := wcPath + ".bak_nemesiis"
		if _, err := os.Stat(bak); os.IsNotExist(err) {
			os.WriteFile(bak, data, 0644)
			changes = append(changes, "原文件已备份至 "+filepath.Base(bak))
		}
		os.WriteFile(wcPath, []byte(content), 0644)
	}
	if len(changes) == 0 {
		changes = append(changes, "配置已是安全状态，无需修改")
	}
	return changed, changes
}

func hardenAllSites(windir string) []HardenResult {
	sites := iisSites(windir)
	var results []HardenResult
	for _, s := range sites {
		if s.Physical == "-" || s.Physical == "" {
			results = append(results, HardenResult{Site: s.Name, OK: false, Changes: []string{"站点物理路径未知，跳过"}})
			continue
		}
		wc := filepath.Join(s.Physical, "web.config")
		ok, changes := hardenWebconfig(wc, "4.6.2")
		results = append(results, HardenResult{Site: s.Name, Path: wc, OK: ok, Changes: changes})
	}
	return results
}

// ---- 补丁安装 ----

func installPatchesWUA(kbIDs []string) (bool, string) {
	if len(kbIDs) == 0 {
		return false, "未指定要安装的 KB"
	}
	var filters []string
	for _, kb := range kbIDs {
		filters = append(filters, fmt.Sprintf("$update.Title -match '%s'", kb))
	}
	psScript := fmt.Sprintf(`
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
    # 再搜一次包含可选更新（.NET Framework 更新常归类为可选）
    $all = $searcher.Search("IsInstalled=0 and Type='Software'")
    foreach ($update in $all.Updates) {
        if (%s) {
            $already = $false
            foreach ($x in $toInstall) { if ($x.IdentityUpdateRevision -eq $update.IdentityUpdateRevision -and $x.Title -eq $update.Title) { $already = $true } }
            if (-not $already) { Write-Host ("找到(可选): " + $update.Title); $toInstall += $update }
        }
    }
}
if ($toInstall.Count -eq 0) {
    Write-Host 'NO_UPDATE_FOUND'
    exit 1
}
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
`, strings.Join(filters, " or "), strings.Join(filters, " or "))

	cmd := exec.Command("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", psScript)
	out, err := cmd.CombinedOutput()
	output := string(out)
	if strings.Contains(output, "NOT_ADMIN") {
		return false, "未以管理员身份运行：Windows Update 安装需要管理员权限，请右键『以管理员身份运行』NemesIIS.exe 后重试，或手动下载 MSU 安装"
	}
	if strings.Contains(output, "INSTALL_DONE") {
		code := wuaResultCode(output)
		if code != "2" && code != "3" {
			if code == "" {
				code = "未知"
			}
			return false, fmt.Sprintf("补丁安装失败（Windows Update 结果码 %s），请检查 Windows Update 服务或手动下载 MSU 安装", code)
		}
		msg := "补丁安装完成"
		if code == "3" {
			msg = "补丁安装完成（部分更新返回错误，建议重新检测确认）"
		}
		if strings.Contains(output, "REBOOT_REQUIRED") {
			msg += "，需要重启服务器才能生效"
		}
		return true, msg
	}
	if strings.Contains(output, "NO_UPDATE_FOUND") {
		return false, "Windows Update 未找到待安装的更新：可能已修复、Windows Update 被策略/安全软件禁用，或当前系统版本已停止支持（如 Windows 10 22H2 家庭版/专业版，无 ESU 时 Windows Update 不再推送 2026-12 更新）。请点击下方补丁下载表中的『下载』前往 Microsoft Update Catalog 手动下载安装，或以管理员身份重试"
	}
	if err != nil {
		return false, fmt.Sprintf("安装异常：%s", output[len(output)-min(len(output), 500):])
	}
	return false, "安装未完成"
}

// wuaResultCode 解析 Windows Update Agent 输出的 RESULT_CODE（2 成功 / 3 部分成功 / 4 失败 / 5 中止）。
func wuaResultCode(output string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "RESULT_CODE=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "RESULT_CODE="))
		}
	}
	return ""
}

func installMSU(msuPath string) (bool, string) {
	if _, err := os.Stat(msuPath); err != nil {
		return false, "MSU 文件不存在：" + msuPath
	}
	cmd := exec.Command("wusa.exe", msuPath, "/quiet", "/norestart")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return true, "MSU 补丁安装成功"
	}
	if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 3010 {
		return true, "MSU 补丁安装成功，需要重启"
	}
	return false, fmt.Sprintf("wusa.exe 失败：%s", string(out))
}

// ---- 修复验证 ----

func verifyFix() map[string]interface{} {
	result := checkHost()
	text := "无法判定"
	level := "warn"
	switch result.Verdict {
	case "PATCHED":
		text = "已修复"
		level = "ok"
	case "PATCHED_PENDING_RESTART":
		text = "已打补丁但未重启"
		level = "warn"
	case "VULNERABLE_UNPATCHED":
		text = "存在漏洞（未打补丁）"
		level = "bad"
	case "NOT_AFFECTED_PLATFORM":
		text = "不受影响"
		level = "ok"
	case "NO_FIX_AVAILABLE_REVIEW":
		text = "微软未发布修复"
		level = "warn"
	}
	msg := text
	switch result.Verdict {
	case "PATCHED":
		msg = "验证通过：所有 .NET Framework 副本均已达到修复基线"
	case "PATCHED_PENDING_RESTART":
		msg = "补丁已安装但尚未重启，请重启服务器并回收 IIS 应用程序池后再验证"
	case "VULNERABLE_UNPATCHED":
		if result.PendingReboot {
			msg = "检测到系统存在待重启标记，且 System.Web.dll 尚未更新到基线版本：补丁可能需要重启后才落盘生效，请先重启服务器并回收 IIS 应用程序池，再重新验证"
		} else {
			msg = "仍有低于基线的副本存在，请确认补丁与系统版本/分支匹配并已正确安装"
		}
	}
	return map[string]interface{}{
		"verdict": result.Verdict, "verdict_text": text, "level": level,
		"message": msg, "pending_reboot": result.PendingReboot,
		"rows": result.Rows, "sites": result.Sites,
	}
}

// ---- 一键修复 ----

func fullRepair(action string, kbIDs []string, msuPath string) map[string]interface{} {
	steps := []map[string]interface{}{}

	if action == "config" || action == "all" {
		step := map[string]interface{}{"step": "配置加固", "status": "running"}
		results := hardenAllSites(osInfo().Windir)
		okCount := 0
		for _, r := range results {
			if r.OK {
				okCount++
			}
		}
		step["status"] = "done"
		step["ok"] = okCount > 0
		step["detail"] = fmt.Sprintf("加固 %d/%d 个站点", okCount, len(results))
		step["sites"] = results
		steps = append(steps, step)
	}

	if action == "patch" || action == "all" {
		step := map[string]interface{}{"step": "补丁安装", "status": "running"}
		var ok bool
		var msg string
		if msuPath != "" {
			ok, msg = installMSU(msuPath)
		} else {
			note := ""
			// 前端未显式传 KB 时，自动检测本机缺失补丁并推导应装 KB
			if len(kbIDs) == 0 {
				det := detectMissingPatches()
				if reqs, _ := det["required_kbs"].([]map[string]interface{}); len(reqs) > 0 {
					for _, r := range reqs {
						if id, _ := r["id"].(string); id != "" {
							kbIDs = append(kbIDs, id)
						}
					}
				}
				note, _ = det["kb_note"].(string)
			}
			if len(kbIDs) == 0 {
				msg = "本机未检测到需要安装的补丁（可能已修复或未匹配到系统版本）"
				if note != "" {
					msg += "：" + note
				}
				ok = false
			} else {
				ok, msg = installPatchesWUA(kbIDs)
			}
		}
		step["status"] = "done"
		step["ok"] = ok
		step["detail"] = msg
		steps = append(steps, step)
	}

	if action == "all" || action == "verify" {
		step := map[string]interface{}{"step": "修复验证", "status": "running"}
		detail := verifyFix()
		step["status"] = "done"
		step["ok"] = detail["level"] == "ok"
		step["detail"] = detail["message"]
		step["verify"] = detail
		steps = append(steps, step)
	}

	return map[string]interface{}{
		"steps": steps, "timestamp": osInfo().Label,
	}
}

// ---- 检测缺失补丁 ----

func detectMissingPatches() map[string]interface{} {
	info := osInfo()
	copies := systemWebCopies(info.Windir)

	unpatched := []string{}
	patched := []string{}
	for _, c := range copies {
		if c.Kind != "framework" && c.Kind != "gac" {
			continue
		}
		branch := branchFor(c.Version, info.Build)
		if branch == "" {
			continue
		}
		base := fixedBase[branch]
		if compareVersion(c.Version, base) >= 0 {
			patched = append(patched, branch)
		} else {
			unpatched = append(unpatched, branch)
		}
	}
	unpatched = uniqueStrings(unpatched)
	patched = uniqueStrings(patched)

	family := osFamilyFor(info.Build)
	requiredKBs := findRequiredKBs(info.Build, unpatched)

	allKBs := map[string]KBInfo{}
	for id, kb := range kbDatabase {
		if kb.OSFamily == family {
			allKBs[id] = kb
		}
	}

	covered := map[string]bool{}
	for _, r := range requiredKBs {
		if covers, ok := r["covers"].([]string); ok {
			for _, c := range covers {
				covered[c] = true
			}
		}
	}
	var missing []string
	for _, b := range unpatched {
		if !covered[b] {
			missing = append(missing, b)
		}
	}
	kbNote := ""
	if len(missing) > 0 {
		if len(allKBs) == 0 {
			kbNote = fmt.Sprintf("当前系统版本（%s）不在内置补丁库的 2026-12 更新覆盖范围内（如 Windows 11 21H2/22H2/23H2、Windows Server 2012/2012 R2），没有可推荐的 KB。请升级到受支持的系统版本，或通过 Windows Update 检查 .NET Framework 累积更新，并配合 WAF/网络层缓解。", info.Label)
		} else {
			kbNote = fmt.Sprintf("分支 %s 未匹配到内置 KB 数据，请通过 Windows Update 或 Microsoft Update Catalog 手动查找对应更新，或安装 .NET Framework 离线安装包覆盖旧分支。", strings.Join(missing, "、"))
		}
	}

	return map[string]interface{}{
		"os":                  info,
		"os_build":            info.Build,
		"os_family":           family,
		"unpatched_branches":  unpatched,
		"patched_branches":    patched,
		"required_kbs":        requiredKBs,
		"all_kbs":             allKBs,
		"kb_note":             kbNote,
	}
}

func uniqueStrings(s []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
