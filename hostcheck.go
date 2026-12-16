// 本机补丁基线与站点配置核查（Windows API）。
package main

import (
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var fixedBase = map[string][4]uint16{
	"3.5":        {2, 0, 50727, 9192},
	"3.5_s2019":  {2, 0, 50727, 9077},
	"3.5_s2016":  {2, 0, 50727, 8990},
	"4.6-4.7":    {4, 7, 4152, 0},
	"4.8":        {4, 8, 4813, 0},
	"4.8.1":      {4, 8, 9366, 0},
	"4.8.1_26h2": {4, 8, 10011, 0},
}

var branchLabels = map[string]string{
	"3.5":        ".NET Framework 3.5",
	"3.5_s2019":  ".NET Framework 3.5 (Server 2019)",
	"3.5_s2016":  ".NET Framework 3.5 (Server 2016)",
	"4.6-4.7":    ".NET Framework 4.6.2–4.7.2",
	"4.8":        ".NET Framework 4.8",
	"4.8.1":      ".NET Framework 4.8.1",
	"4.8.1_26h2": ".NET Framework 4.8.1 (26H2)",
}

type HostCheckResult struct {
	OS           map[string]interface{}   `json:"os"`
	IIS          bool                     `json:"iis"`
	IISVersion   string                   `json:"iis_version"`
	AspNet       bool                     `json:"aspnet"`
	Copies       []map[string]interface{} `json:"copies"`
	Rows         []map[string]interface{} `json:"rows"`
	Sites        []map[string]interface{} `json:"sites"`
	LegacySites  []string                 `json:"legacy_sites"`
	PendingReboot bool                    `json:"pending_reboot"`
	Verdict      string                   `json:"verdict"`
}

// ---- 文件版本（PE VS_FIXEDFILEINFO） ----

type vsFixedFileInfo struct {
	Signature        uint32
	StrucVersion     uint32
	FileVersionMS    uint32
	FileVersionLS    uint32
	ProductVersionMS uint32
	ProductVersionLS uint32
	FileFlagsMask    uint32
	FileFlags        uint32
	FileOS           uint32
	FileType         uint32
	FileSubtype      uint32
	FileDateMS       uint32
	FileDateLS       uint32
}

var (
	modVersion                  = syscall.NewLazyDLL("version.dll")
	procGetFileVersionInfoSizeW = modVersion.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfoW     = modVersion.NewProc("GetFileVersionInfoW")
	procVerQueryValueW          = modVersion.NewProc("VerQueryValueW")
)

func fileVersion(path string) [4]uint16 {
	if _, err := os.Stat(path); err != nil {
		return [4]uint16{0, 0, 0, 0}
	}
	p, _ := syscall.UTF16PtrFromString(path)
	size, _, _ := procGetFileVersionInfoSizeW.Call(uintptr(unsafe.Pointer(p)), 0)
	if size == 0 {
		return [4]uint16{0, 0, 0, 0}
	}
	buf := make([]byte, size)
	ok, _, _ := procGetFileVersionInfoW.Call(uintptr(unsafe.Pointer(p)), 0, size, uintptr(unsafe.Pointer(&buf[0])))
	if ok == 0 {
		return [4]uint16{0, 0, 0, 0}
	}
	sub, _ := syscall.UTF16PtrFromString("\\")
	var lpData unsafe.Pointer
	var dataSize uint32
	ok, _, _ = procVerQueryValueW.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(sub)),
		uintptr(unsafe.Pointer(&lpData)), uintptr(unsafe.Pointer(&dataSize)))
	if ok == 0 || lpData == nil {
		return [4]uint16{0, 0, 0, 0}
	}
	info := (*vsFixedFileInfo)(lpData)
	ms := info.FileVersionMS
	ls := info.FileVersionLS
	return [4]uint16{uint16(ms >> 16), uint16(ms & 0xFFFF), uint16(ls >> 16), uint16(ls & 0xFFFF)}
}

// ---- 注册表工具（纯 syscall） ----

var (
	modAdvapi32         = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW   = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegQueryValueExW = modAdvapi32.NewProc("RegQueryValueExW")
	procRegCloseKey     = modAdvapi32.NewProc("RegCloseKey")
)

const (
	hkeyLocalMachine = 0x80000002
	keyRead          = 0x20019
	keyWow6464Key    = 0x0100
)

func regReadStr(root uintptr, path, name string) string {
	var hKey uintptr
	pathPtr, _ := syscall.UTF16PtrFromString(path)
	ret, _, _ := procRegOpenKeyExW.Call(root, uintptr(unsafe.Pointer(pathPtr)), 0, keyRead|keyWow6464Key, uintptr(unsafe.Pointer(&hKey)))
	if ret != 0 {
		return ""
	}
	defer procRegCloseKey.Call(hKey)
	namePtr, _ := syscall.UTF16PtrFromString(name)
	var dataType uint32
	var dataSize uint32
	ret, _, _ = procRegQueryValueExW.Call(hKey, uintptr(unsafe.Pointer(namePtr)), 0,
		uintptr(unsafe.Pointer(&dataType)), 0, uintptr(unsafe.Pointer(&dataSize)))
	if ret != 0 || dataSize == 0 {
		return ""
	}
	buf := make([]uint16, dataSize/2+1)
	ret, _, _ = procRegQueryValueExW.Call(hKey, uintptr(unsafe.Pointer(namePtr)), 0,
		uintptr(unsafe.Pointer(&dataType)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&dataSize)))
	if ret != 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

func regReadDword(root uintptr, path, name string) uint32 {
	var hKey uintptr
	pathPtr, _ := syscall.UTF16PtrFromString(path)
	ret, _, _ := procRegOpenKeyExW.Call(root, uintptr(unsafe.Pointer(pathPtr)), 0, keyRead|keyWow6464Key, uintptr(unsafe.Pointer(&hKey)))
	if ret != 0 {
		return 0
	}
	defer procRegCloseKey.Call(hKey)
	namePtr, _ := syscall.UTF16PtrFromString(name)
	var dataType uint32
	var dataSize uint32 = 4
	var value uint32
	ret, _, _ = procRegQueryValueExW.Call(hKey, uintptr(unsafe.Pointer(namePtr)), 0,
		uintptr(unsafe.Pointer(&dataType)), uintptr(unsafe.Pointer(&value)), uintptr(unsafe.Pointer(&dataSize)))
	if ret != 0 {
		return 0
	}
	return value
}

func regExists(root uintptr, path string) bool {
	var hKey uintptr
	pathPtr, _ := syscall.UTF16PtrFromString(path)
	ret, _, _ := procRegOpenKeyExW.Call(root, uintptr(unsafe.Pointer(pathPtr)), 0, keyRead|keyWow6464Key, uintptr(unsafe.Pointer(&hKey)))
	if ret == 0 {
		procRegCloseKey.Call(hKey)
		return true
	}
	return false
}

// ---- 系统信息 ----

type OSInfo struct {
	Name       string `json:"name"`
	Edition    string `json:"edition"`
	Display    string `json:"display"`
	Build      int    `json:"build"`
	BuildStr   string `json:"build_str"`
	UBR        int    `json:"ubr"`
	Label      string `json:"label"`
	Windir     string `json:"windir"`
}

func osInfo() OSInfo {
	windir := os.Getenv("WINDIR")
	if windir == "" {
		windir = `C:\Windows`
	}
	name := regReadStr(hkeyLocalMachine, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "ProductName")
	if name == "" {
		name = "Windows"
	}
	edition := regReadStr(hkeyLocalMachine, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "EditionID")
	display := regReadStr(hkeyLocalMachine, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "DisplayVersion")
	buildStr := regReadStr(hkeyLocalMachine, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "CurrentBuildNumber")
	ubrStr := regReadStr(hkeyLocalMachine, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "UBR")
	build := 0
	ubr := 0
	fmt.Sscanf(buildStr, "%d", &build)
	fmt.Sscanf(ubrStr, "%d", &ubr)
	label := name
	if edition != "" {
		label += " " + edition
	}
	if display != "" {
		label += " " + display
	}
	label = fmt.Sprintf("%s (Build %s.%d)", strings.TrimSpace(label), buildStr, ubr)
	return OSInfo{Name: name, Edition: edition, Display: display, Build: build, BuildStr: buildStr, UBR: ubr, Label: label, Windir: windir}
}

// ---- System.Web.dll 枚举 ----

type SystemWebCopy struct {
	Path    string    `json:"path"`
	Version [4]uint16 `json:"version"`
	Kind    string    `json:"kind"`
}

func systemWebCopies(windir string) []SystemWebCopy {
	type relEntry struct {
		rel  string
		kind string
	}
	rels := []relEntry{
		{`Microsoft.NET\Framework64\v4.0.30319\System.Web.dll`, "framework"},
		{`Microsoft.NET\Framework\v4.0.30319\System.Web.dll`, "framework"},
		{`Microsoft.NET\Framework64\v2.0.50727\System.Web.dll`, "framework"},
		{`Microsoft.NET\Framework\v2.0.50727\System.Web.dll`, "framework"},
		{`Microsoft.NET\assembly\GAC_MSIL\System.Web\v4.0___b03f5f7f11d50a3a\System.Web.dll`, "gac"},
		{`Microsoft.NET\assembly\GAC_MSIL\System.Web\v2.0___b03f5f7f11d50a3a\System.Web.dll`, "gac"},
		{`Microsoft.NET\assembly\GAC_64\System.Web\v4.0___b03f5f7f11d50a3a\System.Web.dll`, "gac"},
		{`Microsoft.NET\assembly\GAC_32\System.Web\v4.0___b03f5f7f11d50a3a\System.Web.dll`, "gac"},
	}
	var out []SystemWebCopy
	for _, r := range rels {
		p := filepath.Join(windir, r.rel)
		v := fileVersion(p)
		if v != [4]uint16{0, 0, 0, 0} {
			out = append(out, SystemWebCopy{Path: p, Version: v, Kind: r.kind})
		}
	}
	// WinSxS
	winsxs := filepath.Join(windir, "WinSxS")
	if entries, err := os.ReadDir(winsxs); err == nil {
		for _, e := range entries {
			low := strings.ToLower(e.Name())
			if strings.HasPrefix(low, "msil_system.web_") || strings.HasPrefix(low, "amd64_system.web_") || strings.HasPrefix(low, "x86_system.web_") {
				p := filepath.Join(winsxs, e.Name(), "System.Web.dll")
				v := fileVersion(p)
				if v != [4]uint16{0, 0, 0, 0} {
					dup := false
					for _, c := range out {
						if c.Path == p {
							dup = true
							break
						}
					}
					if !dup {
						out = append(out, SystemWebCopy{Path: p, Version: v, Kind: "winsxs"})
					}
				}
			}
		}
	}
	return out
}

// ---- IIS / ASP.NET 检测 ----

func iisInstalled() bool {
	return regExists(hkeyLocalMachine, `SOFTWARE\Microsoft\InetStp`)
}

// iisVersion 读取 IIS 主/次版本号，返回如 "IIS 10.0"（MajorVersion.MinorVersion）。
func iisVersion() string {
	major := regReadDword(hkeyLocalMachine, `SOFTWARE\Microsoft\InetStp`, "MajorVersion")
	if major == 0 {
		return "-"
	}
	minor := regReadDword(hkeyLocalMachine, `SOFTWARE\Microsoft\InetStp`, "MinorVersion")
	return fmt.Sprintf("IIS %d.%d", major, minor)
}

func aspnetEnabled(windir string) bool {
	cands := []string{
		`Microsoft.NET\Framework64\v4.0.30319\aspnet_filter.dll`,
		`Microsoft.NET\Framework\v4.0.30319\aspnet_filter.dll`,
		`Microsoft.NET\Framework64\v2.0.50727\aspnet_filter.dll`,
		`Microsoft.NET\Framework\v2.0.50727\aspnet_filter.dll`,
	}
	for _, c := range cands {
		if _, err := os.Stat(filepath.Join(windir, c)); err == nil {
			return true
		}
	}
	return false
}

func pendingReboot() (bool, string) {
	checks := []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`,
	}
	for _, path := range checks {
		if regExists(hkeyLocalMachine, path) {
			return true, filepath.Base(path)
		}
	}
	if val := regReadStr(hkeyLocalMachine, `SYSTEM\CurrentControlSet\Control\Session Manager`, "PendingFileRenameOperations"); val != "" {
		return true, "PendingFileRenameOperations"
	}
	return false, ""
}

// ---- IIS 站点 ----

type IISSite struct {
	Name     string `json:"name"`
	Binding  string `json:"binding"`
	Physical string `json:"physical"`
	Target   string `json:"target"`
	Language string `json:"language"`
}

func iisSites(windir string) []IISSite {
	cfg := filepath.Join(windir, `System32\inetsrv\config\applicationHost.config`)
	if _, err := os.Stat(cfg); err != nil {
		return []IISSite{}
	}
	data, err := os.ReadFile(cfg)
	if err != nil {
		return []IISSite{}
	}
	var doc struct {
		Sites []struct {
			Name       string `xml:"name,attr"`
			Bindings   []struct {
				BindingInfo string `xml:"bindingInformation,attr"`
			} `xml:"bindings>binding"`
			VirtualDirs []struct {
				Path        string `xml:"path,attr"`
				PhysicalPath string `xml:"physicalPath,attr"`
			} `xml:"virtualDirectory"`
		} `xml:"site"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return []IISSite{}
	}
	var sites = []IISSite{}
	for _, s := range doc.Sites {
		info := IISSite{Name: s.Name, Binding: "-", Physical: "-", Target: "-", Language: "-"}
		var bindings []string
		for _, b := range s.Bindings {
			if b.BindingInfo != "" {
				bindings = append(bindings, b.BindingInfo)
			}
		}
		if len(bindings) > 0 {
			info.Binding = strings.Join(bindings, ", ")
		}
		for _, vd := range s.VirtualDirs {
			if vd.Path == "/" {
				p := vd.PhysicalPath
				p = strings.ReplaceAll(p, "%SystemDrive%", os.Getenv("SystemDrive"))
				info.Physical = p
			}
		}
		if info.Physical != "-" {
			wc := filepath.Join(info.Physical, "web.config")
			if data, err := os.ReadFile(wc); err == nil {
				var wcdoc struct {
					SystemWeb struct {
						HTTPRuntime struct {
							TargetFramework string `xml:"targetFramework,attr"`
						} `xml:"httpRuntime"`
						Compilation struct {
							DefaultLanguage string `xml:"defaultLanguage,attr"`
						} `xml:"compilation"`
					} `xml:"system.web"`
				}
				if xml.Unmarshal(data, &wcdoc) == nil {
					if wcdoc.SystemWeb.HTTPRuntime.TargetFramework != "" {
						info.Target = wcdoc.SystemWeb.HTTPRuntime.TargetFramework
					}
					if wcdoc.SystemWeb.Compilation.DefaultLanguage != "" {
						info.Language = wcdoc.SystemWeb.Compilation.DefaultLanguage
					}
				}
			} else {
				info.Target = "无 web.config（默认旧版行为）"
			}
		}
		sites = append(sites, info)
	}
	return sites
}

// ---- 分支判定 ----

func branchFor(version [4]uint16, osBuild int) string {
	v := version
	if v[0] == 2 {
		if osBuild == 17763 {
			return "3.5_s2019"
		}
		if osBuild == 14393 {
			return "3.5_s2016"
		}
		return "3.5"
	}
	if v[0] == 4 {
		// 26H2 为 build 26300 分支（基线 4.8.10011.0）；26H1 为 build 28000，仍走 4.8.1 基线
		if v[1] == 8 && v[2] >= 9000 {
			if osBuild >= 26300 && osBuild < 28000 {
				return "4.8.1_26h2"
			}
			return "4.8.1"
		}
		if v[1] == 8 {
			return "4.8"
		}
		if v[1] <= 7 {
			return "4.6-4.7"
		}
	}
	return ""
}

// ---- 完整核查 ----

func checkHost() HostCheckResult {
	info := osInfo()
	windir := info.Windir
	iis := iisInstalled()
	aspnet := aspnetEnabled(windir)

	copies := systemWebCopies(windir)
	var active []SystemWebCopy
	var winsxs []SystemWebCopy
	for _, c := range copies {
		if c.Kind == "framework" || c.Kind == "gac" {
			active = append(active, c)
		} else {
			winsxs = append(winsxs, c)
		}
	}

	rows := []map[string]interface{}{
		{"item": "操作系统", "result": info.Label, "detail": "Windows 版本与内部版本号", "level": "info"},
	}
	iisVer := iisVersion()
	iisResult := "未安装"
	iisLevel := "muted"
	if iis {
		iisResult = iisVer
		iisLevel = "info"
	}
	rows = append(rows, map[string]interface{}{
		"item": "IIS 版本", "result": iisResult,
		"detail": "注册表 InetStp\\MajorVersion.MinorVersion", "level": iisLevel,
	})
	aspResult := "未找到"
	aspLevel := "muted"
	if aspnet {
		aspResult = "存在"
		aspLevel = "info"
	}
	rows = append(rows, map[string]interface{}{
		"item": "ASP.NET 4 过滤驱动", "result": aspResult,
		"detail": "aspnet_filter.dll 存在即说明无 Cookie 会话改写链路在位", "level": aspLevel,
	})

	worst := ""
	for _, c := range active {
		branch := branchFor(c.Version, info.Build)
		verText := fmt.Sprintf("%d.%d.%d.%d", c.Version[0], c.Version[1], c.Version[2], c.Version[3])
		tag := "Framework"
		if c.Kind == "gac" {
			tag = "GAC"
		}
		if branch == "" {
			rows = append(rows, map[string]interface{}{
				"item": "System.Web.dll", "result": verText,
				"detail": fmt.Sprintf("%s\n%s，版本不在受影响分支", c.Path, tag), "level": "info",
			})
			continue
		}
		base := fixedBase[branch]
		patched := compareVersion(c.Version, base) >= 0
		level := "bad"
		result := verText + "  低于基线"
		if patched {
			level = "ok"
			result = verText + "  已修复"
		} else {
			worst = "unpatched"
		}
		rows = append(rows, map[string]interface{}{
			"item": "System.Web.dll（" + tag + "）", "result": result,
			"detail": fmt.Sprintf("%s\n分支 %s，修复基线 %d.%d.%d.%d", c.Path, branchLabels[branch], base[0], base[1], base[2], base[3]),
			"level": level,
		})
	}

	if len(winsxs) > 0 {
		rows = append(rows, map[string]interface{}{
			"item": "WinSxS 组件仓副本", "result": fmt.Sprintf("%d 个历史版本", len(winsxs)),
			"detail": "组件仓中的旧版本不会被 IIS 加载，仅作参考", "level": "muted",
		})
	}

	reboot, why := pendingReboot()
	rebootResult := "无"
	rebootLevel := "ok"
	rebootDetail := "未发现挂起重启标记"
	if reboot {
		rebootResult = "存在待重启"
		rebootLevel = "warn"
		rebootDetail = why
	}
	rows = append(rows, map[string]interface{}{
		"item": "待重启状态", "result": rebootResult, "detail": rebootDetail, "level": rebootLevel,
	})

	// 判定
	verdict := "UNKNOWN"
	if info.Build == 9200 || info.Build == 9600 {
		verdict = "NO_FIX_AVAILABLE_REVIEW"
	} else if !iis || !aspnet {
		verdict = "NOT_AFFECTED_PLATFORM"
	} else if worst == "unpatched" {
		verdict = "VULNERABLE_UNPATCHED"
	} else if len(active) == 0 {
		verdict = "UNKNOWN"
	} else if reboot {
		verdict = "PATCHED_PENDING_RESTART"
	} else {
		verdict = "PATCHED"
	}

	sites := iisSites(windir)
	var legacySites = []string{}
	for _, s := range sites {
		if s.Target == "-" || s.Target == "无 web.config（默认旧版行为）" || olderThan462(s.Target) {
			legacySites = append(legacySites, s.Name)
		}
	}

	reason := ""
	switch verdict {
	case "NOT_AFFECTED_PLATFORM":
		reason = "IIS 未安装或未检测到 ASP.NET 4 组件，当前不具备触发条件"
		if worst == "unpatched" {
			reason += "；但 System.Web.dll 低于修复基线，仍建议更新"
		}
	case "VULNERABLE_UNPATCHED":
		reason = "存在低于修复基线的 System.Web.dll 副本，且 IIS + ASP.NET 在位"
		if reboot {
			reason += "；检测到待重启标记，补丁可能尚未落盘生效，请先重启服务器并回收 IIS 应用程序池后再复查"
		}
	case "PATCHED_PENDING_RESTART":
		reason = "磁盘上已达标，但存在待重启标记；请重启服务器并回收 IIS 应用程序池，否则 w3wp.exe 会继续加载旧 System.Web.dll"
	case "PATCHED":
		reason = "所有生效副本均达到修复基线，且无待重启标记"
	case "NO_FIX_AVAILABLE_REVIEW":
		reason = "Server 2012 / 2012 R2 微软未发布该 CVE 的修复，必须迁移或隔离"
	default:
		reason = "信息不足，请以 KB 安装记录与文件版本人工复核"
	}
	level := "ok"
	if verdict == "VULNERABLE_UNPATCHED" {
		level = "bad"
	} else if verdict != "PATCHED" && verdict != "NOT_AFFECTED_PLATFORM" {
		level = "warn"
	}
	rows = append(rows, map[string]interface{}{
		"item": "暴露面结论", "result": strings.Split(reason, "；")[0], "detail": reason, "level": level,
	})

	return HostCheckResult{
		OS:            map[string]interface{}{"name": info.Name, "edition": info.Edition, "display": info.Display, "build": info.Build, "build_str": info.BuildStr, "ubr": info.UBR, "label": info.Label, "windir": info.Windir},
		IIS:           iis,
		IISVersion:    iisVersion(),
		AspNet:        aspnet,
		Copies:        copiesToMaps(copies),
		Rows:          rows,
		Sites:         sitesToMaps(sites),
		LegacySites:   legacySites,
		PendingReboot: reboot,
		Verdict:       verdict,
	}
}

func compareVersion(a, b [4]uint16) int {
	for i := 0; i < 4; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func olderThan462(text string) bool {
	var parts [3]int
	n, _ := fmt.Sscanf(text, "%d.%d.%d", &parts[0], &parts[1], &parts[2])
	if n < 3 {
		return false
	}
	if parts[0] != 4 {
		return parts[0] < 4
	}
	if parts[1] < 6 {
		return true
	}
	if parts[1] == 6 && parts[2] < 2 {
		return true
	}
	return false
}

func copiesToMaps(copies []SystemWebCopy) []map[string]interface{} {
	out := []map[string]interface{}{}
	for _, c := range copies {
		out = append(out, map[string]interface{}{
			"path":    c.Path,
			"version": [4]uint16{c.Version[0], c.Version[1], c.Version[2], c.Version[3]},
			"kind":    c.Kind,
		})
	}
	return out
}

func sitesToMaps(sites []IISSite) []map[string]interface{} {
	out := []map[string]interface{}{}
	for _, s := range sites {
		out = append(out, map[string]interface{}{
			"name": s.Name, "binding": s.Binding, "physical": s.Physical,
			"target": s.Target, "language": s.Language,
		})
	}
	return out
}
