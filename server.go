// HTTP 服务与 API 路由。
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	appName = "NemesIIS 检测平台"
	appVer  = "2.3.2"
	token   string
	state   = struct {
		sync.Mutex
		Scan     []ProbeResult      `json:"scan"`
		Poc      map[string]interface{} `json:"poc"`
		Host     *HostCheckResult   `json:"host"`
		Logs     []LogFinding       `json:"logs"`
		LogStats LogStats           `json:"log_stats"`
		CmdLog   []map[string]interface{} `json:"cmdlog"`
		Chain    *ChainResult       `json:"chain"`
		Repair   map[string]interface{} `json:"repair"`
	}{}
)

func init() {
	token = os.Getenv("NEMESIIS_TOKEN")
	if token == "" {
		b := make([]byte, 18)
		rand.Read(b)
		token = hex.EncodeToString(b)
	}
}

type apiResponse struct {
	OK    bool        `json:"ok"`
	Error string      `json:"error,omitempty"`
	Data  interface{} `json:",omitempty"`
}

func jsonResponse(w http.ResponseWriter, code int, data map[string]interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(data)
}

func authOK(r *http.Request) bool {
	q := r.URL.Query()
	if q.Get("t") == token {
		return true
	}
	return r.Header.Get("X-Nemesis-Token") == token
}

func maskHost(name string) string {
	if name == "" || name == "-" {
		return "-"
	}
	if os.Getenv("NEMESIIS_SHOW_HOST") == "1" {
		return name
	}
	if len(name) <= 6 {
		return name[:2] + "***"
	}
	return name[:6] + "***"
}

// ---- NDJSON 流式辅助 ----

func streamOpen(w http.ResponseWriter) http.Flusher {
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	f, _ := w.(http.Flusher)
	if f != nil {
		f.Flush()
	}
	return f
}

func streamChunk(w http.ResponseWriter, f http.Flusher, obj map[string]interface{}) {
	data, _ := json.Marshal(obj)
	w.Write(append(data, '\n'))
	if f != nil {
		f.Flush()
	}
}

// 本机验证实例探测
func labProbe() []map[string]interface{} {
	defs := []struct {
		port  int
		mode  string
		label string
	}{
		{8080, "vulnerable", "未修复实例"},
		{8081, "patched", "已修复实例"},
		{8082, "core", "ASP.NET Core"},
	}
	out := []map[string]interface{}{}
	for _, d := range defs {
		online := false
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", d.port), 350*time.Millisecond)
		if err == nil {
			online = true
			conn.Close()
		}
		out = append(out, map[string]interface{}{
			"port": d.port, "mode": d.mode, "label": d.label,
			"url": fmt.Sprintf("http://127.0.0.1:%d", d.port), "online": online,
		})
	}
	return out
}

func serveHandler() http.Handler {
	mux := http.NewServeMux()

	// 静态文件
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/" {
			path = "/index.html"
		}
		// 前端引用 /static/app.js、/static/app.css，映射到内嵌的 ui/app.js、ui/app.css
		if strings.HasPrefix(path, "/static/") {
			path = strings.TrimPrefix(path, "/static/")
		} else if strings.HasPrefix(path, "/scan") || strings.HasPrefix(path, "/poc") ||
			strings.HasPrefix(path, "/host") || strings.HasPrefix(path, "/logs") ||
			strings.HasPrefix(path, "/report") || strings.HasPrefix(path, "/repair") {
			path = "/index.html"
		}
		data, ok := readUIFile(strings.TrimPrefix(path, "/"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		ctype := "text/html; charset=utf-8"
		ext := filepath.Ext(path)
		switch ext {
		case ".css":
			ctype = "text/css; charset=utf-8"
		case ".js":
			ctype = "application/javascript; charset=utf-8"
		case ".png":
			ctype = "image/png"
		case ".svg":
			ctype = "image/svg+xml"
		}
		if ext == ".html" {
			html := strings.ReplaceAll(string(data), "__TOKEN__", token)
			data = []byte(html)
		}
		w.Header().Set("Content-Type", ctype)
		w.Write(data)
	})

	// API (GET)
	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
			return
		}
		cwd, _ := os.Getwd()
		jsonResponse(w, 200, map[string]interface{}{
			"ok": true, "app": appName, "ver": appVer,
			"host": maskHost(os.Getenv("COMPUTERNAME")),
			"os":   osInfo(),
			"lab":  labProbe(),
			"base": cwd,
			"winsxs": len(winsxsDirs),
		})
	})

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
			return
		}
		state.Lock()
		data := map[string]interface{}{
			"ok": true, "scan": state.Scan, "poc": state.Poc,
			"chain": state.Chain, "host": state.Host,
			"logs": state.Logs, "log_stats": state.LogStats,
			"cmdlog": state.CmdLog,
		}
		if state.Host != nil {
			text, level := hostVerdictText(state.Host.Verdict)
			data["host_text"] = text
			data["host_level"] = level
		}
		state.Unlock()
		jsonResponse(w, 200, data)
	})

	mux.HandleFunc("/api/repair/info", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{
			"ok": true, "total_kbs": len(kbDatabase),
			"fix_base": fixedBase, "kbs": kbDatabase,
		})
	})

	mux.HandleFunc("/api/lab", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "lab": labProbe()})
	})

	// API (POST)
	mux.HandleFunc("/api/scan", func(w http.ResponseWriter, r *http.Request) {
		handleScan(w, r)
	})
	mux.HandleFunc("/api/open", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
			return
		}
		var req struct {
			Path string `json:"path"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Path == "" {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "路径为空"})
			return
		}
		go openPath(req.Path)
		jsonResponse(w, 200, map[string]interface{}{"ok": true})
	})
	mux.HandleFunc("/api/host", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
			return
		}
		result := checkHost()
		state.Lock()
		state.Host = &result
		state.Unlock()
		text, level := hostVerdictText(result.Verdict)
		jsonResponse(w, 200, map[string]interface{}{
			"ok": true, "result": result, "verdict_text": text, "level": level,
		})
	})
	mux.HandleFunc("/api/poc", func(w http.ResponseWriter, r *http.Request) {
		handlePoc(w, r)
	})
	mux.HandleFunc("/api/chain", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
			return
		}
		var req struct {
			Target string  `json:"target"`
			Timeout float64 `json:"timeout"`
			Page   string  `json:"page"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Timeout == 0 {
			req.Timeout = 10
		}
		if req.Page == "" {
			req.Page = "probe.aspx"
		}
		result := runChain(req.Target, req.Timeout, req.Page)
		state.Lock()
		state.Chain = &result
		state.Unlock()
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "result": result})
	})
	mux.HandleFunc("/api/exec", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
			return
		}
		var req struct {
			Target string  `json:"target"`
			Cmd    string  `json:"cmd"`
			Page   string  `json:"page"`
			Timeout float64 `json:"timeout"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Timeout == 0 {
			req.Timeout = 12
		}
		if req.Page == "" {
			req.Page = "probe.aspx"
		}
		start := time.Now()
		ok, out, meta := executeRCE(req.Target, req.Cmd, req.Page, req.Timeout)
		elapsed := time.Since(start).Seconds()
		if !ok {
			jsonResponse(w, 200, map[string]interface{}{
				"ok": false, "error": out, "page": req.Page,
				"path": meta["path"], "elapsed": fmt.Sprintf("%.2fs", elapsed),
			})
			return
		}
		state.Lock()
		state.CmdLog = append(state.CmdLog, map[string]interface{}{
			"cmd": req.Cmd, "output": out, "ts": time.Now().Format("15:04:05"),
		})
		if len(state.CmdLog) > 200 {
			state.CmdLog = state.CmdLog[len(state.CmdLog)-200:]
		}
		state.Unlock()
		jsonResponse(w, 200, map[string]interface{}{
			"ok": true, "output": out, "code": 200,
			"elapsed": fmt.Sprintf("%.2fs", elapsed), "page": req.Page,
			"path": meta["path"],
		})
	})
	mux.HandleFunc("/api/logs", func(w http.ResponseWriter, r *http.Request) {
		handleLogs(w, r)
	})
	mux.HandleFunc("/api/report", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
			return
		}
		var req struct {
			Outdir string `json:"outdir"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Outdir == "" {
			req.Outdir = "reports"
		}
		os.MkdirAll(req.Outdir, 0755)
		path := filepath.Join(req.Outdir, fmt.Sprintf("NemesIIS_检测报告_%s.html", time.Now().Format("20060102_150405")))
		state.Lock()
		scan := state.Scan
		poc := state.Poc
		host := state.Host
		logs := state.Logs
		logStats := state.LogStats
		chain := state.Chain
		state.Unlock()
		err := buildReport(scan, poc, host, logs, logStats, path, chain)
		if err != nil {
			jsonResponse(w, 500, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		go openPath(path)
		jsonResponse(w, 200, map[string]interface{}{
			"ok": true, "path": path,
			"counts": map[string]interface{}{"scan": len(scan), "host": host != nil, "logs": len(logs)},
		})
	})
	mux.HandleFunc("/api/repair/detect", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
			return
		}
		result := detectMissingPatches()
		hostR := checkHost()
		result["host_verdict"] = hostR.Verdict
		result["host_verdict_text"] = hostVerdictText2(hostR.Verdict)
		result["sites"] = hostR.Sites
		result["legacy_sites"] = hostR.LegacySites
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "result": result})
	})
	mux.HandleFunc("/api/repair/fix", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
			return
		}
		var req struct {
			Action string   `json:"action"`
			KBIDs  []string `json:"kb_ids"`
			MSUPath string  `json:"msu_path"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Action == "" {
			req.Action = "all"
		}
		result := fullRepair(req.Action, req.KBIDs, req.MSUPath)
		state.Lock()
		state.Repair = result
		state.Unlock()
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "result": result})
	})
	mux.HandleFunc("/api/repair/verify", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
			return
		}
		result := verifyFix()
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "result": result})
	})

	return mux
}

func handleScan(w http.ResponseWriter, r *http.Request) {
	if !authOK(r) {
		jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
		return
	}
	var req struct {
		Targets []string `json:"targets"`
		Workers int      `json:"workers"`
		Timeout float64  `json:"timeout"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	if req.Timeout == 0 {
		req.Timeout = 8
	}
	if req.Workers == 0 {
		req.Workers = 8
	}
	if len(req.Targets) == 0 {
		jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "目标清单为空"})
		return
	}

	f := streamOpen(w)
	streamChunk(w, f, map[string]interface{}{"event": "start", "total": len(req.Targets)})

	results := make([]ProbeResult, len(req.Targets))
	ch := make(chan int, len(req.Targets))
	sem := make(chan struct{}, req.Workers)
	for i, t := range req.Targets {
		go func(idx int, target string) {
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = probeTarget(target, req.Timeout)
			ch <- idx
		}(i, t)
	}
	for range req.Targets {
		idx := <-ch
		streamChunk(w, f, map[string]interface{}{
			"event": "row", "row": results[idx], "idx": idx + 1, "total": len(req.Targets),
		})
	}

	state.Lock()
	state.Scan = results
	state.Unlock()

	exposed, safe := 0, 0
	for _, r := range results {
		if r.Verdict == "LIKELY_EXPOSED" || r.Verdict == "POSSIBLE_ASPNET" {
			exposed++
		}
		if r.Verdict == "ASPNET_CORE" || r.Verdict == "IIS_ONLY" || r.Verdict == "NOT_DETECTED" {
			safe++
		}
	}
	streamChunk(w, f, map[string]interface{}{
		"event": "done",
		"stats": map[string]int{
			"total": len(results), "exposed": exposed,
			"safe": safe, "down": len(results) - exposed - safe,
		},
	})
}

func handlePoc(w http.ResponseWriter, r *http.Request) {
	if !authOK(r) {
		jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
		return
	}
	var req struct {
		Target string  `json:"target"`
		Mode   string  `json:"mode"`
		Cmd    string  `json:"cmd"`
		Timeout float64 `json:"timeout"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	if req.Timeout == 0 {
		req.Timeout = 10
	}
	nonce := newNonce()
	_ = nonce

	var result map[string]interface{}
	if req.Mode == "command" {
		if req.Cmd == "" {
			req.Cmd = "whoami"
		}
		ok, out, meta := executeRCE(req.Target, req.Cmd, "probe.aspx", req.Timeout)
		if ok {
			result = map[string]interface{}{
				"target": req.Target,
				"mode": "命令执行 · 探针 " + req.Cmd,
				"verdict": "已验证（可执行代码）",
				"evidence": "命令输出：" + out,
				"status": 200, "winsxs": "probe.aspx",
				"elapsed": "-", "request": meta["path"], "response": out,
			}
		} else {
			result = map[string]interface{}{
				"target": req.Target,
				"mode": "命令执行",
				"verdict": "未确认",
				"evidence": out, "status": 0, "winsxs": "-",
				"elapsed": "-", "request": meta["path"], "response": "",
			}
		}
	} else {
		ok, out, _ := executeRCE(req.Target, "echo NEMESIIS_MARKER", "probe.aspx", req.Timeout)
		if ok {
			result = map[string]interface{}{
				"target": req.Target,
				"mode": "无害标记（不执行命令）",
				"verdict": "已验证（可执行代码）",
				"evidence": "标记命中：" + out,
				"status": 200, "winsxs": "probe.aspx",
				"elapsed": "-", "request": "", "response": out,
			}
		} else {
			result = map[string]interface{}{
				"target": req.Target,
				"mode": "无害标记",
				"verdict": "未确认（可能已修复或路径被改写）",
				"evidence": out, "status": 0, "winsxs": "-",
				"elapsed": "-", "request": "", "response": "",
			}
		}
	}

	state.Lock()
	state.Poc = result
	state.Unlock()
	jsonResponse(w, 200, map[string]interface{}{"ok": true, "result": result})
}

func handleLogs(w http.ResponseWriter, r *http.Request) {
	if !authOK(r) {
		jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
		return
	}
	var req struct {
		Dirs []string `json:"dirs"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	f := streamOpen(w)
	files := collectFiles(req.Dirs)
	for i, path := range files {
		streamChunk(w, f, map[string]interface{}{
			"event": "progress", "idx": i + 1, "total": len(files), "name": filepath.Base(path),
		})
	}
	findings, stats := huntLogs(req.Dirs)
	state.Lock()
	state.Logs = findings
	state.LogStats = stats
	state.Unlock()
	streamChunk(w, f, map[string]interface{}{
		"event": "done", "findings": findings, "stats": stats,
	})
}

func hostVerdictText(verdict string) (string, string) {
	m := map[string][2]string{
		"PATCHED":                   {"已修复", "ok"},
		"PATCHED_PENDING_RESTART":   {"已打补丁但未重启", "warn"},
		"VULNERABLE_UNPATCHED":      {"存在漏洞（未打补丁）", "bad"},
		"NOT_AFFECTED_PLATFORM":     {"不受影响", "ok"},
		"NO_FIX_AVAILABLE_REVIEW":   {"微软未发布修复，需人工处置", "warn"},
		"UNKNOWN":                   {"无法判定", "warn"},
	}
	if v, ok := m[verdict]; ok {
		return v[0], v[1]
	}
	return verdict, "warn"
}

func hostVerdictText2(verdict string) string {
	text, _ := hostVerdictText(verdict)
	return text
}

func openPath(path string) {
	exec.Command("cmd", "/c", "start", "", path).Start()
}

func pickPort(start, tries int) int {
	for p := start; p < start+tries; p++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			ln.Close()
			return p
		}
	}
	return 18765
}
