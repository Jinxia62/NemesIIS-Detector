// IIS / HTTPERR 日志狩猎。
package main

import (
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var huntRules = []struct {
	Level   string
	Name    string
	Pattern string
	OnRaw   bool
}{
	{"高危", "VB.NET 指令闭合注入", `[“”＂\x93\x94"]\s*,\s*[0-9０-９]+\s*\)`, false},
	{"高危", "VB.NET 代码片段", `(?i)(#(?:if|const|endif)\b|shared\s+sub\s+new|httpcontext\.current|createobject\(|wscript\.shell)`, false},
	{"高危", "WinSxS 页面被指向", `(?i)(winsxs.*\.aspx|aspnet_webadmin)`, false},
	{"中危", "Unicode 弯引号/全角引号", `[“”＂]`, false},
	{"中危", "Unicode 行分隔符", `[  ]`, false},
	{"中危", "无 Cookie 会话令牌", `^/?\([XS]\([^)]{1,80}\)\)`, false},
	{"中危", "三点回溯目录", `(?:^|[/\\])\.{3,}(?:[/\\]|$)`, false},
	{"低危", "百分号编码引号/行分隔符", `(?i)%(?:e2%80%9[cd]|ef%bc%82|e2%80%a[89]|u20(?:1[cd]|2[89]))`, true},
	{"低危", "查询串内反斜杠回溯", `\?[^?]*\\\.\.`, true},
}

var logExts = []string{".log", ".txt", ".log.gz", ".log.bz2", ".txt.gz", ".txt.bz2"}

type LogFinding struct {
	Time   string `json:"time"`
	Client string `json:"client"`
	Method string `json:"method"`
	Status string `json:"status"`
	URI    string `json:"uri"`
	Rules  string `json:"rules"`
	Level  string `json:"level"`
	File   string `json:"file"`
}

type LogStats struct {
	Files  int `json:"files"`
	Lines  int `json:"lines"`
	Hits   int `json:"hits"`
	High   int `json:"high"`
	Medium int `json:"medium"`
	Low    int `json:"low"`
}

func decodeTwice(text string) string {
	for i := 0; i < 2; i++ {
		decoded, err := url.QueryUnescape(text)
		if err != nil {
			break
		}
		text = decoded
	}
	return text
}

func iterLines(path string) []string {
	lower := strings.ToLower(path)
	var lines []string
	var reader io.Reader

	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	switch {
	case strings.HasSuffix(lower, ".gz"):
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil
		}
		defer gz.Close()
		reader = gz
	case strings.HasSuffix(lower, ".bz2"):
		reader = bzip2.NewReader(f)
	default:
		reader = f
	}

	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines
}

func collectFiles(roots []string) []string {
	var files []string
	for _, root := range roots {
		if root == "" {
			continue
		}
		if info, err := os.Stat(root); err == nil {
			if !info.IsDir() {
				files = append(files, root)
				continue
			}
		}
		filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			lower := strings.ToLower(info.Name())
			for _, ext := range logExts {
				if strings.HasSuffix(lower, ext) {
					files = append(files, path)
					break
				}
			}
			return nil
		})
	}
	return files
}

func matchURI(uri string) [][2]string {
	var hits [][2]string
	decoded := decodeTwice(uri)
	for _, rule := range huntRules {
		target := uri
		if !rule.OnRaw {
			target = decoded
		}
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			continue
		}
		if re.MatchString(target) {
			hits = append(hits, [2]string{rule.Level, rule.Name})
		}
	}
	if len(uri) > 260 {
		hits = append(hits, [2]string{"低危", "超长请求路径(>260)"})
	}
	return hits
}

func parseW3C(path string) []map[string]string {
	lines := iterLines(path)
	var fields []string
	var records []map[string]string
	count := 0
	for _, line := range lines {
		count++
		if count > 2000000 {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#Fields:") {
			fields = strings.Fields(line[len("#Fields:"):])
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		if fields == nil {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < len(fields) {
			continue
		}
		rec := map[string]string{}
		for i, f := range fields {
			if i < len(parts) {
				rec[f] = parts[i]
			}
		}
		stem := rec["cs-uri-stem"]
		if stem == "" {
			stem = rec["cs-uri"]
		}
		query := rec["cs-uri-query"]
		uri := stem
		if query != "" && query != "-" {
			uri = stem + "?" + query
		}
		records = append(records, map[string]string{
			"date":   rec["date"],
			"time":   rec["time"],
			"client": rec["c-ip"],
			"method": rec["cs-method"],
			"uri":    uri,
			"status": rec["sc-status"],
			"site":   rec["s-sitename"],
			"file":   filepath.Base(path),
		})
	}
	return records
}

func huntLogs(roots []string) ([]LogFinding, LogStats) {
	files := collectFiles(roots)
	var findings []LogFinding
	stats := LogStats{Files: len(files)}
	seen := map[string]bool{}

	for _, path := range files {
		records := parseW3C(path)
		for _, rec := range records {
			stats.Lines++
			hits := matchURI(rec["uri"])
			if len(hits) == 0 {
				continue
			}
			key := rec["client"] + "|" + rec["uri"] + "|" + rec["time"]
			if seen[key] {
				continue
			}
			seen[key] = true

			top := "低危"
			hasHigh := false
			hasMedium := false
			ruleNames := []string{}
			ruleSeen := map[string]bool{}
			for _, h := range hits {
				if h[0] == "高危" {
					hasHigh = true
				}
				if h[0] == "中危" {
					hasMedium = true
				}
				if !ruleSeen[h[1]] {
					ruleSeen[h[1]] = true
					ruleNames = append(ruleNames, h[1])
				}
			}
			if hasHigh {
				top = "高危"
			} else if hasMedium {
				top = "中危"
			}
			stats.Hits++
			switch top {
			case "高危":
				stats.High++
			case "中危":
				stats.Medium++
			default:
				stats.Low++
			}
			uri := rec["uri"]
			if len(uri) > 220 {
				uri = uri[:220] + "…"
			}
			findings = append(findings, LogFinding{
				Time:   rec["date"] + " " + rec["time"],
				Client: rec["client"],
				Method: rec["method"],
				Status: rec["status"],
				URI:    uri,
				Rules:  strings.Join(ruleNames, "、"),
				Level:  top,
				File:   rec["file"],
			})
		}
	}

	levelOrder := map[string]int{"高危": 0, "中危": 1, "低危": 2}
	sort.Slice(findings, func(i, j int) bool {
		li := levelOrder[findings[i].Level]
		lj := levelOrder[findings[j].Level]
		if li != lj {
			return li < lj
		}
		return findings[i].Time < findings[j].Time
	})
	return findings, stats
}
