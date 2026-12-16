// NemesIIS 检测平台 — 单文件 exe 入口。
// 所有 UI 资源通过 //go:embed 打包进二进制。
package main

import (
	"embed"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

//go:embed ui/*
var uiFiles embed.FS

func readUIFile(name string) ([]byte, bool) {
	data, err := uiFiles.ReadFile("ui/" + name)
	if err != nil {
		return nil, false
	}
	return data, true
}

func findEdge() string {
	cands := []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		os.Getenv("LOCALAPPDATA") + `\Microsoft\Edge\Application\msedge.exe`,
	}
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func main() {
	port := flag.Int("port", 0, "指定端口，0 为自动选择")
	noBrowser := flag.Bool("no-browser", false, "只起服务，不开窗口")
	flag.Parse()

	p := *port
	if p == 0 {
		p = pickPort(18765, 40)
	}

	handler := serveHandler()
	srv := &http.Server{
		Addr:    fmt.Sprintf("127.0.0.1:%d", p),
		Handler: handler,
	}

	url := fmt.Sprintf("http://127.0.0.1:%d/?t=%s", p, token)

	fmt.Println("==================================================================")
	fmt.Printf(" %s v%s\n", appName, appVer)
	fmt.Printf(" 服务地址  %s\n", url)
	fmt.Println(" 关闭此窗口即退出工具")
	fmt.Println("==================================================================")

	if *noBrowser {
		fmt.Println("（--no-browser：仅提供接口与页面，不打开窗口）")
	} else {
		edge := findEdge()
		if edge != "" {
			profile := filepath.Join(os.TempDir(), "nemesiis_ui_profile")
			exec.Command(edge,
				"--app="+url,
				"--window-size=1400,900",
				"--user-data-dir="+profile,
				"--no-first-run", "--no-default-browser-check",
				"--disable-features=Translate,msEdgeSplitScreen",
			).Start()
		} else {
			fmt.Println("未找到 Edge，改用默认浏览器打开")
			exec.Command("cmd", "/c", "start", url).Start()
		}
	}

	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "服务启动失败: %v\n", err)
			os.Exit(1)
		}
	}()

	// 等待中断
	for {
		time.Sleep(time.Hour)
	}
}
