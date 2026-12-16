"""
NemesIIS 检测平台 - 本地 Web UI 服务端
仅使用 Python 标准库：http.server 提供静态页面与 JSON/NDJSON 流式 API，
Edge 以 --app 模式打开，形成无地址栏的原生窗口外观。
"""
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
UI_DIR = os.path.join(BASE, "ui")
sys.path.insert(0, BASE)

from core import fingerprint, hostcheck, loghunt, payload as pl, report, chain, rce, fixer, patchdb

APP_NAME = "NemesIIS 检测平台"
APP_VER = "2.0"
TOKEN = os.environ.get("NEMESIIS_TOKEN") or secrets.token_urlsafe(18)

STATE = {
    "scan": [],
    "poc": None,
    "host": None,
    "logs": [],
    "log_stats": {},
    "cmdlog": [],
    "chain": None,
}
LOCK = threading.Lock()

MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".woff2": "font/woff2",
}

def _mask_host(name):
    """主机名脱敏：默认只显示前缀，导出报告时不带出完整机器名。

    需要完整主机名时设置环境变量 NEMESIIS_SHOW_HOST=1。
    """
    if not name or name == "-":
        return "-"
    if os.environ.get("NEMESIIS_SHOW_HOST") == "1":
        return name
    if len(name) <= 6:
        return name[:2] + "***"
    return name[:6] + "***"

def lab_probe(ports=(8080, 8081, 8082)):
    """探测本机验证实例在线状态"""
    out = []
    for port, mode, label in ((8080, "vulnerable", "未修复实例"),
                              (8081, "patched", "已修复实例"),
                              (8082, "core", "ASP.NET Core")):
        online = False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.35):
                online = True
        except OSError:
            online = False
        out.append({"port": port, "mode": mode, "label": label,
                    "url": "http://127.0.0.1:%d" % port, "online": online})
    return out

def _decode_body(raw):
    """原始响应解码：优先 UTF-8（保证中文回显可读），否则按 latin-1 保真。"""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", "ignore")

def _open_path(path):
    """后台线程里调起系统打开，避免 ShellExecute 阻塞 HTTP 响应"""
    try:
        os.startfile(path)
    except Exception:
        try:
            webbrowser.open(path)
        except Exception:
            pass

class Handler(BaseHTTPRequestHandler):
    server_version = "NemesIIS/" + APP_VER
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if os.environ.get("NEMESIIS_DEBUG"):
            sys.stdout.write("[http] " + (fmt % args) + "\n")
            sys.stdout.flush()

    def _send(self, code, body=b"", ctype="application/json; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False, default=str))

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0:
            return {}
        raw = self.rfile.read(n)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def _auth_ok(self):
        q = parse_qs(urlparse(self.path).query)
        if (q.get("t") or [""])[0] == TOKEN:
            return True
        return self.headers.get("X-Nemesis-Token") == TOKEN

    def _stream_open(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

    def _chunk(self, obj):
        data = (json.dumps(obj, ensure_ascii=False, default=str) + "\n").encode("utf-8")
        self.wfile.write(b"%x\r\n" % len(data) + data + b"\r\n")
        self.wfile.flush()

    def _stream_close(self):
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            return self._serve_file("index.html")
        if path in ("/scan", "/poc", "/host", "/logs", "/report"):
            return self._serve_file("index.html", page=path[1:])
        if path.startswith("/static/"):
            return self._serve_file(path[len("/static/"):])
        if not self._auth_ok():
            return self._json({"ok": False, "error": "token invalid"}, 403)
        if path == "/api/info":
            return self._json({
                "ok": True,
                "app": APP_NAME,
                "ver": APP_VER,
                "host": _mask_host(os.environ.get("COMPUTERNAME", "-")),
                "os": hostcheck.os_info(),
                "base": BASE,
                "lab": lab_probe(),
                "winsxs": len(pl.WINSXS_DIRS),
            })
        if path == "/api/state":
            with LOCK:
                host = STATE["host"]
                payload = {
                    "ok": True,
                    "scan": STATE["scan"],
                    "poc": STATE["poc"],
                    "chain": STATE.get("chain"),
                    "host": host,
                    "logs": STATE["logs"][:800],
                    "log_stats": STATE["log_stats"],
                    "cmdlog": STATE.get("cmdlog", [])[-200:],
                }
            if host:
                text, level = hostcheck.VERDICT_TEXT[host["verdict"]]
                payload["host_text"] = text
                payload["host_level"] = level
            return self._json(payload)
        if path == "/api/repair/info":
            return self.api_repair_info()
        return self._json({"ok": False, "error": "not found"}, 404)

    def do_HEAD(self):
        return self.do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        self._data = self._body()
        if not self._auth_ok():
            return self._json({"ok": False, "error": "token invalid"}, 403)
        if path == "/api/scan":
            return self.api_scan()
        if path == "/api/poc":
            return self.api_poc()
        if path == "/api/chain":
            return self.api_chain()
        if path == "/api/exec":
            return self.api_exec()
        if path == "/api/host":
            return self.api_host()
        if path == "/api/logs":
            return self.api_logs()
        if path == "/api/report":
            return self.api_report()
        if path == "/api/open":
            return self.api_open()
        if path == "/api/lab":
            return self._json({"ok": True, "lab": lab_probe()})
        if path == "/api/repair/detect":
            return self.api_repair_detect()
        if path == "/api/repair/fix":
            return self.api_repair_fix()
        if path == "/api/repair/verify":
            return self.api_repair_verify()
        if path == "/api/repair/info":
            return self.api_repair_info()
        return self._json({"ok": False, "error": "not found"}, 404)

    def _serve_file(self, rel, page=""):
        rel = rel.replace("\\", "/").lstrip("/")
        target = os.path.normpath(os.path.join(UI_DIR, rel))
        if not target.startswith(UI_DIR) or not os.path.isfile(target):
            return self._send(404, "not found", "text/plain; charset=utf-8")
        ext = os.path.splitext(target)[1].lower()
        with open(target, "rb") as fh:
            data = fh.read()
        if ext == ".html":
            text = data.decode("utf-8").replace("__TOKEN__", TOKEN)
            if page:
                text = text.replace('window.__PAGE__ = "__PAGE__";',
                                    'window.__PAGE__ = "%s";' % page)
            data = text.encode("utf-8")
        self._send(200, data, MIME.get(ext, "application/octet-stream"))

    def api_scan(self):
        body = self._data
        targets = [t.strip() for t in body.get("targets", []) if str(t).strip()]
        workers = max(1, min(32, int(body.get("workers", 8) or 8)))
        timeout = max(2.0, float(body.get("timeout", 8) or 8))
        verify = bool(body.get("verify"))
        if not targets:
            return self._json({"ok": False, "error": "目标清单为空"}, 400)

        from concurrent.futures import ThreadPoolExecutor, as_completed
        results = []
        self._stream_open()
        try:
            self._chunk({"event": "start", "total": len(targets)})
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(fingerprint.probe, t, timeout, verify): t
                           for t in targets}
                for idx, fut in enumerate(as_completed(futures), 1):
                    try:
                        res = fut.result()
                    except Exception as exc:
                        res = {"target": futures[fut], "verdict": "UNREACHABLE",
                               "server": "-", "aspnet_version": "-", "runtime": "-",
                               "status": None, "elapsed": 0.0, "note": str(exc)}
                    results.append(res)
                    self._chunk({"event": "row", "row": res, "idx": idx,
                                 "total": len(targets)})
            with LOCK:
                STATE["scan"] = list(results)
            demanded = sum(1 for r in results if r["verdict"] == "LIKELY_EXPOSED")
            safe = sum(1 for r in results if r["verdict"] == "ASPNET_CORE")
            self._chunk({"event": "done", "stats": {
                "total": len(results), "exposed": demanded,
                "safe": safe, "down": len(results) - demanded - safe}})
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            try:
                self._stream_close()
            except Exception:
                pass

    def api_chain(self):
        """分层验证：版本层 / 穿越层 / 执行层各自独立出结论。"""
        body = self._data
        target = str(body.get("target", "")).strip()
        if not target:
            return self._json({"ok": False, "error": "缺少目标"}, 400)
        if "://" not in target:
            target = "http://" + target
        timeout = max(3.0, float(body.get("timeout", 10) or 10))
        page = str(body.get("page", "") or "probe.aspx").strip().lstrip("/")
        try:
            result = chain.run(target, timeout, page=page)
        except Exception as exc:
            return self._json({"ok": False, "error": str(exc)}, 500)
        STATE["chain"] = result
        return self._json({"ok": True, "result": result})

    def api_poc(self):
        body = self._data
        target = str(body.get("target", "")).strip()
        if not target:
            return self._json({"ok": False, "error": "缺少目标"}, 400)
        if "://" not in target:
            target = "http://" + target
        mode = body.get("mode", "marker")
        cmd = str(body.get("cmd", "whoami")).strip() or "whoami"
        custom = str(body.get("winsxs", "")).strip()
        dirs = [custom] if custom else list(pl.WINSXS_DIRS)
        timeout = max(3.0, float(body.get("timeout", 10) or 10))

        self._stream_open()
        nonce = pl.new_nonce()
        try:
            payload_body = (pl.command_body(cmd, nonce) if mode == "command"
                            else pl.marker_body(nonce))
            self._chunk({"event": "start", "total": len(dirs), "nonce": nonce,
                         "mode": "command" if mode == "command" else "marker"})
            last_req = last_resp = ""
            last_code = None
            rejects = forbids = 0
            result = None
            for idx, name in enumerate(dirs, 1):
                path = pl.build_path(name, payload_body)
                host, port, tls, raw = pl.build_request(target, path)
                started = time.monotonic()
                try:
                    rawresp = pl.send_raw(host, port, tls, raw, timeout, False)
                except OSError as exc:
                    self._chunk({"event": "note", "text": "连接失败：%s" % exc,
                                 "idx": idx, "total": len(dirs),
                                 "name": pl.short_component(name)})
                    continue
                elapsed = time.monotonic() - started
                resp = pl.parse_response(rawresp)
                req_text = raw.decode("latin-1")
                resp_text = _decode_body(rawresp)
                if len(resp_text) > 6000:
                    resp_text = resp_text[:6000] + "\n…（响应已截断，共 %d 字节）" % len(rawresp)
                last_req, last_resp, last_code = req_text, resp_text, resp["code"]
                self._chunk({"event": "packet", "request": req_text,
                             "response": resp_text, "idx": idx,
                             "total": len(dirs), "code": resp["code"],
                             "name": pl.short_component(name)})

                hit_where, evidence = (None, None)
                if mode == "command":
                    out = pl.command_output(resp)
                    if out:
                        hit_where, evidence = "body", "命令输出：%s" % out
                else:
                    hit_where, evidence = pl.marker_hit(resp, nonce)

                if hit_where:
                    result = {
                        "target": target,
                        "mode": "命令执行 · 探针 %s" % cmd if mode == "command" else "无害标记（不执行命令）",
                        "verdict": "已验证（可执行代码）",
                        "evidence": ("命中 %s：%s" % ("响应头" if hit_where == "header" else "响应体",
                                                    evidence)),
                        "status": resp["code"], "winsxs": name,
                        "elapsed": "%.2fs" % elapsed,
                        "request": req_text, "response": resp_text}
                    self._chunk({"event": "hit", "result": result})
                    break

                note = "第 %d/%d 个组件名未命中（HTTP %s）" % (idx, len(dirs), resp["code"])
                if resp["code"] == 400:
                    sender = pl.who_sent_400(resp["body"])
                    if sender:
                        note += "：" + sender
                    rejects += 1
                else:
                    rejects = 0
                forbids = forbids + 1 if resp["code"] == 403 else 0
                self._chunk({"event": "note", "text": note, "idx": idx,
                             "total": len(dirs), "name": pl.short_component(name),
                             "code": resp["code"]})
                if rejects >= 2:
                    self._chunk({"event": "note",
                                 "text": "连续两次 400：目标在请求层即拒绝，已停止遍历"})
                    break
                if forbids >= 3:
                    self._chunk({"event": "note",
                                 "text": "连续三次 403：存在过滤或访问策略，已停止遍历"})
                    break
            if result is None:
                result = {
                    "target": target,
                    "mode": "命令执行 · 探针 %s" % cmd if mode == "command" else "无害标记（不执行命令）",
                    "verdict": "未确认（可能已修复或路径被改写）",
                    "evidence": "最后一次响应 HTTP %s，未出现执行标记" % (last_code,),
                    "status": last_code, "winsxs": "-", "elapsed": "-",
                    "request": last_req, "response": last_resp}
            with LOCK:
                STATE["poc"] = result
            self._chunk({"event": "done", "result": result})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            try:
                self._chunk({"event": "error", "text": str(exc)})
            except Exception:
                pass
        finally:
            try:
                self._stream_close()
            except Exception:
                pass

    def api_exec(self):
        """命令执行台：单次执行一条命令并返回原始输出（不覆盖验证结论）。"""
        body = self._data
        target = str(body.get("target", "")).strip()
        if not target:
            return self._json({"ok": False, "error": "缺少目标"}, 400)
        if "://" not in target:
            target = "http://" + target
        cmd = str(body.get("cmd", "")).strip()
        if not cmd:
            return self._json({"ok": False, "error": "命令为空"}, 400)
        if len(cmd) > 512:
            return self._json({"ok": False, "error": "命令过长（上限 512 字符）"}, 400)
        page = (str(body.get("page", "")) or str(body.get("winsxs", ""))
                or "probe.aspx").strip().lstrip("/")
        timeout = max(4.0, float(body.get("timeout", 12) or 12))

        started = time.monotonic()
        try:
            ok, out, meta = rce.execute(target, cmd, page=page, timeout=timeout)
        except Exception as exc:
            return self._json({"ok": False, "error": str(exc),
                               "trace": traceback.format_exc()}, 500)
        elapsed = time.monotonic() - started

        if not ok:
            return self._json({"ok": False, "error": out, "page": page,
                               "path": meta.get("path", ""),
                               "elapsed": "%.2fs" % elapsed}, 200)

        entry = {"cmd": cmd, "output": out, "code": 200,
                 "ts": time.strftime("%H:%M:%S"), "winsxs": page}
        with LOCK:
            STATE.setdefault("cmdlog", []).append(entry)
            del STATE["cmdlog"][:-200]
        return self._json({"ok": True, "output": out, "code": 200,
                           "elapsed": "%.2fs" % elapsed, "page": page,
                           "path": meta.get("path", "")})

    def api_host(self):
        try:
            res = hostcheck.check_host()
        except Exception as exc:
            return self._json({"ok": False, "error": str(exc),
                               "trace": traceback.format_exc()}, 500)
        with LOCK:
            STATE["host"] = res
        text, level = hostcheck.VERDICT_TEXT[res["verdict"]]
        return self._json({"ok": True, "result": res, "verdict_text": text,
                           "level": level})

    def api_logs(self):
        body = self._data
        dirs = [d for d in body.get("dirs", []) if d and os.path.exists(d)]
        if not dirs:
            return self._json({"ok": False, "error": "请填入存在的日志目录"}, 400)
        self._stream_open()
        try:
            def progress(idx, total, name):
                try:
                    self._chunk({"event": "progress", "idx": idx,
                                 "total": total, "name": os.path.basename(name)})
                except Exception:
                    pass
            findings, stats = loghunt.hunt(dirs, progress)
            with LOCK:
                STATE["logs"] = findings
                STATE["log_stats"] = stats
            self._chunk({"event": "done", "findings": findings[:3000],
                         "stats": stats})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            try:
                self._chunk({"event": "error", "text": str(exc)})
            except Exception:
                pass
        finally:
            try:
                self._stream_close()
            except Exception:
                pass

    def api_report(self):
        body = self._data
        outdir = str(body.get("outdir", "")).strip() or os.path.join(BASE, "reports")
        os.makedirs(outdir, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S")
        path = os.path.join(outdir, "NemesIIS_检测报告_%s.html" % stamp)
        with LOCK:
            scan = list(STATE["scan"])
            poc = dict(STATE["poc"]) if STATE["poc"] else None
            if poc is not None:
                poc["cmdlog"] = list(STATE.get("cmdlog", []))
            host = STATE["host"]
            logs = list(STATE["logs"])
            stats = dict(STATE["log_stats"])
            chain_res = dict(STATE["chain"]) if STATE.get("chain") else None
        if not (scan or poc or host or logs):
            return self._json({"ok": False, "error": "还没有任何结果，先跑一次排查"}, 400)
        try:
            report.build(scan, poc, host, logs, stats, path, chain_result=chain_res)
        except Exception as exc:
            return self._json({"ok": False, "error": str(exc),
                               "trace": traceback.format_exc()}, 500)
        threading.Thread(target=_open_path, args=(path,), daemon=True).start()
        return self._json({"ok": True, "path": path,
                           "counts": {"scan": len(scan), "poc": bool(poc),
                                      "host": bool(host), "logs": len(logs)}})

    def api_open(self):
        body = self._data
        path = str(body.get("path", "")).strip()
        if not path or not os.path.exists(path):
            return self._json({"ok": False, "error": "路径不存在"}, 400)
        threading.Thread(target=_open_path, args=(path,), daemon=True).start()
        return self._json({"ok": True})

    # ---- 修复功能 API ----

    def api_repair_detect(self):
        """检测缺失补丁与配置风险。"""
        try:
            result = fixer.detect_missing_patches()
            host_result = hostcheck.check_host()
            result["host_verdict"] = host_result["verdict"]
            result["host_verdict_text"] = hostcheck.VERDICT_TEXT[host_result["verdict"]][0]
            result["host_rows"] = host_result["rows"]
            result["sites"] = host_result.get("sites", [])
            result["legacy_sites"] = host_result.get("legacy_sites", [])
        except Exception as exc:
            return self._json({"ok": False, "error": str(exc),
                               "trace": traceback.format_exc()}, 500)
        return self._json({"ok": True, "result": result})

    def api_repair_fix(self):
        """执行修复：配置加固 / 补丁安装 / 一键全部。"""
        body = self._data
        action = str(body.get("action", "all")).strip()
        kb_ids = body.get("kb_ids", [])
        msu_path = str(body.get("msu_path", "")).strip()
        try:
            result = fixer.full_repair(action=action, kb_ids=kb_ids or None,
                                        msu_path=msu_path or None)
        except Exception as exc:
            return self._json({"ok": False, "error": str(exc),
                               "trace": traceback.format_exc()}, 500)
        with LOCK:
            STATE["repair"] = result
        return self._json({"ok": True, "result": result})

    def api_repair_verify(self):
        """修复后验证。"""
        try:
            result = fixer.verify_fix()
        except Exception as exc:
            return self._json({"ok": False, "error": str(exc)}, 500)
        return self._json({"ok": True, "result": result})

    def api_repair_info(self):
        """返回补丁数据库概要（KB 清单、修复基线、下载源）。"""
        return self._json({
            "ok": True,
            "summary": patchdb.summary(),
            "kbs": {k: {kk: vv for kk, vv in v.items() if kk != "fixed_versions"}
                     for k, v in patchdb.KB_DATABASE.items()},
            "installers": patchdb.DOTNET_INSTALLERS,
            "advisories": {"cn": patchdb.CN_ADVISORIES, "intl": patchdb.INTL_ADVISORIES},
        })

def pick_port(start=18765, tries=40):
    for p in range(start, start + tries):
        try:
            with socket.socket() as s:
                s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
    raise SystemExit("没有可用端口")

def find_edge():
    cands = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe"),
    ]
    for c in cands:
        if os.path.isfile(c):
            return c
    return None

def main():
    import argparse
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description=APP_NAME)
    ap.add_argument("--port", type=int, default=0, help="指定端口，0 为自动选择")
    ap.add_argument("--no-browser", action="store_true", help="只起服务，不开窗口")
    args = ap.parse_args()

    port = args.port or pick_port()
    url = "http://127.0.0.1:%d/?t=%s" % (port, TOKEN)
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    print("=" * 66)
    print(" %s v%s" % (APP_NAME, APP_VER))
    print(" 服务地址  %s" % url)
    print(" 实例探测  " + "  ".join(
        "%d:%s" % (x["port"], "在线" if x["online"] else "离线") for x in lab_probe()))
    print(" 关闭此窗口即退出工具")
    print("=" * 66)

    if args.no_browser:
        print("（--no-browser：仅提供接口与页面，不打开窗口）")
    else:
        edge = find_edge()
        if edge:
            profile = os.path.join(os.environ.get("TEMP", BASE), "nemesiis_ui_profile")
            try:
                import ctypes
                sw = ctypes.windll.user32.GetSystemMetrics(0)
                sh = ctypes.windll.user32.GetSystemMetrics(1)
            except Exception:
                sw, sh = 1400, 900
            win_w = min(1400, max(1120, sw - 60))
            win_h = min(920, max(700, sh - 90))
            subprocess.Popen([
                edge, "--app=" + url,
                "--window-size=%d,%d" % (win_w, win_h),
                "--user-data-dir=" + profile,
                "--no-first-run", "--no-default-browser-check",
                "--disable-features=Translate,msEdgeSplitScreen",
            ])
        else:
            print("未找到 Edge，改用默认浏览器打开")
            webbrowser.open(url)

    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\n已退出")
        srv.shutdown()

if __name__ == "__main__":
    main()
