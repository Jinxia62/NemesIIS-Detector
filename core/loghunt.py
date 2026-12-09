# -*- coding: utf-8 -*-
"""IIS W3C 访问日志与 HTTP.sys(HTTPERR) 日志的 NemesIIS 攻击痕迹狩猎。"""

import bz2
import gzip
import io
import os
import re
import zipfile
from urllib.parse import unquote

# (等级, 规则名, 正则, 是否对原文匹配)
RULES = [
    ("高危", "VB.NET 指令闭合注入", r'[\u201c\u201d\uff02\x93\x94"]\s*,\s*[0-9\uff10-\uff19]+\s*\)', False),
    ("高危", "VB.NET 代码片段", r'(?i)(#(?:if|const|endif)\b|shared\s+sub\s+new|httpcontext\.current|createobject\(|wscript\.shell)', False),
    ("高危", "WinSxS 页面被指向", r'(?i)(winsxs.*\.aspx|aspnet_webadmin)', False),
    ("中危", "Unicode 弯引号/全角引号", r'[\u201c\u201d\uff02]', False),
    ("中危", "Unicode 行分隔符", r'[\u2028\u2029\u0085]', False),
    ("中危", "无 Cookie 会话令牌", r'^/?\([XS]\([^)]{1,80}\)\)', False),
    ("中危", "三点回溯目录", r'(?:^|[/\\])\.{3,}(?:[/\\]|$)', False),
    ("低危", "百分号编码引号/行分隔符", r'(?i)%(?:e2%80%9[cd]|ef%bc%82|e2%80%a[89]|u20(?:1[cd]|2[89]))', True),
    ("低危", "查询串内反斜杠回溯", r'\?[^?]*\\\.\.', True),
]

LOG_EXT = (".log", ".txt", ".log.gz", ".log.bz2", ".txt.gz", ".txt.bz2")


def decode_twice(text):
    try:
        return unquote(unquote(text))
    except Exception:
        return text


def _iter_lines(path):
    lower = path.lower()
    try:
        if lower.endswith(".gz"):
            with gzip.open(path, "rt", encoding="utf-8", errors="ignore") as fh:
                yield from fh
        elif lower.endswith(".bz2"):
            with bz2.open(path, "rt", encoding="utf-8", errors="ignore") as fh:
                yield from fh
        elif lower.endswith(".zip"):
            with zipfile.ZipFile(path) as zf:
                for name in zf.namelist():
                    if name.endswith("/"):
                        continue
                    with zf.open(name) as raw:
                        yield from io.TextIOWrapper(raw, encoding="utf-8", errors="ignore")
        else:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                yield from fh
    except OSError:
        return


def _collect_files(roots):
    files = []
    for root in roots:
        if not root or not os.path.exists(root):
            continue
        if os.path.isfile(root):
            files.append(root)
            continue
        for dirpath, _dirs, names in os.walk(root):
            for name in names:
                if name.lower().endswith(LOG_EXT):
                    files.append(os.path.join(dirpath, name))
    return files


def parse_w3c(path, max_lines=2_000_000):
    """解析 W3C 扩展日志格式（IIS 与 HTTPERR 均为该格式）。"""
    fields = None
    count = 0
    for line in _iter_lines(path):
        count += 1
        if count > max_lines:
            break
        line = line.rstrip("\r\n")
        if not line:
            continue
        if line.startswith("#Fields:"):
            fields = line[len("#Fields:"):].strip().split()
            continue
        if line.startswith("#"):
            continue
        if not fields:
            continue
        parts = line.split(" ")
        if len(parts) < len(fields):
            continue
        rec = dict(zip(fields, parts))
        stem = rec.get("cs-uri-stem") or rec.get("cs-uri") or ""
        query = rec.get("cs-uri-query") or ""
        uri = stem if query in ("", "-") else stem + "?" + query
        yield {
            "date": rec.get("date", ""),
            "time": rec.get("time", ""),
            "client": rec.get("c-ip", "-"),
            "method": rec.get("cs-method", "-"),
            "uri": uri,
            "status": rec.get("sc-status", rec.get("sc-status ", "-")),
            "site": rec.get("s-sitename", rec.get("s-siteid", "-")),
            "reason": rec.get("s-reason", ""),
            "file": os.path.basename(path),
        }


def match_uri(uri):
    """返回命中的规则列表 [(等级, 规则名)]。"""
    hits = []
    decoded = decode_twice(uri)
    for level, name, pattern, on_raw in RULES:
        target = uri if on_raw else decoded
        try:
            if re.search(pattern, target):
                hits.append((level, name))
        except re.error:
            continue
    if len(uri) > 260:
        hits.append(("低危", "超长请求路径(>260)"))
    return hits


def hunt(roots, progress=None):
    """扫描日志目录，返回 (findings, stats)。"""
    files = _collect_files([r for r in roots if r])
    findings = []
    stats = {"files": len(files), "lines": 0, "hits": 0, "high": 0, "medium": 0, "low": 0}
    seen = set()
    for idx, path in enumerate(files):
        if progress:
            progress(idx + 1, len(files), os.path.basename(path))
        try:
            for rec in parse_w3c(path):
                stats["lines"] += 1
                hits = match_uri(rec["uri"])
                if not hits:
                    continue
                key = (rec["client"], rec["uri"], rec["time"])
                if key in seen:
                    continue
                seen.add(key)
                levels = [h[0] for h in hits]
                top = "高危" if "高危" in levels else ("中危" if "中危" in levels else "低危")
                stats["hits"] += 1
                if top == "高危":
                    stats["high"] += 1
                elif top == "中危":
                    stats["medium"] += 1
                else:
                    stats["low"] += 1
                findings.append({
                    "time": (rec["date"] + " " + rec["time"]).strip(),
                    "client": rec["client"],
                    "method": rec["method"],
                    "status": rec["status"],
                    "uri": rec["uri"],
                    "rules": "、".join(sorted({h[1] for h in hits})),
                    "level": top,
                    "file": rec["file"],
                })
        except Exception:
            continue
    findings.sort(key=lambda f: ({"高危": 0, "中危": 1, "低危": 2}.get(f["level"], 3), f["time"]), reverse=False)
    return findings, stats
