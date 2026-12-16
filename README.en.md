# NemesIIS Detector

[中文](README.md) · **English**

A detection and verification console for **CVE-2026-142748** — an unauthenticated remote code execution vulnerability in IIS + ASP.NET (.NET Framework), CVSS 3.1 score 9.8.

A local web-based workflow: recon → verify → host check → log hunt → report. No third-party dependencies; if you have Python, it runs.

---

## Disclaimer

**Authorized assets only.** The tool ships with an authorization confirmation gate and will not send a single verification request until it is checked. You are solely responsible for any legal consequences of unauthorized use.

---

## Interface

![Command console](docs/screenshot.png)

The command console after a successful chain. `whoami` returns the IIS application pool identity; `net user` and `systeminfo` echo back normally, confirming the code really is running inside the `w3wp.exe` host process. Hostname and account name in the screenshot have been substituted.

---

## What the vulnerability is

When ASP.NET parses a request path, the order in which it normalizes virtual paths containing Unicode characters is flawed. An attacker can smuggle VB.NET source code into a **file name** so that the compilation pipeline treats it as page code and compiles it, gaining code execution **before authentication**.

All three preconditions must hold:

| Condition | Notes |
|---|---|
| .NET Framework below the fix baseline | The tool compares `System.Web.dll` version |
| Site has `debug="false"` | With `debug="true"` an `#ExternalChecksum` line is emitted and the injection chain is broken by a compile error |
| A compilable `.aspx` page exists | Used as the injection host; `samples/probe.aspx` is provided |

---

## Features

- **Batch recon**: concurrent fingerprinting, classified into "likely exposed (IIS + ASP.NET) / IIS only / ASP.NET Core (not affected)". Remote probing only inspects response headers and **cannot determine patch status**; re-scanning after patching will still show exposure. Use host check / fix verification for patch status
- **Layered verification**: L2 path traversal and L3 code injection each produce independent evidence; neither layer can report success on its own
- **Command console**: once verified, an interactive channel that echoes arbitrary command output verbatim
- **Host check**: compares local `System.Web.dll` version against the fix baseline and inspects the site's `debug` setting
- **Log hunting**: scans IIS / HTTPERR logs for injection signatures and attributes source IPs
- **Forensic report**: one-click archivable HTML report

---

## Quick start

```bash
# Python 3.9+, no pip install needed
python server.py
```

Or double-click `启动工具.bat` (Windows). The browser opens `http://127.0.0.1:18765` automatically.

Common options:

```bash
python server.py --port 18765          # fixed port, 0 for auto
python server.py --no-browser          # start service only
```

The access token is randomly generated on each start and appended to the opened URL as `?t=`. To pin it:

```bash
# Windows PowerShell
$env:NEMESIIS_TOKEN="mytoken"; python server.py

# Linux / macOS
NEMESIIS_TOKEN=mytoken python server.py
```

Hostnames shown in the UI and reports are masked by default (first six characters only). To show the full hostname:

```bash
$env:NEMESIIS_SHOW_HOST="1"; python server.py
```

Exported reports contain the local hostname and IIS site physical paths — sanitize them before sharing externally.

---

## Target-side preparation

Verification needs a compilable ASP.NET page on the target site as an injection host. Drop the two files from `samples/` into the site root:

```
probe.aspx    diagnostic page that echoes path normalization results
web.config    confirms compilation debug="false" and targetFramework
```

`probe.aspx` is a read-only diagnostic page with no dangerous logic and can be deleted afterwards. If the target already has its own `.aspx` page, point the tool at it directly — no upload required.

---

## Layout

```
NemesIIS-Detector/
├── server.py              entry point and HTTP service
├── 启动工具.bat           one-click launcher (Windows)
├── core/
│   ├── fingerprint.py     fingerprinting and version verdict
│   ├── chain.py           layered verification (L2 traversal / L3 injection)
│   ├── rce.py             injector (measured parameters and failure attribution)
│   ├── payload.py         request construction and raw socket I/O
│   ├── hostcheck.py       local patch baseline and site config checks
│   ├── loghunt.py         log signature hunting
│   └── report.py          HTML forensic report
├── ui/                    local UI (vanilla HTML/CSS/JS)
└── samples/               target-side probes and config samples
```

---

## Field notes

Boundaries confirmed during reproduction, written down so nobody has to hit them again.

**The length window is narrow.** The decoded physical path must land between **259 and 295** characters. Below 259 it falls into the strict `IsSuspiciousPhysicalPath` check and is flagged suspicious; above 295 HTTP.sys rejects it outright (400). Outside the window you get nothing.

**No forward slashes in the payload.** The injection segment is spliced into the URL path, where `/` is a separator that shreds the file-name structure and yields 404. Use `Chr(47)` when you need `/c`.

**`#End ExternalSource` must stay.** Omitting it produces `BC30580`: directives cannot be nested.

**Curly quotes work as string delimiters, but only in pairs.** `U+201C` to open and `U+201D` to close is accepted; opening with `U+201D` alone gives `BC30648`.

**With `debug="true"` the chain is unsolvable.** The generated source gets an `#ExternalChecksum("file", guid, hash)` line requiring three string arguments; the injection turns the second into an integer and fails with `BC30217`.

**No extra string concatenation in the payload.** Measured: `"A" + expr + "B"` style fencing makes the whole path look suspicious and returns 404. Let `Response.Write` emit a single expression.

Compile error reference:

| Code | Meaning |
|---|---|
| `BC30217` | Site has `debug="true"`; `#ExternalChecksum` argument type mismatch |
| `BC30196` | Comma expected; quotes closed but structure misaligned |
| `BC30648` | String literal must end with a double quote |
| `BC30580` | `#ExternalSource` directive nesting |
| `BC30451` | Undeclared symbol |

---

## Known limitations

- Covers ASP.NET on .NET Framework only; ASP.NET Core is unaffected and labelled as such
- Requires a compilable `.aspx` host page on the target
- Execution runs as the IIS application pool identity, bounded by that account's privileges
- On Windows, `w3wp.exe` spawning `vbc.exe` matches an existing mainstream EDR rule. That is a property of the behavior itself, not a tool defect.

---

## Changelog

**v2.2.2**

- Fixed duplicated output. The target renders the injected code twice, so long-output commands such as `ipconfig`, `systeminfo`, and `tasklist` used to return both copies. The old logic folded on "two halves have equal lines", but blank-line counts between copies differ and `systeminfo` values (free memory, uptime) change per run, so they never match. It now normalizes whitespace and locates the split via the second occurrence of a leading signature string.
- `dir`, `ver`, `set`, `cd` and other cmd built-ins are now rejected before a request is sent, with an explanation, instead of returning HTTP 500 after a round trip. `WScript.Shell.Exec` can only launch executables; wrapping via `"cmd" & Chr(47) & "c dir"` was tried and abandoned because `&` breaks the injected file-name structure and HTTP.sys answers 400 outright.

**v2.2.1**

- Fixed a null-pointer in the command console on the "verify first, then execute" path: with `state.poc` null, reading `state.poc.target` threw and the UI showed "ready" while execution returned `Cannot read properties of null`. Target resolution now falls back `state.poc` → `state.chain` → input field.
- The console and verify button no longer block silently via `disabled`; clicking now yields an explicit message for missing authorization, missing verification, or an empty command.

---

## License

MIT — see [LICENSE](LICENSE).
