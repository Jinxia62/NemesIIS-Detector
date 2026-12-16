(() => {
  "use strict";

  const TOKEN = (document.querySelector('meta[name="token"]') || {}).content || "";
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

  const state = {
    page: "scan",
    scan: [],
    poc: null,
    chain: null,
    host: null,
    logs: [],
    logStats: {},
    cmdlog: [],
    cmdHistory: [],
    cmdCursor: -1,
    info: {},
    mode: "marker",
    busy: false,
  };

  const PAGES = {
    scan: ["目标排查", "批量识别 IIS + ASP.NET/.NET Framework 站点的暴露面"],
    poc: ["PoC 验证", "与公开 PoC 等价的请求，可验证代码执行并在命中后直接执行系统命令"],
    host: ["主机核查", "读取注册表与 System.Web.dll 文件版本，判断补丁是否到位"],
    logs: ["日志狩猎", "解析 IIS W3C 与 HTTPERR 日志，回溯利用痕迹"],
    report: ["取证报告", "汇总四路结果，生成可归档的 HTML 报告"],
    repair: ["漏洞修复", "配置加固 + 微软官方补丁安装 + 修复验证"],
  };

  const VERDICT = {
    LIKELY_EXPOSED: ["hot", "存在攻击面"],
    POSSIBLE_ASPNET: ["hot", "存在 ASP.NET"],
    PATCHED: ["safe", "无攻击面"],
    ASPNET_CORE: ["core", "不受影响"],
    IIS_ONLY: ["safe", "无攻击面"],
    NOT_DETECTED: ["safe", "无攻击面"],
    BLOCKED: ["down", "被拦截"],
    UNREACHABLE: ["down", "不可达"],
    UNKNOWN: ["down", "未知"],
  };

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function toast(text, kind = "ok") {
    const wrap = $("#toasts");
    const el = document.createElement("div");
    el.className = "toast";
    const color = kind === "err" ? "var(--danger)" : kind === "warn" ? "var(--warn)" : "var(--safe)";
    el.innerHTML = `<span class="dot" style="background:${color};box-shadow:0 0 8px ${color}"></span><span>${esc(text)}</span>`;
    wrap.appendChild(el);
    setTimeout(() => {
      el.classList.add("out");
      setTimeout(() => el.remove(), 240);
    }, 3200);
  }

  function status(text) {
    $("#statusText").textContent = text || "就绪";
  }

  async function api(path, body) {
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nemesis-Token": TOKEN },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({ ok: false, error: "响应解析失败" }));
    if (!res.ok || data.ok === false) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }

  async function getInfo() {
    const res = await fetch("/api/info", { headers: { "X-Nemesis-Token": TOKEN } });
    const data = await res.json();
    if (data.ok) return data;
    throw new Error(data.error || "info failed");
  }

  async function restore() {
    try {
      const res = await fetch("/api/state", { headers: { "X-Nemesis-Token": TOKEN } });
      const d = await res.json();
      if (!d.ok) return;
      if (d.scan && d.scan.length) {
        state.scan = d.scan;
        $("#scanBody").innerHTML = "";
        d.scan.forEach(scanRow);
        const exp = d.scan.filter((r) => ["LIKELY_EXPOSED", "POSSIBLE_ASPNET"].includes(r.verdict)).length;
        const safe = d.scan.filter((r) => ["PATCHED", "ASPNET_CORE", "IIS_ONLY", "NOT_DETECTED"].includes(r.verdict)).length;
        stat("#scanStats", "total", d.scan.length);
        stat("#scanStats", "exposed", exp);
        stat("#scanStats", "safe", safe);
        stat("#scanStats", "down", d.scan.length - exp - safe);
        $("#scanBar").style.width = "100%";
      }
      if (d.poc) {
        state.poc = d.poc;
        const ok = d.poc.verdict.startsWith("已验证");
        setBanner("#pocBanner", ok ? "hit" : "warn-b",
          ok ? "已验证：目标可执行代码" : "未确认", d.poc.evidence,
          d.poc.status ? "HTTP " + d.poc.status : "");
        $("#reqText").innerHTML = hlHttp(d.poc.request || "");
        $("#respText").innerHTML = hlHttp(d.poc.response || "");
        $("#pocCounter").textContent = "完成";
        $("#pocTarget").value = d.poc.target || $("#pocTarget").value;
        if (d.poc.mode) {
          const m = String(d.poc.mode).includes("命令执行") ? "command" : "marker";
          state.mode = m;
          $$("#modeSeg .seg-item").forEach((x) => x.classList.toggle("active", x.dataset.mode === m));
          $("#cmdField").hidden = m !== "command";
        }
        const box = $("#pocTrace");
        if (ok && d.poc.winsxs && d.poc.winsxs !== "-") {
          box.innerHTML =
            '<div class="trace-row"><span class="trace-idx">命中</span>' +
            '<span class="trace-name">' + esc(d.poc.winsxs) + "</span>" +
            '<span class="trace-code hot">HTTP ' + (d.poc.status || 200) + "</span></div>" +
            '<div class="trace-note">· 两层判定完成，代码注入层一旦拿到命令回显即为打通</div>';
        }
      }
      if (d.host) {
        state.host = d.host;
        renderHost({ result: d.host, verdict_text: d.host_text, level: d.host_level });
        $("#btnHost").textContent = "重新核查";
      }
      if (d.logs && d.logs.length) {
        state.logs = d.logs;
        state.logStats = d.log_stats || {};
        renderLogs();
        $("#logBar").style.width = "100%";
      }
      if (d.chain) {
        state.chain = d.chain;
      }
      if (d.cmdlog && d.cmdlog.length) {
        state.cmdlog = d.cmdlog;
        restoreConsole();
      }
      syncConsole();
      refreshReportStats();
    } catch (e) {  }
  }

  async function stream(path, body, handler) {
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nemesis-Token": TOKEN },
      body: JSON.stringify(body || {}),
    });
    if (!res.ok) {
      const j = await res.json().catch(() => ({}));
      throw new Error(j.error || ("HTTP " + res.status));
    }
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, i).trim();
        buf = buf.slice(i + 1);
        if (!line) continue;
        let ev;
        try { ev = JSON.parse(line); } catch (e) { continue; }
        handler(ev);
      }
    }
  }

  function countUp(el, to) {
    const from = parseInt(el.dataset.v || "0", 10) || 0;
    if (from === to) { el.textContent = String(to); el.dataset.v = String(to); return; }
    el.dataset.v = String(to);
    const start = performance.now();
    const dur = 420;
    const step = (t) => {
      const p = Math.min(1, (t - start) / dur);
      const e = 1 - Math.pow(1 - p, 3);
      el.textContent = String(Math.round(from + (to - from) * e));
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  function stat(name, key, val) {
    const el = document.querySelector(`${name} [data-k="${key}"]`);
    if (!el) return;
    if (typeof val === "number") countUp(el, val);
    else el.textContent = val == null ? "-" : String(val);
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      toast(label + "已复制");
    } catch (e) {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      toast(label + "已复制");
    }
  }

  function hlHttp(text) {
    if (!text) return "";
    const mark = (s) => s.replace(/NEMESIIS-RCE:[^\s<]*/g, '<span class="s">$&</span>');
    return String(text).split("\n").map((ln) => {
      if (/^(HTTP\/[\d.]+\s+\d{3}|GET\s|POST\s|HEAD\s|PUT\s)/.test(ln)) {
        return '<span class="m">' + mark(esc(ln)) + "</span>";
      }
      const m = ln.match(/^([A-Za-z0-9][A-Za-z0-9\-]*):\s?(.*)$/);
      if (m) {
        return '<span class="k">' + esc(m[1]) + "</span>: " + mark(esc(m[2]));
      }
      return mark(esc(ln));
    }).join("\n");
  }

  function markSteps() {
    const done = {
      scan: state.scan.length > 0,
      poc: !!state.poc,
      host: !!state.host,
      logs: state.logs.length > 0,
      report: !$("#reportDone").hidden,
    };
    $$(".step").forEach((b) => {
      const active = b.dataset.page === state.page;
      b.classList.toggle("active", active);
      b.classList.toggle("done", !!done[b.dataset.page] && !active);
    });
  }

  function goto(page) {
    if (!PAGES[page]) return;
    state.page = page;
    $$(".page").forEach((p) => p.classList.toggle("active", p.id === "page-" + page));
    $("#pageTitle").textContent = PAGES[page][0];
    $("#pageSub").textContent = PAGES[page][1];
    $(".stage").scrollTop = 0;
    markSteps();
    if (page === "report") refreshReportStats();
  }

  function renderLab(lab) {
    const box = $("#labChips");
    box.innerHTML = "";
    (lab || []).forEach((item) => {
      const b = document.createElement("button");
      b.className = "lab-chip" + (item.online ? " on" : "");
      b.title = item.online ? "点击填入 " + item.url : "未启动";
      b.innerHTML = `<span class="dot" style="background:${item.online ? "var(--safe)" : "#C3CAC9"};box-shadow:none"></span>
        <span>${item.port}</span><span class="lab-mode">${esc(item.label)}</span>`;
      b.addEventListener("click", () => {
        $("#pocTarget").value = item.url;
        const ta = $("#targets");
        const lines = ta.value.split("\n").map((x) => x.trim()).filter(Boolean);
        if (!lines.includes(item.url)) {
          lines.push(item.url);
          ta.value = lines.join("\n");
        }
        toast("已填入 " + item.url);
      });
      box.appendChild(b);
    });
  }

  async function refreshLab() {
    try {
      const res = await fetch("/api/lab", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Nemesis-Token": TOKEN },
        body: "{}",
      });
      const data = await res.json();
      if (data.ok) {
        renderLab(data.lab);
        state.info.lab = data.lab;
      }
    } catch (e) {  }
  }

  function verifyTarget(target) {
    // 从排查结果带入验证页，自动勾选授权由用户确认，避免误操作。
    $("#pocTarget").value = target || "";
    goto("poc");
    toast("已带入目标，确认授权后即可验证", "ok");
    $("#pocAuth").focus();
  }

  function scanRow(row) {
    const [cls, label] = VERDICT[row.verdict] || VERDICT.UNKNOWN;
    const asp = row.aspnet_version && row.aspnet_version !== "-"
      ? row.aspnet_version
      : (row.runtime && row.runtime !== "-" ? row.runtime : "-");
    const hit = ["LIKELY_EXPOSED", "POSSIBLE_ASPNET"].includes(row.verdict);
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="cell-target">${esc(row.target)}</td>
      <td><span class="pill ${cls}">${label}</span></td>
      <td class="mono">${esc(row.server || "-")}</td>
      <td class="mono">${esc(asp)}</td>
      <td class="num">${row.status == null ? "-" : row.status}</td>
      <td class="num">${row.elapsed == null ? "-" : Number(row.elapsed).toFixed(2) + "s"}</td>
      <td>${hit ? '<button class="btn btn-ghost sm row-verify">去验证 ›</button>' : '<span class="muted">—</span>'}</td>`;
    tr.title = row.note || "";
    const vb = tr.querySelector(".row-verify");
    if (vb) vb.addEventListener("click", () => verifyTarget(row.target));
    $("#scanBody").appendChild(tr);
  }

  async function doLocalScan() {
    if (state.busy) return;
    state.busy = true;
    status("正在扫描本机…");
    $("#scanBody").innerHTML = "";
    $$("#scanStats .stat-v").forEach((el) => { el.dataset.v = "0"; el.textContent = "0"; });
    try {
      const data = await api("/api/host");
      const r = data.result;
      state.host = r;
      const verdict = data.verdict_text || r.verdict;
      const level = data.level || "warn";
      const osLabel = (r.os && r.os.label) || "本机";
      const dotnetVers = (r.copies || [])
        .filter((c) => c.kind === "framework")
        .map((c) => c.version.join(".")).join(", ") || "-";
      const row = {
        target: "localhost（本机 " + osLabel + "）",
        verdict: level === "ok" ? "PATCHED" : level === "bad" ? "LIKELY_EXPOSED" : "UNKNOWN",
        server: "IIS " + (r.iis ? "已安装" : "未安装"),
        aspnet_version: dotnetVers,
        status: "—",
        elapsed: 0,
        note: verdict,
      };
      state.scan = [row];
      scanRow(row);
      stat("#scanStats", "total", 1);
      stat("#scanStats", "exposed", level === "bad" ? 1 : 0);
      stat("#scanStats", "safe", level === "ok" ? 1 : 0);
      stat("#scanStats", "down", 0);
      $("#scanBar").style.width = "100%";
      toast("本机检测完成：" + verdict);
      status("本机检测完成：" + verdict);
      renderHost({ result: r, verdict_text: data.verdict_text, level: data.level });
      $("#btnHost").textContent = "重新核查";
    } catch (e) {
      toast("本机检测失败：" + e.message, "err");
      status("检测失败");
    } finally {
      state.busy = false;
    }
  }

  async function doScan() {
    if (state.busy) return;
    const targets = $("#targets").value.split("\n").map((s) => s.trim()).filter(Boolean);
    if (!targets.length) return toast("请先填写目标清单", "warn");

    state.scan = [];
    $("#scanBody").innerHTML = "";
    $$("#scanStats .stat-v").forEach((el) => { el.dataset.v = "0"; el.textContent = "0"; });
    $("#scanBar").style.width = "0%";
    const btn = $("#btnScan");
    btn.disabled = true;
    const old = btn.innerHTML;
    btn.innerHTML = "排查中…";
    state.busy = true;
    status(`正在排查 ${targets.length} 个目标`);

    try {
      await stream("/api/scan", {
        targets,
        workers: Number($("#workers").value) || 8,
        timeout: Number($("#timeout").value) || 8,
        verify: $("#swVerify").getAttribute("aria-checked") === "true",
      }, (ev) => {
        if (ev.event === "row") {
          state.scan.push(ev.row);
          scanRow(ev.row);
          const exp = state.scan.filter((r) => ["LIKELY_EXPOSED", "POSSIBLE_ASPNET"].includes(r.verdict)).length;
          stat("#scanStats", "total", state.scan.length);
          stat("#scanStats", "exposed", exp);
          $("#scanBar").style.width = (ev.idx / ev.total * 100) + "%";
        } else if (ev.event === "done") {
          stat("#scanStats", "total", ev.stats.total);
          stat("#scanStats", "exposed", ev.stats.exposed);
          stat("#scanStats", "safe", ev.stats.safe);
          stat("#scanStats", "down", ev.stats.down);
          $("#scanBar").style.width = "100%";
          status(`排查完成：${ev.stats.total} 个目标，${ev.stats.exposed} 个存在攻击面`);
          toast(`排查完成，${ev.stats.exposed} 个目标存在攻击面`, ev.stats.exposed ? "warn" : "ok");
          // 流水线联动：把第一个存在攻击面的目标带入验证页
          const firstHit = state.scan.find((r) => ["LIKELY_EXPOSED", "POSSIBLE_ASPNET"].includes(r.verdict));
          if (firstHit && !$("#pocTarget").value.trim()) {
            $("#pocTarget").value = firstHit.target;
            toast("已将首个命中目标带入验证页，切到「验证」即可继续", "ok");
          }
        }
      });
    } catch (e) {
      toast("排查失败：" + e.message, "err");
      status("排查失败");
    } finally {
      btn.disabled = false;
      btn.innerHTML = old;
      state.busy = false;
      refreshReportStats();
    }
  }

  function traceRow(idx, total, name, code) {
    const box = $("#pocTrace");
    const empty = box.querySelector(".trace-empty");
    if (empty) empty.remove();
    const row = document.createElement("div");
    row.className = "trace-row";
    const hot = code === 200;
    row.innerHTML = `<span class="trace-idx">${idx}/${total}</span>
      <span class="trace-name">${esc(name)}</span>
      <span class="trace-code ${hot ? "hot" : ""}">${code == null ? "-" : "HTTP " + code}</span>`;
    box.appendChild(row);
    box.scrollTop = box.scrollHeight;
  }

  function traceNote(text) {
    const box = $("#pocTrace");
    const empty = box.querySelector(".trace-empty");
    if (empty) empty.remove();
    const el = document.createElement("div");
    el.className = "trace-note";
    el.textContent = "· " + text;
    box.appendChild(el);
    box.scrollTop = box.scrollHeight;
  }

  function setBanner(sel, kind, title, sub, meta) {
    const b = $(sel);
    b.className = "banner" + (kind ? " " + kind : "");
    b.querySelector(".banner-t").textContent = title;
    b.querySelector(".banner-s").textContent = sub;
    const m = b.querySelector(".banner-meta");
    if (m) m.innerHTML = meta || "";
  }

  async function doPoc() {
    const target = $("#pocTarget").value.trim();
    if (!target) return toast("请填写目标 URL", "warn");
    if (!$("#pocAuth").checked) return toast("请先确认已获得授权", "warn");

    const btn = $("#btnPoc");
    btn.disabled = true;
    const old = btn.innerHTML;
    btn.innerHTML = "验证中…";
    state.busy = true;
    $("#pocTrace").innerHTML = "";
    $("#pocCounter").textContent = "验证中";
    $("#reqText").textContent = "发送中…";
    $("#respText").textContent = "等待响应…";
    setBanner("#pocBanner", "", "验证进行中", "分层验证：路径穿越 → 代码注入", "");
    status("验证中：" + target);

    const page = $("#pocWinsxs").value.trim() || "probe.aspx";
    try {
      const data = await api("/api/chain", { target, page, timeout: 12 });
      const r = data.result || {};
      state.chain = r;
      const l2 = r.level2_traversal || {};
      const l3 = r.level3_injection || {};

      traceNote("L2 路径穿越：" + (l2.ok ? "已复现" : "未复现") + " · " + (l2.note || "-"));
      (l2.attempts || []).forEach((a, i) => {
        traceRow(i + 1, (l2.attempts || []).length, a.dir, a.code);
      });
      traceNote("L3 代码注入：" + (l3.state === "executed" ? "已执行" : "未执行")
        + " · " + (l3.note || "-"));

      $("#reqText").textContent = "GET " + (l3.path || ("/" + page)) + " HTTP/1.1";
      $("#respText").textContent = (l3.output || l3.note || "无回显");

      if (r.verdict === "RCE_CONFIRMED") {
        setBanner("#pocBanner", "hit", "已验证：可执行任意命令",
          (l3.output || "").split("\n")[0], "宿主页 " + (l3.page || page));
        $("#pocCounter").textContent = "已打通";
        toast("命中！已拿到命令回显", "warn");
        status("已验证（可执行任意命令）");
        const card = $("#consoleCard");
        if (card) {
          setTimeout(() => {
            card.scrollIntoView({ behavior: "smooth", block: "end" });
            const input = $("#cmdInput");
            if (input && !input.disabled) input.focus();
          }, 220);
        }
        toast("命令台已就绪，输入任意命令执行", "warn");
      } else if (l2.ok) {
        setBanner("#pocBanner", "warn-b", "部分成立：仅路径穿越", r.summary || "", "");
        $("#pocCounter").textContent = "部分成立";
        status("仅路径穿越成立");
      } else {
        setBanner("#pocBanner", "warn-b", "未确认", r.summary || "", "");
        $("#pocCounter").textContent = "完成";
        status("未确认漏洞");
      }
    } catch (e) {
      toast("验证失败：" + e.message, "err");
      setBanner("#pocBanner", "warn-b", "验证中断", e.message, "");
    } finally {
      btn.disabled = false;
      btn.innerHTML = old;
      state.busy = false;
      syncConsole();
      refreshReportStats();
    }
  }

  function syncConsole() {
    const pocOk = !!(state.poc && String(state.poc.verdict || "").startsWith("已验证"));
    const chainOk = !!(state.chain && state.chain.verdict === "RCE_CONFIRMED");
    const ok = pocOk || chainOk;
    $("#cmdInput").disabled = false;
    $("#btnRun").disabled = false;
    const badge = $("#consoleBadge");
    if (badge) {
      badge.className = "pill " + (ok ? "safe" : "down");
      badge.textContent = ok ? "已就绪" : "未就绪";
    }
    const card = $("#consoleCard");
    if (card) card.classList.toggle("ready", ok);
    const target = (state.chain && state.chain.target) || (state.poc && state.poc.target)
      || $("#pocTarget").value.trim();
    const host = (state.chain && state.chain.level3_injection
      && state.chain.level3_injection.page) || "probe.aspx";
    $("#consoleState").textContent = ok
      ? "已连接 " + target + " · 宿主页 " + host + " · 可执行任意命令"
      : "需先完成分层验证或 PoC 验证";
    const empty = $("#consoleOut .console-empty");
    if (empty && state.cmdlog.length) empty.remove();
  }

  function shortRel(name) {
    const s = String(name || "");
    if (s.length <= 34) return s;
    return s.slice(0, 18) + "…" + s.slice(-12);
  }

  function consoleLine(cmd) {
    $("#consoleOut").insertAdjacentHTML("beforeend",
      `<div class="cmd-line"><span class="ps">PS&gt;</span>${esc(cmd)}</div>`);
  }

  function consoleOut(text, isErr) {
    const box = $("#consoleOut");
    const pre = document.createElement("pre");
    pre.className = "cmd-out" + (isErr ? " cmd-err" : "");
    pre.textContent = text;
    box.appendChild(pre);
    box.scrollTop = box.scrollHeight;
  }

  function restoreConsole() {
    if (!state.cmdlog.length) return;
    const empty = $("#consoleOut .console-empty");
    if (empty) empty.remove();
    state.cmdlog.forEach((it) => {
      consoleLine(it.cmd);
      consoleOut(it.output || "（无输出）", !it.output);
    });
  }

  async function runCmd() {
    const input = $("#cmdInput");
    const cmd = input.value.trim();
    if (!cmd) { toast("先输入要执行的命令，再点执行", "warn"); input.focus(); return; }
    const verified = !!state.poc || !!(state.chain && state.chain.verdict === "RCE_CONFIRMED");
    if (!verified) return toast("命令台未就绪：先在上方发送一次验证请求", "warn");

    state.cmdHistory.push(cmd);
    state.cmdCursor = state.cmdHistory.length;
    input.value = "";
    const btn = $("#btnRun");
    btn.disabled = true;
    btn.textContent = "…";
    consoleLine(cmd);
    const box = $("#consoleOut");
    const pending = document.createElement("pre");
    pending.className = "cmd-out cmd-pending";
    pending.textContent = "执行中…";
    box.appendChild(pending);
    box.scrollTop = box.scrollHeight;
    status("执行：" + cmd);

    try {
      const data = await api("/api/exec", {
        target: (state.poc && state.poc.target)
          || (state.chain && state.chain.target)
          || $("#pocTarget").value.trim(),
        cmd,
        page: $("#pocWinsxs").value.trim() || "probe.aspx",
      });
      pending.remove();
      if (data.ok) {
        consoleOut(data.output || "（无输出）");
        state.cmdlog.push({ cmd, output: data.output, code: data.code, ts: "" });
        status("执行完成：HTTP " + data.code);
      } else {
        consoleOut(data.error || "执行失败", true);
        state.cmdlog.push({ cmd, output: data.error || "", code: data.code, ts: "" });
      }
    } catch (e) {
      pending.remove();
      consoleOut("请求失败：" + e.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "执行";
      input.focus();
      const b = $("#consoleOut");
      b.scrollTop = b.scrollHeight;
    }
  }

  async function doHost() {
    const btn = $("#btnHost");
    btn.disabled = true;
    btn.textContent = "核查中…";
    status("正在核查本机补丁状态");
    try {
      const data = await api("/api/host", {});
      state.host = data.result;
      renderHost(data);
      status("主机核查完成：" + data.verdict_text);
      toast("核查完成：" + data.verdict_text, data.level === "bad" ? "warn" : "ok");
    } catch (e) {
      toast("核查失败：" + e.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "重新核查";
      refreshReportStats();
    }
  }

  function renderHost(data) {
    const res = data.result;
    const kind = data.level === "bad" ? "hit" : data.level === "warn" ? "warn-b" : "ok";
    setBanner("#hostBanner", kind, data.verdict_text,
      "依据 System.Web.dll 文件版本与注册表状态判定", "");

    const want = ["操作系统", "IIS 是否安装", "ASP.NET 4 过滤驱动", "System.Web.dll",
      "待重启状态"];
    const kv = $("#hostKv");
    kv.innerHTML = "";
    const rows = res.rows || [];
    const pick = rows.filter((r) => want.some((w) => r.item.indexOf(w) >= 0)).slice(0, 5);
    const use = pick.length ? pick : rows.slice(0, 5);
    use.forEach((r) => {
      const cls = r.level === "bad" ? "bad" : r.level === "warn" ? "warnv" : "";
      const div = document.createElement("div");
      div.className = "kv";
      div.title = r.item + "：" + r.result + (r.detail ? "\n" + r.detail : "");
      const detail = (r.detail || "").split("\n")[0];
      div.innerHTML = `<div class="kv-k">${esc(r.item)}</div>
        <div class="kv-v ${cls}">${esc(r.result)}</div>
        ${detail ? `<div class="kv-d">${esc(detail)}</div>` : ""}`;
      kv.appendChild(div);
    });

    const body = $("#hostBody");
    body.innerHTML = "";
    rows.forEach((r) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${esc(r.item)}</td>
        <td><span class="pill ${r.level === "bad" ? "hot" : r.level === "warn" ? "warn" : "safe"}">${esc(r.result)}</span></td>
        <td style="line-height:1.6">${esc((r.detail || "").replace(/\n/g, " · "))}</td>`;
      body.appendChild(tr);
    });
    if (!rows.length) {
      body.innerHTML = '<tr class="empty-row"><td colspan="3">没有读到数据</td></tr>';
    }
  }

  function levelPill(level) {
    const map = { 高危: "hot", 中危: "med", 低危: "low" };
    return `<span class="pill ${map[level] || "low"}">${esc(level)}</span>`;
  }

  async function doLogs() {
    const dirs = [$("#logDir1").value.trim(), $("#logDir2").value.trim()].filter(Boolean);
    if (!dirs.length) return toast("请填入日志目录", "warn");
    const btn = $("#btnLogs");
    btn.disabled = true;
    btn.textContent = "分析中…";
    $("#logBody").innerHTML = "";
    $("#logBar").style.width = "0%";
    status("正在解析日志");
    try {
      await stream("/api/logs", { dirs }, (ev) => {
        if (ev.event === "progress") {
          $("#logBar").style.width = Math.min(99, ev.idx / Math.max(1, ev.total) * 100) + "%";
          status(`解析 ${ev.name}（${ev.idx}/${ev.total}）`);
        } else if (ev.event === "done") {
          state.logs = ev.findings || [];
          state.logStats = ev.stats || {};
          renderLogs();
          $("#logBar").style.width = "100%";
          const s = ev.stats || {};
          status(`日志分析完成：${s.hits || 0} 条命中`);
          toast(`命中 ${s.hits || 0} 条（高危 ${s.high || 0}）`, (s.high || 0) ? "warn" : "ok");
        } else if (ev.event === "error") {
          toast("分析失败：" + ev.text, "err");
        }
      });
    } catch (e) {
      toast("分析失败：" + e.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "开始狩猎";
      refreshReportStats();
    }
  }

  function renderLogs() {
    const s = state.logStats || {};
    stat("#logStats", "files", s.files || 0);
    stat("#logStats", "lines", s.lines || 0);
    stat("#logStats", "hits", s.hits || 0);
    stat("#logStats", "high", s.high || 0);
    const body = $("#logBody");
    if (!state.logs.length) {
      body.innerHTML = '<tr class="empty-row"><td colspan="6">没有命中记录</td></tr>';
      return;
    }
    const frag = document.createDocumentFragment();
    state.logs.slice(0, 800).forEach((f) => {
      const tr = document.createElement("tr");
      const uri = f.uri || "";
      const rules = String(f.rules || "").split(/[、,;]/).filter(Boolean);
      const ruleText = rules.slice(0, 3).join("、") + (rules.length > 3 ? ` 等 ${rules.length} 条` : "");
      tr.innerHTML = `<td class="num nw" style="font-size:11.5px">${esc(f.time)}</td>
        <td class="cell-target" style="font-size:11.5px">${esc(f.client)}</td>
        <td class="num">${esc(f.status)}</td>
        <td>${levelPill(f.level)}</td>
        <td class="mono" style="font-size:11px"><div class="clamp2" title="${esc(uri)}">${esc(uri)}</div></td>
        <td style="font-size:11.5px;color:var(--fg-2)"><div class="clamp2" title="${esc(f.rules)}">${esc(ruleText)}</div></td>`;
      frag.appendChild(tr);
    });
    body.innerHTML = "";
    body.appendChild(frag);
  }

  function toneStat(el, tone) {
    if (!el) return;
    const box = el.closest(".stat");
    if (box) box.className = "stat" + (tone ? " " + tone : "");
  }

  function refreshReportStats() {
    stat("#reportStats", "scan", state.scan.length);
    toneStat(document.querySelector('#reportStats [data-k="scan"]'),
      state.scan.length ? "safe" : "");
    const pocEl = document.querySelector('#reportStats [data-k="poc"]');
    if (pocEl) {
      const chainHit = !!(state.chain && state.chain.verdict === "RCE_CONFIRMED");
      const pocHit = !!(state.poc && state.poc.verdict.startsWith("已验证"));
      if (chainHit) {
        pocEl.textContent = "已打通";
        toneStat(pocEl, "danger");
      } else if (state.poc) {
        pocEl.textContent = pocHit ? "已验证" : "未确认";
        toneStat(pocEl, pocHit ? "danger" : "safe");
      } else {
        pocEl.textContent = "未验证";
        toneStat(pocEl, "");
      }
    }
    const hostEl = document.querySelector('#reportStats [data-k="host"]');
    if (hostEl) {
      hostEl.textContent = state.host
        ? (state.host.verdict === "at_risk" ? "存在风险" : "已核查") : "未执行";
      toneStat(hostEl, state.host ? (state.host.verdict === "at_risk" ? "danger" : "safe") : "");
    }
    stat("#reportStats", "logs", state.logs.length);
    toneStat(document.querySelector('#reportStats [data-k="logs"]'),
      state.logs.length ? "warn" : "");
    markSteps();
  }

  async function doReport() {
    const btn = $("#btnReport");
    btn.disabled = true;
    btn.textContent = "生成中…";
    try {
      const data = await api("/api/report", { outdir: $("#outDir").value.trim() });
      $("#reportDone").hidden = false;
      $("#reportPath").textContent = data.path;
      toast("报告已生成并打开");
      status("报告已生成：" + data.path);
      markSteps();
    } catch (e) {
      toast("生成失败：" + e.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "生成报告并打开";
    }
  }

  // ---- 修复功能 ----

  function repairLog(text, kind) {
    const box = $("#repairLog");
    const empty = box.querySelector(".empty-tip");
    if (empty) empty.remove();
    const row = document.createElement("div");
    row.className = "repair-log-row " + (kind || "");
    row.innerHTML = `<span class="repair-log-time">${new Date().toLocaleTimeString()}</span><span>${esc(text)}</span>`;
    box.appendChild(row);
    box.scrollTop = box.scrollHeight;
  }

  async function doRepairDetect() {
    const btn = $("#btnRepairDetect");
    btn.disabled = true;
    btn.textContent = "检测中…";
    status("正在检测修复需求…");
    try {
      const data = await api("/api/repair/detect");
      const r = data.result;
      renderRepairDetect(r);
      renderKbTable(r);
      repairLog("检测完成：发现 " + r.unpatched_branches.length + " 个未修复分支", "info");
      if (r.kb_note) repairLog("补丁匹配提示：" + r.kb_note, "warn");
      toast("修复需求检测完成");
    } catch (e) {
      toast("检测失败：" + e.message, "err");
      repairLog("检测失败：" + e.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "重新检测";
    }
  }

  function renderRepairDetect(r) {
    const box = $("#repairDetectBody");
    let html = "";

    // OS 信息
    html += `<div class="kv-row"><span class="kv-k">操作系统</span><span class="kv-v">${esc(r.os.label || "-")}</span></div>`;
    html += `<div class="kv-row"><span class="kv-k">补丁族</span><span class="kv-v">${esc(r.os_family || "未知")}</span></div>`;

    // 主机判定
    const lv = r.host_verdict === "VULNERABLE_UNPATCHED" ? "bad" :
               (r.host_verdict === "PATCHED" ? "ok" : "warn");
    html += `<div class="kv-row"><span class="kv-k">当前状态</span><span class="kv-v"><span class="tag tag-${lv === 'ok' ? 'safe' : lv === 'bad' ? 'hot' : 'warn'}">${esc(r.host_verdict_text)}</span></span></div>`;

    // 未修复分支
    if (r.unpatched_branches.length > 0) {
      html += `<div class="kv-row"><span class="kv-k">未修复分支</span><span class="kv-v">`;
      r.unpatched_branches.forEach((b) => {
        html += `<span class="pill down">${esc(b)}</span> `;
      });
      html += `</span></div>`;
    }
    if (r.patched_branches.length > 0) {
      html += `<div class="kv-row"><span class="kv-k">已修复分支</span><span class="kv-v">`;
      r.patched_branches.forEach((b) => {
        html += `<span class="pill ok">${esc(b)}</span> `;
      });
      html += `</span></div>`;
    }

    // 需要安装的 KB
    if (r.required_kbs && r.required_kbs.length > 0) {
      html += `<div class="kv-row"><span class="kv-k">推荐补丁</span><span class="kv-v">`;
      r.required_kbs.forEach((k) => {
        html += `<b>${esc(k.id)}</b>（${esc(k.info.dotnet_label)}） `;
      });
      html += `</span></div>`;
    }

    if (r.kb_note) {
      html += `<div class="kv-row"><span class="kv-k">补丁匹配</span><span class="kv-v" style="color:var(--warn)">${esc(r.kb_note)}</span></div>`;
    }

    // 风险站点
    if (r.legacy_sites && r.legacy_sites.length > 0) {
      html += `<div class="kv-row"><span class="kv-k">风险站点</span><span class="kv-v">`;
      r.legacy_sites.forEach((s) => {
        html += `<span class="pill down">${esc(s)}</span> `;
      });
      html += `（targetFramework < 4.6.2 或未设置）</span></div>`;
    }

    box.innerHTML = html;
  }

  function renderKbTable(r) {
    const body = $("#kbBody");
    if (!r.all_kbs || Object.keys(r.all_kbs).length === 0) {
      body.innerHTML = `<tr class="empty-row"><td colspan="4">当前操作系统版本未匹配到已知补丁包，请手动前往 Microsoft Update Catalog 搜索</td></tr>`;
      return;
    }
    body.innerHTML = "";
    const required_ids = (r.required_kbs || []).map((k) => k.id);
    Object.entries(r.all_kbs).forEach(([id, kb]) => {
      const isRequired = required_ids.includes(id);
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><b>${esc(id)}</b>${isRequired ? ' <span class="pill down">推荐</span>' : ""}</td>
        <td>${esc(kb.os_label)}</td>
        <td>${esc(kb.dotnet_label)}</td>
        <td><a href="${esc(kb.catalog_url)}" target="_blank" class="btn btn-ghost sm">下载</a></td>
      `;
      body.appendChild(tr);
    });
  }

  async function doFixConfig() {
    const btn = $("#btnFixConfig");
    btn.disabled = true;
    btn.textContent = "加固中…";
    repairLog("开始配置加固…", "info");
    try {
      const data = await api("/api/repair/fix", { action: "config" });
      const steps = data.result.steps || [];
      steps.forEach((s) => {
        repairLog(`${s.step}: ${s.detail}`, s.ok ? "ok" : "warn");
        if (s.sites) {
          s.sites.forEach((site) => {
            repairLog(`  [${site.site}] ${site.ok ? "已加固" : "跳过"}: ${(site.changes || []).join("; ")}`, site.ok ? "ok" : "warn");
          });
        }
      });
      toast("配置加固完成");
    } catch (e) {
      repairLog("配置加固失败：" + e.message, "err");
      toast("配置加固失败：" + e.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "执行配置加固";
    }
  }

  async function doFixPatch() {
    const btn = $("#btnFixPatch");
    btn.disabled = true;
    btn.textContent = "安装中…（可能需要数分钟）";
    repairLog("开始补丁安装（通过 Windows Update Agent）…", "info");
    repairLog("注意：补丁安装需要管理员权限，且下载可能需要数分钟", "info");
    repairLog("如 Windows Update 搜不到更新（例如 Win10 22H2 家庭版已停止服务），请用下方『下载』手动安装 MSU 并重启", "info");
    try {
      const data = await api("/api/repair/fix", { action: "patch" });
      const steps = data.result.steps || [];
      steps.forEach((s) => {
        repairLog(`${s.step}: ${s.detail}`, s.ok ? "ok" : "warn");
      });
      toast("补丁安装流程已完成");
    } catch (e) {
      repairLog("补丁安装失败：" + e.message, "err");
      toast("补丁安装失败：" + e.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "安装缺失补丁";
    }
  }

  async function doFixAll() {
    const btn = $("#btnFixAll");
    btn.disabled = true;
    btn.textContent = "修复中…";
    repairLog("开始一键修复（配置加固 + 补丁安装 + 验证）…", "info");
    try {
      const data = await api("/api/repair/fix", { action: "all" });
      const steps = data.result.steps || [];
      steps.forEach((s) => {
        repairLog(`${s.step}: ${s.detail}`, s.ok ? "ok" : "warn");
        if (s.sites) {
          s.sites.forEach((site) => {
            repairLog(`  [${site.site}] ${site.ok ? "已加固" : "跳过"}`, site.ok ? "ok" : "warn");
          });
        }
        if (s.verify) {
          repairLog(`  验证结论: ${s.verify.message}`, s.verify.level === "ok" ? "ok" : "warn");
        }
      });
      toast("一键修复流程完成");
      doRepairDetect();
    } catch (e) {
      repairLog("修复失败：" + e.message, "err");
      toast("修复失败：" + e.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "一键修复全部";
    }
  }

  async function doRepairVerify() {
    try {
      const data = await api("/api/repair/verify");
      const r = data.result;
      repairLog(`修复验证: ${r.message}`, r.level === "ok" ? "ok" : "warn");
    } catch (e) {
      repairLog("验证失败：" + e.message, "err");
    }
  }

  function bind() {
    $("#nav").addEventListener("click", (e) => {
      const b = e.target.closest(".step");
      if (b) goto(b.dataset.page);
    });

    $("#swVerify").addEventListener("click", (e) => {
      const el = e.currentTarget;
      el.setAttribute("aria-checked", el.getAttribute("aria-checked") === "true" ? "false" : "true");
    });

    $("#btnClearTargets").addEventListener("click", () => { $("#targets").value = ""; });
    $("#btnLabTargets").addEventListener("click", () => {
      $("#targets").value = (state.info.lab || [])
        .filter((x) => x.online).map((x) => x.url).join("\n") || "";
      if (!$("#pocTarget").value) {
        const first = (state.info.lab || []).filter((x) => x.online)[0];
        if (first) $("#pocTarget").value = first.url;
      }
      toast("已填入在线实例");
    });
    $("#btnLocalScan").addEventListener("click", doLocalScan);
    $("#btnScan").addEventListener("click", doScan);

    $("#pocAuth").addEventListener("change", (e) => {
      $("#btnPoc").classList.toggle("auth-off", !e.target.checked);
    });

    $("#modeSeg").addEventListener("click", (e) => {
      const b = e.target.closest(".seg-item");
      if (!b) return;
      $$("#modeSeg .seg-item").forEach((x) => x.classList.toggle("active", x === b));
      state.mode = b.dataset.mode;
      $("#cmdField").hidden = state.mode !== "command";
      $("#modeHint").textContent = state.mode === "command"
        ? "在目标上执行系统命令并回显原始输出，验证通过后可在下方命令台连续执行"
        : "只回显主机名，不执行任何系统命令；对生产环境最安全";
    });
    $("#btnPoc").addEventListener("click", doPoc);

    $("#btnRun").addEventListener("click", runCmd);
    $("#cmdInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        runCmd();
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        if (!state.cmdHistory.length) return;
        state.cmdCursor = Math.max(0, state.cmdCursor - 1);
        $("#cmdInput").value = state.cmdHistory[state.cmdCursor] || "";
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        state.cmdCursor = Math.min(state.cmdHistory.length, state.cmdCursor + 1);
        $("#cmdInput").value = state.cmdHistory[state.cmdCursor] || "";
      }
    });

    $("#btnHost").addEventListener("click", doHost);

    $("#btnLabLogs").addEventListener("click", () => {
      const base = (state.info.base || "") + "\\lab";
      $("#logDir1").value = base + "\\logs_vuln";
      $("#logDir2").value = base + "\\logs_patched";
      toast("已填入实例日志路径");
    });
    $("#btnLogs").addEventListener("click", doLogs);

    $("#btnReport").addEventListener("click", doReport);
    $("#btnOpenDir").addEventListener("click", async () => {
      const p = $("#outDir").value.trim();
      try { await api("/api/open", { path: p }); } catch (e) { toast(e.message, "err"); }
    });

    $("#btnRepairDetect").addEventListener("click", doRepairDetect);
    $("#btnFixConfig").addEventListener("click", doFixConfig);
    $("#btnFixPatch").addEventListener("click", doFixPatch);
    $("#btnFixAll").addEventListener("click", doFixAll);

    $$("[data-copy]").forEach((b) => {
      b.addEventListener("click", () => {
        const el = document.getElementById(b.dataset.copy);
        copyText(el.textContent || "", b.dataset.copy === "reqText" ? "请求包" : "响应包");
      });
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
        if (state.page === "scan") doScan();
        if (state.page === "logs") doLogs();
      }
    });
  }

  async function boot() {
    bind();
    try {
      const info = await getInfo();
      state.info = info;
      $("#hostName").textContent = info.host || "本机";
      renderLab(info.lab);
      const outDir = (info.base || "") + "\\reports";
      $("#outDir").value = outDir;
    } catch (e) {
      toast("初始化失败：" + e.message, "err");
    }
    await restore();
    const params = new URLSearchParams(location.search);
    const initial = params.get("page") || (window.__PAGE__ !== "__PAGE__" ? window.__PAGE__ : "") || "scan";
    goto(PAGES[initial] ? initial : "scan");
    status("就绪");
    setInterval(refreshLab, 15000);
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
