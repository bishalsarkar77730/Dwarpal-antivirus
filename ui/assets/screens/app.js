"use strict";

const BOOT = window.__DWARPAL_BOOT || {};
const ROOT = document.documentElement;
ROOT.dataset.backdrop = BOOT.backdrop || "solid";
ROOT.dataset.theme = BOOT.dark === false ? "light" : "dark";

const pending = new Map();
let nextId = 1;
const S = { status: null, alerts: null, quarantine: null, dns: null, scan: null, dev: {}, page: "overview", filter: "all", lastKey: "" };

function call(cmd, args = {}) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    window.ipc.postMessage(JSON.stringify({ id, cmd, args }));
  });
}
function post(msg) { window.ipc.postMessage(JSON.stringify(msg)); }
function win(cmd) {
  if (cmd === "theme") return setTheme(ROOT.dataset.theme === "light" ? "dark" : "light");
  post({ cmd: "win." + cmd });
}

const systemLight = matchMedia("(prefers-color-scheme: light)");
S.theme = ["light", "dark"].includes(BOOT.theme) ? BOOT.theme : "system";
function setTheme(pref) {
  S.theme = pref;
  const light = pref === "light" || (pref === "system" && systemLight.matches);
  ROOT.classList.add("theming");
  ROOT.dataset.theme = light ? "light" : "dark";
  const b = document.getElementById("theme-btn");
  if (b) { b.innerHTML = icon(light ? "moon" : "sun").s; b.title = light ? "Switch to dark" : "Switch to light"; }
  post({ cmd: "win.theme", theme: pref, dark: !light });
  setTimeout(() => ROOT.classList.remove("theming"), 320);
  if (S.page === "protection") render();
}
systemLight.addEventListener("change", () => { if (S.theme === "system") setTheme("system"); });
function setMaximized(on) {
  ROOT.classList.toggle("maximized", on);
  const b = document.getElementById("max-btn");
  if (b) { b.innerHTML = icon(on ? "restore" : "max").s; b.title = on ? "Restore down" : "Maximize"; }
}

window.__dwarpalReceive = (msg) => {
  if (msg.type === "reply") {
    const p = pending.get(msg.id);
    if (!p) return;
    pending.delete(msg.id);
    msg.ok ? p.resolve(msg.data) : p.reject(new Error(String(msg.data)));
  } else if (msg.type === "status") {
    S.status = Object.assign({}, S.status || {}, msg);
    if (msg.fresh && S.alerts) S.alerts = msg.fresh.slice().reverse().concat(S.alerts);
    if (msg.fresh && msg.fresh.some(a => a.quarantine_id)) S.quarantine = null;
    paintChrome();
    refreshIfChanged();
  } else if (msg.type === "scan") {
    S.scan = Object.assign({}, S.scan || {}, msg);
    if (S.page === "scan") render();
    if (msg.phase === "done" && msg.found) toast(`Scan finished: ${msg.found} item${msg.found === 1 ? "" : "s"} found.`, true);
  } else if (msg.type === "route") {
    go(msg.route);
  } else if (msg.type === "win") {
    setMaximized(!!msg.maximized);
  }
};

class Raw { constructor(s) { this.s = s; } }
const raw = (s) => new Raw(s);
const esc = (v) => String(v ?? "").replace(/[&<>"'`]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" }[c]));
function html(strings, ...values) {
  let out = strings[0];
  values.forEach((v, i) => {
    if (v instanceof Raw) out += v.s;
    else if (Array.isArray(v)) out += v.map(x => (x instanceof Raw ? x.s : esc(x))).join("");
    else if (v === false || v === null || v === undefined) out += "";
    else out += esc(v);
    out += strings[i + 1];
  });
  return raw(out);
}
const icon = (name, cls = "ic") => raw(`<svg class="${cls}"><use href="#i-${name}"/></svg>`);
const $ = (sel, root = document) => root.querySelector(sel);

function shortPath(p, max = 70) {
  p = String(p || "");
  if (p.length <= max) return p;
  const keep = max - 3;
  return p.slice(0, Math.ceil(keep * 0.4)) + "..." + p.slice(p.length - Math.floor(keep * 0.6));
}
function baseName(p) { return String(p || "").split(/[\\/]/).filter(Boolean).pop() || p; }
function plural(n, word) { return `${n} ${word}${n === 1 ? "" : "s"}`; }
function bytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}
function when(t) {
  if (!t) return "";
  const d = new Date(String(t).replace(" ", "T"));
  if (isNaN(d)) return t;
  const s = (Date.now() - d) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  const hm = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const today = new Date(); const y = new Date(Date.now() - 864e5);
  if (d.toDateString() === today.toDateString()) return `Today ${hm}`;
  if (d.toDateString() === y.toDateString()) return `Yesterday ${hm}`;
  return d.toLocaleDateString([], { day: "numeric", month: "short" }) + " " + hm;
}

function toast(text, good = false, bad = false) {
  const el = document.createElement("div");
  el.className = "toast" + (bad ? " bad" : "");
  el.innerHTML = html`${icon(bad ? "alert" : good ? "check" : "shield")}<div>${text}</div>`.s;
  $("#toasts").appendChild(el);
  setTimeout(() => { el.classList.add("leave"); setTimeout(() => el.remove(), 220); }, bad ? 6500 : 3800);
}

function dialog({ title, body, confirm = "OK", danger = false, check = null, cancel = "Cancel" }) {
  return new Promise((resolve) => {
    const m = $("#modal");
    m.innerHTML = html`<div class="dialog" role="dialog" aria-modal="true">
      <h2>${title}</h2><p>${body}</p>
      ${check ? html`<label class="check"><input type="checkbox" id="dlg-check"><span><b>${check.label}</b><br><span class="faint small">${check.hint}</span></span></label>` : ""}
      <div class="actions">
        <button class="btn ghost" data-dlg="no">${cancel}</button>
        <button class="btn ${danger ? "danger" : "primary"}" data-dlg="yes">${confirm}</button>
      </div></div>`.s;
    m.hidden = false;
    const done = (ok) => { const c = $("#dlg-check"); m.hidden = true; m.innerHTML = ""; resolve(ok ? { ok: true, checked: !!(c && c.checked) } : null); };
    m.onclick = (e) => {
      const b = e.target.closest("[data-dlg]");
      if (b) done(b.dataset.dlg === "yes");
      else if (e.target === m) done(false);
    };
    setTimeout(() => $('[data-dlg="yes"]', m)?.focus(), 30);
  });
}

async function act(btn, fn, okText) {
  if (btn) btn.classList.add("busy");
  try {
    const r = await fn();
    if (okText) toast(typeof okText === "function" ? okText(r) : okText, true);
    return r;
  } catch (e) {
    toast(e.message || String(e), false, true);
  } finally {
    if (btn && btn.isConnected) btn.classList.remove("busy");
  }
}

const TITLES = { overview: "Overview", scan: "Scan", quarantine: "Quarantine", activity: "Activity", protection: "Protection", network: "Web & Network", developer: "Developer" };

function go(route) {
  route = route || "overview";
  const [page, arg] = route.split("/");
  S.page = TITLES[page] ? page : "overview";
  document.querySelectorAll("#nav a").forEach(a => a.classList.toggle("on", a.dataset.go === S.page));
  $("#title").textContent = TITLES[S.page];
  S.lastKey = "";
  S.enter = S.booted;
  render();
  load(S.page);
  if (S.page === "activity" && S.status && S.status.unseen) call("alerts.seen").then(() => { S.status.unseen = 0; paintChrome(); });
  if (S.page === "scan" && arg === "quick" && !(S.scan && ["walking", "scanning"].includes(S.scan.phase))) startScan(null, "quick");
}

async function load(page) {
  try {
    if (page === "overview" || page === "protection") { S.status = Object.assign({}, S.status, await call("status")); }
    if (page === "overview" || page === "activity") { S.alerts = await call("alerts.list"); }
    if (page === "quarantine") { S.quarantine = await call("quarantine.list"); }
    if (page === "network") { S.dns = await call("dns.overview"); }
    if (page === S.page) { S.lastKey = ""; render(); }
    paintChrome();
  } catch (e) { toast(e.message, false, true); }
}

function pageKey() {
  const st = S.status || {};
  switch (S.page) {
    case "overview": return JSON.stringify([st.running, st.unseen, st.threats, st.healed, st.quarantined, st.gaming, st.firewall, st.dns, st.web, st.autostart, st.watch, st.protected, st.projects, (S.alerts || []).length]);
    case "protection": return JSON.stringify([st.settings, st.watch, st.protected, st.trusted, st.autostart, st.running]);
    case "developer": return JSON.stringify([st.projects, st.settings, st.globalHooks]);
    case "network": return JSON.stringify([st.firewall, st.dns, st.web]);
    case "quarantine": return JSON.stringify([st.quarantined]);
    default: return null;
  }
}
function refreshIfChanged() {
  if (S.page === "quarantine" && S.status && S.quarantine && S.status.quarantined !== S.quarantine.length) { load("quarantine"); return; }
  const k = pageKey();
  if (k !== null && k !== S.lastKey) { S.lastKey = k; render(); }
}

function paintChrome() {
  const st = S.status;
  $("#version").textContent = "Version " + (BOOT.version || "");
  if (!st) return;
  $("#nav-q").textContent = st.quarantined ? st.quarantined : "";
  $("#nav-a").textContent = st.unseen ? st.unseen : "";
  const state = !st.running ? ["warn", "Protection is off", "Turn it on from Overview."]
    : st.unseen ? ["bad", "Needs your attention", plural(st.unseen, "new alert") + "."]
    : ["", "Protected", st.gaming ? "Game mode: heavy work waits for you." : "Watching quietly in the background."];
  $("#side-foot").innerHTML = html`<div class="mini"><div class="row"><span class="dot ${state[0]} ${st.running ? "live" : ""}"></span>${state[1]}</div><p>${state[2]}</p></div>`.s;
}

function render() {
  const fn = PAGES[S.page];
  const page = $("#page");
  page.classList.toggle("enter", !!S.enter);
  S.enter = false;
  page.innerHTML = fn ? fn().s : "";
  S.lastKey = pageKey() ?? "";
}

function kindIcon(a) {
  const k = a.kind || "";
  if (k === "threat" || /quarantined as/.test(a.detail || "")) return ["shield", "bad"];
  if (k === "healed" || /^healed/.test(a.detail || "")) return ["heal", "ok"];
  if (k === "heal-failed") return ["alert", "bad"];
  if (k === "dns" || k === "firewall" || k === "web") return ["globe", a.level === "critical" ? "bad" : "warn"];
  if (k === "dev") return ["code", a.level === "critical" ? "bad" : "warn"];
  if (k === "suspicious") return ["eye", "warn"];
  return ["pulse", a.level === "critical" ? "bad" : ""];
}
function kindTitle(a) {
  const k = a.kind || "";
  if (k === "threat") return a.quarantine_id ? "Threat blocked" : "Threat found";
  if (k === "healed" || /^healed/.test(a.detail || "")) return "File repaired";
  if (k === "heal-failed") return "Could not repair a file";
  if (k === "dns") return "DNS change blocked";
  if (k === "web") return /redirect|hosts/i.test(a.detail || "") ? "Website redirect blocked" : "Dangerous website blocked";
  if (k === "firewall") return a.level === "critical" ? "Firewall tampering stopped" : "Firewall notice";
  if (k === "dev") return a.level === "critical" ? "Malicious code in a project" : "Risky code in a project";
  if (k === "suspicious") return "Suspicious file";
  return a.level === "critical" ? "Security alert" : "Notice";
}
function alertRow(a) {
  const [ic, tone] = kindIcon(a);
  return html`<div class="item">
    <div class="badge-ic ${tone}">${icon(ic)}</div>
    <div class="body"><div class="title">${kindTitle(a)} <span class="faint" style="font-weight:400">· ${baseName(a.subject)}</span></div>
    <div class="sub" title="${a.subject}">${a.detail}</div></div>
    <span class="time">${when(a.time)}</span></div>`;
}

const PAGES = {
  overview() {
    const st = S.status;
    if (!st) return html``;
    const mood = !st.running ? "off" : st.unseen ? "bad" : "";
    const head = !st.running ? "Protection is off" : st.unseen ? `${plural(st.unseen, "thing")} need${st.unseen === 1 ? "s" : ""} a look` : "You're protected";
    const line = !st.running
      ? "Real-time scanning and self-healing are paused. Turn them back on and Dwarpal picks up where it left off."
      : st.unseen ? "Dwarpal already dealt with it. Review what happened and decide what to keep."
      : st.gaming ? "A game is running, so heavy work is waiting. New downloads are still checked." : "New files are checked the moment they land, and damaged files heal themselves.";
    const button = !st.running ? html`<button class="btn primary" data-act="start">${icon("play")}Turn on protection</button>`
      : st.unseen ? html`<button class="btn primary" data-go="activity">Review alerts</button>`
      : html`<button class="btn primary" data-go="scan/quick">${icon("radar")}Quick scan</button>`;
    const fw = st.firewall || {};
    const dns = st.dns || {};
    const web = st.web || {};
    const prot = st.protected || { roots: [], files: 0 };
    const shields = [
      ["radar", "Real-time scanning", st.running ? `Watching ${plural((st.watch || []).length + (st.browsers || []).length, "folder")}` : "Paused", st.running ? "ok" : "warn", "protection"],
      ["heal", "Self-healing", prot.files ? `${prot.files.toLocaleString()} files in ${plural(prot.roots.length, "folder")}` : "No folders yet", prot.files ? "ok" : "", "protection"],
      ["lock", "Web Shield", web.enabled ? `${(web.domains || 0).toLocaleString()} dangerous sites blocked` : "Off", web.enabled ? "ok" : "", "network"],
      ["flame", "Firewall", fw.enabled ? `Layer ${fw.layer} · ${fw.layerName}` : "Not managed", fw.enabled ? "ok" : "", "network"],
      ["globe", "DNS", dns.servers && dns.servers.length ? `${dns.label}${dns.locked ? " · locked" : ""}` : "Automatic", dns.locked ? "ok" : "", "network"],
      ["code", "Developer guard", (st.projects || []).length ? `${plural(st.projects.length, "project")}${st.globalHooks ? " · every clone" : ""}` : (st.globalHooks ? "Every git clone" : "Not set up"), (st.projects || []).length || st.globalHooks ? "ok" : "", "developer"],
      ["game", "Game mode", !st.settings?.gameMode ? "Off" : st.gaming ? "Active now" : "Ready", st.gaming ? "ok" : "", "protection"],
    ];
    const recent = (S.alerts || []).slice(0, 5);
    const facts = [[st.threats || 0, "threats stopped"], [st.healed || 0, "files repaired"], [st.quarantined || 0, "in quarantine"]];
    return html`
      <div class="glass status ${mood}">
        <div class="mark"><img src="logo.svg" alt=""><i></i></div>
        <div class="text"><h2>${head}</h2><p>${line}</p>
          <div class="facts">${facts.map(([n, label]) => html`<span><b>${n.toLocaleString()}</b> ${label}</span>`)}</div></div>
        <div class="actions">${button}</div>
      </div>
      <div class="grid2">
        <div><h3 class="group-title">Shields</h3>
          <div class="glass rows list">${shields.map(([ic, name, sub, tone, to]) => html`<div class="item link" data-go="${to}" tabindex="0">
            <div class="badge-ic ${tone}">${icon(ic)}</div>
            <div class="body"><div class="title">${name}</div><div class="sub">${sub}</div></div>${icon("chev")}</div>`)}</div></div>
        <div><div class="section-head" style="margin:24px 0 8px"><h3 class="group-title" style="margin:0">Recent activity</h3>${recent.length ? html`<button class="btn ghost sm" data-go="activity">View all</button>` : ""}</div>
          <div class="glass ${recent.length ? "rows list" : ""}">${recent.length ? recent.map(alertRow)
            : html`<div class="empty"><b>No alerts</b>Threats, repairs and blocked changes will show up here.</div>`}</div></div>
      </div>`;
  },

  scan() {
    const sc = S.scan;
    const live = sc && ["walking", "scanning"].includes(sc.phase);
    let panel = html``;
    if (sc) {
      const pct = sc.total ? Math.round((sc.done / sc.total) * 100) : 0;
      const head = sc.phase === "walking" ? "Finding files..." : sc.phase === "scanning" ? `Scanning · ${pct}%`
        : sc.phase === "cancelled" ? "Scan stopped" : sc.phase === "error" ? "Scan failed" : sc.found ? `Found ${plural(sc.found, "item")}` : "Nothing found. You're clean.";
      const results = sc.results || [];
      panel = html`<div class="glass card stack">
        <div class="section-head"><h2>${head}</h2>${live ? html`<button class="btn sm" data-act="scan-cancel">${icon("pause")}Stop</button>` : ""}</div>
        ${live ? html`<div class="progress ${sc.phase === "walking" ? "indeterminate" : ""}"><i style="width:${pct}%"></i></div>
          <div class="small faint num">${(sc.done || 0).toLocaleString()} of ${(sc.total || 0).toLocaleString()} files · ${sc.found || 0} found</div>
          <div class="path" title="${sc.current || ""}">${shortPath(sc.current || "", 90)}</div>` : ""}
        ${sc.phase === "error" ? html`<div class="callout warn">${icon("alert")}<div>${sc.error}</div></div>` : ""}
        ${!live && sc.phase !== "error" ? html`<div class="small faint num">${(sc.done || 0).toLocaleString()} files checked${sc.seconds ? ` in ${sc.seconds.toFixed(1)} s` : ""}.</div>` : ""}
        ${results.length ? html`<div class="list">${results.map(r => {
          const q = r.outcome && r.outcome.action === "quarantined";
          return html`<div class="item">
            <div class="badge-ic ${r.kind === "malicious" ? "bad" : "warn"}">${icon(r.kind === "malicious" ? "shield" : "eye")}</div>
            <div class="body"><div class="title">${r.kind === "malicious" ? r.threat : `Suspicious (score ${r.score})`}</div>
            <div class="sub" title="${r.path}">${shortPath(r.path, 80)}</div>
            ${r.reasons ? html`<div class="sub">${r.reasons.join(" · ")}</div>` : ""}</div>
            ${q ? html`<span class="pill ok">${icon("check")}Quarantined</span>`
              : html`<div class="actions"><button class="btn sm ghost" data-act="reveal" data-path="${r.path}">Show</button>
                <button class="btn sm danger" data-act="scan-q" data-path="${r.path}" data-threat="${r.threat || "Suspicious file"}">Quarantine</button></div>`}
          </div>`;
        })}</div>` : ""}
      </div>`;
    }
    return html`
      <div class="grid3" style="grid-template-columns:1fr 1fr">
        <div class="glass choice"><div class="badge-ic ok">${icon("bolt")}</div><h2>Quick scan</h2>
          <p class="muted small">Downloads, Desktop, browser download folders, Temp and the Startup folder: where most malware lands first. Usually under a minute.</p>
          <div class="actions"><button class="btn primary" data-act="scan-quick" ${live ? "disabled" : ""}>${icon("play")}Start quick scan</button></div></div>
        <div class="glass choice"><div class="badge-ic">${icon("folder")}</div><h2>Scan a folder</h2>
          <p class="muted small">Pick any folder or drive, such as a USB stick or a project you just downloaded. Cloud-only OneDrive files are skipped so nothing gets downloaded.</p>
          <div class="actions"><button class="btn" data-act="scan-custom" ${live ? "disabled" : ""}>${icon("folder")}Choose folder...</button></div></div>
      </div>
      ${panel}
      <div class="callout">${icon("shield")}<div>Scans run at low priority on half your CPU cores, so games and apps stay smooth. Anything clearly malicious is moved to quarantine automatically; suspicious files wait for your decision.</div></div>`;
  },

  quarantine() {
    const q = S.quarantine;
    if (!q) return html`<div class="glass card"><div class="progress indeterminate"><i></i></div></div>`;
    if (!q.length) return html`<div class="glass empty"><b>Quarantine is empty</b>Files Dwarpal isolates will appear here, where they can't run.</div>`;
    return html`
      <div class="callout">${icon("lock")}<div>Files here are scrambled and cannot run. They can't harm your PC while they sit here. Delete them, or restore one if you're sure it's safe.</div></div>
      <div class="glass card">
        <div class="section-head"><p class="eyebrow" style="margin:0">${plural(q.length, "item")}</p><button class="btn sm danger" data-act="q-delete-all">${icon("trash")}Delete all</button></div>
        <div class="list">${q.map(e => html`<div class="item">
          <div class="badge-ic bad">${icon("box")}</div>
          <div class="body"><div class="title">${e.threat}</div>
            <div class="sub" title="${e.original_path}">${shortPath(e.original_path, 84)}</div>
            <div class="sub num">${bytes(e.size)} · ${when(e.quarantined_at)}</div></div>
          <div class="actions">
            <button class="btn sm ghost" data-act="q-restore" data-id="${e.id}" data-name="${baseName(e.original_path)}">${icon("undo")}Restore</button>
            <button class="btn sm danger" data-act="q-delete" data-id="${e.id}">${icon("trash")}Delete</button>
          </div></div>`)}</div>
      </div>`;
  },

  activity() {
    const all = S.alerts;
    if (!all) return html`<div class="glass card"><div class="progress indeterminate"><i></i></div></div>`;
    const groups = { all: () => true, threats: a => ["threat", "suspicious"].includes(a.kind) || /quarantined/.test(a.detail), repairs: a => a.kind === "healed" || a.kind === "heal-failed" || /^healed/.test(a.detail), network: a => ["dns", "firewall", "web"].includes(a.kind), developer: a => a.kind === "dev" };
    const list = all.filter(groups[S.filter] || groups.all);
    return html`
      <div class="section-head"><div class="chips">${Object.keys(groups).map(k => html`<button class="chip ${S.filter === k ? "on" : ""}" data-filter="${k}">${k[0].toUpperCase() + k.slice(1)}</button>`)}</div>
        ${all.length ? html`<button class="btn sm ghost" data-act="alerts-clear">${icon("trash")}Clear history</button>` : ""}</div>
      <div class="glass card">${list.length ? html`<div class="list">${list.slice(0, 250).map(alertRow)}</div>`
        : html`<div class="empty"><b>Nothing here</b>No events in this category yet.</div>`}</div>`;
  },

  protection() {
    const st = S.status;
    if (!st) return html``;
    const s = st.settings || {};
    const prot = st.protected || { roots: [], files: 0 };
    const sw = (key, on) => html`<div class="switch ${on ? "on" : ""}" role="switch" tabindex="0" aria-checked="${on ? "true" : "false"}" data-setting="${key}"></div>`;
    const folderList = (kind, items, empty) => items.length
      ? html`<div class="list">${items.map(p => html`<div class="item"><div class="badge-ic">${icon("folder")}</div>
          <div class="body"><div class="title">${baseName(p)}</div><div class="sub" title="${p}">${shortPath(p, 80)}</div></div>
          <button class="btn sm ghost" data-act="folder-remove" data-kind="${kind}" data-path="${p}">Remove</button></div>`)}</div>`
      : html`<p class="faint small" style="padding:8px 0">${empty}</p>`;
    return html`
      <div class="glass card">
        <div class="setting"><div class="badge-ic ${st.running ? "ok" : "warn"}">${icon(st.running ? "shield" : "pause")}</div>
          <div class="body"><div class="title">Real-time protection</div><div class="sub">${st.running ? "Running in the background at low priority." : "Paused. New files are not being checked."}</div></div>
          <button class="btn ${st.running ? "" : "primary"}" data-act="${st.running ? "stop" : "start"}">${st.running ? "Pause" : "Turn on"}</button></div>
        <div class="setting"><div class="body"><div class="title">Start with Windows</div><div class="sub">Starts 30 seconds after you sign in, at background priority, so boot stays fast. Windows will ask for permission once.</div></div>${sw("autostart", st.autostart)}</div>
        <div class="setting"><div class="body"><div class="title">Quarantine threats automatically</div><div class="sub">Stops a running threat and moves the file to quarantine the moment it's found.</div></div>${sw("autoQuarantine", s.autoQuarantine)}</div>
        <div class="setting"><div class="body"><div class="title">Second opinion from Microsoft Defender</div><div class="sub">New programs, scripts and archives you download are also checked by the Defender engine built into Windows. Runs on this PC, nothing is uploaded.</div></div>${sw("defenderCheck", s.defenderCheck)}</div>
        <div class="setting"><div class="body"><div class="title">Game mode</div><div class="sub">When a full-screen game runs (VALORANT included), scheduled work waits and notifications hold until you're done.</div></div>${sw("gameMode", s.gameMode)}</div>
        <div class="setting"><div class="body"><div class="title">Low-impact mode</div><div class="sub">Runs Dwarpal at Windows background priority for CPU, disk and memory.</div></div>${sw("backgroundPriority", s.backgroundPriority)}</div>
      </div>
      <div class="grid2">
        <div class="glass card"><div class="section-head"><h2>Watched folders</h2><button class="btn sm" data-act="folder-add" data-kind="watch">${icon("plus")}Add</button></div>
          <p class="faint small">New and changed files here are scanned instantly.</p>
          ${folderList("watch", st.watch || [], "No folders yet.")}
          ${(st.browsers || []).length ? html`<p class="eyebrow" style="margin-top:12px">Browser downloads (found automatically)</p>
            <div class="list">${st.browsers.map(b => html`<div class="item"><div class="badge-ic ok">${icon("globe")}</div><div class="body"><div class="title">${b.browser}</div><div class="sub" title="${b.path}">${shortPath(b.path, 80)}</div></div></div>`)}</div>` : ""}
        </div>
        <div class="glass card"><div class="section-head"><h2>Self-healing folders</h2><button class="btn sm" data-act="folder-add" data-kind="protect">${icon("plus")}Add</button></div>
          <p class="faint small">If ransomware or anything else changes or deletes a file here, Dwarpal puts the original back.${prot.files ? ` ${prot.files.toLocaleString()} files are covered.` : ""}</p>
          ${folderList("protect", prot.roots || [], "Add Documents or Pictures to make them self-healing.")}
        </div>
      </div>
      <div class="glass card"><div class="setting"><div class="badge-ic">${icon(S.theme === "light" ? "sun" : S.theme === "dark" ? "moon" : "monitor")}</div>
        <div class="body"><div class="title">Appearance</div><div class="sub">Follow Windows, or pick light or dark. Saved on this PC only.</div></div>
        <div class="seg" role="radiogroup">${[["system", "monitor", "System"], ["light", "sun", "Light"], ["dark", "moon", "Dark"]].map(([k, ic, label]) => html`<button class="${S.theme === k ? "on" : ""}" role="radio" aria-checked="${S.theme === k ? "true" : "false"}" data-act="theme" data-theme="${k}">${icon(ic)}<span>${label}</span></button>`)}</div></div></div>
      ${(st.trusted || []).length ? html`<div class="glass card"><h2>Trusted files</h2><p class="faint small">Files you restored and marked as safe. Dwarpal won't flag these exact files again.</p>
        <div class="list">${st.trusted.map(h => html`<div class="item"><div class="badge-ic">${icon("check")}</div><div class="body"><div class="mono">${h.slice(0, 16)}...${h.slice(-8)}</div></div>
        <button class="btn sm ghost" data-act="untrust" data-sha="${h}">Stop trusting</button></div>`)}</div></div>` : ""}`;
  },

  network() {
    const st = S.status || {};
    const fw = st.firewall || {};
    const d = S.dns;
    const layers = [["Baseline", "Blocks risky inbound ports and download tools malware abuses."], ["Hardened", "Shields up: no unsolicited inbound connections at all."], ["Lockdown", "Only approved apps may go online. Opt-in."]];
    const ms = S.dnsTest || {};
    const managed = d && d.managed && d.managed.servers.length ? d.managed : null;
    const currentId = d && d.adapters[0] && d.adapters[0].provider;
    const web = st.web || {};
    return html`
      <div class="glass card">
        <div class="section-head"><div><h2>Web Shield</h2><p class="faint small" style="margin-top:2px">${web.enabled ? `On. ${(web.domains || 0).toLocaleString()} malware and phishing sites are blocked in every browser${web.updated ? `, list updated ${when(web.updated)}` : ""}.` : "Blocks known malware and phishing sites in every browser and app."}</p></div>
          <div class="actions">${web.enabled ? html`<button class="btn sm ghost" data-act="web-update">${icon("undo")}Update now</button>` : ""}
          <button class="btn ${web.enabled ? "" : "primary"}" data-act="web" data-on="${web.enabled ? "0" : "1"}">${icon("lock")}${web.enabled ? "Turn off" : "Turn on"}</button></div></div>
        <p class="faint small">Works without any extension or proxy. The blocklists are downloaded to this PC and checked here, so the sites you visit are never sent anywhere. Files you download from a blocked site are stopped too, and if malware tries to redirect your bank, Google or Microsoft to a fake site, Dwarpal undoes it${web.repairs ? html` <b>(${plural(web.repairs, "redirect")} undone so far)</b>` : ""}.</p>
      </div>
      <div class="glass card">
        <div class="section-head"><div><h2>Self-healing firewall</h2><p class="faint small" style="margin-top:2px">${fw.enabled ? `On. ${fw.tamperEvents ? `Repaired ${plural(fw.tamperEvents, "tampering attempt")} so far.` : "No tampering seen."}` : "Windows Firewall is running, but Dwarpal isn't guarding it yet."}</p></div>
          <button class="btn ${fw.enabled ? "" : "primary"}" data-act="firewall" data-on="${fw.enabled ? "0" : "1"}">${icon("flame")}${fw.enabled ? "Turn off" : "Turn on"}</button></div>
        <div class="layers">${layers.map(([name, sub], i) => html`<div class="layer ${fw.enabled && fw.layer === i ? "on" : ""} ${i > (fw.maxLayer ?? 1) ? "locked" : ""}"><b>${i} · ${name}</b><span class="small">${sub}</span></div>`)}</div>
        <p class="faint small" style="margin-top:12px">If anything switches the firewall off or deletes a rule, Dwarpal repairs it instantly and steps up one layer. Games like VALORANT keep working: Riot's apps are always allowed.</p>
      </div>
      <div class="glass card stack">
        <div class="section-head"><div><h2>DNS</h2><p class="faint small" style="margin-top:2px">${managed ? `Using ${managed.label}${managed.doh ? " with encryption" : ""}${managed.locked ? ", locked against changes" : ""}.` : d && d.adapters.length ? `Automatic (from your router): ${d.adapters[0].dns.join(", ")}` : "Automatic (from your router)."}</p></div>
          <div class="actions"><button class="btn sm ghost" data-act="dns-test">${icon("bolt")}Test speed</button>${managed ? html`<button class="btn sm" data-act="dns-reset">Back to automatic</button>` : ""}</div></div>
        ${d ? html`<div class="grid3">${d.providers.map(p => {
          const t = ms[p.id];
          const on = (managed && managed.servers[0] === p.v4[0]) || (!managed && currentId === p.id);
          return html`<div class="glass provider ${on ? "on" : ""}" data-act="dns-pick" data-id="${p.id}" data-name="${p.name}" tabindex="0">
            <div class="name">${p.name}<span class="ms ${t != null && t < 40 ? "fast" : ""}">${t === undefined ? "" : t === null ? "no reply" : t + " ms"}</span></div>
            <div class="small faint">${p.description}</div><div class="path">${p.v4.join("  ")}</div></div>`;
        })}</div>` : html`<div class="progress indeterminate"><i></i></div>`}
        <label class="check" style="margin-top:0"><input type="checkbox" id="doh" ${S.doh ? "checked" : ""}><span><b>Encrypt DNS (DNS over HTTPS)</b><br><span class="faint small">Stops your network or ISP from seeing or changing which sites you look up.</span></span></label>
        <p class="faint small">AdGuard blocks ads, trackers and phishing sites for every app and browser on this PC. Changing DNS asks Windows for permission once.</p>
      </div>`;
  },

  developer() {
    const st = S.status || {};
    const projects = st.projects || [];
    const s = st.settings || {};
    return html`
      <div class="glass card">
        <div class="setting"><div class="badge-ic ${st.globalHooks ? "ok" : ""}">${icon("code")}</div><div class="body"><div class="title">Scan every git clone and pull</div>
          <div class="sub">Works for git, GitHub Desktop and the gh tool. Each new clone, pull and checkout is checked for malicious code before you run it.</div></div>
          <div class="switch ${st.globalHooks ? "on" : ""}" role="switch" tabindex="0" data-setting="globalHooks"></div></div>
        <div class="setting"><div class="body"><div class="title">Check packages against the malware database</div>
          <div class="sub">Only package names and versions (like "lodash 4.17.21") are sent to Google's free OSV database to ask "is this known malware?" No code or files ever leave your PC.</div></div>
          <div class="switch ${s.osvLookup ? "on" : ""}" role="switch" tabindex="0" data-setting="osvLookup"></div></div>
      </div>
      <div class="glass card">
        <div class="section-head"><h2>Projects</h2><button class="btn sm" data-act="dev-add">${icon("plus")}Add project</button></div>
        <p class="faint small">Projects are watched live: new dependencies and changed files are checked as they appear, and git hooks are installed.</p>
        ${projects.length ? html`<div class="list">${projects.map(p => {
          const r = S.dev[p];
          return html`<div class="item"><div class="badge-ic ${r && !r.busy ? (r.critical ? "bad" : r.warnings ? "warn" : "ok") : ""}">${icon("folder")}</div>
            <div class="body"><div class="title">${baseName(p)}</div><div class="sub" title="${p}">${r && !r.busy ? `${r.files_scanned} files, ${r.deps_checked} packages: ${r.critical} critical, ${r.warnings} warnings` : shortPath(p, 80)}</div></div>
            <div class="actions"><button class="btn sm ${r && r.busy ? "busy" : ""}" data-act="dev-scan" data-path="${p}">${icon("radar")}Scan</button>
            <button class="btn sm ghost" data-act="dev-remove" data-path="${p}">Remove</button></div></div>`;
        })}</div>` : html`<p class="faint small" style="padding:8px 0">No projects yet.</p>`}
      </div>
      ${Object.entries(S.dev).filter(([, r]) => r && !r.busy && r.findings && r.findings.length).map(([p, r]) => html`<div class="glass card">
        <div class="section-head"><h2>${baseName(p)}: findings</h2><span class="pill ${r.critical ? "bad" : "warn"}">${r.critical} critical · ${r.warnings} warnings</span></div>
        <div class="list">${r.findings.slice(0, 60).map(f => html`<div class="item"><div class="badge-ic ${f.severity === "critical" ? "bad" : "warn"}">${icon(f.severity === "critical" ? "alert" : "eye")}</div>
          <div class="body"><div class="title" title="${f.subject}">${shortPath(f.subject, 80)}</div><div class="sub">${f.reasons.join(" · ")}</div></div><span class="pill">${f.score}</span></div>`)}</div></div>`)}`;
  },
};

async function startScan(btn, kind) {
  let args = { kind };
  if (kind === "custom") {
    const path = await call("pickFolder").catch(e => toast(e.message, false, true));
    if (!path) return;
    args.path = path;
  }
  S.scan = { phase: "walking" };
  if (S.page !== "scan") go("scan"); else render();
  await act(btn, () => call("scan.start", args));
}

async function toggleSetting(el) {
  const key = el.dataset.setting;
  const on = !el.classList.contains("on");
  el.classList.add("busy");
  try {
    if (key === "autostart") await call("autostart.set", { on });
    else if (key === "globalHooks") await call("dev.globalHooks", { on });
    else await call("settings.set", { key, value: on });
    el.classList.toggle("on", on);
    S.status = Object.assign({}, S.status, await call("status"));
    toast(on ? "Turned on." : "Turned off.", true);
    render();
  } catch (e) { toast(e.message, false, true); }
  finally { el.classList.remove("busy"); }
}

const ACTIONS = {
  start: (b) => act(b, () => call("protection.start"), "Protection is on.").then(() => load("overview")),
  stop: async (b) => {
    const ok = await dialog({ title: "Pause protection?", body: "New files won't be checked and damaged files won't heal until you turn it back on.", confirm: "Pause", danger: true });
    if (ok) await act(b, () => call("protection.stop"), "Protection paused.");
    load(S.page);
  },
  "scan-quick": (b) => startScan(b, "quick"),
  "scan-custom": (b) => startScan(b, "custom"),
  "scan-cancel": (b) => act(b, () => call("scan.cancel")),
  "scan-q": (b) => act(b, () => call("scan.quarantine", { path: b.dataset.path, threat: b.dataset.threat }), (r) => r.action === "quarantined" ? "Moved to quarantine." : "Could not quarantine: " + r.error).then(r => {
    if (r && r.action === "quarantined" && S.scan && S.scan.results) { const x = S.scan.results.find(x => x.path === b.dataset.path); if (x) x.outcome = r; render(); }
  }),
  reveal: (b) => call("reveal", { path: b.dataset.path }),
  "q-delete": async (b) => {
    const ok = await dialog({ title: "Delete permanently?", body: "The quarantined copy is erased. This can't be undone.", confirm: "Delete", danger: true });
    if (ok) { await act(b, () => call("quarantine.delete", { id: b.dataset.id }), "Deleted."); load("quarantine"); }
  },
  "q-delete-all": async (b) => {
    const ok = await dialog({ title: "Empty quarantine?", body: "Every quarantined file is erased permanently.", confirm: "Delete all", danger: true });
    if (ok) { await act(b, () => call("quarantine.deleteAll"), (n) => `Deleted ${plural(n, "file")}.`); load("quarantine"); }
  },
  "q-restore": async (b) => {
    const r = await dialog({ title: `Restore ${b.dataset.name}?`, body: "Only do this if you're sure the file is safe, for example a tool you wrote yourself or something your antivirus vendor confirmed as a false alarm.", confirm: "Restore", check: { label: "Trust this file", hint: "Without this, Dwarpal will quarantine it again as soon as it's back." } });
    if (r) { await act(b, () => call("quarantine.restore", { id: b.dataset.id, trust: r.checked }), (x) => `Restored to ${shortPath(x.path, 50)}`); load("quarantine"); }
  },
  "alerts-clear": async (b) => {
    const ok = await dialog({ title: "Clear activity history?", body: "This only clears the list. Quarantined files are not touched.", confirm: "Clear" });
    if (ok) { await act(b, () => call("alerts.clear"), "History cleared."); load("activity"); }
  },
  "folder-add": (b) => act(b, () => call("folders.add", { kind: b.dataset.kind }), (r) => r ? (r.files !== undefined ? `Protected ${r.files.toLocaleString()} files.` : "Folder added.") : null).then(() => load("protection")),
  "folder-remove": (b) => act(b, () => call("folders.remove", { kind: b.dataset.kind, path: b.dataset.path }), "Removed.").then(() => load("protection")),
  untrust: (b) => act(b, () => call("trusted.remove", { sha: b.dataset.sha }), "No longer trusted.").then(() => load("protection")),
  firewall: async (b) => {
    const on = b.dataset.on === "1";
    if (!on) { const ok = await dialog({ title: "Turn off the Dwarpal firewall?", body: "Dwarpal removes its rules and puts Windows Firewall back to its defaults. Windows Firewall itself stays on.", confirm: "Turn off", danger: true }); if (!ok) return; }
    await act(b, () => call("firewall.set", { on }), on ? "Firewall protection is on." : "Firewall protection is off.");
    S.status = Object.assign({}, S.status, await call("status")); render();
  },
  theme: (b) => setTheme(b.dataset.theme),
  web: async (b) => {
    const on = b.dataset.on === "1";
    if (!on) { const ok = await dialog({ title: "Turn off Web Shield?", body: "Known malware and phishing sites will open normally again.", confirm: "Turn off", danger: true }); if (!ok) return; }
    await act(b, () => call("web.set", { on }), on ? "Web Shield is on." : "Web Shield is off.");
    S.status = Object.assign({}, S.status, await call("status")); render();
  },
  "web-update": async (b) => {
    await act(b, () => call("web.update"), "Blocklist updated.");
    S.status = Object.assign({}, S.status, await call("status")); render();
  },
  "dns-pick": async (b) => {
    const doh = !!$("#doh")?.checked;
    const ok = await dialog({ title: `Switch to ${b.dataset.name}?`, body: "Your Wi-Fi and Ethernet adapters will use it right away, and Dwarpal will undo any program that tries to change it.", confirm: "Switch DNS" });
    if (!ok) return;
    await act(b, () => call("dns.set", { target: b.dataset.id, doh }), `DNS switched to ${b.dataset.name}.`);
    S.dns = await call("dns.overview"); S.status = Object.assign({}, S.status, await call("status")); render();
  },
  "dns-reset": async (b) => {
    await act(b, () => call("dns.reset"), "DNS is back to automatic.");
    S.dns = await call("dns.overview"); S.status = Object.assign({}, S.status, await call("status")); render();
  },
  "dns-test": async (b) => { const r = await act(b, () => call("dns.test")); if (r) { S.dnsTest = r; render(); } },
  "dev-add": (b) => act(b, () => call("dev.add"), (r) => r ? "Project added and git hooks installed." : null).then(() => load("developer")),
  "dev-remove": (b) => act(b, () => call("dev.remove", { path: b.dataset.path }), "Project removed.").then(() => { delete S.dev[b.dataset.path]; load("developer"); }),
  "dev-scan": async (b) => {
    const p = b.dataset.path;
    S.dev[p] = { busy: true }; render();
    try { S.dev[p] = await call("dev.scan", { path: p }); toast(S.dev[p].critical ? `${baseName(p)}: ${plural(S.dev[p].critical, "critical finding")}.` : `${baseName(p)} looks clean.`, !S.dev[p].critical, !!S.dev[p].critical); }
    catch (e) { delete S.dev[p]; toast(e.message, false, true); }
    render();
  },
};

document.addEventListener("click", (e) => {
  const w = e.target.closest("[data-win]");
  if (w) return win(w.dataset.win);
  const nav = e.target.closest("[data-go]");
  if (nav) return go(nav.dataset.go);
  const f = e.target.closest("[data-filter]");
  if (f) { S.filter = f.dataset.filter; return render(); }
  const sw = e.target.closest("[data-setting]");
  if (sw) return toggleSetting(sw);
  const a = e.target.closest("[data-act]");
  if (a && ACTIONS[a.dataset.act]) ACTIONS[a.dataset.act](a);
});
document.addEventListener("change", (e) => { if (e.target.id === "doh") S.doh = e.target.checked; });
document.addEventListener("keydown", (e) => {
  if ((e.key === "Enter" || e.key === " ") && e.target.matches("[data-setting],[data-act].provider")) { e.preventDefault(); e.target.click(); }
  if (e.key === "Escape" && !$("#modal").hidden) $('[data-dlg="no"]')?.click();
});
document.addEventListener("mousedown", (e) => {
  if (e.button !== 0) return;
  const grip = e.target.closest("[data-edge]");
  if (grip) { e.preventDefault(); post({ cmd: "win.resize", edge: grip.dataset.edge }); return; }
  if (!e.target.closest("[data-drag]") || e.target.closest("button")) return;
  if (e.detail === 2) win("maximize"); else if (e.detail === 1) win("drag");
});
document.addEventListener("contextmenu", (e) => e.preventDefault());
document.addEventListener("visibilitychange", () => document.body.classList.toggle("hidden", document.hidden));

setTheme(S.theme);
const first = Promise.allSettled([
  call("status").then(v => { S.status = v; }),
  call("alerts.list").then(v => { S.alerts = v; }),
  call("quarantine.list").then(v => { S.quarantine = v; }),
]);
Promise.race([first, new Promise(r => setTimeout(r, 1500))]).then(() => {
  paintChrome();
  go(BOOT.route || "overview");
  S.booted = true;
  let shown = false;
  const ready = () => { if (!shown) { shown = true; post({ cmd: "win.ready" }); } };
  requestAnimationFrame(() => requestAnimationFrame(ready));
  setTimeout(ready, 150);
});
