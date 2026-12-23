"use strict";

const BOOT = window.__DWARPAL_BOOT || {};
document.documentElement.dataset.backdrop = BOOT.backdrop || "solid";
document.documentElement.dataset.theme = BOOT.theme || (BOOT.dark === false ? "light" : "dark");

const $ = (sel, root = document) => root.querySelector(sel);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const icon = (id) => `<svg class="ic"><use href="#i-${id}"/></svg>`;
const send = (msg) => window.ipc.postMessage(JSON.stringify(msg));
const INSTALL = BOOT.mode !== "uninstall";
const UPDATE = BOOT.mode === "update";

const S = {
  opts: Object.assign({ desktop: false }, BOOT.defaults || {}),
  touched: new Set(),
  docs: null,
  steps: [],
  states: {},
  busy: false,
  purge: BOOT.purge !== false,
  dnsReset: false,
  db: BOOT.db && BOOT.db.ok ? BOOT.db : null,
  dbIssue: BOOT.db && !BOOT.db.ok ? BOOT.db : null,
  deleteDb: BOOT.deleteDb !== false,
};

const SHIELDS = [
  { key: "autostart", icon: "power", title: "Start with Windows",
    sub: "Protection runs as a Windows service from startup that malware can't simply switch off. The icon appears in the notification area after you sign in." },
  { key: "web", icon: "globe", title: "Web Shield",
    sub: "Blocks known malware and phishing sites in every browser. Downloads public blocklists and sends nothing back." },
  { key: "firewall", icon: "wall", title: "Firewall",
    sub: "Closes commonly attacked ports and puts the rules back if another program removes them." },
  { key: "gitHooks", icon: "code", title: "Check git clones and pulls",
    sub: "Scans code you clone or pull before any of it runs. Useful if you write software." },
  { key: "documents", icon: "doc", title: "Back up Documents",
    sub: "Keeps a copy of your Documents folder and restores files that ransomware changes or deletes." },
  { key: "adguard", icon: "filter", title: "Use AdGuard DNS",
    sub: "Blocks ads, trackers and phishing domains for every app on this PC." },
];

const STEP_FOR = { autostart: "autostart", web: "web", firewall: "firewall", gitHooks: "hooks", documents: "documents", adguard: "dns" };

function view(content, band) {
  $("#view").innerHTML = `<section class="screen"><div class="content">${content}</div>${band ? `<footer class="band">${band}</footer>` : ""}</section>`;
}

function intro(title, line, state) {
  const badge = state ? `<span class="glyph ${state}">${icon(state === "ok" ? "check" : "alert")}</span>` : `<img src="logo.svg" alt="">`;
  return `<div class="intro" data-drag>${badge}<div><h1>${esc(title)}</h1>${line ? `<p>${esc(line)}</p>` : ""}</div></div>`;
}

function shieldState(s) {
  if (s.key === "gitHooks" && !BOOT.git) return { disabled: true, sub: "Git isn't installed on this PC. You can turn this on later from the Developer page in Dwarpal." };
  if (s.key === "documents" && !S.docs) return { busy: true, sub: "Checking how big your Documents folder is\u2026" };
  if (s.key === "documents") return { sub: S.docs.note };
  return { sub: s.sub };
}

function shieldRow(s) {
  const st = shieldState(s);
  const on = !!S.opts[s.key] && !st.disabled;
  const cls = ["switch", on ? "on" : "", st.busy ? "busy" : ""].join(" ").trim();
  return `<div class="setting shield${st.disabled ? " disabled" : ""}" data-row="${s.key}">
    <span class="badge-ic">${icon(s.icon)}</span>
    <div class="body"><div class="title" id="t-${s.key}">${esc(s.title)}</div><div class="sub">${esc(st.sub)}</div></div>
    <div class="${cls}" role="switch" tabindex="${st.disabled ? -1 : 0}" aria-checked="${on}" aria-disabled="${!!st.disabled}" aria-labelledby="t-${s.key}" data-opt="${s.key}"></div>
  </div>`;
}

function refreshRow(key) {
  const s = SHIELDS.find((x) => x.key === key);
  const row = $(`[data-row="${key}"]`);
  if (!s || !row) return;
  const focused = document.activeElement && document.activeElement.dataset.opt === key;
  row.outerHTML = shieldRow(s);
  if (focused) $(`[data-opt="${key}"]`)?.focus();
}

function dbRow() {
  const d = S.db;
  const where = d ? esc(d.dir) : "Choose a folder for the detection database";
  const facts = d && d.freeText ? `${esc(d.freeText)} free on ${esc(d.drive)} \u00b7 about ${esc(d.neededText)} needed` : "";
  const issue = S.dbIssue
    ? `<div class="db-issue" role="alert">${icon("alert")}<span>${esc(S.dbIssue.error)}</span>${S.dbIssue.suggestion ? `<button class="link" data-act="useDb" data-dir="${esc(S.dbIssue.suggestion)}">Use ${esc(S.dbIssue.suggestion)}</button>` : ""}</div>`
    : "";
  return `<div class="setting dbrow" id="dbrow">
    <span class="badge-ic">${icon("drive")}</span>
    <div class="body"><div class="title">Detection database</div><div class="sub path" title="${where}">${where}</div>${facts ? `<div class="sub">${facts}</div>` : ""}${issue}</div>
    <button class="btn" data-act="pickDb">Change\u2026</button>
  </div>`;
}

function refreshDb() {
  const row = $("#dbrow");
  if (row) row.outerHTML = dbRow();
  const go = $('[data-act="install"]');
  if (go) go.disabled = !S.db;
}

function welcome() {
  if (!BOOT.payload) {
    view(
      `${intro("This setup file is incomplete", "It was built without the Dwarpal program files, so there is nothing to install.", "warn")}
      <div class="callout warn">${icon("alert")}<div>Build the installer with <span class="mono">scripts\\package.ps1</span>, then run the file it creates in the <span class="mono">dist</span> folder.</div></div>`,
      `<div class="actions"><button class="btn" data-act="exit">Close</button></div>`
    );
    return;
  }
  const action = BOOT.upgrade ? "Update" : "Install";
  view(
    `${intro(BOOT.upgrade ? "Update Dwarpal" : "Install Dwarpal", BOOT.upgrade ? `Dwarpal is already installed. This replaces it with version ${BOOT.version || ""} and keeps your settings.` : "Dwarpal is an antivirus for Windows. It scans new files, blocks harmful websites and repairs itself if malware tampers with it.")}
    <div class="section-label"><p class="eyebrow">Protection</p><span class="faint small">You can change these later in Dwarpal.</span></div>
    <div class="cards">${SHIELDS.map(shieldRow).join("")}</div>
    <div class="section-label"><p class="eyebrow">Storage</p><span class="faint small">Downloaded threat lists. Pick a drive with room to spare.</span></div>
    <div class="cards">${dbRow()}</div>
    <label class="tick"><input type="checkbox" id="desktop"${S.opts.desktop ? " checked" : ""}><span>Add a shortcut to the desktop</span></label>
    <p class="privacy">${icon("lock")}<span>Everything stays on this PC. Dwarpal has no account, no telemetry and collects no data.</span></p>`,
    `<div class="where"><span class="faint small">Install location</span><span class="path">${esc(BOOT.programDir)}</span></div>
    <div class="actions"><button class="btn" data-act="exit">Cancel</button><button class="btn primary" data-act="install"${S.db ? "" : " disabled"}>${action}</button></div>`
  );
}

function confirmRemove() {
  const dns = BOOT.dnsManaged
    ? `<label class="check"><input type="checkbox" id="dnsReset"${S.dnsReset ? " checked" : ""}><span><b>Set DNS back to automatic</b><span class="faint small">Dwarpal set this PC to use ${esc(BOOT.dnsLabel || "a custom")} DNS. Leave this unchecked to keep using it.</span></span></label>`
    : "";
  view(
    `${intro("Remove Dwarpal", "This stops protection and undoes the changes Dwarpal made to Windows: firewall rules, Web Shield, startup entries and git hooks.")}
    <div class="cards">
      <label class="check"><input type="checkbox" id="purge"${S.purge ? " checked" : ""}><span><b>Also delete settings, activity history and quarantined files</b><span class="faint small">Quarantined files are deleted permanently. Leave this unchecked if you plan to reinstall.</span></span></label>
      ${dns}
      ${BOOT.dbDir ? `<label class="check"><input type="checkbox" id="deleteDb"${S.deleteDb ? " checked" : ""}><span><b>Also delete the detection database</b><span class="faint small path">${esc(BOOT.dbDir)} \u2014 downloaded threat lists only, nothing personal.</span></span></label>` : ""}
    </div>`,
    `<div class="where"><span class="faint small">Installed in</span><span class="path">${esc(BOOT.programDir)}</span></div>
    <div class="actions"><button class="btn" data-act="exit">Cancel</button><button class="btn primary" data-act="uninstall">Remove</button></div>`
  );
}

function updating() {
  S.busy = true;
  document.body.classList.add("busy", "compact");
  view(
    `<div id="head">${intro("Updating Dwarpal", `Installing version ${BOOT.version || ""}. Your settings stay as they are.`)}</div>
    <div class="install-meter"><div class="progress"><i id="bar"></i></div><span class="num faint small" id="pct">0%</span></div>
    <p class="faint small" id="now">Getting ready\u2026</p>
    <ol class="steps" id="steps" hidden></ol>
    <div id="after"></div>`,
    ""
  );
  if (!BOOT.payload) updated({ ok: false, error: "This update file was built without the Dwarpal program files. Download the update again." });
}

function updated(msg) {
  S.busy = false;
  document.body.classList.remove("busy");
  if (msg.ok) {
    $("#head").innerHTML = intro("Dwarpal is up to date", `Version ${BOOT.version || ""} is installed and protection is running.`, "ok");
    $("#now").textContent = "This window closes in a moment.";
    setTimeout(() => send({ cmd: "exit" }), 2500);
    return;
  }
  $("#head").innerHTML = intro("The update didn't finish", "Your previous settings were kept.", "bad");
  $("#now").textContent = "";
  $("#after").innerHTML = `<div class="callout warn">${icon("alert")}<div>${esc(msg.error || "Something went wrong.")}</div></div><div class="actions"><button class="btn primary" data-act="exit">Close</button></div>`;
}

function working() {
  S.busy = true;
  document.body.classList.add("busy");
  const title = INSTALL ? (BOOT.upgrade ? "Updating Dwarpal" : "Installing Dwarpal") : "Removing Dwarpal";
  const line = INSTALL ? "This usually takes less than a minute." : "Undoing the changes Dwarpal made to Windows.";
  view(
    `<div id="head">${intro(title, line)}</div>
    <div class="install-meter"><div class="progress"><i id="bar"></i></div><span class="num faint small" id="pct">0%</span></div>
    <ol class="glass steps" id="steps"></ol>
    <div id="after"></div>`,
    `<span class="faint small" id="note">Please keep this window open.</span><div class="actions" id="band-actions"></div>`
  );
}

const MARK = { ok: "check", warn: "alert", fail: "alert", skip: "dash" };

function stepItem(s) {
  const st = S.states[s.id] || { state: "wait", detail: "" };
  const mark = st.state === "run" ? `<span class="ring"></span>` : MARK[st.state] ? icon(MARK[st.state]) : `<span class="hollow"></span>`;
  const detail = (st.state === "warn" || st.state === "fail") && st.detail ? `<div class="detail">${esc(st.detail)}</div>` : "";
  return `<li class="step ${st.state}"><span class="mark">${mark}</span><div class="body"><div>${esc(s.label)}</div>${detail}</div></li>`;
}

function paintSteps() {
  const list = $("#steps");
  if (!list) return;
  list.innerHTML = S.steps.map(stepItem).join("");
  const total = S.steps.length || 1;
  let done = 0;
  for (const s of S.steps) {
    const st = (S.states[s.id] || {}).state;
    if (st === "run") done += 0.35;
    else if (st) done += 1;
  }
  const pct = Math.min(100, Math.round((done / total) * 100));
  $("#bar").style.width = pct + "%";
  $("#pct").textContent = pct + "%";
  const now = $("#now");
  const run = S.steps.find((s) => (S.states[s.id] || {}).state === "run");
  if (now && run) now.textContent = run.label + "\u2026";
  list.querySelector(".step.run")?.scrollIntoView({ block: "nearest" });
}

function summaryRows(results) {
  const byId = Object.fromEntries(results.map((r) => [r.id, r]));
  return SHIELDS.map((s) => {
    const r = byId[STEP_FOR[s.key]];
    let pill = `<span class="pill">Off</span>`;
    let sub = "";
    if (s.key === "autostart" && !S.opts.autostart) sub = "Open Dwarpal from the Start menu when you need it.";
    else if (r && r.state === "ok") { pill = `<span class="pill ok">On</span>`; sub = r.detail; }
    else if (r && (r.state === "warn" || r.state === "fail")) { pill = `<span class="pill warn">Not turned on</span>`; sub = r.detail; }
    return `<div class="setting sum"><span class="badge-ic">${icon(s.icon)}</span><div class="body"><div>${esc(s.title)}</div>${sub ? `<div class="sub" title="${esc(sub)}">${esc(sub)}</div>` : ""}</div>${pill}</div>`;
  }).join("");
}

function finished(msg) {
  if (UPDATE) return updated(msg);
  S.busy = false;
  document.body.classList.remove("busy");
  const results = msg.results || [];
  const warnings = results.filter((r) => r.state === "warn");
  if (!msg.ok) {
    $("#head").innerHTML = intro(INSTALL ? "Setup didn't finish" : "Removal didn't finish", "The step that failed is marked below. Nothing after it was changed.", "bad");
    $("#after").innerHTML = `<div class="callout warn">${icon("alert")}<div>${esc(msg.error || "Something went wrong.")}</div></div>`;
    $("#note").textContent = "Running setup again often fixes this.";
    $("#band-actions").innerHTML = `<button class="btn primary" data-act="exit">Close</button>`;
    return;
  }
  if (INSTALL) {
    view(
      `${intro(warnings.length ? "Dwarpal is installed, but some options didn't turn on" : "Dwarpal is installed", warnings.length ? "You can turn them on later in Dwarpal. Details are below." : "Protection is running. Dwarpal lives in the notification area next to the clock.", warnings.length ? "warn" : "ok")}
      <div class="cards">${summaryRows(results)}</div>
      <div class="callout">${icon("info")}<div>Keep Microsoft Defender turned on too \u2014 Dwarpal is designed to work alongside it.</div></div>`,
      `<div class="actions"><button class="btn" data-act="exit">Close</button><button class="btn primary" data-act="open">Open Dwarpal</button></div>`
    );
  } else {
    const leftovers = warnings.map((w) => `<li><span>${esc(w.label)}</span><span class="faint small">${esc(w.detail)}</span></li>`).join("");
    view(
      `${intro(warnings.length ? "Dwarpal was removed, but some steps need attention" : "Dwarpal was removed", warnings.length ? "Everything else was undone." : "All the changes Dwarpal made to Windows were undone.", warnings.length ? "warn" : "ok")}
      ${leftovers ? `<ul class="glass leftovers">${leftovers}</ul>` : ""}`,
      `<span class="faint small">The program folder is deleted a few seconds after you close this window.</span><div class="actions"><button class="btn primary" data-act="exit">Close</button></div>`
    );
  }
}

window.__dwarpalReceive = (msg) => {
  if (!msg || !msg.type) return;
  if (msg.type === "db") {
    if (msg.ok) { S.db = msg; S.dbIssue = null; }
    else S.dbIssue = msg;
    refreshDb();
  } else if (msg.type === "docs") {
    S.docs = msg;
    if (!S.touched.has("documents")) S.opts.documents = !!msg.on;
    refreshRow("documents");
  } else if (msg.type === "plan") {
    S.steps = msg.steps || [];
    paintSteps();
  } else if (msg.type === "step") {
    S.states[msg.id] = { state: msg.state, detail: msg.detail };
    paintSteps();
  } else if (msg.type === "done") {
    finished(msg);
  }
};

const ACTIONS = {
  install() {
    const opts = Object.assign({}, S.opts);
    if (!BOOT.git) opts.gitHooks = false;
    S.opts = opts;
    working();
    send({ cmd: "install", options: opts, dbDir: S.db ? S.db.dir : null });
  },
  uninstall() {
    working();
    send({ cmd: "uninstall", options: { purge: S.purge, dnsReset: S.dnsReset, deleteDb: !!BOOT.dbDir && S.deleteDb } });
  },
  pickDb(a) {
    a.disabled = false;
    send({ cmd: "pickDb", current: S.db ? S.db.dir : (S.dbIssue ? S.dbIssue.dir : null) });
  },
  useDb(a) {
    send({ cmd: "useDb", dir: a.dataset.dir });
  },
  open() { send({ cmd: "open" }); },
  exit() { send({ cmd: "exit" }); },
};

function toggle(sw) {
  if (sw.getAttribute("aria-disabled") === "true" || sw.classList.contains("busy")) return;
  const key = sw.dataset.opt;
  S.opts[key] = !S.opts[key];
  S.touched.add(key);
  sw.classList.toggle("on", S.opts[key]);
  sw.setAttribute("aria-checked", String(S.opts[key]));
}

function start() {
  $("#caption").textContent = UPDATE ? "Updating Dwarpal" : INSTALL ? "Dwarpal Setup" : "Remove Dwarpal";
  if (UPDATE) updating();
  else if (INSTALL) welcome();
  else confirmRemove();

  document.addEventListener("click", (e) => {
    const w = e.target.closest("[data-win]");
    if (w) {
      if (w.dataset.win === "close" && S.busy) return;
      return send({ cmd: "win." + w.dataset.win });
    }
    const sw = e.target.closest("[data-opt]");
    if (sw) return toggle(sw);
    const row = e.target.closest(".shield");
    if (row) {
      const inner = row.querySelector("[data-opt]");
      if (inner) return toggle(inner);
    }
    const a = e.target.closest("[data-act]");
    if (a && ACTIONS[a.dataset.act] && !a.disabled) {
      a.disabled = true;
      ACTIONS[a.dataset.act](a);
    }
  });

  document.addEventListener("change", (e) => {
    if (e.target.id === "desktop") S.opts.desktop = e.target.checked;
    if (e.target.id === "purge") S.purge = e.target.checked;
    if (e.target.id === "dnsReset") S.dnsReset = e.target.checked;
    if (e.target.id === "deleteDb") S.deleteDb = e.target.checked;
  });

  document.addEventListener("keydown", (e) => {
    if ((e.key === "Enter" || e.key === " ") && e.target.matches("[data-opt]")) {
      e.preventDefault();
      toggle(e.target);
    }
  });

  document.addEventListener("mousedown", (e) => {
    if (e.button === 0 && e.target.closest("[data-drag]") && !e.target.closest("button,input,label")) send({ cmd: "win.drag" });
  });
  document.addEventListener("contextmenu", (e) => e.preventDefault());

  send({ cmd: "ready" });
  let shown = false;
  const reveal = () => { if (!shown) { shown = true; send({ cmd: "win.ready" }); } };
  requestAnimationFrame(() => requestAnimationFrame(reveal));
  setTimeout(reveal, 600);
}

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
else start();
