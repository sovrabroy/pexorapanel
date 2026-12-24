"use strict";
const $ = (s, el=document) => el.querySelector(s);
let csrf = "", me = null, screen = "dashboard", mode = "user";
let lang = localStorage.getItem("pexora-lang") || "en";
let easy = localStorage.getItem("pexora-easy") !== "0";
let fileSite = "", filePath = "";

const BN = {Dashboard:"ড্যাশবোর্ড",Websites:"ওয়েবসাইট", "File Manager":"ফাইল ম্যানেজার",
  Databases:"ডাটাবেস", Email:"ইমেইল", "SSL / Security":"SSL / নিরাপত্তা", Backups:"ব্যাকআপ",
  "Cron Jobs":"ক্রন জব", Terminal:"টার্মিনাল", "Admin / WHM":"অ্যাডমিন / WHM",
  "One-Click Install":"ওয়ান-ক্লিক ইনস্টল", Files:"ফাইল", Domains:"ডোমেইন",
  Security:"নিরাপত্তা", Software:"সফটওয়্যার", Statistics:"পরিসংখ্যান",
  "General Information":"সাধারণ তথ্য", Users:"ব্যবহারকারী", "My Account":"আমার অ্যাকাউন্ট",
  "DNS Zone Editor":"DNS জোন এডিটর", Migration:"মাইগ্রেশন", "Malware Scanner":"ম্যালওয়্যার স্ক্যানার",
  "FTP Accounts":"FTP অ্যাকাউন্ট", "Audit Log":"অডিট লগ", Apps:"অ্যাপস"};
const t = s => (lang === "bn" && BN[s]) ? BN[s] : s;

function toast(msg) {
  const el = $("#toast"); el.textContent = msg; el.classList.remove("hidden");
  clearTimeout(el._timer); el._timer = setTimeout(() => el.classList.add("hidden"), 4200);
}
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c =>
    ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B","KB","MB","GB","TB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(i ? 1 : 0) + " " + u[i];
}
function fmtUptime(s) {
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  return (d ? d + "d " : "") + h + "h " + m + "m";
}

async function api(path, opts = {}) {
  opts.headers = Object.assign({}, opts.headers || {});
  if (opts.body && typeof opts.body === "object" && !(opts.body instanceof FormData)) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }
  if (opts.method && opts.method !== "GET") opts.headers["X-CSRF-Token"] = csrf;
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) { const e = new Error(data.error || ("HTTP " + res.status)); e.data = data; throw e; }
  return data;
}

// ---------- Navigation ----------
const NAV = [
  ["MAIN", [["dashboard","🏠","Dashboard"],["websites","🌐","Websites"],["files","📁","File Manager"]]],
  ["DATABASES", [["databases","🗄️","Databases"]]],
  ["EMAIL", [["email","✉️","Email"]]],
  ["DOMAINS", [["dns","🧭","DNS Zone Editor"],["ftp","📂","FTP Accounts"]]],
  ["SECURITY", [["ssl","🔒","SSL / Security"],["scanner","🦠","Malware Scanner"]]],
  ["SOFTWARE", [["apps","🚀","Apps"]]],
  ["ADVANCED", [["backups","💾","Backups"],["cron","⏰","Cron Jobs"],["migration","🚚","Migration"],["audit","📜","Audit Log"],["terminal","⌨️","Terminal"]]],
  ["ACCOUNT", [["users","👥","Users"],["account","👤","My Account"]]],
  ["ADMIN", [["admin","🛡️","Admin / WHM"],["packages","📦","Packages"],["install","⚡","One-Click Install"]]],
];
const ADMIN_ONLY = new Set(["users", "admin", "install", "terminal", "packages"]);
function isAdmin() { return me && me.role === "admin"; }
const ADMIN_NAV = [
  ["⚙️", "Server Configuration", [["terminal","Terminal"],["install","One-Click Install"],["audit","Audit Log"],["account","Basic Setup / My Account"]]],
  ["🌐", "Networking Setup", [["dns","DNS Zone Manager"],["ftp","FTP Accounts"],["websites","Domains / Websites"]]],
  ["🛠️", "Service Configuration", [["admin","Service Manager"],["extras","CloudLinux / LiteSpeed / WHMCS"],["email","Mail Server"],["databases","MySQL / phpMyAdmin"],["ssl","AutoSSL / Security"]]],
  ["⏻", "System Reboot", [["admin","Restart Services"]]],
  ["💚", "Server Status", [["admin","Service Status"],["dashboard","Server Statistics"]]],
  ["🩺", "System Health", [["scanner","Malware Scanner"],["backups","Backups"],["cron","Cron Jobs"]]],
  ["👥", "Account Information", [["users","List Accounts"],["users","List Suspended Accounts"],["dashboard","Show Disk Usage"],["websites","List Subdomains"],["users","Show Accounts Over Quota"]]],
  ["👤", "Account Functions", [["users","Create a New Account"],["users","Modify an Account"],["packages","Upgrade/Downgrade an Account"],["users","Password Modification"],["packages","Quota Modification"],["users","Manage Account Suspension"],["users","Terminate an Account"],["email","Email All Users"],["users","Force Password Change"]]],
  ["📦", "Packages", [["packages","Add a Package"],["packages","Edit a Package"],["packages","Delete a Package"],["packages","Feature Manager"]]],
  ["🚚", "Transfers", [["migration","Copy an Account (cPanel)"],["migration","Transfer Tool"]]],
  ["🚀", "Software", [["apps","App Installer (Node/Python/Laravel)"],["websites","WordPress Installer"],["files","File Manager"]]],
];
let adminOpen = new Set(["Account Information", "Account Functions"]);
function renderSidebar() {
  if (me && me.panel === "admin") {
    $("#sidebar").innerHTML = `
      <div class="admin-brand"><span class="admin-logo">PX</span> PexoraPanel <span class="muted">Admin</span></div>
      <div class="admin-expand"><button class="btn small" id="navExpand">Expand</button>
      <button class="btn small" id="navCollapse">Collapse</button></div>
      <input id="navSearch" class="admin-navsearch" placeholder="Search Tools (Ctrl /)">
      <button class="side-item ${screen === "admin" ? "active" : ""}" data-screen="admin">🏠 Home</button>` +
      ADMIN_NAV.map(([icon, label, items]) => `
        <button class="side-group" data-group="${esc(label)}">${icon} ${esc(label)}
          <span class="chev">${adminOpen.has(label) ? "⌄" : "›"}</span></button>` +
        (adminOpen.has(label) ? items.map(([id, name]) =>
          `<button class="side-sub" data-screen="${id}">${esc(name)}</button>`).join("") : "")
      ).join("") +
      `<div class="side-foot"><span class="free-badge">FREE</span> PexoraPanel<br>by PexoraHost</div>`;
    document.querySelectorAll("[data-group]").forEach(b => b.onclick = () => {
      adminOpen.has(b.dataset.group) ? adminOpen.delete(b.dataset.group) : adminOpen.add(b.dataset.group);
      renderSidebar();
    });
    const ex = $("#navExpand"), co = $("#navCollapse"), se = $("#navSearch");
    if (ex) ex.onclick = () => { adminOpen = new Set(ADMIN_NAV.map(x => x[1])); renderSidebar(); };
    if (co) co.onclick = () => { adminOpen = new Set(); renderSidebar(); };
    if (se) se.oninput = () => {
      const q = se.value.toLowerCase();
      document.querySelectorAll(".side-sub,.side-group").forEach(el =>
        el.style.display = el.textContent.toLowerCase().includes(q) ? "" : "none");
    };
  } else {
    $("#sidebar").innerHTML = NAV.map(([label, items]) => {
      items = items.filter(([id]) => isAdmin() || !ADMIN_ONLY.has(id));
      if (easy) items = items.filter(([id]) => id !== "terminal");
      if (!items.length) return "";
      return `<div class="side-label">${esc(label)}</div>` + items.map(([id, icon, name]) =>
        `<button class="side-item ${screen === id ? "active" : ""}" data-screen="${id}">${icon} ${esc(t(name))}</button>`
      ).join("");
    }).join("") + `<div class="side-foot"><span class="free-badge">FREE</span> PexoraPanel<br>by PexoraHost</div>`;
  }
  document.querySelectorAll("[data-screen]").forEach(b =>
    b.onclick = () => { go(b.dataset.screen); $("#sidebar").classList.remove("open"); });
}
function go(id) { screen = id; renderSidebar(); SCREENS[id](); window.scrollTo(0, 0); }
function head(title, sub, actions = "") {
  return `<div class="page-head"><div><h1>${esc(t(title))}</h1><p>${esc(sub)}</p></div>
    <div class="row-actions">${actions}</div></div>`;
}

function copyBtn(text) {
  return `<button class="btn small" data-copy="${esc(text)}">Copy</button>`;
}
function wireCopyButtons(root=document) {
  root.querySelectorAll("[data-copy]").forEach(b => b.onclick = async () => {
    try { await navigator.clipboard.writeText(b.dataset.copy); toast("Copied"); }
    catch { toast("Copy failed — select and copy manually"); }
  });
}
function showSecretModal(title, lines) {
  openModal(`<h2>${esc(title)}</h2>
    <p class="muted">Save this now — the password will not be shown again.</p>
    ${lines.map(([k,v]) => `<div class="kv"><span>${esc(k)}</span><span class="mono">${esc(v)}</span></div>`).join("")}
    <div class="modal-actions"><button class="btn primary" id="mOk">Saved</button></div>`);
  $("#mOk").onclick = closeModal;
}

// ---------- Dashboard ----------
const TOOL_SECTIONS = [
  ["Files", [["📁","File Manager","files"],["🖼️","Images","files"],["📊","Disk Usage","dashboard"],["💾","Backup","backups"]]],
  ["Databases", [["🗄️","MySQL Databases","databases"],["🧙","MySQL Wizard","databases"],["🐬","phpMyAdmin","databases"],["🔌","Remote MySQL","databases"]]],
  ["Domains", [["🌐","Domains","websites"],["🔗","Subdomains","websites"],["↪️","Redirects","websites"],["🧭","Zone Editor","dns"]]],
  ["Email", [["✉️","Email Accounts","email"],["➡️","Forwarders","email"],["🤖","Autoresponders","email"],["📬","Webmail","email"]]],
  ["Security", [["🔒","SSL/TLS Status","ssl"],["🚫","IP Blocker","websites"],["🔑","Two-Factor","account"],["🧱","Firewall","ssl"]]],
  ["Software", [["📝","WordPress Installer","websites"],["🐘","PHP Version","websites"],["⚙️","PHP Settings","websites"],["🚀","App Installer","apps"]]],
  ["Advanced", [["⏰","Cron Jobs","cron"],["💾","Backups","backups"],["👤","My Account","account"],["👥","Users","users"]]],
];
async function screenDashboard() {
  $("#main").innerHTML = head("Dashboard", "Loading real server data…");
  let d;
  try { d = await api("/api/dashboard"); }
  catch (e) { $("#main").innerHTML = head("Dashboard", "") + `<div class="card error">${esc(e.message)}</div>`; return; }
  const m = d.metrics;
  const tools = TOOL_SECTIONS.map(([section, items]) => `
    <div class="card"><h2>${esc(t(section))}</h2><div class="tool-grid">
    ${items.map(([icon, name, target]) =>
      `<button class="tool" data-tool="${esc(name)}" data-target="${target || ""}">
         <span class="tile">${icon}</span>${esc(name)}</button>`).join("")}
    </div></div>`).join("");
  const stat = (label, pct, text) => `<div class="stat-row"><div class="top">
    <span>${esc(label)}</span><b>${esc(text)}</b></div>
    <div class="bar"><i style="width:${Math.min(100, Math.max(0, pct))}%"></i></div></div>`;
  $("#main").innerHTML = `
    ${me.panelTLS ? "" : `<div class="notice" style="margin-bottom:18px">⚠️ Panel is serving plain
      <b>HTTP</b>. Enable HTTPS with <span class="mono">PEXORA_TLS_SELF_SIGNED=1</span> or a real
      certificate (<span class="mono">PEXORA_TLS_CERT</span>/<span class="mono">PEXORA_TLS_KEY</span>)
      before exposing it to the internet.</div>`}
    ${head("Dashboard", "Welcome back, " + me.username,
      `<button class="btn primary" id="dashAddSite">+ Add Website</button>`)}
    <div class="dash-grid">
      <div>${tools}</div>
      <div>
        <div class="card"><h2>${esc(t("General Information"))}</h2>
          <div class="kv"><span>Current User</span><span>${esc(d.username)}</span></div>
          <div class="kv"><span>Hostname</span><span>${esc(m.hostname)}</span></div>
          <div class="kv"><span>Server IP</span><span>${esc(m.ip || "—")}</span></div>
          <div class="kv"><span>Operating System</span><span>${esc(m.os)}</span></div>
          <div class="kv"><span>Home Directory</span><span class="mono">${esc(d.dataDir)}</span></div>
          <div class="kv"><span>Uptime</span><span>${fmtUptime(m.uptimeSeconds)}</span></div>
          <div class="kv"><span>Panel Version</span><span>PexoraPanel v${esc(m.panelVersion)} (Free)</span></div>
        </div>
        <div class="card"><h2>${esc(t("Statistics"))}</h2>
          ${stat("CPU (" + m.cpuCount + " cores, load " + m.load1 + ")", m.cpuPercent, m.cpuPercent + "%")}
          ${stat("Memory", m.memPercent, fmtBytes(m.memUsedMB * 1048576) + " / " + fmtBytes(m.memTotalMB * 1048576))}
          ${stat("Disk Usage", m.diskPercent, m.diskUsedGB + " GB / " + m.diskTotalGB + " GB")}
          <div class="kv"><span>Websites</span><span>${d.counts.websites} (${d.counts.active} active, ${d.counts.suspended} suspended)</span></div>
          <div class="kv"><span>Load Average</span><span>${m.load1} / ${m.load5} / ${m.load15}</span></div>
        </div>
        ${d.usage ? `<div class="card"><h2>My Usage</h2>
          ${stat("Disk (my files)", d.usage.diskLimitMb ? (d.usage.diskUsedBytes/1048576)/d.usage.diskLimitMb*100 : 0,
            fmtBytes(d.usage.diskUsedBytes) + (d.usage.diskLimitMb ? " / " + d.usage.diskLimitMb + " MB" : " / unlimited"))}
          <div class="kv"><span>Websites</span><span>${d.usage.websites}</span></div>
          <div class="kv"><span>Databases</span><span>${d.usage.databases}</span></div>
          <div class="kv"><span>Mailboxes</span><span>${d.usage.mailboxes}</span></div>
          <div class="kv"><span>Cron Jobs</span><span>${d.usage.cronJobs}</span></div>
          <div class="kv"><span>Bandwidth (this month)</span><span>${fmtBytes(d.usage.bandwidthUsedBytes || 0)}${d.usage.bandwidthLimitMb ? " / " + d.usage.bandwidthLimitMb + " MB" : " / unlimited"}</span></div>
        </div>` : ""}
      </div>
    </div>`;
  $("#dashAddSite").onclick = () => { go("websites"); setTimeout(openAddWebsite, 60); };
  document.querySelectorAll("[data-tool]").forEach(b => b.onclick = () => {
    if (b.dataset.target === "users" && !isAdmin()) { toast("Users is admin-only"); return; }
    if (b.dataset.target) go(b.dataset.target);
    else go("dashboard");
  });
  applyToolSearch();
}
function applyToolSearch() {
  const q = ($("#toolSearch").value || "").toLowerCase().trim();
  document.querySelectorAll("[data-tool]").forEach(el => {
    el.style.display = !q || el.dataset.tool.toLowerCase().includes(q) ? "" : "none";
  });
}

// ---------- Websites ----------
async function screenWebsites() {
  $("#main").innerHTML = head("Websites", "Loading…");
  const { websites } = await api("/api/websites");
  const rows = websites.map(w => `<tr>
    <td><b>${esc(w.domain)}</b>${w.isStaging ? ` <span class="pill warn">staging of ${esc(w.stagingOf)}</span>` : ""}<br><span class="muted small">Created ${esc(w.createdAt.slice(0,10))}</span></td>
    <td><span class="pill ${w.status === "active" ? "" : "warn"}">${esc(w.status)}</span></td>
    <td>PHP ${esc(w.phpVersion)}<br><span class="muted small">pool: ${esc(w.poolStatus || "generated")}</span></td>
    ${isAdmin() ? `<td>${esc(w.owner || "")}</td>` : ""}
    <td><span class="pill ${w.sslStatus === "active" ? "" : w.sslStatus === "not issued" ? "gray" : "warn"}">SSL: ${esc(w.sslStatus)}${w.forceHttps ? " · HTTPS" : ""}</span></td>
    <td><div class="row-actions">
      <button class="btn small" data-act="files" data-id="${w.id}">Files</button>
      <button class="btn small" data-act="wp" data-id="${w.id}">WordPress</button>
      <button class="btn small" data-act="backup" data-id="${w.id}">Backup</button>
      <button class="btn small" data-act="php" data-id="${w.id}">PHP Settings</button>
      ${w.isStaging ? `<button class="btn small" data-act="push" data-id="${w.id}">Push to Live</button>`
        : `<button class="btn small" data-act="staging" data-id="${w.id}">Staging</button>`}
      <button class="btn small" data-act="extras" data-id="${w.id}">More</button>
      <button class="btn small" data-act="toggle" data-id="${w.id}" data-status="${w.status}">
        ${w.status === "active" ? "Suspend" : "Activate"}</button>
      <button class="btn small danger" data-act="delete" data-id="${w.id}" data-domain="${esc(w.domain)}">Delete</button>
    </div></td></tr>`).join("");
  $("#main").innerHTML = `
    ${head("Websites", websites.length + " website(s) on this server",
      `<button class="btn primary" id="addSiteBtn">+ Add Website</button>`)}
    <div class="card">${websites.length ? `<table>
      <thead><tr><th>Domain</th><th>Status</th><th>PHP</th>${isAdmin() ? "<th>Owner</th>" : ""}<th>SSL</th><th>Actions</th></tr></thead>
      <tbody>${rows}</tbody></table>`
      : `<div class="empty">No websites yet.<br><br>
         <button class="btn primary" onclick="document.querySelector('#addSiteBtn').click()">Add your first website</button></div>`}
    </div>
    <div class="notice">Adding a website creates its document root and an nginx vhost file inside the
    panel data directory. It is applied to system nginx only when the panel runs with
    <span class="mono">--apply-nginx</span>. Manage certificates in <b>SSL / Security</b>.</div>`;
  $("#addSiteBtn").onclick = openAddWebsite;
  document.querySelectorAll("[data-act]").forEach(b => b.onclick = () => websiteAction(b));
}
function openAddWebsite() {
  openModal(`<h2>Add Website</h2><p class="muted">Domain without https:// — e.g. example.com</p>
    <label>Domain<input id="mDomain" placeholder="example.com"></label>
    <label>PHP Version<select id="mPHP">
      <option>8.1</option><option>8.2</option><option selected>8.3</option><option>8.4</option>
    </select></label>
    <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
    <button class="btn primary" id="mCreate">Create Website</button></div>`);
  $("#mCancel").onclick = closeModal;
  $("#mCreate").onclick = async () => {
    try {
      const r = await api("/api/websites", { method: "POST",
        body: { domain: $("#mDomain").value, phpVersion: $("#mPHP").value } });
      closeModal();
      toast("Website created: " + r.website.domain + " — " + r.nginxMessage);
      screenWebsites();
    } catch (e) { toast(e.message); }
  };
}
async function websiteAction(b) {
  const id = b.dataset.id;
  try {
    if (b.dataset.act === "files") { fileSite = id; filePath = ""; go("files"); }
    else if (b.dataset.act === "wp") {
      openModal(`<h2>Install WordPress</h2>
        <p class="muted">Downloads WordPress from wordpress.org into this website.</p>
        <label style="font-weight:400"><input type="checkbox" id="mWPDB" checked style="width:auto">
          Also create database + user and write wp-config.php (needs MariaDB running)</label>
        <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
        <button class="btn primary" id="mInstall">Install WordPress</button></div>`);
      $("#mCancel").onclick = closeModal;
      $("#mInstall").onclick = async () => {
        const createDatabase = $("#mWPDB").checked;
        closeModal(); toast("Downloading WordPress…");
        try {
          const r = await api(`/api/websites/${id}/wordpress`,
            { method: "POST", body: { createDatabase } });
          if (r.databaseCreated && r.database) {
            showSecretModal("WordPress installed", [
              ["Database", r.database.database], ["Username", r.database.username],
              ["Password", r.database.password], ["Host", r.database.host + ":" + r.database.port]]);
          } else toast(r.message);
        } catch (e) { toast(e.message); }
      };
    } else if (b.dataset.act === "php") {
      const { websites } = await api("/api/websites");
      const w = websites.find(x => x.id === id);
      const ps = w.phpSettings || {memoryLimitMb:256,uploadMaxMb:64,postMaxMb:64,maxExecutionSecs:120,displayErrors:false};
      openModal(`<h2>PHP Settings — ${esc(w.domain)}</h2>
        <p class="muted small">Per-site PHP-FPM pool: <span class="mono">${esc(w.poolSocket || "")}</span>
        · status <b>${esc(w.poolStatus || "generated")}</b>. Changing version/settings regenerates the pool + vhost.</p>
        <label>PHP Version<select id="mPHPVer">${["8.1","8.2","8.3","8.4"].map(v =>
          `<option ${v === w.phpVersion ? "selected" : ""}>${v}</option>`).join("")}</select></label>
        <label>memory_limit (MB)<input id="mMem" type="number" value="${ps.memoryLimitMb}" min="32" max="4096"></label>
        <label>upload_max_filesize (MB)<input id="mUp" type="number" value="${ps.uploadMaxMb}" min="1" max="2048"></label>
        <label>post_max_size (MB)<input id="mPost" type="number" value="${ps.postMaxMb}" min="1" max="2048"></label>
        <label>max_execution_time (seconds)<input id="mExec" type="number" value="${ps.maxExecutionSecs}" min="5" max="3600"></label>
        <label style="font-weight:400"><input type="checkbox" id="mDisp" ${ps.displayErrors ? "checked" : ""} style="width:auto"> display_errors</label>
        <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
        <button class="btn primary" id="mSave">Save PHP Settings</button></div>`);
      $("#mCancel").onclick = closeModal;
      $("#mSave").onclick = async () => {
        try {
          const r = await api(`/api/websites/${id}`, { method: "PATCH", body: {
            phpVersion: $("#mPHPVer").value,
            phpSettings: { memoryLimitMb: +$("#mMem").value, uploadMaxMb: +$("#mUp").value,
              postMaxMb: +$("#mPost").value, maxExecutionSecs: +$("#mExec").value,
              displayErrors: $("#mDisp").checked } } });
          closeModal(); toast("PHP settings saved — " + r.poolMessage); screenWebsites();
        } catch (e) { toast(e.message); }
      };
    } else if (b.dataset.act === "staging") { openStaging(id); }
    else if (b.dataset.act === "extras") { openExtras(id); }
    else if (b.dataset.act === "push") {
      openModal(`<h2>Push staging to live?</h2><p class="muted">Production files will be
        overwritten from staging. A backup is taken first and production wp-config.php is preserved.</p>
        <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
        <button class="btn primary" id="mPush">Push to Live</button></div>`);
      $("#mCancel").onclick = closeModal;
      $("#mPush").onclick = async () => {
        try { const r = await api(`/api/websites/${id}/staging/push`, {method:"POST", body:{confirm:true}});
          closeModal(); toast(r.message + " Backup: " + r.backup); screenWebsites();
        } catch(e) { toast(e.message); } };
    } else if (b.dataset.act === "backup") {
      const r = await api("/api/backups", { method: "POST", body: { siteId: id } });
      toast("Backup created: " + r.name + " (" + fmtBytes(r.size) + ")");
    } else if (b.dataset.act === "toggle") {
      const next = b.dataset.status === "active" ? "suspended" : "active";
      await api(`/api/websites/${id}`, { method: "PATCH", body: { status: next } });
      toast("Website " + next); screenWebsites();
    } else if (b.dataset.act === "delete") {
      openModal(`<h2>Delete ${esc(b.dataset.domain)}?</h2>
        <p class="muted">The panel record and vhost file are removed. Website files stay
        unless you choose to delete them too.</p>
        <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
        <button class="btn" id="mDelKeep">Delete, keep files</button>
        <button class="btn danger" id="mDelFiles">Delete with files</button></div>`);
      $("#mCancel").onclick = closeModal;
      const del = async files => {
        await api(`/api/websites/${id}?deleteFiles=${files}`, { method: "DELETE" });
        closeModal(); toast("Website deleted"); screenWebsites();
      };
      $("#mDelKeep").onclick = () => del(false).catch(e => toast(e.message));
      $("#mDelFiles").onclick = () => del(true).catch(e => toast(e.message));
    }
  } catch (e) { toast(e.message); }
}

// ---------- File Manager ----------
async function screenFiles() {
  const { websites } = await api("/api/websites");
  if (!websites.length) {
    $("#main").innerHTML = head("File Manager", "") +
      `<div class="card empty">Add a website first, then manage its files here.</div>`;
    return;
  }
  if (!websites.some(w => w.id === fileSite)) { fileSite = websites[0].id; filePath = ""; }
  const data = await api(`/api/files?site=${fileSite}&path=${encodeURIComponent(filePath)}`);
  const crumbs = [""].concat(filePath ? filePath.split("/") : []);
  let acc = "";
  const crumbHTML = crumbs.map((c, i) => {
    if (i > 0) acc = acc ? acc + "/" + c : c;
    return `<button data-crumb="${esc(acc)}">${i === 0 ? "public_html" : esc(c)}</button>`;
  }).join(" / ");
  const rows = data.entries.map(e => `<tr data-name="${esc(e.name.toLowerCase())}">
    <td><input type="checkbox" class="fm-check" value="${esc(e.path)}" style="width:auto"></td>
    <td>${e.isDir ? "📁" : "📄"} ${e.isDir
      ? `<a href="#" data-open="${esc(e.path)}"><b>${esc(e.name)}</b></a>`
      : `<a href="#" data-edit="${esc(e.path)}">${esc(e.name)}</a>`}</td>
    <td>${e.isDir ? "—" : fmtBytes(e.size)}</td>
    <td class="muted">${esc(e.modTime.replace("T", " ").slice(0, 16))}</td>
    <td class="mono">${esc(e.mode || "")}</td>
    <td><div class="row-actions">
      ${e.isDir ? "" : `<button class="btn small primary" data-edit="${esc(e.path)}">Edit</button>
      <button class="btn small" data-dl="${esc(e.path)}">Download</button>`}
      ${!e.isDir && /\.(zip|tar\.gz|tgz|tar)$/i.test(e.name) ? `<button class="btn small primary" data-extract="${esc(e.path)}">Extract</button>` : ""}
      <button class="btn small" data-compress="${esc(e.path)}">Compress</button>
      ${e.isDir ? "" : `<button class="btn small" data-view="${esc(e.path)}">View</button>`}
      <button class="btn small" data-copy="${esc(e.path)}">Copy</button>
      <button class="btn small" data-move="${esc(e.path)}">Move</button>
      <button class="btn small" data-chmod="${esc(e.path)}" data-mode="${esc(e.mode || "")}">Permissions</button>
      <button class="btn small" data-rename="${esc(e.path)}" data-name="${esc(e.name)}">Rename</button>
      <button class="btn small danger" data-del="${esc(e.path)}">Delete</button>
    </div></td></tr>`).join("");
  $("#main").innerHTML = `
    ${head("File Manager", "Files inside the website document root (public_html)")}
    <div class="card">
      <div class="toolbar">
        <select id="fileSiteSel">${websites.map(w =>
          `<option value="${w.id}" ${w.id === fileSite ? "selected" : ""}>${esc(w.domain)}</option>`).join("")}</select>
        <button class="btn" id="fmNewFile">📄 New File</button>
        <button class="btn" id="fmNewFolder">📁 New Folder</button>
        <label class="btn primary" style="margin:0">⬆ Upload
          <input id="uploadInput" type="file" class="hidden"></label>
        <button class="btn" id="fmTrash">🗑 Trash</button>
        <input id="fmSearch" placeholder="Search files…" style="width:190px;margin-left:auto">
      </div>
      <div class="toolbar" id="fmBulk" style="display:none">
        <b id="fmBulkCount"></b>
        <button class="btn small" id="fmBulkCopy">Copy to…</button>
        <button class="btn small" id="fmBulkMove">Move to…</button>
        <button class="btn small danger" id="fmBulkTrash">Delete (Trash)</button>
      </div>
      <div class="crumbs">${crumbHTML}</div>
      ${data.entries.length ? `<table><thead><tr><th><input type="checkbox" id="fmAll" style="width:auto"></th><th>Name</th><th>Size</th><th>Modified (UTC)</th><th>Perms</th><th>Actions</th></tr></thead>
        <tbody>${rows}</tbody></table>` : `<div class="empty">This folder is empty.</div>`}
    </div>`;
  $("#fileSiteSel").onchange = e => { fileSite = e.target.value; filePath = ""; screenFiles(); };
  document.querySelectorAll("[data-crumb]").forEach(b =>
    b.onclick = () => { filePath = b.dataset.crumb; screenFiles(); });
  document.querySelectorAll("[data-open]").forEach(a =>
    a.onclick = ev => { ev.preventDefault(); filePath = a.dataset.open; screenFiles(); });
  document.querySelectorAll("[data-dl]").forEach(b => b.onclick = () => {
    location.href = `/api/files/download?site=${fileSite}&path=${encodeURIComponent(b.dataset.dl)}`;
  });
  document.querySelectorAll("[data-edit]").forEach(b => b.onclick = async ev => {
    ev.preventDefault();
    const path = b.dataset.edit;
    try {
      const d = await api(`/api/files/content?site=${fileSite}&path=${encodeURIComponent(path)}`);
      // cPanel-style full-screen Code Editor: line numbers, toolbar, status bar.
      const overlay = document.createElement("div");
      overlay.className = "code-editor";
      overlay.innerHTML = `
        <div class="ce-head">
          <span class="ce-title">✏️ ${esc(path)}</span>
          <span class="ce-meta">${fmtBytes(d.size)}</span>
          <span style="flex:1"></span>
          <button class="btn small" id="ceWrap">Wrap: off</button>
          <button class="btn small" id="ceReload">Reload</button>
          <button class="btn small primary" id="ceSave">💾 Save</button>
          <button class="btn small" id="ceClose">✕ Close</button>
        </div>
        <div class="ce-body">
          <pre class="ce-gutter" id="ceGutter">1</pre>
          <textarea id="ceArea" class="ce-area" spellcheck="false" wrap="off"></textarea>
        </div>
        <div class="ce-status"><span id="cePos">Line 1, Col 1</span>
          <span id="ceInfo"></span><span style="flex:1"></span>
          <span>Ctrl+S save · Tab indent · Esc close</span></div>`;
      document.body.appendChild(overlay);
      const area = overlay.querySelector("#ceArea");
      const gutter = overlay.querySelector("#ceGutter");
      area.value = d.content;
      let dirty = false;
      const refresh = () => {
        const lines = area.value.split("\n").length;
        gutter.textContent = Array.from({length: lines}, (_, i) => i + 1).join("\n");
        gutter.scrollTop = area.scrollTop;
        const upto = area.value.slice(0, area.selectionStart);
        const line = upto.split("\n").length;
        const col = upto.length - upto.lastIndexOf("\n");
        overlay.querySelector("#cePos").textContent = `Line ${line}, Col ${col}`;
        overlay.querySelector("#ceInfo").textContent =
          `${lines} lines · ${area.value.length} chars${dirty ? " · ● unsaved" : ""}`;
      };
      const close = () => {
        if (dirty && !confirm("Unsaved changes — close anyway?")) return;
        overlay.remove(); screenFiles();
      };
      const save = async () => {
        overlay.querySelector("#ceInfo").textContent = "Saving…";
        try {
          const r = await api("/api/files/content", { method: "PUT",
            body: { site: fileSite, path, content: area.value } });
          dirty = false; refresh();
          toast("Saved " + path + " (" + fmtBytes(r.size) + ")");
        } catch (e) { overlay.querySelector("#ceInfo").textContent = e.message; }
      };
      area.oninput = () => { dirty = true; refresh(); };
      area.onscroll = () => { gutter.scrollTop = area.scrollTop; };
      area.onkeyup = refresh; area.onclick = refresh;
      area.onkeydown = e => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") { e.preventDefault(); save(); }
        if (e.key === "Escape") close();
        if (e.key === "Tab") {
          e.preventDefault();
          area.setRangeText("    ", area.selectionStart, area.selectionEnd, "end");
          dirty = true; refresh();
        }
      };
      overlay.querySelector("#ceSave").onclick = save;
      overlay.querySelector("#ceClose").onclick = close;
      overlay.querySelector("#ceReload").onclick = async () => {
        const nd = await api(`/api/files/content?site=${fileSite}&path=${encodeURIComponent(path)}`);
        area.value = nd.content; dirty = false; refresh();
      };
      overlay.querySelector("#ceWrap").onclick = e => {
        const on = area.wrap === "off";
        area.wrap = on ? "soft" : "off";
        e.target.textContent = "Wrap: " + (on ? "on" : "off");
      };
      refresh(); area.focus();
    } catch (e) { toast(e.message); }
  });
  document.querySelectorAll("[data-extract]").forEach(b => b.onclick = () => {
    openModal(`<h2>Extract ${esc(b.dataset.extract.split("/").pop())}</h2>
      <p class="muted">Where should the files go?</p>
      <div class="modal-actions" style="justify-content:flex-start">
        <button class="btn primary" id="exHere">Extract here</button>
        <button class="btn" id="exFolder">Into new folder</button>
        <button class="btn ghost" id="mCancel">Cancel</button></div>`);
    $("#mCancel").onclick = closeModal;
    const run = async here => {
      try {
        const r = await api("/api/files/extract", { method: "POST",
          body: { site: fileSite, path: b.dataset.extract, here } });
        closeModal(); toast("Extracted " + r.files + " files"); screenFiles();
      } catch (e) { toast(e.message); }
    };
    $("#exHere").onclick = () => run(true);
    $("#exFolder").onclick = () => run(false);
  });
  document.querySelectorAll("[data-compress]").forEach(b => b.onclick = () => {
    openModal(`<h2>Compress ${esc(b.dataset.compress.split("/").pop())}</h2>
      <div class="modal-actions" style="justify-content:flex-start">
        <button class="btn primary" id="cpZip">.zip</button>
        <button class="btn" id="cpTar">.tar.gz</button>
        <button class="btn ghost" id="mCancel">Cancel</button></div>`);
    $("#mCancel").onclick = closeModal;
    const run = async format => {
      try {
        const r = await api("/api/files/compress", { method: "POST",
          body: { site: fileSite, path: b.dataset.compress, format } });
        closeModal(); toast("Created " + r.name + " (" + fmtBytes(r.size) + ")"); screenFiles();
      } catch (e) { toast(e.message); }
    };
    $("#cpZip").onclick = () => run("zip");
    $("#cpTar").onclick = () => run("tar.gz");
  });
  document.querySelectorAll("[data-rename]").forEach(b => b.onclick = () => {
    openModal(`<h2>Rename</h2><label>New name<input id="mName" value="${esc(b.dataset.name)}"></label>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mOk">Rename</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mOk").onclick = async () => {
      try {
        await api("/api/files/rename", { method: "POST",
          body: { site: fileSite, path: b.dataset.rename, newName: $("#mName").value } });
        closeModal(); toast("Renamed"); screenFiles();
      } catch (e) { toast(e.message); }
    };
  });
  document.querySelectorAll("[data-del]").forEach(b => b.onclick = async () => {
    if (!confirm("Move " + b.dataset.del + " to Trash? You can restore it from Trash.")) return;
    try {
      await api("/api/files/trash", { method: "POST", body: { site: fileSite, path: b.dataset.del } });
      toast("Moved to Trash"); screenFiles();
    } catch (e) { toast(e.message); }
  });
  const selected = () => [...document.querySelectorAll(".fm-check:checked")].map(c => c.value);
  const bulkBar = () => {
    const n = selected().length;
    $("#fmBulk").style.display = n ? "" : "none";
    $("#fmBulkCount").textContent = n + " selected";
  };
  document.querySelectorAll(".fm-check").forEach(c => c.onchange = bulkBar);
  const allBox = $("#fmAll");
  if (allBox) allBox.onchange = () => {
    document.querySelectorAll(".fm-check").forEach(c => c.checked = allBox.checked);
    bulkBar();
  };
  $("#fmSearch").oninput = e => {
    const q = e.target.value.toLowerCase();
    document.querySelectorAll("tbody tr").forEach(tr =>
      tr.style.display = tr.dataset.name.includes(q) ? "" : "none");
  };
  const nameModal = (title, label, fn) => {
    openModal(`<h2>${title}</h2><label>${label}<input id="mName"></label>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mOk">Create</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mOk").onclick = async () => {
      try { await fn($("#mName").value.trim()); closeModal(); screenFiles(); }
      catch (e) { toast(e.message); }
    };
    $("#mName").focus();
  };
  $("#fmNewFolder").onclick = () => nameModal("New Folder", "Folder name", async name => {
    await api("/api/files/new-folder", { method: "POST", body: { site: fileSite, path: filePath, name } });
    toast("Folder created");
  });
  $("#fmNewFile").onclick = () => nameModal("New File", "File name", async name => {
    await api("/api/files/new-file", { method: "POST", body: { site: fileSite, path: filePath, name } });
    toast("File created");
  });
  const destModal = (title, paths, endpoint) => {
    openModal(`<h2>${title}</h2>
      <label>Destination folder (inside public_html, blank = root)
      <input id="mDest" value="${esc(filePath)}" placeholder="e.g. images/2026"></label>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mOk">${title}</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mOk").onclick = async () => {
      try {
        const r = await api(endpoint, { method: "POST",
          body: { site: fileSite, paths, dest: $("#mDest").value.trim() } });
        closeModal(); toast(title + " done (" + r.count + ")"); screenFiles();
      } catch (e) { toast(e.message); }
    };
  };
  document.querySelectorAll("[data-copy]").forEach(b =>
    b.onclick = () => destModal("Copy", [b.dataset.copy], "/api/files/copy"));
  document.querySelectorAll("[data-move]").forEach(b =>
    b.onclick = () => destModal("Move", [b.dataset.move], "/api/files/move"));
  $("#fmBulkCopy").onclick = () => destModal("Copy", selected(), "/api/files/copy");
  $("#fmBulkMove").onclick = () => destModal("Move", selected(), "/api/files/move");
  $("#fmBulkTrash").onclick = async () => {
    if (!confirm("Move " + selected().length + " item(s) to Trash?")) return;
    try {
      await api("/api/files/trash", { method: "POST", body: { site: fileSite, paths: selected() } });
      toast("Moved to Trash"); screenFiles();
    } catch (e) { toast(e.message); }
  };
  document.querySelectorAll("[data-view]").forEach(b => b.onclick = () =>
    window.open(`/api/files/view?site=${fileSite}&path=${encodeURIComponent(b.dataset.view)}`, "_blank"));
  document.querySelectorAll("[data-chmod]").forEach(b => b.onclick = () => {
    openModal(`<h2>Permissions — ${esc(b.dataset.chmod.split("/").pop())}</h2>
      <label>Mode (octal)<input id="mMode" class="mono" value="${esc(b.dataset.mode)}"></label>
      <p class="muted small">Common: 644 files · 755 folders/scripts · 600 private config</p>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mOk">Save</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mOk").onclick = async () => {
      try {
        await api("/api/files/chmod", { method: "POST",
          body: { site: fileSite, path: b.dataset.chmod, mode: $("#mMode").value.trim() } });
        closeModal(); toast("Permissions saved"); screenFiles();
      } catch (e) { toast(e.message); }
    };
  });
  $("#fmTrash").onclick = async () => {
    try {
      const d = await api(`/api/files/trash?site=${fileSite}`);
      const rows = d.entries.map(e => `<tr>
        <td>${e.isDir ? "📁" : "📄"} ${esc(e.original)}</td>
        <td>${e.isDir ? "—" : fmtBytes(e.size)}</td><td class="muted">${esc(e.deletedAt)}</td>
        <td><div class="row-actions">
          <button class="btn small primary" data-restore="${esc(e.name)}">Restore</button>
          <button class="btn small danger" data-purge="${esc(e.name)}">Delete forever</button>
        </div></td></tr>`).join("");
      openModal(`<h2>🗑 Trash</h2>
        ${d.entries.length ? `<table><thead><tr><th>Original path</th><th>Size</th><th>Deleted</th><th></th></tr></thead><tbody>${rows}</tbody></table>`
          : `<div class="empty">Trash is empty.</div>`}
        <div class="modal-actions">
          ${d.entries.length ? `<button class="btn danger" id="trashEmpty" style="margin-right:auto">Empty Trash</button>` : ""}
          <button class="btn" id="mCancel">Close</button></div>`, true);
      $("#mCancel").onclick = closeModal;
      document.querySelectorAll("[data-restore]").forEach(x => x.onclick = async () => {
        try {
          await api("/api/files/trash/restore", { method: "POST", body: { site: fileSite, name: x.dataset.restore } });
          closeModal(); toast("Restored"); screenFiles();
        } catch (e) { toast(e.message); }
      });
      document.querySelectorAll("[data-purge]").forEach(x => x.onclick = async () => {
        if (!confirm("Delete forever? This cannot be undone.")) return;
        try {
          await api("/api/files/trash/empty", { method: "POST", body: { site: fileSite, name: x.dataset.purge } });
          closeModal(); toast("Deleted forever"); screenFiles();
        } catch (e) { toast(e.message); }
      });
      const emptyBtn = $("#trashEmpty");
      if (emptyBtn) emptyBtn.onclick = async () => {
        if (!confirm("Empty the whole Trash? This cannot be undone.")) return;
        try {
          await api("/api/files/trash/empty", { method: "POST", body: { site: fileSite } });
          closeModal(); toast("Trash emptied"); screenFiles();
        } catch (e) { toast(e.message); }
      };
    } catch (e) { toast(e.message); }
  };
  $("#uploadInput").onchange = async e => {
    const file = e.target.files[0];
    if (!file) return;
    const form = new FormData(); form.append("file", file);
    try {
      const r = await api(`/api/files/upload?site=${fileSite}&path=${encodeURIComponent(filePath)}`,
        { method: "POST", body: form });
      toast("Uploaded " + r.name + " (" + fmtBytes(r.size) + ")"); screenFiles();
    } catch (err) { toast(err.message); }
  };
}

// ---------- Backups ----------
async function screenBackups() {
  const [{ websites }, { backups }] = await Promise.all([api("/api/websites"), api("/api/backups")]);
  const rows = backups.map(b => `<tr><td class="mono">${esc(b.name)}</td>
    <td>${fmtBytes(b.size)}</td><td class="muted">${esc(b.modTime.replace("T"," ").slice(0,16))} UTC</td>
    <td><div class="row-actions">
      <button class="btn small" data-bdl="${esc(b.name)}">Download</button>
      <button class="btn small" data-brestore="${esc(b.name)}">Restore…</button>
      <button class="btn small danger" data-bdel="${esc(b.name)}">Delete</button>
    </div></td></tr>`).join("");
  $("#main").innerHTML = `
    ${head("Backups", "tar.gz snapshots of a website's public_html")}
    <div class="card"><h2>Create backup</h2>
      <div class="toolbar">
        <select id="backupSite">${websites.map(w =>
          `<option value="${w.id}">${esc(w.domain)}</option>`).join("")}</select>
        <button class="btn primary" id="backupCreate" ${websites.length ? "" : "disabled"}>Create Backup</button>
      </div>
      ${backups.length ? `<table><thead><tr><th>Backup</th><th>Size</th><th>Created</th><th>Actions</th></tr></thead>
        <tbody>${rows}</tbody></table>` : `<div class="empty">No backups yet.</div>`}
    </div>`;
  $("#backupCreate").onclick = async () => {
    try {
      const r = await api("/api/backups", { method: "POST", body: { siteId: $("#backupSite").value } });
      toast("Backup created: " + r.name); screenBackups();
    } catch (e) { toast(e.message); }
  };
  document.querySelectorAll("[data-bdl]").forEach(b => b.onclick = () =>
    location.href = "/api/backups/download?name=" + encodeURIComponent(b.dataset.bdl));
  document.querySelectorAll("[data-bdel]").forEach(b => b.onclick = async () => {
    if (!confirm("Delete backup " + b.dataset.bdel + "?")) return;
    await api("/api/backups?name=" + encodeURIComponent(b.dataset.bdel), { method: "DELETE" });
    toast("Backup deleted"); screenBackups();
  });
  document.querySelectorAll("[data-brestore]").forEach(b => b.onclick = () => {
    openModal(`<h2>Restore backup</h2><p class="muted mono">${esc(b.dataset.brestore)}</p>
      <label>Restore into website<select id="mSite">${websites.map(w =>
        `<option value="${w.id}">${esc(w.domain)}</option>`).join("")}</select></label>
      <p class="muted small">Files in the backup overwrite same-named files in public_html.</p>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mOk">Restore</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mOk").onclick = async () => {
      try {
        const r = await api("/api/backups/restore", { method: "POST",
          body: { name: b.dataset.brestore, siteId: $("#mSite").value } });
        closeModal(); toast("Restored " + r.files + " file(s)");
      } catch (e) { toast(e.message); }
    };
  });
}

// ---------- Databases / Email / SSL (real in v0.2) ----------
async function servicesCard() {
  try {
    const s = await api("/api/services");
    if (!s.available) return `<div class="card"><h2>Server Services</h2><p class="muted">${esc(s.message)}</p></div>`;
    const rows = s.services.map(x => `<tr><td class="mono">${esc(x.name)}</td>
      <td><span class="pill ${x.status === "active" ? "" : "gray"}">${esc(x.status)}</span></td>
      <td><button class="btn small" data-svcrestart="${esc(x.name)}">Restart</button></td></tr>`).join("");
    return `<div class="card"><h2>Server Services (live via systemctl)</h2>
      <table><thead><tr><th>Service</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  } catch (e) {
    return `<div class="card"><h2>Server Services</h2><p class="error">${esc(e.message)}</p></div>`;
  }
}
async function screenDatabases() {
  $("#main").innerHTML = head("Databases", "Loading MariaDB status…");
  let d;
  try { d = await api("/api/databases"); }
  catch (e) { $("#main").innerHTML = head("Databases", "") + `<div class="card error">${esc(e.message)}</div>`; return; }
  const pma = d.phpmyadmin || {};
  const statusCard = `<div class="card"><h2>MariaDB / MySQL</h2>
    ${d.available
      ? `<span class="pill">running</span> <span class="muted">${esc(d.detail)} · ${esc(d.host)}:${esc(d.port)}${d.socket ? " · socket " + esc(d.socket) : ""}</span>`
      : `<span class="pill warn">not available</span> <p class="muted">${esc(d.detail)}</p>
         <p class="muted small">Databases cannot be created until MariaDB is installed and running
         (the PexoraPanel installer sets it up). Nothing is faked here.</p>`}
    <div class="kv" style="margin-top:10px"><span>phpMyAdmin</span><span>${pma.installed
      ? `<a href="${esc(pma.url)}" target="_blank" rel="noopener">Open phpMyAdmin</a>`
      : esc(pma.note || "not installed")}</span></div>
  </div>`;
  if (!d.available) {
    $("#main").innerHTML = head("Databases", "MySQL / MariaDB") + statusCard + `<div id="svcSlot"></div>`;
    $("#svcSlot").innerHTML = await servicesCard();
    return;
  }
  const dbRows = (d.databases || []).map(db => { const name = db.name || db; return `<tr>
    <td class="mono"><b>${esc(name)}</b></td>
    ${isAdmin() ? `<td>${esc(db.owner || "")}${db.managed ? "" : ' <span class="muted small">(unmanaged)</span>'}</td>` : ""}
    <td class="muted">${esc((d.grants || []).filter(g => g.database === name).map(g => g.grantee).join(", ") || "—")}</td>
    <td><div class="row-actions">
      <button class="btn small" data-dbgrant="${esc(name)}">Grant user…</button>
      <button class="btn small danger" data-dbdel="${esc(name)}">Delete</button>
    </div></td></tr>`; }).join("");
  const userRows = (d.users || []).map(u => `<tr>
    <td class="mono"><b>${esc(u.user)}</b>@${esc(u.host)}</td>
    ${isAdmin() ? `<td>${esc(u.owner || "")}</td>` : ""}
    <td><div class="row-actions">
      <button class="btn small" data-userpass="${esc(u.user)}">Change password</button>
      <button class="btn small danger" data-userdel="${esc(u.user)}">Delete</button>
    </div></td></tr>`).join("");
  $("#main").innerHTML = `
    ${head("Databases", "MySQL / MariaDB",
      `<button class="btn" id="addUserBtn">+ Add User</button>
       <button class="btn primary" id="addDbBtn">+ Create Database</button>`)}
    ${statusCard}
    <div class="card"><h2>Databases</h2>
      ${d.databases.length ? `<table><thead><tr><th>Database</th>${isAdmin() ? "<th>Owner</th>" : ""}<th>Users with access</th><th>Actions</th></tr></thead>
        <tbody>${dbRows}</tbody></table>` : `<div class="empty">No databases yet.</div>`}
    </div>
    <div class="card"><h2>Database Users</h2>
      ${d.users.length ? `<table><thead><tr><th>User</th>${isAdmin() ? "<th>Owner</th>" : ""}<th>Actions</th></tr></thead>
        <tbody>${userRows}</tbody></table>` : `<div class="empty">No database users yet.</div>`}
      <p class="muted small">Passwords are shown once at creation/change and never stored by the panel.
      Connection: host <span class="mono">${esc(d.host)}</span>, port <span class="mono">${esc(d.port)}</span>.</p>
    </div>`;
  $("#addDbBtn").onclick = () => {
    openModal(`<h2>Create Database</h2>
      <label>Database name<input id="mDbName" placeholder="myapp_db"></label>
      ${isAdmin() ? "" : `<p class="muted small">Your databases are prefixed <span class="mono">${esc(me.username)}_</span> automatically.</p>`}
      <label style="font-weight:400"><input type="checkbox" id="mDbUser" checked style="width:auto">
        Also create a user with full access (same name, generated password)</label>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mCreate">Create</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mCreate").onclick = async () => {
      try {
        const r = await api("/api/databases", { method: "POST", body: {
          name: $("#mDbName").value, createUser: $("#mDbUser").checked, generatePassword: true } });
        closeModal();
        if (r.password) showSecretModal("Database created", [
          ["Database", r.database], ["Username", r.username], ["Password", r.password],
          ["Host", r.host + ":" + r.port]]);
        else toast(r.warning || r.message);
        screenDatabases();
      } catch (e) { toast(e.message); }
    };
  };
  $("#addUserBtn").onclick = () => {
    openModal(`<h2>Add Database User</h2>
      <label>Username<input id="mUserName" placeholder="myapp_user"></label>
      <label>Grant access to database (optional)<select id="mUserDb">
        <option value="">— none —</option>
        ${(d.databases || []).map(db => `<option>${esc(db.name || db)}</option>`).join("")}</select></label>
      <p class="muted small">A strong password is generated and shown once.</p>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mCreate">Create User</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mCreate").onclick = async () => {
      try {
        const r = await api("/api/databases/users", { method: "POST", body: {
          username: $("#mUserName").value, generatePassword: true, database: $("#mUserDb").value } });
        closeModal();
        showSecretModal("User created", [["Username", r.username], ["Password", r.password],
          ["Host", r.host + ":" + r.port]]);
        if (r.warning) toast(r.warning);
        screenDatabases();
      } catch (e) { toast(e.message); }
    };
  };
  document.querySelectorAll("[data-dbdel]").forEach(b => b.onclick = async () => {
    if (!confirm("Delete database " + b.dataset.dbdel + "? All its data will be lost.")) return;
    try { await api("/api/databases/" + encodeURIComponent(b.dataset.dbdel), { method: "DELETE" });
      toast("Database deleted"); screenDatabases(); } catch (e) { toast(e.message); }
  });
  document.querySelectorAll("[data-dbgrant]").forEach(b => b.onclick = () => {
    openModal(`<h2>Grant access to ${esc(b.dataset.dbgrant)}</h2>
      <label>User<select id="mGrantUser">${(d.users || []).map(u =>
        `<option>${esc(u.user)}</option>`).join("")}</select></label>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn" id="mRevoke">Revoke</button>
      <button class="btn primary" id="mGrant">Grant</button></div>`);
    $("#mCancel").onclick = closeModal;
    const act = async revoke => {
      try {
        const r = await api("/api/databases/grant", { method: "POST", body: {
          username: $("#mGrantUser").value, database: b.dataset.dbgrant, revoke } });
        closeModal(); toast(r.message); screenDatabases();
      } catch (e) { toast(e.message); }
    };
    $("#mGrant").onclick = () => act(false);
    $("#mRevoke").onclick = () => act(true);
  });
  document.querySelectorAll("[data-userpkg]").forEach(b => b.onclick = async () => {
    let pkgs = [];
    try { pkgs = (await api("/api/packages")).packages || []; } catch {}
    openModal(`<h2>Package — ${esc(b.dataset.userpkg)}</h2>
      <label>Package<select id="mPkg"><option value="">No package</option>
        ${pkgs.map(p => `<option value="${esc(p.name)}" ${p.name === b.dataset.pkg ? "selected" : ""}>${esc(p.name)}</option>`).join("")}</select></label>
      ${pkgs.length ? "" : `<p class="muted small">No packages yet — create one in Admin → Packages.</p>`}
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mSave">Save Package</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mSave").onclick = async () => {
      try {
        await api("/api/users/" + encodeURIComponent(b.dataset.userpkg), { method: "PATCH",
          body: { package: $("#mPkg").value } });
        closeModal(); toast("Package saved"); screenUsers();
      } catch (e) { toast(e.message); }
    };
  });
  document.querySelectorAll("[data-userdel]").forEach(b => b.onclick = async () => {
    if (!confirm("Delete database user " + b.dataset.userdel + "?")) return;
    try { await api("/api/databases/users/" + encodeURIComponent(b.dataset.userdel), { method: "DELETE" });
      toast("User deleted"); screenDatabases(); } catch (e) { toast(e.message); }
  });
  document.querySelectorAll("[data-userpass]").forEach(b => b.onclick = async () => {
    if (!confirm("Generate a new password for " + b.dataset.userpass + "? Apps using the old password will break.")) return;
    try {
      const r = await api("/api/databases/users/" + encodeURIComponent(b.dataset.userpass) + "/password",
        { method: "POST", body: { generatePassword: true } });
      showSecretModal("Password changed", [["Username", r.username], ["New password", r.password]]);
    } catch (e) { toast(e.message); }
  });
}

async function screenEmail() {
  $("#main").innerHTML = head("Email", "Loading…");
  let d;
  try { d = await api("/api/email"); }
  catch (e) { $("#main").innerHTML = head("Email", "") + `<div class="card error">${esc(e.message)}</div>`; return; }
  const stack = d.stack || {};
  const webmail = d.webmail || {};
  const mbRows = (d.mailboxes || []).map(m => `<tr>
    <td><b>${esc(m.address)}</b><br><span class="muted small">${esc(m.hashScheme)}</span></td>
    ${isAdmin() ? `<td>${esc(m.owner || "")}</td>` : ""}
    <td>${m.quotaMb ? m.quotaMb + " MB" : "Unlimited"}</td>
    <td><span class="pill ${m.status === "active" ? "" : "warn"}">${esc(m.status)}</span></td>
    <td><div class="row-actions">
      <button class="btn small primary" data-mbwebmail="${m.id}">📬 Webmail</button>
      <button class="btn small" data-mbpass="${m.id}" data-addr="${esc(m.address)}">Password</button>
      <button class="btn small" data-mbtoggle="${m.id}" data-status="${m.status}">${m.status === "active" ? "Suspend" : "Activate"}</button>
      <button class="btn small danger" data-mbdel="${m.id}" data-addr="${esc(m.address)}">Delete</button>
    </div></td></tr>`).join("");
  const fwdRows = (d.forwarders || []).map(f => `<tr>
    <td class="mono">${esc(f.source)}</td><td>→</td><td class="mono">${esc(f.dest)}</td>
    <td><button class="btn small danger" data-fwddel="${f.id}">Delete</button></td></tr>`).join("");
  $("#main").innerHTML = `
    ${head("Email", "Mailboxes, forwarders, DNS records",
      `<button class="btn" id="addFwdBtn">+ Forwarder</button>
       <button class="btn primary" id="addMailboxBtn">+ Create Mailbox</button>`)}
    <div class="card"><h2>Mail Server</h2>
      <span class="pill ${stack.postfixInstalled ? "" : "gray"}">Postfix ${stack.postfixInstalled ? "installed" : "not installed"}</span>
      <span class="pill ${stack.dovecotInstalled ? "" : "gray"}">Dovecot ${stack.dovecotInstalled ? "installed" : "not installed"}</span>
      <span class="pill ${webmail.installed ? "" : "gray"}">Webmail ${webmail.installed ? "installed" : "not installed"}</span>
      ${webmail.installed ? `<a class="btn small" href="${esc(webmail.url)}" target="_blank" rel="noopener">Open Webmail</a>` : ""}
      <p class="muted">${esc(d.stackNote)}</p>
      ${webmail.installed ? "" : `<p class="muted small">${esc(webmail.note || "")}</p>`}
    </div>
    <div class="card"><h2>Email Accounts</h2>
      ${d.mailboxes.length ? `<table><thead><tr><th>Address</th>${isAdmin() ? "<th>Owner</th>" : ""}<th>Quota</th><th>Status</th><th>Actions</th></tr></thead>
        <tbody>${mbRows}</tbody></table>` : `<div class="empty">No mailboxes yet.</div>`}
    </div>
    <div class="card"><h2>Forwarders</h2>
      ${d.forwarders.length ? `<table><thead><tr><th>Source</th><th></th><th>Destination</th><th></th></tr></thead>
        <tbody>${fwdRows}</tbody></table>` : `<div class="empty">No forwarders yet.</div>`}
    </div>
    <div class="card"><h2>DNS Records (MX / SPF / DKIM / DMARC)</h2>
      <div class="toolbar">
        <select id="dnsDomain">${(d.domains || []).map(x => `<option>${esc(x)}</option>`).join("")}</select>
        <button class="btn primary" id="dnsLoad" ${d.domains.length ? "" : "disabled"}>Show records</button>
      </div>
      <div id="dnsSlot"><p class="muted">Pick a domain to get copy-ready records. Add them at your DNS provider.</p></div>
    </div>`;
  $("#addMailboxBtn").onclick = () => {
    openModal(`<h2>Create Mailbox</h2>
      <label>Email address<input id="mAddr" placeholder="info@example.com"></label>
      <label>Quota (MB, 0 = unlimited)<input id="mQuota" type="number" value="1024" min="0"></label>
      <p class="muted small">A strong password is generated and shown once.</p>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mCreate">Create Mailbox</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mCreate").onclick = async () => {
      try {
        const r = await api("/api/email/mailboxes", { method: "POST", body: {
          address: $("#mAddr").value, generatePassword: true,
          quotaMb: parseInt($("#mQuota").value || "0", 10) } });
        closeModal();
        if (r.password) showSecretModal("Mailbox created", [
          ["Address", r.mailbox.address], ["Password", r.password]]);
        toast(r.configMessage);
        screenEmail();
      } catch (e) { toast(e.message); }
    };
  };
  $("#addFwdBtn").onclick = () => {
    openModal(`<h2>Create Forwarder</h2>
      <label>Source address<input id="mSrc" placeholder="sales@example.com"></label>
      <label>Forward to<input id="mDst" placeholder="you@gmail.com"></label>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mCreate">Create</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mCreate").onclick = async () => {
      try {
        const r = await api("/api/email/forwarders", { method: "POST", body: {
          source: $("#mSrc").value, dest: $("#mDst").value } });
        closeModal(); toast(r.message); screenEmail();
      } catch (e) { toast(e.message); }
    };
  };
  document.querySelectorAll("[data-mbwebmail]").forEach(b => b.onclick = async () => {
    try {
      const r = await api("/api/email/mailboxes/" + b.dataset.mbwebmail + "/webmail", { method: "POST", body: {} });
      window.open(r.url, "_blank");
    } catch (e) { toast(e.message); }
  });
  document.querySelectorAll("[data-mbtoggle]").forEach(b => b.onclick = async () => {
    try {
      await api("/api/email/mailboxes/" + b.dataset.mbtoggle, { method: "PATCH",
        body: { status: b.dataset.status === "active" ? "suspended" : "active" } });
      screenEmail();
    } catch (e) { toast(e.message); }
  });
  document.querySelectorAll("[data-mbpass]").forEach(b => b.onclick = async () => {
    if (!confirm("Generate a new password for " + b.dataset.addr + "?")) return;
    try {
      const r = await api("/api/email/mailboxes/" + b.dataset.mbpass, { method: "PATCH",
        body: { generatePassword: true } });
      if (r.password) showSecretModal("Password changed", [
        ["Address", b.dataset.addr], ["New password", r.password]]);
    } catch (e) { toast(e.message); }
  });
  document.querySelectorAll("[data-mbdel]").forEach(b => b.onclick = () => {
    openModal(`<h2>Delete ${esc(b.dataset.addr)}?</h2>
      <p class="muted">The mailbox record is removed. Stored mail stays unless you delete it too.</p>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn" id="mDelKeep">Delete, keep mail</button>
      <button class="btn danger" id="mDelMail">Delete with mail</button></div>`);
    $("#mCancel").onclick = closeModal;
    const del = async withMail => {
      try {
        await api(`/api/email/mailboxes/${b.dataset.mbdel}?deleteMail=${withMail}`, { method: "DELETE" });
        closeModal(); toast("Mailbox deleted"); screenEmail();
      } catch (e) { toast(e.message); }
    };
    $("#mDelKeep").onclick = () => del(false);
    $("#mDelMail").onclick = () => del(true);
  });
  document.querySelectorAll("[data-fwddel]").forEach(b => b.onclick = async () => {
    try { await api("/api/email/forwarders/" + b.dataset.fwddel, { method: "DELETE" });
      toast("Forwarder deleted"); screenEmail(); } catch (e) { toast(e.message); }
  });
  const dnsLoad = $("#dnsLoad");
  if (dnsLoad) dnsLoad.onclick = async () => {
    try {
      const r = await api("/api/email/dns?domain=" + encodeURIComponent($("#dnsDomain").value));
      $("#dnsSlot").innerHTML = `
        <table><thead><tr><th>Type</th><th>Name</th><th>Value</th><th></th></tr></thead><tbody>
        ${r.records.map(rec => `<tr><td><span class="pill">${esc(rec.type)}</span></td>
          <td class="mono">${esc(rec.name)}</td>
          <td><span class="mono small" style="word-break:break-all">${esc(rec.value)}</span>
            <br><span class="muted small">${esc(rec.note)}</span></td>
          <td>${copyBtn(rec.value)}</td></tr>`).join("")}
        </tbody></table>
        <p class="muted small">${esc(r.guidance)}</p>`;
      wireCopyButtons($("#dnsSlot"));
    } catch (e) { toast(e.message); }
  };
}

async function screenSSL() {
  $("#main").innerHTML = head("SSL / Security", "Loading certificates…");
  let d;
  try { d = await api("/api/ssl"); }
  catch (e) { $("#main").innerHTML = head("SSL / Security", "") + `<div class="card error">${esc(e.message)}</div>`; return; }
  const rows = (d.certificates || []).map(c => `<tr>
    <td><b>${esc(c.domain)}</b></td>
    <td><span class="pill ${c.status === "active" ? "" : c.status === "not issued" ? "gray" : "warn"}">${esc(c.status)}${c.type ? " · " + esc(c.type) : ""}</span></td>
    <td>${c.issuer ? esc(c.issuer) : "—"}<br><span class="muted small">${c.expiresAt
      ? "expires " + esc(c.expiresAt.slice(0, 10)) + " (" + c.daysLeft + " days left)" : ""}</span></td>
    <td><label style="margin:0;font-weight:400"><input type="checkbox" data-force="${c.siteId}"
      ${c.forceHttps ? "checked" : ""} style="width:auto"> Force HTTPS</label></td>
    <td><div class="row-actions">
      <button class="btn small primary" data-le="${c.siteId}" data-domain="${esc(c.domain)}">Let's Encrypt</button>
      <button class="btn small" data-self="${c.siteId}">Self-signed</button>
      ${c.type === "letsencrypt" ? `<button class="btn small" data-renew="${c.siteId}">Renew</button>` : ""}
      ${c.type ? `<button class="btn small danger" data-ssldel="${c.siteId}">Remove</button>` : ""}
    </div></td></tr>`).join("");
  $("#main").innerHTML = head("SSL / Security", "Certificates and server protection") + `
    <div class="card"><h2>SSL/TLS Status</h2>
      <p>${d.certbotInstalled
        ? `<span class="pill">certbot installed</span>`
        : `<span class="pill warn">certbot not installed</span>
           <span class="muted">Let's Encrypt issuance will fail honestly until certbot is installed
           (the PexoraPanel installer installs it). Self-signed works without it.</span>`}
      <span class="pill ${d.panelTLS ? "" : "warn"}">Panel ${d.panelTLS ? "HTTPS" : "HTTP"}</span></p>
      ${d.certificates.length ? `<table><thead><tr><th>Domain</th><th>Certificate</th><th>Issuer / Expiry</th><th>Redirect</th><th>Actions</th></tr></thead>
        <tbody>${rows}</tbody></table>` : `<div class="empty">No websites yet — add one first.</div>`}
      <p class="muted small">${esc(d.autoRenewNote)} Real Let's Encrypt issuance needs the domain's
      DNS pointing to this server and port 80 open.</p>
    </div>
    <div id="svcSlot"></div>`;
  document.querySelectorAll("[data-le]").forEach(b => b.onclick = () => {
    openModal(`<h2>Issue Let's Encrypt for ${esc(b.dataset.domain)}</h2>
      <p class="muted">Uses certbot webroot validation. The domain (and www) must resolve to
      this server and port 80 must be reachable from the internet.</p>
      <label>Contact email (optional)<input id="mEmail" placeholder="admin@${esc(b.dataset.domain)}"></label>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mIssue">Issue Certificate</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mIssue").onclick = async () => {
      const email = $("#mEmail").value;
      closeModal(); toast("Running certbot…");
      try {
        const r = await api(`/api/websites/${b.dataset.le}/ssl/letsencrypt`,
          { method: "POST", body: { email } });
        toast(r.message + " — " + r.nginxMessage); screenSSL();
      } catch (e) { toast(e.message); }
    };
  });
  document.querySelectorAll("[data-self]").forEach(b => b.onclick = async () => {
    try {
      const r = await api(`/api/websites/${b.dataset.self}/ssl/self-signed`, { method: "POST", body: {} });
      toast(r.message); screenSSL();
    } catch (e) { toast(e.message); }
  });
  document.querySelectorAll("[data-renew]").forEach(b => b.onclick = async () => {
    toast("Running certbot renew…");
    try {
      const r = await api(`/api/websites/${b.dataset.renew}/ssl/renew`, { method: "POST", body: {} });
      toast(r.message); screenSSL();
    } catch (e) { toast(e.message); }
  });
  document.querySelectorAll("[data-ssldel]").forEach(b => b.onclick = async () => {
    if (!confirm("Remove this certificate record? Force HTTPS will be turned off.")) return;
    try {
      const r = await api(`/api/websites/${b.dataset.ssldel}/ssl`, { method: "DELETE" });
      toast(r.message); screenSSL();
    } catch (e) { toast(e.message); }
  });
  document.querySelectorAll("[data-force]").forEach(cb => cb.onchange = async () => {
    try {
      const r = await api(`/api/websites/${cb.dataset.force}/ssl/force-https`,
        { method: "POST", body: { enabled: cb.checked } });
      toast(r.message + " — " + r.nginxMessage);
    } catch (e) { toast(e.message); cb.checked = !cb.checked; }
  });
  $("#svcSlot").innerHTML = await servicesCard();
}


// ---------- Cron (real in v0.3) ----------
async function screenCron() {
  $("#main").innerHTML = head("Cron Jobs", "Loading…");
  let d;
  try { d = await api("/api/cron"); }
  catch (e) { $("#main").innerHTML = head("Cron Jobs", "") + `<div class="card error">${esc(e.message)}</div>`; return; }
  const rows = (d.jobs || []).map(j => `<tr>
    <td><b>${esc(j.label || "(no label)")}</b><br><span class="mono small">${esc(j.command)}</span>
      ${j.lastRunAt ? `<br><span class="muted small">last run ${esc(j.lastRunAt.replace("T"," ").slice(0,16))} UTC · exit ${esc(j.lastExit)}</span>` : ""}</td>
    ${isAdmin() ? `<td>${esc(j.owner)}</td>` : ""}
    <td><span class="mono">${esc(j.schedule)}</span><br><span class="muted small">${esc(j.human)}</span>
      ${j.nextRun ? `<br><span class="muted small">next: ${esc(j.nextRun.replace("T"," ").slice(0,16))} UTC</span>` : ""}</td>
    <td><span class="pill ${j.enabled ? "" : "gray"}">${j.enabled ? "enabled" : "disabled"}</span></td>
    <td><div class="row-actions">
      <button class="btn small" data-cronrun="${j.id}">Run now</button>
      <button class="btn small" data-crontoggle="${j.id}" data-enabled="${j.enabled}">${j.enabled ? "Disable" : "Enable"}</button>
      <button class="btn small" data-cronedit="${j.id}">Edit</button>
      <button class="btn small danger" data-crondel="${j.id}">Delete</button>
    </div></td></tr>`).join("");
  const presetBtns = (d.presets || []).map((pr, i) =>
    `<button class="btn small" data-preset="${i}">+ ${esc(pr.label)}</button>`).join(" ");
  $("#main").innerHTML = `
    ${head("Cron Jobs", "Scheduled tasks" + (isAdmin() ? " (all users)" : ""),
      `<button class="btn primary" id="addCronBtn">+ Add Cron Job</button>`)}
    <div class="card"><h2>Quick presets (one-click, editable after)</h2>
      <div class="row-actions">${presetBtns || '<span class="muted">Add a website first for WordPress/backup/cache presets.</span>'}</div>
    </div>
    <div class="card"><h2>Jobs</h2>
      ${d.jobs.length ? `<table><thead><tr><th>Job</th>${isAdmin() ? "<th>Owner</th>" : ""}<th>Schedule</th><th>Status</th><th>Actions</th></tr></thead>
        <tbody>${rows}</tbody></table>` : `<div class="empty">No cron jobs yet.</div>`}
      <p class="muted small">${esc(d.note)}</p>
    </div>`;
  const openCronModal = (job, preset) => {
    const j = job || preset || {label:"",schedule:"0 * * * *",command:"",email:""};
    openModal(`<h2>${job ? "Edit" : "Add"} Cron Job</h2>
      <label>Label<input id="mLabel" value="${esc(j.label || "")}" placeholder="Nightly backup"></label>
      <label>Schedule preset<select id="mPreset">
        <option value="">Custom (below)</option>
        <option value="* * * * *">Every minute</option>
        <option value="*/5 * * * *">Every 5 minutes</option>
        <option value="0 * * * *">Every hour</option>
        <option value="0 0 * * *">Every day at midnight</option>
        <option value="0 3 * * *">Every day at 03:00</option>
        <option value="0 0 * * 0">Every Sunday</option>
        <option value="0 0 1 * *">Monthly (1st)</option>
      </select></label>
      <label>Schedule (minute hour day month weekday)<input id="mSchedule" class="mono" value="${esc(j.schedule)}"></label>
      <p class="muted small" id="mHuman"></p>
      <label>Command<input id="mCommand" class="mono" value="${esc(j.command)}" placeholder="curl -fsS https://example.com/wp-cron.php"></label>
      <label>Email output to (optional)<input id="mEmail" value="${esc(j.email || "")}" placeholder="you@example.com"></label>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mSave">${job ? "Save" : "Create Job"}</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mPreset").onchange = e => { if (e.target.value) $("#mSchedule").value = e.target.value; };
    $("#mSave").onclick = async () => {
      const body = { label: $("#mLabel").value, schedule: $("#mSchedule").value,
        command: $("#mCommand").value, email: $("#mEmail").value };
      try {
        const r = job
          ? await api("/api/cron/" + job.id, { method: "PATCH", body })
          : await api("/api/cron", { method: "POST", body });
        closeModal(); toast((r.message || "Saved") + " — " + r.crontabMessage); screenCron();
      } catch (e) { toast(e.message); }
    };
  };
  $("#addCronBtn").onclick = () => openCronModal(null, null);
  document.querySelectorAll("[data-preset]").forEach(b => b.onclick = () =>
    openCronModal(null, d.presets[+b.dataset.preset]));
  document.querySelectorAll("[data-cronedit]").forEach(b => b.onclick = () =>
    openCronModal(d.jobs.find(j => j.id === b.dataset.cronedit), null));
  document.querySelectorAll("[data-crontoggle]").forEach(b => b.onclick = async () => {
    try {
      await api("/api/cron/" + b.dataset.crontoggle, { method: "PATCH",
        body: { enabled: b.dataset.enabled !== "true" } });
      screenCron();
    } catch (e) { toast(e.message); }
  });
  document.querySelectorAll("[data-crondel]").forEach(b => b.onclick = async () => {
    if (!confirm("Delete this cron job?")) return;
    try { await api("/api/cron/" + b.dataset.crondel, { method: "DELETE" });
      toast("Cron job deleted"); screenCron(); } catch (e) { toast(e.message); }
  });
  document.querySelectorAll("[data-cronrun]").forEach(b => b.onclick = async () => {
    try {
      const r = await api("/api/cron/" + b.dataset.cronrun + "/run", { method: "POST", body: {} });
      toast(r.message + (r.output ? ": " + r.output.slice(0, 120) : "")); screenCron();
    } catch (e) { toast(e.message); }
  });
}

// ---------- Users (admin) + My Account ----------
async function screenUsers() {
  if (!isAdmin()) { $("#main").innerHTML = head("Users", "") + `<div class="card">Admin only.</div>`; return; }
  $("#main").innerHTML = head("Users", "Loading…");
  let d;
  try { d = await api("/api/users"); }
  catch (e) { $("#main").innerHTML = head("Users", "") + `<div class="card error">${esc(e.message)}</div>`; return; }
  const usageBar = u => {
    const pct = u.diskLimitMb ? Math.min(100, (u.usage.diskUsedBytes/1048576)/u.diskLimitMb*100) : 0;
    return `${fmtBytes(u.usage.diskUsedBytes)}${u.diskLimitMb ? " / " + u.diskLimitMb + " MB" : " / ∞"}
      <div class="bar"><i style="width:${pct}%"></i></div>
      <span class="muted small">${u.usage.websites} sites · ${u.usage.databases} DB · ${u.usage.mailboxes} mail · ${u.usage.cronJobs} cron</span>`;
  };
  const rows = (d.users || []).map(u => `<tr>
    <td><b>${esc(u.username)}</b><br><span class="muted small">${esc(u.email || "")}</span></td>
    <td>${u.package ? `<span class="pill">📦 ${esc(u.package)}</span>` : `<span class="muted small">no package</span>`}</td>
    <td><span class="pill ${u.status === "active" ? "" : "warn"}">${esc(u.status)}</span>
      <br><span class="muted small">${esc(u.systemStatus)}</span></td>
    <td style="min-width:180px">${usageBar(u)}</td>
    <td><div class="row-actions">
      <button class="btn small" data-userpkg="${esc(u.username)}" data-pkg="${esc(u.package || "")}">Package</button>
      <button class="btn small" data-userlimits="${esc(u.username)}" data-disk="${u.diskLimitMb}" data-bw="${u.bandwidthLimitMb}">Limits</button>
      <button class="btn small" data-userpass="${esc(u.username)}">Reset password</button>
      <button class="btn small" data-usertoggle="${esc(u.username)}" data-status="${u.status}">${u.status === "active" ? "Suspend" : "Unsuspend"}</button>
      <button class="btn small danger" data-userdel="${esc(u.username)}">Delete</button>
    </div></td></tr>`).join("");
  $("#main").innerHTML = `
    ${head("Users", "Panel accounts with hosting packages",
      `<button class="btn primary" id="addUserBtn">+ Create User</button>`)}
    <div class="card">
      ${d.users.length ? `<table><thead><tr><th>User</th><th>Package</th><th>Status</th><th>Disk usage</th><th>Actions</th></tr></thead>
        <tbody>${rows}</tbody></table>` : `<div class="empty">No panel users yet. Create one — they get their own isolated websites, databases, email and cron.</div>`}
      <p class="muted small">${esc(d.note)}</p>
    </div>`;
  $("#addUserBtn").onclick = async () => {
    let pkgs = [];
    try { pkgs = (await api("/api/packages")).packages || []; } catch {}
    openModal(`<h2>Create User</h2>
      <label>Username<input id="mUsername" placeholder="rahim"></label>
      <label>Email (optional)<input id="mEmail" placeholder="rahim@example.com"></label>
      <label>Package<select id="mPkg"><option value="">No package (direct limits)</option>
        ${pkgs.map(p => `<option value="${esc(p.name)}">${esc(p.name)} — ${p.diskLimitMb ? p.diskLimitMb + " MB disk" : "∞ disk"}</option>`).join("")}</select></label>
      <label>Disk limit MB (0 = unlimited)<input id="mDisk" type="number" value="5120" min="0"></label>
      <label>Bandwidth limit MB (0 = unlimited, record-only)<input id="mBW" type="number" value="0" min="0"></label>
      <p class="muted small">A strong password is generated and shown once. Package limits override the direct limits below.</p>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mCreate">Create User</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mCreate").onclick = async () => {
      try {
        const r = await api("/api/users", { method: "POST", body: {
          username: $("#mUsername").value, email: $("#mEmail").value, generatePassword: true,
          diskLimitMb: +$("#mDisk").value, bandwidthLimitMb: +$("#mBW").value, package: $("#mPkg").value } });
        closeModal();
        if (r.password) showSecretModal("User created", [
          ["Username", r.user.username], ["Password", r.password],
          ["System user", r.systemMessage]]);
        else toast(r.message);
        screenUsers();
      } catch (e) { toast(e.message); }
    };
  };
  document.querySelectorAll("[data-usertoggle]").forEach(b => b.onclick = async () => {
    const next = b.dataset.status === "active" ? "suspended" : "active";
    try {
      await api("/api/users/" + encodeURIComponent(b.dataset.usertoggle),
        { method: "PATCH", body: { status: next } });
      toast("User " + next + (next === "suspended" ? " — login blocked, websites show suspended page" : ""));
      screenUsers();
    } catch (e) { toast(e.message); }
  });
  document.querySelectorAll("[data-userpass]").forEach(b => b.onclick = async () => {
    if (!confirm("Reset password for " + b.dataset.userpass + "? Their sessions will be signed out.")) return;
    try {
      const r = await api("/api/users/" + encodeURIComponent(b.dataset.userpass),
        { method: "PATCH", body: { generatePassword: true } });
      if (r.password) showSecretModal("Password reset", [
        ["Username", b.dataset.userpass], ["New password", r.password]]);
    } catch (e) { toast(e.message); }
  });
  document.querySelectorAll("[data-userlimits]").forEach(b => b.onclick = () => {
    openModal(`<h2>Limits — ${esc(b.dataset.userlimits)}</h2>
      <label>Disk limit MB (0 = unlimited)<input id="mDisk" type="number" value="${b.dataset.disk}" min="0"></label>
      <label>Bandwidth limit MB (0 = unlimited, record-only)<input id="mBW" type="number" value="${b.dataset.bw}" min="0"></label>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mSave">Save Limits</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mSave").onclick = async () => {
      try {
        await api("/api/users/" + encodeURIComponent(b.dataset.userlimits), { method: "PATCH",
          body: { diskLimitMb: +$("#mDisk").value, bandwidthLimitMb: +$("#mBW").value, package: $("#mPkg").value } });
        closeModal(); toast("Limits saved"); screenUsers();
      } catch (e) { toast(e.message); }
    };
  });
  document.querySelectorAll("[data-userdel]").forEach(b => b.onclick = async () => {
    if (!confirm("Delete user " + b.dataset.userdel + "? Their websites/mail/databases move to the admin; cron jobs are removed.")) return;
    try {
      const r = await api("/api/users/" + encodeURIComponent(b.dataset.userdel), { method: "DELETE" });
      toast(r.message); screenUsers();
    } catch (e) { toast(e.message); }
  });
}

async function screenPackages() {
  if (!isAdmin()) { $("#main").innerHTML = head("Packages", "") + `<div class="card">Admin only.</div>`; return; }
  $("#main").innerHTML = head("Packages", "Loading…");
  let d;
  try { d = await api("/api/packages"); }
  catch (e) { $("#main").innerHTML = head("Packages", "") + `<div class="card error">${esc(e.message)}</div>`; return; }
  const lim = v => v ? v : "∞";
  const rows = (d.packages || []).map(p => `<tr>
    <td><b>📦 ${esc(p.name)}</b><br><span class="muted small">${p.users} user(s)</span></td>
    <td>${p.diskLimitMb ? fmtBytes(p.diskLimitMb * 1048576) : "∞"}</td>
    <td>${p.bandwidthLimitMb ? fmtBytes(p.bandwidthLimitMb * 1048576) : "∞"}</td>
    <td>${lim(p.maxWebsites)} sites · ${lim(p.maxDatabases)} DB<br>
        <span class="muted small">${lim(p.maxEmail)} email · ${lim(p.maxFtp)} FTP</span></td>
    <td><div class="row-actions">
      <button class="btn small" data-pkgedit="${p.id}">Edit</button>
      <button class="btn small danger" data-pkgdel="${p.id}" data-name="${esc(p.name)}">Delete</button>
    </div></td></tr>`).join("");
  $("#main").innerHTML = `
    ${head("Packages", "Hosting packages — assign to users, limits enforced automatically",
      `<button class="btn primary" id="addPkgBtn">+ Create Package</button>`)}
    <div class="card">
      ${d.packages.length ? `<table><thead><tr><th>Package</th><th>Disk</th><th>Bandwidth</th><th>Limits</th><th>Actions</th></tr></thead>
        <tbody>${rows}</tbody></table>`
        : `<div class="empty">No packages yet. Create one — e.g. Starter, Business, Pro — then assign it when creating a user.</div>`}
      <p class="muted small">0 = unlimited. Editing a package re-applies its limits to every user on it.</p>
    </div>`;
  const pkgModal = p => {
    const v = p || {name:"", diskLimitMb:5120, bandwidthLimitMb:0, maxWebsites:5, maxDatabases:5, maxEmail:10, maxFtp:5};
    openModal(`<h2>${p ? "Edit" : "Create"} Package</h2>
      <label>Package name<input id="mName" value="${esc(v.name)}" placeholder="Starter"></label>
      <label>Disk limit MB (0 = unlimited)<input id="mDisk" type="number" value="${v.diskLimitMb}" min="0"></label>
      <label>Bandwidth limit MB (0 = unlimited)<input id="mBW" type="number" value="${v.bandwidthLimitMb}" min="0"></label>
      <label>Max websites (0 = unlimited)<input id="mSites" type="number" value="${v.maxWebsites}" min="0"></label>
      <label>Max databases<input id="mDB" type="number" value="${v.maxDatabases}" min="0"></label>
      <label>Max email accounts<input id="mMail" type="number" value="${v.maxEmail}" min="0"></label>
      <label>Max FTP accounts<input id="mFTP" type="number" value="${v.maxFtp}" min="0"></label>
      <p class="error" id="mErr"></p>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mSave">${p ? "Save" : "Create"} Package</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mSave").onclick = async () => {
      const body = { name: $("#mName").value, diskLimitMb: +$("#mDisk").value,
        bandwidthLimitMb: +$("#mBW").value, maxWebsites: +$("#mSites").value,
        maxDatabases: +$("#mDB").value, maxEmail: +$("#mMail").value, maxFtp: +$("#mFTP").value };
      try {
        if (p) await api("/api/packages/" + p.id, { method: "PATCH", body });
        else await api("/api/packages", { method: "POST", body });
        closeModal(); toast("Package saved"); screenPackages();
      } catch (e) { $("#mErr").textContent = e.message; }
    };
  };
  $("#addPkgBtn").onclick = () => pkgModal(null);
  document.querySelectorAll("[data-pkgedit]").forEach(b => b.onclick = () =>
    pkgModal(d.packages.find(p => p.id === b.dataset.pkgedit)));
  document.querySelectorAll("[data-pkgdel]").forEach(b => b.onclick = async () => {
    if (!confirm("Delete package " + b.dataset.name + "?")) return;
    try { await api("/api/packages/" + b.dataset.pkgdel, { method: "DELETE" });
      toast("Package deleted"); screenPackages(); } catch (e) { toast(e.message); }
  });
}

async function screenAccount() {
  $("#main").innerHTML = head("My Account", "Loading…");
  let d;
  try { d = await api("/api/account"); }
  catch (e) { $("#main").innerHTML = head("My Account", "") + `<div class="card error">${esc(e.message)}</div>`; return; }
  const u = d.usage || {};
  const pct = d.diskLimitMb ? Math.min(100, (u.diskUsedBytes/1048576)/d.diskLimitMb*100) : 0;
  $("#main").innerHTML = `
    ${head("My Account", d.username + " · " + d.role)}
    <div class="card"><h2>Account</h2>
      <div class="kv"><span>Username</span><span>${esc(d.username)}</span></div>
      <div class="kv"><span>Role</span><span>${esc(d.role)}</span></div>
      ${d.email ? `<div class="kv"><span>Email</span><span>${esc(d.email)}</span></div>` : ""}
      ${d.systemStatus ? `<div class="kv"><span>Linux system user</span><span>${esc(d.systemStatus)}</span></div>` : ""}
      <div class="kv"><span>Two-factor (TOTP)</span><span>${d.twoFactor.enabled ? "Enabled ✅" : "Not enabled"}</span></div>
    </div>
    <div class="card"><h2>Usage vs limits</h2>
      <div class="stat-row"><div class="top"><span>Disk</span><b>${fmtBytes(u.diskUsedBytes)}${d.diskLimitMb ? " / " + d.diskLimitMb + " MB" : " / unlimited"}</b></div>
      <div class="bar"><i style="width:${pct}%"></i></div></div>
      <div class="kv"><span>Websites</span><span>${u.websites}</span></div>
      <div class="kv"><span>Databases</span><span>${u.databases}</span></div>
      <div class="kv"><span>Mailboxes</span><span>${u.mailboxes}</span></div>
      <div class="kv"><span>Cron jobs</span><span>${u.cronJobs}</span></div>
      <div class="kv"><span>Bandwidth limit</span><span>${d.bandwidthLimitMb ? d.bandwidthLimitMb + " MB" : "unlimited"}</span></div>
    </div>
    <div class="card"><h2>Two-factor authentication</h2>
      <p class="muted">Authenticator app (TOTP) + one-time recovery codes.</p>
      ${d.twoFactor.enabled
        ? `<label>Current password<input id="tfPass" type="password"></label>
           <label>2FA code<input id="tfCode" inputmode="numeric"></label>
           <button class="btn danger" id="tfDisable">Disable 2FA</button>`
        : `<label>Current password<input id="tfPass" type="password"></label>
           <button class="btn primary" id="tfEnroll">Set up 2FA</button>
           <div id="tfEnrollBox"></div>`}
    </div>
    <div class="card"><h2>Change password</h2>
      <label>Current password<input id="curPass" type="password" autocomplete="current-password"></label>
      <label>New password<input id="newPass" type="password" autocomplete="new-password"></label>
      <button class="btn primary" id="changePassBtn">Change Password</button>
    </div>`;
  const tfEnroll = $("#tfEnroll");
  if (tfEnroll) tfEnroll.onclick = async () => {
    try {
      const r = await api("/api/account/2fa/enroll", {method:"POST", body:{password: $("#tfPass").value}});
      $("#tfEnrollBox").innerHTML = `<p class="muted">${esc(r.message)}</p>
        <div class="kv"><span>Secret</span><span class="mono">${esc(r.secret)}</span></div>
        <div class="kv"><span>otpauth URI</span><span class="mono small">${esc(r.otpauthUri)}</span></div>
        <label>Code from app<input id="tfVerifyCode" inputmode="numeric"></label>
        <button class="btn primary" id="tfVerify">Verify & Enable</button>`;
      $("#tfVerify").onclick = async () => {
        try {
          const v = await api("/api/account/2fa/verify", {method:"POST", body:{code: $("#tfVerifyCode").value}});
          showSecretModal("2FA enabled — recovery codes",
            v.recoveryCodes.map((c,i) => ["Code " + (i+1), c]));
          screenAccount();
        } catch(e) { toast(e.message); } };
    } catch(e) { toast(e.message); } };
  const tfDisable = $("#tfDisable");
  if (tfDisable) tfDisable.onclick = async () => {
    try { const r = await api("/api/account/2fa/disable", {method:"POST",
      body:{password: $("#tfPass").value, code: $("#tfCode").value}});
      toast(r.message); screenAccount(); } catch(e) { toast(e.message); } };
  $("#changePassBtn").onclick = async () => {
    try {
      const r = await api("/api/account/password", { method: "POST", body: {
        currentPassword: $("#curPass").value, newPassword: $("#newPass").value } });
      toast(r.message); $("#curPass").value = ""; $("#newPass").value = "";
    } catch (e) { toast(e.message); }
  };
}

function screenTerminal() {
  const enabled = me.terminalEnabled;
  $("#main").innerHTML = head("Terminal", enabled
    ? "Admin shell — runs as the panel service user"
    : "Disabled in panel settings") + `
    <div class="card term-card">
      ${enabled ? "" : `<div class="notice">Terminal is <b>off</b>. Set
        <span class="mono">PEXORA_TERMINAL=1</span> in the panel env and restart the service.</div><br>`}
      <pre class="term" id="termOut">PexoraPanel Terminal — type a command and press Enter. Try: whoami, ls -la, df -h, systemctl status nginx
</pre>
      <div class="term-input-row">
        <span class="term-prompt" id="termPrompt">$</span>
        <input id="termCmd" class="mono term-input" placeholder="type command…" autocomplete="off"
          spellcheck="false" ${enabled ? "" : "disabled"}>
      </div>
      <p class="muted small">↑/↓ history · cd works between commands · 30s timeout per command · every command is audit-logged</p>
    </div>`;
  if (!enabled) return;
  let cwd = "", hist = [], hi = -1;
  const out = $("#termOut"), input = $("#termCmd");
  const scroll = () => { out.scrollTop = out.scrollHeight; };
  input.focus();
  input.onkeydown = async e => {
    if (e.key === "ArrowUp") { e.preventDefault(); if (hi > 0) input.value = hist[--hi] || ""; return; }
    if (e.key === "ArrowDown") { e.preventDefault(); if (hi < hist.length - 1) input.value = hist[++hi] || ""; else { hi = hist.length; input.value = ""; } return; }
    if (e.key !== "Enter") return;
    const cmd = input.value.trim();
    if (!cmd) return;
    hist.push(cmd); hi = hist.length;
    input.value = "";
    if (cmd === "clear") { out.textContent = ""; return; }
    out.textContent += (cwd || "~") + " $ " + cmd + "\n";
    scroll();
    input.disabled = true;
    try {
      const r = await api("/api/terminal", { method: "POST", body: { command: cmd, cwd } });
      cwd = r.cwd || cwd;
      $("#termPrompt").textContent = (cwd.split("/").pop() || "/") + " $";
      if (r.output) out.textContent += r.output.endsWith("\n") ? r.output : r.output + "\n";
    } catch (err) { out.textContent += err.message + "\n"; }
    input.disabled = false;
    input.focus();
    scroll();
  };
}
async function screenAdmin() {
  if (!isAdmin()) { $("#main").innerHTML = head("Admin / WHM", "") + `<div class="card">Admin only.</div>`; return; }
  $("#main").innerHTML = head("Home", "Loading server…");
  let d, users, pkgs, svc;
  try {
    [d, users, pkgs, svc] = await Promise.all([
      api("/api/dashboard"), api("/api/users"), api("/api/packages"), api("/api/services")]);
  } catch (e) { $("#main").innerHTML = head("Home", "") + `<div class="card error">${esc(e.message)}</div>`; return; }
  const m = d.metrics;
  const services = svc.services || [];
  const failed = services.filter(x => x.status !== "active");
  const fav = [
    ["👥", "List Accounts", "See every hosting account and open its details.", "users"],
    ["➕", "Create a New Account", "Set up hosting for a new domain.", "users"],
    ["💚", "Service Status", "See whether every service is running.", "admin-svc"],
    ["🔄", "Restart Services", "Restart a service that has stopped responding.", "admin-svc"],
    ["🧭", "DNS Zone Manager", "Edit the DNS records of any domain on this server.", "dns"],
    ["📦", "Edit a Package", "Change the limits of a hosting plan.", "packages"],
    ["🔒", "Manage AutoSSL", "Give every website a free certificate and renew it automatically.", "ssl"],
    ["📬", "Mail Queue Manager", "See mailboxes, forwarders and webmail.", "email"],
  ];
  const tools = [
    ["⚙️", "Server Configuration", "Terminal, packages, migration, audit log and more.", "terminal"],
    ["🌐", "Networking Setup", "DNS zones, FTP accounts and IP blocker.", "dns"],
    ["🛠️", "Service Configuration", "Service manager, PHP, mail and security.", "admin-svc"],
    ["👤", "Account Functions", "Create, suspend, upgrade and delete accounts.", "users"],
    ["📦", "Packages", "Create hosting packages with limits.", "packages"],
    ["🚚", "Migration", "Import a cPanel full backup / cpmove archive.", "migration"],
    ["🦠", "Malware Scanner", "Scan websites and quarantine findings.", "scanner"],
    ["💾", "Backups", "Scheduled backups and restore.", "backups"],
    ["🚀", "Apps", "One-click Node, Python and Laravel apps.", "apps"],
    ["📜", "Audit Log", "Every admin action, recorded.", "audit"],
  ];
  const card = ([icon, name, desc, target]) => `
    <button class="whm-card" data-whm="${target}">
      <span class="whm-ico">${icon}</span>
      <span><b>${esc(name)}</b><br><span class="muted small">${esc(desc)}</span></span>
    </button>`;
  const bar = (label, pct, text) => `<div class="stat-row"><div class="top">
    <span>${esc(label)}</span><b>${esc(text)}</b></div>
    <div class="bar"><i style="width:${Math.min(100, Math.max(0, pct))}%"></i></div></div>`;
  $("#main").innerHTML = `
    <div class="whm-topbar">
      <div><span class="muted small">Username</span><br><b>${esc(me.username)}</b></div>
      <div><span class="muted small">Hostname</span><br><b>${esc(m.hostname)}</b></div>
      <div><span class="muted small">OS</span><br><b>${esc(m.os)}</b></div>
      <div><span class="muted small">Panel Version</span><br><b>${esc(m.panelVersion)}</b></div>
      <div style="flex:1"></div>
      <div><span class="muted small">Load Averages</span><br><b>${m.load1} ${m.load5} ${m.load15}</b></div>
      <span class="pill ${failed.length ? "warn" : ""}">${failed.length
        ? "⚠️ " + failed.length + " service(s) not active" : "● All services running"}</span>
    </div>
    <div class="whm-layout">
      <div>
        <h1 class="whm-h1">🏠 Home</h1>
        <h2>Important next steps</h2>
        <div class="whm-grid">
          <button class="whm-card accent" data-whm="packages"><span>
            <b>Create your first package</b><br>
            <span class="muted small">A package holds the limits that new accounts start with.</span></span></button>
          <button class="whm-card accent" data-whm="users"><span>
            <b>Create a hosting account</b><br>
            <span class="muted small">Add a user, assign a package, then add their website.</span></span></button>
          <button class="whm-card accent" data-whm="ssl"><span>
            <b>Issue SSL certificates</b><br>
            <span class="muted small">Free Let's Encrypt for every website, auto-renewed.</span></span></button>
          <button class="whm-card accent" data-whm="email"><span>
            <b>Set up email</b><br>
            <span class="muted small">Mailboxes with webmail auto-login from the panel.</span></span></button>
        </div>
        <h2>Favorites</h2>
        <div class="whm-grid">${fav.map(card).join("")}</div>
        <h2>Tools</h2>
        <div class="whm-grid">${tools.map(card).join("")}</div>
        <div id="svcSlot"></div>
      </div>
      <aside>
        <div class="card"><h2>Statistics</h2>
          <div class="kv"><span>Primary IP Address</span><b>${esc(m.ip || "—")}</b></div>
          <div class="kv"><span>Accounts</span><span>${(users.users || []).length}</span></div>
          <div class="kv"><span>Domains</span><span>${d.counts.websites}</span></div>
          <div class="kv"><span>Packages</span><span>${(pkgs.packages || []).length}</span></div>
          <div class="kv"><span>Uptime</span><span>${fmtUptime(m.uptimeSeconds)}</span></div>
          ${bar("CPU", m.cpuPercent, m.cpuPercent + "%")}
          ${bar("Memory", m.memPercent, fmtBytes(m.memUsedMB * 1048576) + " / " + fmtBytes(m.memTotalMB * 1048576))}
          ${bar("Disk", m.diskPercent, m.diskUsedGB + " GB / " + m.diskTotalGB + " GB")}
        </div>
        <div class="card"><h2>Server Information</h2>
          <div class="kv"><span>Hostname</span><span>${esc(m.hostname)}</span></div>
          <div class="kv"><span>Operating System</span><span>${esc(m.os)}</span></div>
          <div class="kv"><span>CPU Cores</span><span>${m.cpuCount}</span></div>
          <div class="kv"><span>Panel</span><span>PexoraPanel v${esc(m.panelVersion)} (Free)</span></div>
        </div>
      </aside>
    </div>`;
  document.querySelectorAll("[data-whm]").forEach(b => b.onclick = () => {
    if (b.dataset.whm === "admin-svc") {
      document.querySelector("#svcSlot").scrollIntoView({ behavior: "smooth" });
    } else go(b.dataset.whm);
  });
  $("#svcSlot").innerHTML = await servicesCard();
}
async function screenExtras() {
  if (!isAdmin()) { $("#main").innerHTML = head("Extras", "") + `<div class="card">Admin only.</div>`; return; }
  $("#main").innerHTML = head("CloudLinux / LiteSpeed / WHMCS", "One-click add-ons");
  let d;
  try { d = await api("/api/admin/extras"); }
  catch (e) { $("#main").innerHTML += `<div class="card error">${esc(e.message)}</div>`; return; }
  const cl = d.cloudlinux, ls = d.litespeed;
  $("#main").innerHTML = head("CloudLinux / LiteSpeed / WHMCS", "One-click add-ons") + `
    <div class="whm-grid">
      <div class="card"><h2>🐧 CloudLinux OS</h2>
        <span class="pill ${cl.installed ? "" : "gray"}">${cl.installed ? "installed" : "not installed"}</span>
        <span class="pill ${cl.lve ? "" : "gray"}">LVE ${cl.lve ? "active" : "inactive"}</span>
        <p class="muted">LVE limits, CageFS, PHP Selector, MySQL Governor. ${esc(cl.note)}</p>
        <label>Licence key<input id="clKey" placeholder="CL-XXXXXX-XXXXXX"></label>
        <button class="btn primary" id="clInstall" ${cl.installed ? "disabled" : ""}>Convert to CloudLinux</button>
        <p class="muted small">Conversion runs cldeploy and needs a reboot after.</p></div>
      <div class="card"><h2>⚡ LiteSpeed / OpenLiteSpeed</h2>
        <span class="pill ${ls.installed ? "" : "gray"}">${ls.installed ? "installed" : "not installed"}</span>
        <span class="pill ${ls.status === "active" ? "" : "gray"}">${esc(ls.status)}</span>
        <p class="muted">High-performance web server with LSCache. ${esc(ls.note)}</p>
        <button class="btn primary" id="lsInstall">${ls.installed ? "Reinstall / Update" : "One-Click Install OpenLiteSpeed"}</button>
        <p class="muted small">Admin console: https://server-ip:7080</p></div>
      <div class="card"><h2>🧾 WHMCS Billing</h2>
        <p class="muted">${esc(d.whmcs.note)}</p>
        <label>Domain<input id="whmcsDomain" placeholder="billing.example.com"></label>
        <button class="btn primary" id="whmcsPrep">One-Click Prepare WHMCS</button>
        <p class="muted small">Creates the website + database, then upload WHMCS files to its public_html and open the domain to finish setup with your licence key.</p></div>
    </div>
    <h2>More One-Click Extras</h2>
    <div class="whm-grid">${(d.extras || []).map(x => `
      <div class="card"><h2>${esc(x.name)}</h2>
        <span class="pill ${x.status === "active" ? "" : "gray"}">${esc(x.status)}</span>
        ${x.licence ? `<label>Licence key (if any)<input id="key-${x.id}" placeholder="licence key"></label>` : ""}
        <button class="btn primary" data-extra="${x.id}">One-Click Install</button></div>`).join("")}
    </div>
    <div id="extraOut"></div>`;
  const out = (msg) => { $("#extraOut").innerHTML = `<div class="card"><pre class="term">${esc(msg)}</pre></div>`; };
  $("#lsInstall").onclick = async () => {
    if (!confirm("Install OpenLiteSpeed now?")) return;
    out("Installing OpenLiteSpeed… this can take a few minutes.");
    try { const r = await api("/api/admin/extras/litespeed", { method: "POST", body: {} });
      toast(r.message); out(r.message + "\n" + (r.output || "")); }
    catch (e) { out(e.message); }
  };
  $("#clInstall").onclick = async () => {
    const key = $("#clKey").value.trim();
    if (!key) { toast("Licence key din"); return; }
    if (!confirm("Convert this server to CloudLinux? Reboot needed after.")) return;
    out("Converting to CloudLinux… do not close this page.");
    try { const r = await api("/api/admin/extras/cloudlinux", { method: "POST", body: { licenceKey: key } });
      toast(r.message); out(r.message + "\n" + (r.output || "")); }
    catch (e) { out(e.message); }
  };
  document.querySelectorAll("[data-extra]").forEach(b => b.onclick = async () => {
    const id = b.dataset.extra;
    if (!confirm("Install " + id + " now?")) return;
    out("Installing " + id + "…");
    try {
      const keyEl = document.querySelector("#key-" + id);
      const r = await api("/api/admin/extras/" + id, { method: "POST",
        body: { licenceKey: keyEl ? keyEl.value.trim() : "" } });
      toast(r.message); out(r.message + "\n" + (r.output || ""));
    } catch (e) { out(e.message); }
  });
  $("#whmcsPrep").onclick = async () => {
    const domain = $("#whmcsDomain").value.trim();
    if (!domain) { toast("Domain din"); return; }
    try {
      const site = await api("/api/websites", { method: "POST", body: { domain, phpVersion: "8.3" } });
      const dbName = "whmcs_" + Math.random().toString(36).slice(2, 8);
      const db = await api("/api/databases", { method: "POST", body: { name: dbName, generatePassword: true } });
      out("WHMCS ready to upload:\nDomain: " + domain +
        "\nDatabase: " + (db.database?.name || dbName) +
        "\nDB user: " + (db.database?.user || "") +
        "\nDB password: " + (db.password || "(see Databases)") +
        "\n\nUpload WHMCS zip to File Manager > " + domain + " > public_html, extract, then open https://" + domain + "/install");
      toast("WHMCS prepared");
    } catch (e) { out(e.message); }
  };
}
function screenInstall() {
  $("#main").innerHTML = head("One-Click Install", "Install PexoraPanel on a fresh VPS") + `
    <div class="card"><h2>Install command (AlmaLinux 9 / Ubuntu 24.04)</h2>
      <code class="cmd">curl -sSL https://raw.githubusercontent.com/sovrabroy/pexorapanel/main/install.sh | sudo bash</code>
      <p class="muted">The installer sets up nginx, PHP-FPM, MariaDB, Redis, certbot, Postfix and
      Dovecot, installs the panel as a systemd service on port <b>2083</b> over HTTPS
      (self-signed until you add a real certificate), opens the firewall, and prints your admin
      password + login URL. Preview every step first with
      <span class="mono">bash install.sh --dry-run</span>.</p>
      <p class="muted small">Source and releases: github.com/sovrabroy/pexorapanel.
      Optional extras: --with-node, --with-python, --with-dns, --with-ftp, --with-clamav,
      --with-multiphp, --with-phpmyadmin, --with-webmail (append after bash -s --).</p>
    </div>`;
}
const SCREENS = { dashboard: screenDashboard, websites: screenWebsites, files: screenFiles,
  databases: screenDatabases, email: screenEmail, ssl: screenSSL, backups: screenBackups,
  cron: screenCron, terminal: screenTerminal, users: screenUsers, account: screenAccount, packages: screenPackages,
  admin: screenAdmin, extras: screenExtras, install: screenInstall, dns: screenDNS,
  migration: screenMigration, scanner: screenScanner, ftp: screenFTP, audit: screenAudit, apps: screenApps };

// ---------- Modal ----------
function openModal(html, wide) { const m = $("#modal"); m.innerHTML = html; m.classList.toggle("wide", !!wide); $("#modalWrap").classList.remove("hidden"); }
function closeModal() { $("#modalWrap").classList.add("hidden"); }
$("#modalWrap").addEventListener("click", e => { if (e.target.id === "modalWrap") closeModal(); });

// ---------- Boot / auth ----------
async function boot() {
  try {
    me = await api("/api/me");
    csrf = me.csrf;
    $("#loginView").classList.add("hidden");
    $("#appView").classList.remove("hidden");
    $("#whoami").textContent = me.username + " (" + (me.role || "admin") + ")";
    document.querySelector(".mode-switch").style.display =
      (isAdmin() && me.panel === "combined") ? "" : "none";
    if (me.panel === "admin") { mode = "admin"; document.body.classList.add("admin-mode"); }
    $("#easyToggle").textContent = easy ? "Easy" : "Pro";
    refreshBell();
    go(me.panel === "admin" ? "admin" : "dashboard");
  } catch {
    $("#appView").classList.add("hidden");
    $("#loginView").classList.remove("hidden");
  }
}
$("#loginForm").addEventListener("submit", async e => {
  e.preventDefault();
  $("#loginError").textContent = "";
  try {
    const r = await api("/api/login", { method: "POST",
      body: { username: $("#loginUser").value, password: $("#loginPass").value,
        totp: $("#loginTotp").value } });
    csrf = r.csrf;
    await document.addEventListener("click", async e => {
  const b = e.target.closest("[data-svcrestart]");
  if (!b) return;
  b.disabled = true; b.textContent = "Restarting…";
  try {
    const r = await api("/api/services/" + b.dataset.svcrestart + "/restart", { method: "POST", body: {} });
    toast(r.message); SCREENS[screen]();
  } catch (err) { toast(err.message); b.disabled = false; b.textContent = "Restart"; }
});
boot();
  } catch (err) {
    if (err.data && err.data.totpRequired) $("#totpLabel").classList.remove("hidden");
    $("#loginError").textContent = err.message;
  }
});
$("#logoutBtn").onclick = async () => {
  try { await api("/api/logout", { method: "POST", body: {} }); } catch {}
  csrf = ""; me = null; boot();
};
$("#hamburger").onclick = () => $("#sidebar").classList.toggle("open");
$("#darkToggle").onclick = () => document.body.classList.toggle("dark");
$("#langToggle").onclick = () => {
  lang = lang === "en" ? "bn" : "en";
  localStorage.setItem("pexora-lang", lang);
  renderSidebar(); SCREENS[screen]();
};
$("#easyToggle").onclick = () => {
  easy = !easy;
  localStorage.setItem("pexora-easy", easy ? "1" : "0");
  $("#easyToggle").textContent = easy ? "Easy" : "Pro";
  renderSidebar();
};
$("#modeUser").onclick = () => setMode("user");
$("#modeAdmin").onclick = () => setMode("admin");
function setMode(m) {
  mode = m;
  $("#modeUser").classList.toggle("active", m === "user");
  $("#modeAdmin").classList.toggle("active", m === "admin");
  go(m === "admin" ? "admin" : "dashboard");
}
$("#toolSearch").addEventListener("input", () => {
  if (screen !== "dashboard") go("dashboard");
  else applyToolSearch();
});
// WHM-style split: port 2087 is the admin panel, 2083 the user panel.
if (location.port === "2087") {
  document.title = "PexoraPanel Admin (WHM)";
  const sub = $("#loginSubtitle");
  if (sub) sub.textContent = "Admin Panel (WHM) — server administration sign in";
} else if (location.port === "2083") {
  document.title = "PexoraPanel — User Panel";
  const sub = $("#loginSubtitle");
  if (sub) sub.textContent = "User Panel — sign in to your hosting account";
}
boot();

// ---------- Notifications ----------
async function refreshBell() {
  try {
    const d = await api("/api/notifications");
    $("#bellCount").textContent = d.unread ? "(" + d.unread + ")" : "";
  } catch {}
}
$("#bellBtn").onclick = async () => {
  try {
    const d = await api("/api/notifications");
    openModal(`<h2>Notifications</h2>` + (d.notifications.length
      ? d.notifications.map(n => `<div class="kv"><span><b>${esc(n.title)}</b><br>
          <span class="muted small">${esc(n.body)} · ${esc(n.createdAt.slice(0,16).replace("T"," "))}</span></span>
          <span>${n.read ? "" : "●"}</span></div>`).join("")
      : `<p class="muted">No notifications.</p>`) +
      `<div class="modal-actions"><button class="btn" id="mRead">Mark all read</button>
       <button class="btn primary" id="mOk">Close</button></div>`);
    $("#mOk").onclick = closeModal;
    $("#mRead").onclick = async () => {
      await api("/api/notifications/read", {method:"POST", body:{}});
      closeModal(); refreshBell();
    };
  } catch(e) { toast(e.message); }
};

// ---------- DNS Zone Editor ----------
let dnsDomain = "";
async function screenDNS() {
  $("#main").innerHTML = head("DNS Zone Editor", "Loading zones…");
  let d;
  try { d = await api("/api/dns/zones"); }
  catch(e) { $("#main").innerHTML = head("DNS Zone Editor","") + `<div class="card error">${esc(e.message)}</div>`; return; }
  if (!d.zones.length) {
    $("#main").innerHTML = head("DNS Zone Editor","") +
      `<div class="card"><div class="empty">Add a website first — its DNS zone is created automatically.</div></div>`;
    return;
  }
  if (!dnsDomain || !d.zones.find(z => z.domain === dnsDomain)) dnsDomain = d.zones[0].domain;
  const z = d.zones.find(x => x.domain === dnsDomain);
  const rows = z.records.map(r => `<tr><td class="mono">${esc(r.name)}</td><td><span class="pill gray">${esc(r.type)}</span></td>
    <td class="mono small">${esc(r.type === "MX" ? r.priority + " " + r.value : r.value)}</td><td>${r.ttl}</td>
    <td><div class="row-actions"><button class="btn small" data-dns-edit="${r.id}">Edit</button>
    <button class="btn small danger" data-dns-del="${r.id}">Delete</button></div></td></tr>`).join("");
  $("#main").innerHTML = `
    ${head("DNS Zone Editor", "Zone status: " + z.status + " · serial " + z.serial,
      `<button class="btn" id="dnsExport">Export Zone</button>
       <button class="btn" id="dnsImport">Import Zone</button>
       <button class="btn primary" id="dnsAdd">+ Add Record</button>`)}
    <div class="card"><label>Domain<select id="dnsDomainSel">
      ${d.zones.map(x => `<option ${x.domain === dnsDomain ? "selected" : ""}>${esc(x.domain)}</option>`).join("")}
      </select></label>
      <table><thead><tr><th>Name</th><th>Type</th><th>Value</th><th>TTL</th><th>Actions</th></tr></thead>
      <tbody>${rows}</tbody></table></div>
    <div class="notice">Zone files are generated in the panel data directory and applied to BIND only
      with <span class="mono">PEXORA_APPLY_DNS=1</span>. If your DNS is at Cloudflare/your registrar,
      copy these records there instead — MX/SPF/DKIM/DMARC here match the Email screen.</div>`;
  $("#dnsDomainSel").onchange = e => { dnsDomain = e.target.value; screenDNS(); };
  $("#dnsExport").onclick = () => { window.location = "/api/dns/zones/" + dnsDomain + "/export"; };
  $("#dnsAdd").onclick = () => dnsRecordModal(null);
  $("#dnsImport").onclick = () => {
    openModal(`<h2>Import zone file — ${esc(dnsDomain)}</h2>
      <label>Zone file content<textarea id="mZone" rows="10" class="mono"></textarea></label>
      <label style="font-weight:400"><input type="checkbox" id="mReplace" style="width:auto"> Replace existing records</label>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mDo">Import</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mDo").onclick = async () => {
      try {
        const r = await api(`/api/dns/zones/${dnsDomain}/import`, {method:"POST",
          body:{content: $("#mZone").value, replace: $("#mReplace").checked}});
        closeModal();
        toast("Imported " + r.added + " records" + (r.errors.length ? "; errors: " + r.errors.join(" | ") : ""));
        screenDNS();
      } catch(e) { toast(e.message); } };
  };
  document.querySelectorAll("[data-dns-edit]").forEach(b => b.onclick = () =>
    dnsRecordModal(z.records.find(r => r.id === b.dataset.dnsEdit)));
  document.querySelectorAll("[data-dns-del]").forEach(b => b.onclick = async () => {
    try { const r = await api(`/api/dns/zones/${dnsDomain}/records/${b.dataset.dnsDel}`, {method:"DELETE"});
      toast("Record deleted. " + r.message); screenDNS(); } catch(e) { toast(e.message); } });
}
function dnsRecordModal(rec) {
  const r = rec || {name:"@", type:"A", value:"", ttl:3600, priority:10};
  openModal(`<h2>${rec ? "Edit" : "Add"} DNS Record — ${esc(dnsDomain)}</h2>
    <label>Name<input id="mName" value="${esc(r.name)}" placeholder="@, www, mail, _dmarc"></label>
    <label>Type<select id="mType">${["A","AAAA","CNAME","MX","TXT","NS","SRV","CAA","PTR"]
      .map(t => `<option ${t === r.type ? "selected" : ""}>${t}</option>`).join("")}</select></label>
    <label>Value<input id="mValue" value="${esc(r.value)}"></label>
    <label>Priority (MX only)<input id="mPrio" type="number" value="${r.priority || 10}"></label>
    <label>TTL<input id="mTTL" type="number" value="${r.ttl}"></label>
    <p class="error" id="mDnsError"></p>
    <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
    <button class="btn primary" id="mSave">Save Record</button></div>`);
  $("#mCancel").onclick = closeModal;
  $("#mSave").onclick = async () => {
    const body = {name: $("#mName").value, type: $("#mType").value, value: $("#mValue").value,
      priority: +$("#mPrio").value, ttl: +$("#mTTL").value};
    try {
      const res = rec
        ? await api(`/api/dns/zones/${dnsDomain}/records/${rec.id}`, {method:"PATCH", body})
        : await api(`/api/dns/zones/${dnsDomain}/records`, {method:"POST", body});
      closeModal(); toast("Record saved. " + res.message); screenDNS();
    } catch(e) { $("#mDnsError").textContent = e.message; toast(e.message); } };
}

// ---------- Migration ----------
async function screenMigration() {
  $("#main").innerHTML = head("Migration", "Import a cPanel full backup / cpmove archive");
  let d = {jobs: []};
  try { d = await api("/api/migration"); } catch(e) { toast(e.message); }
  const jobs = d.jobs.map(j => {
    const a = j.analysis || {};
    return `<div class="card"><h2>${esc(j.fileName)} <span class="pill ${j.status === "imported" ? "" : "warn"}">${esc(j.status)}</span></h2>
      <div class="kv"><span>cPanel user</span><span>${esc(a.cpUser || "-")}</span></div>
      <div class="kv"><span>Primary domain</span><span>${esc(a.primaryDomain || "-")}</span></div>
      <div class="kv"><span>Addons / subdomains</span><span>${esc((a.addonDomains||[]).join(", ") || "-")} / ${esc((a.subdomains||[]).join(", ") || "-")}</span></div>
      <div class="kv"><span>Databases</span><span>${esc((a.databases||[]).join(", ") || "-")}</span></div>
      <div class="kv"><span>Mailboxes</span><span>${(a.mailboxes||[]).length}</span></div>
      <div class="kv"><span>Cron jobs / DNS zones / FTP</span><span>${a.cronJobs||0} / ${(a.dnsZones||[]).length} / ${(a.ftpAccounts||[]).length}</span></div>
      <div class="kv"><span>Files</span><span>${a.files||0} (${fmtBytes(a.bytes||0)})</span></div>
      ${(a.conflicts||[]).map(c => `<div class="notice">⚠️ ${esc(c)}</div>`).join("")}
      ${(a.warnings||[]).map(c => `<p class="muted small">${esc(c)}</p>`).join("")}
      ${j.results ? `<h3>Import report</h3><table><thead><tr><th>Kind</th><th>Name</th><th>Status</th><th>Detail</th></tr></thead>
        <tbody>${j.results.map(r => `<tr><td>${esc(r.kind)}</td><td class="mono small">${esc(r.name)}</td>
        <td><span class="pill ${r.status === "ok" ? "" : r.status === "skipped" ? "gray" : "warn"}">${esc(r.status)}</span></td>
        <td class="small">${esc(r.detail || "")}</td></tr>`).join("")}</tbody></table>` : ""}
      ${j.resetList && j.resetList.length ? `<div class="notice"><b>Password reset needed:</b><br>${j.resetList.map(esc).join("<br>")}</div>` : ""}
      <div class="row-actions" style="margin-top:12px">
        <button class="btn primary" data-mig-import="${j.id}">Import…</button>
        <button class="btn danger" data-mig-del="${j.id}">Delete Job</button>
      </div></div>`;
  }).join("");
  $("#main").innerHTML = `
    ${head("Migration", "Upload → analyze → import. Nothing is imported until you confirm.")}
    <div class="card"><h2>Upload cPanel backup (.tar.gz)</h2>
      <input type="file" id="migFile" accept=".tar.gz,.tgz">
      <button class="btn primary" id="migUpload">Upload & Analyze</button>
      <p class="muted small">Full backup or cpmove archive. Extracted safely into a quarantine folder
      (traversal / symlink / zip-bomb protection). Mailbox & FTP passwords cannot migrate — fresh
      passwords are set and listed for reset.</p></div>
    ${jobs}`;
  $("#migUpload").onclick = async () => {
    const f = $("#migFile").files[0];
    if (!f) { toast("Choose a .tar.gz file first"); return; }
    const fd = new FormData(); fd.append("archive", f);
    toast("Uploading and analyzing…");
    try { const r = await api("/api/migration/upload", {method:"POST", body: fd});
      toast(r.message); screenMigration(); } catch(e) { toast(e.message); } };
  document.querySelectorAll("[data-mig-del]").forEach(b => b.onclick = async () => {
    try { await api("/api/migration/" + b.dataset.migDel, {method:"DELETE"});
      toast("Migration job deleted"); screenMigration(); } catch(e) { toast(e.message); } });
  document.querySelectorAll("[data-mig-import]").forEach(b => b.onclick = () => {
    openModal(`<h2>Import migration</h2>
      <label>Target panel user (blank = yourself)<input id="mTarget" placeholder="${esc(me.username)}"></label>
      <label>If website already exists<select id="mConflict">
        <option value="skip">Skip it</option><option value="rename">Import as migrated.&lt;domain&gt;</option>
      </select></label>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mDo">Start Import</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mDo").onclick = async () => {
      try { const r = await api(`/api/migration/${b.dataset.migImport}/import`, {method:"POST",
          body:{targetUser: $("#mTarget").value, conflict: $("#mConflict").value}});
        closeModal(); toast("Import finished — see report"); screenMigration();
      } catch(e) { toast(e.message); } };
  });
}

// ---------- Malware Scanner ----------
async function screenScanner() {
  const { websites } = await api("/api/websites");
  const d = await api("/api/scanner/scans");
  const q = await api("/api/scanner/quarantine");
  const last = d.scans[d.scans.length - 1];
  $("#main").innerHTML = `
    ${head("Malware Scanner", "Heuristic + signature scan" + (d.clamAvInstalled ? " + ClamAV" : " (ClamAV not installed)"))}
    <div class="card"><h2>Scan a website</h2>
      <label>Website<select id="scanSite">${websites.map(w =>
        `<option value="${w.id}">${esc(w.domain)}</option>`).join("")}</select></label>
      <button class="btn primary" id="scanBtn" ${websites.length ? "" : "disabled"}>Run Scan</button>
      <p class="muted small">Nothing is auto-deleted. False positives happen — quarantine files you
      do not recognise, restore from a clean backup if critical findings are real.</p>
      <div id="scanResult">${last ? scanReportHtml(last) : ""}</div></div>
    <div class="card"><h2>Quarantine</h2>
      ${q.items.length ? `<table><thead><tr><th>File</th><th>Domain</th><th>Reason</th><th>Actions</th></tr></thead>
        <tbody>${q.items.map(i => `<tr><td class="mono small">${esc(i.origRel)}</td><td>${esc(i.domain)}</td>
        <td class="small">${esc(i.reason || "")}</td><td><div class="row-actions">
        <button class="btn small" data-q-restore="${i.id}">Restore</button>
        <button class="btn small danger" data-q-del="${i.id}">Delete</button></div></td></tr>`).join("")}</tbody></table>`
      : `<p class="muted">Quarantine is empty.</p>`}</div>
    <div class="card"><h2>Scan history</h2>
      ${d.scans.length ? d.scans.slice().reverse().map(s =>
        `<div class="kv"><span>${esc(s.domain)} · ${esc(s.finishedAt.slice(0,16).replace("T"," "))}</span>
         <span class="small">${esc(s.summary)}</span></div>`).join("") : `<p class="muted">No scans yet.</p>`}</div>`;
  $("#scanBtn").onclick = async () => {
    toast("Scanning…");
    try {
      const r = await api("/api/scanner/scan", {method:"POST", body:{websiteId: $("#scanSite").value}});
      $("#scanResult").innerHTML = scanReportHtml(r.scan) +
        `<div class="notice">${esc(r.warning)}</div>`;
      wireQuarantineButtons($("#scanSite").value);
      refreshBell();
    } catch(e) { toast(e.message); } };
  if (last) {
    const site = websites.find(w => w.domain === last.domain);
    if (site) wireQuarantineButtons(site.id);
  }
  document.querySelectorAll("[data-q-restore]").forEach(b => b.onclick = async () => {
    try { const r = await api(`/api/scanner/quarantine/${b.dataset.qRestore}/restore`, {method:"POST", body:{}});
      toast(r.message); screenScanner(); } catch(e) { toast(e.message); } });
  document.querySelectorAll("[data-q-del]").forEach(b => b.onclick = async () => {
    try { await api("/api/scanner/quarantine/" + b.dataset.qDel, {method:"DELETE"});
      toast("Quarantined file deleted"); screenScanner(); } catch(e) { toast(e.message); } });
}
function scanReportHtml(s) {
  if (!s.findings.length) return `<div class="notice">✅ ${esc(s.summary)} — no findings.</div>`;
  return `<p><b>${esc(s.summary)}</b></p><table><thead><tr><th>Severity</th><th>File</th><th>Rule</th><th></th></tr></thead>
    <tbody>${s.findings.map(f => `<tr>
      <td><span class="pill ${f.severity === "critical" || f.severity === "high" ? "warn" : "gray"}">${esc(f.severity)}</span></td>
      <td class="mono small">${esc(f.file)}${f.line ? ":" + f.line : ""}<br>
        <span class="muted">${esc(f.snippet || "")}</span></td>
      <td class="small">${esc(f.rule)}<br><span class="muted">${esc(f.advice)}</span></td>
      <td><button class="btn small danger" data-quarantine="${esc(f.file)}" data-reason="${esc(f.rule)}">Quarantine</button></td>
    </tr>`).join("")}</tbody></table>`;
}
function wireQuarantineButtons(siteId) {
  document.querySelectorAll("[data-quarantine]").forEach(b => b.onclick = async () => {
    try { await api("/api/scanner/quarantine", {method:"POST",
        body:{websiteId: siteId, file: b.dataset.quarantine, reason: b.dataset.reason}});
      toast("File quarantined"); screenScanner(); } catch(e) { toast(e.message); } });
}

// ---------- FTP ----------
async function screenFTP() {
  const d = await api("/api/ftp");
  const { websites } = await api("/api/websites");
  $("#main").innerHTML = `
    ${head("FTP Accounts", d.vsftpdInstalled ? "vsftpd installed" : "vsftpd not installed — config generated only (install.sh --with-ftp)")}
    <div class="card"><h2>Create FTP account</h2>
      <label>Username<input id="ftpUser" placeholder="uploads"></label>
      <label>Domain<select id="ftpDomain">${websites.map(w => `<option>${esc(w.domain)}</option>`).join("")}</select></label>
      <label>Home directory (inside site)<input id="ftpHome" value="/" placeholder="/ or /wp-content/uploads"></label>
      <label>Password (blank = generate)<input id="ftpPass" type="password"></label>
      <button class="btn primary" id="ftpCreate" ${websites.length ? "" : "disabled"}>Create FTP Account</button></div>
    <div class="card"><h2>Accounts</h2>
      ${d.accounts.length ? `<table><thead><tr><th>Login</th><th>Home</th><th>Status</th><th></th></tr></thead>
        <tbody>${d.accounts.map(a => `<tr><td class="mono">${esc(a.login)}</td><td class="mono">${esc(a.homeDir)}</td>
        <td>${esc(a.status)}</td><td><button class="btn small danger" data-ftp-del="${a.id}">Delete</button></td></tr>`).join("")}</tbody></table>`
      : `<p class="muted">No FTP accounts yet.</p>`}
      <p class="muted small">Config is generated in data/ftp/ and applied to vsftpd only with
      <span class="mono">PEXORA_APPLY_FTP=1</span>.</p></div>`;
  $("#ftpCreate").onclick = async () => {
    try {
      const r = await api("/api/ftp", {method:"POST", body:{username: $("#ftpUser").value,
        domain: $("#ftpDomain").value, homeDir: $("#ftpHome").value, password: $("#ftpPass").value}});
      if (r.password) showSecretModal("FTP account created", [["Login", r.login], ["Password", r.password]]);
      else toast("FTP account created: " + r.login + ". " + r.message);
      screenFTP();
    } catch(e) { toast(e.message); } };
  document.querySelectorAll("[data-ftp-del]").forEach(b => b.onclick = async () => {
    try { const r = await api("/api/ftp/" + b.dataset.ftpDel, {method:"DELETE"});
      toast("FTP account deleted. " + r.message); screenFTP(); } catch(e) { toast(e.message); } });
}

// ---------- Audit ----------
async function screenAudit() {
  const d = await api("/api/audit");
  $("#main").innerHTML = `
    ${head("Audit Log", isAdmin() ? "All panel actions" : "Your actions")}
    <div class="card">${d.entries.length ? `<table><thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead>
      <tbody>${d.entries.map(e => `<tr><td class="small">${esc(e.at.slice(0,16).replace("T"," "))}</td>
      <td>${esc(e.actor)} <span class="muted small">(${esc(e.role)})</span></td>
      <td class="mono small">${esc(e.action)}</td><td class="small">${esc(e.target || "")}</td>
      <td class="small">${esc(e.detail || "")}</td></tr>`).join("")}</tbody></table>`
    : `<p class="muted">No audit entries yet.</p>`}</div>`;
}

// ---------- Staging + site extras ----------
function openStaging(id) {
  openModal(`<h2>Create staging site</h2>
    <label>Staging domain (blank = staging.&lt;domain&gt;)<input id="mStgDomain" placeholder="staging.example.com"></label>
    <label style="font-weight:400"><input type="checkbox" id="mStgDB" checked style="width:auto">
      Clone WordPress database too (needs MariaDB)</label>
    <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
    <button class="btn primary" id="mDo">Create Staging</button></div>`);
  $("#mCancel").onclick = closeModal;
  $("#mDo").onclick = async () => {
    try { const r = await api(`/api/websites/${id}/staging`, {method:"POST",
        body:{subdomain: $("#mStgDomain").value, cloneDb: $("#mStgDB").checked}});
      closeModal(); toast("Staging created: " + r.staging.domain + " (" + r.filesCopied + " files). " + r.message);
      screenWebsites(); } catch(e) { toast(e.message); } };
}
async function openExtras(id) {
  let w;
  try { w = (await api(`/api/websites/${id}/extras`)).website; }
  catch(e) { toast(e.message); return; }
  openModal(`<h2>${esc(w.domain)} — More tools</h2>
    <h3>Redirects</h3>
    ${(w.redirects||[]).map(r => `<div class="kv"><span class="mono">${esc(r.source)} → ${esc(r.target)} (${r.code})</span>
      <button class="btn small danger" data-x-redir="${r.id}">Delete</button></div>`).join("") || `<p class="muted small">No redirects.</p>`}
    <label>Source path<input id="xSrc" placeholder="/old-page"></label>
    <label>Target<input id="xDst" placeholder="https://example.com/new or /new"></label>
    <label>Code<select id="xCode"><option>301</option><option>302</option></select></label>
    <button class="btn" id="xAddRedir">Add Redirect</button>
    <h3>Custom error page</h3>
    <label>Code<select id="xErrCode"><option>404</option><option>500</option><option>403</option></select></label>
    <label>HTML<textarea id="xErrHtml" rows="4">${esc((w.errorPages||{})["404"] || "")}</textarea></label>
    <button class="btn" id="xSaveErr">Save Error Page</button>
    <h3>Directory privacy</h3>
    <p class="muted small">${w.dirPrivacy && w.dirPrivacy.enabled
      ? "Enabled on " + esc(w.dirPrivacy.path) + " for user " + esc(w.dirPrivacy.username) : "Not enabled."}</p>
    <label>Path<input id="xPrivPath" placeholder="/admin"></label>
    <label>Username<input id="xPrivUser"></label>
    <label>Password<input id="xPrivPass" type="password"></label>
    <button class="btn" id="xPrivOn">Enable Privacy</button>
    <button class="btn" id="xPrivOff">Disable</button>
    <h3>IP blocker</h3>
    ${(w.ipRules||[]).map(r => `<div class="kv"><span class="mono">${esc(r.action)} ${esc(r.ip)}</span>
      <button class="btn small danger" data-x-ip="${r.id}">Delete</button></div>`).join("") || `<p class="muted small">No IP rules.</p>`}
    <label>IP / CIDR<input id="xIP" placeholder="203.0.113.10"></label>
    <label>Action<select id="xIPAction"><option>deny</option><option>allow</option></select></label>
    <button class="btn" id="xAddIP">Add IP Rule</button>
    <h3>Scheduled backups</h3>
    <label>Schedule<select id="xSched">
      <option value="" ${!w.backupSchedule ? "selected" : ""}>Off</option>
      <option value="daily" ${w.backupSchedule === "daily" ? "selected" : ""}>Daily</option>
      <option value="weekly" ${w.backupSchedule === "weekly" ? "selected" : ""}>Weekly</option></select></label>
    <label>Keep last N backups<input id="xKeep" type="number" value="${w.backupKeep || 7}" min="1" max="60"></label>
    <button class="btn" id="xSaveSched">Save Schedule</button>
    <div class="modal-actions"><button class="btn primary" id="mOk">Close</button></div>`);
  $("#mOk").onclick = closeModal;
  const reload = () => openExtras(id);
  $("#xAddRedir").onclick = async () => { try {
    await api(`/api/websites/${id}/redirects`, {method:"POST", body:{source:$("#xSrc").value,
      target:$("#xDst").value, code:+$("#xCode").value}}); toast("Redirect added"); reload();
    } catch(e) { toast(e.message); } };
  document.querySelectorAll("[data-x-redir]").forEach(b => b.onclick = async () => {
    await api(`/api/websites/${id}/redirects/${b.dataset.xRedir}`, {method:"DELETE"}); reload(); });
  $("#xSaveErr").onclick = async () => { try {
    await api(`/api/websites/${id}/error-page`, {method:"POST",
      body:{code:$("#xErrCode").value, html:$("#xErrHtml").value}}); toast("Error page saved"); reload();
    } catch(e) { toast(e.message); } };
  $("#xPrivOn").onclick = async () => { try {
    await api(`/api/websites/${id}/dir-privacy`, {method:"POST", body:{enabled:true,
      path:$("#xPrivPath").value, username:$("#xPrivUser").value, password:$("#xPrivPass").value}});
    toast("Directory privacy enabled"); reload(); } catch(e) { toast(e.message); } };
  $("#xPrivOff").onclick = async () => {
    await api(`/api/websites/${id}/dir-privacy`, {method:"POST", body:{enabled:false}}); reload(); };
  $("#xAddIP").onclick = async () => { try {
    await api(`/api/websites/${id}/ip-rules`, {method:"POST",
      body:{ip:$("#xIP").value, action:$("#xIPAction").value}}); toast("IP rule added"); reload();
    } catch(e) { toast(e.message); } };
  document.querySelectorAll("[data-x-ip]").forEach(b => b.onclick = async () => {
    await api(`/api/websites/${id}/ip-rules/${b.dataset.xIp}`, {method:"DELETE"}); reload(); });
  $("#xSaveSched").onclick = async () => { try {
    const r = await api(`/api/websites/${id}/backup-schedule`, {method:"POST",
      body:{schedule:$("#xSched").value, keep:+$("#xKeep").value}}); toast(r.message); reload();
    } catch(e) { toast(e.message); } };
}

// ---------- Apps (Node / Python / Laravel one-click) ----------
async function screenApps() {
  $("#main").innerHTML = head("Apps", "Loading runtimes…");
  let rt, d;
  try { rt = (await api("/api/apps/runtimes")).runtimes; d = await api("/api/apps"); }
  catch(e) { $("#main").innerHTML = head("Apps","") + `<div class="card error">${esc(e.message)}</div>`; return; }
  const rtCard = (icon, name, info, templates) => `<div class="card"><h2>${icon} ${name}</h2>
    <p>${info.installed ? `<span class="pill">installed</span> <span class="mono small">${esc(
      (info.versions && info.versions[0] && info.versions[0].version) || info.version || "")}</span>`
      : `<span class="pill warn">not installed</span> <span class="muted small">installer flag needed on server</span>`}</p>
    <p class="muted small">Templates: ${templates.join(", ")}</p></div>`;
  const rows = d.apps.map(a => `<tr>
    <td><b>${esc(a.name)}</b><br><span class="muted small">${esc(a.domain)} · port ${a.port}</span></td>
    <td>${esc(a.runtime)}<br><span class="muted small">${esc(a.template)}${a.version ? " · " + esc(a.version) : ""}</span></td>
    <td><span class="pill ${a.status === "running" ? "" : a.status === "stopped" ? "gray" : "warn"}">${esc(a.status)}</span>
      ${a.pid ? `<br><span class="muted small">pid ${a.pid}</span>` : ""}</td>
    ${isAdmin() ? `<td>${esc(a.owner)}</td>` : ""}
    <td><div class="row-actions">
      ${a.status === "running"
        ? `<button class="btn small" data-app-stop="${a.id}">Stop</button>
           <button class="btn small" data-app-restart="${a.id}">Restart</button>`
        : `<button class="btn small primary" data-app-start="${a.id}">Start</button>`}
      <button class="btn small" data-app-logs="${a.id}">Logs</button>
      <button class="btn small" data-app-env="${a.id}">Env</button>
      <button class="btn small" data-app-deps="${a.id}">Install Deps</button>
      <button class="btn small" data-app-deploy="${a.id}">Deploy</button>
      <button class="btn small danger" data-app-del="${a.id}">Delete</button>
    </div></td></tr>`).join("");
  $("#main").innerHTML = `
    ${head("Apps", "One-click Node.js, Python and Laravel apps",
      `<button class="btn primary" id="appCreate">+ Create App</button>`)}
    <div class="dash-grid"><div>
      <div class="card">${d.apps.length ? `<table>
        <thead><tr><th>App</th><th>Runtime</th><th>Status</th>${isAdmin() ? "<th>Owner</th>" : ""}<th>Actions</th></tr></thead>
        <tbody>${rows}</tbody></table>`
        : `<div class="empty">No apps yet. Create an Express, Next.js, Flask, Django, FastAPI or Laravel app in one click.</div>`}
      </div>
      <div class="notice">Apps run on a localhost port behind an nginx reverse proxy for their domain
      (websockets supported). ${d.applyApps ? "Managed by systemd (PEXORA_APPLY_APPS=1)."
        : "Panel-managed processes; set <span class='mono'>PEXORA_APPLY_APPS=1</span> on the server for systemd supervision."}</div>
    </div><div>
      ${rtCard("🟢","Node.js", rt.node, rt.templates.node)}
      ${rtCard("🐍","Python", rt.python, rt.templates.python)}
      ${rtCard("🐘","PHP / Laravel", rt.php, rt.templates.php)}
    </div></div>`;
  $("#appCreate").onclick = () => openCreateApp(rt);
  const act = (attr, fn) => document.querySelectorAll("[" + attr + "]").forEach(b =>
    b.onclick = () => fn(b.getAttribute(attr)));
  act("data-app-start", async id => { toast("Starting…");
    try { const r = await api(`/api/apps/${id}/start`, {method:"POST", body:{}});
      toast(r.message); screenApps(); } catch(e) { toast(e.message); screenApps(); } });
  act("data-app-stop", async id => {
    try { await api(`/api/apps/${id}/stop`, {method:"POST", body:{}}); toast("Stopped"); screenApps(); }
    catch(e) { toast(e.message); } });
  act("data-app-restart", async id => { toast("Restarting…");
    try { const r = await api(`/api/apps/${id}/restart`, {method:"POST", body:{}});
      toast(r.message); screenApps(); } catch(e) { toast(e.message); screenApps(); } });
  act("data-app-logs", async id => {
    try { const r = await api(`/api/apps/${id}/logs`);
      openModal(`<h2>App logs</h2><pre class="term">${esc(r.logs || r.message || "no logs")}</pre>
        <div class="modal-actions"><button class="btn primary" id="mOk">Close</button></div>`);
      $("#mOk").onclick = closeModal; } catch(e) { toast(e.message); } });
  act("data-app-deps", async id => { toast("Installing dependencies… this can take a minute");
    try { const r = await api(`/api/apps/${id}/install-deps`, {method:"POST", body:{}});
      toast(r.message); screenApps(); } catch(e) { toast(e.message); screenApps(); } });
  act("data-app-del", async id => {
    openModal(`<h2>Delete app?</h2><p class="muted">The app is stopped and its port released.
      Files stay unless you delete them too.</p>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn" id="mDelKeep">Delete, keep files</button>
      <button class="btn danger" id="mDelFiles">Delete with files</button></div>`);
    $("#mCancel").onclick = closeModal;
    const del = async files => { await api(`/api/apps/${id}?deleteFiles=${files}`, {method:"DELETE"});
      closeModal(); toast("App deleted"); screenApps(); };
    $("#mDelKeep").onclick = () => del(false).catch(e => toast(e.message));
    $("#mDelFiles").onclick = () => del(true).catch(e => toast(e.message)); });
  act("data-app-env", async id => {
    const r = await api(`/api/apps/${id}/env`);
    openModal(`<h2>Environment variables</h2>
      <p class="muted small">${esc(r.note)}. One KEY=value per line. Current keys:
      ${esc(Object.keys(r.env).join(", ") || "none")}</p>
      <label>Env<textarea id="mEnv" rows="7" class="mono" placeholder="NODE_ENV=production"></textarea></label>
      <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
      <button class="btn primary" id="mSave">Save Env</button></div>`);
    $("#mCancel").onclick = closeModal;
    $("#mSave").onclick = async () => {
      const env = {};
      $("#mEnv").value.split("\n").forEach(line => {
        const i = line.indexOf("="); if (i > 0) env[line.slice(0,i).trim()] = line.slice(i+1); });
      try { const res = await api(`/api/apps/${id}/env`, {method:"PUT", body:{env}});
        closeModal(); toast(res.message); } catch(e) { toast(e.message); } }; });
  act("data-app-deploy", async id => {
    openModal(`<h2>Deploy</h2>
      <h3>Upload zip</h3><input type="file" id="mZip" accept=".zip">
      <button class="btn" id="mZipBtn">Upload Zip</button>
      <h3>Git</h3>
      <label>Public repo URL<input id="mGit" placeholder="https://github.com/user/repo.git"></label>
      <label>Branch<input id="mBranch" value="main"></label>
      <button class="btn" id="mGitBtn">Clone / Pull</button>
      <div class="modal-actions"><button class="btn primary" id="mOk">Close</button></div>`);
    $("#mOk").onclick = closeModal;
    $("#mZipBtn").onclick = async () => {
      const f = $("#mZip").files[0]; if (!f) { toast("Choose a zip first"); return; }
      const fd = new FormData(); fd.append("archive", f);
      try { const r = await api(`/api/apps/${id}/deploy/zip`, {method:"POST", body:fd});
        toast(r.message); closeModal(); } catch(e) { toast(e.message); } };
    $("#mGitBtn").onclick = async () => {
      try { const r = await api(`/api/apps/${id}/deploy/git`, {method:"POST",
          body:{gitUrl: $("#mGit").value, branch: $("#mBranch").value}});
        toast(r.message); closeModal(); } catch(e) { toast(e.message); } }; });
}
function openCreateApp(rt) {
  openModal(`<h2>Create App</h2>
    <label>App name<input id="aName" placeholder="my-api"></label>
    <label>Domain / subdomain<input id="aDomain" placeholder="api.example.com"></label>
    <label>Runtime<select id="aRuntime">
      <option value="node">Node.js ${rt.node.installed ? "" : "(not installed)"}</option>
      <option value="python">Python ${rt.python.installed ? "" : "(not installed)"}</option>
      <option value="php">PHP / Laravel ${rt.php.installed ? "" : "(not installed)"}</option>
    </select></label>
    <label>Template<select id="aTemplate"></select></label>
    <label>Start command (blank = template default)<input id="aStart" class="mono" placeholder="node server.js"></label>
    <label>Git repo URL (optional, public https)<input id="aGit" placeholder="https://github.com/user/repo.git"></label>
    <label style="font-weight:400"><input type="checkbox" id="aDeps" checked style="width:auto">
      Install dependencies now (npm install / venv + pip / composer)</label>
    <div class="modal-actions"><button class="btn" id="mCancel">Cancel</button>
    <button class="btn primary" id="mCreate">Create App</button></div>`);
  const fillTemplates = () => {
    $("#aTemplate").innerHTML = rt.templates[$("#aRuntime").value]
      .map(t => `<option>${t}</option>`).join(""); };
  $("#aRuntime").onchange = fillTemplates; fillTemplates();
  $("#mCancel").onclick = closeModal;
  $("#mCreate").onclick = async () => {
    toast("Creating app… dependency install can take a minute");
    try {
      const r = await api("/api/apps", {method:"POST", body:{
        name: $("#aName").value, domain: $("#aDomain").value,
        runtime: $("#aRuntime").value, template: $("#aTemplate").value,
        startCommand: $("#aStart").value, gitUrl: $("#aGit").value,
        installDeps: $("#aDeps").checked }});
      closeModal(); toast("App created: " + r.app.name + " on port " + r.app.port + ". " + r.message);
      screenApps();
    } catch(e) { toast(e.message); } };
}
