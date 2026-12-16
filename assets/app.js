const app = document.getElementById("app");
let me = null;
let setup = null;

const logo = `<svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 3 6 7.2v8.2c0 6.2 4.1 10 10 12.6 5.9-2.6 10-6.4 10-12.6V7.2z" fill="#e08a45"/><path d="M16 8v14" stroke="#1a120c" stroke-width="2"/></svg>`;

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[ch]));
}

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  localStorage.setItem("ironwall-theme", theme);
}

async function api(path, options = {}) {
  const headers = { accept: "application/json", ...(options.headers || {}) };
  if (options.body !== undefined) headers["content-type"] = "application/json";
  if (me && me.csrf_token && options.method && options.method !== "GET") {
    headers["x-csrf-token"] = me.csrf_token;
  }
  const response = await fetch(path, {
    method: options.method || "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || response.statusText);
  return data;
}

function when(ts) {
  if (!ts) return "";
  return new Date(ts).toLocaleString();
}

function pill(value) {
  return `<span class="pill ${esc(value)}">${esc(value)}</span>`;
}

async function boot() {
  applyTheme(localStorage.getItem("ironwall-theme") || "dark");
  setup = await api("/api/setup/status");
  if (setup.required) return renderSetup();
  me = await api("/api/me");
  if (!me.authenticated) return renderLogin();
  navigate(location.pathname || "/");
}

function renderLogin() {
  app.innerHTML = `<div class="gate"><form class="card gate-card stack" id="login">
    <div class="brand">${logo}<div><div class="word">IronWall</div><div class="muted">SIEM and web application firewall</div></div></div>
    <label>Username<input name="username" autocomplete="username" required></label>
    <label>Password<input name="password" type="password" autocomplete="current-password" required></label>
    <button class="btn" type="submit">Sign in</button>
    <div class="error" id="err"></div>
  </form></div>`;
  document.getElementById("login").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = new FormData(event.target);
    try {
      me = await api("/api/login", { method: "POST", body: { username: form.get("username"), password: form.get("password") } });
      me.authenticated = true;
      navigate("/");
    } catch (err) {
      document.getElementById("err").textContent = err.message;
    }
  });
}

function renderSetup() {
  const state = { step: 0 };
  const draw = () => {
    const token = setup.token_required ? `<label>Setup token<input name="setup_token" required autocomplete="off"></label><p class="muted">Printed in the IronWall log because this UI is reachable beyond localhost.</p>` : "";
    const pages = [
      `<h1>Protect the app. Keep the record.</h1><p class="muted">IronWall inspects HTTP in front of your service and turns the resulting events, plus syslog and log files, into searchable detections.</p><p class="muted">${setup.tls ? "This page is served over a self-signed certificate. Check the fingerprint in the server log before continuing." : "The management UI is running without TLS. Turn it on after setup if this host is shared."}</p>`,
      `<label>Admin username<input name="username" required value="admin"></label>
       <label>Password<input name="password" type="password" required minlength="12"></label>
       <label>Confirm<input name="confirm" type="password" required></label>
       ${token}`,
      `<label>Site name<input name="site_name" value="app"></label>
       <label>Listen address<input name="listen" value="0.0.0.0:8080"></label>
       <label>Hostnames<input name="hostnames" value="*"></label>
       <label>Upstream<input name="upstream" value="http://127.0.0.1:3000"></label>
       <label>Mode<select name="mode"><option value="block">Block</option><option value="detect">Detect only</option></select></label>
       <label class="toggle"><input type="checkbox" name="tls"> Terminate TLS on the proxy with the IronWall certificate</label>`,
      `<label class="toggle"><input type="checkbox" name="syslog" checked> Listen for syslog</label>
       <label>Syslog bind<input name="syslog_bind" value="0.0.0.0:5514"></label>
       <label>Log files, one path per line<textarea name="files" placeholder="/var/log/auth.log"></textarea></label>
       <label class="toggle"><input type="checkbox" name="journald"> Follow journald (Linux)</label>
       <label class="toggle"><input type="checkbox" name="windows_event_log"> Read Windows Event Log</label>`,
    ];
    app.innerHTML = `<div class="gate"><form class="card gate-card stack" id="setup">
      <div class="brand">${logo}<div class="word">IronWall</div></div>
      <div class="steps">${[0, 1, 2, 3].map((n) => `<div class="step ${n <= state.step ? "on" : ""}"></div>`).join("")}</div>
      ${pages[state.step]}
      <div class="row">${state.step === 0 ? "" : `<button class="btn ghost" type="button" id="back">Back</button>`}<button class="btn" type="submit">${state.step === 3 ? "Create IronWall" : "Continue"}</button></div>
      <div class="error" id="err"></div>
    </form></div>`;
    const back = document.getElementById("back");
    if (back) back.onclick = () => { state.step = Math.max(0, state.step - 1); draw(); };
    document.getElementById("setup").onsubmit = async (event) => {
      event.preventDefault();
      const form = new FormData(event.target);
      Object.assign(state, Object.fromEntries(form.entries()));
      state.tls = form.get("tls") === "on";
      state.syslog = form.get("syslog") === "on";
      state.journald = form.get("journald") === "on";
      state.windows_event_log = form.get("windows_event_log") === "on";
      if (state.step < 3) {
        if (state.step === 1 && state.password !== state.confirm) {
          document.getElementById("err").textContent = "Passwords do not match";
          return;
        }
        state.step += 1;
        draw();
        return;
      }
      try {
        await api("/api/setup", { method: "POST", body: {
          username: state.username, password: state.password, setup_token: state.setup_token || null,
          site_name: state.site_name || "app", listen: state.listen, hostnames: String(state.hostnames || "*").split(",").map((s) => s.trim()),
          upstream: state.upstream, mode: state.mode || "block", tls: !!state.tls,
          syslog_enabled: !!state.syslog, syslog_bind: state.syslog_bind, files: String(state.files || "").split("\n"),
          journald: !!state.journald, windows_event_log: !!state.windows_event_log,
        }});
        setup.required = false;
        renderLogin();
      } catch (err) {
        document.getElementById("err").textContent = err.message;
      }
    };
  };
  draw();
}

const NAV = [
  ["Monitor", [["/", "Overview"], ["/alerts", "Alerts"], ["/logs", "Log search"]]],
  ["Protect", [["/events", "WAF events"], ["/rules", "Rules"], ["/policy", "Policy"]]],
  ["Collect", [["/sources", "Sources"]]],
  ["System", [["/settings", "Settings"]]],
];

function navigate(path) {
  history.pushState({}, "", path);
  renderShell(path);
}

function renderShell(path) {
  if (!me || !me.authenticated) return renderLogin();
  const links = NAV.map(([label, items]) => `<div class="nav-label">${label}</div>` + items.map(([href, name]) => `<button data-href="${href}" class="${path === href ? "on" : ""}">${name}</button>`).join("")).join("");
  app.innerHTML = `<div class="shell"><aside class="side"><div class="brand">${logo}<div class="word">IronWall</div></div><nav>${links}</nav><div class="side-foot"><div class="muted">${esc(me.username)} · ${esc(me.role)}</div><div class="row"><button class="btn ghost small" id="theme">Theme</button><button class="btn ghost small" id="out">Sign out</button></div></div></aside><main class="main" id="page"></main></div>`;
  document.querySelectorAll("[data-href]").forEach((button) => button.onclick = () => navigate(button.dataset.href));
  document.getElementById("theme").onclick = () => applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
  document.getElementById("out").onclick = async () => { await api("/api/logout", { method: "POST" }); me = { authenticated: false }; renderLogin(); };
  const page = document.getElementById("page");
  const screens = { "/": overview, "/alerts": alerts, "/logs": logs, "/events": events, "/rules": rules, "/policy": policy, "/sources": sources, "/settings": settings };
  (screens[path] || overview)(page);
}

window.addEventListener("popstate", () => renderShell(location.pathname));

function chart(series) {
  if (!series || series.length < 2) return `<div class="empty">No traffic in this window yet.</div>`;
  const w = 640, h = 180;
  const max = Math.max(1, ...series.map((p) => p.requests));
  const x = (i) => (i / (series.length - 1)) * w;
  const y = (v) => h - 16 - (v / max) * (h - 28);
  const line = (key) => series.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(p[key]).toFixed(1)}`).join(" ");
  const area = `${line("requests")} L${w},${h} L0,${h} Z`;
  return `<svg class="chart" viewBox="0 0 ${w} ${h}" role="img"><path d="${area}" fill="rgba(224,138,69,.25)"/><path d="${line("requests")}" fill="none" stroke="#e08a45" stroke-width="2"/><path d="${line("blocked")}" fill="none" stroke="#ef6b5c" stroke-width="2"/></svg>`;
}

async function overview(page) {
  page.innerHTML = `<div class="top"><div><h1>Overview</h1><div class="muted">Requests, blocks, and detections</div></div><select id="range"><option value="1h">1 hour</option><option value="24h" selected>24 hours</option><option value="7d">7 days</option></select></div><div id="body" class="stack"></div>`;
  const load = async () => {
    const stats = await api(`/api/stats?range=${document.getElementById("range").value}`);
    const attackers = stats.attackers.length ? stats.attackers.map((row) => {
      const width = Math.max(6, (row.count / stats.attackers[0].count) * 100);
      return `<div class="bar"><span>${esc(row.ip)}</span><i style="width:${width}%"></i><span>${row.count}</span></div>`;
    }).join("") : `<div class="empty">No attackers in this window.</div>`;
    const recent = stats.recent_alerts.length ? `<table><tbody>${stats.recent_alerts.map((alert) => `<tr><td>${pill(alert.severity)}</td><td>${esc(alert.title)}</td><td class="muted">${esc(when(alert.ts))}</td></tr>`).join("")}</tbody></table>` : `<div class="empty">No alerts yet.</div>`;
    document.getElementById("body").innerHTML = `<section class="stats">
      ${stat("Requests", stats.requests)}${stat("Blocked", stats.blocked)}${stat("Detected", stats.detected)}${stat("Open signals", stats.alerts)}
    </section><section class="grid-2"><article class="card panel"><h2>Traffic</h2>${chart(stats.series)}<div class="muted">Copper is requests. Red is blocks.</div></article><article class="card panel"><h2>Top attackers</h2>${attackers}</article></section><article class="card panel"><h2>Recent alerts</h2>${recent}</article>`;
  };
  document.getElementById("range").onchange = load;
  await load();
}

function stat(label, value) {
  return `<article class="card stat"><span class="muted">${label}</span><b>${value}</b></article>`;
}

async function events(page) {
  page.innerHTML = `<div class="top"><h1>WAF events</h1><div class="row"><select id="action"><option value="">All actions</option><option>blocked</option><option>detected</option><option>allowed</option><option>denied</option><option>rate_limited</option></select><input id="q" placeholder="Search path, IP, rule"></div></div><div id="body"></div>`;
  const load = async () => {
    const action = document.getElementById("action").value;
    const q = document.getElementById("q").value;
    const rows = await api(`/api/waf/events?action=${encodeURIComponent(action)}&q=${encodeURIComponent(q)}&limit=80`);
    document.getElementById("body").innerHTML = rows.length ? `<div class="card panel"><table><thead><tr><th>When</th><th>Action</th><th>Client</th><th>Request</th><th>Rule</th></tr></thead><tbody>${rows.map((row) => `<tr><td class="muted">${esc(when(row.ts))}</td><td>${pill(row.action)}</td><td class="mono">${esc(row.client_ip)}</td><td class="mono">${esc(row.method)} ${esc(row.path)}${row.query ? `?${esc(row.query)}` : ""}</td><td>${esc(row.rule_name || "")}</td></tr>`).join("")}</tbody></table></div>` : `<div class="card empty">No matching events.</div>`;
  };
  document.getElementById("action").onchange = load;
  document.getElementById("q").oninput = load;
  await load();
}

async function rules(page) {
  const data = await api("/api/waf/rules");
  page.innerHTML = `<div class="top"><h1>Rules</h1><div class="muted">${data.rules.length} bundled and local rules</div></div><div class="card panel"><table><thead><tr><th>Rule</th><th>Category</th><th>Severity</th><th>State</th></tr></thead><tbody>${data.rules.map((rule) => `<tr><td><b>${esc(rule.name)}</b><div class="muted">${esc(rule.description)}</div><div class="mono muted">${esc(rule.id)}</div></td><td>${esc(rule.category)}</td><td>${pill(rule.severity)}</td><td><button class="btn ghost small" data-id="${esc(rule.id)}" data-enabled="${rule.enabled ? "1" : "0"}">${rule.enabled ? "Enabled" : "Disabled"}</button></td></tr>`).join("")}</tbody></table></div>`;
  page.querySelectorAll("button[data-id]").forEach((button) => button.onclick = async () => {
    if (me.role !== "admin") return;
    await api(`/api/waf/rules/${button.dataset.id}`, { method: "POST", body: { enabled: button.dataset.enabled !== "1" } });
    rules(page);
  });
}

async function policy(page) {
  const cfg = await api("/api/waf/settings");
  const sites = cfg.sites.map((site, index) => siteFields(site, index)).join("") || siteFields({}, 0);
  page.innerHTML = `<div class="top"><h1>Policy</h1><button class="btn" id="save">Save policy</button></div><form id="policy" class="stack"><section class="card panel grid-2"><div class="stack"><label>Mode<select name="mode"><option ${cfg.mode === "block" ? "selected" : ""}>block</option><option ${cfg.mode === "detect" ? "selected" : ""}>detect</option></select></label><label class="toggle"><input type="checkbox" name="rate_limit_enabled" ${cfg.rate_limit_enabled ? "checked" : ""}> Rate limit</label><label>Requests per second<input name="rate_limit_rps" type="number" value="${cfg.rate_limit_rps}"></label><label>Burst<input name="rate_limit_burst" type="number" value="${cfg.rate_limit_burst}"></label><label class="toggle"><input type="checkbox" name="log_allowed" ${cfg.log_allowed ? "checked" : ""}> Log allowed requests</label><label class="toggle"><input type="checkbox" name="trust_x_forwarded_for" ${cfg.trust_x_forwarded_for ? "checked" : ""}> Trust X-Forwarded-For</label></div><div class="stack"><label>Allow list<textarea name="allow_ips">${esc(cfg.allow_ips.join("\n"))}</textarea></label><label>Deny list<textarea name="deny_ips">${esc(cfg.deny_ips.join("\n"))}</textarea></label><p class="muted">One IP or CIDR per line. A deny entry wins if an address is in both lists.</p></div></section><section class="card panel"><h2>Sites</h2><div id="sites" class="stack">${sites}</div><button class="btn ghost" type="button" id="add">Add site</button></section><div class="error" id="err"></div></form>`;
  document.getElementById("add").onclick = () => document.getElementById("sites").insertAdjacentHTML("beforeend", siteFields({}, document.querySelectorAll(".site").length));
  document.getElementById("save").onclick = async () => {
    const form = new FormData(document.getElementById("policy"));
    const names = [...document.querySelectorAll(".site")];
    const siteList = names.map((node) => ({
      name: node.querySelector("[name=name]").value,
      bind: node.querySelector("[name=bind]").value,
      tls: node.querySelector("[name=tls]").checked,
      hostnames: node.querySelector("[name=hostnames]").value.split(",").map((s) => s.trim()).filter(Boolean),
      upstream: node.querySelector("[name=upstream]").value,
      mode: null,
    }));
    try {
      await api("/api/waf/settings", { method: "PUT", body: {
        mode: form.get("mode"),
        allow_ips: String(form.get("allow_ips") || "").split("\n"),
        deny_ips: String(form.get("deny_ips") || "").split("\n"),
        rate_limit_enabled: form.get("rate_limit_enabled") === "on",
        rate_limit_rps: Number(form.get("rate_limit_rps")),
        rate_limit_burst: Number(form.get("rate_limit_burst")),
        log_allowed: form.get("log_allowed") === "on",
        trust_x_forwarded_for: form.get("trust_x_forwarded_for") === "on",
        sites: siteList,
        retention_days: cfg.retention_days,
      }});
      document.getElementById("err").textContent = "Saved.";
    } catch (err) {
      document.getElementById("err").textContent = err.message;
    }
  };
}

function siteFields(site, index) {
  return `<div class="site grid-2"><label>Name<input name="name" value="${esc(site.name || "app")}"></label><label>Listen<input name="bind" value="${esc(site.bind || "127.0.0.1:8080")}"></label><label>Hostnames<input name="hostnames" value="${esc((site.hostnames || ["*"]).join(", "))}"></label><label>Upstream<input name="upstream" value="${esc(site.upstream || "http://127.0.0.1:3000")}"></label><label class="toggle"><input type="checkbox" name="tls" ${site.tls ? "checked" : ""}> TLS</label><div class="muted">Site ${index + 1}</div></div>`;
}

async function logs(page) {
  page.innerHTML = `<div class="top"><h1>Log search</h1><div class="row grow"><input id="q" class="grow" placeholder="Search messages"><select id="source"><option value="">All sources</option><option>syslog</option><option>file</option><option>journald</option><option>windows_event_log</option><option>waf</option></select></div></div><div id="body"></div>`;
  const load = async () => {
    const rows = await api(`/api/logs?q=${encodeURIComponent(document.getElementById("q").value)}&source=${encodeURIComponent(document.getElementById("source").value)}`);
    document.getElementById("body").innerHTML = rows.length ? `<div class="card panel"><table><thead><tr><th>When</th><th>Source</th><th>Host</th><th>Message</th></tr></thead><tbody>${rows.map((row) => `<tr><td class="muted">${esc(when(row.ts))}</td><td>${esc(row.source_kind)}</td><td class="mono">${esc(row.host)}</td><td>${esc(row.message)}</td></tr>`).join("")}</tbody></table></div>` : `<div class="card empty">No log lines match.</div>`;
  };
  document.getElementById("q").oninput = load;
  document.getElementById("source").onchange = load;
  await load();
}

async function alerts(page) {
  const rows = await api("/api/alerts");
  page.innerHTML = `<div class="top"><h1>Alerts</h1></div>${rows.length ? `<div class="card panel"><table><thead><tr><th>Severity</th><th>Alert</th><th>Entity</th><th></th></tr></thead><tbody>${rows.map((alert) => `<tr><td>${pill(alert.severity)}</td><td><b>${esc(alert.title)}</b><div class="muted">${esc(alert.summary)}</div></td><td class="mono">${esc(alert.entity)}<div class="muted">${esc(alert.status)} · ${esc(when(alert.ts))}</div></td><td class="row">${alert.status === "open" ? `<button class="btn ghost small" data-ack="${esc(alert.id)}">Ack</button>` : ""}<button class="btn ghost small" data-close="${esc(alert.id)}">Close</button></td></tr>`).join("")}</tbody></table></div>` : `<div class="card empty">No alerts.</div>`}`;
  page.querySelectorAll("[data-ack]").forEach((button) => button.onclick = async () => { await api(`/api/alerts/${button.dataset.ack}/ack`, { method: "POST" }); alerts(page); });
  page.querySelectorAll("[data-close]").forEach((button) => button.onclick = async () => { await api(`/api/alerts/${button.dataset.close}/close`, { method: "POST" }); alerts(page); });
}

async function sources(page) {
  const data = await api("/api/sources");
  const text = JSON.stringify(data.sources, null, 2);
  page.innerHTML = `<div class="top"><h1>Sources</h1><button class="btn" id="save">Save sources</button></div><p class="muted">Platform: ${esc(data.platform)}. Journald runs on Linux when journalctl exists. Windows Event Log uses wevtutil.</p><textarea id="json" class="code">${esc(text)}</textarea><div class="error" id="err"></div>`;
  document.getElementById("save").onclick = async () => {
    try {
      const sources = JSON.parse(document.getElementById("json").value);
      const result = await api("/api/sources", { method: "PUT", body: { sources } });
      document.getElementById("err").textContent = result.warnings.length ? result.warnings.join(" ") : `Listening: ${result.endpoints.join(", ") || "none"}`;
    } catch (err) {
      document.getElementById("err").textContent = err.message;
    }
  };
}

async function settings(page) {
  const [notify, meta, users] = await Promise.all([api("/api/notify"), api("/api/meta"), me.role === "admin" ? api("/api/users") : { users: [] }]);
  page.innerHTML = `<div class="top"><h1>Settings</h1></div><div class="grid-2"><form class="card panel stack" id="notify"><h2>Notifications</h2>
    <label class="toggle"><input type="checkbox" name="webhook_enabled" ${notify.webhook_enabled ? "checked" : ""}> Webhook</label>
    <label>URL<input name="webhook_url" value="${esc(notify.webhook_url)}"></label>
    <label>Secret<input name="webhook_secret" value="${esc(notify.webhook_secret)}"></label>
    <label class="toggle"><input type="checkbox" name="email_enabled" ${notify.email_enabled ? "checked" : ""}> Email</label>
    <label>SMTP host<input name="smtp_host" value="${esc(notify.smtp_host)}"></label>
    <label>Port<input name="smtp_port" type="number" value="${notify.smtp_port}"></label>
    <label>Username<input name="smtp_username" value="${esc(notify.smtp_username)}"></label>
    <label>Password<input name="smtp_password" value="${esc(notify.smtp_password)}"></label>
    <label>From<input name="smtp_from" value="${esc(notify.smtp_from)}"></label>
    <label>To, comma separated<input name="smtp_to" value="${esc((notify.smtp_to || []).join(", "))}"></label>
    <label class="toggle"><input type="checkbox" name="smtp_tls" ${notify.smtp_tls ? "checked" : ""}> STARTTLS</label>
    <button class="btn" type="submit">Save notifications</button><div class="error" id="nerr"></div></form>
    <div class="stack"><form class="card panel stack" id="pw"><h2>Password</h2><label>Current<input type="password" name="current_password"></label><label>New<input type="password" name="new_password"></label><button class="btn" type="submit">Change password</button><div class="error" id="perr"></div></form>
    <article class="card panel"><h2>This node</h2><p class="mono">IronWall ${esc(meta.version)} · ${esc(meta.os)}/${esc(meta.arch)}</p><p class="muted">Management ${esc(meta.bind)}${meta.tls ? `<br>Certificate ${esc(meta.fingerprint)}` : ""}</p></article>
    ${me.role === "admin" ? `<form class="card panel stack" id="user"><h2>Users</h2>${users.users.map((user) => `<div class="row"><span>${esc(user.username)} · ${esc(user.role)}</span><button class="btn ghost small" type="button" data-del="${esc(user.id)}">Remove</button></div>`).join("")}<label>Username<input name="username"></label><label>Password<input name="password" type="password"></label><label>Role<select name="role"><option>viewer</option><option>admin</option></select></label><button class="btn" type="submit">Add user</button><div class="error" id="uerr"></div></form>` : ""}</div></div>`;
  document.getElementById("notify").onsubmit = async (event) => {
    event.preventDefault();
    const form = new FormData(event.target);
    try {
      await api("/api/notify", { method: "PUT", body: {
        webhook_enabled: form.get("webhook_enabled") === "on", webhook_url: form.get("webhook_url"), webhook_secret: form.get("webhook_secret"),
        email_enabled: form.get("email_enabled") === "on", smtp_host: form.get("smtp_host"), smtp_port: Number(form.get("smtp_port")),
        smtp_username: form.get("smtp_username"), smtp_password: form.get("smtp_password"), smtp_from: form.get("smtp_from"),
        smtp_to: String(form.get("smtp_to") || "").split(",").map((s) => s.trim()).filter(Boolean), smtp_tls: form.get("smtp_tls") === "on",
      }});
      document.getElementById("nerr").textContent = "Saved.";
    } catch (err) { document.getElementById("nerr").textContent = err.message; }
  };
  document.getElementById("pw").onsubmit = async (event) => {
    event.preventDefault();
    const form = new FormData(event.target);
    try {
      await api("/api/password", { method: "POST", body: { current_password: form.get("current_password"), new_password: form.get("new_password") } });
      document.getElementById("perr").textContent = "Password updated.";
    } catch (err) { document.getElementById("perr").textContent = err.message; }
  };
  const userForm = document.getElementById("user");
  if (userForm) {
    userForm.onsubmit = async (event) => {
      event.preventDefault();
      const form = new FormData(event.target);
      try {
        await api("/api/users", { method: "POST", body: { username: form.get("username"), password: form.get("password"), role: form.get("role") } });
        settings(page);
      } catch (err) { document.getElementById("uerr").textContent = err.message; }
    };
    userForm.querySelectorAll("[data-del]").forEach((button) => button.onclick = async () => {
      await api(`/api/users/${button.dataset.del}`, { method: "DELETE" });
      settings(page);
    });
  }
}

boot().catch((err) => { app.textContent = err.message; });
