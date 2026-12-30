"use strict";

const $ = (id) => document.getElementById(id);
const el = (tag, cls, html) => { const e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; };
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const icon = (name) => `<svg class="icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const pct = (n, total) => (total ? Math.max(0, Math.min(100, (n / total) * 100)) : 0).toFixed(1);

// Per-launch access token: `mewtwo serve` opens this page with #token=… in the URL. Keep it for this tab
// only, and take it out of the address bar so it isn't left in history or a copied link.
const TOKEN = (() => {
  const m = /[#&]token=([A-Za-z0-9_-]+)/.exec(location.hash);
  if (m) {
    sessionStorage.setItem("mewtwo-token", m[1]);
    history.replaceState(null, "", location.pathname + location.search);
  }
  return sessionStorage.getItem("mewtwo-token") || "";
})();

async function api(path, opts) {
  opts = opts || {};
  const method = (opts.method || "GET").toUpperCase();
  opts.headers = Object.assign({}, opts.headers, { "X-Mewtwo-Token": TOKEN });
  if (method !== "GET") {
    // The server rejects state-changing requests without this header (CSRF guard).
    opts.headers["X-Mewtwo"] = "1";
  }
  const res = await fetch(path, opts);
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).detail || msg; } catch (e) {}
    throw new Error(msg);
  }
  return res.status === 204 ? null : res.json();
}

function toast(msg, isErr) {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast" + (isErr ? " err" : "");
  t.hidden = false;
  clearTimeout(t._timer);
  t._timer = setTimeout(() => { t.hidden = true; }, 3500);
}

// --------------------------------------------------------------- state
const STATE = { tab: "overview", cache: {}, job: null };
const VIEW_TITLES = {
  overview: "Overview", subdomains: "Hosts", urls: "URLs", tech: "Technologies", secrets: "JS secrets",
  vectors: "Attack surface", findings: "Findings", scope: "Scope", program: "Program", requests: "Requests",
};
const _SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
const bySeverity = (a, b) => (_SEV_ORDER[a.severity] ?? 9) - (_SEV_ORDER[b.severity] ?? 9);
const sevClass = (s) => (s in _SEV_ORDER ? `sev-${s}` : "sev-informational");
function sevPill(sev) { return `<span class="tag ${sevClass(sev)}">${esc(sev)}</span>`; }
function statusTag(st) {
  const cls = st === "confirmed" ? "st-accent" : st === "dismissed" ? "" : "tag-plain";
  return `<span class="tag ${cls} st">${esc(st || "")}</span>`;
}
function codeCls(code) { const n = Number(code); return n >= 500 ? "c5" : n >= 400 ? "c4" : n >= 300 ? "c3" : n >= 200 ? "c2" : ""; }

// --------------------------------------------------------------- KPI tiles + target line
async function loadStatus() {
  let s;
  try { s = await api("/api/status"); }
  catch (e) {
    $("stats").innerHTML = "";
    $("target-line").innerHTML = `<span class="error-line">${esc(e.message)}</span>`;
    return;
  }
  const [findings, reqs] = await Promise.all([
    api("/api/findings").catch(() => []),
    api("/api/requests?last=200").catch(() => []),
  ]);
  STATE.cache.findings = findings;
  const c = s.counts;
  const blocked = reqs.filter((r) => r.action === "blocked").length;
  const sevCounts = {};
  findings.forEach((f) => { sevCounts[f.severity] = (sevCounts[f.severity] || 0) + 1; });
  const sevMeter = Object.keys(_SEV_ORDER).filter((k) => sevCounts[k])
    .map((k) => `<i class="sev-${k}" style="width:${pct(sevCounts[k], findings.length)}%"></i>`).join("");
  const worst = Object.keys(_SEV_ORDER).find((k) => sevCounts[k]);
  const tiles = [
    { l: "Hosts", i: "globe", n: c.subdomains, s: `${c.alive} alive`, m: `<i class="m-live" style="width:${pct(c.alive, c.subdomains)}%"></i>` },
    { l: "Endpoints", i: "link", n: c.urls, s: "crawled and historical URLs" },
    { l: "JS secrets", i: "key", n: c.js_secrets, s: "keys, tokens, hidden paths" },
    { l: "Attack vectors", i: "target", n: c.vectors, s: `${c.vectors_checked} checked`, m: `<i class="m-accent" style="width:${pct(c.vectors_checked, c.vectors)}%"></i>` },
    { l: "Findings", i: "bug", n: c.findings, s: worst ? `worst: ${worst}` : "none yet", m: sevMeter, cls: c.findings > 0 ? "hot" : "" },
    { l: "Blocked", i: "shield", n: blocked, s: `of last ${reqs.length} requests`, m: `<i class="m-crit" style="width:${pct(blocked, reqs.length)}%"></i>`, cls: blocked ? "alarm" : "" },
  ];
  $("stats").innerHTML = tiles.map((t) => `
    <div class="kpi ${t.cls || ""}">
      <div class="kpi-l">${icon(t.i)}${esc(t.l)}</div>
      <div class="kpi-n">${esc(t.n ?? 0)}</div>
      <div class="kpi-s">${esc(t.s)}</div>
      ${t.m != null ? `<div class="meter">${t.m}</div>` : ""}
    </div>`).join("");

  const t = s.target;
  const bits = [`<b>${esc(t.name)}</b>`];
  if (t.root_domain) bits.push(`<span class="mono">${esc(t.root_domain)}</span>`);
  if (t.platform) bits.push(`<span>${esc(t.platform)}</span>`);
  if (/^https?:\/\//i.test(t.program_url || "")) bits.push(`<a href="${esc(t.program_url)}" target="_blank" rel="noopener noreferrer">program page</a>`);
  $("target-line").innerHTML = bits.join(`<span class="tsep">/</span>`);
  $("ps1").textContent = `${s.workspace || "mewtwo"}:~$`;
}

// --------------------------------------------------------------- views
async function loadTab(tab) {
  STATE.tab = tab;
  document.querySelectorAll(".tab").forEach((b) => {
    const on = b.dataset.tab === tab;
    b.classList.toggle("active", on);
    if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  });
  $("view-title").textContent = VIEW_TITLES[tab] || tab;
  const panel = $("panel");
  panel.innerHTML = `<div class="loading">loading ${esc(tab)}</div>`;
  try {
    if (tab === "overview") return await renderOverview(panel);
    if (tab === "subdomains") return await renderSubdomains(panel);
    if (tab === "urls") return await renderUrls(panel);
    if (tab === "tech") return await renderTech(panel);
    if (tab === "secrets") return await renderSecrets(panel);
    if (tab === "vectors") return await renderVectors(panel);
    if (tab === "findings") return await renderFindings(panel);
    if (tab === "scope") return await renderScope(panel);
    if (tab === "program") return await renderProgram(panel);
    if (tab === "requests") return await renderRequests(panel);
  } catch (e) {
    panel.innerHTML = `<div class="error-line">✗ ${esc(e.message)}</div>`;
  }
}

function table(headers, rows) {
  if (!rows.length) return `<div class="empty">Nothing here yet.</div>`;
  const thead = `<tr>${headers.map((h) => `<th${h.num ? ' class="num"' : ""}>${esc(h.t ?? h)}</th>`).join("")}</tr>`;
  return `<div class="table-wrap"><table class="table"><thead>${thead}</thead><tbody>${rows.join("")}</tbody></table></div>`;
}

// Trigger a job from anywhere (overview stages, empty-state buttons).
function triggerJob(kind) {
  if (kind === "recon") return startJob("/api/jobs/recon", { passive_only: $("recon-passive").checked });
  if (kind === "surface") return startJob("/api/jobs/surface", {});
  if (kind === "hunt") {
    const check = $("hunt-check").value;
    return startJob("/api/jobs/hunt", check ? { checks: [check] } : {});
  }
}

// A friendly empty state with an optional action (job to run or view to open).
function emptyState(msg, action, ic) {
  const btn = action
    ? `<button class="btn btn-primary" data-act-job="${action.job || ""}" data-act-tab="${action.tab || ""}">${esc(action.label)}</button>`
    : "";
  return `<div class="empty-state">${icon(ic || "terminal")}<p>${esc(msg)}</p>${btn}</div>`;
}

function wireActions(panel) {
  panel.querySelectorAll("[data-act-job]").forEach((b) => {
    const job = b.getAttribute("data-act-job");
    const tab = b.getAttribute("data-act-tab");
    b.addEventListener("click", () => {
      if (job) triggerJob(job);
      else if (tab) loadTab(tab);
    });
  });
}

function findingCard(f) {
  return `<button class="fcard ${sevClass(f.severity)}${f.status === "dismissed" ? " dismissed" : ""}" data-fid="${esc(f.id)}">
      <span class="fcard-top">${sevPill(f.severity)}<span class="tag tag-mono">${esc(f.vuln_class)}</span>${statusTag(f.status)}</span>
      <span class="fcard-title">${esc(f.title)}</span>
      <span class="fcard-meta">${f.parameter ? `<span class="tag tag-mono">${esc(f.parameter)}</span>` : ""}<span class="fcard-url">${esc(f.url || "")}</span></span>
    </button>`;
}

function wireFindingClicks(root) {
  root.querySelectorAll("[data-fid]").forEach((b) => b.addEventListener("click", () => openFinding(b.dataset.fid)));
}

async function renderOverview(panel) {
  const [status, findings, scope, reqs] = await Promise.all([
    api("/api/status"), api("/api/findings"), api("/api/scope").catch(() => []),
    api("/api/requests?last=200").catch(() => []),
  ]);
  STATE.cache.findings = findings;
  const c = status.counts;
  const inScope = scope.filter((s) => s.scope_type === "in_scope").length;

  const stages = [
    { label: "Define scope", done: inScope > 0, next: { tab: "scope", label: "Add scope" },
      detail: inScope ? `${inScope} in-scope pattern(s)` : "add in-scope patterns first" },
    { label: "Recon", done: c.subdomains > 0 || c.urls > 0, next: { job: "recon", label: "Run recon" },
      detail: (c.subdomains || c.urls) ? `${c.subdomains} hosts, ${c.urls} URLs` : "enumerate the target" },
    { label: "Map surface", done: c.vectors > 0, next: { job: "surface", label: "Map surface" },
      detail: c.vectors ? `${c.vectors} vectors, ${c.vectors_checked} checked` : "derive attack vectors from recon" },
    { label: "Hunt", done: c.findings > 0, next: { job: "hunt", label: "Run hunt" },
      detail: c.findings ? `${c.findings} findings` : "run vulnerability checks" },
  ];
  const nextIdx = stages.findIndex((s) => !s.done);
  const pipeline = `<div class="pipeline">${stages.map((s, i) => {
    const state = s.done ? "done" : (i === nextIdx ? "next" : "todo");
    const act = state === "next"
      ? `<button class="btn btn-primary btn-sm" data-act-job="${s.next.job || ""}" data-act-tab="${s.next.tab || ""}">${esc(s.next.label)}</button>` : "";
    return `<div class="stage ${state}"><div class="stage-top"><span class="stage-n">${s.done ? "✓" : i + 1}</span>
      <span class="stage-name">${esc(s.label)}</span></div><div class="stage-detail">${esc(s.detail)}</div>${act}</div>`;
  }).join("")}</div>`;

  let left, right;
  if (findings.length) {
    const counts = {};
    findings.forEach((f) => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
    const present = Object.keys(_SEV_ORDER).filter((s) => counts[s]);
    const bar = `<div class="sevbar" role="img" aria-label="severity distribution">` +
      present.map((s) => `<i class="sev-${s}" style="width:${pct(counts[s], findings.length)}%" title="${counts[s]} ${s}"></i>`).join("") + `</div>`;
    const legend = `<div class="sev-legend">${Object.keys(_SEV_ORDER).map((s) =>
      `<div class="row sev-${s}"><span class="sw"></span><span>${s}</span><span class="n">${counts[s] || 0}</span></div>`).join("")}</div>`;
    const top = findings.slice().sort(bySeverity).slice(0, 5);
    left = `<div class="box"><div class="box-head"><h2>Findings by severity</h2><span class="mono text-muted">${findings.length}</span></div>${bar}${legend}</div>`;
    right = `<div class="box"><div class="box-head"><h2>Top findings</h2><button class="btn btn-ghost btn-sm" data-act-tab="findings" data-act-job="">all findings</button></div>
      <div class="fcards list">${top.map(findingCard).join("")}</div></div>`;
  } else {
    const msg = nextIdx === -1 ? "No findings recorded." : "No findings yet. Work through the stages above, then run a hunt.";
    left = emptyState(msg, c.vectors > 0 ? { job: "hunt", label: "Run hunt" } : null, "bug");
    right = "";
  }
  const blocked = reqs.filter((r) => r.action === "blocked").slice(0, 5);
  const blockedBox = blocked.length
    ? `<div class="box" style="margin-top:var(--s4);padding:var(--s4)"><div class="box-head"><h2>Recently blocked by the scope guard</h2>
        <button class="btn btn-ghost btn-sm" data-act-tab="requests" data-act-job="">request log</button></div>
        <div class="blocked-list">${blocked.map((r) => `<div><b>✗ ${esc(r.method || "")}</b><span>${esc(r.url || "")}</span></div>`).join("")}</div></div>`
    : "";

  panel.innerHTML = pipeline + `<div class="ov-grid">${left}${right}</div>` + blockedBox;
  wireActions(panel);
  wireFindingClicks(panel);
}

async function renderSubdomains(panel) {
  const subs = await api("/api/subdomains");
  subs.sort((a, b) => (b.is_alive - a.is_alive) || a.hostname.localeCompare(b.hostname));
  if (!subs.length) { panel.innerHTML = emptyState("No hosts yet. Run recon to enumerate the target.", { job: "recon", label: "Run recon" }, "globe"); return wireActions(panel); }
  const alive = subs.filter((s) => s.is_alive).length;
  const rows = subs.map((s) =>
    `<tr><td class="mono">${esc(s.hostname)}</td><td>${s.is_alive ? '<span class="dot live">alive</span>' : '<span class="dot">no answer</span>'}</td>
     <td class="num"><span class="code ${codeCls(s.status_code)}">${esc(s.status_code ?? "—")}</span></td></tr>`);
  panel.innerHTML = `<p class="view-note">${alive} of ${subs.length} hosts answered.</p>` + table(["Hostname", "State", { t: "HTTP", num: true }], rows);
}

async function renderUrls(panel) {
  const urls = await api("/api/urls");
  if (!urls.length) { panel.innerHTML = emptyState("No URLs yet. Recon crawls the target and harvests historical URLs.", { job: "recon", label: "Run recon" }, "link"); return wireActions(panel); }
  const rows = urls.map((u) =>
    `<tr><td class="mono wrap">${esc((u.url || "").slice(0, 120))}</td><td class="num"><span class="code ${codeCls(u.status_code)}">${esc(u.status_code ?? "—")}</span></td>
     <td><span class="params">${(u.params || []).map((p) => `<span class="tag tag-mono">${esc(p)}</span>`).join("")}</span></td></tr>`);
  panel.innerHTML = table(["URL", { t: "HTTP", num: true }, "Params"], rows);
}

async function renderTech(panel) {
  const techs = await api("/api/technologies");
  if (!techs.length) { panel.innerHTML = emptyState("No technologies fingerprinted yet. Recon fingerprints each alive host.", { job: "recon", label: "Run recon" }, "cpu"); return wireActions(panel); }
  const rows = techs.map((t) => {
    const conf = Number(t.confidence) || 0;
    return `<tr><td class="mono">${esc(t.host)}</td><td><b>${esc(t.name)}</b></td><td class="mono">${esc(t.version || "—")}</td>
      <td>${t.category ? `<span class="tag tag-plain">${esc(t.category)}</span>` : ""}</td>
      <td><span class="conf"><span class="meter"><i class="m-accent" style="width:${pct(conf, 100)}%"></i></span><span class="mono text-muted">${esc(t.confidence ?? "")}</span></span></td></tr>`;
  });
  panel.innerHTML = table(["Host", "Technology", "Version", "Category", "Confidence"], rows);
}

async function renderSecrets(panel) {
  const secrets = await api("/api/js-secrets");
  if (!secrets.length) { panel.innerHTML = emptyState("No JS secrets or endpoints found yet. Recon scans JavaScript for keys, tokens and hidden endpoints.", { job: "recon", label: "Run recon" }, "key"); return wireActions(panel); }
  const confClass = (c) => (c === "high" ? "sev-high" : c === "medium" ? "sev-medium" : "sev-low");
  const rows = secrets.map((s) =>
    `<tr><td><span class="tag ${confClass(s.confidence)}">${esc(s.confidence || "")}</span></td><td><span class="tag tag-mono">${esc(s.secret_type)}</span></td>
     <td class="mono secret-val">${esc((s.value || "").slice(0, 80))}</td><td class="mono wrap text-muted">${esc((s.source_url || "").slice(0, 70))}</td></tr>`);
  panel.innerHTML = `<p class="view-note">Found in client-side JavaScript. Verify before reporting: some are test keys or false positives.</p>` +
    table(["Confidence", "Type", "Value", "Source"], rows);
}

async function renderVectors(panel) {
  const vectors = await api("/api/vectors");
  if (!vectors.length) { panel.innerHTML = emptyState("No attack vectors yet. Map the surface to derive them from recon data.", { job: "surface", label: "Map surface" }, "target"); return wireActions(panel); }
  const riskClass = (r) => (r === "critical" ? "sev-critical" : r === "high" ? "sev-high" : r === "low" ? "sev-low" : "sev-medium");
  vectors.sort((a, b) => (a.checked - b.checked) || ((_SEV_ORDER[a.risk_rating] ?? 9) - (_SEV_ORDER[b.risk_rating] ?? 9)));
  const checked = vectors.filter((v) => v.checked).length;
  const rows = vectors.map((v) =>
    `<tr><td><span class="tag ${riskClass(v.risk_rating)}">${esc(v.risk_rating)}</span></td><td><span class="tag tag-mono">${esc(v.category)}</span></td>
     <td>${esc(v.title)}</td><td>${v.checked ? '<span class="dot live">checked</span>' : '<span class="dot">queued</span>'}</td></tr>`);
  panel.innerHTML = `<p class="view-note">${checked} of ${vectors.length} vectors checked. Hunt picks up the queued ones.</p>` +
    table(["Risk", "Category", "Vector", "State"], rows);
}

const _findingFilter = { sevs: new Set(), status: "", q: "" };

async function renderFindings(panel) {
  const findings = await api("/api/findings");
  STATE.cache.findings = findings;
  if (!findings.length) { panel.innerHTML = emptyState("No findings yet. Run a hunt against your mapped attack surface.", { job: "hunt", label: "Run hunt" }, "bug"); return wireActions(panel); }
  const statuses = [...new Set(findings.map((f) => f.status))].sort();
  const chips = Object.keys(_SEV_ORDER).map((s) =>
    `<button class="chip sev-${s}${_findingFilter.sevs.has(s) ? " on" : ""}" data-sev="${s}" aria-pressed="${_findingFilter.sevs.has(s)}">${s}</button>`).join("");
  const statusOpts = ['<option value="">all statuses</option>']
    .concat(statuses.map((s) => `<option value="${esc(s)}"${_findingFilter.status === s ? " selected" : ""}>${esc(s)}</option>`)).join("");
  panel.innerHTML = `
    <div class="filterbar">
      <div class="chipset">${chips}</div>
      <select class="input" id="f-status" aria-label="Filter by status">${statusOpts}</select>
      <label class="search">${icon("search")}<input class="input" id="f-search" placeholder="search title, URL, parameter" aria-label="Search findings" value="${esc(_findingFilter.q)}"></label>
    </div>
    <div id="findings-table"></div>`;

  const draw = () => {
    let fs = findings.slice();
    if (_findingFilter.sevs.size) fs = fs.filter((f) => _findingFilter.sevs.has(f.severity));
    if (_findingFilter.status) fs = fs.filter((f) => f.status === _findingFilter.status);
    if (_findingFilter.q) {
      const q = _findingFilter.q.toLowerCase();
      fs = fs.filter((f) => `${f.title} ${f.url} ${f.parameter} ${f.vuln_class}`.toLowerCase().includes(q));
    }
    fs.sort(bySeverity);
    const box = $("findings-table");
    box.innerHTML = `<div class="section-title"><span>Showing</span><span class="result-count">${fs.length} of ${findings.length}</span></div>` +
      (fs.length ? `<div class="fcards">${fs.map(findingCard).join("")}</div>` : `<div class="empty">No findings match these filters.</div>`);
    wireFindingClicks(box);
  };
  panel.querySelectorAll("[data-sev]").forEach((b) => b.addEventListener("click", () => {
    const s = b.dataset.sev;
    _findingFilter.sevs.has(s) ? _findingFilter.sevs.delete(s) : _findingFilter.sevs.add(s);
    b.classList.toggle("on");
    b.setAttribute("aria-pressed", String(_findingFilter.sevs.has(s)));
    draw();
  }));
  $("f-status").addEventListener("change", (e) => { _findingFilter.status = e.target.value; draw(); });
  $("f-search").addEventListener("input", (e) => { _findingFilter.q = e.target.value; draw(); });
  draw();
}

const SCOPE_LABEL = { in_scope: "In scope", out_of_scope: "Out of scope", informational: "Informational" };
const SCOPE_SHORT = { in_scope: "in", out_of_scope: "out", informational: "info" };
const SCOPE_CLS = { in_scope: "st-accent", out_of_scope: "sev-critical", informational: "sev-informational" };
const KIND_LABEL = { domain: "domain", wildcard: "wildcard", ip: "IP", cidr: "IP range", url: "URL path" };
const jsonBody = (method, obj) => ({ method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(obj) });

// Rough kind for display only; the server decides what a pattern really is.
function patternKind(p) {
  if (/^[0-9a-f:.]+\/\d+$/i.test(p)) return "cidr";
  if (/^https?:\/\//.test(p) || p.includes("/")) return "url";
  if (/^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(p) || /^\[?[0-9a-f:]+\]?$/i.test(p) && p.includes(":")) return "ip";
  if (p.startsWith("*")) return "wildcard";
  return "domain";
}

// A segmented control built from radio buttons, so it works with the keyboard.
function seg(name, options, value) {
  return `<div class="seg" role="radiogroup">${options.map(([v, label]) =>
    `<label class="seg-opt"><input type="radio" name="${name}" value="${v}"${v === value ? " checked" : ""}><span>${esc(label)}</span></label>`).join("")}</div>`;
}
const segValue = (root, name) => (root.querySelector(`input[name="${name}"]:checked`) || {}).value;

function debounce(fn, ms) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

async function renderScope(panel) {
  const [entries, st] = await Promise.all([api("/api/scope"), api("/api/status").catch(() => null)]);
  const root = (st && st.target && st.target.root_domain) || "";
  const groups = { in_scope: [], out_of_scope: [], informational: [] };
  entries.forEach((e) => (groups[e.scope_type] || groups.informational).push(e));
  Object.values(groups).forEach((g) => g.sort((a, b) => a.pattern.localeCompare(b.pattern)));

  const ruleRow = (e) => `
    <li class="rule" data-id="${esc(e.id)}">
      <span class="rule-pat mono">${esc(e.pattern)}</span>
      <span class="tag tag-plain">${esc(KIND_LABEL[patternKind(e.pattern)])}</span>
      <span class="rule-note text-muted">${esc(e.notes || "")}</span>
      <span class="rule-acts">
        <button class="btn btn-ghost btn-sm" data-edit="${esc(e.id)}">Edit</button>
        <button class="btn btn-ghost btn-sm btn-danger" data-del="${esc(e.pattern)}">Remove</button>
      </span>
    </li>`;
  const group = (key) => groups[key].length ? `
    <section class="rule-group">
      <h3 class="rule-head"><span class="tag ${SCOPE_CLS[key]}">${SCOPE_LABEL[key]}</span><span class="text-muted">${groups[key].length}</span></h3>
      <ul class="rule-list">${groups[key].map(ruleRow).join("")}</ul>
    </section>` : "";

  const suggest = root ? `
    <div class="quick-add">
      <span class="text-muted">Quick start for ${esc(root)}:</span>
      <button class="btn btn-secondary btn-sm" data-quick="${esc(root)}">${icon("plus")}${esc(root)}</button>
      <button class="btn btn-secondary btn-sm" data-quick="*.${esc(root)}">${icon("plus")}*.${esc(root)}</button>
    </div>` : "";

  panel.innerHTML = `
    <div class="tester">
      <label class="tester-label" for="scope-test">${icon("crosshair")}Would this URL be allowed?</label>
      <input class="input mono" id="scope-test" placeholder="https://app.example.com/login" autocomplete="off" spellcheck="false">
      <div class="tester-out" id="scope-test-out" aria-live="polite"></div>
    </div>

    <div class="setup-card" id="scope-add-card">
      <div class="setup-head">
        <h3>Add a rule</h3>
        <div class="setup-acts">
          <button class="btn btn-secondary btn-sm" id="scope-paste-btn" aria-expanded="false">${icon("layers")}Paste a list</button>
          <button class="btn btn-secondary btn-sm" id="scope-import-btn">${icon("upload")}Import from HackerOne or Bugcrowd</button>
        </div>
      </div>
      <div class="add-row">
        <div class="add-pat">
          <input class="input mono" id="scope-pattern" placeholder="*.example.com, 10.0.0.0/24, https://example.com/api" aria-label="Pattern" autocomplete="off" spellcheck="false">
          <div class="field-msg" id="scope-msg" aria-live="polite"></div>
        </div>
        ${seg("scope-type", [["in", "In scope"], ["out", "Out of scope"], ["info", "Info"]], "in")}
        <input class="input add-note" id="scope-notes" placeholder="Note (optional)" aria-label="Note">
        <button class="btn btn-primary" id="scope-add-btn" disabled>${icon("plus")}Add</button>
      </div>
      <div class="paste-box" id="scope-paste" hidden>
        <textarea class="input mono" id="scope-paste-text" rows="6" placeholder="One per line, or separated by commas or spaces:&#10;example.com&#10;*.api.example.com&#10;192.0.2.0/24"></textarea>
        <div class="paste-row">
          ${seg("paste-type", [["in", "In scope"], ["out", "Out of scope"], ["info", "Info"]], "in")}
          <button class="btn btn-primary btn-sm" id="scope-paste-add">Add all</button>
        </div>
        <div id="scope-paste-out"></div>
      </div>
    </div>

    <p class="view-note">Every recon and hunt request goes through these rules. Out-of-scope rules always win, so their order doesn't matter, and with no in-scope rule nothing is sent. Changes apply to the next request.</p>
    ${entries.length ? group("in_scope") + group("out_of_scope") + group("informational")
      : `<div class="empty-state">${icon("shield")}<p>No scope rules yet. Add the program's in-scope targets above, paste a list, or import them from the program page.</p>${suggest}</div>`}`;

  const refresh = () => { renderScope(panel); loadGuard(); };

  // live URL tester
  const runTest = debounce(async () => {
    const out = $("scope-test-out");
    const url = $("scope-test").value.trim();
    if (!url) { out.innerHTML = ""; return; }
    try {
      const r = await api(`/api/scope/check?url=${encodeURIComponent(url)}`);
      out.innerHTML = r.allowed
        ? `<span class="verdict ok">${icon("check")}Allowed</span><span class="text-muted">${esc(r.reason)}</span>`
        : `<span class="verdict no">${icon("x")}Blocked</span><span class="text-muted">${esc(r.reason)}</span>`;
    } catch (e) { out.innerHTML = `<span class="text-muted">${esc(e.message)}</span>`; }
  }, 250);
  $("scope-test").addEventListener("input", runTest);

  // live pattern validation
  let lastValid = null;
  const check = debounce(async () => {
    const p = $("scope-pattern").value.trim();
    const msg = $("scope-msg");
    lastValid = null;
    $("scope-add-btn").disabled = true;
    if (!p) { msg.innerHTML = ""; msg.className = "field-msg"; return; }
    try {
      const block = segValue(panel, "scope-type") === "out" ? "&block=1" : "";
      const v = await api(`/api/scope/validate?pattern=${encodeURIComponent(p)}${block}`);
      if (!v.ok) { msg.className = "field-msg bad"; msg.textContent = v.error; return; }
      if (v.duplicate) {
        msg.className = "field-msg warn";
        msg.innerHTML = `<span class="mono">${esc(v.pattern)}</span> is already a ${esc(v.duplicate)} rule. Edit it below instead.`;
        return;
      }
      lastValid = v.pattern;
      msg.className = "field-msg good";
      msg.innerHTML = `<span class="tag tag-plain">${esc(KIND_LABEL[v.kind] || v.kind)}</span> saved as <span class="mono">${esc(v.pattern)}</span>`;
      $("scope-add-btn").disabled = false;
    } catch (e) { msg.className = "field-msg bad"; msg.textContent = e.message; }
  }, 200);
  $("scope-pattern").addEventListener("input", check);
  // an out-of-scope rule may be broader (e.g. */xmlrpc.php), so check again when the type changes
  panel.querySelectorAll('input[name="scope-type"]').forEach((r) => r.addEventListener("change", check));

  const addRule = async (pattern, scope_type, notes) => {
    try {
      await api("/api/scope", jsonBody("POST", { pattern, scope_type, notes }));
      toast(`added ${pattern}`); refresh();
    } catch (e) { toast(e.message, true); }
  };
  $("scope-add-btn").addEventListener("click", () => {
    if (lastValid) addRule(lastValid, segValue(panel, "scope-type"), $("scope-notes").value);
  });
  $("scope-pattern").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !$("scope-add-btn").disabled) $("scope-add-btn").click();
  });
  panel.querySelectorAll("[data-quick]").forEach((b) => b.addEventListener("click", () => addRule(b.dataset.quick, "in", "")));

  // bulk paste
  $("scope-paste-btn").addEventListener("click", (e) => {
    const box = $("scope-paste");
    box.hidden = !box.hidden;
    e.currentTarget.setAttribute("aria-expanded", String(!box.hidden));
    if (!box.hidden) $("scope-paste-text").focus();
  });
  $("scope-paste-add").addEventListener("click", async () => {
    const text = $("scope-paste-text").value;
    if (!text.trim()) return toast("Paste at least one target", true);
    try {
      const r = await api("/api/scope/bulk", jsonBody("POST", { text, scope_type: segValue(panel, "paste-type") }));
      const skipped = r.skipped.map((s) => `<li><span class="mono">${esc(s.pattern)}</span> <span class="text-muted">${esc(s.reason)}</span></li>`).join("");
      toast(`added ${r.added.length} rule${r.added.length === 1 ? "" : "s"}`);
      if (!r.skipped.length) return refresh();
      await renderScope(panel); loadGuard();
      $("scope-paste").hidden = false;
      $("scope-paste-out").innerHTML = `<p class="hint">Added ${r.added.length}. Skipped ${r.skipped.length}:</p><ul class="skip-list">${skipped}</ul>`;
    } catch (e) { toast(e.message, true); }
  });

  $("scope-import-btn").addEventListener("click", openImport);

  // edit and remove
  panel.querySelectorAll("[data-edit]").forEach((b) => b.addEventListener("click", () => {
    const e = entries.find((x) => String(x.id) === b.dataset.edit);
    const li = b.closest(".rule");
    li.classList.add("editing");
    li.innerHTML = `
      <input class="input mono rule-pat" value="${esc(e.pattern)}" aria-label="Pattern">
      ${seg(`edit-${esc(e.id)}`, [["in", "In"], ["out", "Out"], ["info", "Info"]], SCOPE_SHORT[e.scope_type])}
      <input class="input rule-note" value="${esc(e.notes || "")}" placeholder="Note" aria-label="Note">
      <span class="rule-acts"><button class="btn btn-primary btn-sm" data-save>Save</button><button class="btn btn-ghost btn-sm" data-cancel>Cancel</button></span>`;
    li.querySelector("input").focus();
    li.querySelector("[data-cancel]").addEventListener("click", () => renderScope(panel));
    li.querySelector("[data-save]").addEventListener("click", async () => {
      const [pat, note] = li.querySelectorAll("input.input");
      try {
        await api(`/api/scope/${encodeURIComponent(e.id)}`, jsonBody("PATCH", {
          pattern: pat.value.trim(), scope_type: segValue(li, `edit-${e.id}`), notes: note.value,
        }));
        toast("rule saved"); refresh();
      } catch (err) { toast(err.message, true); }
    });
  }));
  panel.querySelectorAll("[data-del]").forEach((b) => b.addEventListener("click", async () => {
    try {
      await api(`/api/scope?pattern=${encodeURIComponent(b.dataset.del)}`, { method: "DELETE" });
      toast(`removed ${b.dataset.del}`); refresh();
    } catch (e) { toast(e.message, true); }
  }));
}

// --------------------------------------------------------------- program view (workspace details + request rules)
async function renderProgram(panel) {
  const [st, p] = await Promise.all([api("/api/status"), api("/api/program")]);
  const t = st.target || {};
  const headerRow = (h) => `
    <div class="hdr-row">
      <input class="input mono hdr-name" value="${esc(h.name || "")}" placeholder="X-Bug-Bounty" aria-label="Header name">
      <input class="input mono hdr-val" value="${esc(h.value || "")}" data-masked="${h.masked ? "1" : ""}"
        placeholder="${h.masked ? "saved and hidden; type to replace" : "value"}" aria-label="Header value" ${h.masked ? 'type="password" autocomplete="off"' : ""}>
      <button class="btn btn-ghost btn-icon btn-danger" data-hdr-del aria-label="Remove header">${icon("x")}</button>
    </div>`;
  panel.innerHTML = `
    <div class="prog-grid">
      <form class="setup-card" id="ws-edit">
        <div class="setup-head"><h3>Workspace</h3></div>
        <div class="field"><label for="pe-name">Name</label><input class="input" id="pe-name" value="${esc(t.name || "")}" required></div>
        <div class="field"><label for="pe-domain">Root domain</label><input class="input mono" id="pe-domain" value="${esc(t.root_domain || "")}" placeholder="example.com"></div>
        <div class="field"><label for="pe-platform">Platform</label>
          <select class="input" id="pe-platform">
            ${[["", "None"], ["hackerone", "HackerOne"], ["bugcrowd", "Bugcrowd"], ["private", "Private"]].map(([v, l]) =>
              `<option value="${v}"${(t.platform || "") === v ? " selected" : ""}>${l}</option>`).join("")}
          </select></div>
        <div class="field"><label for="pe-url">Program URL</label><input class="input mono" id="pe-url" value="${esc(t.program_url || "")}" placeholder="https://hackerone.com/example"></div>
        <p class="hint">The workspace folder stays <span class="mono">${esc(st.workspace)}</span>, so your data and history keep their place.</p>
        <div class="dialog-actions"><button class="btn btn-primary" type="submit">Save details</button></div>
      </form>

      <form class="setup-card" id="prog-edit">
        <div class="setup-head"><h3>Request rules</h3>
          <button type="button" class="btn btn-secondary btn-sm" id="prog-import">${icon("upload")}Import scope</button></div>
        <div class="field"><label for="pr-rate">Rate limit (requests per second)</label>
          <input class="input mono" id="pr-rate" type="number" min="0.01" max="1000" step="any" value="${p.rate_limit ?? ""}" placeholder="default ${esc(p.default_rate)}"></div>
        <div class="field"><label>Headers added to every request</label>
          <div id="hdr-list">${p.header_items.map(headerRow).join("")}</div>
          <button type="button" class="btn btn-ghost btn-sm add-hdr" id="hdr-add">${icon("plus")}Add header</button>
          <p class="hint">Values for Authorization, Cookie and other secrets stay hidden here and are kept unless you type a new one.</p></div>
        <div class="field"><label for="pr-ex-in">Vulnerability types the program won't accept</label>
          <div class="chip-input" id="pr-ex">${p.excluded_vulns.map((v) => `<span class="xchip">${esc(v)}<button type="button" aria-label="Remove ${esc(v)}">${icon("x")}</button></span>`).join("")}
            <input id="pr-ex-in" placeholder="Type and press Enter, like self-xss" autocomplete="off"></div></div>
        <div class="field"><label for="pr-notes">Notes</label><textarea class="input" id="pr-notes" rows="3" placeholder="Anything from the program policy you want to remember">${esc(p.notes || "")}</textarea></div>
        <div class="dialog-actions"><button class="btn btn-primary" type="submit">Save rules</button></div>
      </form>
    </div>`;

  const hdrList = $("hdr-list");
  const wireHdr = (row) => row.querySelector("[data-hdr-del]").addEventListener("click", () => row.remove());
  hdrList.querySelectorAll(".hdr-row").forEach(wireHdr);
  $("hdr-add").addEventListener("click", () => {
    hdrList.insertAdjacentHTML("beforeend", headerRow({}));
    const row = hdrList.lastElementChild; wireHdr(row); row.querySelector("input").focus();
  });

  const chips = $("pr-ex");
  const wireChip = (c) => c.querySelector("button").addEventListener("click", () => c.remove());
  chips.querySelectorAll(".xchip").forEach(wireChip);
  $("pr-ex-in").addEventListener("keydown", (e) => {
    const v = e.target.value.trim().replace(/,$/, "");
    if ((e.key === "Enter" || e.key === ",") && v) {
      e.preventDefault();
      e.target.insertAdjacentHTML("beforebegin", `<span class="xchip">${esc(v)}<button type="button" aria-label="Remove ${esc(v)}">${icon("x")}</button></span>`);
      wireChip(e.target.previousElementSibling); e.target.value = "";
    } else if (e.key === "Backspace" && !e.target.value && e.target.previousElementSibling) {
      e.target.previousElementSibling.remove();
    }
  });

  $("ws-edit").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/workspace", jsonBody("PATCH", {
        name: $("pe-name").value.trim(), domain: $("pe-domain").value.trim(),
        platform: $("pe-platform").value, program_url: $("pe-url").value.trim(),
      }));
      toast("workspace saved"); loadStatus(); loadWorkspaces();
    } catch (err) { toast(err.message, true); }
  });
  $("prog-edit").addEventListener("submit", async (e) => {
    e.preventDefault();
    const headers = [];
    for (const row of hdrList.querySelectorAll(".hdr-row")) {
      const name = row.querySelector(".hdr-name").value.trim();
      const val = row.querySelector(".hdr-val");
      if (!name) continue;
      if (val.dataset.masked && !val.value) headers.push({ name, keep: true });
      else headers.push({ name, value: val.value });
    }
    const rate = $("pr-rate").value.trim();
    try {
      await api("/api/program", jsonBody("PUT", {
        rate: rate === "" ? null : Number(rate), headers,
        excluded_vulns: [...chips.querySelectorAll(".xchip")].map((c) => c.textContent.trim()),
        notes: $("pr-notes").value,
      }));
      toast("rules saved"); loadGuard(); renderProgram(panel);
    } catch (err) { toast(err.message, true); }
  });
  $("prog-import").addEventListener("click", openImport);
}

// --------------------------------------------------------------- import dialog (HackerOne / Bugcrowd)
const IMP = { data: null, req: null };

function openImport() {
  _lastFocus = document.activeElement;
  $("imp-modal").hidden = false;
  $("imp-backdrop").hidden = false;
  showImportStep("source");
}
function closeImport() {
  if ($("imp-modal").hidden) return;
  $("imp-modal").hidden = true;
  $("imp-backdrop").hidden = true;
  $("imp-token").value = "";
  IMP.data = null;
  if (_lastFocus && _lastFocus.focus) _lastFocus.focus();
}
function showImportStep(step) {
  $("imp-source").hidden = step !== "source";
  $("imp-review").hidden = step !== "review";
  $("imp-title").textContent = step === "review" ? "Check the rules before saving" : "Import scope";
  if (step === "source") syncImportSource();
}
function syncImportSource() {
  const src = segValue($("imp-modal"), "imp-src") || "h1";
  $("imp-modal").dataset.src = src;
  $("imp-handle-label").textContent = src === "bc" ? "Engagement code" : "Program handle";
  $("imp-handle").placeholder = src === "bc" ? "example-corp or the engagement page link" : "example or https://hackerone.com/example";
}

async function readImport() {
  const src = segValue($("imp-modal"), "imp-src") || "h1";
  let req;
  if (src === "paste") {
    req = { platform: $("imp-paste-platform").value, mode: "paste", text: $("imp-text").value };
    if (!req.text.trim()) return toast("Paste the export or choose a file first", true);
  } else {
    req = {
      platform: src === "bc" ? "bugcrowd" : "hackerone", mode: "api",
      handle: $("imp-handle").value.trim(), username: $("imp-user").value.trim(),
      token: $("imp-token").value, region: $("imp-region").value,
    };
  }
  const btn = $("imp-read");
  btn.disabled = true; btn.textContent = "Reading…";
  try {
    const data = await api("/api/import/preview", jsonBody("POST", req));
    IMP.data = data; IMP.req = { platform: req.platform };
    $("imp-token").value = "";   // used once, not kept in the page
    renderImportReview();
    showImportStep("review");
  } catch (e) { toast(e.message, true); }
  finally { btn.disabled = false; btn.textContent = "Read scope"; }
}

function renderImportReview() {
  const d = IMP.data;
  const prog = d.program || {};
  const actTag = { in: '<span class="tag st-accent">in</span>', out: '<span class="tag sev-critical">out</span>', skip: '<span class="tag tag-plain">listed</span>' };
  const rows = d.items.map((it, i) => {
    const can = it.action !== "skip" && !it.existing;
    const bounty = it.bounty === true ? "yes" : it.bounty === false ? "no" : "";
    const note = [it.existing ? `Already a ${it.existing} rule.` : "", it.note].filter(Boolean).join(" ");
    return `<tr class="${can ? "" : "muted-row"}">
      <td><input type="checkbox" class="imp-pick" data-i="${i}" ${can ? "checked" : "disabled"} aria-label="Save ${esc(it.pattern || it.identifier)}"></td>
      <td>${actTag[it.action] || ""}</td>
      <td class="mono">${esc(it.pattern || it.identifier)}${it.pattern && it.pattern !== it.identifier ? `<div class="text-muted small">from ${esc(it.identifier)}</div>` : ""}</td>
      <td class="text-muted">${esc(it.asset_type)}</td>
      <td class="text-muted">${bounty}</td>
      <td class="imp-note">${esc(note)}${it.instruction ? `<details><summary>Program note</summary><p>${esc(it.instruction)}</p></details>` : ""}</td>
    </tr>`;
  }).join("");
  const sug = d.suggestions || {};
  const sugRows = [];
  if (sug.rate) sugRows.push(`<label class="sug"><input type="checkbox" id="sug-rate"> Set the rate limit to <b class="mono">${esc(sug.rate)}</b> per second <span class="text-muted">(policy says “${esc(sug.rate_text)}”)</span></label>`);
  (sug.headers || []).forEach((h, i) => sugRows.push(`<label class="sug"><input type="checkbox" class="sug-hdr" data-i="${i}"> Add header <b class="mono">${esc(h.name)}</b>
     <input class="input mono sug-val" data-i="${i}" value="${esc(h.value)}" placeholder="${esc(h.hint || "value")}"></label>`));

  $("imp-review").querySelector(".imp-summary").innerHTML = `
    <div><b>${esc(prog.name || prog.handle || "Program")}</b>${prog.offers_bounties === false ? ' <span class="tag tag-plain">no bounty</span>' : ""}</div>
    <div class="text-muted">${d.counts.in} in scope · ${d.counts.out} out of scope · ${d.counts.skip} listed for reference only</div>`;
  $("imp-table").innerHTML = d.items.length
    ? `<table class="table"><thead><tr><th><input type="checkbox" id="imp-all" checked aria-label="Select all"></th><th>Rule</th><th>Pattern</th><th>Asset type</th><th>Bounty</th><th>Why</th></tr></thead><tbody>${rows}</tbody></table>`
    : `<div class="empty">This export had no assets.</div>`;
  $("imp-policy").innerHTML = prog.policy
    ? `<details><summary>Read the program policy (${prog.policy.length.toLocaleString()} characters)</summary><pre class="policy">${esc(prog.policy)}</pre></details>`
    : `<p class="hint">No policy text came with this import. Read it on the program page before you start.</p>`;
  $("imp-sugs").innerHTML = sugRows.length
    ? `<h4>The policy seems to ask for these. Nothing is applied unless you tick it.</h4>${sugRows.join("")}`
    : "";
  const all = $("imp-all");
  if (all) all.addEventListener("change", () => $("imp-table").querySelectorAll(".imp-pick:not(:disabled)").forEach((c) => { c.checked = all.checked; }));
  updateImportCount();
  $("imp-table").addEventListener("change", updateImportCount);
}
function updateImportCount() {
  const n = $("imp-table").querySelectorAll(".imp-pick:checked").length;
  $("imp-apply").textContent = n ? `Save ${n} rule${n === 1 ? "" : "s"}` : "Save";
}

async function applyImport() {
  const d = IMP.data;
  if (!d) return;
  const items = [...$("imp-table").querySelectorAll(".imp-pick:checked")].map((c) => {
    const it = d.items[Number(c.dataset.i)];
    return { pattern: it.pattern, action: it.action, note: (it.note || "").replace(/Listed twice\.?/, "").trim().slice(0, 120) };
  });
  const rateOn = $("sug-rate") && $("sug-rate").checked;
  const hdrs = [...document.querySelectorAll(".sug-hdr:checked")].map((c) => {
    const i = c.dataset.i;
    return { name: d.suggestions.headers[i].name, value: document.querySelector(`.sug-val[data-i="${i}"]`).value.trim() };
  });
  if (hdrs.some((h) => !h.value)) return toast("Fill in a value for each header you ticked", true);
  if (!items.length && !rateOn && !hdrs.length) return toast("Tick at least one rule", true);
  try {
    let added = 0, skipped = [];
    if (items.length) {
      const r = await api("/api/import/apply", jsonBody("POST", {
        platform: IMP.req.platform, program: (d.program && (d.program.handle || d.program.name)) || "", items,
      }));
      added = r.added.length; skipped = r.skipped;
    }
    if (rateOn || hdrs.length) {
      const p = await api("/api/program");
      const headers = p.header_items.filter((h) => !hdrs.some((n) => n.name.toLowerCase() === h.name.toLowerCase()))
        .map((h) => (h.masked ? { name: h.name, keep: true } : { name: h.name, value: h.value }));
      await api("/api/program", jsonBody("PUT", {
        rate: rateOn ? d.suggestions.rate : p.rate_limit, headers: headers.concat(hdrs),
        excluded_vulns: p.excluded_vulns, notes: p.notes,
      }));
    }
    closeImport();
    toast(`saved ${added} rule${added === 1 ? "" : "s"}${skipped.length ? `, skipped ${skipped.length}` : ""}`);
    loadGuard();
    if (STATE.tab === "scope" || STATE.tab === "program") loadTab(STATE.tab); else loadTab("scope");
  } catch (e) { toast(e.message, true); }
}

function wireImport() {
  $("imp-close").addEventListener("click", closeImport);
  $("imp-backdrop").addEventListener("click", closeImport);
  $("imp-modal").querySelectorAll('input[name="imp-src"]').forEach((r) => r.addEventListener("change", syncImportSource));
  $("imp-read").addEventListener("click", readImport);
  $("imp-back").addEventListener("click", () => showImportStep("source"));
  $("imp-apply").addEventListener("click", applyImport);
  $("imp-file").addEventListener("change", (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    if (f.size > 5_000_000) return toast("That file is over 5 MB", true);
    const rd = new FileReader();
    rd.onload = () => {
      $("imp-text").value = rd.result;
      if (/\.csv$/i.test(f.name)) {
        $("imp-paste-platform").value = "hackerone";
        $("imp-paste-platform").dispatchEvent(new Event("change"));
      }
    };
    rd.readAsText(f);
  });
}

// --------------------------------------------------------------- scope guard + request log
async function loadGuard() {
  const box = $("guard-info");
  const pill = $("scope-pill");
  let p;
  try { p = await api("/api/program"); }
  catch (e) {
    box.innerHTML = `<div class="box-head"><h2>Scope guard</h2></div><div class="error-line">${esc(e.message)}</div>`;
    pill.className = "pill bad"; pill.lastElementChild.textContent = "scope unknown";
    return;
  }
  const n = p.in_scope.length;
  pill.className = "pill " + (n ? "on" : "bad");
  pill.lastElementChild.textContent = n ? `${n} in · ${p.out_of_scope.length} out` : "no scope: nothing sent";
  const rules = (list, cls) => list.map((r) => `<span class="tag tag-mono ${cls}">${esc(r)}</span>`).join("");
  box.innerHTML = `<div class="box-head"><h2>Scope guard</h2>${n ? '<span class="dot live">armed</span>' : '<span class="dot bad">nothing will be sent</span>'}</div>
    <div class="kv"><b>in</b><span class="rules">${n ? rules(p.in_scope, "st-accent") : '<span class="text-muted">none</span>'}</span></div>
    <div class="kv"><b>out</b><span class="rules">${p.out_of_scope.length ? rules(p.out_of_scope, "sev-critical") : '<span class="text-muted">none</span>'}</span></div>
    <div class="kv"><b>rate</b><span class="mono">${esc(p.rate)} req/s</span></div>
    <div class="kv"><b>headers</b><span class="mono">${p.headers.length ? esc(p.headers.join(", ")) : "none"}</span></div>
    ${p.dry_run ? `<div class="kv"><b>mode</b><span class="tag sev-medium">dry-run: nothing is sent</span></div>` : ""}
    <p class="hint"><button class="linkish" data-goto="scope">Edit scope</button> · <button class="linkish" data-goto="program">Rate and headers</button></p>`;
  box.querySelectorAll("[data-goto]").forEach((b) => b.addEventListener("click", () => loadTab(b.dataset.goto)));
}

async function loadChecks() {
  try {
    const checks = await api("/api/checks");
    const sel = $("hunt-check");
    for (const c of checks) {
      const o = el("option");
      o.value = c.name;
      o.textContent = c.name;
      o.title = c.description || "";
      sel.appendChild(o);
    }
  } catch (e) {}
}

async function renderRequests(panel) {
  const reqs = await api("/api/requests?last=200");
  if (!reqs.length) { panel.innerHTML = emptyState("No requests logged yet. Every request the scope guard sends, blocks or dry-runs shows up here.", null, "swap"); return; }
  const count = (a) => reqs.filter((r) => r.action === a).length;
  const actCls = (a) => (a === "blocked" ? "sev-critical" : a === "dry-run" ? "sev-medium" : "st-live");
  const rows = reqs.map((r) => {
    const time = (r.ts || "").replace("T", " ").slice(11, 19) || (r.ts || "");
    const result = r.action === "blocked"
      ? `<span class="rule">${esc(r.reason || "blocked")}</span>`
      : r.status != null ? `<span class="code ${codeCls(r.status)}">${esc(r.status)}</span>` : `<span class="text-muted">${esc(r.reason || "")}</span>`;
    const method = String(r.method || "").toUpperCase();
    return `<tr class="${r.action === "blocked" ? "blocked" : ""}"><td class="mono ts" title="${esc(r.ts || "")}">${esc(time)}</td>
      <td><span class="method m-${esc(method.toLowerCase())}">${esc(method)}</span></td>
      <td><span class="tag ${actCls(r.action)}">${esc(r.action)}</span>${r.passive ? ' <span class="tag tag-plain">passive</span>' : ""}</td>
      <td class="mono wrap">${esc((r.url || "").slice(0, 120))}</td><td>${result}</td></tr>`;
  });
  panel.innerHTML = `<div class="req-summary">
      <span class="pill">${reqs.length} logged</span>
      <span class="pill"><span class="dot live">${count("sent")} sent</span></span>
      <span class="pill ${count("blocked") ? "bad" : ""}">${count("blocked")} blocked</span>
      ${count("dry-run") ? `<span class="pill warn">${count("dry-run")} dry-run</span>` : ""}
    </div>
    <p class="view-note">Latest 200 lines of this workspace's requests.jsonl, newest first. Blocked rows show the rule that stopped them.</p>` +
    table(["Time", "Method", "Action", "URL", "Status / blocked by"], rows);
}

// --------------------------------------------------------------- finding slide-over
async function openFinding(id) {
  let f;
  try { f = await api(`/api/findings/${encodeURIComponent(id)}`); }
  catch (e) { return toast(e.message, true); }
  const drawer = $("drawer");
  drawer.className = "drawer " + sevClass(f.severity);
  $("drawer-title").innerHTML = `<span class="fcard-top">${sevPill(f.severity)}${statusTag(f.status)}</span>${esc(f.title)}`;
  const body = $("drawer-body");
  let html = `<div class="facts"><div><b>Class</b><span>${esc(f.vuln_class)}</span></div><div><b>Parameter</b><span>${esc(f.parameter || "—")}</span></div>`;
  if (f.url) html += `<div class="wide"><b>URL</b><span>${esc(f.url)}</span></div>`;
  html += `</div>`;
  if (f.description) html += `<h3>Description</h3><p>${esc(f.description)}</p>`;
  if (f.impact) html += `<h3>Impact</h3><p>${esc(f.impact)}</p>`;
  if (Array.isArray(f.reproduction_steps) && f.reproduction_steps.length)
    html += `<h3>Reproduction</h3><ol>${f.reproduction_steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>`;
  if (Array.isArray(f.evidence) && f.evidence.length) {
    html += `<h3>Evidence</h3>`;
    f.evidence.forEach((ev, i) => {
      const text = typeof ev === "string" ? ev : (ev.content || JSON.stringify(ev));
      const kind = typeof ev === "object" && ev && ev.kind ? ev.kind : "evidence";
      html += `<div class="evidence" style="margin-top:14px"><span class="kind">${esc(kind)}</span>
        <button class="btn btn-icon btn-ghost btn-sm" data-copy="${i}" aria-label="Copy ${esc(kind)}" title="Copy">${icon("copy")}</button><pre>${esc(text)}</pre></div>`;
    });
  }
  if (f.remediation) html += `<h3>Remediation</h3><p>${esc(f.remediation)}</p>`;
  if (Array.isArray(f.references) && f.references.length)
    html += `<h3>References</h3><div class="refs">${f.references.map((r) => `<div>${esc(r)}</div>`).join("")}</div>`;
  body.innerHTML = html;
  body.querySelectorAll("[data-copy]").forEach((b) => b.addEventListener("click", async () => {
    const pre = b.parentElement.querySelector("pre");
    try { await navigator.clipboard.writeText(pre.textContent); toast("copied"); }
    catch (e) { toast("copy is not available here", true); }
  }));
  drawer.hidden = false;
  $("drawer-backdrop").hidden = false;
  $("drawer-close").focus();
}
function closeDrawer() { $("drawer").hidden = true; $("drawer-backdrop").hidden = true; }

// --------------------------------------------------------------- jobs
function setJobStatus(cls, text) {
  const s = $("job-status");
  s.className = "job-status " + cls;
  s.textContent = text;
  const running = cls === "running";
  STATE.job = running ? text.replace(/^running: /, "") : null;
  $("prompt-text").textContent = running ? `${STATE.job} running…` : "";
  ["btn-recon", "btn-surface", "btn-hunt"].forEach((id) => { $(id).disabled = running; });
}

async function startJob(path, bodyObj) {
  try {
    await api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(bodyObj || {}) });
  } catch (e) { toast(e.message, true); }
}

// --------------------------------------------------------------- live terminal + websocket
function lineClass(text) {
  const t = String(text).trim();
  if (/^✓/.test(t)) return "ev-ok";
  if (/^!|blocked|out of scope/i.test(t)) return "ev-warn";
  if (/^✗|error|failed/i.test(t)) return "ev-bad";
  if (/^No findings/i.test(t)) return "ev-dim";
  return "ev-phase";
}

function logLine(cls, text, job, extra) {
  const log = $("log");
  const ts = new Date().toLocaleTimeString([], { hour12: false });
  const line = el("div", `line ${cls}${extra ? " " + extra : ""}`);
  const tag = job ? String(job) : "sys";
  line.innerHTML = `<span class="t">${ts}</span><span class="pfx p-${esc(tag)}">[${esc(tag)}]</span><span class="msg">${esc(text)}</span>`;
  const stick = log.scrollTop + log.clientHeight >= log.scrollHeight - 24;
  log.appendChild(line);
  if (stick) log.scrollTop = log.scrollHeight;
  while (log.children.length > 400) log.removeChild(log.firstChild);
}

function handleEvent(ev) {
  if (ev.type === "state") {
    if (ev.status === "running") setJobStatus("running", `running: ${ev.job}`);
    return;
  }
  if (ev.type === "job_start") { setJobStatus("running", `running: ${ev.job}`); logLine("ev-start", `▶ ${ev.job} started`, ev.job); return; }
  if (ev.type === "job_done") {
    setJobStatus("done", `done: ${ev.job}`);
    const summary = Object.entries(ev.summary || {}).map(([k, v]) => `${k}=${v}`).join(" ");
    logLine("ev-done", `✓ ${ev.job} done ${summary}`, ev.job);
    loadStatus(); loadTab(STATE.tab); loadGuard();
    return;
  }
  if (ev.type === "job_error") { setJobStatus("error", `error: ${ev.job}`); logLine("ev-error", `✗ ${ev.error}`, ev.job); return; }
  if (ev.type === "log") { logLine(lineClass(ev.line), ev.line, ev.job); return; }
  if (ev.type === "progress") {
    if (ev.phase === "finding") {
      logLine("ev-finding", `◆ ${(ev.severity || "").toUpperCase()} ${ev.title}`, ev.job, sevClass(ev.severity));
      if (STATE.tab === "overview" || STATE.tab === "findings") loadStatus();
    } else if (ev.phase === "vector") {
      logLine("ev-phase", `• vector: ${ev.title}`, ev.job);
    } else {
      logLine("ev-phase", `• ${ev.phase}: ${ev.count != null ? ev.count : (ev.detail || "")}`, ev.job);
      loadStatus();
    }
  }
}

function setConn(live) {
  const c = $("conn");
  c.classList.toggle("live", live);
  c.lastElementChild.textContent = live ? "live" : "offline";
}

function connectWS() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws?token=${encodeURIComponent(TOKEN)}`);
  ws.onopen = () => setConn(true);
  ws.onclose = () => { setConn(false); setTimeout(connectWS, 2000); };
  ws.onmessage = (m) => { try { handleEvent(JSON.parse(m.data)); } catch (e) {} };
}

// --------------------------------------------------------------- workspaces
async function loadWorkspaces() {
  const list = await api("/api/workspaces");
  const sel = $("ws-select");
  sel.innerHTML = "";
  for (const w of list) {
    const o = el("option");
    o.value = w.slug;
    o.textContent = `${w.slug} (${w.findings})`;
    o.selected = w.active;
    sel.appendChild(o);
  }
  renderWsMenu(list);
  return list;
}

// Workspace switcher: a styled trigger and menu that drive the hidden native select.
let _wsList = [];
function renderWsMenu(list) {
  _wsList = list;
  const active = list.find((w) => w.active) || list[0];
  $("ws-name-label").textContent = active ? active.slug : "no workspace";
  $("ws-count").textContent = active ? `${active.findings} findings` : "";
  $("ws-trigger").querySelector(".ws-glyph").textContent = active ? active.slug.slice(0, 1) : "+";
  $("ws-list").innerHTML = list.map((w, i) => `
    <li class="ws-opt" role="option" id="ws-opt-${i}" data-slug="${esc(w.slug)}" aria-selected="${w === active}">
      <span class="ws-glyph">${esc(w.slug.slice(0, 1))}</span><span>${esc(w.slug)}</span>
      <span class="n">${esc(w.findings)}</span>${icon("check")}
    </li>`).join("");
  $("ws-list").querySelectorAll(".ws-opt").forEach((li) => {
    li.addEventListener("click", () => pickWorkspace(li.dataset.slug));
    li.addEventListener("mousemove", () => highlightWs(Number(li.id.split("-").pop())));
  });
}
let _wsHl = -1;
function highlightWs(i) {
  const opts = $("ws-list").querySelectorAll(".ws-opt");
  if (!opts.length) return;
  _wsHl = (i + opts.length) % opts.length;
  opts.forEach((o, j) => o.classList.toggle("hl", j === _wsHl));
  $("ws-trigger").setAttribute("aria-activedescendant", `ws-opt-${_wsHl}`);
  opts[_wsHl].scrollIntoView({ block: "nearest" });
}
function openWsMenu() {
  $("ws-menu").hidden = false;
  $("ws-trigger").setAttribute("aria-expanded", "true");
  highlightWs(Math.max(0, _wsList.findIndex((w) => w.active)));
}
function closeWsMenu() {
  $("ws-menu").hidden = true;
  $("ws-trigger").setAttribute("aria-expanded", "false");
  $("ws-trigger").removeAttribute("aria-activedescendant");
}
function pickWorkspace(slug) {
  closeWsMenu();
  $("ws-trigger").focus();
  const sel = $("ws-select");
  if (!slug || slug === sel.value) return;
  sel.value = slug;
  sel.dispatchEvent(new Event("change"));
}
function wireWsMenu() {
  const trig = $("ws-trigger");
  trig.addEventListener("click", () => ($("ws-menu").hidden ? openWsMenu() : closeWsMenu()));
  trig.addEventListener("keydown", (e) => {
    const open = !$("ws-menu").hidden;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!open) openWsMenu(); else highlightWs(_wsHl + (e.key === "ArrowDown" ? 1 : -1));
    } else if ((e.key === "Enter" || e.key === " ") && open) {
      e.preventDefault();
      const li = $("ws-list").querySelectorAll(".ws-opt")[_wsHl];
      if (li) pickWorkspace(li.dataset.slug);
    } else if (e.key === "Escape" && open) {
      e.stopPropagation(); closeWsMenu();
    }
  });
  document.addEventListener("click", (e) => { if (!$("ws-pick").contains(e.target)) closeWsMenu(); });
}

// --------------------------------------------------------- themed dropdowns
// Every <select class="input"> gets the workspace switcher's look: a styled trigger and a
// menu that drive the native select. The select stays in the page, hidden, so code keeps
// reading .value and listening for "change" as before. Code that sets .value itself should
// dispatch "change" afterwards so the trigger shows the new choice.
let _ddOpen = null;   // the dropdown whose menu is showing
let _ddSeq = 0;

function enhanceSelect(sel) {
  if (sel.dataset.themed || sel.multiple) return;
  sel.dataset.themed = "1";
  const n = ++_ddSeq;
  const wrap = el("div", "dd");
  sel.parentNode.insertBefore(wrap, sel);
  wrap.appendChild(sel);
  sel.classList.add("sr-only");
  sel.tabIndex = -1;
  sel.setAttribute("aria-hidden", "true");

  const mono = sel.classList.contains("mono");
  const trig = el("button", `input dd-trigger${mono ? " mono" : ""}`,
    `<span class="dd-label" id="dd${n}-val"></span>${icon("chevron")}`);
  trig.type = "button";
  trig.id = `dd${n}-trigger`;
  trig.setAttribute("aria-haspopup", "listbox");
  trig.setAttribute("aria-expanded", "false");
  trig.setAttribute("aria-controls", `dd${n}-list`);
  wrap.appendChild(trig);

  // accessible name: the field's <label>, else the select's aria-label
  const labels = sel.id ? [...document.querySelectorAll(`label[for="${CSS.escape(sel.id)}"]`)] : [];
  let nameId;
  if (labels.length) {
    nameId = labels[0].id || (labels[0].id = `dd${n}-name`);
    labels.forEach((l) => l.addEventListener("click", (e) => { e.preventDefault(); if (!trig.disabled) trig.focus(); }));
  } else {
    const s = el("span", "sr-only", esc(sel.getAttribute("aria-label") || sel.title || ""));
    nameId = s.id = `dd${n}-name`;
    wrap.appendChild(s);
  }
  trig.setAttribute("aria-labelledby", `${nameId} dd${n}-val`);

  const menu = el("div", `dd-menu${mono ? " mono" : ""}`);
  menu.innerHTML = `<ul role="listbox" id="dd${n}-list" aria-labelledby="${nameId}"></ul>`;
  const list = menu.firstElementChild;
  let hl = -1, typed = "", typedAt = 0;
  const ctl = { wrap, menu, close: () => close(), place: () => place() };

  const opts = () => [...sel.options];
  function sync() {
    const o = sel.options[sel.selectedIndex];
    trig.querySelector(".dd-label").textContent = o ? o.textContent : "";
    trig.title = o && o.title ? o.title : "";
    trig.disabled = sel.disabled;
    if (_ddOpen === ctl) build();
  }
  function build() {
    const cur = sel.selectedIndex;
    list.innerHTML = opts().map((o, i) => `
      <li class="dd-opt" role="option" id="dd${n}-opt-${i}" data-i="${i}" aria-selected="${i === cur}"${o.disabled ? ' aria-disabled="true"' : ""}${o.title ? ` title="${esc(o.title)}"` : ""}>
        <span class="dd-text">${esc(o.textContent)}</span>${icon("check")}
      </li>`).join("");
    list.querySelectorAll(".dd-opt").forEach((li) => {
      li.addEventListener("click", () => pick(Number(li.dataset.i)));
      li.addEventListener("mousemove", () => highlight(Number(li.dataset.i), false));
    });
    if (hl >= 0) highlight(hl, false);
  }
  function highlight(i, scroll = true) {
    const lis = list.querySelectorAll(".dd-opt");
    if (!lis.length) return;
    hl = Math.max(0, Math.min(i, lis.length - 1));
    lis.forEach((li, j) => li.classList.toggle("hl", j === hl));
    trig.setAttribute("aria-activedescendant", `dd${n}-opt-${hl}`);
    if (scroll) lis[hl].scrollIntoView({ block: "nearest" });
  }
  function step(from, dir) {
    const os = opts();
    for (let i = from + dir; i >= 0 && i < os.length; i += dir) if (!os[i].disabled) return i;
    return from;
  }
  function place() {
    const r = trig.getBoundingClientRect();
    menu.style.minWidth = `${r.width}px`;
    const mh = menu.offsetHeight, mw = menu.offsetWidth;
    const below = innerHeight - r.bottom;
    const top = below < mh + 12 && r.top > below ? r.top - 6 - mh : r.bottom + 6;
    menu.style.top = `${Math.max(8, top)}px`;
    menu.style.left = `${Math.max(8, Math.min(r.left, innerWidth - mw - 8))}px`;
  }
  function open() {
    if (trig.disabled) return;
    if (_ddOpen && _ddOpen !== ctl) _ddOpen.close();
    _ddOpen = ctl;
    hl = Math.max(0, sel.selectedIndex);
    sync();   // rebuilds the list too, since this menu now counts as open
    document.body.appendChild(menu);
    place();
    trig.setAttribute("aria-expanded", "true");
    highlight(hl);
  }
  function close() {
    if (_ddOpen === ctl) _ddOpen = null;
    menu.remove();
    trig.setAttribute("aria-expanded", "false");
    trig.removeAttribute("aria-activedescendant");
  }
  function pick(i) {
    const o = sel.options[i];
    close();
    trig.focus();
    if (!o || o.disabled || i === sel.selectedIndex) return;
    sel.selectedIndex = i;
    sync();
    sel.dispatchEvent(new Event("change", { bubbles: true }));
  }
  function typeahead(ch) {
    const now = Date.now();
    typed = now - typedAt > 700 ? ch : typed + ch;
    typedAt = now;
    const os = opts();
    const start = typed.length === 1 ? hl + 1 : hl;
    for (let k = 0; k < os.length; k++) {
      const i = (start + k) % os.length;
      if (!os[i].disabled && os[i].textContent.trim().toLowerCase().startsWith(typed)) return highlight(i);
    }
  }

  trig.addEventListener("click", () => (_ddOpen === ctl ? close() : open()));
  trig.addEventListener("keyup", (e) => { if (e.key === " ") e.preventDefault(); });   // Space is handled on keydown
  trig.addEventListener("keydown", (e) => {
    const isOpen = _ddOpen === ctl;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!isOpen) open(); else highlight(step(hl, e.key === "ArrowDown" ? 1 : -1));
    } else if ((e.key === "Home" || e.key === "End") && isOpen) {
      e.preventDefault();
      highlight(e.key === "Home" ? step(-1, 1) : step(sel.options.length, -1));
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      if (isOpen) pick(hl); else open();
    } else if (e.key === "Escape" && isOpen) {
      e.stopPropagation();
      close();
    } else if (e.key === "Tab" && isOpen) {
      close();
    } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      if (!isOpen) open();
      typeahead(e.key.toLowerCase());
    }
  });

  // keep the trigger in step: code that sets .value directly fires "change" afterwards
  sel.addEventListener("change", sync);
  if (sel.form) sel.form.addEventListener("reset", () => setTimeout(sync));
  new MutationObserver(sync).observe(sel, { childList: true, subtree: true, attributes: true, attributeFilter: ["disabled", "selected"] });

  sync();
}

function themeSelects(root) {
  if (root.matches && root.matches("select.input")) enhanceSelect(root);
  if (root.querySelectorAll) root.querySelectorAll("select.input").forEach(enhanceSelect);
}
function wireDropdowns() {
  themeSelects(document.body);
  // views and dialogs render selects later (findings filter, program form): theme those too
  new MutationObserver((muts) => {
    for (const m of muts) m.addedNodes.forEach((node) => { if (node.nodeType === 1) themeSelects(node); });
  }).observe(document.body, { childList: true, subtree: true });
  document.addEventListener("click", (e) => {
    if (_ddOpen && !_ddOpen.wrap.contains(e.target) && !_ddOpen.menu.contains(e.target)) _ddOpen.close();
  });
  const follow = (e) => {
    if (!_ddOpen) return;
    if (!_ddOpen.wrap.isConnected) return _ddOpen.close();
    if (e && e.type === "scroll" && _ddOpen.menu.contains(e.target)) return;
    _ddOpen.place();
  };
  window.addEventListener("resize", follow);
  window.addEventListener("scroll", follow, true);
}

let _lastFocus = null;
function openModal() {
  _lastFocus = document.activeElement;
  $("ws-modal").hidden = false;
  $("modal-backdrop").hidden = false;
  setTimeout(() => $("ws-name").focus(), 50);
}
function closeModal() {
  $("ws-modal").hidden = true;
  $("modal-backdrop").hidden = true;
  if (_lastFocus && _lastFocus.focus) _lastFocus.focus();
}
async function submitWorkspace(e) {
  e.preventDefault();
  const name = $("ws-name").value.trim();
  if (!name) return toast("Name is required", true);
  try {
    const r = await api("/api/workspaces", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name, domain: $("ws-domain").value.trim(),
        platform: $("ws-platform").value, program_url: $("ws-program").value.trim(),
      }),
    });
    closeModal();
    $("ws-form").reset();
    toast(r.created ? `created ${r.slug}` : `switched to ${r.slug}`);
    hideOnboarding();
    await loadWorkspaces();
    await loadStatus();
    loadGuard();
    await loadTab(r.created ? "scope" : (STATE.tab === "scope" ? "scope" : "overview"));
    if (r.created) toast("Next: add scope rules here, or import them from the program page");
  } catch (err) { toast(err.message, true); }
}

// --------------------------------------------------------------- onboarding
function showOnboarding() {
  $("stats").innerHTML = "";
  $("target-line").innerHTML = "";
  $("view-title").textContent = "";
  $("tabs").style.display = "none";
  $("panel").innerHTML = `
    <div class="onboard">
      ${icon("mark")}
      <h2>Welcome to Mewtwo</h2>
      <p>Create a workspace for your target to start recon, surface mapping and hunting, all from here.</p>
      <button class="btn btn-primary" id="onboard-create">Create workspace</button>
    </div>`;
  $("onboard-create").addEventListener("click", openModal);
}
function hideOnboarding() { $("tabs").style.display = ""; }

async function loadHealth() {
  try {
    const h = await api("/api/health");
    $("badge-ai").classList.toggle("on", !!h.ai_configured);
    $("badge-dry").classList.toggle("warn", !!h.dry_run);
  } catch (e) {}
}

function wire() {
  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => loadTab(b.dataset.tab)));
  $("ws-select").addEventListener("change", async (e) => {
    try { await api(`/api/workspaces/${encodeURIComponent(e.target.value)}/activate`, { method: "POST" }); }
    catch (err) { await loadWorkspaces().catch(() => {}); return toast(err.message, true); }
    await loadWorkspaces(); await loadStatus(); await loadTab(STATE.tab); loadGuard(); toast(`switched to ${e.target.value}`);
  });
  $("btn-recon").addEventListener("click", () => triggerJob("recon"));
  $("btn-surface").addEventListener("click", () => triggerJob("surface"));
  $("btn-hunt").addEventListener("click", () => triggerJob("hunt"));
  $("log-clear").addEventListener("click", () => { $("log").innerHTML = ""; });
  $("drawer-close").addEventListener("click", closeDrawer);
  $("drawer-backdrop").addEventListener("click", closeDrawer);
  $("btn-new-ws").addEventListener("click", () => { closeWsMenu(); openModal(); });
  wireWsMenu();
  wireDropdowns();
  $("ws-modal-close").addEventListener("click", closeModal);
  $("ws-cancel").addEventListener("click", closeModal);
  $("modal-backdrop").addEventListener("click", closeModal);
  $("ws-form").addEventListener("submit", submitWorkspace);
  wireImport();
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && _ddOpen) { _ddOpen.close(); return; }   // first Escape closes an open dropdown only
    if (e.key === "Escape") { closeWsMenu(); closeDrawer(); closeModal(); closeImport(); }
  });
}

async function boot() {
  wire();
  connectWS();
  await loadHealth();
  const workspaces = await loadWorkspaces();
  if (!workspaces.length) {
    showOnboarding();
    return;
  }
  hideOnboarding();
  await loadStatus();
  loadChecks();
  loadGuard();
  await loadTab("overview");
  const js = await api("/api/jobs").catch(() => null);
  if (js && js.status === "running") setJobStatus("running", `running: ${js.job}`);
}

boot();
