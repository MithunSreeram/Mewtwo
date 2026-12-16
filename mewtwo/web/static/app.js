"use strict";

const $ = (id) => document.getElementById(id);
const el = (tag, cls, html) => { const e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; };
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const icon = (name) => `<svg class="icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const pct = (n, total) => (total ? Math.max(0, Math.min(100, (n / total) * 100)) : 0).toFixed(1);

async function api(path, opts) {
  opts = opts || {};
  const method = (opts.method || "GET").toUpperCase();
  if (method !== "GET") {
    // The server rejects state-changing requests without this header (CSRF guard).
    opts.headers = Object.assign({}, opts.headers, { "X-Mewtwo": "1" });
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
  vectors: "Attack surface", findings: "Findings", scope: "Scope", requests: "Requests",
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

async function renderScope(panel) {
  const entries = await api("/api/scope");
  const typeLabel = { in_scope: "in scope", out_of_scope: "out of scope", informational: "info" };
  const typeCls = { in_scope: "st-accent", out_of_scope: "sev-critical", informational: "sev-informational" };
  const order = { in_scope: 0, out_of_scope: 1, informational: 2 };
  entries.sort((a, b) => (order[a.scope_type] ?? 9) - (order[b.scope_type] ?? 9));
  const rows = entries.map((e) =>
    `<tr><td class="mono">${esc(e.pattern)}</td><td><span class="tag ${typeCls[e.scope_type] || ""}">${esc(typeLabel[e.scope_type] || e.scope_type)}</span></td>
     <td class="text-muted">${esc(e.notes || "")}</td><td class="num"><button class="btn btn-ghost btn-sm btn-danger" data-del="${esc(e.pattern)}">remove</button></td></tr>`);
  panel.innerHTML = `
    <div class="scope-add">
      <input class="input grow" id="scope-pattern" placeholder="*.example.com" aria-label="Scope pattern">
      <select class="input" id="scope-type" aria-label="Scope type">
        <option value="in">in scope</option>
        <option value="out">out of scope</option>
        <option value="info">informational</option>
      </select>
      <button class="btn btn-primary" id="scope-add-btn">${icon("plus")}Add rule</button>
    </div>
    <p class="view-note">Every recon and hunt request goes through the scope guard. Out-of-scope rules always win, and with no in-scope rule nothing is sent. Changes apply to the next request.</p>
    ${entries.length ? table(["Pattern", "Type", "Notes", ""], rows) : emptyState("No scope rules yet. Add the program's in-scope domains above.", null, "shield")}`;

  $("scope-add-btn").addEventListener("click", async () => {
    const pattern = $("scope-pattern").value.trim();
    if (!pattern) return toast("Enter a pattern", true);
    try {
      await api("/api/scope", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pattern, scope_type: $("scope-type").value }) });
      toast(`added ${pattern}`); renderScope(panel); loadGuard();
    } catch (e) { toast(e.message, true); }
  });
  $("scope-pattern").addEventListener("keydown", (e) => { if (e.key === "Enter") $("scope-add-btn").click(); });
  panel.querySelectorAll("[data-del]").forEach((b) => b.addEventListener("click", async () => {
    try {
      await api(`/api/scope?pattern=${encodeURIComponent(b.dataset.del)}`, { method: "DELETE" });
      toast(`removed ${b.dataset.del}`); renderScope(panel); loadGuard();
    } catch (e) { toast(e.message, true); }
  }));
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
    <p class="hint">Set the rate and headers with <span class="mono">mewtwo program set</span>.</p>`;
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
  const ws = new WebSocket(`${proto}://${location.host}/ws`);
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
    await loadTab(STATE.tab === "scope" ? "scope" : "overview");
    if (r.created) toast("Next: add in-scope patterns in the Scope view");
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
  $("ws-modal-close").addEventListener("click", closeModal);
  $("ws-cancel").addEventListener("click", closeModal);
  $("modal-backdrop").addEventListener("click", closeModal);
  $("ws-form").addEventListener("submit", submitWorkspace);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { closeWsMenu(); closeDrawer(); closeModal(); }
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
