/* SecureOTA-V operator console */
"use strict";

const S = { token: store.get("token"), me: null, page: "overview", fleet: [], cat: null, audit: null };
const $ = (id) => document.getElementById(id);

const ROLE_TITLES = {
  registrar: "registrar", release_creator: "release creator", release_approver: "release approver",
  campaign_operator: "campaign operator", auditor: "auditor",
};
const has = (role) => !!S.me && S.me.roles.includes(role);

async function api(method, path, body, raw) {
  const headers = { "X-Correlation-ID": cid() };
  if (S.token) headers.Authorization = "Bearer " + S.token;
  let payload;
  if (raw) { payload = body; headers["Content-Type"] = "application/octet-stream"; }
  else if (body !== undefined) { payload = JSON.stringify(body); headers["Content-Type"] = "application/json"; }
  const res = await fetch(path, { method, headers, body: payload });
  let data = {};
  try { data = await res.json(); } catch (e) { /* empty */ }
  if (!res.ok) {
    if (res.status === 401 && S.me && path !== "/api/login") { signOut(true); }
    const err = new Error(data.message || res.statusText);
    err.status = res.status; err.code = data.code || data.error; err.cid = data.correlation_id;
    err.diagnostic = data.diagnostic;
    throw err;
  }
  return data;
}

function fail(err, what) {
  const code = [err.code, err.diagnostic, err.cid ? "correlation " + err.cid.slice(0, 8) : ""]
    .filter(Boolean).join(" · ");
  toast((what ? what + ": " : "") + err.message, "bad", code);
}

/* ---------------------------------------------------------------- auth */
async function signIn(e) {
  e.preventDefault();
  $("login-error").textContent = "";
  try {
    const r = await api("POST", "/api/login", { username: $("u").value.trim(), password: $("p").value });
    S.token = r.token; store.set("token", r.token);
    $("p").value = "";
    await start();
  } catch (err) {
    $("login-error").textContent = err.code === "ACCOUNT_LOCKED"
      ? "Too many failed attempts. Wait one minute." : "Wrong user name or password.";
  }
}

function signOut(expired) {
  if (S.token && !expired) api("POST", "/api/logout").catch(() => {});
  S.token = null; S.me = null; store.del("token");
  $("app").classList.add("hidden");
  $("login").classList.remove("hidden");
  if (expired) $("login-error").textContent = "Your session ended. Sign in again.";
}

async function start() {
  try { S.me = await api("GET", "/api/me"); }
  catch (e) { signOut(false); return; }
  $("login").classList.add("hidden");
  $("app").classList.remove("hidden");
  fill($("who"), h("b", { text: S.me.user }), " · " + (S.me.title || S.me.roles.map((r) => ROLE_TITLES[r]).join(", ")));
  applyRoles();
  await refresh();
}

function applyRoles() {
  document.querySelectorAll("[data-role]").forEach((el) => {
    const ok = has(el.dataset.role);
    el.disabled = !ok;
    el.title = ok ? "" : "Requires the " + ROLE_TITLES[el.dataset.role] + " role";
  });
  document.querySelectorAll("[data-needs]").forEach((el) => {
    el.textContent = has(el.dataset.needs) ? "" : "Read only: requires the " + ROLE_TITLES[el.dataset.needs] + " role";
  });
}

/* ---------------------------------------------------------------- navigation */
function show(page) {
  S.page = page;
  document.querySelectorAll("#nav button").forEach((b) => b.classList.toggle("active", b.dataset.page === page));
  document.querySelectorAll("[data-view]").forEach((v) => v.classList.toggle("hidden", v.dataset.view !== page));
  render();
  if (page === "audit") loadAudit();
}

/* ---------------------------------------------------------------- data */
async function refresh() {
  if (!S.me) return;
  try {
    const [fleet, cat] = await Promise.all([api("GET", "/api/fleet"), api("GET", "/api/catalog")]);
    S.fleet = fleet.vehicles; S.cat = cat;
    $("live-dot").className = "dot ok"; $("live-text").textContent = "Live";
    render();
    if (S.page === "audit") loadAudit();
  } catch (err) {
    if (err.status === undefined) { $("live-dot").className = "dot bad"; $("live-text").textContent = "Offline"; }
  }
}

async function loadAudit() {
  if (!has("auditor")) {
    $("audit-denied").classList.remove("hidden"); $("audit-box").classList.add("hidden"); return;
  }
  $("audit-denied").classList.add("hidden"); $("audit-box").classList.remove("hidden");
  try { S.audit = await api("GET", "/audit"); renderAudit(); } catch (err) { fail(err, "Audit"); }
}

/* ---------------------------------------------------------------- render */
function render() {
  if (!S.cat) return;
  $("n-vehicles").textContent = S.fleet.length;
  $("n-artifacts").textContent = S.cat.artifacts.length;
  $("n-releases").textContent = S.cat.releases.length;
  $("n-campaigns").textContent = S.cat.campaigns.length;
  if (S.page === "overview") renderOverview();
  if (S.page === "firmware") renderFirmware();
  if (S.page === "releases") renderReleases();
  if (S.page === "campaigns") renderCampaigns();
}

function kpi(label, value, note) {
  return h("div", { class: "panel" }, h("div", { class: "label", text: label }),
    h("div", { class: "value", text: value }), note ? h("div", { class: "muted", text: note }) : null);
}

function renderOverview() {
  const all = S.cat.campaigns.flatMap((c) => c.assignments);
  const count = (st) => all.filter((a) => a.state === st).length;
  fill($("kpis"),
    kpi("Vehicles", S.fleet.length),
    kpi("Approved releases", S.cat.releases.filter((r) => r.state === "APPROVED").length),
    kpi("Running campaigns", S.cat.campaigns.filter((c) => c.state === "RUNNING").length),
    kpi("Updates confirmed", count("CONFIRMED")),
    kpi("Rejected or rolled back", count("REJECTED") + count("ROLLED_BACK")));
  fill($("fleet-body"), S.fleet.length ? S.fleet.map((v) => h("tr", {},
    h("td", {}, h("b", { text: v.vehicle_id }), h("div", { class: "muted mono", text: v.manifest_key_id })),
    h("td", {}, Object.entries(v.ecus).map(([id, e]) => h("div", { class: "row" },
      h("span", { class: "mono", text: id }), h("span", { class: "muted", text: e.hardware_id }),
      h("b", { text: e.active_version === null ? "v?" : "v" + e.active_version }),
      e.update_state ? badge(e.update_state) : h("span", { class: "muted", text: "no manifest yet" })))),
    h("td", {}, ago(v.last_manifest_at)),
    h("td", {}, v.simulator_url ? h("a", { href: v.simulator_url, target: "_blank", rel: "noopener", text: "Open vehicle" }) : "-")))
    : h("tr", {}, h("td", { colspan: 4, class: "empty", text: "No vehicles registered" })));
}

function keepSelect(sel, options) {
  const sig = JSON.stringify(options);
  if (sel.dataset.sig === sig) return;          // do not close an open dropdown on refresh
  sel.dataset.sig = sig;
  const prev = sel.value;
  fill(sel, options.map(([v, label]) => h("option", { value: v, text: label })));
  if (options.some(([v]) => v === prev)) sel.value = prev;
}

function renderFirmware() {
  const pairs = new Map();
  S.fleet.forEach((v) => Object.entries(v.ecus).forEach(([id, e]) => pairs.set(id + "|" + e.hardware_id, id + " · " + e.hardware_id)));
  keepSelect($("up-target"), [...pairs.entries()].sort());
  const arts = S.cat.artifacts;
  fill($("artifacts-body"), arts.length ? arts.map((a) => h("tr", {},
    h("td", { class: "mono", text: a.artifact_id }), h("td", { text: a.ecu_id }), h("td", { text: a.hardware_id }),
    h("td", { class: "num", text: fmtBytes(a.length) }), h("td", { class: "mono", title: a.sha256, text: short(a.sha256, 16) + "…" }),
    h("td", { text: a.uploaded_by })))
    : h("tr", {}, h("td", { colspan: 6, class: "empty", text: "No firmware uploaded yet" })));
}

function renderReleases() {
  keepSelect($("rel-art"), S.cat.artifacts.map((a) => [a.artifact_id, a.artifact_id + " · " + a.ecu_id + " · " + a.hardware_id]));
  const rels = S.cat.releases.slice().reverse();
  fill($("releases-body"), rels.length ? rels.map((r) => h("tr", {},
    h("td", { class: "mono", text: r.release_id }), h("td", {}, r.ecu_id, h("div", { class: "muted", text: r.hardware_id })),
    h("td", {}, h("b", { text: "v" + r.version })), h("td", { class: "mono", title: r.sha256, text: short(r.sha256) }),
    h("td", {}, badge(r.state)), h("td", { text: r.created_by }), h("td", { text: r.approved_by || "-" }),
    h("td", {}, r.state === "DRAFT" ? h("button", {
      class: "btn small ok", disabled: !has("release_approver"),
      title: has("release_approver") ? "" : "Requires the release approver role",
      onclick: () => approve(r.release_id), text: "Approve" }) : null)))
    : h("tr", {}, h("td", { colspan: 8, class: "empty", text: "No releases yet" })));
}

function checks(box, name, items) {
  const sig = JSON.stringify(items);
  if (box.dataset.sig === sig) return;
  box.dataset.sig = sig;
  const prev = new Set([...box.querySelectorAll("input:checked")].map((i) => i.value));
  fill(box, items.length ? items.map(([v, label]) => h("label", {},
    h("input", { type: "checkbox", name, value: v, checked: prev.has(v) }), label))
    : h("span", { class: "muted", text: "None available" }));
}

function renderCampaigns() {
  checks($("cmp-releases"), "rel", S.cat.releases.filter((r) => r.state === "APPROVED")
    .map((r) => [r.release_id, r.release_id + " · " + r.ecu_id + " v" + r.version + " (" + r.hardware_id + ")"]));
  checks($("cmp-targets"), "veh", S.fleet.map((v) => [v.vehicle_id, v.vehicle_id]));
  const rel = Object.fromEntries(S.cat.releases.map((r) => [r.release_id, r]));
  const list = S.cat.campaigns.slice().reverse();
  const open = new Set([...document.querySelectorAll("#campaign-list details[open]")].map((d) => d.dataset.id));
  fill($("campaign-list"), list.length ? list.map((c) => {
    const op = has("campaign_operator");
    const actions = [];
    if (c.state === "DRAFT" || c.state === "PAUSED") actions.push(h("button", { class: "btn small primary", disabled: !op, onclick: () => setState(c.campaign_id, "start"), text: "Start" }));
    if (c.state === "RUNNING") actions.push(h("button", { class: "btn small", disabled: !op, onclick: () => setState(c.campaign_id, "pause"), text: "Pause" }));
    if (c.assignments.some((a) => a.state === "REJECTED" || a.state === "ROLLED_BACK"))
      actions.push(h("button", { class: "btn small", disabled: !op, onclick: () => retry(c), text: "Retry as new campaign" }));
    return h("div", { class: "panel" },
      h("div", { class: "panel-head" }, h("h2", { class: "mono", text: c.campaign_id }), badge(c.state),
        h("span", { class: "muted", text: "by " + c.created_by }), h("span", { class: "spacer" }), actions),
      h("div", { class: "row" },
        h("span", { class: "muted", text: "Releases:" }), c.release_ids.map((id) => h("span", { class: "chip",
          text: rel[id] ? rel[id].ecu_id + " v" + rel[id].version : id })),
        h("span", { class: "muted", text: "Install order: " + c.ecu_order.join(" → ") }),
        h("span", { class: "muted", text: "Targets: " + c.targets.join(", ") })),
      h("div", { class: "row" }, Object.entries(c.counts).map(([st, n]) => badge(st, n + " " + st.toLowerCase().replace("_", " ")))),
      h("details", { "data-id": c.campaign_id, open: open.has(c.campaign_id) },
        h("summary", { text: c.assignments.length + " assignment(s)" }),
        c.assignments.length ? h("div", { class: "table-wrap" }, h("table", {},
          h("thead", {}, h("tr", {}, h("th", { text: "Vehicle" }), h("th", { text: "ECU" }), h("th", { text: "State" }),
            h("th", { text: "History" }), h("th", { text: "Reason" }))),
          h("tbody", {}, c.assignments.map((a) => h("tr", {},
            h("td", { text: a.vehicle_id }), h("td", { text: a.ecu_id }), h("td", {}, badge(a.state)),
            h("td", {}, h("div", { class: "chain" }, a.history.map((s, i) => [i ? h("span", { class: "arrow", text: "→" }) : null, badge(s)]))),
            h("td", { class: "mono", text: a.reason || "" }))))))
          : h("p", { class: "muted", text: c.state === "RUNNING" ? "Waiting for vehicles to check in." : "No offers yet." })));
  }) : h("div", { class: "panel" }, h("p", { class: "empty", text: "No campaigns yet" })));
}

function renderAudit() {
  const a = S.audit;
  const head = a.events.length ? a.events[a.events.length - 1].hash : "";
  fill($("chain-status"), a.chain_intact
    ? h("div", { class: "row" }, badge("SUCCESS", "Chain intact"), h("span", { text: a.events.length + " events verified" }),
        h("span", { class: "muted mono", text: "head " + short(head, 20) }))
    : h("div", { class: "row" }, badge("FAILED", "Chain broken"), h("span", { text: "First modified event: #" + a.first_bad_seq })));
  const actors = [...new Set(a.events.map((e) => e.actor))].sort();
  const actions = [...new Set(a.events.map((e) => e.action))].sort();
  keepSelect($("f-actor"), [["", "All"], ...actors.map((x) => [x, x])]);
  keepSelect($("f-action"), [["", "All"], ...actions.map((x) => [x, x])]);
  const fa = $("f-actor").value, fc = $("f-action").value, fo = $("f-outcome").value;
  const hide = $("f-routine").checked;
  const ROUTINE = ["get_instructions", "submit_manifest"];
  const rows = a.events.filter((e) => !(hide && e.outcome === "SUCCESS" && ROUTINE.includes(e.action)) && (!fa || e.actor === fa) && (!fc || e.action === fc) && (!fo || e.outcome === fo)).reverse();
  $("audit-count").textContent = rows.length + " of " + a.events.length + " events";
  fill($("audit-body"), rows.slice(0, 400).map((e) => h("tr", {},
    h("td", { class: "num", text: e.seq }), h("td", { text: fmtTime(e.time) }), h("td", { text: e.actor }),
    h("td", { class: "mono", text: e.action }), h("td", { class: "mono", text: e.object }), h("td", {}, badge(e.outcome)),
    h("td", { class: "mono", text: e.code || "" }), h("td", { class: "mono muted", title: e.hash, text: short(e.hash, 10) }))));
}

/* ---------------------------------------------------------------- actions */
async function upload(e) {
  e.preventDefault();
  const file = $("up-file").files[0];
  if (!file) return;
  const [ecu, hw] = $("up-target").value.split("|");
  try {
    const r = await api("POST", "/artifacts?ecu_id=" + encodeURIComponent(ecu) + "&hardware_id=" + encodeURIComponent(hw),
      await file.arrayBuffer(), true);
    toast("Uploaded " + r.artifact_id + " (" + fmtBytes(r.length) + ")", "ok", "sha256 " + short(r.sha256, 24));
    $("up-file").value = "";
    await refresh();
  } catch (err) { fail(err, "Upload"); }
}

async function createRelease(e) {
  e.preventDefault();
  try {
    const r = await api("POST", "/releases", { artifact_id: $("rel-art").value, version: parseInt($("rel-ver").value, 10) });
    toast(r.release_id + " created as DRAFT. A release approver must approve it.", "ok");
    await refresh();
  } catch (err) { fail(err, "Create release"); }
}

async function approve(id) {
  try {
    await api("POST", "/releases/" + id + "/approve");
    toast(id + " approved", "ok");
    await refresh();
  } catch (err) { fail(err, "Approve"); }
}

async function createCampaign(e) {
  e.preventDefault();
  const rels = [...document.querySelectorAll("#cmp-releases input:checked")].map((i) => i.value);
  const targets = [...document.querySelectorAll("#cmp-targets input:checked")].map((i) => i.value);
  if (!rels.length || !targets.length) { toast("Choose at least one release and one vehicle", "bad"); return; }
  await launch(rels, targets, parseInt($("cmp-exp").value, 10), $("cmp-start").checked);
}

async function launch(rels, targets, expires, startNow) {
  try {
    const r = await api("POST", "/campaigns", { release_ids: rels, targets,
      policy: { expires_in_s: expires, require_safe_state: true } });
    if (startNow) await api("POST", "/campaigns/" + r.campaign_id + "/start");
    toast(r.campaign_id + (startNow ? " started" : " created"), "ok", "install order " + r.ecu_order.join(" → "));
    document.querySelectorAll("#campaign-form input[type=checkbox][name]").forEach((i) => { i.checked = false; });
    await refresh();
  } catch (err) { fail(err, "Campaign"); }
}

function retry(c) { launch(c.release_ids, c.targets, c.policy.expires_in_s, true); }

async function setState(id, action) {
  try { await api("POST", "/campaigns/" + id + "/" + action); await refresh(); }
  catch (err) { fail(err, action === "start" ? "Start" : "Pause"); }
}

/* ---------------------------------------------------------------- wiring */
$("login-form").addEventListener("submit", signIn);
$("logout").addEventListener("click", () => signOut(false));
$("upload-form").addEventListener("submit", upload);
$("release-form").addEventListener("submit", createRelease);
$("campaign-form").addEventListener("submit", createCampaign);
["f-actor", "f-action", "f-outcome", "f-routine"].forEach((id) => $(id).addEventListener("change", () => S.audit && renderAudit()));
document.querySelectorAll("#nav button").forEach((b) => b.addEventListener("click", () => show(b.dataset.page)));
setInterval(refresh, 3000);

if (S.token) start(); else $("login").classList.remove("hidden");
