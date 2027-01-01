/* SecureOTA-V simulated vehicle dashboard */
"use strict";

const $ = (id) => document.getElementById(id);
let V = null;
let busy = false;
let dragging = false;

const STATE_TEXT = {
  IDLE: "Running factory or confirmed firmware",
  STAGING: "Writing inactive slot",
  STAGED: "New firmware staged, waiting for activation",
  INSTALLED: "Booted new firmware, awaiting health check",
  CONFIRMED: "New firmware confirmed",
  REJECTED: "Staged image rejected",
  ROLLED_BACK: "Rolled back to last confirmed firmware",
};
const BLOCKER_TEXT = {
  SPEED_NONZERO: "vehicle is moving", BATTERY_LOW: "battery below 12.0 V",
  IGNITION_STATE: "ignition must be ON", NOT_IN_PARK: "not in park",
  DIAGNOSTIC_SESSION_ACTIVE: "diagnostic session active",
};

async function post(path, body) {
  const res = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}) });
  let data = {};
  try { data = await res.json(); } catch (e) { /* empty */ }
  return data;
}

async function act(path, body, quiet) {
  if (busy) return null;
  busy = true;
  document.body.classList.add("busy");
  try {
    const r = await post(path, body);
    if (!quiet && r.message) toast(r.message, r.ok ? "ok" : "bad");
    await load();
    return r;
  } catch (e) {
    toast("Vehicle simulator not reachable", "bad");
    return null;
  } finally {
    busy = false;
    document.body.classList.remove("busy");
  }
}

async function load() {
  try {
    const res = await fetch("/api/state");
    V = await res.json();
    render();
  } catch (e) {
    $("backend-dot").className = "dot bad";
    $("backend-text").textContent = "Simulator offline";
  }
}

function render() {
  document.title = V.vehicle_id + " · SecureOTA-V";
  $("vin").textContent = V.vehicle_id;
  $("backend-dot").className = "dot " + (V.backend_online === false ? "bad" : V.backend_online ? "ok" : "");
  $("backend-text").textContent = V.backend_online === false ? "Backend unreachable" : "Backend " + V.backend_url.replace(/^https?:\/\//, "");
  $("trust").textContent = "Trusted key set v" + V.trust_version + " · " + V.trusted_release_keys.length + " release key(s)";
  $("auto").checked = V.auto;

  const c = V.conditions;
  if (!dragging) {
    $("speed").value = c.speed_kph; $("batt").value = c.battery_v; $("ign").value = c.ignition;
  }
  $("speed-v").textContent = Math.round($("speed").value);
  $("batt-v").textContent = Number($("batt").value).toFixed(1);
  document.querySelectorAll("#gears button").forEach((b) => b.classList.toggle("on", b.dataset.g === c.gear));
  const safe = V.blockers.length === 0;
  $("safety").className = "safety " + (safe ? "ok" : "bad");
  $("safety").textContent = safe ? "Safe to activate updates"
    : "Activation blocked: " + V.blockers.map((b) => BLOCKER_TEXT[b] || b).join(", ");

  fill($("offers"), V.pending.length ? V.pending.map((o) => h("div", { class: "offer" },
    h("div", { class: "row" }, h("b", { text: o.ecu_id + " → v" + o.version }), badge("OFFERED", "signed offer"),
      h("span", { class: "muted mono", text: o.campaign_id })),
    h("div", { class: "muted mono", text: "sha256 " + short(o.sha256, 24) + "… · " + fmtBytes(o.length) +
      " · metadata v" + o.metadata_version + " · expires " + fmtTime(o.expires_at) })))
    : h("p", { class: "muted", text: "No pending offers. Press Check for updates after a campaign starts." }));
  $("btn-install").disabled = !V.pending.length;

  fill($("ecus"), V.ecus.map(renderEcu));
  fill($("attacks"), V.attacks.map((a) => h("div", { class: "attack" },
    h("div", { class: "row" }, h("h3", { text: a.title }), h("span", { class: "spacer" }),
      h("button", { class: "btn small danger", disabled: !a.ready, onclick: () => attack(a.id),
        title: a.ready ? "" : "Not available yet in this state", text: "Launch" })),
    h("p", { text: a.story }), h("div", { class: "control", text: "Defence: " + a.control }))));
  fill($("log"), V.log.map((e) => h("div", {},
    h("span", { class: "muted", text: fmtTime(e.time) }), h("span", { text: e.component }),
    h("span", { class: "o-" + e.outcome }, e.action + " " + e.outcome +
      [e.ecu_id, e.version !== undefined ? "v" + e.version : null, e.reason, e.cause, e.attack,
        e.blockers ? e.blockers.join(",") : null, e.outcome_reported].filter(Boolean).map((x) => " · " + x).join("")))));
}

function slotBox(e, s) {
  const rec = e.slots[s];
  const tags = [];
  if (e.active_slot === s) tags.push(badge("RUNNING", "running"));
  if (e.confirmed_slot === s) tags.push(badge("CONFIRMED", "confirmed"));
  if (rec && !rec.valid) tags.push(badge("REJECTED", "corrupt"));
  if (e.staged_version !== null && e.active_slot !== s && rec && rec.version === e.staged_version) tags.push(badge("STAGED", "staged"));
  return h("div", { class: "slot" + (e.active_slot === s ? " active" : "") },
    h("div", { class: "slot-name", text: "Slot " + s }),
    rec ? [h("div", { class: "ver", text: "v" + rec.version }), h("div", { class: "muted mono", text: rec.sha256 + "…" })]
      : h("div", { class: "ver muted", text: "empty" }),
    h("div", { class: "tags" }, tags));
}

function renderEcu(e) {
  const st = e.update_state;
  const left = e.health_deadline ? Math.max(0, Math.round(e.health_deadline - V.now)) : null;
  return h("div", { class: "panel" },
    h("div", { class: "panel-head" }, h("div", {}, h("h2", { text: e.ecu_id }), h("div", { class: "muted", text: e.title })),
      h("span", { class: "spacer" }), badge(st)),
    h("div", { class: "muted", text: STATE_TEXT[st] || st }),
    h("div", { class: "slots" }, slotBox(e, "A"), slotBox(e, "B")),
    h("dl", { class: "kv" },
      h("dt", { text: "Hardware" }), h("dd", { class: "mono", text: e.hardware_id }),
      h("dt", { text: "Anti-rollback floor" }), h("dd", { text: "v" + e.trusted_min_version }),
      h("dt", { text: "Last accepted metadata" }), h("dd", { text: e.accepted_metadata_version ? "v" + e.accepted_metadata_version : "-" }),
      st === "INSTALLED" ? [h("dt", { text: "Boot attempts" }), h("dd", { text: e.boot_attempts + " of " + e.max_boot_attempts })] : null,
      st === "INSTALLED" && left !== null ? [h("dt", { text: "Watchdog rollback in" }), h("dd", { class: "countdown", text: left + " s" })] : null),
    h("div", { class: "row" },
      st === "STAGED" ? h("button", { class: "btn primary", onclick: () => act("/api/ecu/" + e.ecu_id + "/activate"), text: "Activate update" }) : null,
      st === "INSTALLED" ? [
        h("button", { class: "btn ok", onclick: () => act("/api/ecu/" + e.ecu_id + "/health", { healthy: true }), text: "Health check passed" }),
        h("button", { class: "btn danger", onclick: () => act("/api/ecu/" + e.ecu_id + "/health", { healthy: false }), text: "Health check failed" }),
        h("button", { class: "btn", onclick: () => act("/api/ecu/" + e.ecu_id + "/reboot"), text: "Crash and reboot" })] : null));
}

async function attack(kind) {
  fill($("verdict"), h("p", { class: "muted", text: "Running attack…" }));
  const r = await act("/api/attack/" + kind, {}, true);
  if (!r) return;
  if (!r.ok) { fill($("verdict")); toast(r.message, "bad"); return; }
  const blocked = r.result.status !== "OK";
  const safe = r.ecu_untouched && r.trust_unchanged;
  fill($("verdict"), h("div", { class: "verdict " + (blocked && safe ? "blocked" : "breach") },
    h("div", { class: "big", text: blocked ? (r.result.status === "POSTPONED" ? "BLOCKED · POSTPONED" : "BLOCKED · " + r.result.reason) : "NOT BLOCKED" }),
    h("div", { class: "muted", text: r.title }),
    h("p", { text: r.message }),
    h("div", { class: "row" },
      badge(r.ecu_untouched ? "CONFIRMED" : "REJECTED", r.ecu_untouched ? "✓ ECU state and slots unchanged" : "ECU changed"),
      badge(r.trust_unchanged ? "CONFIRMED" : "REJECTED", r.trust_unchanged ? "✓ Trusted keys unchanged" : "Trusted keys changed"),
      r.reported ? badge("OFFERED", "Reported to backend") : null),
    r.detail && r.detail.length ? h("div", { class: "muted mono", text: "blockers: " + r.detail.join(", ") }) : null,
    h("div", { class: "muted mono", text: "correlation " + r.correlation_id.slice(0, 12) })));
}

/* wiring */
$("btn-check").addEventListener("click", () => act("/api/check"));
$("btn-install").addEventListener("click", () => act("/api/install"));
$("auto").addEventListener("change", (e) => act("/api/auto", { on: e.target.checked }));
document.querySelectorAll("#gears button").forEach((b) => b.addEventListener("click", () => act("/api/conditions", { gear: b.dataset.g }, true)));
$("ign").addEventListener("change", (e) => act("/api/conditions", { ignition: e.target.value }, true));
for (const [id, key] of [["speed", "speed_kph"], ["batt", "battery_v"]]) {
  const el = $(id);
  el.addEventListener("input", () => { dragging = true; $("speed-v").textContent = Math.round($("speed").value); $("batt-v").textContent = Number($("batt").value).toFixed(1); });
  el.addEventListener("change", async () => { dragging = false; await act("/api/conditions", { [key]: Number(el.value) }, true); });
}
load();
setInterval(() => { if (!busy && !dragging) load(); }, 2000);
