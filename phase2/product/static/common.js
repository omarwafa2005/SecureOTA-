/* Shared helpers. DOM is built with createElement/textContent only, so data
   from the server is never interpreted as HTML. */
"use strict";

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "text") el.textContent = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

/* Replace el's children, but only when the result differs from what is shown.
   Pages refresh every few seconds; leaving unchanged DOM alone keeps buttons,
   focus, open dropdowns and in-flight clicks intact. */
function fill(el, ...children) {
  const tmp = document.createElement(el.tagName);
  tmp.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
  if (tmp.innerHTML === el.innerHTML) return;
  el.replaceChildren(...tmp.childNodes);
}

function toast(message, kind, code) {
  const box = document.getElementById("toasts");
  const t = h("div", { class: "toast " + (kind || "") }, h("div", { text: message }),
    code ? h("div", { class: "code", text: code }) : null);
  box.append(t);
  setTimeout(() => t.remove(), kind === "bad" ? 7000 : 4500);
}

const STATE_KIND = {
  CONFIRMED: "ok", APPROVED: "ok", RUNNING: "info", SUCCESS: "ok", IDLE: "",
  STAGED: "info", OFFERED: "info", INSTALLED: "warn", STAGING: "warn", POSTPONED: "warn",
  DRAFT: "", PAUSED: "warn", REJECTED: "bad", ROLLED_BACK: "bad", DENIED: "bad", FAILED: "bad",
};

function badge(state, label) {
  return h("span", { class: "badge " + (STATE_KIND[state] || ""), text: label || state || "-" });
}

function short(hex, n) { return hex ? hex.slice(0, n || 12) : "-"; }

function fmtBytes(n) {
  if (n >= 1048576) return (n / 1048576).toFixed(1) + " MiB";
  if (n >= 1024) return (n / 1024).toFixed(1) + " KiB";
  return n + " B";
}

function fmtTime(sec) {
  if (!sec) return "-";
  return new Date(sec * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
}

function ago(sec) {
  if (!sec) return "never";
  const d = Math.max(0, Math.round(Date.now() / 1000 - sec));
  if (d < 60) return d + " s ago";
  if (d < 3600) return Math.round(d / 60) + " min ago";
  return Math.round(d / 3600) + " h ago";
}

function cid() {
  const a = new Uint8Array(16);
  crypto.getRandomValues(a);
  return Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("");
}

const store = {
  get(k) { try { return sessionStorage.getItem(k); } catch (e) { return null; } },
  set(k, v) { try { sessionStorage.setItem(k, v); } catch (e) { /* private mode */ } },
  del(k) { try { sessionStorage.removeItem(k); } catch (e) { /* private mode */ } },
};
