"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
// Bind an event, tolerating a missing element.
//
// This file has ~60 of these bindings at module scope, and `$(sel)` returns
// null for an id the template does not have - then `null.addEventListener`
// throws a TypeError that aborts EVERY LATER top-level statement, so one
// mismatched id silently disables four unrelated features (the password form,
// the AI form, the token form, the audit list). Two hand-guarded
// `if (el)` workarounds for exactly this were already in the file, and one id
// mismatch still is.
//
// A missing element is a bug worth seeing, so it is reported - but it no longer
// takes the rest of the page down with it.
function bind(sel, evt, fn, opts) {
  // The try/catch is not decoration: querySelector THROWS a SyntaxError on an
  // invalid selector (it does not return null), and at module scope that
  // throw aborts every later top-level statement. `if (!el)` cannot help,
  // because the exception happens while evaluating the argument.
  let el = null;
  try {
    el = typeof sel === "string" ? $(sel) : sel;
  } catch (err) {
    console.warn("[zefira] bind: invalid selector", sel, err && err.message);
    return null;
  }
  if (!el) { console.warn("[zefira] bind: no element for", sel); return null; }
  el.addEventListener(evt, fn, opts);
  return el;
}

const PROTO_LABEL = {
  vless: "VLESS",
  reality: "REALITY",
  vmess: "VMess",
  trojan: "Trojan",
  ss: "Shadowsocks",
  hysteria2: "Hysteria2",
  wireguard: "WireGuard",
  openvpn: "OpenVPN",
  l2tp: "L2TP/IPsec",
  cisco: "Cisco AnyConnect",
  socks5: "SOCKS5"
};
function eventName(ev) {
  const k = "event." + ev;
  const v = t(k);
  return v === k ? ev : v;
}

let USERS_CACHE = [];
let SORT_MODE = "newest";

// One in-flight submit per form: a double-click / double-Enter fired two
// POSTs (duplicate rows, 409s, and burned rate-limit budget). Wraps the
// form's submit button: disabled while the handler awaits, restored after.
function guardSubmit(form) {
  if (form.__busy) return false;
  form.__busy = true;
  const btn = form.querySelector('button[type="submit"], button:not([type])');
  if (btn) { btn.disabled = true; form.__busyBtn = btn; }
  return true;
}
function releaseSubmit(form) {
  form.__busy = false;
  if (form.__busyBtn) { form.__busyBtn.disabled = false; form.__busyBtn = null; }
}

// Same in-flight guard for click buttons (add inbound/node/block/token).
function guardBtn(btn) {
  if (!btn || btn.disabled) return false;
  btn.disabled = true;
  return true;
}

let numFmt = new Intl.NumberFormat("en-US");
let dateFmt = new Intl.DateTimeFormat("en-US", { year: "numeric", month: "short", day: "2-digit" });
let dateTimeFmt = new Intl.DateTimeFormat("en-US", { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
function refreshI18nFormats() {
  try {
    const tag = zLocaleTag();
    numFmt = new Intl.NumberFormat(tag);
    dateFmt = new Intl.DateTimeFormat(tag, { year: "numeric", month: "short", day: "2-digit" });
    dateTimeFmt = new Intl.DateTimeFormat(tag, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
  } catch (_) {}
}

async function api(url, opts = {}) {
  opts.headers = Object.assign({ "X-Requested-With": "XMLHttpRequest" }, opts.headers || {});
  if (opts.body && typeof opts.body !== "string") {
    opts.body = JSON.stringify(opts.body);
    opts.headers["Content-Type"] = "application/json";
  }
  const res = await fetch(url, Object.assign({ credentials: "same-origin" }, opts));
  if (res.status === 401) {
    location.href = "/login";
    throw new Error("auth");
  }
  let data = null;
  try { data = await res.json(); } catch (_) {}
  if (!res.ok) {
    const d = data && data.detail;
    let msg = Array.isArray(d)
      ? d.map((x) => (typeof x === "object" && x.msg ? x.msg : JSON.stringify(x))).join(", ")
      : (d && typeof d === "object" && d.message) || d || `Error (${res.status})`;
    // Cap raw backend text: a multi-error 422 would otherwise fill the
    // screen with an unlocalized wall of text.
    msg = String(msg);
    if (msg.length > 220) msg = msg.slice(0, 220) + "…";
    throw new Error(msg);
  }
  return data;
}

// Numeric input helper. parseInt/parseFloat were used for number fields, so
// "1e3" became 1 (wrong quota) and `parseInt(port) || 443` silently rewrote a
// typed 0 into 443. Number() keeps exponent notation honest; junk -> NaN,
// which every caller already validates.
function numInput(v) {
  const s = String(v == null ? "" : v).trim();
  if (!s) return NaN;
  return Number(s);
}

// window.open() downloads bypass the api() 401→login redirect (expired
// session would show raw JSON in a new tab). Pre-flight the session first.
async function ensureAuth() {
  // Only an explicit successful /api/me proves the session: network
  // failures and expired sessions both return false (expired sessions
  // already redirect to /login inside api()).
  try { await api("/api/me"); return true; }
  catch (_) { return false; }
}

// Download/open helper: window.open() after an await is a popup-blocker
// target (the user got "popup blocked" and no file). Pre-open a blank tab
// synchronously, then navigate it; if that is blocked, fall back to a
// same-tab anchor download so the guide/config still arrives.
function openDownload(url) {
  let w = null;
  try { w = window.open("", "_blank"); } catch (_) { w = null; }
  if (w) {
    try { w.location.href = url; } catch (_) { /* cross-origin edge */ }
    return true;
  }
  const a = document.createElement("a");
  a.href = url;
  a.target = "_blank";
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  return false;
}

function toast(msg, ok = true) {
  const box = document.getElementById("toast-box");
  const el = document.createElement("div");
  el.className = "toast" + (ok ? "" : " err");
  el.textContent = msg;
  box.appendChild(el);
  requestAnimationFrame(() => el.classList.add("show"));
  setTimeout(() => {
    el.classList.remove("show");
    setTimeout(() => el.remove(), 400);
  }, 3200);
}

// Clipboard with fallback: navigator.clipboard only exists in secure
// contexts (https/localhost). Over plain http://IP it is undefined and
// every copy button silently died — fall back to select+execCommand.
async function copyText(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
    throw new Error("no clipboard API");
  } catch (_) {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.top = "0";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return !!ok;
    } catch (_) {
      return false;
    }
  }
}

function daysLeft(isoZ) {
  return Math.ceil((new Date(isoZ).getTime() - Date.now()) / 86400000);
}
// datetime-local pickers are wall-clock (local zone) while the server
// speaks UTC: convert explicitly both ways so table and modal agree.
function utcToLocalInput(isoZ) {
  const d = new Date(isoZ);
  if (isNaN(d.getTime())) return "";
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
function localInputToUtc(v) {
  const d = new Date(v);
  if (isNaN(d.getTime())) return "";
  return d.toISOString().slice(0, 16);
}
function badge(text, cls) {
  const s = document.createElement("span");
  s.className = "badge " + cls;
  s.textContent = text;
  return s;
}
function expiryBadge(u) {
  if (!u.is_active) return badge(t("badge.disabled"), "off");
  // Pending users have a far-future sentinel expiry, not a real date:
  // never render "30000 days" or year-2108 for them.
  if (u.pending_start) return badge(t("badge.notStarted"), "pending");
  // Null/invalid expiry (hand-edited row): Expired badge, never 1970 or a
  // RangeError that blanks the whole table.
  const d = u.expires_at ? daysLeft(u.expires_at) : NaN;
  if (!Number.isFinite(d) || d <= 0) return badge(t("badge.expired"), "expired");
  if (d <= 7) return badge(t("badge.expSoon", {d}), "warn");
  return badge(t("badge.expSoon", {d}), "ok");
}
function statusBadge(u) {
  if (!u.is_active) return badge(t("badge.paused"), "off");
  if (u.pending_start) return badge(t("badge.notStarted"), "pending");
  // Expired first (same order as the sub page + CSV): an expired AND
  // over-quota user reads Expired everywhere, not Limited here.
  if (!u.expires_at || daysLeft(u.expires_at) <= 0) return badge(t("badge.expired"), "expired");
  if ((Number(u.used_gb) || 0) >= (Number(u.volume_gb) || 0)) return badge(t("badge.limited"), "limited");
  return badge(t("badge.active"), "ok");
}
function protoBadges(list) {
  const wrap = document.createElement("span");
  wrap.className = "proto-wrap";
  const show = list.slice(0, 3);
  show.forEach((p) => {
    const s = document.createElement("span");
    s.className = "badge proto";
    s.textContent = PROTO_LABEL[p] || p;
    wrap.appendChild(s);
  });
  if (list.length > 3) {
    const more = document.createElement("span");
    more.className = "badge proto";
    more.textContent = "+" + (list.length - 3);
    wrap.appendChild(more);
  }
  return wrap;
}

function volumeCell(u) {
  const wrap = document.createElement("div");
  wrap.className = "vol";
  // Number() guards: a hand-edited NULL row must degrade, never throw and
  // blank the entire table (backend coerces too; this is the last gate).
  const used = Number(u.used_gb) || 0, vol = Number(u.volume_gb) || 0;
  const label = document.createElement("span");
  label.className = "vol-label";
  label.textContent = `${used.toFixed(1)} / ${vol.toFixed(1)} GB`;
  const bar = document.createElement("div");
  bar.className = "bar";
  const fill = document.createElement("div");
  fill.className = "fill";
  const pct = vol > 0 ? Math.min(100, (used / vol) * 100) : 0;
  fill.style.width = pct + "%";
  if (pct >= 90) fill.classList.add("danger");
  bar.appendChild(fill);
  wrap.appendChild(label);
  wrap.appendChild(bar);
  // TASK 001-F: show the periodic cap next to the cycle meter, so the
  // operator can tell a user blocked by the per-period cap from one
  // blocked by the total volume.
  if (u.quota_period) {
    const cap = Number(u.quota_period_volume_gb);
    const p = badge(
      `${t("quota." + u.quota_period) || u.quota_period}` +
      (Number.isFinite(cap) ? ` ${cap.toFixed(1)}G` : ""), "proto");
    p.title = t("quota.periodLabel");
    wrap.appendChild(p);
  }
  return wrap;
}

const ICONS = {
  copy: '<svg viewBox="0 0 24 24"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>',
  qr: '<svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM20 14v.01M14 20v.01M17.5 17.5h3v3h-3z"/></svg>',
  download: '<svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/></svg>',
  refresh: '<svg viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-2.64-6.36L21 8"/><path d="M21 3v5h-5"/></svg>',
  check: '<svg viewBox="0 0 24 24"><path d="M20 6 9 17l-5-5"/></svg>',
  toggleOff: '<svg viewBox="0 0 24 24"><rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/></svg>',
  toggleOn: '<svg viewBox="0 0 24 24"><path d="M6 5l14 7-14 7z"/></svg>',
  edit: '<svg viewBox="0 0 24 24"><path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg>',
  trash: '<svg viewBox="0 0 24 24"><path d="M3 6h18"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>'
};

function iconBtn(title, svgPath, cls = "") {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "row-btn " + cls;
  b.title = title;
  b.innerHTML = svgPath;
  return b;
}

function userRow(u) {
  const tr = document.createElement("tr");

  const st = document.createElement("td");
  st.appendChild(statusBadge(u));

  const unTd = document.createElement("td");
  const unWrap = document.createElement("div");
  unWrap.className = "user-cell";
  const strong = document.createElement("strong");
  strong.textContent = u.username;
  unWrap.appendChild(strong);
  unWrap.appendChild(protoBadges(u.protocols || []));
  if (u.device_limit) {
    const dev = document.createElement("span");
    dev.className = "badge proto";
    dev.textContent = t("devBadge", {n: u.device_limit});
    dev.title = t("devTitle", {n: u.device_limit});
    unWrap.appendChild(dev);
  }
  unTd.appendChild(unWrap);

  const note = document.createElement("td");
  note.className = "muted";
  note.textContent = u.note || "\u2014";

  const vol = document.createElement("td");
  vol.appendChild(volumeCell(u));

  const exp = document.createElement("td");
  exp.className = "exp-cell";
  exp.appendChild(expiryBadge(u));
  const dateSmall = document.createElement("small");
  // Guarded: a null/garbage expires_at used to throw a RangeError here,
  // AFTER the table body was cleared - one bad row blanked every user.
  // `|| ""` and not the bare value: new Date(null).getTime() is 0, and
// isNaN(0) is FALSE, so a NULL expiry slipped past the guard below and
// printed "Jan 01, 1970" under an "Expired" badge. new Date("") is NaN.
      const expDate = u.pending_start ? null : new Date(u.expires_at || "");
  dateSmall.textContent = (!expDate || isNaN(expDate.getTime())) ? "\u2014" : dateFmt.format(expDate);
  exp.appendChild(dateSmall);

  const act = document.createElement("td");
  const editBtn = iconBtn(t("icon.editUser"), ICONS.edit, "");
  editBtn.dataset.act = "edit";
  editBtn.dataset.id = u.id;
  const qrBtn = iconBtn(t("icon.qr"), ICONS.qr, "accent");
  qrBtn.dataset.act = "qr";
  qrBtn.dataset.id = u.id;
  const copyBtn = iconBtn(t("icon.copySub"), ICONS.copy, "accent");
  copyBtn.dataset.act = "copy";
  copyBtn.dataset.id = u.id;
  const dlBtn = iconBtn(t("icon.dl"), ICONS.download, "accent");
  dlBtn.dataset.act = "download";
  dlBtn.dataset.id = u.id;
  const toggleBtn = iconBtn(
    u.is_active ? t("icon.pause") : t("icon.enable"),
    u.is_active ? ICONS.toggleOff : ICONS.toggleOn,
    u.is_active ? "warn" : "good"
  );
  toggleBtn.dataset.act = "toggle";
  toggleBtn.dataset.id = u.id;
  const resetBtn = iconBtn(t("icon.reset"), ICONS.refresh);
  resetBtn.dataset.act = "reset";
  resetBtn.dataset.id = u.id;
  const delBtn = iconBtn(t("icon.delete"), ICONS.trash, "bad");
  delBtn.dataset.act = "del";
  delBtn.dataset.id = u.id;
  delBtn.dataset.name = u.username;
  // TASK 001-C: reseller row actions split — edit/pause are theirs, delete
  // and the reset family stay owner/admin.
  if (canWriteUsers()) act.append(editBtn, toggleBtn);
  if (canManageUsers()) act.append(resetBtn, delBtn);
  act.append(qrBtn, copyBtn, dlBtn);

  tr.append(st, unTd, note, vol, exp, act);
  return tr;
}

function applySort(items) {
  const arr = [...items];
  if (SORT_MODE === "expiry") {
    arr.sort((a, b) => new Date(a.expires_at || "2099-01-01") - new Date(b.expires_at || "2099-01-01"));
  } else if (SORT_MODE === "usage") {
    // Math.max(volume, 1) was a divide-by-zero guard that CLAMPED UP, so every
    // plan under 1 GB was scored as if it were 1 GB: a 0.5/0.4 GB user (80 %
    // used) sorted below a 2/1 GB user (50 %), while the usage bar right next
    // to it showed the opposite.
    const ratio = (u) => u.used_gb / (Number(u.volume_gb) || 1);
    arr.sort((a, b) => ratio(b) - ratio(a));
  } else if (SORT_MODE === "name") {
    arr.sort((a, b) => a.username.localeCompare(b.username));
  } else {
    arr.sort((a, b) => b.id - a.id);
  }
  return arr;
}

function renderUserTable(items) {
  const tbody = $("#users-tbody");
  tbody.textContent = "";
  for (const u of applySort(items)) tbody.appendChild(userRow(u));
}

let usersSeq = 0;
let usersTotal = 0;
// The search text USERS_CACHE was loaded with. Empty = the whole table.
let usersQuery = "";
async function loadUsers(q = "") {
  // Last-issued query wins: a slow earlier fetch must not overwrite the
  // table with stale rows for a superseded query.
  const my = ++usersSeq;
  try {
    const data = await api("/api/users?q=" + encodeURIComponent(q)
    + ((function () {
        const f = $("#group-filter");
        // "" = no filter; "0" = ungrouped; otherwise the group id.
        if (f && f.value !== "") return "&group_id=" + encodeURIComponent(f.value);
        return "";
      })()));
    if (my !== usersSeq) return;
    USERS_CACHE = data.items;
    // Remember what the cache holds: the CSV export and the "latest users"
    // card both read it, and neither can tell a filtered set from the whole
    // table without this.
    usersQuery = q;
    usersTotal = data.total || data.items.length;
    renderUserTable(USERS_CACHE);
    $("#empty-state").classList.toggle("hidden", data.items.length > 0);
    const trunc = document.getElementById("users-truncated");
    if (trunc) {
      const show = usersTotal > data.items.length;
      trunc.classList.toggle("hidden", !show);
      if (show) trunc.textContent = t("msg.showingOf", {n: data.items.length, total: usersTotal});
    }
    renderRecent([...USERS_CACHE].sort((a, b) => b.id - a.id).slice(0, 5));
  } catch (e) {
    if (e.message !== "auth") toast(e.message, false);
  }
}

function renderRecent(items) {
  const tbody = $("#recent-tbody");
  tbody.textContent = "";
  if (!items.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "muted";
    td.textContent = t("users.empty");
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const u of items) {
    const tr = document.createElement("tr");
    const c1 = document.createElement("td");
    const b = document.createElement("strong");
    b.textContent = u.username;
    c1.appendChild(b);
    const c2 = document.createElement("td");
    c2.appendChild(protoBadges(u.protocols || []));
    const c3 = document.createElement("td");
    c3.textContent = `${(Number(u.volume_gb) || 0).toFixed(0)} GB`;
    const c4 = document.createElement("td");
    const expD = u.pending_start ? null : new Date(u.expires_at || "");
    c4.textContent = expD && !isNaN(expD.getTime()) ? dateFmt.format(expD) : "—";
    const c5 = document.createElement("td");
    c5.appendChild(statusBadge(u));
    tr.append(c1, c2, c3, c4, c5);
    tbody.appendChild(tr);
  }
}

async function loadStats() {
  try {
    // TASK 001-C: a reseller's dashboard reads its OWN aggregate — global
    // /api/stats is owner/admin/support territory.
    const s = await api(isReseller() ? "/api/my/stats" : "/api/stats");
    $("#s-total").textContent = numFmt.format(s.total_users);
    $("#s-active").textContent = numFmt.format(s.active_users);
    $("#s-expired").textContent = numFmt.format(s.expired_users);
    $("#s-disabled").textContent = numFmt.format(s.disabled_users);
    $("#s-soon").textContent =
      (s.expiring_soon > 0 ? t("dash.soonExpire", {n: s.expiring_soon}) : "") +
      (s.pending_start > 0 ? `${s.expiring_soon > 0 ? " · " : ""}` + t("dash.soonPending", {n: s.pending_start}) : "") +
      (s.limited_users > 0 ? `${s.expiring_soon + s.pending_start > 0 ? " · " : ""}` + t("dash.soonLimited", {n: s.limited_users}) : "");
    $("#s-volume").textContent = numFmt.format(Math.round(s.volume_total_gb)) + " GB";
    $("#s-used").textContent = t("dash.usedPre") + " " + (Number(s.used_total_gb) || 0).toFixed(1) + " GB";
  } catch (e) {}
}

async function loadSystem() {
  try {
    const sys = await api("/api/system");
    if (!sys.available) { $("#sys-card").classList.add("hidden"); return; }
    // The card was hidden by an earlier unavailable answer and never came
    // back: a single transient failure hid the System section for the rest
    // of the session.
    $("#sys-card").classList.remove("hidden");
    setBar("#bar-cpu", "#val-cpu", sys.cpu);
    setBar("#bar-mem", "#val-mem", sys.mem);
    setBar("#bar-disk", "#val-disk", sys.disk);
    $("#sys-uptime").textContent = t("dash.uptimePre") + " " + sys.uptime_hours + "h";
  } catch (_) {}
}
function setBar(barSel, valSel, pct) {
  $(barSel).style.width = pct + "%";
  $(barSel).classList.toggle("danger", pct >= 90);
  $(valSel).textContent = pct + "%";
}

// ---- TASK 001-B: role state + visibility gating ---------------------------
// /api/me tells the UI who is signed in and with what role. The UI uses the
// role only to DECIDE WHAT TO SHOW: every capability is enforced by the
// backend (rbac.py), and hiding a button here is convenience, never security.
let ME = { username: "", role: "", is_active: true };
const isOwner = () => ME.role === "owner";
const isAdmin = () => ME.role === "owner" || ME.role === "admin";
const isReseller = () => ME.role === "reseller";
// TASK 001-C: resellers create and edit their OWN customers (ownership is
// enforced server-side); usage-counter writes, deletes and resets stay
// owner/admin. Export stays owner/admin too.
const canWriteUsers = () => isAdmin() || isReseller();
const canManageUsers = () => isAdmin();
const canExportUsers = () => isAdmin();
const canReadTemplates = () => isAdmin() || isReseller() || ME.role === "support";

// Which roles may OPEN each sidebar section. A role not listed gets the
// button hidden (and the section element too, so a data-goto link cannot
// reveal it). dashboard is for everyone, including a role with no caps.
const SECTION_ROLES = {
  users: ["owner", "admin", "support", "viewer", "reseller"],
  inbounds: ["owner", "admin"], tunnels: ["owner", "admin"],
  nodes: ["owner", "admin"], reality: ["owner", "admin"],
  blocker: ["owner", "admin"],
  update: ["owner"], customize: ["owner"], api: ["owner"],
  mcp: ["owner"], telegram: ["owner"], settings: ["owner"],
};
function roleAllowsSection(id) {
  const allowed = SECTION_ROLES[id];
  return !allowed || allowed.includes(ME.role);
}
function applyRoleVisibility(role) {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    const allowed = SECTION_ROLES[btn.dataset.section];
    if (allowed && !allowed.includes(role)) {
      btn.classList.add("hidden");
      const sec = document.getElementById("section-" + btn.dataset.section);
      if (sec) sec.classList.add("hidden");
    }
  });
  // The users toolbar hides what the role cannot do instead of letting every
  // click answer 403.
  const addBtn = $("#add-user-btn"), exportBtn = $("#export-csv-btn");
  if (addBtn && !canWriteUsers()) addBtn.classList.add("hidden");
  if (exportBtn && !canExportUsers()) exportBtn.classList.add("hidden");
  // TASK 001-D: the groups card is visible to anyone who creates customers,
  // but only owner/admin may manage groups.
  const gbar = $("#groups-manage-bar");
  if (gbar && !isAdmin()) gbar.classList.add("hidden");
}

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".section").forEach((s) => s.classList.remove("active"));
    btn.classList.add("active");
    $("#section-" + btn.dataset.section).classList.add("active");
    $("#page-title").textContent = t(btn.dataset.titleKey || "title.dashboard");
    // Stop the update poller when leaving the section: no runaway
    // requests against a restarting server, no overlapping ticks.
    if (typeof updatePoll !== "undefined" && updatePoll && btn.dataset.section !== "update") {
      clearInterval(updatePoll);
      updatePoll = null;
    }
    if (btn.dataset.section === "dashboard") {
      loadStats();
      loadSystem();
      // Keep the visible query: reloading unfiltered left the search box
      // showing the old text while the table (and the CSV export built from
      // the same cache, and the Dashboard "latest users" card) held every row.
      loadUsers($("#search") ? $("#search").value.trim() : "");
      if (canReadTemplates() || isReseller()) loadGroups();
    }
    // Anti-Censorship saves through the same #srv-form payload, so its fields
    // must be loaded even when Settings was never opened (blank ports parsed
    // to NaN and the save was rejected).
    if (btn.dataset.section === "reality") { loadSrvSettings(); }
    if (btn.dataset.section === "telegram") { loadTelegram(); }
    if (btn.dataset.section === "settings") { loadAudit(); loadSrvSettings(); loadSslStatus(); loadAi(); }
    if (btn.dataset.section === "customize") { loadAppearance(); }
    if (btn.dataset.section === "tunnels") { loadNodes(); loadTunnelSettings(); }
    if (btn.dataset.section === "inbounds") loadInbounds();
    if (btn.dataset.section === "nodes") loadSrvNodes();
    if (btn.dataset.section === "update") loadUpdate();
    if (btn.dataset.section === "blocker") loadBlocklist();
    if (btn.dataset.section === "api") loadApiDev();
    if (btn.dataset.section === "mcp") loadMcp();
    if (btn.dataset.section === "settings" && isOwner()) loadAdmins();
  });
});
document.querySelectorAll("[data-goto]").forEach((el) => {
  el.addEventListener("click", () => $(`.nav-btn[data-section="${el.dataset.goto}"]`).click());
});

bind("#logout-btn", "click", async () => {
  try { await api("/api/logout", { method: "POST" }); } catch (_) {}
  location.href = "/login";
});

const overlay = $("#modal-overlay");
bind("#add-user-btn", "click", () => { bumpUserFormOp(); loadTemplates(); overlay.classList.remove("hidden"); });
// Closing the dialog must NOT bump the counter. It used to, and since the
// counter is what cancels a finished submit, dismissing the modal while the
// POST was in flight made the handler return early: the user WAS created, but
// there was no toast and no table refresh, so the operator created the same
// username again and hit a 409. Only REOPENING (a new form) may cancel.
bind("#modal-close", "click", () => { overlay.classList.add("hidden"); });
overlay.addEventListener("click", (e) => { if (e.target === overlay) { overlay.classList.add("hidden"); } });
// Operation generation: a finished add/edit from a modal the operator has
// since REOPENED must not reset+close the new form. Each open/submit bumps
// the counter and only the newest op acts.
let userFormOp = 0;
function bumpUserFormOp() { userFormOp += 1; return userFormOp; }
// Separate generation for the edit dialog: one shared counter let the Add
// dialog cancel an edit that was still saving.
let editFormOp = 0;
function bumpEditFormOp() { editFormOp += 1; return editFormOp; }

const qrModal = $("#qr-modal");
bind("#qr-close", "click", () => qrModal.classList.add("hidden"));
qrModal.addEventListener("click", (e) => { if (e.target === qrModal) qrModal.classList.add("hidden"); });
let currentQrUrl = "";
// Monotonic counter for QR/copy actions: only the newest request may write
// the modal, the image, or the clipboard.
let qrSeq = 0;
// Separate from qrSeq: a copy and a QR are independent actions.
let qrCopySeq = 0;
bind("#qr-copy-btn", "click", async () => {
  if (!currentQrUrl) return;
  if (await copyText(currentQrUrl)) toast(t("msg.linkCopied"));
  else toast(t("msg.copyFailed"), false);
});
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  // Escape closes whatever is open. #ai-chat is role="dialog" but was in
  // neither handler, so Escape did nothing while the operator was typing in
  // the assistant - the one place a stray keystroke is most likely.
  overlay.classList.add("hidden");
  qrModal.classList.add("hidden");
  const edit = $("#edit-modal");
  if (edit) edit.classList.add("hidden");
  const ai = $("#ai-chat");
  if (ai && !ai.classList.contains("hidden")) ai.classList.add("hidden");
  const m = $("#menu-pop");
  if (m) m.classList.add("hidden");
});

bind("#add-user-form", "submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  if (!guardSubmit(f)) return;
  const myOp = bumpUserFormOp();
  // Every early return must release the form: a validation error used to
  // leave __busy set and the button disabled, so the form only worked again
  // after a full page reload.
  const protos = Array.from(f.querySelectorAll('input[name="proto"]:checked')).map((c) => c.value);
  if (!protos.length) { toast(t("msg.selectProto"), false); releaseSubmit(f); return; }
  const volVal = Number(f.volume.value);
  const daysVal = numInput(f.days.value);
  if (!Number.isFinite(volVal) || volVal <= 0 || !Number.isFinite(daysVal) || daysVal < 1) {
    toast(t("msg.badNumbers"), false);
    releaseSubmit(f);
    return;
  }
  const devVal = numInput(f.device_limit.value);
  const body = {
    username: f.username.value.trim(),
    protocols: protos,
    volume_gb: volVal,
    days: daysVal,
    note: f.note.value.trim(),
    start_on_first_use: $("#sofu-check").checked,
    device_limit: Number.isFinite(devVal) && devVal >= 1 ? devVal : null
  };
  // TASK 001-D: create straight into a group when one is chosen; its
  // defaults already applied on the server for any blank field.
  const gsel = $("#user-group-sel");
  if (gsel && gsel.value) body.group_id = Number(gsel.value);
  // TASK 001-F: optional periodic quota. The server validates the same
  // combination (custom needs days, any period needs a volume); doing it
  // here too keeps the operator from waiting on a round trip for a typo.
  const qp = $("#user-quota-period").value;
  if (qp) {
    const qv = numInput($("#user-quota-volume").value);
    if (!Number.isFinite(qv) || qv <= 0) { toast(t("quota.needVolume"), false); releaseSubmit(f); return; }
    body.quota_period = qp;
    body.quota_period_volume_gb = qv;
    if (qp === "custom") {
      const qd = numInput($("#user-quota-days").value);
      if (!Number.isInteger(qd) || qd < 1) { toast(t("quota.needDays"), false); releaseSubmit(f); return; }
      body.quota_period_days = qd;
    }
  }
  try {
    await api("/api/users", {
      method: "POST",
      body: body
    });
    // The modal was closed/reopened while this request was in flight:
    // resetting and closing it now would destroy the operator's new input.
    if (myOp !== userFormOp) return;
    f.reset();
    f.querySelector('input[value="vless"]').checked = true;
    f.volume.value = 30; f.days.value = 30;
    syncQuotaDays("#user-quota-period", "#user-quota-days-wrap");
    overlay.classList.add("hidden");
    toast(t("msg.userCreated", {n: protos.length}));
    loadUsers($("#search").value.trim());
  } catch (err) {
    if (err.message !== "auth") toast(err.message, false);
  } finally { releaseSubmit(f); }
});
async function loadTemplates() {
  try {
    const tpls = await api("/api/templates");
    const sel = $("#tpl-select");
    sel.textContent = "";
    const first = document.createElement("option");
    first.value = "";
    first.textContent = t("tpl.loadFirst");
    sel.appendChild(first);
    for (const t of tpls) {
      const o = document.createElement("option");
      o.value = t.id;
      o.textContent = `${t.name} (${t.volume_gb}GB/${t.days}d)`;
      o.dataset.payload = JSON.stringify(t);
      sel.appendChild(o);
    }
  } catch (_) {}
}
bind("#tpl-select", "change", () => {
  const sel = $("#tpl-select");
  const opt = sel.selectedOptions[0];
  if (!opt || !opt.dataset.payload) return;
  // `tpl`, not `t`: `t` is the translation function and the catch below used
  // t("...") with t undefined -> uncaught TypeError, no toast at all.
  let tpl;
  try { tpl = JSON.parse(opt.dataset.payload); }
  catch (_) { toast(t("msg.badNumbers"), false); return; }
  if (!tpl || !Array.isArray(tpl.protocols)) { toast(t("msg.badNumbers"), false); return; }
  const f = $("#add-user-form");
  f.querySelectorAll('input[name="proto"]').forEach((c) => { c.checked = tpl.protocols.includes(c.value); });
  f.volume.value = tpl.volume_gb;
  f.days.value = tpl.days;
  $("#sofu-check").checked = !!tpl.start_on_first_use;
  f.device_limit.value = tpl.device_limit || "";
});
bind("#tpl-save-btn", "click", async () => {
  const f = $("#add-user-form");
  const protos = Array.from(f.querySelectorAll('input[name="proto"]:checked')).map((c) => c.value);
  if (!protos.length) { toast(t("msg.tplSelectProto"), false); return; }
  const volVal = numInput(f.volume.value);
  const daysVal = numInput(f.days.value);
  if (!Number.isFinite(volVal) || volVal <= 0 || !Number.isFinite(daysVal) || daysVal < 1) {
    toast(t("msg.badNumbers"), false);
    return;
  }
  const name = (prompt(t("prm.tplName")) || "").trim();
  if (!name) return;
  try {
    await api("/api/templates", {
      method: "POST",
      body: { name, protocols: protos, volume_gb: volVal, days: daysVal, start_on_first_use: $("#sofu-check").checked, device_limit: (() => { const v = numInput(f.device_limit.value); return Number.isFinite(v) && v >= 1 ? v : null; })() }
    });
    toast(t("msg.tplSaved", {name}));
    loadTemplates();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});
bind("#tpl-del-btn", "click", async () => {
  const sel = $("#tpl-select");
  const id = sel.value;
  if (!id) { toast(t("msg.tplSelectDel"), false); return; }
  if (!confirm(t("cfm.tplDelete", {name: sel.selectedOptions[0].textContent}))) return;
  try {
    await api("/api/templates/" + id, { method: "DELETE" });
    toast(t("msg.tplDeleted"));
    loadTemplates();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});

let searchTimer;
bind("#search", "input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => loadUsers($("#search").value.trim()), 300);
});

bind("#sort-sel", "change", () => {
  SORT_MODE = $("#sort-sel").value;
  renderUserTable(USERS_CACHE);
});

bind("#export-csv-btn", "click", async () => {
  if (!USERS_CACHE.length) { toast(t("msg.noUsersExport"), false); return; }
  const safeCell = (v) => {
    // Normalize fullwidth ASCII (＝+＠) and strip bidi controls first:
    // otherwise U+FF1D/= look-alikes and U+202E overrides dodge the
    // formula-prefix guard below (quoted, so no breakage — only spoofing).
    let s = String(v).normalize("NFKC").replace(/[‮‭‪‬⁦⁧]/g, "");
    return /^[=+\-@\t\r]/.test(s) ? "'" + s : s;
  };
  const rows = [["username", "protocols", "volume_gb", "used_gb", "expires_at", "status", "note"]];
  for (const u of applySort(USERS_CACHE)) {
    // Same order as statusBadge()/the subscription page: expired wins over
    // limited. The CSV used to report "limited" for an account that is both.
    const expDays = u.expires_at ? daysLeft(u.expires_at) : NaN;
    const expired = !Number.isFinite(expDays) || expDays <= 0;
    const limited = (Number(u.used_gb) || 0) >= (Number(u.volume_gb) || 0);
    rows.push([
      u.username,
      (u.protocols || []).join("|"),
      u.volume_gb,
      u.used_gb,
      u.expires_at && !u.pending_start ? u.expires_at : "on-first-use",
      !u.is_active ? "disabled" : u.pending_start ? "pending" : expired ? "expired" : limited ? "limited" : "active",
      (u.note || "").replace(/[\r\n,]/g, " ")
    ]);
  }
  const csv = rows.map((r) => r.map((c) => `"${String(safeCell(c)).replace(/"/g, '""')}"`).join(",")).join("\n");
  const blob = new Blob(["\ufeff" + csv], { type: "text/csv;charset=utf-8" });
  const a = document.createElement("a");
  // USERS_CACHE is whatever the last query returned, and usersTotal counts
  // that same filtered set - so a search left in the box produced a file
  // named zefira-users.csv holding only the hits, toasted as a plain
  // "Exported 12 users". An operator shipping that to accounting as the
  // customer list was silently losing rows. The file now says what it holds
  // and the toast names the filter and the real total.
  const filtered = !!usersQuery;
  a.href = URL.createObjectURL(blob);
  a.download = filtered ? "zefira-users-filtered.csv" : "zefira-users.csv";
  a.click();
  URL.revokeObjectURL(a.href);
  const n = rows.length - 1;
  if (filtered) {
    let realTotal = usersTotal;
    try {
      // One cheap unfiltered number, so the toast can say "12 of 340".
      const st = await api("/api/stats");
      if (Number.isFinite(Number(st.total_users))) realTotal = Number(st.total_users);
    } catch (_) { /* fall back to the filtered count */ }
    toast(t("msg.exportedFiltered", {n, total: realTotal, q: usersQuery}), n < realTotal);
  } else {
    // Never claim completeness when the backend truncated at 500: the notice
    // above the table says the same.
    toast(usersTotal > n ? t("msg.exportedOf", {n, total: usersTotal}) : t("msg.exported", {n}));
  }
});

bind("#users-table", "click", async (e) => {
  const btn = e.target.closest(".row-btn");
  if (!btn) return;
  const id = btn.dataset.id;
  try {
    if (btn.dataset.act === "edit") {
      const u = USERS_CACHE.find((x) => String(x.id) === String(id));
      if (!u) { toast(t("msg.badNumbers"), false); loadUsers($("#search").value.trim()); return; }
      $("#edit-uname").textContent = u.username;
      const f = $("#edit-user-form");
      f.note.value = u.note || "";
      f.volume.value = u.volume_gb;
      f.expires.value = u.pending_start ? "" : utcToLocalInput(u.expires_at);
      f.device_limit.value = u.device_limit || "";
      f.reset_used.checked = false;
      // TASK 001-D: remember the original group so the submit can tell
      // "unchanged" (send nothing) from "cleared" (send clear_group).
      const egsel = $("#edit-group-sel");
      if (egsel) {
        egsel.value = u.group_id ? String(u.group_id) : "";
        egsel.dataset.orig = egsel.value;
      }
      // TASK 001-F: a fresh edit session starts at "No change" for the
      // periodic quota (prefilling the CURRENT period would silently
      // re-anchor the cycle on every save).
      $("#edit-quota-period").value = "";
      $("#edit-quota-days").value = "";
      $("#edit-quota-volume").value = "";
      $("#edit-quota-volume").placeholder = u.quota_period
        ? `${u.quota_period}${u.quota_period_days ? " " + u.quota_period_days + "d" : ""} · ${u.quota_period_volume_gb} GB`
        : t("quota.volumePh");
      syncQuotaDays("#edit-quota-period", "#edit-quota-days-wrap");
      f.dataset.uid = id;
      // A new edit session: cancel any submit still in flight for the
      // previous one. Uses its OWN counter - sharing one with the Add dialog
      // meant opening "Add User" mid-save silently dropped the edit's
      // toast and table refresh.
      bumpEditFormOp();
      $("#edit-modal").classList.remove("hidden");
      return;
    }
    if (btn.dataset.act === "copy") {
      // Fetch the server-built URL (respects custom SUBSCRIPTION_PATH);
      // a location.origin + "/sub/" guess 404s for renamed paths.
      try {
        // Its OWN counter, not qrSeq. Sharing one slot meant clicking a QR
        // while a copy was in flight made the copy return here with no
        // toast, no clipboard write and no error - a button that looked
        // broken. One action must not silently discard another.
        const seq = ++qrCopySeq;
        const d = await api(`/api/users/${id}/qr`);
        // A slower earlier request used to overwrite the newer action
        // (copy A, click B, then A's answer lands: B's URL on screen).
        if (seq !== qrCopySeq) return;
        if (await copyText(d.url)) toast(t("msg.subCopied"));
        else toast(t("msg.copyFailed"), false);
      } catch (err) { if (err.message !== "auth") toast(err.message, false); }
      return;
    }
    if (btn.dataset.act === "download") {
      // Check the WireGuard key BEFORE opening: otherwise the warning
      // always arrives after the download already started.
      let blocked = false;
      try {
        const u = (typeof USERS_CACHE !== "undefined" ? USERS_CACHE : []).find((x) => String(x.id) === String(id));
        if (u && (u.protocols || []).includes("wireguard")) {
          const srv = await api("/api/settings");
          if (!srv.wg_pub) {
            // Say what actually happened: nothing was downloaded.
            toast(t("msg.wgKeyWarn"), false);
            blocked = true;
          }
        }
      } catch (_) {
        // Fail closed. This catch used to be empty, so a 500/429/dropped
        // connection on /api/settings left `blocked` false and the download
        // below still ran - handing a WireGuard config to the customer with no
        // server public key in it, and no warning. The comment above promises
        // "nothing was downloaded", which was only ever true on the !wg_pub
        // branch. If we cannot confirm the key, do not ship the config.
        toast(t("msg.wgKeyWarn"), false);
        blocked = true;
      }
      if (blocked) return;
      if (!(await ensureAuth())) return;
      openDownload(`/api/users/${id}/config`);
      return;
    }
    if (btn.dataset.act === "qr") {
      const seq = ++qrSeq;
      const d = await api(`/api/users/${id}/qr`);
      if (seq !== qrSeq) return;   // a newer QR/copy action won
      currentQrUrl = d.url;
      $("#user-qr-img").src = "data:image/svg+xml;base64," + d.qr_b64;
      $("#qr-url").textContent = d.url;
      qrModal.classList.remove("hidden");
      return;
    }
    if (btn.dataset.act === "toggle") {
      // Decide from the row DATA the server sent, not from a CSS class: the
      // class is only a paint, and a double click (no in-flight guard) sent
      // is_active:false twice - the customer stayed paused while the operator
      // counted it as pause-then-resume.
      const row = USERS_CACHE.find((x) => String(x.id) === String(id));
      if (!row) { toast(t("msg.badNumbers"), false); loadUsers($("#search").value.trim()); return; }
      if (!guardBtn(btn)) return;
      const isActive = !!row.is_active;
      try {
        await api("/api/users/" + id, { method: "PATCH", body: { is_active: !isActive } });
        toast(isActive ? t("msg.paused") : t("msg.enabled"));
      } finally {
        // A failed pause/resume left the button dead for the session, and
        // the row kept painting the old state. The refresh is here because
        // the toggle falls through to the shared loadUsers() only on the
        // success path further below.
        btn.disabled = false;
      }
      loadUsers($("#search").value.trim());
    } else if (btn.dataset.act === "reset") {
      if (!confirm(t("cfm.userReset"))) return;
      // confirm() only blocks the dialog; a second click during the request
      // rotated the token twice (the first link was already dead).
      if (!guardBtn(btn)) return;
      // Always hand the button back: without this a failed request (409/500,
      // or the network dropping) left that row's icon greyed out for good and
      // the list unrefreshed, so the action was dead until you navigated away.
      try {
        await api("/api/users/" + id + "/reset-token", { method: "POST" });
        toast(t("msg.tokenRegen"));
      } finally {
        btn.disabled = false;
      }
    } else if (btn.dataset.act === "del") {
      if (!confirm(t("cfm.userDelete", {name: btn.dataset.name}))) return;
      if (!guardBtn(btn)) return;
      try {
        await api("/api/users/" + id, { method: "DELETE" });
        toast(t("msg.userDeleted"));
      } finally {
        btn.disabled = false;
      }
    }
    loadUsers($("#search").value.trim());
  } catch (err) {
    if (err.message !== "auth") toast(err.message, false);
    loadUsers($("#search").value.trim());
  }
});

bind("#pw-form", "submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  if (!guardSubmit(f)) return;
  if (f.new1.value !== f.new2.value) {
    toast(t("msg.pwMismatch"), false);
    releaseSubmit(f);
    return;
  }
  try {
    const r = await api("/api/change-password", {
      method: "POST",
      body: { current_password: f.current.value, new_password: f.new1.value }
    });
    f.reset();
    // Changing the password revokes every API token: bots must be
    // re-created. Say so instead of silently 401-ing them later.
    toast(r && r.api_tokens_revoked
      ? `${t("msg.pwChanged")} — ${r.api_tokens_revoked} API token(s) revoked`
      : t("msg.pwChanged"));
    loadApiTokens();
  } catch (err) {
    if (err.message !== "auth") toast(err.message, false);
  } finally { releaseSubmit(f); }
});

function applyBrand(name) {
  const b = (name || "").trim() || "ZEFIRA";
  document.querySelectorAll("[data-brand]").forEach((el) => { el.textContent = b; });
  document.title = b + " " + t("brand.panelSuffix");
}

// ---- Menu & dashboard layout ----
// The Developer API section was added without touching this list, so
// normalizeMenu dropped it and the server refused to store it: the section
// could be neither reordered nor hidden, which is exactly what Personalize
// exists to let the operator do. Any new section has to be added here AND to
// MENU_SECTIONS in main.py, or it is pinned on.
const MENU_IDS = ["dashboard", "users", "inbounds", "tunnels", "nodes", "reality", "blocker", "update", "customize", "api", "mcp", "telegram", "settings"];
const MENU_LOCKED = ["dashboard", "users", "inbounds", "customize", "settings"];
const DASH_IDS = ["usage", "link", "groups", "apps"];
let MENU_STATE = MENU_IDS.map((id) => ({ id, hidden: false }));
let DASH_STATE = { order: DASH_IDS.slice(), hidden: [] };

function slotMissing(ordered, canonical) {
  const res = ordered.slice();
  const idx = {};
  canonical.forEach((c, i) => { idx[c] = i; });
  const present = new Set(res);
  const original = new Set(res);
  for (const m of canonical) {
    if (present.has(m)) continue;
    const earlier = canonical.slice(0, idx[m]);
    if (earlier.length && earlier.every((c) => original.has(c))) {
      let pos = res.length;
      for (let k = 0; k < res.length; k++) {
        if ((idx[res[k]] !== undefined ? idx[res[k]] : 1e9) > idx[m]) { pos = k; break; }
      }
      res.splice(pos, 0, m);
    } else {
      res.push(m);
    }
    present.add(m);
  }
  return res;
}
function normalizeMenu(v) {
  const out = [], seen = new Set();
  const arr = Array.isArray(v) ? v : [];
  for (const it of arr) {
    if (it && MENU_IDS.includes(it.id) && !seen.has(it.id)) {
      seen.add(it.id);
      out.push({ id: it.id, hidden: !!it.hidden && !MENU_LOCKED.includes(it.id) });
    }
  }
  const ordered = slotMissing(out.map((x) => x.id), MENU_IDS);
  const byId = {};
  out.forEach((x) => { byId[x.id] = x; });
  return ordered.map((id) => byId[id] || { id, hidden: false });
}
function normalizeDash(v) {
  const src = (v && typeof v === "object") ? v : {};
  const order = [], seen = new Set();
  for (const id of Array.isArray(src.order) ? src.order : []) {
    if (DASH_IDS.includes(id) && !seen.has(id)) { seen.add(id); order.push(id); }
  }
  const hidden = Array.isArray(src.hidden) ? src.hidden.filter((id) => DASH_IDS.includes(id)) : [];
  return { order: slotMissing(order, DASH_IDS), hidden };
}
function collectAppearance() {
  return {
    theme_accent: $("#ap-accent").value,
    theme_bg: $("#ap-bg").value,
    theme_card: $("#ap-card").value,
    theme_text: $("#ap-text").value,
    theme_muted: $("#ap-muted").value,
    brand_name: $("#ap-brand").value.trim(),
    dash_note: $("#ap-note").value.trim(),
    menu_layout: JSON.stringify(MENU_STATE),
    dash_layout: JSON.stringify(DASH_STATE)
  };
}
function applyMenuLayout(layout) {
  const first = document.querySelector(".nav-btn");
  if (!first || !Array.isArray(layout)) return;
  const nav = first.parentElement;
  const btns = {};
  // The TEMPLATE order, captured before anything is moved. This is the only
  // record of where a section was meant to sit.
  const templateOrder = [];
  nav.querySelectorAll(".nav-btn").forEach((b) => {
    btns[b.dataset.section] = b;
    templateOrder.push(b.dataset.section);
  });
  // The saved layout only knows the sections that existed when it was saved.
  // A section added by a later release is NOT in it, and the old loop -
  // "append every button the layout mentions" - left the unknown one
  // stranded at the FRONT of the menu: Developer API appeared above
  // Dashboard on every existing install.
  //
  // So: take the saved order for the sections it knows, and slot each unknown
  // one in at its template position, right after the last known section that
  // precedes it.
  const rank = new Map();
  layout.forEach((item, i) => { if (item && btns[item.id]) rank.set(item.id, i); });
  const placed = templateOrder.filter((id) => rank.has(id))
    .sort((a, b) => rank.get(a) - rank.get(b));
  for (const id of templateOrder) {
    if (rank.has(id)) continue;
    // Slot the unknown section in at its template position: after the last
    // known section that precedes it, or - if the layout mentions NO earlier
    // section - before the first known one that FOLLOWS it.
    //
    // The fallback matters. Splicing at index 0 in that case INVERTS the menu
    // (everything unknown piles up at the top, reversed), which is the exact
    // regression this block exists to prevent. Unreachable today only because
    // both normalizers happen to backfill every id.
    const at = templateOrder.indexOf(id);
    let prev = null;
    for (let i = 0; i < at; i++) {
      if (rank.has(templateOrder[i])) prev = templateOrder[i];
    }
    if (prev) {
      placed.splice(placed.indexOf(prev) + 1, 0, id);
    } else {
      let next = null;
      for (let i = at + 1; i < templateOrder.length; i++) {
        if (rank.has(templateOrder[i])) { next = templateOrder[i]; break; }
      }
      placed.splice(next ? placed.indexOf(next) : placed.length, 0, id);
    }
  }
  for (const id of placed) {
    const b = btns[id];
    if (!b) continue;
    nav.appendChild(b);
    // An unknown section has no saved entry, and that means VISIBLE: it did
    // not exist to be hidden. Defaulting it to hidden would ship a new
    // section that nobody can find.
    const item = layout.find((x) => x && x.id === id);
    const hide = !!(item && item.hidden);
    b.classList.toggle("hidden", hide);
    const sec = document.getElementById("section-" + id);
    if (sec) sec.classList.toggle("hidden", hide);
    // TASK 001-B: role gating overrides the saved layout. Checked after the
    // layout toggle so a stale "visible" entry cannot re-show a section the
    // signed-in role may not open. Guarded because this checker extracts
    // applyMenuLayout alone, without the role helpers in scope.
    if (typeof roleAllowsSection === "function" && !roleAllowsSection(id)) {
      b.classList.add("hidden");
      if (sec) sec.classList.add("hidden");
    }
  }
}
function layoutRow(label, locked, hidden, onUp, onDown, onEye) {
  const li = document.createElement("li");
  li.style.display = "flex";
  li.style.alignItems = "center";
  li.style.gap = "6px";
  const name = document.createElement("span");
  name.textContent = label;
  name.style.flex = "1";
  li.appendChild(name);
  const mk = (label, fn, disabled) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "row-btn mini-btn";
    b.textContent = label;
    b.title = label;
    b.disabled = !!disabled;
    b.style.opacity = disabled ? ".35" : "";
    if (!disabled) b.addEventListener("click", fn);
    li.appendChild(b);
    return b;
  };
  // Boundary arrows were rendered enabled and did nothing on click.
  const up = mk("▲", onUp, onUp === null);
  const down = mk("▼", onDown, onDown === null);
  up.dataset.edge = "up";
  down.dataset.edge = "down";
  const eye = mk(hidden ? t("menu.hide") : t("menu.show"), onEye, locked);
  if (locked) eye.title = t("menu.lockedNote");
  return li;
}
// Layout autosave runs one request per click. Two fast clicks (Up then Down)
// could land out of order and persist the pre-click order permanently, so
// saves are serialized and coalesced: only the newest payload is sent.
let layoutSaveChain = Promise.resolve();
let layoutSavePending = null;
async function saveLayout(silent) {
  const body = collectAppearance();
  layoutSavePending = body;
  layoutSaveChain = layoutSaveChain.then(async () => {
    const payload = layoutSavePending;
    layoutSavePending = null;
    if (!payload) return;
    try {
      await api("/api/appearance", { method: "PUT", body: payload });
      if (!silent) toast(t("msg.layoutSaved"));
    } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  });
  return layoutSaveChain;
}
function renderMenuLayout() {
  const ul = $("#menu-layout-list");
  ul.textContent = "";
  MENU_STATE.forEach((item, i) => {
    const locked = MENU_LOCKED.includes(item.id);
    ul.appendChild(layoutRow(
      t("menu." + item.id),
      locked,
      item.hidden,
      i > 0 ? () => { const t = MENU_STATE[i - 1]; MENU_STATE[i - 1] = item; MENU_STATE[i] = t; afterMenuChange(); } : null,
      i < MENU_STATE.length - 1 ? () => { const t = MENU_STATE[i + 1]; MENU_STATE[i + 1] = item; MENU_STATE[i] = t; afterMenuChange(); } : null,
      () => { if (!locked) { item.hidden = !item.hidden; afterMenuChange(); } }
    ));
  });
}
function afterMenuChange() {
  renderMenuLayout();
  applyMenuLayout(MENU_STATE);
  // If the section being viewed was just hidden, its pane goes blank
  // with no visible nav entry: fall back to Dashboard.
  const activeHidden = document.querySelector(".section.active.hidden");
  if (activeHidden) {
    const dash = document.querySelector('.nav-btn[data-section="dashboard"]');
    if (dash) dash.click();
  }
  saveLayout(true);
}
function renderDashLayout() {
  const ul = $("#dash-layout-list");
  ul.textContent = "";
  DASH_STATE.order.forEach((id, i) => {
    const hidden = DASH_STATE.hidden.includes(id);
    ul.appendChild(layoutRow(
      t("dlayout." + id),
      false,
      hidden,
      i > 0 ? () => {
        const o = DASH_STATE.order.slice();
        const t = o[i - 1]; o[i - 1] = o[i]; o[i] = t;
        DASH_STATE.order = o;
        afterDashChange();
      } : null,
      i < DASH_STATE.order.length - 1 ? () => {
        const o = DASH_STATE.order.slice();
        const t = o[i + 1]; o[i + 1] = o[i]; o[i] = t;
        DASH_STATE.order = o;
        afterDashChange();
      } : null,
      () => {
        const h = DASH_STATE.hidden.slice();
        const k = h.indexOf(id);
        if (k >= 0) h.splice(k, 1); else h.push(id);
        DASH_STATE.hidden = h;
        afterDashChange();
      }
    ));
  });
}
function afterDashChange() {
  renderDashLayout();
  saveLayout(true);
}
async function loadAppearance() {
  try {
    const a = await api("/api/appearance");
    $("#ap-accent").value = /^#[0-9a-fA-F]{6}$/.test(a.theme_accent || "") ? a.theme_accent : "#ff2740";
    $("#ap-bg").value = /^#[0-9a-fA-F]{6}$/.test(a.theme_bg || "") ? a.theme_bg : "#06060a";
    $("#ap-card").value = /^#[0-9a-fA-F]{6}$/.test(a.theme_card || "") ? a.theme_card : "#10101a";
    $("#ap-text").value = /^#[0-9a-fA-F]{6}$/.test(a.theme_text || "") ? a.theme_text : "#ececf2";
    $("#ap-muted").value = /^#[0-9a-fA-F]{6}$/.test(a.theme_muted || "") ? a.theme_muted : "#8b8c9e";
    $("#ap-brand").value = a.brand_name === "ZEFIRA" ? "" : (a.brand_name || "");
    $("#ap-note").value = a.dash_note || "";
    applyBrand(a.brand_name);
    MENU_STATE = normalizeMenu(a.menu_layout);
    DASH_STATE = normalizeDash(a.dash_layout);
    renderMenuLayout();
    renderDashLayout();
    applyMenuLayout(MENU_STATE);
  } catch (_) {}
}
bind("#ap-save-btn", "click", async () => {
  try {
    const r = await api("/api/appearance", { method: "PUT", body: collectAppearance() });
    applyBrand(r.brand_name);
    toast(t("msg.appearanceSaved"));
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});
bind("#ap-reset-btn", "click", async () => {
  if (!confirm(t("cfm.appearanceReset"))) return;
  try {
    // Full reset: colors/brand/note AND menu/dashboard layouts back to
    // defaults (collectAppearance would otherwise re-save the customized
    // layouts, silently keeping half the customization).
    const body = collectAppearance();
    body.theme_accent = ""; body.theme_bg = ""; body.theme_card = "";
    body.theme_text = ""; body.theme_muted = "";
    body.brand_name = ""; body.dash_note = "";
    body.menu_layout = JSON.stringify(MENU_IDS.map((id) => ({ id, hidden: false })));
    body.dash_layout = JSON.stringify({ order: DASH_IDS.slice(), hidden: [] });
    const r = await api("/api/appearance", { method: "PUT", body });
    applyBrand(r.brand_name);
    loadAppearance();
    toast(t("msg.appearanceReset"));
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});

// Loader generation counters. Without them a slow earlier response overwrote
// whatever the operator had typed/saved in the meantime (stale address/port,
// list row vanished after a create, REALITY keys reset to empty).
const seq = {};
function nextSeq(name) {
  seq[name] = (seq[name] || 0) + 1;
  return seq[name];
}
function isCurrent(name, token) {
  return seq[name] === token;
}

async function loadSrvSettings() {
  const token = nextSeq("srv");
  try {
    const srv = await api("/api/settings");
    if (!isCurrent("srv", token)) return;
    const f = $("#srv-form");
    for (const [k, v] of Object.entries(srv)) {
      if (f.elements[k]) {
        if (f.elements[k].type === "checkbox") f.elements[k].checked = String(v) === "1" || v === true;
        else f.elements[k].value = v;
      }
    }
    const rp = document.querySelector('[name="reality_port"]');
    const rs = document.querySelector('[name="reality_sni"]');
    if (rp) rp.value = srv.reality_port;
    if (rs) rs.value = srv.reality_sni;
    const ce = document.querySelector('[name="cdn_enabled"]');
    const cs = document.querySelector('[name="cdn_sni"]');
    if (ce) ce.checked = String(srv.cdn_enabled) === "1" || srv.cdn_enabled === true;
    if (cs) cs.value = srv.cdn_sni || "";
    // Transport hardening fields live outside #srv-form, like REALITY above,
    // so the generic form loop above never sees them.
    const fp = document.querySelector('[name="tls_fp"]');
    const obfs = document.querySelector('[name="hy2_obfs_password"]');
    const hop = document.querySelector('[name="hy2_hop_ports"]');
    const hopInt = document.querySelector('[name="hy2_hop_interval"]');
    const perUserSni = document.querySelector('[name="reality_sni_per_user"]');
    if (fp) fp.value = srv.tls_fp || "chrome";
    if (obfs) obfs.value = srv.hy2_obfs_password || "";
    if (hop) hop.value = srv.hy2_hop_ports || "";
    if (hopInt) hopInt.value = srv.hy2_hop_interval != null ? srv.hy2_hop_interval : 30;
    if (perUserSni) {
      perUserSni.checked = String(srv.reality_sni_per_user) === "1"
        || srv.reality_sni_per_user === true;
    }
    // Server-alignment fields. They are outside #srv-form for the same reason:
    // they are not part of the four-port form and must survive a reload.
    const wsPath = document.querySelector('[name="ws_path"]');
    const wsHost = document.querySelector('[name="ws_host"]');
    const shortIds = document.querySelector('[name="reality_short_ids"]');
    const hopFormat = document.querySelector('[name="hy2_hop_format"]');
    const failover = document.querySelector('[name="clash_failover"]');
    const healthUrl = document.querySelector('[name="clash_health_check_url"]');
    const failoverInt = document.querySelector('[name="clash_failover_interval"]');
    if (wsPath) wsPath.value = srv.ws_path || "/zefira";
    if (wsHost) wsHost.value = srv.ws_host || "";
    if (shortIds) shortIds.value = srv.reality_short_ids || "";
    if (hopFormat) hopFormat.value = srv.hy2_hop_format || "mport";
    if (failover) {
      failover.checked = String(srv.clash_failover) === "1" || srv.clash_failover === true;
    }
    if (healthUrl) healthUrl.value = srv.clash_health_check_url || "https://www.gstatic.com/generate_204";
    if (failoverInt) {
      failoverInt.value = srv.clash_failover_interval != null ? srv.clash_failover_interval : 300;
    }
    // The public key is not a secret: "Copy Both Keys" used to copy an EMPTY
    // public_key after a reload because only Generate ever filled it.
    const rpub = document.querySelector('[name="reality_pub"]') || $("#reality-pub");
    if (rpub && srv.reality_pub) {
      rpub.value = srv.reality_pub;
      // ...and the panel holding it must be VISIBLE, otherwise the freshly
      // loaded key sat in a hidden textarea and the only way to reach it was
      // Generate - which ROTATES the server keypair and kills every existing
      // REALITY link.
      $("#reality-out")?.classList.remove("hidden");
    }
    // Keep the preset dropdown in step with the stored SNI: it was only ever
    // written by the user, so after a reload it still read "Akamai" while the
    // field and the server held something else - and Save then persisted the
    // other value.
    const preset = document.getElementById("cdn-preset");
    if (preset) {
      const cur = String(srv.cdn_sni || "");
      preset.value = Array.from(preset.options).some((o) => o.value && o.value === cur) ? cur : "";
    }
  } catch (_) {}
}
bind("#cdn-preset", "change", (e) => {
  if (e.target.value) document.querySelector('[name="cdn_sni"]').value = e.target.value;
});

async function saveAllSettings() {
  const f = $("#srv-form");
  const body = {};
  body.domain = f.domain.value.trim();
  // Number(), not parseInt: "1e3" became 1 and every port was truncated.
  body.sub_port = numInput(f.sub_port.value);
  body.hy2_port = numInput(f.hy2_port.value);
  body.wg_port = numInput(f.wg_port.value);
  body.ovpn_port = numInput(f.ovpn_port.value);
  // No `|| default` here: numInput("") is NaN, and NaN || 1701 is 1701, so
  // a blank field silently persisted a port instead of reaching the
  // Number.isFinite check below that refuses the other four. The form's own
  // submit button has `required`, but #save-reality-btn is type="button"
  // and sits outside the form, so this path had no validation at all.
  body.l2tp_port = numInput(f.l2tp_port.value);
  body.cisco_port = numInput(f.cisco_port.value);
  body.socks5_port = numInput(f.socks5_port.value);
  body.dns = f.dns.value.trim() || "1.1.1.1";
  body.ovpn_proto = f.ovpn_proto.value;
  body.wg_pub = f.wg_pub.value.trim();
  body.reality_port = numInput(document.querySelector('[name="reality_port"]').value);
  body.reality_sni = document.querySelector('[name="reality_sni"]').value.trim() || "www.yahoo.com,www.samsung.com,www.microsoft.com";
  body.obfuscated_host = f.obfuscated_host.value.trim();
  body.per_user_subdomain = f.per_user_subdomain.checked;
  body.block_direct_ip = f.block_direct_ip.checked;
  body.cdn_enabled = document.querySelector('[name="cdn_enabled"]').checked;
  body.cdn_sni = document.querySelector('[name="cdn_sni"]').value.trim();
  const fpSel = document.querySelector('[name="tls_fp"]');
  const obfsIn = document.querySelector('[name="hy2_obfs_password"]');
  const hopIn = document.querySelector('[name="hy2_hop_ports"]');
  const hopIntIn = document.querySelector('[name="hy2_hop_interval"]');
  const perUserSniIn = document.querySelector('[name="reality_sni_per_user"]');
  if (fpSel) body.tls_fp = fpSel.value;
  if (obfsIn) body.hy2_obfs_password = obfsIn.value.trim();
  if (hopIn) body.hy2_hop_ports = hopIn.value.trim();
  if (hopIntIn) {
    const hi = numInput(hopIntIn.value);
    // A cleared interval must not 422 the whole save: 30 is the protocol
    // default and the only value used when port hopping is off.
    body.hy2_hop_interval = Number.isFinite(hi) ? hi : 30;
  }
  if (perUserSniIn) body.reality_sni_per_user = perUserSniIn.checked;
  const wsPathIn = document.querySelector('[name="ws_path"]');
  const wsHostIn = document.querySelector('[name="ws_host"]');
  const shortIdsIn = document.querySelector('[name="reality_short_ids"]');
  const hopFormatIn = document.querySelector('[name="hy2_hop_format"]');
  const failoverIn = document.querySelector('[name="clash_failover"]');
  const healthUrlIn = document.querySelector('[name="clash_health_check_url"]');
  const failoverIntIn = document.querySelector('[name="clash_failover_interval"]');
  if (wsPathIn) body.ws_path = wsPathIn.value.trim();
  if (wsHostIn) body.ws_host = wsHostIn.value.trim();
  if (shortIdsIn) body.reality_short_ids = shortIdsIn.value.trim();
  if (hopFormatIn) body.hy2_hop_format = hopFormatIn.value;
  if (failoverIn) body.clash_failover = failoverIn.checked;
  if (healthUrlIn) body.clash_health_check_url = healthUrlIn.value.trim();
  if (failoverIntIn) {
    const fi = numInput(failoverIntIn.value);
    body.clash_failover_interval = Number.isFinite(fi) ? fi : 300;
  }
  // A NaN port would be sent as null and 422 the whole save; say which field.
  // Number.isFinite alone is not enough: it accepts 0, 70000 and 443.5, and the
  // schema is StrictInt(ge=1, le=65535). A rejected field then 422s the ENTIRE
  // save, so an out-of-range port silently discards the domain, DNS and every
  // other setting the operator changed on the same screen. The sibling forms
  // (server-nodes, inbounds, tunnel nodes) already check the bounds - only this
  // path was checking that the value was a number.
  for (const [k, v] of Object.entries(body)) {
    if (!k.endsWith("_port")) continue;
    if (!Number.isFinite(v) || v < 1 || v > 65535 || !Number.isInteger(v)) {
      toast(t("msg.badNumbers"), false);
      return;
    }
  }
  if (body.hy2_hop_interval !== undefined &&
      (!Number.isFinite(body.hy2_hop_interval)
       || body.hy2_hop_interval < 5 || body.hy2_hop_interval > 300
       || !Number.isInteger(body.hy2_hop_interval))) {
    toast(t("msg.badHopInterval"), false);
    return;
  }
  if (body.clash_failover_interval !== undefined &&
      (!Number.isFinite(body.clash_failover_interval)
       || body.clash_failover_interval < 30 || body.clash_failover_interval > 3600
       || !Number.isInteger(body.clash_failover_interval))) {
    toast(t("msg.badFailoverInterval"), false);
    return;
  }
  try {
    await api("/api/settings", { method: "PUT", body });
    toast(t("msg.srvSaved"));
  } catch (err) {
    if (err.message !== "auth") toast(err.message, false);
  }
}
bind("#save-reality-btn", "click", async (e) => {
  const btn = e.currentTarget;
  if (!guardBtn(btn)) return;
  try { await saveAllSettings(); } finally { btn.disabled = false; }
});
bind("#save-hardening-btn", "click", async (e) => {
  const btn = e.currentTarget;
  if (!guardBtn(btn)) return;
  try { await saveAllSettings(); } finally { btn.disabled = false; }
});
bind("#save-align-btn", "click", async (e) => {
  const btn = e.currentTarget;
  if (!guardBtn(btn)) return;
  try { await saveAllSettings(); } finally { btn.disabled = false; }
});
bind("#reality-shortids-btn", "click", async (e) => {
  const btn = e.currentTarget;
  if (!guardBtn(btn)) return;
  try {
    const d = await api("/api/reality/short-ids", { method: "POST" });
    const field = document.querySelector('[name="reality_short_ids"]');
    if (field) field.value = d.text || (d.short_ids || []).join(",");
    toast(t("msg.shortIdsGenerated"));
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  finally { btn.disabled = false; }
});
bind("#reality-import-pub-btn", "click", async (e) => {
  const input = $("#reality-pub-import");
  const key = (input?.value || "").trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(key)) {
    toast(t("msg.badRealityPub"), false);
    return;
  }
  const btn = e.currentTarget;
  if (!guardBtn(btn)) return;
  try {
    await api("/api/reality/import-pub", { method: "POST", body: { public_key: key } });
    const pub = $("#reality-pub");
    if (pub) pub.value = key;
    $("#reality-out")?.classList.remove("hidden");
    toast(t("msg.realityPubImported"));
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  finally { btn.disabled = false; }
});
bind("#diagnostics-btn", "click", async (e) => {
  const btn = e.currentTarget;
  if (!guardBtn(btn)) return;
  const out = $("#diagnostics-out");
  try {
    const d = await api("/api/settings/diagnostics");
    if (!out) return;
    out.textContent = "";
    const icons = { ok: "✓", warn: "!", error: "✕", info: "i" };
    for (const c of d.checks || []) {
      const li = document.createElement("li");
      const key = "diag." + c.code;
      const translated = t(key, c.params || {});
      li.textContent = `${icons[c.level] || "•"} ${translated === key ? c.message : translated}`;
      li.className = "diag-" + (c.level || "info");
      out.appendChild(li);
    }
    out.classList.remove("hidden");
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  finally { btn.disabled = false; }
});
bind("#srv-form", "submit", async (e) => {
  e.preventDefault();
  if (!guardSubmit(e.target)) return;
  try { await saveAllSettings(); }
  finally { releaseSubmit(e.target); }
});

bind("#reality-gen-btn", "click", async (e) => {
  if (!confirm(t("cfm.realityGen"))) return;
  const btn = e.currentTarget;
  if (!guardBtn(btn)) return;
  try {
    const d = await api("/api/reality/generate", { method: "POST" });
    $("#reality-pub").value = d.public_key;
    $("#reality-priv").value = d.private_key;
    $("#reality-out").classList.remove("hidden");
    toast(t("msg.realityKeypair"));
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  finally { btn.disabled = false; }
});
bind("#reality-reveal-btn", "click", async () => {
  try {
    const d = await api("/api/reality/private");
    $("#reality-priv").value = d.private_key;
    $("#reality-out").classList.remove("hidden");
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});
bind("#reality-copy-btn", "click", async () => {
  // The private box is only filled by Generate/Reveal, so after any reload
  // "Copy Both Keys" copied `private_key: ` + an empty line and reported
  // success - the operator then pasted an empty privateKey into Xray and
  // killed REALITY for every user. Fetch it on demand instead.
  let priv = $("#reality-priv").value;
  if (!priv) {
    try {
      const d = await api("/api/reality/private");
      priv = d.private_key || "";
      $("#reality-priv").value = priv;
    } catch (err) {
      if (err.message !== "auth") toast(err.message, false);
      return;
    }
  }
  if (!priv) { toast(t("msg.realityNoPriv"), false); return; }
  const both =
    `private_key: ${priv}\npublic_key: ${$("#reality-pub").value}`;
  if (await copyText(both)) toast(t("msg.keysCopied"));
  else toast(t("msg.copyFailed"), false);
});

async function loadTunnelSettings() {
  const token = nextSeq("tun");
  try {
    const t = await api("/api/tunnel-settings");
    if (!isCurrent("tun", token)) return;
    $("#tunnel-public-url").value = t.public_url || "";
    $("#tunnel-trusted").value = t.trusted_proxies || "";
  } catch (_) {}
}
bind("#tunnel-save-btn", "click", async () => {
  try {
    await api("/api/tunnel-settings", {
      method: "PUT",
      body: {
        public_url: $("#tunnel-public-url").value.trim(),
        trusted_proxies: $("#tunnel-trusted").value.trim()
      }
    });
    toast(t("msg.tunnelSaved"));
  } catch (err) {
    if (err.message !== "auth") toast(err.message, false);
  }
});
function nodeStatusText(st) {
  if (st === "online") return "\u25cf " + t("badge.online");
  if (st === "offline") return "\u25cb " + t("badge.offline");
  return "? " + t("badge.unknown");
}

function renderNodes(nodes) {
  const ul = $("#nodes-list");
  ul.textContent = "";
  if (!Array.isArray(nodes)) nodes = [];
  if (!nodes.length) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = t("msg.noTunnels");
    ul.appendChild(li);
    return;
  }
  for (const n of nodes) {
    const li = document.createElement("li");
    li.style.display = "flex";
    li.style.flexWrap = "wrap";
    li.style.alignItems = "center";
    li.style.gap = "6px";
    const main = document.createElement("span");
    main.textContent = `${n.name} [${n.transport}] ${n.iran_ip} \u21c4 ${n.kharej_ip}:${n.tunnel_port}`;
    const st = document.createElement("small");
    st.textContent = n.status ? nodeStatusText(n.status) : "";
    st.style.color = n.status === "online" ? "var(--green)" : n.status === "offline" ? "var(--red)" : "var(--muted)";
    li.appendChild(main);
    // Only what THIS tunnel sets, built per node: one that uses none of the
    // v1.8.5 options looks exactly as it did before.
    const chips = [];
    if (n.preset && n.preset !== "turbo") chips.push(n.preset);
    if (n.traffic_limit_gb) chips.push(`${n.traffic_limit_gb} GB cap`);
    if (n.restart_hours) chips.push(`restart ${n.restart_hours}h`);
    if (n.backup_hosts) chips.push(t("tunnels.chipBackup"));
    if (chips.length) {
      const chip = document.createElement("small");
      chip.className = "muted";
      chip.textContent = chips.join(" · ");
      li.appendChild(chip);
    }
    li.appendChild(st);
    const mk = (title, act, cls, id, extraName) => {
      const b = iconBtn(title, ICONS[act === "check" ? "refresh" : act] || ICONS.refresh, cls);
      b.dataset.act = act;
      b.dataset.id = id;
      if (extraName) b.dataset.name = extraName;
      return b;
    };
    li.appendChild(mk(t("icon.checkNode"), "check", "good", n.id));
    li.appendChild(mk(t("icon.copyToken"), "copy", "accent", n.id));
    li.appendChild(mk(t("icon.guide"), "download", "accent", n.id));
    li.appendChild(mk(t("icon.regen"), "refresh", "warn", n.id));
    const delBtn = iconBtn(t("icon.delTunnel"), ICONS.trash, "bad");
    delBtn.dataset.act = "del-node";
    delBtn.dataset.id = n.id;
    delBtn.dataset.name = n.name;
    li.appendChild(delBtn);
    ul.appendChild(li);
  }
}

async function loadNodes() {
  const token = nextSeq("nodes");
  try {
    const rows = await api("/api/nodes");
    if (!isCurrent("nodes", token)) return;
    renderNodes(rows);
  } catch (_) {}
}

// The setup guide is fetched with window.open (a plain navigation, so the
// session cookie decides - not the api() 401 handling). A window.open issued
// from a setTimeout is outside the click's user-gesture task, so the popup
// blocker eats it silently: the button said "create + get guide" and the
// operator got neither the file nor an error. Say so.
function openGuide(url) {
  if (!openDownload(url)) toast(t("msg.popupBlocked"), false);
}

// Upstream v2.0.0 applies the Throughput preset to the plain udp+kcp+fec
// transport alone (PresetSuitsTransport): on the other KCP carriers it would
// promise bandwidth hand-built packets cannot deliver, and on a TCP transport
// every knob it turns belongs to the kernel. The option disables itself
// instead of waiting to fail server-side, and a selection that stops being
// valid falls back to Turbo.
function syncThroughputPreset() {
  const tr = $("#node-transport"), preset = $("#node-preset");
  if (!tr || !preset) return;
  const tp = Array.prototype.find.call(preset.options, (o) => o.value === "throughput");
  if (!tp) return;
  tp.disabled = tr.value !== "kcp";
  if (tp.disabled && preset.value === "throughput") preset.value = "turbo";
}
bind("#node-transport", "change", syncThroughputPreset);
syncThroughputPreset();

bind("#node-create-btn", "click", async (e) => {
  const btn = e.currentTarget;
  const name = $("#node-name").value.trim();
  const iran = $("#node-iran").value.trim();
  const kharej = $("#node-kharej").value.trim();
  if (!name || !iran || !kharej) { toast(t("msg.fillTunnel"), false); return; }
  if (!guardBtn(btn)) return;
  try {
    const node = await api("/api/nodes", {
      method: "POST",
      body: {
        name,
        transport: $("#node-transport").value,
        iran_ip: iran,
        kharej_ip: kharej,
        // Validated here too: a NaN serialises to null and the schema field
        // is a plain int, so the operator saw a raw pydantic message.
        tunnel_port: (() => {
          const tp = numInput($("#node-tport").value);
          if (!Number.isFinite(tp) || tp < 1 || tp > 65535) {
            throw new Error(t("msg.badNumbers"));
          }
          return tp;
        })(),
        forwarded_ports: $("#node-fports").value.trim(),
        udp_forward: $("#node-udp").checked,
        // BackPack v2.0.0 options. numInput returns NaN for a blank field, and
        // NaN serialises to null, which a plain int field rejects with a raw
        // pydantic message - the trap the tunnel port field already documents,
        // so it is guarded the same way instead of a second, different way.
        preset: $("#node-preset").value,
        traffic_limit_gb: (() => {
          const v = numInput($("#node-limit").value);
          if (!Number.isFinite(v) || v < 0) throw new Error(t("msg.badNumbers"));
          return Math.trunc(v);
        })(),
        restart_hours: (() => {
          const v = numInput($("#node-restart").value);
          if (!Number.isFinite(v) || v < 0) throw new Error(t("msg.badNumbers"));
          return Math.trunc(v);
        })(),
        backup_hosts: $("#node-backup").value.trim()
      }
    });
    if (!await copyText(node.token_once)) prompt(t("prm.tokenOnce"), node.token_once);
    toast(t("msg.tunnelCreated"));
    $("#node-name").value = ""; $("#node-iran").value = ""; $("#node-kharej").value = "";
    // The two numbers go back to their defaults, not to "", so a second tunnel
    // never silently inherits the first one's cap or restart schedule.
    $("#node-limit").value = "0"; $("#node-restart").value = "0";
    $("#node-backup").value = "";
    loadNodes();
    setTimeout(() => openGuide(`/api/nodes/${node.id}/guide`), 500);
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  finally { btn.disabled = false; }
});

bind("#nodes-list", "click", async (e) => {
  const btn = e.target.closest(".row-btn");
  if (!btn) return;
  const id = btn.dataset.id;
  try {
    if (btn.dataset.act === "check") {
      const n = await api(`/api/nodes/${id}/check`, { method: "POST" });
      if (n.status === "online") {
        toast(t("msg.nodeOnline", {ip: n.iran_ip, port: n.tunnel_port}) + (n.latency_ms != null ? ` (${n.latency_ms}ms)` : ""));
      } else {
        // Distinguish bad host/DNS from host-down: same msg, reason appended.
        toast(t("msg.nodeOffline") + (n.reason ? ` (${n.reason})` : ""), false);
      }
      loadNodes();
    } else if (btn.dataset.act === "copy") {
      const r = await api(`/api/nodes/${id}/reveal-token`, { method: "POST" });
      if (await copyText(r.token)) toast(t("msg.tokenCopiedSame"));
      else {
        // Copy failed: the fallback prompt is the only way to keep the token.
        // Claiming "copied" while the prompt was dismissed lost it for good.
        prompt(t("prm.tokenOnce"), r.token);
        toast(t("msg.copyFailed"), false);
      }
    } else if (btn.dataset.act === "download") {
      if (!(await ensureAuth())) return;
      if (!openDownload(`/api/nodes/${id}/guide`)) toast(t("msg.popupBlocked"), false);
    } else if (btn.dataset.act === "refresh") {
      if (!confirm(t("cfm.nodeRegen"))) return;
      if (!guardBtn(btn)) return;
      try {
        // Same once-flow as create: the old token dies immediately, so copy
        // the new one and re-open the guide instead of stranding the operator.
        const r = await api(`/api/nodes/${id}/regen-token`, { method: "POST" });
        if (r && r.token) {
          if (!await copyText(r.token)) prompt(t("prm.tokenOnce"), r.token);
        }
        toast(t("msg.tokenRegenDl"));
        loadNodes();
        setTimeout(() => openGuide(`/api/nodes/${id}/guide`), 500);
      } finally {
        // Without this the row's button stayed disabled for the rest of the
        // session whenever the request failed (429 from the limiter, 5xx):
        // only the success path rebuilt the table and dropped the dead node.
        btn.disabled = false;
      }
    } else if (btn.dataset.act === "del-node") {
      if (!confirm(t("cfm.nodeDelete", {name: btn.dataset.name}))) return;
      await api("/api/nodes/" + id, { method: "DELETE" });
      toast(t("msg.tunnelDeleted"));
      loadNodes();
    }
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});

const IB_PROTO_LABEL = {
  vless: "VLESS", reality: "REALITY", vmess: "VMess",
  trojan: "Trojan", ss: "Shadowsocks", hysteria2: "Hysteria2"
};

function inboundRow(ib) {
  const tr = document.createElement("tr");
  const c1 = document.createElement("td");
  const b = document.createElement("strong");
  b.textContent = ib.name;
  c1.appendChild(b);
  const c2 = document.createElement("td");
  const pb = document.createElement("span");
  pb.className = "badge proto";
  pb.textContent = IB_PROTO_LABEL[ib.protocol] || ib.protocol;
  c2.appendChild(pb);
  const c3 = document.createElement("td");
  c3.textContent = ib.port;
  c3.style.direction = "ltr";
  const c4 = document.createElement("td");
  c4.className = "muted";
  c4.textContent = ib.host || "—";
  const cNode = document.createElement("td");
  const nodeSel = document.createElement("select");
  nodeSel.className = "ib-node-sel";
  nodeSel.title = t("ib.nodeTitleOpt");
  const oLocal = document.createElement("option");
  oLocal.value = "";
  oLocal.textContent = t("ib.localPanel");
  nodeSel.appendChild(oLocal);
  for (const n of SERVER_NODES) {
    const o = document.createElement("option");
    o.value = String(n.id);
    o.textContent = n.name;
    nodeSel.appendChild(o);
  }
  nodeSel.value = ib.node_id ? String(ib.node_id) : "";
  if (ib.node_id && !nodeSel.value) {
    const oGone = document.createElement("option");
    oGone.value = String(ib.node_id);
    oGone.textContent = `node #${ib.node_id}?`;
    nodeSel.appendChild(oGone);
    nodeSel.value = String(ib.node_id);
  }
  nodeSel.dataset.id = ib.id;
  nodeSel.addEventListener("change", async () => {
    try {
      await api("/api/inbounds/" + ib.id, {
        method: "PATCH",
        body: { node_id: nodeSel.value ? numInput(nodeSel.value) : null }
      });
      toast(nodeSel.value ? t("msg.ibPinned") : t("msg.ibLocal"));
      loadInbounds();
    } catch (err) {
      if (err.message !== "auth") toast(err.message, false);
      loadInbounds();
    }
  });
  cNode.appendChild(nodeSel);
  const c5 = document.createElement("td");
  c5.appendChild(badge(ib.enabled ? t("badge.on") : t("badge.off"),
                        ib.enabled ? "ok" : "off"));
  const c6 = document.createElement("td");
  const tglBtn = iconBtn(ib.enabled ? t("icon.disable") : t("icon.enableObj"), ICONS.toggleOff, ib.enabled ? "warn" : "good");
  tglBtn.dataset.act = "ib-toggle";
  tglBtn.dataset.id = ib.id;
  // The handler needs the CURRENT state to invert. It used to read
  // classList.contains("warn"), which is only a paint - the users table was
  // fixed for exactly this and documented why.
  tglBtn.dataset.on = ib.enabled ? "1" : "0";
  const delBtn = iconBtn(t("icon.delete"), ICONS.trash, "bad");
  delBtn.dataset.act = "ib-del";
  delBtn.dataset.id = ib.id;
  delBtn.dataset.name = ib.name;
  c6.append(tglBtn, delBtn);
  tr.append(c1, c2, c3, c4, cNode, c5, c6);
  return tr;
}

async function loadInbounds() {
  // Generation guard like every other list loader: this one is triggered from
  // four unsynchronised places (nav, add, row toggle/delete, the per-row node
  // select) and each call is two sequential round-trips, so a slower earlier
  // response could clear the table and re-render an older snapshot - the
  // Enabled badge silently reverting while the server held the new value.
  const token = nextSeq("inbounds");
  try {
    await loadSrvNodes();
    const items = await api("/api/inbounds");
    if (!isCurrent("inbounds", token)) return;
    const tbody = $("#inbounds-tbody");
    tbody.textContent = "";
    // Null/garbage body used to throw for...of AFTER the tbody was cleared,
    // leaving the section permanently blank.
    const list = Array.isArray(items) ? items : [];
    for (const ib of list) tbody.appendChild(inboundRow(ib));
    $("#ib-empty").classList.toggle("hidden", list.length > 0);
  } catch (_) {}
}

bind("#ib-add-btn", "click", async (e) => {
  const btn = e.currentTarget;
  const name = $("#ib-name").value.trim();
  const port = numInput($("#ib-port").value);
  if (!name || !port) { toast(t("msg.ibNamePort"), false); return; }
  // `!port` let 70000 through (truthy) and NaN serialises to null, so both
  // produced a raw schema error instead of the field-level message.
  if (!Number.isFinite(port) || port < 1 || port > 65535) {
    toast(t("msg.badNumbers"), false);
    return;
  }
  if (!guardBtn(btn)) return;
  try {
    await api("/api/inbounds", {
      method: "POST",
      body: {
        name,
        protocol: $("#ib-proto").value,
        port,
        host: $("#ib-host").value.trim(),
        enabled: true,
        node_id: $("#ib-node") && $("#ib-node").value ? numInput($("#ib-node").value) : null
      }
    });
    $("#ib-name").value = ""; $("#ib-port").value = ""; $("#ib-host").value = "";
    toast(t("msg.ibAdded", {name}));
    loadInbounds();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  finally { btn.disabled = false; }
});

bind("#inbounds-tbody", "click", async (e) => {
  const btn = e.target.closest(".row-btn");
  if (!btn) return;
  // No double submit: without this a double click on Delete sent two
  // DELETEs and the second 404 painted a red error over the success.
  if (!guardBtn(btn)) return;
  try {
    if (btn.dataset.act === "ib-toggle") {
      const on = btn.dataset.on === "1";
      await api("/api/inbounds/" + btn.dataset.id, { method: "PATCH", body: { enabled: !on } });
      toast(on ? t("msg.ibDisabled") : t("msg.ibEnabled"));
    } else if (btn.dataset.act === "ib-del") {
      if (!confirm(t("cfm.ibDelete", {name: btn.dataset.name}))) return;
      await api("/api/inbounds/" + btn.dataset.id, { method: "DELETE" });
      toast(t("msg.ibDeleted"));
    }
    loadInbounds();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  // Always hand the button back. Without this the declined-confirm path and
  // any failed request left it disabled for the rest of the session - a worse
  // defect than the double click the guard prevents.
  finally { btn.disabled = false; }
});

// ---- Server nodes ----
let SERVER_NODES = [];

function srvNodeStatus(n) {
  if (!n.enabled) return badge(t("badge.disabled"), "off");
  if (n.status === "online") return badge(t("badge.online"), "ok");
  if (n.status === "offline") return badge(t("badge.offline"), "expired");
  return badge(t("badge.unknown"), "pending");
}

function fillNodeSelect(sel, current) {
  if (!sel) return;
  sel.textContent = "";
  const o0 = document.createElement("option");
  o0.value = "";
  o0.textContent = t("ib.localPanel");
  sel.appendChild(o0);
  for (const n of SERVER_NODES) {
    const o = document.createElement("option");
    o.value = String(n.id);
    o.textContent = n.enabled ? n.name : `${n.name} (${t("badge.off")})`;
    sel.appendChild(o);
  }
  if (current) sel.value = String(current);
}

function renderSrvNodes(nodes) {
  SERVER_NODES = Array.isArray(nodes) ? nodes : [];
  nodes = SERVER_NODES;
  fillNodeSelect($("#ib-node"), $("#ib-node") ? $("#ib-node").value : "");
  const ul = $("#snodes-list");
  ul.textContent = "";
  if (!nodes.length) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = t("tpl.noNodes");
    ul.appendChild(li);
    return;
  }
  for (const n of nodes) {
    const li = document.createElement("li");
    li.style.display = "flex";
    li.style.flexWrap = "wrap";
    li.style.alignItems = "center";
    li.style.gap = "6px";
    const main = document.createElement("span");
    main.textContent = `${n.name} [${n.address}:${n.check_port}]`;
    const meta = document.createElement("small");
    const bits = [];
    if (n.latency_ms != null) bits.push(`${n.latency_ms} ms`);
    bits.push(n.uptime_pct != null ? `${n.uptime_pct}% ${t("meta.uptime")}` : t("meta.notChecked"));
    if (n.note) bits.push(n.note);
    meta.textContent = bits.join(" · ");
    const st = document.createElement("span");
    st.appendChild(srvNodeStatus(n));
    li.appendChild(main);
    li.appendChild(meta);
    li.appendChild(st);
    const checkBtn = iconBtn(t("icon.checkNow"), ICONS.refresh, "good");
    checkBtn.dataset.act = "check";
    checkBtn.dataset.id = n.id;
    const tglBtn = iconBtn(n.enabled ? t("icon.disable") : t("icon.enableObj"), n.enabled ? ICONS.toggleOff : ICONS.toggleOn, n.enabled ? "warn" : "good");
    tglBtn.dataset.act = "toggle";
    tglBtn.dataset.id = n.id;
    const delBtn = iconBtn(t("icon.delNode"), ICONS.trash, "bad");
    delBtn.dataset.act = "del-snode";
    delBtn.dataset.id = n.id;
    delBtn.dataset.name = n.name;
    li.append(checkBtn, tglBtn, delBtn);
    ul.appendChild(li);
  }
}

async function loadSrvNodes() {
  const token = nextSeq("snodes");
  try {
    const rows = await api("/api/server-nodes");
    if (!isCurrent("snodes", token)) return;
    renderSrvNodes(rows);
  } catch (_) {}
}

bind("#snode-create-btn", "click", async (e) => {
  const btn = e.currentTarget;
  const name = $("#snode-name").value.trim();
  const address = $("#snode-addr").value.trim();
  // 0 was not a valid port: `parseInt(...) || 443` silently created the node
  // on 443 while the operator had typed 0.
  const portRaw = numInput($("#snode-port").value);
  const port = Number.isFinite(portRaw) && portRaw >= 1 && portRaw <= 65535 ? portRaw : NaN;
  if (!name || !address) { toast(t("msg.snodeNameAddr"), false); return; }
  // A NaN that reaches JSON.stringify becomes `null`, and the schema field is
  // a non-optional int: the operator got a raw "Input should be a valid
  // integer" toast instead of the field-level message below.
  if (!Number.isFinite(port)) { toast(t("msg.badNumbers"), false); return; }
  if (!guardBtn(btn)) return;
  try {
    await api("/api/server-nodes", {
      method: "POST",
      body: { name, address, check_port: port, note: $("#snode-note").value.trim() }
    });
    $("#snode-name").value = ""; $("#snode-addr").value = ""; $("#snode-note").value = "";
    toast(t("msg.snodeAdded", {name}));
    loadSrvNodes();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  finally { btn.disabled = false; }
});

bind("#snodes-list", "click", async (e) => {
  const btn = e.target.closest(".row-btn");
  if (!btn) return;
  // Same one-in-flight rule as the sibling list handlers. Without it a
  // double-click fires two PATCHes and two `check` probes, and the audit log
  // - the record an operator reads after an incident - grows a duplicate row
  // per click. The final state is still correct, because both clicks read the
  // same cached row and compute the same target; the damage is the log.
  if (!guardBtn(btn)) return;
  const id = btn.dataset.id;
  try {
    if (btn.dataset.act === "check") {
      const n = await api(`/api/server-nodes/${id}/check`, { method: "POST" });
      // latency_ms is nullable: the toast used to read "name ONLINE (null ms)".
      const latTxt = n.latency_ms != null ? ` (${n.latency_ms} ms)` : "";
      toast(n.status === "online"
        ? t("msg.snodeOnline", {name: n.name}) + latTxt
        : t("msg.snodeOffline", {name: n.name}), n.status === "online");
      loadSrvNodes();
    } else if (btn.dataset.act === "toggle") {
      const cur = SERVER_NODES.find((x) => String(x.id) === String(id));
      await api(`/api/server-nodes/${id}`, { method: "PATCH", body: { enabled: !(cur && cur.enabled) } });
      toast(t("msg.nodeUpdated"));
      loadSrvNodes();
    } else if (btn.dataset.act === "del-snode") {
      if (!confirm(t("cfm.snodeDelete", {name: btn.dataset.name}))) return;
      await api(`/api/server-nodes/${id}`, { method: "DELETE" });
      toast(t("msg.snodeDeleted"));
      loadSrvNodes();
    }
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  finally { btn.disabled = false; }
});
bind("#snodes-refresh", "click", loadSrvNodes);

async function loadBlocklist() {
  try {
    const data = await api("/api/blocklist");
    const chk = $("#porn-toggle");
    if (chk) chk.checked = !!data.porn_enabled;
    const cnt = $("#porn-count");
    if (cnt) cnt.textContent = data.porn_enabled ? t("blocker.countOn", {porn: data.porn_count, n: data.sites.length}) : t("blocker.countOff", {n: data.sites.length});
    const ul = $("#block-list");
    ul.textContent = "";
    for (const site of data.sites) {
      const li = document.createElement("li");
      const span = document.createElement("span");
      span.textContent = site.domain;
      li.appendChild(span);
      const delBtn = iconBtn(t("icon.unblock"), ICONS.trash, "bad");
      delBtn.dataset.id = site.id;
      delBtn.dataset.domain = site.domain;
      li.appendChild(delBtn);
      li.style.display = "flex";
      li.style.alignItems = "center";
      li.style.justifyContent = "space-between";
      ul.appendChild(li);
    }
    const empty = $("#block-empty");
    if (empty) empty.classList.toggle("hidden", data.sites.length > 0);
  } catch (_) {}
}

bind("#porn-toggle", "change", async (e) => {
  try {
    await api("/api/blocklist/porn", { method: "PUT", body: { porn_enabled: e.target.checked } });
    toast(e.target.checked ? t("msg.pornOn") : t("msg.pornOff"));
    loadBlocklist();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); e.target.checked = !e.target.checked; }
});

bind("#block-add-btn", "click", async (e) => {
  const btn = e.currentTarget;
  const inp = $("#block-domain");
  const domain = inp.value.trim().toLowerCase();
  if (!domain) { toast(t("msg.domainEmpty"), false); return; }
  if (!guardBtn(btn)) return;
  try {
    await api("/api/blocklist", { method: "POST", body: { domain } });
    inp.value = "";
    toast(t("msg.blocked", {domain}));
    loadBlocklist();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  finally { btn.disabled = false; }
});

bind("#block-list", "click", async (e) => {
  const btn = e.target.closest(".row-btn");
  if (!btn) return;
  if (!confirm(t("cfm.unblock", {domain: btn.dataset.domain}))) return;
  try {
    await api(`/api/blocklist/${btn.dataset.id}`, { method: "DELETE" });
    toast(t("msg.domainUnblocked"));
    loadBlocklist();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});

// Closing never bumps: only REOPENING starts a new session. (Escape is
// handled by the single global handler further up.)
bind("#edit-close", "click", () => { $("#edit-modal").classList.add("hidden"); });
bind("#edit-modal", "click", (e) => { if (e.target === $("#edit-modal")) { $("#edit-modal").classList.add("hidden"); } });

bind("#edit-user-form", "submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  if (!guardSubmit(f)) return;
  const myOp = bumpEditFormOp();
  const body = {};
  // Always send the note: omitting it when emptied made "clear the note"
  // impossible (the UI said "nothing changed" / the old note survived).
  body.set_note = f.note.value.trim();
  if (f.volume.value !== "") {
    const vv = numInput(f.volume.value);
    if (!Number.isFinite(vv) || vv < 0.01) { toast(t("msg.badNumbers"), false); releaseSubmit(f); return; }
    body.set_volume_gb = vv;
  }
  if (f.expires.value) body.set_expires_at = localInputToUtc(f.expires.value);
  if (!body.set_expires_at && f.expires.value) { toast(t("msg.badNumbers"), false); releaseSubmit(f); return; }
  if (f.device_limit.value !== "") {
    const dv = numInput(f.device_limit.value);
    // Garbage/-3 previously became 0 → limit silently removed. Validate.
    if (!/^\d+$/.test(f.device_limit.value.trim()) || !Number.isFinite(dv) || dv < 0) {
      toast(t("msg.badNumbers"), false); releaseSubmit(f); return;
    }
    body.set_device_limit = dv >= 1 ? dv : 0;
  }
  if (f.reset_used.checked) body.reset_used = true;
  // TASK 001-D: group assignment from the edit dialog. Choosing "No group"
  // on a customer that HAD a group sends clear_group; choosing the same
  // group sends nothing (the 422 no-op guard would refuse both fields).
  const egsel = $("#edit-group-sel");
  if (egsel && egsel.dataset.orig !== undefined) {
    if (egsel.value === "" && egsel.dataset.orig !== "") {
      body.clear_group = true;
    } else if (egsel.value !== "" && egsel.value !== egsel.dataset.orig) {
      body.group_id = Number(egsel.value);
    }
  }
  // TASK 001-F: periodic quota edit. "" = leave untouched; "none" clears;
  // anything else (re)anchors the cycle now, matching the API semantics.
  const eqp = $("#edit-quota-period").value;
  if (eqp) {
    body.set_quota_period = eqp;
    if (eqp !== "none") {
      if (eqp === "custom") {
        const qd = numInput($("#edit-quota-days").value);
        if (!Number.isInteger(qd) || qd < 1) { toast(t("quota.needDays"), false); releaseSubmit(f); return; }
        body.set_quota_period_days = qd;
      }
      const qvRaw = $("#edit-quota-volume").value.trim();
      if (qvRaw !== "") {
        const qv = numInput(qvRaw);
        if (!Number.isFinite(qv) || qv <= 0) { toast(t("msg.badNumbers"), false); releaseSubmit(f); return; }
        body.set_quota_period_volume_gb = qv;
      }
    }
  } else if ($("#edit-quota-volume").value.trim() !== "" || $("#edit-quota-days").value.trim() !== "") {
    toast(t("quota.needPeriod"), false); releaseSubmit(f); return;
  }
  if (!Object.keys(body).length) { toast(t("msg.nothingChanged"), false); releaseSubmit(f); return; }
  try {
    await api("/api/users/" + f.dataset.uid, { method: "PATCH", body });
    if (myOp !== editFormOp) return;   // the dialog was reopened meanwhile
    $("#edit-modal").classList.add("hidden");
    toast(t("msg.userUpdated"));
    loadUsers($("#search").value.trim());
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  finally { releaseSubmit(f); }
});

// TASK 001-F: the "days" input only matters for a custom period.
function syncQuotaDays(selId, wrapId) {
  const sel = $(selId), wrap = $(wrapId);
  if (sel && wrap) wrap.classList.toggle("hidden", sel.value !== "custom");
}
bind("#user-quota-period", "change", () => syncQuotaDays("#user-quota-period", "#user-quota-days-wrap"));
bind("#edit-quota-period", "change", () => syncQuotaDays("#edit-quota-period", "#edit-quota-days-wrap"));

// ---- Panel update ----
let updatePoll = null;
// The exact upstream commit the operator is looking at. /api/update/apply
// requires it, so a release pushed between the status page and the click is
// refused instead of silently installed.
let approvedUpdateSha = "";
function renderChangelog(items, prefix) {
  const ul = $("#update-changelog");
  ul.textContent = "";
  if (!items.length) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = prefix || t("update.nothing");
    ul.appendChild(li);
    return;
  }
  for (const c of items.slice(0, 20)) {
    const li = document.createElement("li");
    const b = document.createElement("strong");
    b.textContent = c.sha;
    const meta = document.createElement("small");
    meta.textContent = (c.date ? c.date + " · " : "") + c.message;
    li.appendChild(b);
    li.appendChild(meta);
    ul.appendChild(li);
  }
}
async function loadUpdate(announce, fresh, quietNetErr) {
  try {
    // ?fresh=1 bypasses the server-side status cache. The poller used to read
    // the CACHED pre-update answer ("updating: false") right after applying
    // the update and immediately declared the update finished.
    const st = await api("/api/update/status" + (fresh ? "?fresh=1" : ""));
    const badge = $("#update-badge");
    const sum = $("#update-summary");
    $("#update-repo").textContent = st.repo + "@" + st.branch;
    // `error` arrives whenever GitHub could not be reached (rate limit,
    // offline) - and `current` is still populated then, so requiring
    // `!st.current` made this branch unreachable: a failed check fell
    // through to the "up to date" card and told the operator the panel was
    // current when nobody had checked. Any error means "could not check".
    if (st.error) {
      badge.textContent = t("update.error");
      badge.className = "badge proto off";
      sum.textContent = t("update.errStatus", {err: st.error});
      $("#update-now-btn").classList.add("hidden");
      renderChangelog(st.local_log || [], t("update.noLocal"));
    } else if (st.updating) {
      badge.textContent = t("update.updating");
      badge.className = "badge proto warn";
      sum.textContent = t("update.inProgress");
      $("#update-now-btn").classList.add("hidden");
      renderChangelog(st.incoming || [], t("update.fetching"));
    } else if (st.update_available) {
      badge.textContent = t("update.available");
      badge.className = "badge proto warn";
      sum.textContent = t("update.review", {cur: st.current, latest: st.latest});
      $("#update-now-btn").classList.remove("hidden");
      renderChangelog(st.incoming || [], t("update.noChangelog"));
    } else {
      badge.textContent = t("update.uptodate");
      badge.className = "badge proto ok";
      sum.textContent = t("update.clean", {ver: (st.latest || st.current) + (st.version ? " (v" + st.version + ")" : "")});
      $("#update-now-btn").classList.add("hidden");
      renderChangelog(st.local_log || [], t("update.noLocal"));
    }
    // Stale systemd unit: the in-panel updater only refreshes code+deps,
    // never the unit — surface it loudly or updates silently degrade.
    const uw = $("#update-unit-warning");
    if (uw) {
      if (st.unit_warning) {
        uw.textContent = t("update.unitStale", {warn: st.unit_warning});
        uw.classList.remove("hidden");
      } else {
        uw.classList.add("hidden");
      }
    }
    // Upstream commit signature: advisory by default, a hard gate when the
    // operator sets ZEFIRA_REQUIRE_SIGNED_UPDATE=1. Say which one it is.
    const sw = $("#update-signature");
    if (sw) {
      if (st.signature === "verified") {
        sw.textContent = t("update.sigOk");
        sw.className = "hint ok-text";
      } else if (st.signature === "unverified") {
        sw.textContent = t("update.sigBad", {why: st.signature_detail || "unsigned"});
        sw.className = "hint warn-text";
      } else if (st.signature === "unknown") {
        sw.textContent = t("update.sigUnknown");
        sw.className = "hint";
      } else {
        sw.classList.add("hidden");
        sw.textContent = "";
      }
    }
    // The server sends the full 40-char SHA as `latest_full` so the apply
    // call can bind to exactly this commit.
    if (st.latest_full) approvedUpdateSha = st.latest_full;
    if (announce) toast(t("msg.updateChecked"));
    return st;
  } catch (err) {
    // While the panel is restarting, every poll tick's fetch REJECTS (a
    // transport failure, not an HTTP error) and used to be toasted as a red
    // "Failed to fetch" - a stack of them during a perfectly normal,
    // successful update. The poller passes quietNetErr so a transport
    // failure inside the restart window is silent. A throttle (429) is the
    // same class of noise for the same reason: it says nothing about the
    // update, it only says the poller asked too often.
    const isNetErr = err instanceof TypeError;
    const isThrottled = /throttled|429|too many/i.test(String(err && err.message));
    if ((!isNetErr && !isThrottled) || !quietNetErr) {
      if (err.message !== "auth") toast(err.message, false);
    }
    return null;
  }
}
bind("#update-check-btn", "click", () => loadUpdate(true));
bind("#update-now-btn", "click", async (e) => {
  if (!confirm(t("cfm.updateNow"))) return;
  const pw = prompt(t("prm.updatePw"));
  if (!pw) return;
  // The handler spans four awaits, so without this a second click started a
  // second /api/update/apply and the operator saw a 409/429 error toast on
  // top of "Update started".
  const btn = e.currentTarget;
  if (!guardBtn(btn)) return;
  try {
    const before = await api("/api/update/status?fresh=1");
    // Bind to the commit the CARD SHOWED, never to a value re-read here.
    // The server refuses when upstream advertises something other than the
    // approved SHA - but re-reading the head at click time made the approved
    // SHA *be* that fresh head, so the check could never fire and a release
    // pushed after the operator read the card was installed unseen.
    let sha = approvedUpdateSha;
    if (!/^[0-9a-f]{40}$/.test(sha || "")) {
      // The card was never rendered with a SHA (first paint, or a cached
      // answer): refresh it once and approve THAT, so the operator still
      // consents to one specific commit.
      const shown = await loadUpdate(false, true);
      sha = (shown && shown.latest_full) || "";
    }
    if (!/^[0-9a-f]{40}$/.test(sha)) {
      toast(t("msg.updateNoSha"), false);
      return;
    }
    await api("/api/update/apply", {
      method: "POST",
      body: { password_confirm: pw, expected_sha: sha },
    });
    toast(t("msg.updateStarted"));
    loadUpdate(false, true);
    let n = 0, inFlight = false, sawUpdating = false;
    if (updatePoll) clearInterval(updatePoll);
    updatePoll = setInterval(async () => {
      // No overlapping ticks: a slow server must not stack requests.
      if (inFlight) return;
      inFlight = true;
      try {
        n += 1;
        const st = await loadUpdate(false, true, true);
        if (st && st.updating) sawUpdating = true;
        // Stop only after the server was actually seen mid-update (or after
        // the tick budget). A cached/stale "not updating" first answer must
        // not end the poll while the update is still running.
        if (st && !st.updating && (sawUpdating || n >= 3)) {
          clearInterval(updatePoll);
          updatePoll = null;
          try {
            const after = await api("/api/update/status");
            // Compare the RUNNING commit, not `latest` (the upstream head,
            // which is identical before and after a successful install - so
            // this always took the "nothing changed" branch and every
            // successful update ended on the red systemd warning).
            // `restart_pending` is the server saying the code landed but the
            // process did not restart: git already reports the new commit, so
            // the SHA compare alone would call it a success.
            if (after.restart_pending
                || ((after.current || "") === (before.current || "") && !after.updating)) {
              toast(t("msg.updateNoSystemd"), false);
            } else {
              toast(t("msg.updateDone"));
            }
          } catch (_) {}
          return;
        }
        if (n >= 20 && updatePoll) {
          clearInterval(updatePoll);
          updatePoll = null;
          try {
            const after = await api("/api/update/status");
            if (after.restart_pending
                || ((after.current || "") === (before.current || "") && !after.updating)) {
              toast(t("msg.updateNoSystemd"), false);
            } else {
              toast(t("msg.updateDone"));
            }
          } catch (_) {}
        }
      } finally {
        inFlight = false;
      }
    }, 5000);
  } catch (err) {
    if (err.message !== "auth") toast(err.message, false);
  } finally {
    // The card hides this button on success; on a failed apply it must come
    // back, or the operator cannot retry without reloading the page.
    btn.disabled = false;
  }
});

// ---- AI assistant ----
let AI_HISTORY = [];
function aiAddMsg(text, cls) {
  const box = $("#ai-msgs");
  const el = document.createElement("div");
  el.className = "ai-msg " + cls;
  el.textContent = text;
  box.appendChild(el);
  box.scrollTop = box.scrollHeight;
  return el;
}
// `writeForm` is false for the floating chat button. The button is fixed to
// the viewport and sits ON TOP of this very form, so opening the chat used
// to rewrite all five fields with the stored values - and a later Save then
// persisted the OLD ones, silently losing whatever the operator typed.
// Refreshing the badge is all the chat needs.
async function loadAi(writeForm = true) {
  const token = nextSeq("ai");
  try {
    const a = await api("/api/ai/settings");
    if (!isCurrent("ai", token)) return;   // a newer save/load won
    if (writeForm) {
    $("#ai-enabled").checked = !!a.enabled;
    $("#ai-provider").value = a.provider || "groq";
    $("#ai-base").value = a.base_url || "";
    $("#ai-model").value = a.model || "";
    $("#ai-extra").value = a.extra || "";
    }
    const badge = $("#ai-badge");
    if (badge) {
      const ready = a.enabled && a.has_key && a.model;
      badge.textContent = ready ? t("ai.ready") : t("badge.off");
      badge.className = "badge proto " + (ready ? "ok" : "off");
    }
  } catch (_) {}
}
bind("#ai-save-btn", "click", async () => {
  try {
    await api("/api/ai/settings", {
      method: "PUT",
      body: {
        enabled: $("#ai-enabled").checked,
        provider: $("#ai-provider").value,
        base_url: $("#ai-base").value.trim(),
        model: $("#ai-model").value.trim(),
        api_key: $("#ai-key").value,
        extra: $("#ai-extra").value.trim()
      }
    });
    $("#ai-key").value = "";
    toast(t("msg.aiSaved"));
    loadAi();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});
bind("#ai-test-btn", "click", async () => {
  const btn = $("#ai-test-btn");
  if (btn.disabled) return;
  btn.disabled = true;
  try {
    const r = await api("/api/ai/test", { method: "POST", body: {} });
    toast(`${t("ai.testOk")}: ${r.reply || "ok"}`);
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  finally { btn.disabled = false; }
});
bind("#ai-fab", "click", () => {
  $("#ai-chat").classList.toggle("hidden");
  if (!$("#ai-chat").classList.contains("hidden")) {
    // Badge may be stale (saved/disabled in another tab): refresh on open -
    // but NOT the form underneath, which the operator may be editing.
    loadAi(false);
    if (!$("#ai-msgs").children.length) {
      aiAddMsg(t("ai.greeting"), "bot");
    }
    $("#ai-input").focus();
  }
});
bind("#ai-close", "click", () => $("#ai-chat").classList.add("hidden"));
let aiSending = false;
async function aiSend() {
  // No overlapping requests: double-send interleaves history and burns
  // AI quota with out-of-order replies.
  if (aiSending) return;
  const inp = $("#ai-input");
  const text = inp.value.trim().slice(0, 4000);
  if (!text) return;
  if (aiSending) return;
  aiSending = true;
  $("#ai-send").disabled = true;
  inp.value = "";
  aiAddMsg(text, "user");
  AI_HISTORY.push({ role: "user", content: text });
  AI_HISTORY = AI_HISTORY.slice(-11);
  const userMsgEl = $("#ai-msgs").lastElementChild;
  const typing = aiAddMsg("…", "bot typing");
  try {
    const r = await api("/api/ai/chat", { method: "POST", body: { messages: AI_HISTORY } });
    typing.remove();
    const reply = String(r.reply || "").slice(0, 4000);
    aiAddMsg(reply, "bot");
    AI_HISTORY.push({ role: "assistant", content: reply });
    AI_HISTORY = AI_HISTORY.slice(-12);
  } catch (err) {
    typing.remove();
    // A failed turn must not destroy the prompt or poison the history
    // (quota 429 / 502 are exactly when the user retries): restore input
    // and drop the un-answered user turn.
    if (userMsgEl) userMsgEl.remove();
    AI_HISTORY.pop();
    inp.value = text;
    aiAddMsg(err.message === "auth" ? t("ai.sessionExpired") : (t("ai.errorPre") + err.message), "bot");
  } finally {
    aiSending = false;
    $("#ai-send").disabled = false;
    inp.focus();
  }
}
bind("#ai-send", "click", aiSend);
bind("#ai-input", "keydown", (e) => { if (e.key === "Enter") aiSend(); });

// ---- API tokens (bots & integrations) ----
async function renderApiTokens(items) {
  const ul = $("#apitoken-list");
  ul.textContent = "";
  // A null/garbage response must not throw after the list was cleared: the
  // outer catch then leaves the section permanently blank.
  if (!Array.isArray(items)) items = [];
  if (!items.length) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = t("tokens.empty");
    ul.appendChild(li);
    return;
  }
  // Loop variable must NOT be `t`: that shadows the global translation
  // function and every t("...") below threw "t is not a function", which
  // blanked the whole token list as soon as one token existed.
  for (const tk of items) {
    const li = document.createElement("li");
    li.style.display = "flex";
    li.style.flexWrap = "wrap";
    li.style.alignItems = "center";
    li.style.gap = "6px";
    const main = document.createElement("span");
    main.textContent = tk.name;
    const meta = document.createElement("small");
    const bits = [`${tk.prefix}…`];
    // Format the timestamp like every other date in the panel: the raw
    // "2026-09-20T10:00:00Z" string was rendered verbatim, so the token list
    // was the one place showing UTC ISO next to local-time columns.
    if (tk.last_used_at) {
      const _d = new Date(tk.last_used_at);
      bits.push(t("tokens.lastUsed", {
        dt: isNaN(_d.getTime()) ? String(tk.last_used_at) : dateTimeFmt.format(_d)
      }));
    } else {
      bits.push(t("tokens.neverUsed"));
    }
    // Tokens now expire, so the expiry has to be visible here: a row that
    // silently stops working weeks later looks like a broken bot. An expired
    // one is called out rather than left to look like the others.
    // _dead is hoisted out of the if because the Check button below needs it.
    let _dead = false;
    if (tk.expires_at) {
      const _e = new Date(tk.expires_at);
      _dead = !isNaN(_e.getTime()) && _e.getTime() <= Date.now();
      bits.push(t(_dead ? "tokens.expiredAt" : "tokens.expiresAt", {
        dt: isNaN(_e.getTime()) ? String(tk.expires_at) : dateTimeFmt.format(_e)
      }));
      if (_dead) li.classList.add("bad");
    }
    meta.textContent = bits.join(" · ");
    li.appendChild(main);
    li.appendChild(meta);
    // Status check, not a second live auth round-trip: the panel stores only
    // the token's SHA-256, so it cannot re-send the secret - and deliberately
    // does not keep it in sessionStorage either, where any XSS would have it.
    // This reports what the server knows about the token, which is what an
    // operator can actually act on.
    const chkBtn = iconBtn(t("api.checkBtn"), ICONS.check, "good");
    chkBtn.dataset.act = "check-token";
    chkBtn.dataset.id = tk.id;
    chkBtn.dataset.name = tk.name;
    chkBtn.dataset.scopes = tk.scopes || "full";
    chkBtn.dataset.expired = tk.expires_at ? String(_dead) : "";
    chkBtn.dataset.last = tk.last_used_at || "";
    li.appendChild(chkBtn);
    const delBtn = iconBtn(t("icon.revoke"), ICONS.trash, "bad");
    delBtn.dataset.act = "del-token";
    delBtn.dataset.id = tk.id;
    delBtn.dataset.name = tk.name;
    li.appendChild(delBtn);
    ul.appendChild(li);
  }
}
async function loadApiTokens() {
  try {
    renderApiTokens(await api("/api/api-tokens"));
  } catch (_) {}
}

// Prove a freshly minted token is one the server recognises, BEFORE the secret
// is handed over.
//
// It deliberately does NOT make a cookie-less `GET /api/me` with the token in
// an Authorization header. That looked like the obvious way to test "exactly
// what a bot sends" - and it destroys the one signal the token list exists to
// show: require_admin stamps `last_used_at` on EVERY bearer request, so the
// panel's own self-test made "never used" unreachable for every token the UI
// ever created, and the Check button then reported "just now" for a token
// nobody had used. That is the field an operator scans for a leaked
// credential, so forging it is worse than not testing.
//
// The dedicated endpoint runs the same hash-and-lookup without the write.
async function verifyTokenLive(raw) {
  const out = $("#apitoken-test-result");
  if (!raw) return null;
  try {
    const r = await api("/api/api-tokens/self-test", { method: "POST", body: { token: raw } });
    if (r && r.ok) {
      if (out) {
        out.className = "hint ok-text";
        out.textContent = t("api.testOk", { name: r.name, scope: r.scopes });
      }
      return r;
    }
    if (out) {
      out.className = "hint warn-text";
      out.textContent = t("api.testRejected");
    }
    return null;
  } catch (err) {
    if (out) {
      out.className = "hint warn-text";
      out.textContent = err && err.message !== "auth"
        ? t("api.testFailed", { code: String(err.message || "").slice(0, 40) })
        : t("api.testRejected");
    }
    return null;
  }
}
bind("#apitoken-create-btn", "click", async (e) => {
  const btn = e.currentTarget;
  const name = $("#apitoken-name").value.trim();
  if (!name) { toast(t("msg.tokenNameEmpty"), false); return; }
  // A token is a credential, and a `full` one can mint another, so the
  // server re-prompts for the admin password. Prompt here too, instead of
  // letting the request fail with a 422 the operator cannot act on. Cancelled
  // = do nothing (an empty confirm is a 422 with no way to recover in-place).
  const pw = prompt(t("prm.tokenPw"));
  if (!pw) return;
  if (!guardBtn(btn)) return;
  try {
    // The scope selector is a security control, not a convenience: `full` can
    // delete users, restore backups and change settings, so it must be chosen
    // deliberately rather than inherited from a schema default the operator
    // never sees. Fall back to "full" only when the control is somehow absent,
    // and validate here so a tampered value can never widen the scope: the
    // server coerces anything unknown to "full" too, but then the operator
    // would get a full token while believing they chose otherwise.
    const scopeSel = $("#apitoken-scope");
    const scope = (scopeSel && (scopeSel.value === "bot" || scopeSel.value === "full")) ? scopeSel.value : "full";
    const r = await api("/api/api-tokens", { method: "POST",
                                             body: { name, password_confirm: pw, scopes: scope } });
    $("#apitoken-name").value = "";
    // Test it first: a token that does not authenticate is a problem the
    // operator should hear about now, not after pasting it into a bot.
    await verifyTokenLive(r.token_once);
    // The token is shown once and never stored: copy it AND always show
    // it for manual backup (clipboard content is easily lost/overwritten).
    // The prompt is deliberately unconditional - a dismissed prompt plus a
    // "copied" toast meant the bot credential was simply gone.
    await copyText(r.token_once);
    prompt(t("prm.tokenOnce"), r.token_once);
    toast(t("msg.tokenCreated"));
    loadApiTokens();  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
  finally { btn.disabled = false; }
});
bind("#apitoken-list", "click", async (e) => {
  const btn = e.target.closest(".row-btn");
  if (!btn) return;
  try {
    if (btn.dataset.act === "check-token") {
      if (!guardBtn(btn)) return;
      try {
        // The server is the only place that knows whether a token is still
        // usable, so ask it rather than guessing from the row we already have.
        const fresh = await api("/api/api-tokens");
        const row = (fresh || []).find((x) => String(x.id) === String(btn.dataset.id));
        if (!row) { toast(t("api.checkGone"), false); }
        else {
          const _e = row.expires_at ? new Date(row.expires_at) : null;
          const _dead = _e && !isNaN(_e.getTime()) && _e.getTime() <= Date.now();
          const out = $("#apitoken-test-result");
          out.className = "hint " + (_dead ? "warn-text" : "ok-text");
          out.textContent = t(_dead ? "api.checkExpired" : "api.checkOk", {
            name: row.name,
            scope: row.scopes || "full",
            used: row.last_used_at
              ? dateTimeFmt.format(new Date(row.last_used_at))
              : t("tokens.neverUsed"),
            until: _e && !isNaN(_e.getTime()) ? dateTimeFmt.format(_e) : "",
          });
        }
        loadApiTokens();
      } finally { btn.disabled = false; }
      return;
    }
    if (btn.dataset.act === "del-token") {
      if (!confirm(t("cfm.tokenRevoke", {name: btn.dataset.name}))) return;
      if (!guardBtn(btn)) return;
      // Same as the user row: a failed revoke used to leave the button dead
      // and the list stale.
      try {
        await api("/api/api-tokens/" + btn.dataset.id, { method: "DELETE" });
        toast(t("msg.tokenRevoked"));
      } finally {
        btn.disabled = false;
        loadApiTokens();
      }
    }
  } catch (err) { if (err.message !== "auth") toast(err.message, false); loadApiTokens(); }
});

// ---- Developer API section ----
// The base URL is the one thing a developer cannot guess and the panel never
// showed. Prefer the operator's configured public_url: behind a reverse
// proxy that is the address clients actually reach, and location.origin is
// whatever hostname the admin happens to be typing right now.
function apiBaseUrl(publicUrl) {
  let base = String(publicUrl || "").trim();
  if (!base) base = location.origin;
  return base.replace(/\/+$/, "");
}
function renderApiQuickstart(base) {
  const b = base || apiBaseUrl("");
  const set = (sel, text) => { const el = $(sel); if (el) el.textContent = text; };
  set("#api-base-url", b);
  set("#api-auth-header", "Authorization: Bearer zfp_...");
  set("#api-example-curl", "curl -sS " + b + "/api/me \\\n"
    + "  -H 'Authorization: Bearer zfp_YOUR_TOKEN'");
  // A bearer token is a full-scope credential and it is about to be typed into
  // a shell. Over plain http it crosses the network in cleartext - and the
  // panel supports plaintext installs (start-lan.bat, and copyText's own
  // fallback exists for exactly that case), so `public_url` may legitimately
  // be http:// here. The domain fallback already forces https; the public_url
  // path did not, and nothing said so. Say it now, loudly, on the card.
  const insecure = /^http:\/\//i.test(b);
  const warn = $("#api-insecure-warning");
  if (warn) {
    warn.classList.toggle("hidden", !insecure);
    if (insecure) warn.textContent = t("api.insecureWarning");
  }
  document.querySelectorAll("#section-api [data-copy]").forEach((btn) => {
    // Copying is not blocked - the operator may be on a trusted LAN and an
    // outright refusal would just teach them to work around it - but the
    // button says so, so the risk is a decision rather than an accident.
    btn.classList.toggle("warn-btn", insecure);
  });
}
async function loadApiDev() {
  let base = apiBaseUrl("");
  try {
    // public_url lives on the tunnel settings, NOT on /api/settings - reading
    // it from there always came back undefined, so the card silently fell
    // through to the domain and the whole "prefer what clients reach" rule
    // was dead code.
    const [tun, s] = await Promise.all([
      api("/api/tunnel-settings").catch(() => null),
      api("/api/settings").catch(() => null),
    ]);
    const pub = (tun && tun.public_url) || "";
    const dom = (s && s.domain) || "";
    if (pub) base = apiBaseUrl(pub);
    else if (dom) base = apiBaseUrl("https://" + dom);
  } catch (_) {}
  renderApiQuickstart(base);
  loadApiTokens();
  // Static reference lists: what each scope may reach, and the rules a bot
  // author keeps getting wrong. Rendered from data so the four languages only
  // have to supply the text, not the markup.
  const scopes = [
    { k: "full", can: t("api.scopeFullCan"), cant: "" },
    { k: "bot", can: t("api.scopeBotCan"), cant: t("api.scopeBotCant") },
  ];
  const ul = $("#api-scope-list");
  if (ul) {
    ul.innerHTML = "";
    scopes.forEach((sc) => {
      const li = document.createElement("li");
      const b = document.createElement("b");
      b.textContent = sc.k;
      li.appendChild(b);
      const s1 = document.createElement("small");
      s1.textContent = sc.can;
      li.appendChild(s1);
      if (sc.cant) {
        const s2 = document.createElement("small");
        s2.className = "muted";
        s2.textContent = sc.cant;
        li.appendChild(s2);
      }
      ul.appendChild(li);
    });
  }
  const rules = $("#api-rules-list");
  if (rules) {
    rules.innerHTML = "";
    ["api.ruleAuth", "api.ruleCsrf", "api.ruleScope403", "api.ruleThrottle",
     "api.ruleExpiry", "api.ruleRotate", "api.ruleDocs"].forEach((k) => {
      const li = document.createElement("li");
      li.className = "muted";
      li.textContent = t(k);
      rules.appendChild(li);
    });
  }
}

// One delegated handler for every copy button in the section, so adding a row
// to the quick start does not need a new listener.
//
// Scoped and allowlisted on purpose. A document-wide `[data-copy]` handler
// that reads `value` off any element is a "copy anything on the page to the
// clipboard" primitive for the whole page lifetime - all it would take is one
// stored-HTML injection anywhere in the panel, and copyText's
// execCommand fallback (which exists because plaintext-http installs are
// supported) turns that into silent exfiltration. Neither precondition exists
// today, but a primitive that broad does not need one to be wrong later.
const API_COPY_IDS = ["#api-base-url", "#api-auth-header", "#api-example-curl", "#mcp-endpoint"];
document.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-copy]");
  if (!btn) return;
  // Must be inside this section, and must name one of the three known rows.
  // Two sections now, one allowlist between them: the MCP endpoint row is
  // the same kind of read-only text, and widening the SECTION check
  // rather than the id list keeps the allowlist the thing that decides.
  const section = btn.closest("#section-api, #section-mcp");
  if (!section) return;
  const sel = btn.dataset.copy;
  if (API_COPY_IDS.indexOf(sel) === -1) return;
  let src;
  try {
    src = $(sel);
  } catch (_) {
    // A malformed selector throws a SyntaxError; an unhandled rejection here
    // would look like a dead button with no explanation.
    toast(t("msg.copyFailed"), false);
    return;
  }
  if (!src) { toast(t("msg.copyFailed"), false); return; }
  const text = (src.value !== undefined && src.tagName !== "CODE" ? src.value : src.textContent) || "";
  if (await copyText(String(text).trim())) toast(t("msg.linkCopied"));
  else toast(t("msg.copyFailed"), false);
});

// ---- MCP ----
async function loadMcp(writeForm = true) {
  const token = nextSeq("mcp");
  try {
    const m = await api("/api/mcp/settings");
    if (!isCurrent("mcp", token)) return;   // a newer save/load won
    if (writeForm) {
      $("#mcp-enabled").checked = !!m.enabled;
      $("#mcp-http-enabled").checked = !!m.http_enabled;
      $("#mcp-limit").value = m.max_calls_per_min;
    }
    const badge = $("#mcp-badge");
    if (badge) {
      badge.textContent = m.enabled ? t("badge.on") : t("badge.off");
      badge.className = "badge proto " + (m.enabled ? "ok" : "off");
    }
    // The endpoint is this page's own origin plus the path, so an operator on
    // a reverse proxy or a plain-HTTP install copies the address that actually
    // serves them rather than a guess.
    $("#mcp-endpoint").textContent = location.origin + "/api/mcp";
    $("#mcp-identity").textContent = m.token_hint || "-";
    $("#mcp-protocol").textContent = m.protocol_version || "-";
    $("#mcp-tools").textContent = String(m.tool_count != null ? m.tool_count : "-");
    $("#mcp-hint").textContent = m.token_hint || "-";
  } catch (_) {}
}
bind("#mcp-save-btn", "click", async () => {
  try {
    await api("/api/mcp/settings", {
      method: "PUT",
      body: {
        enabled: $("#mcp-enabled").checked,
        http_enabled: $("#mcp-http-enabled").checked,
        max_calls_per_min: parseInt($("#mcp-limit").value, 10) || 60
      }
    });
    toast(t("msg.mcpSaved"));
    loadMcp();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});
bind("#mcp-test-btn", "click", async () => {
  const btn = $("#mcp-test-btn");
  btn.disabled = true;
  try {
    const r = await api("/api/mcp/test", { method: "POST", body: {} });
    toast(r.ok ? t("msg.mcpTestOk") : t("msg.mcpTestFail"), !!r.ok);
  } catch (err) {
    if (err.message !== "auth") toast(err.message, false);
  } finally {
    btn.disabled = false;
  }
});

// ---- Telegram Management Center ----
function tg2PlanRow(p) {
  const tr = document.createElement("tr");
  tr.dataset.planRow = "1";
  const mk = (v, cls, attrs) => {
    const td = document.createElement("td");
    const inp = document.createElement("input");
    inp.type = cls === "chk" ? "checkbox" : (cls === "num" ? "number" : "text");
    if (cls === "num") { inp.min = "0"; inp.style.width = "76px"; }
    if (attrs) for (const [k, val] of Object.entries(attrs)) inp.setAttribute(k, val);
    if (cls === "chk") inp.checked = !!v; else inp.value = v == null ? "" : v;
    inp.className = "tg2-plan-input";
    td.appendChild(inp);
    return td;
  };
  tr.appendChild(mk(p.label, "txt", { maxlength: 120 }));
  tr.appendChild(mk(p.volume_gb, "num"));
  tr.appendChild(mk(p.days, "num"));
  tr.appendChild(mk(p.price, "num"));
  tr.appendChild(mk(p.price_rial, "num"));
  tr.appendChild(mk(p.enabled !== false, "chk"));
  const td = document.createElement("td");
  const del = document.createElement("button");
  del.type = "button"; del.className = "btn btn-ghost"; del.textContent = "✕";
  del.setAttribute("aria-label", "delete plan");
  del.addEventListener("click", () => tr.remove());
  td.appendChild(del);
  tr.appendChild(td);
  return tr;
}

function tg2ReadPlans() {
  const rows = [];
  document.querySelectorAll("tr[data-plan-row]").forEach((tr) => {
    const inp = tr.querySelectorAll("input");
    if (inp.length < 6) return;
    rows.push({
      label: inp[0].value.trim(),
      volume_gb: parseInt(inp[1].value, 10) || 0,
      days: parseInt(inp[2].value, 10) || 0,
      price: parseInt(inp[3].value, 10) || 0,
      price_rial: parseInt(inp[4].value, 10) || 0,
      enabled: inp[5].checked
    });
  });
  return rows;
}

async function loadTelegram() {
  try {
    const c = await api("/api/telegram/center");
    // A. Overview
    const ov = {
      state: c.state === "running" ? t("tg2.stateRun") : t("tg2.stateStop"),
      gateway: c.gateway === "tetrapay" ? t("tg2.gwTetra") : t("tg2.gwStars"),
      plans: (c.plans || []).length
    };
    $("#tg2-ov-state").textContent = ov.state;
    $("#tg2-ov-gateway").textContent = ov.gateway + (c.tetrapay_sandbox ? " · sandbox" : "");
    $("#tg2-ov-plans").textContent = ov.plans;
    const mark = (has) => has ? "✓" : "—";
    const setLi = (id, has) => {
      const li = $(id);
      if (!li) return;
      const b = li.querySelector("b");
      if (b) { b.textContent = mark(has); b.style.color = has ? "var(--ok, #3ecf6e)" : "inherit"; }
    };
    setLi("#tg2-ov-token", c.has_token);
    setLi("#tg2-ov-provider", c.has_provider_token);
    setLi("#tg2-ov-shop", c.has_shop_token);
    setLi("#tg2-ov-api", c.has_shop_api);
    setLi("#tg2-ov-tetra", c.has_tetrapay);
    // B. Console log: the panel keeps a ring of the bot's recent output, so
    // a bot that died at start shows why it died.
    try {
      const st = await api("/api/telegram/bot/status");
      const logEl = $("#tg2-log");
      if (logEl) logEl.textContent = (st.logs && st.logs.length) ? st.logs.join("\n") : "—";
    } catch (_) {}
    // C. Payment
    $("#tg2-gateway").value = c.gateway || "telegram_stars";
    $("#tg2-tetra-callback").value = c.tetrapay_callback || "";
    $("#tg2-tetra-sandbox").checked = !!c.tetrapay_sandbox;
    // D. Plans
    const tbl = document.querySelector("#tg2-plans-table");
    if (tbl) {
      const tb = tbl.querySelector("tbody");
      if (tb) {
        tb.innerHTML = "";
        (c.plans || []).forEach((p) => tb.appendChild(tg2PlanRow(p)));
      }
    }
    // E. Messages
    const msgs = c.messages || {};
    ["start", "shop", "howto", "success", "failed", "support"].forEach((k) => {
      const el = $(`#tg2-m-${k}`);
      if (el) el.value = msgs[k] || "";
    });
    // F. Credentials (masked: booleans only)
    try {
      const tg = await api("/api/telegram");
      $("#tg-chat").value = tg.chat_id || "";
      $("#tg-hint").textContent = tg.has_token ? t("tg.hasToken") : t("tg.noToken");
      $("#tg2-panel-url").value = tg.shop_panel_url || "";
    } catch (_) {}
    // G. Remote
    const r = c.remote || {};
    $("#tg2-remote-mode").value = r.mode || "local";
    $("#tg2-r-host").value = r.host || "";
    $("#tg2-r-port").value = r.port || 22;
    $("#tg2-r-user").value = r.user || "";
    $("#tg2-r-key").value = r.key_path || "";
    $("#tg2-r-dir").value = r.bot_dir || "/opt/zefira-bot";
    // Transactions
    try {
      const tx = await api("/api/telegram/transactions");
      const body = document.querySelector("#tg2-tx-table");
      if (body) {
        const tb = body.querySelector("tbody");
        if (tb) {
          tb.innerHTML = "";
          (tx.items || []).slice(0, 8).forEach((row) => {
            const tr = document.createElement("tr");
            [row.order_id, row.plan_label, row.amount_rial, row.status, (row.created_at || "").replace("T", " ").slice(0, 16)].forEach((v) => {
              const td = document.createElement("td");
              td.textContent = v == null ? "" : String(v);
              td.style.maxWidth = "160px"; td.style.overflow = "hidden"; td.style.textOverflow = "ellipsis";
              tr.appendChild(td);
            });
            tb.appendChild(tr);
          });
        }
      }
      const stEl = $("#tg2-tx-stats");
      if (stEl) {
        const s = tx.stats || {};
        stEl.textContent = t("tg2.txStats", {
          delivered: s.delivered || 0, paid: s.paid || 0,
          pending: (s.pending || 0) + (s.created || 0), expired: s.expired || 0
        });
      }
    } catch (_) {}
  } catch (_) {}
}

bind("#tg-save-btn", "click", async () => {
  try {
    await api("/api/telegram", {
      method: "PUT",
      body: { bot_token: $("#tg-token").value.trim(), chat_id: $("#tg-chat").value.trim() }
    });
    $("#tg-token").value = "";
    toast(t("msg.tgSaved"));
    loadTelegram();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});
bind("#tg-test-btn", "click", async () => {
  try {
    await api("/api/telegram/test", { method: "POST", body: {} });
    toast(t("msg.tgSent"));
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});

// B. Bot console
bind("#tg2-start", "click", async () => {
  try {
    const r = await api("/api/telegram/bot/start", { method: "POST", body: {} });
    toast(r.already_running ? t("tg2.alreadyRun") : t("tg2.started"));
    loadTelegram();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});
bind("#tg2-stop", "click", async () => {
  try {
    await api("/api/telegram/bot/stop", { method: "POST", body: {} });
    toast(t("tg2.stoppedToast"));
    loadTelegram();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});
bind("#tg2-restart", "click", async () => {
  if (!confirm(t("tg2.cfmRestart"))) return;
  try {
    await api("/api/telegram/bot/restart", { method: "POST", body: {} });
    toast(t("tg2.restarted"));
    loadTelegram();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});
bind("#tg2-send", "click", async () => {
  try {
    await api("/api/telegram/bot/send", { method: "POST", body: { message: $("#tg2-send-text").value.trim() || "Zefira test ✓" } });
    toast(t("msg.tgSent"));
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});

// C. Payment settings
bind("#tg2-pay-save", "click", async () => {
  try {
    await api("/api/telegram/shop", {
      method: "PUT",
      body: { gateway: $("#tg2-gateway").value }
    });
    // Omitted = keep current: an empty token field is left OUT of the body,
    // because the API clears a credential only when the field is sent as "".
    // Saving a callback change must never silently wipe a stored key.
    const creds = {
      tetrapay_callback: $("#tg2-tetra-callback").value.trim(),
      tetrapay_sandbox: $("#tg2-tetra-sandbox").checked ? "1" : "0"
    };
    const putTok = (key, sel) => { const v = $(sel).value.trim(); if (v) creds[key] = v; };
    putTok("provider_token", "#tg2-provider-token");
    putTok("tetrapay_token", "#tg2-tetra-token");
    putTok("tetrapay_webhook_key", "#tg2-tetra-webhook");
    await api("/api/telegram/credentials", {
      method: "PUT",
      body: creds
    });
    $("#tg2-provider-token").value = "";
    $("#tg2-tetra-token").value = "";
    $("#tg2-tetra-webhook").value = "";
    toast(t("tg2.paySaved"));
    loadTelegram();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});

// D. Plans
bind("#tg2-plan-add", "click", () => {
  const tbl = document.querySelector("#tg2-plans-table");
  if (!tbl) return;
  const tb = tbl.querySelector("tbody");
  if (tb) tb.appendChild(tg2PlanRow({ label: "", volume_gb: 10, days: 30, price: 30, price_rial: 0, enabled: true }));
});
bind("#tg2-plans-save", "click", async () => {
  const rows = tg2ReadPlans();
  if (rows.some((r) => !r.label)) { toast(t("tg2.planNeedLabel"), false); return; }
  try {
    await api("/api/telegram/shop", { method: "PUT", body: { plans: rows } });
    toast(t("tg2.plansSaved"));
    loadTelegram();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});

// E. Messages
bind("#tg2-msg-save", "click", async () => {
  const messages = {};
  ["start", "shop", "howto", "success", "failed", "support"].forEach((k) => {
    messages[k] = $(`#tg2-m-${k}`).value;
  });
  try {
    await api("/api/telegram/shop", { method: "PUT", body: { messages } });
    toast(t("tg2.msgSaved"));
    loadTelegram();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});

// F. Seller credentials
bind("#tg2-cred-save", "click", async () => {
  try {
    // Omitted = keep current (see the payment save): empty token fields are
    // left out so saving the panel URL never wipes the stored tokens.
    const creds = { shop_panel_url: $("#tg2-panel-url").value.trim() };
    const putTok = (key, sel) => { const v = $(sel).value.trim(); if (v) creds[key] = v; };
    putTok("shop_bot_token", "#tg2-shop-token");
    putTok("shop_api_token", "#tg2-api-token");
    await api("/api/telegram/credentials", {
      method: "PUT",
      body: creds
    });
    $("#tg2-shop-token").value = "";
    $("#tg2-api-token").value = "";
    toast(t("tg2.credSaved"));
    loadTelegram();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});

// G. Remote deployment
bind("#tg2-remote-save", "click", async () => {
  try {
    await api("/api/telegram/remote", {
      method: "PUT",
      body: {
        mode: $("#tg2-remote-mode").value,
        host: $("#tg2-r-host").value.trim(),
        port: parseInt($("#tg2-r-port").value, 10) || 22,
        user: $("#tg2-r-user").value.trim(),
        key_path: $("#tg2-r-key").value.trim(),
        bot_dir: $("#tg2-r-dir").value.trim() || "/opt/zefira-bot"
      }
    });
    toast(t("tg2.remoteSaved"));
    loadTelegram();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});

const TG2_REMOTE_ACTIONS = ["install", "update", "start", "stop", "restart", "status", "logs", "uninstall"];
TG2_REMOTE_ACTIONS.forEach((action) => {
  bind(`#tg2-r-${action}`, "click", async () => {
    if (action === "uninstall" && !confirm(t("tg2.cfmUninstall"))) return;
    if (action === "install" && !confirm(t("tg2.cfmInstall"))) return;
    const hint = $("#tg2-remote-hint");
    const out = $("#tg2-r-out");
    if (hint) hint.textContent = t("tg2.remoteWorking");
    try {
      const r = await api("/api/telegram/remote/action", { method: "POST", body: { action } });
      if (out) out.textContent = (r.output || r.error || (r.ok ? "ok" : "failed")).slice(-4000);
      if (hint) hint.textContent = r.ok ? t("tg2.remoteDone") : t("tg2.remoteFail");
      toast(r.ok ? t("tg2.remoteDone") : (r.error || t("tg2.remoteFail")), !!r.ok);
    } catch (err) {
      if (hint) hint.textContent = "";
      if (out && err.message) out.textContent = err.message;
      if (err.message !== "auth") toast(err.message, false);
    }
  });
});

// ---- SSL certificate ----
function renderSslStatus(st) {
  const el = $("#ssl-status");
  if (!el) return;
  if (!st.installed) {
    el.textContent = t("ssl.noCertbot");
    return;
  }
  if (st.domains && st.domains.length && st.expires) {
    el.textContent = t("ssl.validUntil", {domains: st.domains.join(", "), exp: st.expires});
  } else if (st.domains && st.domains.length) {
    el.textContent = t("ssl.filesFound", {domains: st.domains.join(", ")});
  } else {
    el.textContent = t("ssl.noneYet");
  }
}
async function loadSslStatus() {
  try {
    renderSslStatus(await api("/api/ssl/status"));
  } catch (_) {}
}
bind("#ssl-issue-btn", "click", async () => {
  const domain = $("#ssl-domain").value.trim().toLowerCase();
  let subdomain = $("#ssl-subdomain").value.trim().toLowerCase();
  const email = $("#ssl-email").value.trim();
  if (!domain || !email) { toast(t("msg.domainEmailReq"), false); return; }
  // Mirror the backend: a subdomain already contained in the domain is
  // dropped, otherwise the confirm shows panel.panel.example.com.
  if (subdomain && (domain === subdomain || domain.startsWith(subdomain + "."))) subdomain = "";
  const fqdn = subdomain ? `${subdomain}.${domain}` : domain;
  if (!confirm(t("cfm.sslIssue", {fqdn}))) return;
  toast(t("ssl.requesting"));
  try {
    const r = await api("/api/ssl/issue", { method: "POST", body: { domain, subdomain, email } });
    renderSslStatus(r);
    toast(t("msg.certIssued", {cert: r.cert_path || "?", key: r.key_path || "?"}));
    loadAudit();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});
bind("#ssl-renew-btn", "click", async () => {
  try {
    const r = await api("/api/ssl/renew", { method: "POST", body: {} });
    renderSslStatus(r);
    toast(t("msg.certRenewed"));
    loadAudit();
  } catch (err) { if (err.message !== "auth") toast(err.message, false); }
});

bind("#backup-btn", "click", async (e) => {
  // Two clicks used to run two /api/backup calls - two prompts, two
  // downloads. The button guards itself like the other slow actions.
  const btn = e.currentTarget;
  if (!guardBtn(btn)) return;
  const pw = prompt(t("prm.backupPw"));
  if (!pw) { btn.disabled = false; return; }
  // Two-step choice so Cancel always means abort: first confirm the
  // download itself, then pick encrypted vs plain (previously Cancel
  // silently downloaded a PLAINTEXT backup full of secrets).
  if (!confirm(t("cfm.backupDl"))) { btn.disabled = false; return; }
  const enc = confirm(t("prm.backupEnc"));
  try {
    const res = await fetch("/api/backup", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" },
      body: JSON.stringify({ password_confirm: pw, encrypt: enc })
    });
    if (res.status === 401) { location.href = "/login"; return; }
    if (!res.ok) { toast(t("msg.backupFail"), false); return; }
    const blob = await res.blob();
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = enc ? `zefira-backup-${stamp}.enc.json` : `zefira-backup-${stamp}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
    toast(enc ? t("msg.backupEncStarted") : t("msg.backupStarted"));
  } catch (_) {
    toast(t("msg.backupFailed"), false);
  } finally { btn.disabled = false; }
});

// After a restore the whole panel state is stale: users, stats, settings,
// Reality/CDN, Telegram, SSL, AI, tokens, inbounds, nodes, blocklist and the
// customized layout. Only users+stats were reloaded, so the operator kept
// editing the PRE-restore configuration and saving it back over the restore.
function reloadAfterRestore() {
  loadStats();
  loadUsers($("#search").value.trim());
  loadSrvSettings();
  loadAppearance();
  loadTelegram();
  loadSslStatus();
  loadAi();
  loadApiTokens();
  loadInbounds();
  loadSrvNodes();
  loadNodes();
  loadTunnelSettings();
  loadBlocklist();
  loadAudit();
}

const restoreFile = $("#restore-file");
restoreFile.addEventListener("change", () => {
  $("#restore-btn").disabled = !restoreFile.files.length;
});
function restoreNote(r) {
  // The server reports what it deliberately did NOT import (admin passwords,
  // API tokens, the public origin). Silently dropping that left operators
  // wondering where their reseller tokens went after a migration. The result
  // also stays on the page now: a toast is gone after four seconds, the
  // report of what a restore did to every user is not something to hide.
  const box = $("#restore-result");
  if (box) {
    const lines = [];
    if (r && typeof r.added_users === "number")
      lines.push(t("msg.restored", {added: r.added_users, skipped: r.skipped}));
    if (r && r.credentials_note) lines.push(r.credentials_note);
    if (r && r.tunnel_note) lines.push(r.tunnel_note);
    box.textContent = lines.join("\n");
    box.classList.toggle("hidden", !lines.length);
  }
  if (r && r.credentials_note) toast(r.credentials_note, false);
  if (r && r.tunnel_note) toast(r.tunnel_note);
}

bind("#restore-btn", "click", async () => {
  const file = restoreFile.files[0];
  if (!file) return;
  if (file.size > 64 * 1048576) { toast(t("msg.fileTooBig"), false); return; }
  let parsed;
  try {
    parsed = JSON.parse(await file.text());
  } catch (_) {
    toast(t("msg.invalidJson"), false);
    return;
  }
  if (!parsed || (parsed.zefira_backup !== true && parsed.encrypted !== true)) {
    toast(t("msg.notBackup"), false);
    return;
  }
  const isEnc = parsed.encrypted === true;
  if (!confirm(isEnc
    ? t("cfm.restoreEnc")
    : t("cfm.restorePlain", {n: parsed.users ? parsed.users.length : 0}))) return;
  const pw = prompt(t("prm.restorePw"));
  if (!pw) return;
  if (isEnc) {
    // Encrypted backups decrypt with the password that created them
    // (usually the same admin password — the server falls back to it).
    try {
      const r = await api("/api/restore-encrypted", {
        method: "POST",
        body: { password_confirm: pw, salt: parsed.salt, payload: parsed.payload, backup_password: pw }
      });
      toast(t("msg.restored", {added: r.added_users, skipped: r.skipped}));
      restoreNote(r);
      restoreFile.value = "";
      $("#restore-btn").disabled = true;
      reloadAfterRestore();
    } catch (err) {
      if (err.message !== "auth") toast(err.message, false);
    }
    return;
  }
  delete parsed.exported_at;
  parsed.zefira_backup = true;
  parsed.password_confirm = pw;
  try {
    const r = await api("/api/restore", { method: "POST", body: parsed });
    toast(t("msg.restored", {added: r.added_users, skipped: r.skipped}));
    restoreNote(r);
    restoreFile.value = "";
    $("#restore-btn").disabled = true;
    reloadAfterRestore();
  } catch (err) {
    if (err.message !== "auth") toast(err.message, false);
  }
});

async function loadAudit() {
  try {
    // A null/garbage body must not throw AFTER the list was cleared, or
    // Security Events stays permanently blank with the empty catch below
    // saying nothing. loadInbounds and renderApiTokens already guard this.
    const body = await api("/api/audit");
    const rows = Array.isArray(body) ? body : [];
    // The events filter is client-side on purpose: /api/audit serves the
    // newest 50 rows and nothing else, so filtering them in the browser
    // keeps one source of truth for what the panel logged.
    auditRows = rows;
    const ul = $("#audit-list");
    if (ul) {
      ul.textContent = "";
      renderAuditList(ul, rows);
    }
  } catch (_) {}
}

// The newest 50 rows, cached so the filter re-renders without a refetch.
let auditRows = [];

function renderAuditList(ul, allRows) {
  const filter = $("#audit-filter") ? $("#audit-filter").value : "all";
  const rows = allRows.filter((r) =>
    filter === "all" ? true : filter === "bad" ? !r.ok : !!r.ok);
  const count = $("#audit-count");
  if (count) count.textContent = t("audit.count", {n: rows.length});
  if (!rows.length) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = t(filter === "all" ? "audit.empty" : "audit.filterEmpty");
    ul.appendChild(li);
    return;
  }
  for (const r of rows) {
    const li = document.createElement("li");
    if (!r.ok) li.classList.add("bad");
    const main = document.createElement("span");
    main.textContent = eventName(r.event) + (r.detail ? ` \u2014 ${r.detail}` : "");
    const meta = document.createElement("small");
    // One corrupt timestamp must not blank the whole events list.
    const tsD = new Date(r.ts);
    const tsTxt = isNaN(tsD.getTime()) ? String(r.ts || "?") : dateTimeFmt.format(tsD);
    meta.textContent = `${tsTxt}${r.ip && r.ip !== "?" ? " \u00b7 " + r.ip : ""}`;
    li.appendChild(main);
    li.appendChild(meta);
    ul.appendChild(li);
  }
}
bind("#audit-refresh", "click", loadAudit);
bind("#audit-filter", "change", () => {
  const ul = $("#audit-list");
  if (!ul) return;
  ul.textContent = "";
  renderAuditList(ul, auditRows);
});

// ---- TASK 001-B: admin management UI (owner only) --------------------------
let ADMINS_CACHE = [];
async function loadAdmins() {
  const tbody = $("#admins-tbody");
  if (!tbody) return;
  try {
    ADMINS_CACHE = await api("/api/admins");
  } catch (err) {
    if (err && err.message !== "auth") toast(err.message, false);
    return;
  }
  tbody.textContent = "";
  $("#admins-empty").classList.toggle("hidden", ADMINS_CACHE.length > 0);
  for (const a of ADMINS_CACHE) {
    const tr = document.createElement("tr");
    const nameTd = document.createElement("td");
    const strong = document.createElement("strong");
    strong.textContent = a.username;
    nameTd.appendChild(strong);
    if (a.username === ME.username) {
      const you = document.createElement("span");
      you.className = "badge ok";
      you.textContent = t("admins.you");
      you.style.marginInlineStart = "6px";
      nameTd.appendChild(you);
    }
    const roleTd = document.createElement("td");
    const roleSel = document.createElement("select");
    for (const r of ["owner", "admin", "reseller", "support", "viewer"]) {
      const o = document.createElement("option");
      o.value = r; o.textContent = t("role." + r);
      if (r === a.role) o.selected = true;
      roleSel.appendChild(o);
    }
    roleSel.dataset.act = "role"; roleSel.dataset.id = a.id;
    roleSel.dataset.orig = a.role;
    roleTd.appendChild(roleSel);
    const limTd = document.createElement("td");
    limTd.dataset.act = "limits";
    limTd.dataset.id = a.id;
    limTd.dataset.mu = a.max_users == null ? "" : String(a.max_users);
    limTd.dataset.mv = a.max_total_volume_gb == null ? "" : String(a.max_total_volume_gb);
    const limTxt = document.createElement("small");
    limTxt.textContent = a.role === "reseller"
      ? ((a.max_users == null ? t("admins.unlimited") : String(a.max_users))
         + " / "
         + (a.max_total_volume_gb == null ? t("admins.unlimited") : (a.max_total_volume_gb + " GB")))
      : "\u2014";
    limTd.appendChild(limTxt);
    // Only an owner edits limits, and only a reseller row has meaningful ones.
    if (isOwner() && a.role === "reseller") {
      const limBtn = iconBtn(t("admins.editLimits"), ICONS.edit, "accent");
      limBtn.dataset.act = "adm-limits";
      limBtn.dataset.id = a.id;
      limBtn.dataset.name = a.username;
      limTd.appendChild(limBtn);
    }
    const stTd = document.createElement("td");
    const on = !!a.is_active;
    stTd.appendChild(badge(on ? t("admins.active") : t("admins.disabled"),
                          on ? "ok" : "off"));
    const loginTd = document.createElement("td");
    if (a.last_login_at) {
      const d = new Date(a.last_login_at);
      loginTd.textContent = isNaN(d.getTime()) ? "\u2014" : dateFmt.format(d);
    } else {
      loginTd.textContent = "\u2014";
    }
    const actTd = document.createElement("td");
    const toggleBtn = iconBtn(
      on ? t("admins.disable") : t("admins.enable"),
      on ? ICONS.toggleOff : ICONS.toggleOn,
      on ? "warn" : "good");
    toggleBtn.dataset.act = "adm-toggle"; toggleBtn.dataset.id = a.id;
    toggleBtn.dataset.on = on ? "1" : "0";
    toggleBtn.dataset.name = a.username;
    const pwBtn = iconBtn(t("admins.resetPwBtn"), ICONS.edit, "accent");
    pwBtn.dataset.act = "adm-pw"; pwBtn.dataset.id = a.id;
    pwBtn.dataset.name = a.username;
    actTd.append(toggleBtn, pwBtn);
    tr.append(nameTd, roleTd, limTd, stTd, loginTd, actTd);
    tbody.appendChild(tr);
  }
}

bind("#add-admin-btn", "click", () => {
  const f = $("#add-admin-form");
  if (f) f.reset();
  const lf = $("#reseller-limit-fields");
  if (lf) lf.classList.add("hidden");
  $("#admin-modal").classList.remove("hidden");
});
// TASK 001-C: the allocation fields only make sense for a reseller row.
bind("#admin-role-sel", "change", (e) => {
  const lf = $("#reseller-limit-fields");
  if (lf) lf.classList.toggle("hidden", e.target.value !== "reseller");
});
const closeAdminModal = () => $("#admin-modal").classList.add("hidden");
bind("#admin-modal-close", "click", closeAdminModal);
bind("#admin-modal", "click", (e) => { if (e.target === e.currentTarget) closeAdminModal(); });
bind("#admins-refresh", "click", loadAdmins);

guardSubmit($("#add-admin-form"));
bind("#add-admin-form", "submit", async (e) => {
  e.preventDefault();
  const f = e.target, btn = f.querySelector('button[type="submit"]');
  const body = {
    username: f.username.value.trim(),
    password: f.password.value,
    role: f.role.value,
  };
  if (f.role.value === "reseller") {
    const mu = numInput(f.max_users.value);
    const mv = numInput(f.max_total_volume_gb.value);
    if (mu !== null && (mu < 0 || !Number.isFinite(mu))) { toast(t("msg.badNumbers"), false); return; }
    if (mv !== null && (mv < 0 || !Number.isFinite(mv))) { toast(t("msg.badNumbers"), false); return; }
    body.max_users = mu;
    body.max_total_volume_gb = mv;
  }
  try {
    btn && btn.setAttribute("disabled", "disabled");
    await api("/api/admins", { method: "POST", body: JSON.stringify(body) });
    toast(t("toast.adminCreated", { name: body.username }));
    closeAdminModal();
    loadAdmins();
  } catch (err) {
    if (err && err.message !== "auth") toast(err.message, false);
  } finally {
    btn && btn.removeAttribute("disabled");
  }
});

let pwTargetId = 0;
bind("#admins-tbody", "click", async (e) => {
  const btn = e.target.closest("button[data-act]");
  if (!btn) return;
  const act = btn.dataset.act, id = btn.dataset.id, name = btn.dataset.name;
  if (act === "adm-pw") {
    pwTargetId = id;
    $("#admin-pw-uname").textContent = name;
    const f = $("#admin-pw-form");
    if (f) f.reset();
    $("#admin-pw-modal").classList.remove("hidden");
    return;
  }
  if (act === "adm-limits") {
    // Two prompts, pre-filled with the current limits. Empty = unlimited,
    // exactly what NULL means server-side.
    const curMu = btn.parentElement.dataset.mu;
    const curMv = btn.parentElement.dataset.mv;
    const muRaw = prompt(t("admins.promptMaxUsers"), curMu);
    if (muRaw === null) return;
    const mvRaw = prompt(t("admins.promptMaxVol"), curMv);
    if (mvRaw === null) return;
    const body = {};
    body.max_users = muRaw.trim() === "" ? null : Number(muRaw);
    body.max_total_volume_gb = mvRaw.trim() === "" ? null : Number(mvRaw);
    if (body.max_users !== null && (!Number.isFinite(body.max_users) || body.max_users < 0)) {
      toast(t("msg.badNumbers"), false); return;
    }
    if (body.max_total_volume_gb !== null
        && (!Number.isFinite(body.max_total_volume_gb) || body.max_total_volume_gb < 0)) {
      toast(t("msg.badNumbers"), false); return;
    }
    try {
      await api("/api/admins/" + id, { method: "PATCH", body: JSON.stringify(body) });
      toast(t("toast.adminLimitsSet"));
      loadAdmins();
    } catch (err) {
      if (err && err.message !== "auth") toast(err.message, false);
    }
    return;
  }
  if (act !== "adm-toggle") return;
  const turningOn = btn.dataset.on !== "1";
  const msg = turningOn ? t("cfm.adminEnable", { name }) : t("cfm.adminDisable", { name });
  if (!confirm(msg)) return;
  try {
    await api("/api/admins/" + id, {
      method: "PATCH", body: JSON.stringify({ is_active: turningOn }),
    });
    toast(turningOn ? t("toast.adminEnabled", { name }) : t("toast.adminDisabled", { name }));
    loadAdmins();
  } catch (err) {
    if (err && err.message !== "auth") toast(err.message, false);
  }
});
const closePwModal = () => $("#admin-pw-modal").classList.add("hidden");
bind("#admin-pw-close", "click", closePwModal);
bind("#admin-pw-modal", "click", (e) => { if (e.target === e.currentTarget) closePwModal(); });
guardSubmit($("#admin-pw-form"));
bind("#admin-pw-form", "submit", async (e) => {
  e.preventDefault();
  if (!pwTargetId) return;
  const f = e.target, btn = f.querySelector('button[type="submit"]');
  try {
    btn && btn.setAttribute("disabled", "disabled");
    await api("/api/admins/" + pwTargetId + "/set-password", {
      method: "POST", body: JSON.stringify({ new_password: f.new_password.value }),
    });
    toast(t("toast.adminPwSet"));
    closePwModal();
    loadAdmins();
  } catch (err) {
    if (err && err.message !== "auth") toast(err.message, false);
  } finally {
    btn && btn.removeAttribute("disabled");
  }
});
// Role change fires on change, with a confirm for the sensitive directions.
bind("#admins-tbody", "change", async (e) => {
  const sel = e.target.closest("select[data-act='role']");
  if (!sel) return;
  const id = sel.dataset.id, orig = sel.dataset.orig, next = sel.value;
  if (next === orig) return;
  const msg = next === "owner" ? t("cfm.adminPromote") : t("cfm.adminRole", { role: t("role." + next) });
  if (!confirm(msg)) { sel.value = orig; return; }
  try {
    await api("/api/admins/" + id, { method: "PATCH", body: JSON.stringify({ role: next }) });
    sel.dataset.orig = next;
    toast(t("toast.adminRoleSet"));
    loadAdmins();
  } catch (err) {
    sel.value = orig;
    if (err && err.message !== "auth") toast(err.message, false);
  }
});

// ---- TASK 001-D: user groups ----------------------------------------------
let GROUPS = [];
async function loadGroups() {
  const tbody = $("#groups-tbody");
  if (!tbody) return;
  try {
    GROUPS = await api("/api/groups");
  } catch (err) {
    if (err && err.message !== "auth") toast(err.message, false);
    return;
  }
  // The toolbar filter and both modal selects share this list.
  const filter = $("#group-filter");
  if (filter) {
    const keep = filter.value;
    filter.textContent = "";
    const all = document.createElement("option");
    all.value = ""; all.textContent = t("users.filterAllGroups");
    filter.appendChild(all);
    const none = document.createElement("option");
    none.value = "0"; none.textContent = t("users.filterNoGroup");
    filter.appendChild(none);
    for (const g of GROUPS) {
      const o = document.createElement("option");
      o.value = String(g.id);
      o.textContent = `${g.name} (${g.total_users})`;
      filter.appendChild(o);
    }
    if (keep && [...filter.options].some((o) => o.value === keep)) filter.value = keep;
  }
  for (const selId of ["#user-group-sel", "#edit-group-sel"]) {
    const sel = $(selId);
    if (!sel) continue;
    const keep = sel.value;
    sel.textContent = "";
    const none = document.createElement("option");
    none.value = ""; none.textContent = t("modal.groupNone");
    sel.appendChild(none);
    for (const g of GROUPS) {
      const o = document.createElement("option");
      o.value = String(g.id);
      o.textContent = g.name;
      sel.appendChild(o);
    }
    if (keep && [...sel.options].some((o) => o.value === keep)) sel.value = keep;
  }
  tbody.textContent = "";
  $("#groups-empty").classList.toggle("hidden", GROUPS.length > 0);
  for (const g of GROUPS) {
    const tr = document.createElement("tr");
    const nameTd = document.createElement("td");
    const strong = document.createElement("strong");
    strong.textContent = g.name;
    nameTd.appendChild(strong);
    if (g.note) {
      const small = document.createElement("small");
      small.textContent = " · " + g.note;
      nameTd.appendChild(small);
    }
    const defTd = document.createElement("td");
    const bits = [];
    if (g.default_protocols.length) bits.push(g.default_protocols.join(","));
    if (g.default_volume_gb != null) bits.push(g.default_volume_gb + " GB");
    if (g.default_days != null) bits.push(g.default_days + "d");
    if (g.default_device_limit != null) bits.push("dev " + g.default_device_limit);
    if (g.allowed_protocols.length) {
      const allowed = document.createElement("small");
      allowed.className = "muted";
      allowed.textContent = bits.length ? " · " : "";
      allowed.textContent += t("groups.allowedPre") + " " + g.allowed_protocols.join(",");
      defTd.append(bits.length ? document.createTextNode(bits.join(" · ")) : document.createTextNode(""));
      defTd.appendChild(allowed);
    } else {
      defTd.textContent = bits.join(" · ") || "\u2014";
    }
    const usersTd = document.createElement("td");
    usersTd.textContent = `${g.total_users} (${t("groups.activePre")}${g.active_users}` +
      (g.expired_users ? ` / ${t("groups.expiredPre")}${g.expired_users}` : "") + ")";
    const actTd = document.createElement("td");
    if (isAdmin()) {
      const editBtn = iconBtn(t("icon.editUser"), ICONS.edit, "accent");
      editBtn.dataset.act = "grp-edit"; editBtn.dataset.id = g.id;
      const delBtn = iconBtn(t("icon.delete"), ICONS.trash, "bad");
      delBtn.dataset.act = "grp-del"; delBtn.dataset.id = g.id;
      delBtn.dataset.name = g.name;
      actTd.append(editBtn, delBtn);
    }
    tr.append(nameTd, defTd, usersTd, actTd);
    tbody.appendChild(tr);
  }
}

function _fill_group_proto_grid(gridId, name, selected) {
  const box = $(gridId);
  if (!box) return;
  box.textContent = "";
  for (const p of Object.keys(PROTO_LABEL)) {
    const lab = document.createElement("label");
    lab.className = "proto-check";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.name = name;
    cb.value = p;
    if ((selected || []).includes(p)) cb.checked = true;
    lab.appendChild(cb);
    const sp = document.createElement("span");
    sp.textContent = PROTO_LABEL[p];
    lab.appendChild(sp);
    box.appendChild(lab);
  }
}

function openGroupModal(g) {
  const f = $("#add-group-form");
  if (!f) return;
  f.reset();
  const editing = !!g;
  $("#group-edit-id").textContent = editing ? g.name : "";
  $("#group-edit-id").dataset.id = editing ? g.id : "";
  _fill_group_proto_grid("#group-def-protos", "def_proto", editing ? g.default_protocols : []);
  _fill_group_proto_grid("#group-allow-protos", "allow_proto", editing ? g.allowed_protocols : []);
  f.volume.value = editing && g.default_volume_gb != null ? g.default_volume_gb : "";
  f.days.value = editing && g.default_days != null ? g.default_days : "";
  f.device_limit.value = editing && g.default_device_limit != null ? g.default_device_limit : "";
  $("#group-quota-period").value = editing ? (g.quota_period || "") : "";
  $("#group-quota-volume").value = editing && g.quota_period_volume_gb != null ? g.quota_period_volume_gb : "";
  $("#group-modal").classList.remove("hidden");
}

bind("#add-group-btn", "click", () => openGroupModal(null));
bind("#groups-refresh", "click", loadGroups);
bind("#group-modal-close", "click", () => $("#group-modal").classList.add("hidden"));
bind("#group-modal", "click", (e) => { if (e.target === e.currentTarget) $("#group-modal").classList.add("hidden"); });
guardSubmit($("#add-group-form"));
bind("#add-group-form", "submit", async (e) => {
  e.preventDefault();
  const f = e.target, btn = f.querySelector('button[type="submit"]');
  const editingId = $("#group-edit-id").dataset.id;
  const def = Array.from(f.querySelectorAll('input[name="def_proto"]:checked')).map((c) => c.value);
  const allow = Array.from(f.querySelectorAll('input[name="allow_proto"]:checked')).map((c) => c.value);
  const body = {
    name: f.name.value.trim(),
    note: f.note.value.trim(),
    default_protocols: def,
    allowed_protocols: allow,
    default_volume_gb: numInput(f.volume.value),
    default_days: numInput(f.days.value),
    default_device_limit: numInput(f.device_limit.value),
  };
  // TASK 001-F: group default periodic quota. Custom is per-user only
  // (it needs days); the select therefore offers daily/weekly/monthly.
  const gqp = $("#group-quota-period").value;
  if (gqp) {
    const gqv = numInput($("#group-quota-volume").value);
    if (!Number.isFinite(gqv) || gqv <= 0) { toast(t("quota.needVolume"), false); return; }
    body.quota_period = gqp;
    body.quota_period_volume_gb = gqv;
  } else {
    body.quota_period = "";
    body.quota_period_volume_gb = null;
  }
  try {
    btn && btn.setAttribute("disabled", "disabled");
    if (editingId) {
      await api("/api/groups/" + editingId, { method: "PATCH", body: JSON.stringify(body) });
    } else {
      await api("/api/groups", { method: "POST", body: JSON.stringify(body) });
    }
    toast(t("toast.groupSaved", { name: body.name }));
    $("#group-modal").classList.add("hidden");
    loadGroups();
  } catch (err) {
    if (err && err.message !== "auth") toast(err.message, false);
  } finally {
    btn && btn.removeAttribute("disabled");
  }
});
bind("#groups-tbody", "click", async (e) => {
  const btn = e.target.closest("button[data-act]");
  if (!btn) return;
  const g = GROUPS.find((x) => String(x.id) === String(btn.dataset.id));
  if (btn.dataset.act === "grp-edit" && g) { openGroupModal(g); return; }
  if (btn.dataset.act !== "grp-del") return;
  if (!confirm(t("cfm.groupDelete", { name: btn.dataset.name }))) return;
  try {
    await api("/api/groups/" + btn.dataset.id, { method: "DELETE" });
    toast(t("toast.groupDeleted"));
    loadGroups();
    loadUsers($("#search") ? $("#search").value.trim() : "");
  } catch (err) {
    if (err && err.message !== "auth") toast(err.message, false);
  }
});
// The toolbar filter re-queries with group_id ("" = all, "0" = ungrouped).
bind("#group-filter", "change", () => {
  loadUsers($("#search") ? $("#search").value.trim() : "");
});

(async function init() {
  try {
    refreshI18nFormats();
    mountLangSwitcher("#lang-mount");
    const me = await api("/api/me");
    ME = me;
    $("#admin-name").textContent = me.username;
    applyRoleVisibility(me.role);
  } catch (err) {
    // A failed /api/me used to abort the whole init silently: an empty
    // dashboard, "…" as the admin name and no clue why. api() already routes
    // a 401 to the login page, so anything here is a real failure.
    if (err && err.message !== "auth") toast(err.message, false);
    return;
  }
  loadAppearance();
  loadStats();
  loadSystem();
  loadUsers($("#search") ? $("#search").value.trim() : "");
  // A read-only role (viewer) has no templates.read: skipping the load keeps
  // the console free of a 403 the user cannot do anything about.
  if (canReadTemplates()) loadTemplates();
  // TASK 001-D: group list feeds the filter and both modal selects.
  if (canReadTemplates() || isReseller()) loadGroups();
})();
