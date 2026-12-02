// Private Caller backend: callback bridge with caller ID withheld.
//
// Flow:
//   App  -> POST /api/call {to, callback}
//   Server dials leg A to `callback` (the user's own phone).
//   Telnyx -> POST /webhooks/telnyx  call.answered (leg A)
//   Server dials leg B to `to` with privacy:"id", linked + bridged to leg A on answer.
//   Either side hangs up -> server hangs up the other.
import http from "node:http";
import { parsePhoneNumberFromString, getCountries, getCountryCallingCode } from "libphonenumber-js/max";
import crypto from "node:crypto";
import dns from "node:dns";
import net from "node:net";
import { WebSocketServer } from "ws";
import bcrypt from "bcryptjs";
import fs from "node:fs";

export const VERSION = "2.0.1";

// Many hosts (shared/VPS) advertise IPv6 but can't actually route it. Node then waits for the
// IPv6 connect to time out before trying IPv4, which can add 10s+ to every Telnyx API call.
// Prefer IPv4 and race both families so a broken IPv6 path can't stall dialing.
dns.setDefaultResultOrder("ipv4first");
net.setDefaultAutoSelectFamily?.(true);

// Load secrets from a .env file in this folder if present (Hostinger / plain `node server.js`).
// Running with `node --env-file=.env server.js` already set them, so a missing file is fine.
try { process.loadEnvFile?.(); } catch { /* no .env file: use real environment variables */ }

const env = process.env;
const API = env.TELNYX_API_BASE || "https://api.telnyx.com/v2"; // override only for tests
const E164 = /^\+[1-9]\d{6,14}$/;
const PORT = Number(env.PORT || 8080);
const allowed = new Set((env.ALLOWED_CALLBACKS || "").split(",").map((s) => s.trim()).filter(Boolean));

// Only APP_TOKEN is required. The SIM-phone link (our own signalling + peer-to-peer audio) needs
// nothing else. Telnyx is optional: without its 3 settings, the Telnyx call routes just reply 503.
if (!env.APP_TOKEN) { console.error("Missing env APP_TOKEN"); process.exit(1); }
export const TELNYX_ON = ["TELNYX_API_KEY", "TELNYX_CONNECTION_ID", "TELNYX_NUMBER"].every((k) => !!env[k]);
if (!TELNYX_ON) console.warn("Telnyx not configured: SIM-phone link only (Telnyx call routes disabled).");
if (env.APP_TOKEN === "change-me" || env.APP_TOKEN.length < 24) {
  console.error("APP_TOKEN is too weak. Use: openssl rand -hex 32"); process.exit(1);
}
if (TELNYX_ON && allowed.size === 0) {
  console.error("ALLOWED_CALLBACKS is empty. Add your own phone number(s) in E.164, e.g. +15551234567"); process.exit(1);
}
if (TELNYX_ON && !env.TELNYX_PUBLIC_KEY) console.warn("WARNING: TELNYX_PUBLIC_KEY not set, webhooks are NOT verified.");

const peers = new Map(); // call_control_id -> other leg's call_control_id
const started = new Map(); // call_control_id -> ms when that leg was dialed (for timing logs)
const secs = (t) => (t ? ((Date.now() - t) / 1000).toFixed(1) + "s" : "?");

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64");
const unb64 = (s) => { try { return JSON.parse(Buffer.from(s || "", "base64").toString()); } catch { return null; } };

async function telnyx(path, body, method = "POST") {
  const t0 = Date.now();
  const r = await fetch(API + path, {
    method,
    headers: { Authorization: `Bearer ${env.TELNYX_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const json = await r.json().catch(() => ({}));
  if (Date.now() - t0 > 2000) console.warn(`slow Telnyx API ${path}: ${secs(t0)}`);
  if (!r.ok) throw new Error(json?.errors?.[0]?.detail || `Telnyx HTTP ${r.status}`);
  return json.data;
}

async function telnyxGet(path) {
  const r = await fetch(API + path, { headers: { Authorization: `Bearer ${env.TELNYX_API_KEY}` } });
  const json = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(json?.errors?.[0]?.detail || `Telnyx HTTP ${r.status}`);
  return json;
}

// Caller IDs the user may present: "private" or a number this Telnyx account OWNS.
// Anything else is refused, so the app can never spoof someone else's number.
let callerIdCache = { at: 0, list: [] };
export async function ownedCallerIds(force = false) {
  if (!force && Date.now() - callerIdCache.at < 5 * 60_000) return callerIdCache.list;
  const json = await telnyxGet("/phone_numbers?page[size]=250&filter[status]=active");
  const owned = (json.data || []).map((n) => n.phone_number);
  // Numbers the user proved they own via a Telnyx SMS/call code (Verified Numbers).
  const ver = await telnyxGet("/verified_numbers?page[size]=100").catch(() => ({ data: [] }));
  const verified = (ver.data || []).filter((n) => n.verified_at).map((n) => n.phone_number);
  const list = [...new Set([...owned, ...verified])].filter((n) => E164.test(n || ""));
  callerIdCache = { at: Date.now(), list, verified: new Set(verified) };
  return list;
}

const hangup = (id) => telnyx(`/calls/${id}/actions/hangup`, {}).catch(() => {});
const earlyA = new Map(); // app call left unanswered while the destination rings -> req id
// End a call that may still be unanswered (reject) or answered (hangup).
const endCall = (id) => earlyA.has(id)
  ? telnyx(`/calls/${id}/actions/reject`, { cause: "USER_BUSY" }).catch(() => hangup(id))
  : hangup(id);

export function verifyTelnyx(rawBody, sigB64, ts, publicKeyB64, now = Date.now()) {
  if (!sigB64 || !ts) return false;
  if (!/^\d+$/.test(String(ts)) || !Number.isFinite(Number(ts)) || Math.abs(now / 1000 - Number(ts)) > 300) return false; // replay window 5 min
  const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(publicKeyB64, "base64")]);
  const key = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
  return crypto.verify(null, Buffer.from(`${ts}|${rawBody}`), key, Buffer.from(sigB64, "base64"));
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

// Tiny per-IP rate limit: 10 call requests / minute.
// Behind Render's proxy every request comes from the proxy's address, so use the client
// address it forwards in X-Forwarded-For. Only trusted on Render or with TRUST_PROXY=1, since
// anyone can send that header straight to a server with no proxy in front.
const behindProxy = Boolean(env.RENDER || env.TRUST_PROXY === "1");
function clientIp(req) {
  const fwd = behindProxy && String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  return fwd || req.socket.remoteAddress;
}

const hits = new Map();
// Forget addresses with no requests in the last minute so the map can't grow forever.
setInterval(() => {
  const now = Date.now();
  for (const [ip, list] of hits) if (!list.some((t) => now - t < 60_000)) hits.delete(ip);
}, 60_000).unref();
function limited(ip) {
  const now = Date.now();
  const list = (hits.get(ip) || []).filter((t) => now - t < 60_000);
  list.push(now); hits.set(ip, list);
  return list.length > 10;
}

async function startCall({ to, callback, caller_id = "private", record = false }) {
  const req = crypto.randomUUID();
  if (!E164.test(to || "")) throw Object.assign(new Error("`to` must be E.164, e.g. +14155550123"), { status: 400 });
  if (!E164.test(callback || "")) throw Object.assign(new Error("`callback` must be E.164"), { status: 400 });
  if (allowed.size && !allowed.has(callback)) throw Object.assign(new Error("This callback number is not allowed"), { status: 403 });
  if (caller_id !== "private" && !(await ownedCallerIds()).includes(caller_id)) {
    throw Object.assign(new Error("Caller ID must be Private or a number you own on Telnyx"), { status: 403 });
  }
  const leg = await telnyx("/calls", {
    connection_id: env.TELNYX_CONNECTION_ID,
    to: callback,
    from: env.TELNYX_NUMBER,
    timeout_secs: 30,
    client_state: b64({ role: "a", dest: to, cid: caller_id, rec: !!record, req }),
  });
  started.set(leg.call_control_id, Date.now());
  console.log(`call started: ringing caller first, then ${to.slice(0, 4)}… as ${caller_id === "private" ? "Private Number" : caller_id}`);
  setStatus(req, "calling_you", "", { kind: "callback", dest: to, cb: callback });
  return { id: leg.call_control_id, req };
}

// ---- In-app calling (Telnyx WebRTC) ----
// The Android app logs in to Telnyx with a short-lived token the server creates, so it can ring
// inside the app. One credential connection + one telephony credential are created on first use
// and found again by name after a restart.
const APP_CRED_NAME = "private-caller-app";
let balanceCache = null; // { at, body }

// Status of each outgoing call, so the app can start its timer only when the other person answers.
const callStatus = new Map(); // req id -> { state: dialing|answered|ended|failed, cause, at }
const REQ_RE = /^[A-Za-z0-9-]{8,64}$/;
function setStatus(req, state, cause = "", extra = {}) {
  if (!req || !REQ_RE.test(req)) return;
  const cur = callStatus.get(req) || {};
  if (cur.state === "ended" || cur.state === "failed") { callStatus.set(req, { ...cur, ...extra }); return; } // final
  callStatus.set(req, { ...cur, ...extra, state, cause: cause || cur.cause || "", at: Date.now() });
}
function patchStatus(req, extra) {
  const cur = callStatus.get(req);
  if (cur) callStatus.set(req, { ...cur, ...extra });
}

/** Approximate cost: Telnyx bills each leg per started minute from answer. */
async function finishCost(req) {
  const st = callStatus.get(req);
  if (!st || st.cost != null || !st.end) return;
  const mins = (from, to) => (from && to && to > from ? Math.ceil((to - from) / 60000) : 0);
  const dest = st.kind === "gateway" ? { rate: 0 } : await lcrOrRate(st.dest);
  const bMin = mins(st.bAns, st.bEnd || st.end);
  let total = bMin * ((dest?.rate || 0) + CALL_CONTROL_FEE);
  const aMin = mins(st.aAns, st.end);
  if (st.kind === "callback") {
    const cb = await rateFor(st.cb).catch(() => null);
    total += aMin * ((cb?.rate || 0) + CALL_CONTROL_FEE);
  } else {
    total += aMin * (appLegCost() + CALL_CONTROL_FEE);
  }
  patchStatus(req, {
    cost: Math.round(total * 10000) / 10000,
    duration_sec: st.bAns ? Math.round(((st.bEnd || st.end) - st.bAns) / 1000) : 0,
  });
}
setInterval(() => {
  const old = Date.now() - 3600_000;
  for (const [k, v] of callStatus) if (v.at < old) callStatus.delete(k);
}, 600_000).unref();

// ---- Optional least-cost route (DIDWW / Zadarma SIP trunk), env only ----
const LCR = {
  uri: (env.LCR_SIP_URI || "").trim(), user: (env.LCR_SIP_USER || "").trim(), pass: (env.LCR_SIP_PASS || "").trim(),
  prefixes: (env.LCR_PREFIXES || "").split(",").map((x) => x.trim()).filter(Boolean),
  rate: env.LCR_RATE_PER_MIN ? Number(env.LCR_RATE_PER_MIN) : null,
};
export function lcrRoute(dest) {
  if (!LCR.uri || !E164.test(dest || "") || !LCR.prefixes.some((pre) => dest.startsWith(pre))) return null;
  const host = LCR.uri.replace(/^sip:/, "");
  return { to: `sip:${dest.slice(1)}@${host}`, auth: LCR.user ? { sip_auth_username: LCR.user, sip_auth_password: LCR.pass } : null };
}
async function lcrOrRate(number) {
  const base = await rateFor(number).catch(() => null);
  if (lcrRoute(number) && LCR.rate != null) return { ...(base || {}), rate: LCR.rate, route: "lcr" };
  return base;
}

// ---- Realtime (/ws): gateway phones and app presence ----
const onlinePeers = new Map();    // E.164 -> ws
const onlineGateways = new Map(); // id -> { ws, id, name, sims }
const sockets = new Set();
// Phones are grouped by account: a phone only sees and calls through phones signed in to the same account.
// Old apps without a login share the "_legacy" group.
function gatewayList(acct = "_legacy") {
  return [...onlineGateways.values()].filter((g) => g.ws.readyState === 1 && (g.acct || "_legacy") === acct)
    .map(({ id, name, sims, ws, root, battery, charging, signal }) => ({ id, name, sims, root: !!root, busy: gwBusy(ws),
      battery: Number.isFinite(battery) ? battery : null, charging: !!charging, signal: Number.isFinite(signal) && signal >= 0 ? signal : null }));
}
function broadcastGateways() {
  const cache = new Map();
  for (const ws of sockets) {
    if (ws.readyState !== 1) continue;
    const a = ws.acct || "_legacy";
    if (!cache.has(a)) cache.set(a, JSON.stringify({ type: "gw_list", gateways: gatewayList(a) }));
    ws.send(cache.get(a));
  }
}

// ---- Accounts (username + password, bcrypt) ----
// Store: JSON file (ACCOUNTS_FILE, default ./data/accounts.json) + optional env seed ACCOUNTS="user:bcrypthash,...".
// Render's free plan has no persistent disk, so the file is lost on redeploy/restart. The apps keep the user's
// credentials (encrypted) and silently re-create a missing account with the same password, and
// GET /api/auth/export (APP_TOKEN) prints an ACCOUNTS value to paste into Render's env for permanence.
const ACCOUNTS_FILE = env.ACCOUNTS_FILE || new URL("./data/accounts.json", import.meta.url).pathname;
const accounts = new Map(); // username -> bcrypt hash
for (const pair of String(env.ACCOUNTS || "").split(",").map((x) => x.trim()).filter(Boolean)) {
  const i = pair.indexOf(":"); if (i > 0) accounts.set(pair.slice(0, i).toLowerCase(), pair.slice(i + 1));
}
try { for (const [u, h] of Object.entries(JSON.parse(fs.readFileSync(ACCOUNTS_FILE, "utf8")))) accounts.set(u, h); } catch {}
function saveAccounts() {
  try { fs.mkdirSync(new URL(".", "file://" + ACCOUNTS_FILE).pathname, { recursive: true });
    fs.writeFileSync(ACCOUNTS_FILE, JSON.stringify(Object.fromEntries(accounts))); } catch (e) { console.error("accounts save:", e.message); }
}
const USER_RE = /^[a-z0-9._-]{3,32}$/;
const sessKey = crypto.createHash("sha256").update("pc-session|" + (env.SESSION_SECRET || env.APP_TOKEN || "")).digest();
// Per-device sessions: each phone gets its own token (user + device id). A device can be removed from
// "My phones" (revoked): its token stops working and it can't sign in again until re-allowed.
const REVOKED_FILE = env.REVOKED_FILE || ACCOUNTS_FILE.replace(/\.json$/, "") + "-revoked.json";
const revoked = new Map(); // user -> Set(deviceId)
try { for (const [u, l] of Object.entries(JSON.parse(fs.readFileSync(REVOKED_FILE, "utf8")))) revoked.set(u, new Set(l)); } catch {}
function saveRevoked() {
  try { fs.writeFileSync(REVOKED_FILE, JSON.stringify(Object.fromEntries([...revoked].map(([u, set]) => [u, [...set]])))); } catch (e) { console.error("revoked save:", e.message); }
}
const DEV_RE = /^[A-Za-z0-9_-]{1,64}$/;
export function isRevoked(user, dev) { return !!dev && revoked.get(user)?.has(dev) === true; }
export function makeSession(user, dev = "") {
  const h = accounts.get(user) || "";
  const d = DEV_RE.test(dev) ? dev : "";
  const body = `${Buffer.from(user).toString("base64url")}.${Date.now().toString(36)}` + (d ? `.${d}` : "");
  const sig = crypto.createHmac("sha256", sessKey).update(body + "|" + h.slice(-16)).digest("base64url");
  return `${body}.${sig}`;
}
export function sessionInfo(tok) {
  const parts = String(tok || "").split(".");
  if (parts.length !== 3 && parts.length !== 4) return null;
  let user; try { user = Buffer.from(parts[0], "base64url").toString(); } catch { return null; }
  const h = accounts.get(user); if (!h) return null;
  const dev = parts.length === 4 ? parts[2] : "";
  const body = parts.slice(0, -1).join(".");
  const want = crypto.createHmac("sha256", sessKey).update(`${body}|${h.slice(-16)}`).digest("base64url");
  if (!safeEqual(parts[parts.length - 1], want) || isRevoked(user, dev)) return null;
  return { user, dev };
}
export function checkSession(tok) { return sessionInfo(tok)?.user || null; }
const userFails = new Map(); // username -> { n, at } : lock an account for 15 min after 10 wrong passwords
function userLocked(user) { const f = userFails.get(user); return f && Date.now() - f.at < 15 * 60_000 && f.n >= 10; }
function userFail(user) {
  const f = userFails.get(user) || { n: 0, at: Date.now() };
  if (Date.now() - f.at > 15 * 60_000) { f.n = 0; f.at = Date.now(); }
  f.n++; userFails.set(user, f);
}
// SMS relay: bodies are only passed through. Incoming SMS are kept in memory for up to 15 min
// (max 50 per account) so a phone that was briefly offline still gets them; nothing is written to disk.
const smsQueue = new Map(); // acct -> [{ at, msg }]
function queueSms(acct, msg) {
  const q = (smsQueue.get(acct) || []).filter((x) => Date.now() - x.at < 15 * 60_000);
  q.push({ at: Date.now(), msg }); while (q.length > 50) q.shift();
  smsQueue.set(acct, q);
}
const authTries = new Map(); // ip -> { n, at } : slow down password guessing
function tooMany(ip) {
  const t = authTries.get(ip) || { n: 0, at: Date.now() };
  if (Date.now() - t.at > 10 * 60_000) { t.n = 0; t.at = Date.now(); }
  t.n++; authTries.set(ip, t); return t.n > 30;
}

// ---- Call rates (Telnyx public price list, refreshed daily) ----
const CALL_CONTROL_FEE = 0.002; // Telnyx Voice API fee per minute, per call leg
// approx. per minute for the app's leg: tiny over a SIP address, more when it phones our number.
const appLegCost = () => (sipDial ? 0.001 : 0.004);
let rateCache = { at: 0, rows: [] };
async function rateRows() {
  if (rateCache.rows.length && Date.now() - rateCache.at < 24 * 3600_000) return rateCache.rows;
  const rows = [];
  for (let page = 1; page <= 20; page++) {
    const r = await fetch(`${API}/pricing/products/elastic-sip-outbound?page[size]=250&page[number]=${page}`);
    const j = await r.json();
    rows.push(...(j.data || []));
    if (page >= (j.meta?.total_pages || 1)) break;
  }
  if (rows.length) rateCache = { at: Date.now(), rows };
  return rateCache.rows;
}

/** Per-minute price to call `number` (USD), picked from the country's mobile or landline rates. */
export async function rateFor(number) {
  const parsed = parsePhoneNumberFromString(number || "");
  if (!parsed?.country) return null;
  const type = parsed.getType() || "";
  const mobile = type === "MOBILE" || type === "FIXED_LINE_OR_MOBILE";
  const all = await rateRows();
  const pick = (iso) => all.filter((x) => x.iso === iso &&
    !x.origination_prefixes && !/Local|Special|Premium|Shared|Toll|Personal|Satellite/i.test(x.description));
  let rows = pick(parsed.country);
  if (!rows.length) {
    // e.g. Guernsey (+44) has no own price list: use the main country sharing that calling code.
    const code = parsed.countryCallingCode;
    for (const c of getCountries()) if (getCountryCallingCode(c) === code && (rows = pick(c)).length) break;
  }
  if (!rows.length) return null;
  const normal = rows.filter((x) => !/High Cost|Alaska|Hawaii|Zone [2-9]/i.test(x.description));
  const base = normal.length ? normal : rows;
  const want = base.filter((x) => (mobile ? /Mobile/i : /Fixed/i).test(x.description));
  const pool = want.length ? want : base;
  // The most common rate in the group (e.g. Pakistan mobile networks are mostly 0.0633);
  // if every rate differs, use the country's main entry, else the middle value.
  const counts = new Map();
  for (const x of pool) counts.set(Number(x.rate), (counts.get(Number(x.rate)) || 0) + 1);
  const top = Math.max(...counts.values());
  let rate;
  if (top > 1) rate = Math.max(...[...counts].filter(([, c]) => c === top).map(([r]) => r));
  else {
    const main = pool.find((x) => /Zone 1|Proper/i.test(x.description) || x.description.endsWith(`- ${x.country}`));
    const sorted = pool.map((x) => Number(x.rate)).sort((m, n) => m - n);
    rate = main ? Number(main.rate) : sorted[Math.floor(sorted.length / 2)];
  }
  return { country: rows[0].country, iso: parsed.country, kind: mobile ? "mobile" : "landline", rate };
}
let appCred = null; // { id, sip_username }

async function telnyxText(path, body) {
  const r = await fetch(API + path, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.TELNYX_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`Telnyx HTTP ${r.status}: ${text.slice(0, 200)}`);
  return text;
}

let gwCred = null; // separate login for the SIM-gateway phone, so incoming calls never ring it
const GW_CRED_NAME = "private-caller-gateway";
export async function ensureGatewayCredential() {
  if (gwCred) return gwCred;
  gwCred = await ensureAppCredential(GW_CRED_NAME);
  return gwCred;
}

export async function ensureAppCredential(credName = APP_CRED_NAME) {
  if (credName === APP_CRED_NAME && appCred) return appCred;
  const found = await telnyxGet(`/telephony_credentials?filter[name]=${credName}&page[size]=1`);
  let cred = found?.data?.[0];
  if (!cred) {
    const conns = await telnyxGet(`/credential_connections?filter[connection_name][contains]=${APP_CRED_NAME}&page[size]=1`);
    let conn = conns?.data?.[0];
    if (!conn) {
      conn = await telnyx("/credential_connections", {
        connection_name: APP_CRED_NAME,
        user_name: "pcapp" + crypto.randomBytes(6).toString("hex"),
        password: crypto.randomBytes(18).toString("base64url"),
        sip_uri_calling_preference: "internal", // lets this account's calls reach the app by SIP address
      });
      console.log("created Telnyx credential connection for the app");
    }
    cred = await telnyx("/telephony_credentials", { connection_id: conn.id, name: credName });
    console.log(`created Telnyx credential ${credName}`);
  }
  const made = { id: cred.id, sip_username: cred.sip_username };
  if (credName !== APP_CRED_NAME) return made;
  appCred = made;
  // Let the app place calls: use the same outbound voice profile as the Call Control app.
  try {
    const cc = (await telnyxGet(`/call_control_applications/${env.TELNYX_CONNECTION_ID}`)).data;
    const profile = cc?.outbound?.outbound_voice_profile_id;
    // Telephony credentials name their connection as resource_id "connection:<id>".
    const connId = cred.connection_id || String(cred.resource_id || "").replace(/^connection:/, "");
    if (!profile) console.warn("Call Control app has no outbound voice profile; internet calls from the app may fail");
    else if (!connId) console.warn("could not find the app's connection id");
    else {
      const conn = (await telnyxGet(`/credential_connections/${connId}`)).data;
      if (conn?.outbound?.outbound_voice_profile_id !== profile) {
        await telnyx(`/credential_connections/${connId}`, { outbound: { outbound_voice_profile_id: profile } }, "PATCH");
        console.log("app connection can now place calls");
      } else console.log("app connection is ready to place calls");
    }
  } catch (e) { console.warn("could not set the app's outbound profile:", e.message); }
  return appCred;
}

// Cheaper internet calls: the app reaches the Call Control app at a SIP address (internet only)
// instead of phoning our own Telnyx number, which would add a phone-network leg and number charges.
let sipDial = null; // "sip:pc@<sub>.sip.telnyx.com" once set up
async function ensureSipDial() {
  if (sipDial || env.DIRECT_SIP === "0") return sipDial;
  const app = (await telnyxGet(`/call_control_applications/${env.TELNYX_CONNECTION_ID}`)).data;
  let sub = app?.inbound?.sip_subdomain;
  if (!sub || app?.inbound?.sip_subdomain_receive_settings !== "only_my_connections") {
    sub = sub || "pc" + crypto.createHash("sha256").update(`${env.TELNYX_CONNECTION_ID}|${env.APP_TOKEN}`).digest("hex").slice(0, 14);
    // only_my_connections: strangers can't call this address, only our own app connection.
    await telnyx(`/call_control_applications/${env.TELNYX_CONNECTION_ID}`,
      { inbound: { ...(app?.inbound || {}), sip_subdomain: sub, sip_subdomain_receive_settings: "only_my_connections" } }, "PATCH");
    console.log("internet calls now reach the server by SIP address (no phone-number leg)");
  }
  sipDial = `sip:pc@${sub}.sip.telnyx.com`;
  return sipDial;
}

async function appLoginToken(role = "app") {
  const cred = role === "gateway" ? await ensureGatewayCredential() : await ensureAppCredential();
  const token = (await telnyxText(`/telephony_credentials/${cred.id}/token`)).trim().replace(/^"|"$/g, "");
  // dial_number: where the app sends internet calls (see X-Dial handling). Falls back to our number.
  const dial = await ensureSipDial().catch((e) => { console.warn("SIP address setup failed, using the phone number:", e.message); return null; });
  return { token, sip_username: cred.sip_username, dial_number: dial || env.TELNYX_NUMBER };
}

function forwardToPhone(id, fwd) {
  return telnyx(`/calls/${id}/actions/transfer`, { to: fwd, timeout_secs: 30, client_state: b64({ role: "in-fwd" }) })
    .catch((e) => {
      // Some routes refuse the caller's number as caller ID: retry showing your Telnyx number.
      console.error("forward failed, retrying with Telnyx number:", e.message);
      return telnyx(`/calls/${id}/actions/transfer`, { to: fwd, from: env.TELNYX_NUMBER, timeout_secs: 30, client_state: b64({ role: "in-fwd" }) });
    })
    .catch((e) => { console.error("forward failed:", e.message); return hangup(id); });
}

// While the destination is being dialed, the caller would otherwise hear silence and hang up.
// So: say "Connecting your call", then loop a ringing tone until the other side answers.
// If it fails, tell the caller why before hanging up.
const waiting = new Set(); // A legs answered, destination not answered yet
const ending = new Set();  // A legs hearing the "could not connect" message, hang up when it ends
const publicBase = () => (env.PUBLIC_URL || env.RENDER_EXTERNAL_URL || env.KEEP_AWAKE_URL || "").replace(/\/+$/, "");
const aState = b64({ role: "a" });
const say = (id, text) => telnyx(`/calls/${id}/actions/speak`, { payload: text, voice: "female", language: "en-US", client_state: aState });
const stopAudio = (id) => telnyx(`/calls/${id}/actions/playback_stop`, {}).catch(() => {});
function ringback(id) {
  const base = publicBase();
  if (!base) return Promise.resolve();
  return telnyx(`/calls/${id}/actions/playback_start`, { audio_url: `${base}/ringback.wav`, loop: "infinity", client_state: aState });
}
function failText(cause) {
  if (cause === "user_busy") return "The number you called is busy, or did not accept the call.";
  if (cause === "timeout" || cause === "no_answer") return "There was no answer.";
  return "Sorry, the call could not be connected.";
}

// Ringing tone, generated once: 400 Hz, 1 s on / 2 s off (the Pakistan pattern), 8 kHz 16-bit mono WAV.
const RINGBACK = (() => {
  const rate = 8000, n = rate * 3, data = Buffer.alloc(n * 2);
  for (let i = 0; i < rate; i++) data.writeInt16LE(Math.round(Math.sin((2 * Math.PI * 400 * i) / rate) * 9000), i * 2);
  const h = Buffer.alloc(44);
  h.write("RIFF", 0); h.writeUInt32LE(36 + data.length, 4); h.write("WAVE", 8); h.write("fmt ", 12);
  h.writeUInt32LE(16, 16); h.writeUInt16LE(1, 20); h.writeUInt16LE(1, 22); h.writeUInt32LE(rate, 24);
  h.writeUInt32LE(rate * 2, 28); h.writeUInt16LE(2, 32); h.writeUInt16LE(16, 34); h.write("data", 36); h.writeUInt32LE(data.length, 40);
  return Buffer.concat([h, data]);
})();

async function onEvent(evt) {
  const type = evt?.data?.event_type;
  const p = evt?.data?.payload || {};
  const state = unb64(p.client_state);
  const id = p.call_control_id;
  // How late did Telnyx deliver this webhook? A big number here means the delay is the webhook, not the phone network.
  const lag = evt?.data?.occurred_at ? ((Date.now() - Date.parse(evt.data.occurred_at)) / 1000).toFixed(1) : "?";
  if (type) console.log(`[${state?.role || "?"}] ${type} (${secs(started.get(id))} after dial, webhook lag ${lag}s)` +
    (type === "call.hangup" ? ` cause=${p.hangup_cause} sip=${p.sip_hangup_cause || "-"} source=${p.hangup_source || "-"}` : ""));

  // Incoming call to the Telnyx number: answer it, ring the Private Caller app first, and if the
  // app doesn't pick up (offline, no answer) forward it to your own phone with the caller's number.
  if (type === "call.initiated" && p.direction === "incoming") {
    // Internet call placed from the Private Caller app: it calls our own number with these headers.
    const hdr = Object.fromEntries((p.custom_headers || []).map((h) => [String(h.name).toLowerCase(), String(h.value)]));
    if (hdr["x-dial"]) {
      const dest = hdr["x-dial"], cid = hdr["x-cid"] || "private";
      const expect = crypto.createHmac("sha256", env.APP_TOKEN).update(`${dest}|${cid}`).digest("hex");
      const fromApp = appCred && String(p.from || "").includes(appCred.sip_username);
      if (!E164.test(dest) || !safeEqual(hdr["x-auth"] || "", expect) || (appCred && !fromApp)) {
        console.warn("rejected app call: bad signature or sender");
        return hangup(id);
      }
      const gwLink = hdr["x-gw"] === "1";
      if (gwLink && cid !== "gw-private" && cid !== "gw-sim") return hangup(id);
      if (!gwLink && cid !== "private" && !(await ownedCallerIds()).includes(cid)) return hangup(id); // owned numbers only (listed automatically, no verification step)
      console.log(`internet call from app: dialing ${dest.slice(0, 4)}… as ${cid === "private" ? "Private Number" : cid}`);
      started.set(id, Date.now());
      const appReq = REQ_RE.test(hdr["x-req"] || "") ? hdr["x-req"] : "";
      const gw = gwLink ? { priv: cid === "gw-private", sim: Number.parseInt(hdr["x-gw-sim"] || "-1", 10) || -1 } : null;
      setStatus(appReq, "dialing", "", { kind: gw ? "gateway" : "internet", dest, aId: id });
      if (!gw && env.EARLY_ANSWER !== "1") {
        // No charge for unanswered calls: leave the app's call unanswered, ring the destination first,
        // and answer + bridge only when they pick up (see role "b" with early).
        const isPrivate = cid === "private";
        const lcr = lcrRoute(dest);
        try {
          const b = await telnyx("/calls", {
            connection_id: env.TELNYX_CONNECTION_ID,
            to: lcr ? lcr.to : dest,
            ...(lcr?.auth || {}),
            from: isPrivate ? env.TELNYX_NUMBER : cid,
            privacy: isPrivate ? "id" : "none",
            timeout_secs: 45,
            client_state: b64({ role: "b", req: appReq, rec: hdr["x-rec"] === "1", a: id, early: true }),
          });
          started.set(b.call_control_id, Date.now());
          peers.set(id, b.call_control_id);
          peers.set(b.call_control_id, id);
          earlyA.set(id, appReq);
          console.log("dialing destination before answering the app (unanswered calls cost nothing)");
        } catch (e) {
          console.error("Dial B failed:", e.message);
          setStatus(appReq, "failed", "dial_failed", { end: Date.now() });
          earlyA.set(id, appReq);
          await endCall(id);
        }
        return;
      }
      await telnyx(`/calls/${id}/actions/answer`, { client_state: b64({ role: "a", dest, cid, app: true, req: appReq, rec: hdr["x-rec"] === "1", gw }) })
        .catch((e) => { console.error("answer failed:", e.message); return hangup(id); });
      return;
    }
    const forwardTo = env.FORWARD_TO || [...allowed][0];
    if (!forwardTo || forwardTo === p.from) return hangup(id);
    console.log(`incoming call from ${String(p.from || "unknown").slice(0, 4)}…`);
    await telnyx(`/calls/${id}/actions/answer`, { client_state: b64({ role: "in", fwd: forwardTo, from: p.from || "" }) })
      .catch((e) => { console.error("answer failed:", e.message); return hangup(id); });
    return;
  }
  if (type === "call.answered" && state?.role === "in" && !peers.has(id)) {
    peers.set(id, null);
    try {
      if (env.RING_APP === "0") throw new Error("app ringing turned off");
      const cred = await ensureAppCredential();
      const caller = String(state.from || "Unknown").slice(0, 40);
      const leg = await telnyx("/calls", {
        connection_id: env.TELNYX_CONNECTION_ID,
        to: `sip:${cred.sip_username}@sip.telnyx.com`,
        from: env.TELNYX_NUMBER,
        from_display_name: caller,
        custom_headers: [{ name: "X-Caller", value: caller }],
        link_to: id,
        bridge_on_answer: true,
        timeout_secs: 25,
        client_state: b64({ role: "inapp", fwd: state.fwd }),
      });
      started.set(leg.call_control_id, Date.now());
      peers.set(id, leg.call_control_id);
      peers.set(leg.call_control_id, id);
      waiting.add(id);
      console.log("ringing the app");
      await ringback(id).catch(() => {});
    } catch (e) {
      console.error("can't ring the app, forwarding to phone:", e.message);
      peers.delete(id);
      await forwardToPhone(id, state.fwd);
    }
    return;
  }

  if (type === "call.answered" && state?.role === "a" && state.gw && !peers.has(id)) {
    peers.set(id, null);
    try {
      const cred = await ensureGatewayCredential();
      const b = await telnyx("/calls", {
        connection_id: env.TELNYX_CONNECTION_ID,
        to: `sip:${cred.sip_username}@sip.telnyx.com`,
        from: env.TELNYX_NUMBER,
        custom_headers: [
          { name: "X-Gw-Dial", value: state.dest },
          { name: "X-Gw-Private", value: state.gw.priv ? "1" : "0" },
          { name: "X-Gw-Sim", value: String(state.gw.sim ?? -1) },
          { name: "X-Gw-Req", value: state.req || "" },
        ],
        link_to: id,
        bridge_on_answer: true,
        timeout_secs: 30,
        client_state: b64({ role: "b", req: state.req || "", rec: !!state.rec, a: id, gw: true }),
      });
      started.set(b.call_control_id, Date.now());
      peers.set(id, b.call_control_id);
      peers.set(b.call_control_id, id);
      console.log("gateway link: ringing the gateway phone");
      setStatus(state.req, "dialing", "", { aId: id, aAns: Date.now() });
      waiting.add(id);
      await ringback(id).catch(() => {});
    } catch (e) {
      console.error("gateway link failed:", e.message);
      peers.delete(id);
      await hangup(id);
    }
    return;
  }

  if (type === "call.answered" && state?.role === "a" && !peers.has(id)) {
    peers.set(id, null); // reserve so retries don't dial twice
    try {
      const isPrivate = !state.cid || state.cid === "private";
      // Re-check ownership at dial time (the list is cached, numbers can be released).
      if (!isPrivate && !(await ownedCallerIds()).includes(state.cid)) throw new Error("caller ID no longer owned");
      const lcr = lcrRoute(state.dest);
      const b = await telnyx("/calls", {
        connection_id: env.TELNYX_CONNECTION_ID,
        to: lcr ? lcr.to : state.dest,
        ...(lcr?.auth || {}),
        from: isPrivate ? env.TELNYX_NUMBER : state.cid, // must be a valid owned number even when hidden
        privacy: isPrivate ? "id" : "none",              // "id" = withhold caller ID from the called party
        link_to: id,
        bridge_on_answer: true,
        timeout_secs: 45,
        client_state: b64({ role: "b", req: state.req || "", rec: !!state.rec, a: id }),
      });
      started.set(b.call_control_id, Date.now());
      peers.set(id, b.call_control_id);
      peers.set(b.call_control_id, id);
      console.log("caller answered; dialing destination");
      setStatus(state.req, "dialing", "", { aId: id, aAns: Date.now() });
      waiting.add(id);
      await say(id, "Connecting your call. Please wait.").catch((e) => {
        console.error("speak failed:", e.message);
        return ringback(id).catch((e2) => console.error("ringback failed:", e2.message));
      });
    } catch (e) {
      console.error("Dial B failed:", e.message);
      peers.delete(id);
      await hangup(id);
    }
  } else if (type === "call.speak.ended") {
    if (ending.delete(id)) await hangup(id);
    else if (waiting.has(id)) await ringback(id).catch((e) => console.error("ringback failed:", e.message));
  } else if (type === "call.answered" && state?.role === "b" && state.early) {
    // Destination picked up: now answer the app's call; the bridge follows on its call.answered.
    const a = peers.get(id);
    setStatus(state.req, "answered", "", { bAns: Date.now() });
    if (!a) return hangup(id);
    await telnyx(`/calls/${a}/actions/answer`, { client_state: b64({ role: "a", early: true, b: id, req: state.req, rec: !!state.rec }) })
      .catch((e) => { console.error("answer app failed:", e.message); return Promise.all([hangup(a), hangup(id)]); });
  } else if (type === "call.answered" && state?.role === "a" && state.early) {
    earlyA.delete(id);
    patchStatus(state.req, { aAns: Date.now() });
    await telnyx(`/calls/${id}/actions/bridge`, { call_control_id: state.b })
      .then(() => console.log("bridged app and destination"))
      .catch((e) => { console.error("bridge failed:", e.message); return Promise.all([hangup(id), hangup(state.b)]); });
    if (state.rec) {
      await telnyx(`/calls/${id}/actions/record_start`, { format: "mp3", channels: "dual", play_beep: false })
        .then(() => { patchStatus(state.req, { recording: true }); console.log("recording started"); })
        .catch((e) => console.error("record_start failed:", e.message));
    }
  } else if (type === "call.answered" && (state?.role === "b" || state?.role === "inapp")) {
    const a = peers.get(id);
    if (a && waiting.delete(a)) await stopAudio(a); // bridged now: stop the ringing tone
    if (state.role === "b") {
      setStatus(state.req, "answered", "", { bAns: Date.now() });
      if (state.rec && a) {
        // Silent: no beep, no announcement. Both sides, one per channel; Telnyx keeps the file.
        await telnyx(`/calls/${a}/actions/record_start`, { format: "mp3", channels: "dual", play_beep: false })
          .then(() => { patchStatus(state.req, { recording: true }); console.log("recording started"); })
          .catch((e) => console.error("record_start failed:", e.message));
      }
    }
  } else if (type === "call.hangup") {
    if (earlyA.has(id)) {
      // App hung up (or was rejected) before the destination answered: nothing was billed on this leg.
      const r = earlyA.get(id);
      earlyA.delete(id);
      setStatus(r, "ended", p.hangup_cause || "", { end: Date.now() });
      finishCost(r).catch(() => {});
    }
    if (state?.role === "b") {
      const cur = callStatus.get(state.req);
      setStatus(state.req, cur?.state === "answered" ? "ended" : "failed", p.hangup_cause || "", { bEnd: Date.now() });
    } else if (state?.role === "a") {
      setStatus(state.req, "ended", p.hangup_cause || "", { end: Date.now() });
      finishCost(state.req).catch(() => {});
    }
    const other = peers.get(id);
    peers.delete(id);
    started.delete(id);
    waiting.delete(id);
    ending.delete(id);
    if (other) {
      peers.delete(other);
      if (state?.role === "inapp" && waiting.delete(other)) {
        await stopAudio(other);
        if (p.hangup_cause === "call_rejected" || p.hangup_cause === "user_busy") {
          console.log("declined in the app");
          ending.add(other);
          await say(other, "The person you called is not available.").catch(() => { ending.delete(other); return hangup(other); });
          setTimeout(() => { if (ending.delete(other)) hangup(other); }, 12_000).unref();
        } else {
          console.log(`app didn't answer (${p.hangup_cause}), forwarding to phone`);
          await forwardToPhone(other, state.fwd);
        }
      } else if (state?.role === "b" && waiting.delete(other)) {
        // Destination never answered: tell the caller why, then hang up (with a fallback timer).
        ending.add(other);
        await stopAudio(other);
        await say(other, failText(p.hangup_cause)).catch(() => { ending.delete(other); return hangup(other); });
        setTimeout(() => { if (ending.delete(other)) hangup(other); }, 12_000).unref();
      } else {
        await endCall(other);
      }
    }
  }
}

function send(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}

export const server = http.createServer(async (req, res) => {
  let raw = "";
  for await (const chunk of req) { raw += chunk; if (raw.length > 64_000) return send(res, 413, { error: "Too large" }); }

  try {
    const path = new URL(req.url, "http://x").pathname;
    const authed = () => safeEqual(req.headers.authorization || "", `Bearer ${env.APP_TOKEN}`);
    if (req.method === "GET" && path === "/health") return send(res, 200, { ok: true, version: VERSION, telnyx: TELNYX_ON, gateways_online: [...onlineGateways.values()].filter((g) => g.ws.readyState === 1).length, accounts: accounts.size });
    if (req.method === "GET" && req.url === "/ringback.wav") {
      res.writeHead(200, { "Content-Type": "audio/wav", "Content-Length": RINGBACK.length, "Cache-Control": "public, max-age=86400" });
      return res.end(RINGBACK);
    }

    // Accounts: register / login / change password (all also need the APP_TOKEN).
    if (req.method === "POST" && path.startsWith("/api/auth/")) {
      if (!authed()) return send(res, 401, { error: "Unauthorized" });
      const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0];
      if (tooMany(ip)) return send(res, 429, { error: "Too many attempts. Wait 10 minutes." });
      const b = JSON.parse(raw || "{}");
      const user = String(b.username || "").trim().toLowerCase();
      const pass = String(b.password || "");
      const dev = DEV_RE.test(String(b.device || "")) ? String(b.device) : "";
      if (path === "/api/auth/register" || path === "/api/auth/login") {
        if (userLocked(user)) return send(res, 429, { error: "Too many wrong passwords for this account. Wait 15 minutes." });
        if (isRevoked(user, dev)) return send(res, 403, { error: "This phone was removed from your account. Re-allow it from My phones on another phone.", code: "revoked" });
        if (!USER_RE.test(user)) return send(res, 400, { error: "Username: 3-32 letters, numbers, . _ -" });
        if (pass.length < 6 || pass.length > 128) return send(res, 400, { error: "Password must be at least 6 characters." });
        const h = accounts.get(user);
        if (path === "/api/auth/register") {
          if (h && !bcrypt.compareSync(pass, h)) { userFail(user); return send(res, 409, { error: "That username is taken." }); }
          if (!h) { accounts.set(user, bcrypt.hashSync(pass, 10)); saveAccounts(); console.log(`account created: ${user}`); }
          return send(res, 200, { username: user, session: makeSession(user, dev) });
        }
        if (!h) return send(res, 404, { error: "No account with that username. Create one first.", code: "no_account" });
        if (!bcrypt.compareSync(pass, h)) { userFail(user); return send(res, 401, { error: "Wrong password." }); }
        userFails.delete(user);
        return send(res, 200, { username: user, session: makeSession(user, dev) });
      }
      if (path === "/api/auth/revoke" || path === "/api/auth/allow") {
        const si = sessionInfo(req.headers["x-session"]);
        if (!si) return send(res, 401, { error: "Signed out. Sign in again." });
        const target = String(b.device || "");
        if (!DEV_RE.test(target)) return send(res, 400, { error: "Bad device" });
        if (path === "/api/auth/revoke") {
          if (target === si.dev) return send(res, 400, { error: "Use Log out to remove this phone." });
          const set = revoked.get(si.user) || new Set(); set.add(target); revoked.set(si.user, set); saveRevoked();
          for (const w of sockets) if (w.acct === si.user && w.dev === target) w.close(4003, "removed");
          const g = onlineGateways.get(target); if (g && g.acct === si.user) onlineGateways.delete(target);
          broadcastGateways();
        } else {
          revoked.get(si.user)?.delete(target); saveRevoked();
        }
        return send(res, 200, { ok: true, revoked: [...(revoked.get(si.user) || [])] });
      }
      if (path === "/api/auth/password") {
        const me = checkSession(req.headers["x-session"]);
        if (!me) return send(res, 401, { error: "Signed out. Sign in again." });
        const newPass = String(b.new_password || "");
        if (!bcrypt.compareSync(pass, accounts.get(me))) return send(res, 401, { error: "Current password is wrong." });
        if (newPass.length < 6 || newPass.length > 128) return send(res, 400, { error: "New password must be at least 6 characters." });
        accounts.set(me, bcrypt.hashSync(newPass, 10)); saveAccounts();
        // Other phones' sessions become invalid; they must sign in with the new password.
        for (const w of sockets) if (w.acct === me) w.close(4001, "password changed");
        return send(res, 200, { username: me, session: makeSession(me, sessionInfo(req.headers["x-session"])?.dev || dev) });
      }
      return send(res, 404, { error: "Not found" });
    }
    if (req.method === "GET" && path === "/api/auth/export") {
      if (!authed()) return send(res, 401, { error: "Unauthorized" });
      return send(res, 200, { ACCOUNTS: [...accounts].map(([u, h]) => `${u}:${h}`).join(","), count: accounts.size });
    }

    // ICE servers for the direct phone-to-phone audio link (STUN + optional TURN from env).
    if (req.method === "GET" && path === "/api/rtc-config") {
      if (!authed()) return send(res, 401, { error: "Unauthorized" });
      return send(res, 200, { iceServers: iceServers() });
    }
    const noTelnyx = ["/api/gateways", "/api/gateway/call", "/api/peers/check", "/api/auth/export"];
    if (!TELNYX_ON && (path.startsWith("/api/") || path.startsWith("/webhooks/")) && !noTelnyx.includes(path)) {
      return send(res, 503, { error: "Telnyx is not configured on this server. Use Call via my SIM phone." });
    }

    // Account balance for the app header (cached 60s so opening the app repeatedly stays cheap).
    if (req.method === "GET" && req.url === "/api/balance") {
      if (!safeEqual(req.headers.authorization || "", `Bearer ${env.APP_TOKEN}`)) return send(res, 401, { error: "Unauthorized" });
      if (!balanceCache || Date.now() - balanceCache.at > 60_000) {
        const b = (await telnyxGet("/balance")).data || {};
        balanceCache = { at: Date.now(), body: {
          balance: Number(b.balance ?? 0), currency: b.currency || "USD",
          available_credit: b.available_credit != null ? Number(b.available_credit) : null,
        } };
      }
      return send(res, 200, balanceCache.body);
    }

    // Price estimate before calling: destination leg + the callback leg to your own phone.
    if (req.method === "GET" && req.url.startsWith("/api/rate?")) {
      if (!safeEqual(req.headers.authorization || "", `Bearer ${env.APP_TOKEN}`)) return send(res, 401, { error: "Unauthorized" });
      const q = new URL(req.url, "http://x").searchParams;
      const dest = await lcrOrRate(q.get("to"));
      if (!dest) return send(res, 404, { error: "No rate found for this number" });
      const cb = await rateFor(q.get("callback") || [...allowed][0]);
      const r4 = (n) => Math.round(n * 10000) / 10000;
      return send(res, 200, {
        currency: "USD", destination: dest, callback: cb,
        country: dest.country || "International", kind: dest.kind || "PSTN", route: dest.route || "telnyx",
        // Callback: your phone is called first (a 2nd paid phone call).
        per_minute: r4(dest.rate + (cb?.rate || 0) + 2 * CALL_CONTROL_FEE),
        // Internet: the app calls over data, only the destination is a phone call.
        per_minute_internet: r4(dest.rate + appLegCost() + 2 * CALL_CONTROL_FEE),
      });
    }

    if (req.method === "GET" && req.url.startsWith("/api/call-status?")) {
      if (!safeEqual(req.headers.authorization || "", `Bearer ${env.APP_TOKEN}`)) return send(res, 401, { error: "Unauthorized" });
      const id = new URL(req.url, "http://x").searchParams.get("req") || "";
      const st = callStatus.get(id);
      if (!st) return send(res, 200, { state: "unknown" });
      return send(res, 200, { req: id, route: st.kind || "telnyx", state: st.state, cause: st.cause, cost: st.cost ?? null, duration_sec: st.duration_sec ?? null,
        recording: !!st.recording, answered_at: st.bAns || null });
    }

    // Call recordings (stored by Telnyx). Download links are fresh on each request.
    if (req.method === "GET" && req.url === "/api/recordings") {
      if (!safeEqual(req.headers.authorization || "", `Bearer ${env.APP_TOKEN}`)) return send(res, 401, { error: "Unauthorized" });
      const j = await telnyxGet("/recordings?page[size]=100");
      const list = (Array.isArray(j.data) ? j.data : []).map((r) => ({
        id: r.id,
        started_at: r.recording_started_at || r.created_at,
        duration_ms: r.duration_millis || 0,
        url: r.download_urls?.mp3 || r.download_urls?.wav || "",
        // field names used by the 1.8 app
        created_at: r.recording_started_at || r.created_at,
        duration_millis: r.duration_millis || 0,
        download_url: r.download_urls?.mp3 || r.download_urls?.wav || "",
        channels: r.channels || "dual",
        status: r.status || "completed",
      })).filter((r) => r.url).sort((x, y) => String(y.started_at).localeCompare(String(x.started_at)));
      return send(res, 200, { recordings: list });
    }
    // Record button during a call: { req, on: true|false }. Always silent (no beep).
    if (req.method === "POST" && req.url === "/api/record") {
      if (!safeEqual(req.headers.authorization || "", `Bearer ${env.APP_TOKEN}`)) return send(res, 401, { error: "Unauthorized" });
      const body = JSON.parse(raw || "{}");
      if (typeof body.on !== "boolean") return send(res, 400, { error: "`on` must be true or false" });
      const st = callStatus.get(String(body.req || ""));
      if (!st?.aId || st.state !== "answered") return send(res, 409, { error: "The call isn't connected yet" });
      if (body.on) await telnyx(`/calls/${st.aId}/actions/record_start`, { format: "mp3", channels: "dual", play_beep: false });
      else await telnyx(`/calls/${st.aId}/actions/record_stop`, {});
      patchStatus(body.req, { recording: !!body.on });
      return send(res, 200, { ok: true, recording: !!body.on });
    }
    if (req.method === "DELETE" && req.url.startsWith("/api/recordings/")) {
      if (!safeEqual(req.headers.authorization || "", `Bearer ${env.APP_TOKEN}`)) return send(res, 401, { error: "Unauthorized" });
      const rid = decodeURIComponent(req.url.slice("/api/recordings/".length));
      if (!/^[A-Za-z0-9-]{8,64}$/.test(rid)) return send(res, 400, { error: "Bad id" });
      await telnyx(`/recordings/${rid}`, undefined, "DELETE");
      return send(res, 200, { ok: true });
    }

    if (req.method === "GET" && path === "/api/voip-token") {
      if (!authed()) return send(res, 401, { error: "Unauthorized" });
      const role = new URL(req.url, "http://x").searchParams.get("role") === "gateway" ? "gateway" : "app";
      return send(res, 200, await appLoginToken(role));
    }

    // Free app-to-app presence (is this number's app online right now?)
    if (req.method === "GET" && path === "/api/peers/check") {
      if (!authed()) return send(res, 401, { error: "Unauthorized" });
      const to = new URL(req.url, "http://x").searchParams.get("to") || "";
      return send(res, 200, { online: onlinePeers.get(to)?.readyState === 1 });
    }

    // SIM-gateway phones that are online now
    if (req.method === "GET" && path === "/api/gateways") {
      if (!authed()) return send(res, 401, { error: "Unauthorized" });
      return send(res, 200, { gateways: gatewayList(checkSession(req.headers["x-session"]) || "_legacy") });
    }
    // Command-only gateway call (no audio link): the gateway phone dials and you talk on it.
    if (req.method === "POST" && path === "/api/gateway/call") {
      if (!authed()) return send(res, 401, { error: "Unauthorized" });
      const body = JSON.parse(raw || "{}");
      const gw = onlineGateways.get(String(body.gateway_id || ""));
      if (!E164.test(body.to || "")) return send(res, 400, { error: "`to` must be E.164" });
      if (!gw || gw.ws.readyState !== 1) return send(res, 404, { error: "Selected gateway phone is offline." });
      const reqId = crypto.randomUUID();
      gw.ws.send(JSON.stringify({ type: "gw_dial", reqId, to: body.to, privateNumber: body.private_number === true,
        simSubId: Number.isInteger(body.sim_sub_id) ? body.sim_sub_id : -1 }));
      return send(res, 200, { ok: true, req: reqId, gateway: gw.name,
        notice: "Call sent to the gateway phone. Talk on the gateway handset or its speaker." });
    }

    if (req.method === "GET" && req.url === "/api/caller-ids") {
      if (!safeEqual(req.headers.authorization || "", `Bearer ${env.APP_TOKEN}`)) return send(res, 401, { error: "Unauthorized" });
      const owned = await ownedCallerIds(true);
      return send(res, 200, {
        caller_ids: [{ id: "private", label: "Private Number (hidden)" },
          ...owned.map((n) => ({ id: n, verified: true,
            label: callerIdCache.verified?.has(n) ? `${n} (verified)` : `${n} (your Telnyx number)` }))],
      });
    }

    // Prove ownership of your own number: Telnyx sends a code to it by SMS or call.
    if (req.method === "POST" && (req.url === "/api/caller-ids/verify" || req.url === "/api/caller-ids/confirm")) {
      if (!safeEqual(req.headers.authorization || "", `Bearer ${env.APP_TOKEN}`)) return send(res, 401, { error: "Unauthorized" });
      if (limited(clientIp(req))) return send(res, 429, { error: "Too many requests" });
      const body = JSON.parse(raw || "{}");
      body.phone_number = body.phone_number || body.number; // 1.8 app sends `number`
      if (!E164.test(body.phone_number || "")) return send(res, 400, { error: "Number must be E.164, e.g. +923001234567" });
      if (req.url.endsWith("/verify")) {
        const method = body.method === "call" ? "call" : "sms";
        await telnyx("/verified_numbers", { phone_number: body.phone_number, verification_method: method });
        console.log(`verification code sent by ${method} to ${body.phone_number.slice(0, 4)}…`);
        return send(res, 200, { ok: true, message: `Code sent by ${method}.` });
      }
      if (!/^\d{3,10}$/.test(String(body.code || ""))) return send(res, 400, { error: "Enter the code you received" });
      await telnyx(`/verified_numbers/${encodeURIComponent(body.phone_number)}/actions/verify`, { verification_code: String(body.code) });
      callerIdCache.at = 0; // refresh list
      console.log(`number verified: ${body.phone_number.slice(0, 4)}…`);
      return send(res, 200, { ok: true, id: body.phone_number, label: `${body.phone_number} (verified)` });
    }

    if (req.method === "POST" && req.url === "/api/call") {
      const auth = req.headers.authorization || "";
      if (!safeEqual(auth, `Bearer ${env.APP_TOKEN}`)) return send(res, 401, { error: "Unauthorized" });
      if (limited(clientIp(req))) return send(res, 429, { error: "Too many requests" });
      const { id, req: callReq } = await startCall(JSON.parse(raw || "{}"));
      return send(res, 200, { ok: true, call_control_id: id, req: callReq });
    }

    if (req.method === "POST" && req.url === "/webhooks/telnyx") {
      if (env.TELNYX_PUBLIC_KEY &&
          !verifyTelnyx(raw, req.headers["telnyx-signature-ed25519"], req.headers["telnyx-timestamp"], env.TELNYX_PUBLIC_KEY)) {
        return send(res, 401, { error: "Bad signature" });
      }
      send(res, 200, { ok: true }); // ack fast, then act
      return onEvent(JSON.parse(raw)).catch((e) => console.error("event error:", e.message));
    }

    send(res, 404, { error: "Not found" });
  } catch (e) {
    const telnyxMsg = !e.status && e.message && !/^(Unexpected|Cannot|TypeError)/.test(e.message) ? e.message.split(". ")[0] : null;
    send(res, e.status || (telnyxMsg ? 502 : 500), { error: e.status ? e.message : telnyxMsg || "Server error" });
    if (!e.status) console.error(e);
  }
});

// Realtime socket: app presence + SIM-gateway registration/commands. Auth = same Bearer token.
const wss = new WebSocketServer({ noServer: true, maxPayload: 64_000 });
server.on("upgrade", (req, socket, head) => {
  const u = new URL(req.url, "http://x");
  const token = u.searchParams.get("token") || String(req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (u.pathname !== "/ws" || !safeEqual(token, env.APP_TOKEN)) {
    socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n"); return socket.destroy();
  }
  const sess = u.searchParams.get("session") || req.headers["x-session"];
  let acct = "_legacy", dev = "";
  if (sess) {
    const si = sessionInfo(sess);
    if (!si) { socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n"); return socket.destroy(); }
    acct = si.user; dev = si.dev;
  }
  wss.handleUpgrade(req, socket, head, (ws) => { ws.acct = acct; ws.dev = dev; wss.emit("connection", ws); });
});
// ---- Direct SIM-phone link (no Telnyx): server only relays signalling; audio is peer-to-peer WebRTC ----
const links = new Map(); // callId -> { app: ws, gw: ws, gwId, at }
function gwBusy(ws) { for (const l of links.values()) if (l.gw === ws) return true; return false; }
export function iceServers() {
  const list = [{ urls: ["stun:stun.l.google.com:19302", "stun:stun1.l.google.com:19302", "stun:stun.cloudflare.com:3478"] }];
  const turn = String(env.TURN_URLS || "").split(",").map((x) => x.trim()).filter(Boolean);
  if (turn.length) list.push({ urls: turn, username: env.TURN_USERNAME || "", credential: env.TURN_CREDENTIAL || "" });
  return list;
}
function sendJson(ws, obj) { if (ws && ws.readyState === 1) ws.send(JSON.stringify(obj)); }
function endLink(callId, reason, fromWs) {
  const l = links.get(callId); if (!l) return;
  links.delete(callId);
  setImmediate(broadcastGateways);
  for (const w of [l.app, l.gw]) if (w && w !== fromWs) sendJson(w, { type: "link_hangup", callId, reason });
  // Incoming SIM call nobody answered yet: stop it ringing on every phone of the account.
  if (l.incoming && !l.app) for (const w of sockets) if (w !== fromWs && w !== l.gw && sameAcct(w, l.acct)) sendJson(w, { type: "link_hangup", callId, reason });
}
const sameAcct = (w, acct) => w.readyState === 1 && (w.acct || "_legacy") === (acct || "_legacy");
setInterval(() => { // forget links that never got going (or were left behind) after 4h
  for (const [id, l] of links) if (Date.now() - l.at > 4 * 3600_000) endLink(id, "expired");
  broadcastGateways();
}, 60_000).unref();

wss.on("connection", (ws) => {
  let peerNum = null, gwId = null;
  ws.isAlive = true;
  ws.on("pong", () => { ws.isAlive = true; });
  sockets.add(ws);
  sendJson(ws, { type: "hello", version: VERSION, iceServers: iceServers() });
  ws.send(JSON.stringify({ type: "gw_list", gateways: gatewayList(ws.acct) }));
  for (const x of smsQueue.get(ws.acct || "_legacy") || []) if (Date.now() - x.at < 15 * 60_000) ws.send(JSON.stringify({ ...x.msg, queued: true }));
  // Keep-alive: ping every 20s; a socket that missed a pong is dead (phone lost Wi-Fi) -> drop it.
  const ping = setInterval(() => {
    if (ws.readyState !== 1) return;
    if (!ws.isAlive) return ws.terminate();
    ws.isAlive = false; ws.ping();
  }, 20_000);
  ws.on("message", (raw) => {
    let m; try { m = JSON.parse(String(raw)); } catch { return; }
    if (m.type === "ping") return sendJson(ws, { type: "pong", t: m.t });
    if (m.type === "peer_register" && E164.test(m.number || "")) {
      peerNum = m.number; onlinePeers.set(peerNum, ws);
      ws.send(JSON.stringify({ type: "peer_registered", number: peerNum }));
    } else if (m.type === "gw_register" && m.id) {
      gwId = String(m.id).slice(0, 64);
      onlineGateways.set(gwId, { ws, id: gwId, acct: ws.acct, name: String(m.name || "Gateway phone").slice(0, 64),
        sims: Array.isArray(m.sims) ? m.sims.slice(0, 4) : [], root: m.root === true,
        battery: Number(m.battery), charging: m.charging === true, signal: Number(m.signal) });
      // A SIM phone that reconnected mid-call takes its live links back.
      for (const l of links.values()) if (l.gwId === gwId && l.gw !== ws) { l.gw = ws; }
      ws.send(JSON.stringify({ type: "gw_registered", id: gwId }));
      broadcastGateways();
    } else if (m.type === "sms_send") {
      // Ask one of my phones to send an SMS from its SIM.
      const acct = ws.acct || "_legacy";
      const msgId = String(m.msgId || "").slice(0, 64);
      const g = onlineGateways.get(String(m.gatewayId || ""));
      if (!msgId || !E164.test(String(m.to || "")) && !/^[0-9+*#]{3,20}$/.test(String(m.to || ""))) return sendJson(ws, { type: "sms_status", msgId, status: "failed", detail: "Invalid number" });
      if (!g || (g.acct || "_legacy") !== acct || g.ws.readyState !== 1) return sendJson(ws, { type: "sms_status", msgId, status: "failed", detail: "That phone is offline" });
      g.ws.smsReply = g.ws.smsReply || new Map();
      g.ws.smsReply.set(msgId, ws);
      sendJson(g.ws, { type: "sms_send", msgId, to: String(m.to), body: String(m.body || "").slice(0, 2000), sim: Number.isInteger(m.sim) ? m.sim : -1 });
      sendJson(ws, { type: "sms_status", msgId, status: "queued", detail: `Sending from ${g.name}…` });
    } else if (m.type === "sms_status") {
      const back = ws.smsReply?.get(String(m.msgId || ""));
      const out = { type: "sms_status", msgId: String(m.msgId || ""), status: String(m.status || ""), detail: String(m.detail || "").slice(0, 200), gatewayId: gwId };
      if (back) sendJson(back, out);
      if (["delivered", "failed"].includes(out.status)) ws.smsReply?.delete(out.msgId);
    } else if (m.type === "sms_in") {
      // A phone received an SMS: pass it to every other phone on the same account.
      const acct = ws.acct || "_legacy";
      const g = gwId ? onlineGateways.get(gwId) : null;
      const out = { type: "sms_in", id: String(m.id || crypto.randomUUID()).slice(0, 64), from: String(m.from || "").slice(0, 40),
        body: String(m.body || "").slice(0, 4000), at: Number(m.at) || Date.now(), gatewayId: gwId, phone: g?.name || "",
        sim: String(m.sim || "").slice(0, 40), kind: ["sms", "missed", "otp"].includes(m.kind) ? m.kind : "sms" };
      queueSms(acct, out);
      for (const w of sockets) if (w !== ws && w.readyState === 1 && (w.acct || "_legacy") === acct) w.send(JSON.stringify(out));
    } else if (m.type === "gw_update" && gwId) {
      const g = onlineGateways.get(gwId);
      if (g && g.ws === ws) {
        if (m.battery !== undefined) g.battery = Number(m.battery);
        if (m.charging !== undefined) g.charging = m.charging === true;
        if (m.signal !== undefined) g.signal = Number(m.signal);
        if (typeof m.name === "string" && m.name.trim()) g.name = m.name.trim().slice(0, 64);
        if (Array.isArray(m.sims)) g.sims = m.sims.slice(0, 4);
        broadcastGateways();
      }
    } else if (m.type === "gw_status") {
      const out = JSON.stringify({ type: "gw_status", gatewayId: gwId, reqId: String(m.reqId || ""),
        status: String(m.status || ""), detail: String(m.detail || "").slice(0, 300) });
      for (const s of sockets) if (s !== ws && s.readyState === 1) s.send(out);
    } else if (m.type === "link_call") {
      // Main phone asks a gateway to place a SIM call and open a direct audio link.
      const callId = String(m.callId || "").slice(0, 64);
      const to = String(m.to || "");
      if (!callId || !E164.test(to)) return sendJson(ws, { type: "link_hangup", callId, reason: "Invalid number" });
      // Picked phone, or auto-pick: first online SIM phone that is not already on a call.
      const mine = (g) => g && (g.acct || "_legacy") === (ws.acct || "_legacy");
      const exclude = String(m.excludeGatewayId || "");
      let gw = m.gatewayId ? onlineGateways.get(String(m.gatewayId)) : null;
      if (gw && !mine(gw)) gw = null;
      if (!m.gatewayId) gw = [...onlineGateways.values()].find((g) => mine(g) && g.ws.readyState === 1 && !gwBusy(g.ws) && g.id !== exclude && g.ws !== ws);
      if (gw && (gw.ws === ws || gw.id === exclude)) return sendJson(ws, { type: "link_hangup", callId, reason: "Use This phone's SIM to call from this phone." });
      if (!gw || gw.ws.readyState !== 1) return sendJson(ws, { type: "link_hangup", callId, reason: "Your SIM phone is offline. Open PC Gateway on it and check Wi-Fi." });
      if (gwBusy(gw.ws)) return sendJson(ws, { type: "link_hangup", callId, reason: "Your SIM phone is already on a call." });
      links.set(callId, { app: ws, gw: gw.ws, gwId: gw.id, at: Date.now() });
      sendJson(gw.ws, { type: "link_call", callId, to, sim: Number.isInteger(m.sim) ? m.sim : -1,
        hide: m.hide === true, name: String(m.name || "").slice(0, 64) });
      sendJson(ws, { type: "link_state", callId, state: "sent", gatewayId: gw.id, detail: `Asking ${gw.name}…` });
      broadcastGateways();
      console.log(`link ${callId.slice(0, 8)}: app -> gateway ${gw.id} (${to.slice(0, 4)}…)`);
    } else if (m.type === "gw_incoming" && gwId) {
      // A call is ringing on this SIM phone: ring the owner's other phones; the first to answer gets it.
      const callId = String(m.callId || "").slice(0, 64);
      if (!callId || links.has(callId)) return;
      const g = onlineGateways.get(gwId);
      links.set(callId, { app: null, gw: ws, gwId, at: Date.now(), incoming: true, acct: ws.acct });
      const out = { type: "link_incoming", callId, from: String(m.from || "Unknown").slice(0, 40), gatewayId: gwId,
        phone: g?.name || "SIM phone", sim: String(m.sim || "").slice(0, 40) };
      let rang = 0;
      for (const w of sockets) if (w !== ws && sameAcct(w, ws.acct)) { sendJson(w, out); rang++; }
      if (!rang) { links.delete(callId); return sendJson(ws, { type: "link_hangup", callId, reason: "No other phone online" }); }
      console.log(`incoming SIM call on ${gwId}: ringing ${rang} phone(s)`);
      broadcastGateways();
    } else if (m.type === "link_accept") {
      const callId = String(m.callId || "");
      const l = links.get(callId);
      if (!l || !l.incoming || !sameAcct(ws, l.acct)) return sendJson(ws, { type: "link_hangup", callId, reason: "Call already ended" });
      if (l.app && l.app !== ws) return sendJson(ws, { type: "link_hangup", callId, reason: "Answered on another phone" });
      l.app = ws;
      sendJson(l.gw, { type: "link_accept", callId });
      for (const w of sockets) if (w !== ws && w !== l.gw && sameAcct(w, l.acct)) sendJson(w, { type: "link_hangup", callId, reason: "Answered on another phone" });
      console.log(`incoming SIM call ${callId.slice(0, 8)} answered remotely`);
    } else if (m.type === "rtc" || m.type === "link_state" || m.type === "link_dtmf") {
      // Relay SDP/ICE and SIM call state to the other side of the link.
      const l = links.get(String(m.callId || "")); if (!l) return;
      const other = ws === l.app ? l.gw : ws === l.gw ? l.app : null;
      if (!other) return;
      sendJson(other, m);
      if (m.type === "link_state" && m.state === "active") l.active = true;
      if (m.type === "link_state" && m.state === "ended") endLink(String(m.callId), String(m.detail || "ended"), ws);
    } else if (m.type === "link_resume") {
      // Main phone reconnected its socket mid-call.
      const l = links.get(String(m.callId || ""));
      if (!l) sendJson(ws, { type: "link_hangup", callId: String(m.callId || ""), reason: "Call already ended" });
      else { if (m.role === "gw") l.gw = ws; else l.app = ws; sendJson(ws, { type: "link_resumed", callId: m.callId }); }
    } else if (m.type === "link_hangup") {
      const callId = String(m.callId || "");
      const l = links.get(callId);
      if (l && (ws === l.app || ws === l.gw || (l.incoming && !l.app && sameAcct(ws, l.acct))))
        endLink(callId, String(m.reason || "hung up").slice(0, 200), ws);
    }
  });
  ws.on("close", () => {
    clearInterval(ping);
    sockets.delete(ws);
    if (peerNum && onlinePeers.get(peerNum) === ws) onlinePeers.delete(peerNum);
    if (gwId && onlineGateways.get(gwId)?.ws === ws) { onlineGateways.delete(gwId); broadcastGateways(); }
    // Do not kill a live link on a socket blip: the phones keep talking peer-to-peer.
    // Only end links whose call has not started audio yet after 45s without the socket coming back.
    for (const [id, l] of links) if (l.app === ws || l.gw === ws) {
      setTimeout(() => {
        const cur = links.get(id);
        if (cur && (cur.app.readyState !== 1 || cur.gw.readyState !== 1) && !cur.active) endLink(id, "connection lost");
      }, 45_000).unref();
    }
  });
});

export async function setTelnyxWebhook(url) {
  try {
    const app = (await telnyxGet(`/call_control_applications/${env.TELNYX_CONNECTION_ID}`)).data;
    if (app.webhook_event_url === url) return console.log(`Telnyx webhook already set to ${url}`);
    await telnyx(`/call_control_applications/${env.TELNYX_CONNECTION_ID}`,
      { application_name: app.application_name, webhook_event_url: url }, "PATCH");
    console.log(`Telnyx webhook updated to ${url}`);
  } catch (e) {
    console.error(`Could not update Telnyx webhook (set it in the portal to ${url}): ${e.message}`);
  }
}

// Start listening unless a test sets NO_LISTEN (so the hosting platform just runs this file).
if (!env.NO_LISTEN) {
  server.listen(PORT, env.HOST || undefined, () => console.log(`Private Caller server on :${PORT}`));

  // Point the Telnyx Call Control application's webhook at this server, so the portal never needs
  // editing: PUBLIC_URL (e.g. a Cloudflare tunnel) or, on Render, its fixed onrender.com address.
  // The server that started last receives the call events. SET_WEBHOOK=0 turns this off.
  const hookBase = env.PUBLIC_URL || env.RENDER_EXTERNAL_URL;
  if (TELNYX_ON && hookBase && env.SET_WEBHOOK !== "0") setTelnyxWebhook(hookBase.replace(/\/+$/, "") + "/webhooks/telnyx");
  // Startup check: how fast can this host reach Telnyx? Should be well under 1s.
  const t0 = Date.now();
  if (TELNYX_ON) telnyxGet("/phone_numbers?page[size]=1")
    .then(() => console.log(`Telnyx API reachable in ${secs(t0)}`))
    .then(() => telnyxGet(`/phone_numbers?filter[phone_number]=${encodeURIComponent(env.TELNYX_NUMBER)}`))
    .then((j) => {
      const n = j?.data?.[0];
      if (!n) return;
      if (String(n.connection_id) === String(env.TELNYX_CONNECTION_ID)) console.log("incoming calls: number is linked to this app, forwarding is active");
      else console.warn(`incoming calls: ${env.TELNYX_NUMBER} is not linked to this Call Control app (linked to ${n.connection_id || "nothing"}), so incoming calls won't reach this server`);
    })
    .catch((e) => console.error(`Telnyx API check failed after ${secs(t0)}: ${e.message}`));

  // Render's free plan puts the server to sleep after 15 min with no traffic, and waking it
  // takes ~50s. That delay lands on the next call. Ping our own public URL every 10 min so it
  // stays awake. Render sets RENDER_EXTERNAL_URL automatically; set KEEP_AWAKE=0 to turn this off.
  const selfUrl = env.KEEP_AWAKE_URL || env.RENDER_EXTERNAL_URL;
  if (selfUrl && env.KEEP_AWAKE !== "0") {
    setInterval(() => fetch(`${selfUrl}/health`).catch(() => {}), 10 * 60_000).unref();
    console.log(`keep-awake: pinging ${selfUrl}/health every 10 min`);
  }
}
