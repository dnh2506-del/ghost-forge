// background.js — MV3 service worker. WebSocket tới ws_bridge.py, định tuyến replay vào đúng tab.
'use strict';

importScripts('safety_guard.js');
const { SNIFF_TTL_MS, TTL_ALARM_PREFIX, isBlockedForSession, isSameRegistrableSite, ttlAlarmName, isExpired } = GhostSafety;

const DEFAULTS = { token: '', wsUrl: 'ws://127.0.0.1:8765', origins: {} };   // origins: { "https://x.com": {allowUnsafe:false, expiresAt:0} }
let cfgCache = null;
const getCfg = async () => cfgCache || (cfgCache = await chrome.storage.local.get(DEFAULTS));

// Mở khóa tạm theo phiên (chỉ RAM + chrome.storage.session, tuyệt đối không ghi chrome.storage.local)
const SESSION_UNLOCK_KEY = 'sessionUnlockedOrigins';
const sessionUnlocked = new Set();
let sessionUnlockLoaded = false;
let sessionUnlockPromise = null;

// Thống kê bắt/bỏ gói theo tabId (chỉ RAM, tự hủy khi reload/đổi origin/đóng tab/tắt sniff/khởi động lại trình duyệt)
const tabStats = new Map();
const ALLOWED_DROP_REASONS = new Set(['cross_site', 'non_json', 'ignored_noise', 'too_large', 'bridge_offline', 'ws_capped', 'other_dropped']);
const STATIC_EXT_RE = /\.(?:png|jpe?g|gif|webp|svg|ico|css|m?js|map|woff2?|ttf|otf|eot|mp4|mp3|webm|avif)$/i;
const TRACKER_DOMAINS = [
  'google-analytics.com',
  'googletagmanager.com',
  'doubleclick.net',
  'facebook.net',
  'hotjar.com',
  'clarity.ms',
  'sentry.io',
  'datadoghq.com',
  'mixpanel.com',
  'amplitude.com',
  'segment.io',
  'googlesyndication.com',
];

let ws = null, authed = false, connecting = false, authTimer = null, pingTimer = null, retryTimer = null, backoff = 1000, badTokenFor = null;
const MAX_WS_PAYLOAD = 2 * 1024 * 1024;
const SENSITIVE_REPLAY_HEADERS = new Set(['cookie', 'authorization', 'x-api-key', 'x-csrf-token']);
const outbox = [];                                       // đệm nhỏ khi chưa AUTH_OK
let tabsLock = Promise.resolve();
let scriptsLock = Promise.resolve();
let wsQueueLock = Promise.resolve();
const wsSessionTabs = new Map();                         // session_id -> { tabId, origin } (bounded 200)

const setStatus = (status) => { try { chrome.storage.session.set({ status }); } catch (_) {} };
const isLoopbackWs = (s) => { if (typeof s !== 'string') return false; try { const u = new URL(s); return u.protocol === 'ws:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost'); } catch (_) { return false; } };
const patternOf = (origin) => { const u = new URL(origin); return u.protocol + '//' + u.hostname + '/*'; };   // match pattern không có port
const isOrigin = (s) => { try { return typeof s === 'string' && new URL(s).origin === s; } catch (_) { return false; } };

function createEmptyStats(origin) {
  return {
    origin: origin || null,
    helloTs: Date.now(),
    captured: 0,
    cross_site: 0,
    non_json: 0,
    ignored_noise: 0,
    too_large: 0,
    bridge_offline: 0,
    ws_capped: 0,
    ws_sessions: 0,
    ws_frames: 0,
    other_dropped: 0,
  };
}
function resetTabStats(tabId, origin) {
  if (tabId == null) return;
  tabStats.set(tabId, createEmptyStats(origin));
}
function clearOriginTabStats(origin) {
  for (const [id, entry] of tabStats.entries()) {
    if (entry && entry.origin === origin) tabStats.delete(id);
  }
}
function incTabStat(tabId, field, origin) {
  if (tabId == null) return;
  let entry = tabStats.get(tabId);
  if (!entry) {
    entry = createEmptyStats(origin);
    tabStats.set(tabId, entry);
  } else if (origin && !entry.origin) {
    entry.origin = origin;
  }
  if (field === 'captured' || field === 'ws_sessions' || field === 'ws_frames' || ALLOWED_DROP_REASONS.has(field)) {
    entry[field] = (entry[field] || 0) + 1;
  } else {
    entry.other_dropped = (entry.other_dropped || 0) + 1;
  }
}
function addTabStat(tabId, field, delta, origin) {
  if (tabId == null || !delta) return;
  let entry = tabStats.get(tabId);
  if (!entry) {
    entry = createEmptyStats(origin);
    tabStats.set(tabId, entry);
  } else if (origin && !entry.origin) {
    entry.origin = origin;
  }
  entry[field] = (entry[field] || 0) + delta;
}
function getTabStatsSnapshot(tabId) {
  const e = tabId != null ? tabStats.get(tabId) : null;
  if (!e) {
    return {
      captured: 0,
      cross_site: 0,
      non_json: 0,
      ignored_noise: 0,
      too_large: 0,
      bridge_offline: 0,
      ws_capped: 0,
      ws_sessions: 0,
      ws_frames: 0,
      other_dropped: 0,
    };
  }
  return {
    captured: e.captured | 0,
    cross_site: e.cross_site | 0,
    non_json: e.non_json | 0,
    ignored_noise: e.ignored_noise | 0,
    too_large: e.too_large | 0,
    bridge_offline: e.bridge_offline | 0,
    ws_capped: e.ws_capped | 0,
    ws_sessions: e.ws_sessions | 0,
    ws_frames: e.ws_frames | 0,
    other_dropped: e.other_dropped | 0,
  };
}

function isLoopbackUrl(urlStr) {
  let u;
  try { u = new URL(urlStr); } catch (_) { return true; }
  const h = (u.hostname || '').toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.localhost') || h === '::1' || h === '0.0.0.0') return true;
  return /^127(?:\.\d{1,3}){3}$/.test(h);
}

function isNoiseStreamUrl(urlStr) {
  let u;
  try { u = new URL(urlStr); } catch (_) { return true; }
  if (u.protocol !== 'ws:' && u.protocol !== 'wss:' && u.protocol !== 'http:' && u.protocol !== 'https:') return true;
  const host = (u.hostname || '').toLowerCase().replace(/\.$/, '');
  for (let i = 0; i < TRACKER_DOMAINS.length; i++) {
    const d = TRACKER_DOMAINS[i];
    if (host === d || host.endsWith('.' + d)) return true;
  }
  return false;
}

function isNoiseUrl(urlStr) {
  let u;
  try { u = new URL(urlStr); } catch (_) { return false; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return true;
  const host = (u.hostname || '').toLowerCase().replace(/\.$/, '');
  for (let i = 0; i < TRACKER_DOMAINS.length; i++) {
    const d = TRACKER_DOMAINS[i];
    if (host === d || host.endsWith('.' + d)) return true;
  }
  return STATIC_EXT_RE.test(u.pathname || '');
}

async function ensureSessionUnlocked() {
  if (sessionUnlockLoaded) return sessionUnlocked;
  if (!sessionUnlockPromise) {
    sessionUnlockPromise = (async () => {
      try {
        const res = await chrome.storage.session.get(SESSION_UNLOCK_KEY);
        const list = res && Array.isArray(res[SESSION_UNLOCK_KEY]) ? res[SESSION_UNLOCK_KEY] : [];
        sessionUnlocked.clear();
        for (const o of list) {
          if (isOrigin(o)) sessionUnlocked.add(o);
        }
      } catch (_) {}
      sessionUnlockLoaded = true;
      return sessionUnlocked;
    })();
  }
  return sessionUnlockPromise;
}
async function persistSessionUnlocked() {
  try {
    await chrome.storage.session.set({ [SESSION_UNLOCK_KEY]: Array.from(sessionUnlocked) });
  } catch (_) {}
}
async function removeSessionUnlock(origin) {
  const unlocked = await ensureSessionUnlocked();
  if (unlocked.delete(origin)) {
    await persistSessionUnlocked();
  }
}
async function setSessionUnlock(origin, flag) {
  if (!isOrigin(origin)) return { ok: false, unlocked: false };
  const unlocked = await ensureSessionUnlocked();
  if (flag) {
    unlocked.add(origin);
    await persistSessionUnlocked();
  } else {
    const had = unlocked.delete(origin);
    if (had) await persistSessionUnlocked();
    const cur = await getCfg();
    if (cur.origins && cur.origins[origin] && isBlockedForSession(origin, unlocked)) {
      await disarmOrigin(origin);
    }
  }
  return { ok: true, unlocked: unlocked.has(origin) };
}

// ------------------------------------------------------------------ WebSocket
function sendWS(obj) {
  let raw;
  try { raw = JSON.stringify(obj); } catch (_) { return true; }
  if (raw.length > MAX_WS_PAYLOAD) {
    if (obj && obj.type === 'REPLAY_RESULT' && typeof obj.req_id === 'string') {
      const errRaw = JSON.stringify({ type: 'REPLAY_RESULT', req_id: obj.req_id, status: 0, body: null, error: 'response_too_large' });
      if (ws && ws.readyState === WebSocket.OPEN && authed) { ws.send(errRaw); return true; }
      return false;
    }
    return true;
  }
  if (ws && ws.readyState === WebSocket.OPEN && authed) { ws.send(raw); return true; }
  return false;
}
function sendCapturedWS(obj) {
  let raw;
  try { raw = JSON.stringify(obj); } catch (_) { return 'other_dropped'; }
  if (raw.length > MAX_WS_PAYLOAD) return 'too_large';
  if (ws && ws.readyState === WebSocket.OPEN && authed) {
    try { ws.send(raw); return 'captured'; } catch (_) { return 'bridge_offline'; }
  }
  return 'bridge_offline';
}
function clearTimers() { clearTimeout(authTimer); clearInterval(pingTimer); authTimer = pingTimer = null; }
function scheduleReconnect() {
  clearTimeout(retryTimer);
  retryTimer = setTimeout(connect, backoff + Math.random() * 500);
  backoff = Math.min(backoff * 2, 30000);
}
function startPing() {
  clearInterval(pingTimer);
  pingTimer = setInterval(() => {                         // 20s: giữ service worker sống (Chrome 116+)
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'PING' }));
  }, 20000);
}
function flushOutbox() { while (outbox.length && sendWS(outbox[0])) outbox.shift(); }

async function connect() {
  if (connecting || (ws && (ws.readyState === WebSocket.CONNECTING || ws.readyState === WebSocket.OPEN))) return;
  connecting = true;
  try {
    const c = await getCfg();
    if (!c.token) return setStatus('no_token');
    if (!isLoopbackWs(c.wsUrl)) return setStatus('bad_url');          // chỉ cho phép loopback
    if (badTokenFor === c.token) return;
    let sock;
    try { sock = new WebSocket(c.wsUrl); } catch (_) { return setStatus('bad_url'); }
    ws = sock; authed = false;
    setStatus('connecting');
    sock.onopen = () => {
      sock.send(JSON.stringify({ type: 'AUTH', token: c.token }));
      authTimer = setTimeout(() => { if (!authed) { try { sock.close(); } catch (_) {} } }, 5000);
    };
    sock.onmessage = (ev) => onServerMessage(ev);
    sock.onerror = () => {};
    sock.onclose = (ev) => {
      if (ws !== sock) return;
      ws = null; authed = false; clearTimers();
      if (ev.code === 4401) { badTokenFor = c.token; setStatus('bad_token'); return; }
      setStatus('disconnected');
      scheduleReconnect();
    };
  } finally {
    connecting = false;
  }
}

function onServerMessage(ev) {
  let m; try { m = JSON.parse(ev.data); } catch (_) { return; }
  if (!m || typeof m.type !== 'string') return;
  if (m.type === 'AUTH_OK') {
    authed = true; clearTimeout(authTimer); backoff = 1000;
    startPing(); flushOutbox(); setStatus('connected');
  } else if (!authed) {
    return;                                               // trước AUTH_OK bỏ qua mọi thứ khác
  } else if (m.type === 'CAPTURED_ACK') {
    noteAck(m);
  } else if (m.type === 'WS_ACK') {
    noteWsAck(m);
  } else if (m.type === 'REPLAY_FETCH') {
    handleReplay(m);
  }                                                       // PONG: không cần làm gì
}

function trackWsSessionTab(sessionId, tabId, origin) {
  if (!sessionId || tabId == null) return;
  if (!wsSessionTabs.has(sessionId) && wsSessionTabs.size >= 200) {
    const oldest = wsSessionTabs.keys().next().value;
    if (oldest !== undefined) wsSessionTabs.delete(oldest);
  }
  wsSessionTabs.set(sessionId, { tabId, origin });
}

function noteWsAck(m) {
  const sid = typeof m.session_id === 'string' ? m.session_id : '';
  const info = sid ? wsSessionTabs.get(sid) : null;
  if (!info) return;
  if (m.event === 'open') {
    if (m.accepted !== false) incTabStat(info.tabId, 'ws_sessions', info.origin);
    else incTabStat(info.tabId, 'other_dropped', info.origin);
    return;
  }
  if (m.event === 'frames') {
    if (m.accepted !== false && (m.inserted | 0) > 0) addTabStat(info.tabId, 'ws_frames', m.inserted | 0, info.origin);
    else if (m.accepted === false) incTabStat(info.tabId, 'other_dropped', info.origin);
    return;
  }
  if (m.event === 'close') {
    wsSessionTabs.delete(sid);
  }
}

async function noteAck(m) {
  if (!m.endpoint_id) return;
  const { acks = {} } = await chrome.storage.session.get('acks');
  acks[m.endpoint_id] = { path: String(m.path_template || ''), status: String(m.drift_status || 'OK'), score: +m.drift_score || 0 };
  const ids = Object.keys(acks);
  if (ids.length > 200) delete acks[ids[0]];
  await chrome.storage.session.set({ acks });
  const all = Object.values(acks);
  const worst = all.some((a) => a.status === 'BROKEN') ? 'BROKEN' : all.some((a) => a.status === 'DRIFTING') ? 'DRIFTING' : 'OK';
  chrome.action.setBadgeText({ text: worst === 'BROKEN' ? '!' : worst === 'DRIFTING' ? '~' : '' });
  chrome.action.setBadgeBackgroundColor({ color: worst === 'BROKEN' ? '#d93025' : '#f9ab00' });
}

// ------------------------------------------------------------------ registry tab (storage.session, sống sót khi SW bị tắt)
function withTabs(fn) {
  tabsLock = tabsLock.then(async () => {
    const { tabs = {} } = await chrome.storage.session.get('tabs');
    fn(tabs);
    await chrome.storage.session.set({ tabs });
  }).catch(() => {});
  return tabsLock;
}
const registerTab = (id, origin) => withTabs((t) => { t[id] = { origin, ts: Date.now() }; });
const dropTab = (id) => withTabs((t) => { delete t[id]; });
const dropOriginTabs = (origin) => withTabs((t) => {
  for (const [id, info] of Object.entries(t)) {
    if (info && info.origin === origin) delete t[id];
  }
});

async function removeUnusedPermission(origin, remainingOrigins) {
  let targetPat;
  try { targetPat = patternOf(origin); } catch (_) { return; }
  for (const other of Object.keys(remainingOrigins)) {
    try { if (patternOf(other) === targetPat) return; } catch (_) {}
  }
  try { await chrome.permissions.remove({ origins: [targetPat] }); } catch (_) {}
}

async function disarmOrigin(origin) {
  try { await chrome.alarms.clear(ttlAlarmName(origin)); } catch (_) {}
  await removeSessionUnlock(origin);
  clearOriginTabStats(origin);
  const cur = await chrome.storage.local.get(DEFAULTS);
  const origins = Object.assign({}, cur.origins);
  if (origins[origin]) {
    delete origins[origin];
    cfgCache = null;
    await chrome.storage.local.set({ origins });
    await removeUnusedPermission(origin, origins);
    await dropOriginTabs(origin);
    await syncScripts();
  }
}

async function pruneAndSyncAlarms() {
  const unlocked = await ensureSessionUnlocked();
  const cur = await chrome.storage.local.get(DEFAULTS);
  const origins = Object.assign({}, cur.origins);
  const now = Date.now();
  const removed = [];
  let changed = false;

  for (const [origin, site] of Object.entries(origins)) {
    if (!isOrigin(origin) || isBlockedForSession(origin, unlocked) || isExpired(site, now)) {
      delete origins[origin];
      removed.push(origin);
      changed = true;
    } else if (typeof site.expiresAt !== 'number') {
      origins[origin] = Object.assign({}, site, { expiresAt: now + SNIFF_TTL_MS });
      changed = true;
    }
  }

  if (changed) {
    cfgCache = null;
    await chrome.storage.local.set({ origins });
    for (const o of removed) {
      try { await chrome.alarms.clear(ttlAlarmName(o)); } catch (_) {}
      await removeSessionUnlock(o);
      clearOriginTabStats(o);
      await removeUnusedPermission(o, origins);
      await dropOriginTabs(o);
    }
  }

  try {
    const alarms = await chrome.alarms.getAll();
    const existingByName = new Map(alarms.map((a) => [a.name, a]));
    for (const a of alarms) {
      if (a.name.startsWith(TTL_ALARM_PREFIX)) {
        const o = a.name.slice(TTL_ALARM_PREFIX.length);
        if (!origins[o]) await chrome.alarms.clear(a.name);
      }
    }
    for (const [origin, site] of Object.entries(origins)) {
      const name = ttlAlarmName(origin);
      const ex = existingByName.get(name);
      if (!ex || Math.abs((ex.scheduledTime || 0) - site.expiresAt) > 2000) {
        chrome.alarms.create(name, { when: site.expiresAt });
      }
    }
  } catch (_) {}
}

async function waitForHello(tabId, since) {
  for (let i = 0; i < 12; i++) {
    await new Promise((r) => setTimeout(r, 1000));
    const { tabs = {} } = await chrome.storage.session.get('tabs');
    if (tabs[tabId] && tabs[tabId].ts > since) return true;
  }
  return false;
}
async function pickTab(origin) {
  const { tabs = {} } = await chrome.storage.session.get('tabs');
  const cands = Object.entries(tabs).filter(([, v]) => v.origin === origin).sort((a, b) => b[1].ts - a[1].ts);
  for (const [id] of cands) {
    try {
      const t = await chrome.tabs.get(+id);
      if (t.url) { let o = null; try { o = new URL(t.url).origin; } catch (_) {} if (o !== origin) { await dropTab(+id); continue; } }
      if (t.discarded) {
        const since = Date.now();
        await chrome.tabs.reload(t.id);
        if (await waitForHello(t.id, since)) return t;
        continue;
      }
      return t;
    } catch (_) { await dropTab(+id); }
  }
  return null;
}

// ------------------------------------------------------------------ replay: server -> extension -> tab (MAIN world)
async function handleReplay(m) {
  if (typeof m.req_id !== 'string') return;
  const reply = (status, body, error) => sendWS({ type: 'REPLAY_RESULT', req_id: m.req_id, status, body, error });
  try {
    const r = await routeReplay(m);
    reply(r.status, r.body, r.error);
  } catch (e) { reply(0, null, 'bg_error: ' + (e && e.message || e)); }
}
const fail = (error) => ({ status: 0, body: null, error });

async function routeReplay(m) {
  const unlocked = await ensureSessionUnlocked();
  if (!isOrigin(m.origin)) return fail('bad_origin');
  if (isBlockedForSession(m.origin, unlocked)) return fail('hard_blocked_origin');
  const c = await getCfg();
  const site = c.origins[m.origin];
  if (!site) return fail('origin_not_allowed');                    // người dùng chưa bật site này
  if (isExpired(site)) { await disarmOrigin(m.origin); return fail('origin_expired'); }
  let u; try { u = new URL(m.url); } catch (_) { return fail('bad_url'); }
  if (isBlockedForSession(u.href, unlocked)) return fail('hard_blocked_origin');
  if (u.origin !== m.origin) return fail('cross_origin');
  const method = String(m.method || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD' && !site.allowUnsafe) return fail('unsafe_method_blocked');
  if (m.body != null && JSON.stringify(m.body).length > 256 * 1024) return fail('body_too_large');

  const cleanHeaders = {};
  if (m.headers && typeof m.headers === 'object' && !Array.isArray(m.headers)) {
    for (const [k, v] of Object.entries(m.headers)) {
      if (typeof k === 'string' && !SENSITIVE_REPLAY_HEADERS.has(k.toLowerCase())) {
        cleanHeaders[k] = v;
      }
    }
  }

  const tab = await pickTab(m.origin);
  if (!tab) return fail('no_tab_for_origin');
  let res;
  try {
    res = await chrome.tabs.sendMessage(tab.id,
      { __gs: 'replay', msg: { req_id: m.req_id, url: u.href, method, headers: cleanHeaders, body: m.body == null ? null : m.body, via: m.via } },
      { frameId: 0 });
  } catch (e) { return fail('tab_unreachable: ' + (e && e.message || e)); }
  if (!res) return fail('no_response_from_tab');
  return { status: res.status | 0, body: res.body === undefined ? null : res.body, error: res.error || null };
}

// ------------------------------------------------------------------ sniff: content -> server
async function onCaptured(m, sender) {
  if (!sender || !sender.tab || sender.tab.id == null || sender.frameId !== 0) return;
  const tabId = sender.tab.id;
  if (!m || typeof m !== 'object' || typeof m.url !== 'string' || !m.url || !sender.url) {
    incTabStat(tabId, 'other_dropped');
    return;
  }
  let origin; try { origin = new URL(sender.url).origin; } catch (_) { incTabStat(tabId, 'other_dropped'); return; }
  let targetOrigin; try { targetOrigin = new URL(m.url, sender.url).origin; } catch (_) { incTabStat(tabId, 'other_dropped', origin); return; }
  const c = await getCfg();
  const site = c.origins[origin];
  if (!site || isExpired(site)) { if (site) disarmOrigin(origin); return; }
  const unlocked = await ensureSessionUnlocked();
  const userUnlocked = unlocked.has(origin);
  if (isBlockedForSession(origin, unlocked) || isBlockedForSession(targetOrigin, unlocked) || isBlockedForSession(m.url, unlocked)) {
    incTabStat(tabId, 'other_dropped', origin);
    return;
  }
  if (isNoiseUrl(m.url)) {
    incTabStat(tabId, 'ignored_noise', origin);
    return;
  }
  if (targetOrigin !== origin) {
    const targetSite = c.origins[targetOrigin];
    const targetArmed = !!(targetSite && !isExpired(targetSite));
    if (targetSite && isExpired(targetSite)) disarmOrigin(targetOrigin);
    if (!targetArmed && !isSameRegistrableSite(origin, targetOrigin, unlocked)) {
      incTabStat(tabId, 'cross_site', origin);
      return;
    }
  }
  const out = {
    type: 'CAPTURED_API',
    method: String(m.method || 'GET'),
    url: String(m.url || ''),
    status: m.status | 0,
    req_body: m.req_body === undefined ? null : m.req_body,
    res_body: m.res_body === undefined ? null : m.res_body,
    unreplayable: !!m.unreplayable
  };
  if (userUnlocked) out.user_unlocked = true;
  if (m.req_headers && typeof m.req_headers === 'object') out.req_headers = m.req_headers;   // chỉ header an toàn (đã lọc ở page_hook)
  const outcome = sendCapturedWS(out);
  incTabStat(tabId, outcome, origin);
}

async function validateStreamSender(m, sender) {
  if (!sender || !sender.tab || sender.tab.id == null || sender.frameId !== 0) return null;
  const tabId = sender.tab.id;
  if (!m || typeof m !== 'object' || typeof m.url !== 'string' || !m.url || !sender.url) return null;
  if (typeof m.session_id !== 'string' || !m.session_id) return null;
  let origin; try { origin = new URL(sender.url).origin; } catch (_) { return null; }
  const c = await getCfg();
  const site = c.origins[origin];
  if (!site || isExpired(site)) { if (site) disarmOrigin(origin); return null; }
  // Hard-block loopback WS/SSE even if the page origin was session-unlocked.
  if (isLoopbackUrl(m.url)) {
    incTabStat(tabId, 'ignored_noise', origin);
    return null;
  }
  const unlocked = await ensureSessionUnlocked();
  if (isBlockedForSession(origin, unlocked) || isBlockedForSession(m.url, unlocked)) {
    incTabStat(tabId, 'other_dropped', origin);
    return null;
  }
  if (isNoiseStreamUrl(m.url)) {
    incTabStat(tabId, 'ignored_noise', origin);
    return null;
  }
  let targetUrl; try { targetUrl = new URL(m.url); } catch (_) { return null; }
  const targetHttpOrigin = (targetUrl.protocol === 'wss:' ? 'https://' : targetUrl.protocol === 'ws:' ? 'http://' : targetUrl.protocol + '//') + targetUrl.host;
  if (targetHttpOrigin !== origin) {
    const targetSite = c.origins[targetHttpOrigin];
    const targetArmed = !!(targetSite && !isExpired(targetSite));
    if (!targetArmed && !isSameRegistrableSite(origin, targetUrl.href, unlocked)) {
      incTabStat(tabId, 'cross_site', origin);
      return null;
    }
  }
  return { tabId, origin, userUnlocked: unlocked.has(origin) };
}

function enqueueWs(fn) {
  wsQueueLock = wsQueueLock.then(fn).catch(() => {});
  return wsQueueLock;
}

async function onWsEvent(m, sender) {
  return enqueueWs(async () => {
    const ctx = await validateStreamSender(m, sender);
    if (!ctx) return;
    const sid = String(m.session_id);
    if (m.event === 'open') {
      trackWsSessionTab(sid, ctx.tabId, ctx.origin);
      const out = {
        type: 'WS_SESSION_OPEN',
        session_id: sid,
        protocol: String(m.protocol || 'ws'),
        url: String(m.url),
        path: String(m.path || '/'),
        subprotocol: String(m.subprotocol || ''),
        started_at: m.started_at,
      };
      if (ctx.userUnlocked) out.user_unlocked = true;
      const outcome = sendCapturedWS(out);
      if (outcome !== 'captured') incTabStat(ctx.tabId, outcome, ctx.origin);
      return;
    }
    if (m.event === 'close') {
      trackWsSessionTab(sid, ctx.tabId, ctx.origin);
      const out = {
        type: 'WS_SESSION_CLOSE',
        session_id: sid,
        url: String(m.url),
        close_code: m.close_code == null ? null : m.close_code,
        truncated: !!m.truncated,
        ended_at: m.ended_at,
      };
      if (ctx.userUnlocked) out.user_unlocked = true;
      const outcome = sendCapturedWS(out);
      if (outcome !== 'captured') {
        incTabStat(ctx.tabId, outcome, ctx.origin);
        wsSessionTabs.delete(sid);
      }
    }
  });
}

async function onWsFrames(m, sender) {
  return enqueueWs(async () => {
    const ctx = await validateStreamSender(m, sender);
    if (!ctx || !Array.isArray(m.frames) || !m.frames.length) return;
    const sid = String(m.session_id);
    trackWsSessionTab(sid, ctx.tabId, ctx.origin);
    const out = {
      type: 'WS_FRAMES',
      session_id: sid,
      protocol: String(m.protocol || 'ws'),
      url: String(m.url),
      path: String(m.path || '/'),
      subprotocol: String(m.subprotocol || ''),
      started_at: m.started_at,
      frames: m.frames,
    };
    if (ctx.userUnlocked) out.user_unlocked = true;
    const outcome = sendCapturedWS(out);
    if (outcome !== 'captured') incTabStat(ctx.tabId, outcome, ctx.origin);
  });
}

async function onDropped(reason, sender) {
  if (!sender || !sender.tab || sender.tab.id == null || sender.frameId !== 0 || !sender.url) return;
  let origin; try { origin = new URL(sender.url).origin; } catch (_) { return; }
  const c = await getCfg();
  const site = c.origins[origin];
  if (!site || isExpired(site)) return;
  const field = ALLOWED_DROP_REASONS.has(reason) ? reason : 'other_dropped';
  incTabStat(sender.tab.id, field, origin);
}

async function onHello(sender) {
  if (!sender || !sender.tab || sender.frameId !== 0 || !sender.url) return { sniff: false };
  let origin; try { origin = new URL(sender.url).origin; } catch (_) { return { sniff: false }; }   // không tin origin do content tự khai
  const unlocked = await ensureSessionUnlocked();
  if (isBlockedForSession(origin, unlocked)) return { sniff: false };
  const site = (await getCfg()).origins[origin];
  if (!site || isExpired(site)) { if (site) disarmOrigin(origin); return { sniff: false }; }
  await registerTab(sender.tab.id, origin);
  resetTabStats(sender.tab.id, origin);
  return { sniff: true, allowUnsafe: !!site.allowUnsafe };
}

chrome.runtime.onMessage.addListener((req, sender, sendResponse) => {
  if (!req || !req.__gs) return;
  if (req.__gs === 'hello') { onHello(sender).then(sendResponse, () => sendResponse({ sniff: false })); return true; }
  if (req.__gs === 'captured') { onCaptured(req.msg, sender); return; }
  if (req.__gs === 'ws_event') { onWsEvent(req.msg, sender); return; }
  if (req.__gs === 'ws_frames') { onWsFrames(req.msg, sender); return; }
  if (req.__gs === 'dropped') { onDropped(req.reason, sender); return; }
  if (req.__gs === 'set_session_unlock') {
    setSessionUnlock(req.origin, !!req.unlocked).then(sendResponse, () => sendResponse({ ok: false, unlocked: false }));
    return true;
  }
  if (req.__gs === 'get_session_unlock') {
    ensureSessionUnlocked().then(
      (s) => sendResponse({ ok: true, unlocked: isOrigin(req.origin) && s.has(req.origin) }),
      () => sendResponse({ ok: false, unlocked: false }),
    );
    return true;
  }
  if (req.__gs === 'get_tab_stats') {
    sendResponse({ ok: true, stats: getTabStatsSnapshot(req.tabId) });
    return;
  }
  if (req.__gs === 'sync_scripts') {
    cfgCache = null;
    pruneAndSyncAlarms().then(syncScripts).then(() => sendResponse({ ok: true }), () => sendResponse({ ok: false }));
    return true;
  }
});

// ------------------------------------------------------------------ chỉ inject hook vào site người dùng đã bật (tuần tự hóa để tránh Duplicate script ID)
function syncScripts() {
  scriptsLock = scriptsLock.then(syncScriptsImpl).catch(() => {});
  return scriptsLock;
}

async function syncScriptsImpl() {
  try {
    const unlocked = await ensureSessionUnlocked();
    const c = await getCfg();
    const now = Date.now();
    const matches = [];
    for (const [o, site] of Object.entries(c.origins)) {
      if (isBlockedForSession(o, unlocked) || isExpired(site, now)) continue;
      try { const p = patternOf(o); if (await chrome.permissions.contains({ origins: [p] })) matches.push(p); } catch (_) {}
    }
    const unique = Array.from(new Set(matches));
    const existing = await chrome.scripting.getRegisteredContentScripts({ ids: ['gs-main', 'gs-iso'] });
    if (!unique.length) {
      if (existing.length) await chrome.scripting.unregisterContentScripts({ ids: existing.map((s) => s.id) });
      return;
    }
    const base = { matches: unique, runAt: 'document_start', allFrames: false, persistAcrossSessions: true };
    const defs = [
      Object.assign({ id: 'gs-main', js: ['page_hook.js'], world: 'MAIN' }, base),
      Object.assign({ id: 'gs-iso', js: ['content.js'], world: 'ISOLATED' }, base)
    ];
    const have = new Set(existing.map((s) => s.id));
    const toReg = defs.filter((d) => !have.has(d.id)), toUpd = defs.filter((d) => have.has(d.id));
    if (toReg.length) await chrome.scripting.registerContentScripts(toReg);
    if (toUpd.length) await chrome.scripting.updateContentScripts(toUpd);
  } catch (e) { setStatus('script_sync_error: ' + (e && e.message || e)); }
}

// ------------------------------------------------------------------ listeners đăng ký đồng bộ ở top-level (bắt buộc với MV3)
chrome.storage.onChanged.addListener((ch, area) => {
  if (area !== 'local') return;
  cfgCache = null;
  if (ch.origins) {
    const oldO = ch.origins.oldValue || {};
    const newO = ch.origins.newValue || {};
    for (const o of Object.keys(oldO)) {
      if (!newO[o]) {
        removeSessionUnlock(o);
        clearOriginTabStats(o);
      }
    }
    pruneAndSyncAlarms().then(syncScripts);
  }
  if (ch.token || ch.wsUrl) {
    badTokenFor = null; backoff = 1000;
    if (ws) { try { ws.close(1000); } catch (_) {} }
    connect();
  }
});
chrome.tabs.onRemoved.addListener((id) => { dropTab(id); tabStats.delete(id); });
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  const entry = tabStats.get(tabId);
  if (!entry) return;
  if (changeInfo.url) {
    let newOrigin = null;
    try { newOrigin = new URL(changeInfo.url).origin; } catch (_) {}
    if (newOrigin !== entry.origin) {
      tabStats.delete(tabId);
      return;
    }
  }
  if (changeInfo.status === 'loading' && Date.now() - entry.helloTs > 500) {
    tabStats.delete(tabId);
  }
});
chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === 'gs-keep') { pruneAndSyncAlarms(); connect(); }
  else if (a.name.startsWith(TTL_ALARM_PREFIX)) { disarmOrigin(a.name.slice(TTL_ALARM_PREFIX.length)); }
});
chrome.runtime.onInstalled.addListener(() => { pruneAndSyncAlarms().then(syncScripts); connect(); });
chrome.runtime.onStartup.addListener(() => {
  sessionUnlocked.clear();
  sessionUnlockLoaded = true;
  sessionUnlockPromise = null;
  tabStats.clear();
  try { chrome.storage.session.remove(SESSION_UNLOCK_KEY); } catch (_) {}
  pruneAndSyncAlarms().then(syncScripts);
  connect();
});

chrome.alarms.create('gs-keep', { periodInMinutes: 0.5 });   // đánh thức SW + reconnect nếu rớt
pruneAndSyncAlarms().then(syncScripts);
connect();