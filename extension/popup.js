'use strict';
const { SNIFF_TTL_MS, evaluateSafety, isCautionSite, ttlAlarmName, isExpired, remainingMinutes } = GhostSafety;
const $ = (id) => document.getElementById(id);
const DEFAULTS = { token: '', wsUrl: 'ws://127.0.0.1:8765', origins: {} };
const LABEL = { connected: 'đã kết nối', connecting: 'đang kết nối…', disconnected: 'mất kết nối', no_token: 'chưa có token', bad_token: 'sai token', bad_url: 'URL không hợp lệ' };
const DROP_REASON_LABELS = [
  ['non_json', 'non-JSON'],
  ['cross_site', 'cross-site'],
  ['ignored_noise', 'nhiễu/tracker'],
  ['too_large', 'quá lớn'],
  ['bridge_offline', 'bridge offline'],
  ['ws_capped', 'WS chạm trần'],
  ['other_dropped', 'khác'],
];
const EMPTY_STATS = { captured: 0, cross_site: 0, non_json: 0, ignored_noise: 0, too_large: 0, bridge_offline: 0, ws_capped: 0, ws_sessions: 0, ws_frames: 0, other_dropped: 0 };
const patternOf = (origin) => { const u = new URL(origin); return u.protocol + '//' + u.hostname + '/*'; };
const isLoopbackWs = (s) => { try { const u = new URL(s); return u.protocol === 'ws:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost'); } catch (_) { return false; } };
const say = (t) => { $('msg').textContent = t || ''; };

const state = {
  tab: null,
  tabUrl: null,
  origin: null,
  cfg: DEFAULTS,
  editingCfg: false,
  safety: { blocked: false, severity: 'none', reason: '', matchedRule: null },
  sessionUnlocked: false,
  stats: EMPTY_STATS,
};
const hasSavedCfg = (cfg) => !!(cfg && typeof cfg.wsUrl === 'string' && cfg.wsUrl.trim() && typeof cfg.token === 'string' && cfg.token.trim());

async function load() {
  const [t] = await chrome.tabs.query({ active: true, currentWindow: true });
  state.tab = t || null;
  state.tabUrl = null;
  state.origin = null;
  try {
    const u = new URL(t.url);
    if (u.protocol === 'http:' || u.protocol === 'https:') {
      state.origin = u.origin;
      state.tabUrl = u.href;
    }
  } catch (_) {}
  state.cfg = await chrome.storage.local.get(DEFAULTS);
  const sess = await chrome.storage.session.get(['status', 'acks']);

  const safety = state.tabUrl
    ? evaluateSafety(state.tabUrl)
    : { blocked: false, severity: 'none', reason: '', matchedRule: null };
  state.safety = safety;

  let sessionUnlocked = false;
  if (state.origin) {
    try {
      const r = await chrome.runtime.sendMessage({ __gs: 'get_session_unlock', origin: state.origin });
      sessionUnlocked = !!(r && r.unlocked);
    } catch (_) {}
  }
  state.sessionUnlocked = sessionUnlocked;

  let stats = EMPTY_STATS;
  if (state.origin && state.tab && state.tab.id != null) {
    try {
      const sr = await chrome.runtime.sendMessage({ __gs: 'get_tab_stats', tabId: state.tab.id });
      if (sr && sr.stats) stats = sr.stats;
    } catch (_) {}
  }
  state.stats = stats;

  const cfgLocked = hasSavedCfg(state.cfg) && !state.editingCfg;
  if (!state.editingCfg) {
    $('wsUrl').value = state.cfg.wsUrl;
    $('token').value = state.cfg.token;
  }
  $('wsUrl').disabled = cfgLocked;
  $('token').disabled = cfgLocked;
  $('save').textContent = cfgLocked ? 'Mở khóa để sửa' : 'Lưu';
  const st = sess.status || 'unknown';
  $('status').textContent = LABEL[st] || st;

  $('origin').textContent = state.origin || 'Trang này không hỗ trợ';
  const effectiveBlocked = !!(safety.blocked && !sessionUnlocked);
  const caution = !!(state.origin && !safety.blocked && isCautionSite(state.origin));
  const site = state.origin ? state.cfg.origins[state.origin] : null;
  const on = !!(!effectiveBlocked && site && !isExpired(site));

  $('toggle').disabled = !state.origin || effectiveBlocked;
  $('toggle').textContent = on ? 'Tắt sniff cho site này' : 'Bật sniff cho site này';
  $('unsafe').disabled = !on;
  $('unsafe').checked = on && !!site.allowUnsafe;

  const ttlEl = $('ttl');
  if (on) {
    const mins = remainingMinutes(site);
    ttlEl.hidden = false;
    ttlEl.textContent = mins != null ? 'Đang bật (tự tắt sau ' + mins + 'p)' : 'Đang bật';
  } else {
    ttlEl.hidden = true;
    ttlEl.textContent = '';
  }

  const guardEl = $('guard');
  const unlockRow = $('unlockRow');
  const unlockCb = $('unlockSession');
  const unlockLabel = $('unlockLabel');
  if (safety.blocked) {
    guardEl.hidden = false;
    guardEl.className = 'guard guard-danger';
    if (safety.severity === 'hard') {
      guardEl.textContent = 'Trang nhạy cảm lõi (' + safety.reason + '): đã khóa tự động để bảo vệ tài khoản.';
      unlockRow.className = 'unlock-row unlock-hard';
      unlockLabel.textContent = 'Cảnh báo trang nhạy cảm lõi: Tôi xác nhận trang này an toàn - mở khóa tạm (chỉ phiên này, không lưu vĩnh viễn)';
    } else {
      guardEl.textContent = 'Trang nhạy cảm (' + safety.reason + '): đã khóa tự động để bảo vệ tài khoản.';
      unlockRow.className = 'unlock-row';
      unlockLabel.textContent = 'Tôi xác nhận trang này an toàn - mở khóa tạm (chỉ phiên này)';
    }
    unlockRow.hidden = false;
    unlockRow.style.display = '';
    unlockCb.checked = sessionUnlocked;
  } else if (caution) {
    guardEl.hidden = false;
    guardEl.className = 'guard guard-warn';
    guardEl.textContent = 'Lưu ý: Nên dùng tab ẩn danh hoặc tài khoản phụ khi replay trên trang này.';
    unlockRow.hidden = true;
    unlockRow.style.display = 'none';
    unlockLabel.textContent = '';
    unlockCb.checked = false;
  } else {
    guardEl.hidden = true;
    guardEl.className = 'guard';
    guardEl.textContent = '';
    unlockRow.hidden = true;
    unlockRow.style.display = 'none';
    unlockLabel.textContent = '';
    unlockCb.checked = false;
  }

  const statsEl = $('stats');
  const statsSummary = $('statsSummary');
  const statsWs = $('statsWs');
  const statsReasons = $('statsReasons');
  if (state.origin && state.tab && state.tab.id != null) {
    const captured = stats.captured | 0;
    const wsSessions = stats.ws_sessions | 0;
    const wsFrames = stats.ws_frames | 0;
    const reasonParts = [];
    let totalDropped = 0;
    for (const [key, label] of DROP_REASON_LABELS) {
      const count = stats[key] | 0;
      if (count > 0) {
        totalDropped += count;
        reasonParts.push(count + ' ' + label);
      }
    }
    statsEl.hidden = false;
    statsSummary.textContent = 'Đã bắt: ' + captured + ' gói | Đã bỏ: ' + totalDropped + ' gói';
    if (wsSessions > 0 || wsFrames > 0) {
      statsWs.hidden = false;
      statsWs.textContent = 'WS/SSE: ' + wsSessions + ' phiên (' + wsFrames + ' frames)';
    } else {
      statsWs.hidden = true;
      statsWs.textContent = '';
    }
    if (totalDropped > 0) {
      statsReasons.hidden = false;
      statsReasons.textContent = 'Lý do bỏ: ' + reasonParts.join(', ');
    } else {
      statsReasons.hidden = true;
      statsReasons.textContent = '';
    }
  } else {
    statsEl.hidden = true;
    statsSummary.textContent = '';
    statsWs.hidden = true;
    statsWs.textContent = '';
    statsReasons.hidden = true;
    statsReasons.textContent = '';
  }

  const ul = $('drift');
  ul.textContent = '';
  const bad = Object.values(sess.acks || {}).filter((a) => a.status !== 'OK').slice(-6);
  if (!bad.length) { const li = document.createElement('li'); li.textContent = 'không có'; ul.appendChild(li); }
  for (const a of bad) {
    const li = document.createElement('li');
    li.textContent = a.status + ' ' + a.score.toFixed(2) + '  ' + a.path;   // textContent: path đến từ server, không chèn HTML
    ul.appendChild(li);
  }
}

$('unlockSession').addEventListener('change', async (e) => {
  const origin = state.origin;
  if (!origin) return;
  try {
    await chrome.runtime.sendMessage({ __gs: 'set_session_unlock', origin, unlocked: !!e.target.checked });
  } catch (_) {}
  await load();
});

$('toggle').addEventListener('click', async () => {
  const origin = state.origin;
  if (!origin || (state.safety && state.safety.blocked && !state.sessionUnlocked)) return;
  const site = state.cfg.origins[origin];
  const on = !!(site && !isExpired(site));
  const origins = Object.assign({}, state.cfg.origins);
  if (!on) {
    // gọi permissions.request đầu tiên, ngay trong cú click (cần user gesture)
    let ok = false;
    try { ok = await chrome.permissions.request({ origins: [patternOf(origin)] }); } catch (e) { say(String(e.message || e)); return; }
    if (!ok) { say('Chưa được cấp quyền truy cập site.'); return; }
    const expiresAt = Date.now() + SNIFF_TTL_MS;
    origins[origin] = { allowUnsafe: false, expiresAt };
    await chrome.storage.local.set({ origins });
    try { chrome.alarms.create(ttlAlarmName(origin), { when: expiresAt }); } catch (_) {}
  } else {
    delete origins[origin];
    await chrome.storage.local.set({ origins });
    try { await chrome.alarms.clear(ttlAlarmName(origin)); } catch (_) {}
    try { await chrome.permissions.remove({ origins: [patternOf(origin)] }); } catch (_) {}
    try { await chrome.runtime.sendMessage({ __gs: 'set_session_unlock', origin, unlocked: false }); } catch (_) {}
  }
  say('');
  try { await chrome.runtime.sendMessage({ __gs: 'sync_scripts' }); } catch (_) {}
  if (state.tab && state.tab.id != null) chrome.tabs.reload(state.tab.id);   // doi background dang ky xong hook roi moi reload
  load();
});

$('unsafe').addEventListener('change', async (e) => {
  const origin = state.origin;
  if (!origin || !state.cfg.origins[origin]) return;
  if (e.target.checked && !confirm('Cho phép server replay POST/PUT/DELETE bằng phiên đăng nhập của bạn trên site này?')) {
    e.target.checked = false; return;
  }
  const origins = Object.assign({}, state.cfg.origins);
  origins[origin] = Object.assign({}, origins[origin], { allowUnsafe: e.target.checked });
  await chrome.storage.local.set({ origins });
  if (state.tab && state.tab.id != null) chrome.tabs.reload(state.tab.id);   // để page_hook nhận cấu hình mới
});

$('save').addEventListener('click', async () => {
  if (hasSavedCfg(state.cfg) && !state.editingCfg) {
    state.editingCfg = true;
    $('wsUrl').disabled = false;
    $('token').disabled = false;
    $('save').textContent = 'Lưu';
    $('token').focus();
    return;
  }
  const wsUrl = $('wsUrl').value.trim();
  if (!isLoopbackWs(wsUrl)) { say('WS URL phải là ws://127.0.0.1:<port> hoặc ws://localhost:<port>'); return; }
  await chrome.storage.local.set({ wsUrl, token: $('token').value.trim() });
  state.editingCfg = false;
  say('');
  await load();
  setTimeout(load, 600);
});

chrome.storage.onChanged.addListener((ch, area) => {
  if (area === 'session' || (area === 'local' && ch.origins)) load();
});
setInterval(load, 15000);
load();