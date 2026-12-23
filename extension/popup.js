'use strict';
const { SNIFF_TTL_MS, isHardBlocked, isCautionSite, ttlAlarmName, isExpired, remainingMinutes } = GhostSafety;
const $ = (id) => document.getElementById(id);
const DEFAULTS = { token: '', wsUrl: 'ws://127.0.0.1:8765', origins: {} };
const LABEL = { connected: 'đã kết nối', connecting: 'đang kết nối…', disconnected: 'mất kết nối', no_token: 'chưa có token', bad_token: 'sai token', bad_url: 'URL không hợp lệ' };
const patternOf = (origin) => { const u = new URL(origin); return u.protocol + '//' + u.hostname + '/*'; };
const isLoopbackWs = (s) => { try { const u = new URL(s); return u.protocol === 'ws:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost'); } catch (_) { return false; } };
const say = (t) => { $('msg').textContent = t || ''; };

const state = { tab: null, origin: null, cfg: DEFAULTS, editingCfg: false };
const hasSavedCfg = (cfg) => !!(cfg && typeof cfg.wsUrl === 'string' && cfg.wsUrl.trim() && typeof cfg.token === 'string' && cfg.token.trim());

async function load() {
  const [t] = await chrome.tabs.query({ active: true, currentWindow: true });
  state.tab = t || null;
  state.origin = null;
  try { const u = new URL(t.url); if (u.protocol === 'http:' || u.protocol === 'https:') state.origin = u.origin; } catch (_) {}
  state.cfg = await chrome.storage.local.get(DEFAULTS);
  const sess = await chrome.storage.session.get(['status', 'acks']);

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
  const blocked = !!(state.origin && isHardBlocked(state.origin));
  const caution = !!(state.origin && !blocked && isCautionSite(state.origin));
  const site = state.origin ? state.cfg.origins[state.origin] : null;
  const on = !!(!blocked && site && !isExpired(site));

  $('toggle').disabled = !state.origin || blocked;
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
  if (blocked) {
    guardEl.hidden = false;
    guardEl.className = 'guard guard-danger';
    guardEl.textContent = 'Trang nhạy cảm (AI/Bank/Auth): đã khóa tự động để bảo vệ tài khoản.';
  } else if (caution) {
    guardEl.hidden = false;
    guardEl.className = 'guard guard-warn';
    guardEl.textContent = 'Lưu ý: Nên dùng tab ẩn danh hoặc tài khoản phụ khi replay trên trang này.';
  } else {
    guardEl.hidden = true;
    guardEl.className = 'guard';
    guardEl.textContent = '';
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

$('toggle').addEventListener('click', async () => {
  const origin = state.origin;
  if (!origin || isHardBlocked(origin)) return;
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