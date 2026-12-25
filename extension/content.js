// content.js — ISOLATED world, document_start. Chỉ làm cầu nối page_hook <-> background.
(() => {
  'use strict';
  const ORIGIN = location.origin;
  if (ORIGIN === 'null' || window.__gsContent) return;
  try { Object.defineProperty(window, '__gsContent', { value: 1 }); } catch (_) { return; }

  const pending = new Map();            // req_id -> sendResponse của chrome.tabs.sendMessage
  const toPage = (msg) => { try { window.postMessage({ __gs: 'cmd', msg }, ORIGIN); } catch (_) {} };

  async function bootstrap() {
    let c = { sniff: false, allowUnsafe: false };
    try {
      const r = await chrome.runtime.sendMessage({ __gs: 'hello' });
      if (r && r.sniff) c = { sniff: true, allowUnsafe: !!r.allowUnsafe };
    } catch (_) {}
    toPage({ t: 'config', sniff: c.sniff, allowUnsafe: c.allowUnsafe });
    toPage({ t: 'ready' });
  }

  // page_hook -> extension
  window.addEventListener('message', (e) => {
    if (e.source !== window || e.origin !== ORIGIN) return;
    const d = e.data;
    if (!d || d.__gs !== 'page' || !d.msg) return;
    const m = d.msg;
    if (m.t === 'hello') { bootstrap(); return; }       // page_hook khởi động sau content.js
    if (m.t === 'replay_result') {
      const send = pending.get(m.req_id);
      if (send) { pending.delete(m.req_id); send(m); }
      return;
    }
    if (m.t === 'dropped' && typeof m.reason === 'string') {
      try { const p = chrome.runtime.sendMessage({ __gs: 'dropped', reason: m.reason }); if (p && p.catch) p.catch(() => {}); } catch (_) {}
      return;
    }
    if (m.t === 'captured') {
      try { const p = chrome.runtime.sendMessage({ __gs: 'captured', msg: m }); if (p && p.catch) p.catch(() => {}); } catch (_) {}
      return;
    }
    if (m.t === 'ws_event') {
      try { const p = chrome.runtime.sendMessage({ __gs: 'ws_event', msg: m }); if (p && p.catch) p.catch(() => {}); } catch (_) {}
      return;
    }
    if (m.t === 'ws_frames') {
      try { const p = chrome.runtime.sendMessage({ __gs: 'ws_frames', msg: m }); if (p && p.catch) p.catch(() => {}); } catch (_) {}
    }
  });

  // extension -> page_hook (replay)
  chrome.runtime.onMessage.addListener((req, _sender, sendResponse) => {
    if (!req || req.__gs !== 'replay' || !req.msg) return;
    const m = req.msg;
    pending.set(m.req_id, sendResponse);
    toPage(Object.assign({}, m, { t: 'replay' }));
    setTimeout(() => {
      const s = pending.get(m.req_id);
      if (s) { pending.delete(m.req_id); s({ t: 'replay_result', req_id: m.req_id, status: 0, body: null, error: 'page_timeout' }); }
    }, 30000);
    return true;                                         // giữ kênh mở cho sendResponse bất đồng bộ
  });

  bootstrap();                                           // page_hook khởi động trước content.js
})();