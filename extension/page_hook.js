// page_hook.js — MAIN world, document_start. Không có chrome.* API ở đây.
// Giá trị secret (Authorization / CSRF) chỉ nằm trong RAM của tab này hoặc được đọc lại từ nguồn của nó.
// Chúng KHÔNG BAO GIỜ được post ra khỏi file này.
(() => {
  'use strict';
  const ORIGIN = location.origin;
  if (ORIGIN === 'null' || window.__gsHook) return;
  try { Object.defineProperty(window, '__gsHook', { value: 1 }); } catch (_) { return; }

  // ---------------------------------------------------------------- constants
  const MAX_RES = 512 * 1024, MAX_REQ = 64 * 1024, MAX_REPLAY = 2 * 1024 * 1024;
  const SECRET_KEY = /(token|secret|passw|authorization|api[_-]?key|cookie|session|jwt|bearer|otp|csrf|xsrf)/i;
  const AUTH_HEADERS = new Set(['authorization', 'x-csrf-token', 'x-xsrf-token', 'csrf-token', 'x-csrftoken', 'x-api-key']);
  const TOKENISH = /(auth|token|csrf|xsrf|session|key|jwt)/i;
  const BENIGN = /^(x-request-id|x-correlation-id|x-trace-id|x-requested-with|x-b3-.*|x-datadog-.*|x-amzn-trace-id|x-client-trace-id|x-forwarded-.*|x-.*-request-id|x-.*-trace-id|x-.*-correlation-id)$/i;
  const SAFE_REQ_HEADERS = ['accept', 'content-type', 'x-requested-with'];
  const FORBIDDEN = /^(cookie|host|origin|referer|user-agent|content-length|connection|accept-encoding|sec-.*|proxy-.*)$/i;
  const SIGN_Q = /^(x-bogus|a_bogus|mstoken|verifyfp|s_v_web_id|_signature|signature|sign|_sign|sig)$/i;
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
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

  // ---------------------------------------------------------------- state
  const nativeFetch = window.fetch;
  const XP = XMLHttpRequest.prototype;
  const nativeOpen = XP.open, nativeSet = XP.setRequestHeader, nativeSend = XP.send;
  const cfg = { sniff: true, allowUnsafe: false };
  let ready = false;
  const queue = [];
  const ram = new Map();            // headerName -> latest value (chỉ khi KHÔNG tìm được nguồn)
  const pointers = new Map();       // headerName -> {source,key,path,prefix,decode}
  const seen = new Map();           // headerName -> hash giá trị gần nhất (phát hiện đổi)
  const hist = new Map();           // headerName -> 6 hash gần nhất, tính theo REQUEST
  const volatile = new Set();       // header đổi ở mọi request (nonce/HMAC) và không có nguồn
  const endpointHdrs = new Map();   // quickKey -> Set(header names tracked)
  const suppress = new Set();       // "METHOD url": request do chính replay phát ra
  const rate = new Map();

  // ---------------------------------------------------------------- plumbing
  function post(msg) {
    if (!ready) { queue.push(msg); if (queue.length > 200) queue.shift(); return; }
    try { window.postMessage({ __gs: 'page', msg }, ORIGIN); } catch (_) {}
  }
  function flush() { while (queue.length) post(queue.shift()); }

  function safeURL(u) { try { return new URL(u, location.href); } catch (_) { return null; } }
  function h32(s) { let h = 5381; for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) | 0; return h; }
  function allow(key, free, gapMs) {
    const now = Date.now();
    let r = rate.get(key);
    if (!r) {
      if (rate.size > 500) rate.delete(rate.keys().next().value);
      r = { n: 0, ts: 0 }; rate.set(key, r);
    }
    if (r.n < free || now - r.ts >= gapMs) { r.n++; r.ts = now; return true; }
    return false;
  }
  function disguise(fake, real) {
    try {
      const src = Function.prototype.toString.call(real);
      Object.defineProperty(fake, 'toString', { value: function toString() { return src; }, configurable: true, writable: true });
      Object.defineProperty(fake, 'name', { value: real.name, configurable: true });
      Object.defineProperty(fake, 'length', { value: real.length, configurable: true });
    } catch (_) {}
    return fake;
  }

  // ---------------------------------------------------------------- redaction
  function redact(v, depth) {
    depth = depth || 0;
    if (v === null || typeof v !== 'object') return (typeof v === 'string' && v.length > 2000) ? v.slice(0, 2000) : v;
    if (depth > 12) return null;
    if (Array.isArray(v)) return v.slice(0, 50).map((x) => redact(x, depth + 1));
    const out = {}; let n = 0;
    for (const k of Object.keys(v)) {
      if (++n > 300) break;
      const x = v[k];
      out[k] = (typeof x === 'string' && SECRET_KEY.test(k)) ? '[REDACTED]' : redact(x, depth + 1);
    }
    return out;
  }
  function redactUrl(u) {
    const c = new URL(u.href);
    for (const k of Array.from(c.searchParams.keys())) if (SECRET_KEY.test(k)) c.searchParams.set(k, 'REDACTED');
    c.hash = '';
    return c.href;
  }
  function reqBodyOut(body) {
    if (typeof body !== 'string' || !body || body.length > MAX_REQ) return null;
    const c = body.charCodeAt(0);
    if (c !== 123 && c !== 91) return null;                // chỉ '{' hoặc '['
    try { return redact(JSON.parse(body)); } catch (_) { return null; }
  }
  function safeHeaders(h) {
    const out = {};
    for (const k of SAFE_REQ_HEADERS) if (typeof h[k] === 'string') out[k] = h[k];
    return out;
  }

  // ---------------------------------------------------------------- endpoint key (rút gọn; server mới là bên chuẩn hóa thật)
  function gqlOp(u, body) {
    try {
      let d = null;
      if (typeof body === 'string' && body && (body[0] === '{' || body[0] === '[')) d = JSON.parse(body);
      else if (/(^|\/)(graphql|gql)(\/|$)/i.test(u.pathname)) d = { operationName: u.searchParams.get('operationName'), query: u.searchParams.get('query') };
      if (Array.isArray(d)) d = d[0];
      if (!d || typeof d !== 'object') return '';
      if (d.operationName) return String(d.operationName);
      const m = typeof d.query === 'string' && /^\s*(?:query|mutation|subscription)\s+([A-Za-z_]\w*)/.exec(d.query);
      return m ? m[1] : '';
    } catch (_) { return ''; }
  }
  function segKey(s) { return (UUID_RE.test(s) || /^[0-9a-f]{16,}$/i.test(s) || /\d{4,}/.test(s)) ? '{id}' : s; }
  function quickKey(method, u, body) {
    const op = gqlOp(u, body);
    return method + ' ' + u.origin + '/' + u.pathname.split('/').filter(Boolean).map(segKey).join('/') + (op ? '#' + op : '');
  }

  // ---------------------------------------------------------------- auth: truy nguồn, giữ RAM, phát hiện nonce/HMAC
  function safeStore(name) { try { return window[name]; } catch (_) { return null; } }
  function splitScheme(raw) {
    const m = /^([A-Za-z][\w-]*\s)(.+)$/.exec(raw);
    return m ? { scheme: m[1], token: m[2] } : { scheme: '', token: raw };
  }
  function jsonFind(o, target, path, depth) {
    if (depth > 6 || o === null || typeof o !== 'object') return null;
    for (const k of Object.keys(o)) {
      const v = o[k];
      if (typeof v === 'string') { if (v === target) return path.concat(k); }
      else { const r = jsonFind(v, target, path.concat(k), depth + 1); if (r) return r; }
    }
    return null;
  }
  function scanStore(store, name, raw, token, scheme) {
    if (!store) return null;
    try {
      const n = Math.min(store.length, 300);
      for (let i = 0; i < n; i++) {
        const key = store.key(i);
        const v = store.getItem(key);
        if (!v || v.length > 50000) continue;
        if (v === token) return { source: name, key, path: null, prefix: scheme };
        if (v === raw) return { source: name, key, path: null, prefix: '' };
        if (v[0] === '{' || v[0] === '[') {
          let o; try { o = JSON.parse(v); } catch (_) { continue; }
          let p = jsonFind(o, token, [], 0); if (p) return { source: name, key, path: p, prefix: scheme };
          p = jsonFind(o, raw, [], 0); if (p) return { source: name, key, path: p, prefix: '' };
        }
      }
    } catch (_) {}
    return null;
  }
  function readCookies() {
    const out = {};
    try {
      for (const part of document.cookie.split('; ')) {
        const i = part.indexOf('=');
        if (i > 0) out[part.slice(0, i)] = part.slice(i + 1);
      }
    } catch (_) {}
    return out;
  }
  function dec(s) { try { return decodeURIComponent(s); } catch (_) { return s; } }
  function scanCookies(raw, token, scheme) {
    const c = readCookies();
    for (const key of Object.keys(c)) {
      const rv = c[key], dv = dec(rv);
      if (rv === token || dv === token) return { source: 'cookie', key, decode: dv === token && rv !== token, prefix: scheme };
      if (rv === raw || dv === raw) return { source: 'cookie', key, decode: dv === raw && rv !== raw, prefix: '' };
    }
    return null;
  }
  function findPointer(value) {
    const { scheme, token } = splitScheme(value);
    if (token.length < 8) return null;                      // quá ngắn: dễ khớp nhầm
    return scanStore(safeStore('localStorage'), 'localStorage', value, token, scheme)
        || scanStore(safeStore('sessionStorage'), 'sessionStorage', value, token, scheme)
        || scanCookies(value, token, scheme);
  }
  function resolvePointer(p) {
    try {
      if (p.source === 'cookie') {
        const c = readCookies()[p.key];
        return c == null ? null : p.prefix + (p.decode ? dec(c) : c);
      }
      const store = safeStore(p.source);
      let v = store && store.getItem(p.key);
      if (v == null) return null;
      if (p.path) {
        let o = JSON.parse(v);
        for (const k of p.path) o = (o == null) ? undefined : o[k];
        if (typeof o !== 'string') return null;
        v = o;
      }
      return p.prefix + v;
    } catch (_) { return null; }
  }
  function freshHeader(name) {
    const p = pointers.get(name);
    if (p) { const v = resolvePointer(p); if (v != null) return v; }
    return ram.has(name) ? ram.get(name) : null;
  }
  function isCandidate(n) { return AUTH_HEADERS.has(n) || (n.startsWith('x-') && !BENIGN.test(n)); }

  function updateAuth(name, value) {
    const h = h32(value);
    if (seen.get(name) !== h) {                              // giá trị vừa đổi -> dò nguồn (rẻ vì hiếm)
      seen.set(name, h);
      let ptr = null;
      if (!volatile.has(name) && (AUTH_HEADERS.has(name) || TOKENISH.test(name))) ptr = findPointer(value);
      if (ptr) { pointers.set(name, ptr); ram.delete(name); }
      else { pointers.delete(name); ram.set(name, value); }
    }
    const a = hist.get(name) || [];                          // lịch sử theo REQUEST, không theo lần đổi
    a.push(h); if (a.length > 6) a.shift(); hist.set(name, a);
    const distinct = new Set(a).size;
    if (a.length === 6 && distinct === 6 && value.length >= 16 && !pointers.has(name)) volatile.add(name);
    else if (pointers.has(name) || distinct <= 3) volatile.delete(name);
  }
  function trackRequest(qk, u, headers) {
    if (u.origin !== ORIGIN) return;                         // chỉ same-origin (replay cũng chỉ same-origin)
    let set = endpointHdrs.get(qk);
    for (const n of Object.keys(headers)) {
      if (!isCandidate(n)) continue;
      const v = headers[n];
      if (typeof v !== 'string' || !v) continue;
      updateAuth(n, v);
      if (!set) {
        if (endpointHdrs.size > 500) endpointHdrs.delete(endpointHdrs.keys().next().value);
        endpointHdrs.set(qk, set = new Set());
      }
      set.add(n);
    }
  }
  function isUnreplayable(qk, u) {
    const s = endpointHdrs.get(qk);
    if (s) for (const n of s) if (volatile.has(n)) return true;
    for (const k of u.searchParams.keys()) if (SIGN_Q.test(k)) return true;
    return false;
  }

  function isNoiseUrl(u) {
    if (!u || (u.protocol !== 'http:' && u.protocol !== 'https:')) return true;
    const host = (u.hostname || '').toLowerCase().replace(/\.$/, '');
    for (let i = 0; i < TRACKER_DOMAINS.length; i++) {
      const d = TRACKER_DOMAINS[i];
      if (host === d || host.endsWith('.' + d)) return true;
    }
    return STATIC_EXT_RE.test(u.pathname || '');
  }

  function emitDrop(reason) {
    post({ t: 'dropped', reason });
  }

  // ---------------------------------------------------------------- sniff
  function emit(meta, u, qk, status, resBody) {
    post({
      t: 'captured',
      method: meta.method,
      url: redactUrl(u),
      status,
      req_body: reqBodyOut(meta.body),
      res_body: resBody,                                     // null cho 401/403
      unreplayable: isUnreplayable(qk, u),
      req_headers: safeHeaders(meta.headers)
    });
  }
  function finish(meta, u, qk, status, text) {
    if (!text) { emitDrop('other_dropped'); return; }
    if (text.length > MAX_RES) { emitDrop('too_large'); return; }
    let body; try { body = JSON.parse(text); } catch (_) { emitDrop('non_json'); return; }
    emit(meta, u, qk, status, redact(body));
  }

  function describeFetch(input, init) {
    const isReq = typeof Request !== 'undefined' && input instanceof Request;
    const method = String((init && init.method) || (isReq ? input.method : 'GET')).toUpperCase();
    const abs = new URL(isReq ? input.url : String(input), location.href).href;
    if (suppress.has(method + ' ' + abs)) return null;
    const headers = {};
    if (isReq) input.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
    if (init && init.headers) new Headers(init.headers).forEach((v, k) => { headers[k.toLowerCase()] = v; });
    return { method, url: abs, headers, body: (init && typeof init.body === 'string') ? init.body : undefined };
  }
  function handleFetchResponse(meta, res) {
    const u = safeURL(meta.url); if (!u) return;
    const qk = quickKey(meta.method, u, meta.body);
    const status = res.status;
    if (status < 400) trackRequest(qk, u, meta.headers);
    if (status === 401 || status === 403) { if (allow(qk + '|auth', 1, 30000)) emit(meta, u, qk, status, null); return; }
    if (isNoiseUrl(u)) { emitDrop('ignored_noise'); return; }
    if (status < 200 || status >= 300) { emitDrop('other_dropped'); return; }
    if (!/json/i.test(res.headers.get('content-type') || '')) { emitDrop('non_json'); return; }
    if ((+res.headers.get('content-length') || 0) > MAX_RES) { emitDrop('too_large'); return; }
    if (!allow(qk, 8, 60000)) { emitDrop('other_dropped'); return; }                        // 8 mẫu đầu, sau đó 1 mẫu/phút/endpoint (đủ nuôi drift)
    let clone; try { clone = res.clone(); } catch (_) { emitDrop('other_dropped'); return; }
    clone.text().then((t) => finish(meta, u, qk, status, t), () => { emitDrop('other_dropped'); });
  }
  function hookedFetch(input, init) {
    let meta = null;
    try { if (cfg.sniff) meta = describeFetch(input, init); } catch (_) {}
    const p = nativeFetch.apply(this, arguments);
    if (meta) p.then((res) => { try { handleFetchResponse(meta, res); } catch (_) {} }, () => {});
    return p;                                                // trả đúng promise gốc, không can thiệp
  }

  const xhrMeta = new WeakMap();
  function handleXhr(xhr, meta) {
    const u = safeURL(meta.url); if (!u) return;
    const status = xhr.status; if (!status) { emitDrop('other_dropped'); return; }
    const qk = quickKey(meta.method, u, meta.body);
    if (status < 400) trackRequest(qk, u, meta.headers);
    if (status === 401 || status === 403) { if (allow(qk + '|auth', 1, 30000)) emit(meta, u, qk, status, null); return; }
    if (isNoiseUrl(u)) { emitDrop('ignored_noise'); return; }
    if (status < 200 || status >= 300) { emitDrop('other_dropped'); return; }
    if (!/json/i.test(xhr.getResponseHeader('content-type') || '')) { emitDrop('non_json'); return; }
    if (!allow(qk, 8, 60000)) { emitDrop('other_dropped'); return; }
    let text = null;
    try {
      if (xhr.responseType === '' || xhr.responseType === 'text') text = xhr.responseText;
      else if (xhr.responseType === 'json') text = JSON.stringify(xhr.response);
    } catch (_) {}
    if (text) finish(meta, u, qk, status, text);
    else emitDrop('other_dropped');
  }

  // ---------------------------------------------------------------- replay (same-origin, "tay trong")
  async function doReplay(m) {
    const rid = m.req_id;
    const fail = (error) => post({ t: 'replay_result', req_id: rid, status: 0, body: null, error });
    try {
      const u = new URL(m.url, location.href);
      if (u.origin !== ORIGIN) return fail('cross_origin');
      const method = String(m.method || 'GET').toUpperCase();
      if (method !== 'GET' && method !== 'HEAD' && !cfg.allowUnsafe) return fail('unsafe_method_blocked');

      let body;
      if (m.body != null) body = (typeof m.body === 'string') ? m.body : JSON.stringify(m.body);
      if (method === 'GET' || method === 'HEAD') body = undefined;

      const headers = new Headers();
      for (const [k, v] of Object.entries(m.headers || {})) {
        const lk = k.toLowerCase();
        if (AUTH_HEADERS.has(lk) || FORBIDDEN.test(lk)) continue;   // server không được tự cấp auth
        try { headers.set(lk, String(v)); } catch (_) {}
      }
      if (body !== undefined && typeof m.body !== 'string' && !headers.has('content-type')) headers.set('content-type', 'application/json');

      const via = m.via === 'page' ? 'page' : 'native';
      if (via === 'native') for (const k of u.searchParams.keys()) if (SIGN_Q.test(k)) return fail('unreplayable:query_signature');

      const qk = quickKey(method, u, body);
      const names = endpointHdrs.get(qk) || new Set(Array.from(AUTH_HEADERS).filter((n) => pointers.has(n) || ram.has(n)));
      for (const n of names) {
        if (volatile.has(n)) { if (via === 'native') return fail('unreplayable:' + n); continue; }
        const val = freshHeader(n);
        if (val != null) headers.set(n, val);
      }

      const key = method + ' ' + u.href;
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), 20000);
      let res;
      try {
        if (via === 'page') suppress.add(key);
        const f = via === 'page' ? window.fetch : nativeFetch;
        res = await f.call(window, u.href, { method, headers, body, credentials: 'include', cache: 'no-store', redirect: 'error', signal: ac.signal });
      } catch (e) {
        return fail(ac.signal.aborted ? 'timeout' : 'fetch_error: ' + (e && e.message || e));
      } finally { clearTimeout(timer); suppress.delete(key); }

      if (safeURL(res.url) && safeURL(res.url).origin !== ORIGIN) return fail('redirected_cross_origin');
      const text = await res.text();
      if (text.length > MAX_REPLAY) return fail('response_too_large');
      let out = text;
      try { out = JSON.parse(text); } catch (_) {}
      const challenge = res.headers.get('cf-mitigated') ? 'bot_challenge' : null;
      post({ t: 'replay_result', req_id: rid, status: res.status, body: out, error: challenge });
    } catch (e) { fail('replay_error: ' + (e && e.message || e)); }
  }

  // ---------------------------------------------------------------- install
  window.addEventListener('message', (e) => {
    if (e.source !== window || e.origin !== ORIGIN) return;
    const d = e.data;
    if (!d || d.__gs !== 'cmd' || !d.msg) return;
    const m = d.msg;
    if (m.t === 'config') { cfg.sniff = m.sniff !== false; cfg.allowUnsafe = !!m.allowUnsafe; }
    else if (m.t === 'ready') { ready = true; flush(); }
    else if (m.t === 'replay') doReplay(m);
  });

  if (typeof nativeFetch === 'function') window.fetch = disguise(hookedFetch, nativeFetch);

  XP.open = disguise(function open(method, url) {
    try { xhrMeta.set(this, { method: String(method).toUpperCase(), url: String(url), headers: {}, body: undefined }); } catch (_) {}
    return nativeOpen.apply(this, arguments);
  }, nativeOpen);
  XP.setRequestHeader = disguise(function setRequestHeader(k, v) {
    try { const m = xhrMeta.get(this); if (m) m.headers[String(k).toLowerCase()] = String(v); } catch (_) {}
    return nativeSet.apply(this, arguments);
  }, nativeSet);
  XP.send = disguise(function send(body) {
    try {
      const m = xhrMeta.get(this);
      if (m && cfg.sniff) {
        m.body = typeof body === 'string' ? body : undefined;
        this.addEventListener('loadend', () => { try { handleXhr(this, m); } catch (_) {} });
      }
    } catch (_) {}
    return nativeSend.apply(this, arguments);
  }, nativeSend);

  try { window.postMessage({ __gs: 'page', msg: { t: 'hello' } }, ORIGIN); } catch (_) {}
})();