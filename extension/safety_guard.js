// safety_guard.js — Hard Safety Guard & Auto-Disarm constants shared between background.js and popup.js.
'use strict';

(function (root) {
  const HARD_BLOCKLIST = Object.freeze([
    // AI
    'claude.ai',
    'chatgpt.com',
    'openai.com',
    'gemini.google.com',
    'aistudio.google.com',
    'perplexity.ai',
    'grok.com',
    // Auth / Mail / Cloud
    'accounts.google.com',
    'mail.google.com',
    'myaccount.google.com',
    'login.live.com',
    'login.microsoftonline.com',
    'appleid.apple.com',
    'icloud.com',
    'github.com',
    'gitlab.com',
    'aws.amazon.com',
    'console.cloud.google.com',
    'portal.azure.com',
    'drive.google.com',
    'outlook.live.com',
    'outlook.office.com',
    'outlook.office365.com',
    'okta.com',
    'auth0.com',
    '1password.com',
    'bitwarden.com',
    // Banking / Payment / Crypto
    'paypal.com',
    'stripe.com',
    'wise.com',
    'binance.com',
    'coinbase.com',
    'okx.com',
    'bybit.com',
    'momo.vn',
    'zalopay.vn',
    'vnpay.vn',
    'vietcombank.com.vn',
    'techcombank.com',
    'mbbank.com.vn',
    'acb.com.vn',
    'tpb.vn',
    'vpbank.com.vn',
    'bidv.com.vn',
    'vietinbank.vn',
  ]);

  const HARD_BLOCK_REGEX = /(?:^|[._-])(bank|banking|ebank|ibanking|pay|payment|payments|checkout|wallet|auth|oauth|sso|login|signin|mail|webmail|admin)(?:$|[._-])/i;
  const HEURISTIC_HOST_KEYWORDS = Object.freeze([
    'bank',
    'banking',
    'ebank',
    'ibanking',
    'pay',
    'payment',
    'payments',
    'checkout',
    'wallet',
    'auth',
    'oauth',
    'sso',
    'login',
    'signin',
    'mail',
    'webmail',
    'admin',
  ]);
  const HEURISTIC_PATH_SEGMENTS = Object.freeze([
    'bank',
    'banking',
    'ebank',
    'ibanking',
    'pay',
    'payment',
    'payments',
    'checkout',
    'wallet',
    'auth',
    'oauth',
    'oauth2',
    'sso',
    'login',
    'signin',
    'sign-in',
    'log-in',
    'mail',
    'webmail',
    'admin',
  ]);
  const HEURISTIC_HOST_SET = new Set(HEURISTIC_HOST_KEYWORDS);
  const HEURISTIC_PATH_SET = new Set(HEURISTIC_PATH_SEGMENTS);
  const PRIVATE_LAN_IP_REGEX = /^(?:127(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}|10(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}|192\.168(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){2}|169\.254(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){2}|0\.0\.0\.0|::1|f[cd][0-9a-f]{2}:.*|fe80:.*)$/i;

  const CAUTION_DOMAINS = Object.freeze([
    'facebook.com',
    'zalo.me',
    'tiktok.com',
    'shopee.vn',
  ]);

  const SNIFF_TTL_MS = 30 * 60 * 1000;
  const TTL_ALARM_PREFIX = 'gs-ttl:';

  const MULTI_PART_PUBLIC_SUFFIXES = new Set([
    'com.vn', 'net.vn', 'org.vn', 'edu.vn', 'gov.vn',
    'co.uk', 'org.uk', 'ac.uk',
    'com.au', 'net.au', 'org.au',
    'co.jp', 'ne.jp', 'or.jp',
    'com.sg', 'com.tw', 'com.hk', 'co.kr', 'co.in',
    'com.br', 'com.mx', 'co.nz', 'com.id', 'com.my', 'com.ph', 'com.th',
  ]);

  const SHARED_HOSTING_SUFFIXES = Object.freeze([
    'github.io', 'gitlab.io', 'vercel.app', 'netlify.app', 'pages.dev',
    'web.app', 'firebaseapp.com', 'herokuapp.com', 'appspot.com',
    'azurewebsites.net', 'cloudfront.net', 'workers.dev', 'onrender.com',
    'fly.dev', 'railway.app',
  ]);

  const IPV4_REGEX = /^\d{1,3}(?:\.\d{1,3}){3}$/;

  function parseUrlParts(originOrUrl) {
    if (typeof originOrUrl !== 'string' || !originOrUrl.trim()) {
      return { host: '', origin: '', pathname: '' };
    }
    const raw = originOrUrl.trim();
    try {
      const urlStr = raw.includes('://')
        ? raw
        : (!raw.startsWith('[') && raw.indexOf(':') !== raw.lastIndexOf(':') ? 'https://[' + raw + ']' : 'https://' + raw);
      const u = new URL(urlStr);
      const host = u.hostname.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
      const origin = u.origin && u.origin !== 'null' ? u.origin : '';
      return { host, origin, pathname: u.pathname || '' };
    } catch (_) {
      return { host: '', origin: '', pathname: '' };
    }
  }

  function extractHost(originOrUrl) {
    return parseUrlParts(originOrUrl).host;
  }

  function findMatchingDomain(host, list) {
    if (!host) return null;
    for (let i = 0; i < list.length; i++) {
      const d = list[i];
      if (host === d || host.endsWith('.' + d)) return d;
    }
    return null;
  }

  function matchesDomainList(host, list) {
    return findMatchingDomain(host, list) !== null;
  }

  function findHeuristicHostKeyword(host) {
    if (!host) return null;
    const tokens = host.toLowerCase().split(/[._-]+/).filter(Boolean);
    for (let i = 0; i < tokens.length; i++) {
      if (HEURISTIC_HOST_SET.has(tokens[i])) return tokens[i];
    }
    return null;
  }

  function findHeuristicPathSegment(pathname) {
    if (!pathname) return null;
    const segments = pathname.toLowerCase().split('/').filter(Boolean);
    for (let i = 0; i < segments.length; i++) {
      if (HEURISTIC_PATH_SET.has(segments[i])) return segments[i];
    }
    return null;
  }

  function isLocalHostname(host) {
    return host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal');
  }

  function isPrivateLanIp(host) {
    return PRIVATE_LAN_IP_REGEX.test(host);
  }

  function evaluateSafety(originOrUrl) {
    const parts = parseUrlParts(originOrUrl);
    const host = parts.host;
    if (!host) {
      return { blocked: false, severity: 'none', reason: '', matchedRule: null };
    }
    const hardDomain = findMatchingDomain(host, HARD_BLOCKLIST);
    if (hardDomain) {
      return {
        blocked: true,
        severity: 'hard',
        reason: 'hard-lock: ' + hardDomain,
        matchedRule: hardDomain,
      };
    }
    if (isLocalHostname(host)) {
      return {
        blocked: true,
        severity: 'hard',
        reason: 'hard-lock: local host (' + host + ')',
        matchedRule: 'local:' + host,
      };
    }
    if (isPrivateLanIp(host)) {
      return {
        blocked: true,
        severity: 'hard',
        reason: 'hard-lock: private LAN IP (' + host + ')',
        matchedRule: 'private-ip:' + host,
      };
    }
    const hostKw = findHeuristicHostKeyword(host);
    if (hostKw) {
      return {
        blocked: true,
        severity: 'heuristic',
        reason: 'heuristic: host khớp "' + hostKw + '"',
        matchedRule: 'host:' + hostKw,
      };
    }
    const pathSeg = findHeuristicPathSegment(parts.pathname);
    if (pathSeg) {
      return {
        blocked: true,
        severity: 'heuristic',
        reason: 'heuristic: path khớp "/' + pathSeg + '"',
        matchedRule: 'path:/' + pathSeg,
      };
    }
    return { blocked: false, severity: 'none', reason: '', matchedRule: null };
  }

  function isHardBlocked(originOrUrl) {
    return evaluateSafety(originOrUrl).blocked;
  }

  function isHardLocked(originOrUrl) {
    return evaluateSafety(originOrUrl).severity === 'hard';
  }

  function isBlockedForSession(originOrUrl, unlockedOrigins) {
    const ev = evaluateSafety(originOrUrl);
    if (!ev.blocked) return false;
    if (unlockedOrigins) {
      const origin = parseUrlParts(originOrUrl).origin;
      if (origin) {
        if (unlockedOrigins instanceof Set && unlockedOrigins.has(origin)) return false;
        if (Array.isArray(unlockedOrigins) && unlockedOrigins.indexOf(origin) !== -1) return false;
      }
    }
    return true;
  }

  function isCautionSite(originOrUrl) {
    const host = extractHost(originOrUrl);
    if (!host) return false;
    return matchesDomainList(host, CAUTION_DOMAINS);
  }

  function ttlAlarmName(origin) {
    return TTL_ALARM_PREFIX + origin;
  }

  function isExpired(site, now) {
    if (!site || typeof site !== 'object') return true;
    if (typeof site.expiresAt !== 'number') return false;
    return site.expiresAt <= (now === undefined ? Date.now() : now);
  }

  function remainingMinutes(site, now) {
    if (!site || typeof site !== 'object' || typeof site.expiresAt !== 'number') return null;
    const ms = site.expiresAt - (now === undefined ? Date.now() : now);
    if (ms <= 0) return 0;
    return Math.max(1, Math.ceil(ms / 60000));
  }

  function registrableSite(originOrUrl) {
    const host = extractHost(originOrUrl);
    if (!host || isLocalHostname(host) || isPrivateLanIp(host) || IPV4_REGEX.test(host) || host.includes(':')) {
      return '';
    }
    if (matchesDomainList(host, SHARED_HOSTING_SUFFIXES)) return '';
    const labels = host.split('.').filter(Boolean);
    if (labels.length < 2) return '';
    const lastTwo = labels.slice(-2).join('.');
    if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo)) {
      return labels.length >= 3 ? labels.slice(-3).join('.') : '';
    }
    return lastTwo;
  }

  function isSameRegistrableSite(originA, originB, unlockedOrigins) {
    if (isBlockedForSession(originA, unlockedOrigins) || isBlockedForSession(originB, unlockedOrigins)) return false;
    const siteA = registrableSite(originA);
    const siteB = registrableSite(originB);
    return !!(siteA && siteB && siteA === siteB);
  }

  root.HARD_BLOCKLIST = HARD_BLOCKLIST;
  root.GhostSafety = Object.freeze({
    HARD_BLOCKLIST,
    HARD_BLOCK_REGEX,
    HEURISTIC_HOST_KEYWORDS,
    HEURISTIC_PATH_SEGMENTS,
    CAUTION_DOMAINS,
    SNIFF_TTL_MS,
    TTL_ALARM_PREFIX,
    extractHost,
    isLocalHostname,
    isPrivateLanIp,
    evaluateSafety,
    isHardBlocked,
    isHardLocked,
    isBlockedForSession,
    isCautionSite,
    registrableSite,
    isSameRegistrableSite,
    ttlAlarmName,
    isExpired,
    remainingMinutes,
  });
})(typeof globalThis !== 'undefined' ? globalThis : self);
