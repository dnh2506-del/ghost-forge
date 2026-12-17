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

  const HARD_BLOCK_REGEX = /(?:bank|pay\.|wallet|checkout|auth\.)/i;
  const PRIVATE_LAN_IP_REGEX = /^(?:127(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}|10(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}|192\.168(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){2}|169\.254(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){2}|0\.0\.0\.0|::1|f[cd][0-9a-f]{2}:.*|fe80:.*)$/i;

  const CAUTION_DOMAINS = Object.freeze([
    'facebook.com',
    'zalo.me',
    'tiktok.com',
    'shopee.vn',
  ]);

  const SNIFF_TTL_MS = 30 * 60 * 1000;
  const TTL_ALARM_PREFIX = 'gs-ttl:';

  function extractHost(originOrUrl) {
    if (typeof originOrUrl !== 'string' || !originOrUrl.trim()) return '';
    const raw = originOrUrl.trim();
    try {
      const urlStr = raw.includes('://')
        ? raw
        : (!raw.startsWith('[') && raw.indexOf(':') !== raw.lastIndexOf(':') ? 'https://[' + raw + ']' : 'https://' + raw);
      const u = new URL(urlStr);
      return u.hostname.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
    } catch (_) {
      return '';
    }
  }

  function matchesDomainList(host, list) {
    if (!host) return false;
    for (let i = 0; i < list.length; i++) {
      const d = list[i];
      if (host === d || host.endsWith('.' + d)) return true;
    }
    return false;
  }

  function isLocalHostname(host) {
    return host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal');
  }

  function isPrivateLanIp(host) {
    return PRIVATE_LAN_IP_REGEX.test(host);
  }

  function isHardBlocked(originOrUrl) {
    const host = extractHost(originOrUrl);
    if (!host) return false;
    return matchesDomainList(host, HARD_BLOCKLIST) || HARD_BLOCK_REGEX.test(host) || isLocalHostname(host) || isPrivateLanIp(host);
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
    if (!site || typeof site.expiresAt !== 'number') return null;
    const ms = site.expiresAt - (now === undefined ? Date.now() : now);
    if (ms <= 0) return 0;
    return Math.max(1, Math.ceil(ms / 60000));
  }

  root.HARD_BLOCKLIST = HARD_BLOCKLIST;
  root.GhostSafety = Object.freeze({
    HARD_BLOCKLIST,
    HARD_BLOCK_REGEX,
    CAUTION_DOMAINS,
    SNIFF_TTL_MS,
    TTL_ALARM_PREFIX,
    extractHost,
    isLocalHostname,
    isPrivateLanIp,
    isHardBlocked,
    isCautionSite,
    ttlAlarmName,
    isExpired,
    remainingMinutes,
  });
})(typeof globalThis !== 'undefined' ? globalThis : self);
