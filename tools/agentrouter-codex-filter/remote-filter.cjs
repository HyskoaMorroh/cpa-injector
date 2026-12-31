'use strict';

// Remote, multi-tenant adapter for the cpa-injector Codex Responses filter.
//
// This file is deliberately thin: request filtering, context guarding,
// compression, retries, heartbeats, usage signalling and session/window state
// all come from the real core (proxy.cjs makeProxy, context-guard.cjs,
// compression.cjs, turn-window.cjs). The adapter only adds:
//   * an explicit, validated remote upstream and a strict API path allowlist;
//   * opt-in browser-origin/host handling and the real makeProxy request gate;
//   * opaque tenant scoping derived from the caller's API key (SHA-256 only);
//   * remote guard policy loading/hot reload and expanded state-store limits;
//   * loopback/private-network health & metrics, structured safe logs and CLI
//     self-check/healthcheck modes suitable for a container.
// Local filter.cjs behavior is untouched because every new makeProxy option
// defaults to the historical local behavior.

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const {createHash, randomBytes, timingSafeEqual} = require('node:crypto');
const {SERVICE, ADMIN, FILTER_VERSION, requireOnlinePolicy, makeProxy} = require('./proxy.cjs');
const {loadCompression, loadSummaryPromptDefaults} = require('./compression.cjs');
const {SessionAffinityStore, ContextWindowStore, normalizeContextGuardOptions} = require('./context-guard.cjs');
const {mergeLearnedContextGuardConfig} = require('./filter.cjs');
const {Recorder} = require('./metrics.cjs');
const DASHBOARD_HTML = require('./dashboard.cjs');
const {atomicWrite} = require('./config.cjs');

const REMOTE_SERVICE = 'cpa-remote-filter-v1';
const REMOTE_PREFIX = '/__remote_filter__';
const HEALTH_ROUTE = REMOTE_PREFIX + '/health';
const METRICS_ROUTE = REMOTE_PREFIX + '/metrics';
const UI_ROUTE = REMOTE_PREFIX + '/ui';
const UI_LOGIN_ROUTE = UI_ROUTE + '/login';
const UI_LOGOUT_ROUTE = UI_ROUTE + '/logout';
const UI_SESSION_ROUTE = UI_ROUTE + '/session';
const UI_STREAM_ROUTE = UI_ROUTE + '/stream';
const UI_SNAPSHOT_ROUTE = UI_ROUTE + '/snapshot';
const DASHBOARD_COOKIE = 'cpa_remote_dashboard';
const DASHBOARD_COOKIE_PATH = REMOTE_PREFIX + '/';
const DASHBOARD_SESSION_SECONDS = 12 * 60 * 60;
const MAX_UI_STREAMS = 8;
const UI_STREAM_DRAIN_TIMEOUT_MS = 20000;
const MAX_UI_OBSERVER_CHANNELS = 50;
const TENANT_SALT = 'cpa-remote-tenant-v1';
const UI_HTML_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
};

const DEFAULT_PORT = 8080;
const DEFAULT_STATE_DIR = '/data';
const DEFAULT_MAX_BODY_BYTES = 134217728; // 128 MiB
const DEFAULT_MAX_ACTIVE = 64;
const DEFAULT_SPOOL_THRESHOLD_BYTES = 8 * 1024 * 1024;
const DEFAULT_MAX_SESSION_ENTRIES = 8192;
const DEFAULT_MAX_WINDOW_ENTRIES = 16384;
const DEFAULT_SHUTDOWN_DRAIN_MS = 15000;
const DEFAULT_METRICS_FLUSH_MS = 10000;
const DEFAULT_HEALTHCHECK_TIMEOUT_MS = 3000;

// Only these exact API paths may reach makeProxy/upstream. Trailing slash and
// query strings are accepted; percent-encoded or nested variants are not.
const ALLOWED_API_PATHS = new Set([
  '/v1/responses', '/v1/responses/',
  '/v1/responses/compact', '/v1/responses/compact/'
]);
const ALLOWED_API_METHODS = new Set(['GET', 'POST']);

const SENSITIVE_LOG_KEY = /(?:^|_|-)(?:authorization|token|api[_-]?key|secret|password|passwd|cookie)$|authorization|api[_-]?key|client[_-]?secret|set-cookie/i;
const BODY_LOG_KEY = /^(?:body|raw|rawBody|raw_body|headers|input|content|prompt|messages)$/i;

function assertNode() {
  const major = Number(String(process.versions.node || '0').split('.')[0]);
  if (!Number.isSafeInteger(major) || major < 24) {
    throw new Error('Node.js 24 or later is required.');
  }
}

function envString(env, name, fallback = '') {
  const raw = env?.[name];
  return typeof raw === 'string' ? raw.trim() : fallback;
}

function envInteger(env, name, fallback, {min = 0, max = Number.MAX_SAFE_INTEGER} = {}) {
  const raw = env?.[name];
  if (raw === undefined || raw === '') return fallback;
  const text = String(raw).trim();
  if (!/^\d+$/.test(text)) throw new Error(name + ' must be a non-negative integer.');
  const value = Number(text);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(name + ' must be an integer between ' + min + ' and ' + max + '.');
  }
  return value;
}

// ---------------------------------------------------------------------------
// Address and upstream classification (never based on request headers).
// ---------------------------------------------------------------------------

function ipv4Octets(host) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(host || ''));
  if (!match) return null;
  const parts = match.slice(1).map(Number);
  return parts.every(part => part <= 255) ? parts : null;
}

function isPrivateIpv4(parts) {
  return parts[0] === 10
    || (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31)
    || (parts[0] === 192 && parts[1] === 168)
    || parts[0] === 127
    || (parts[0] === 169 && parts[1] === 254);
}

function isPrivateIpv6(host) {
  const value = String(host || '').toLowerCase();
  if (value === '::1') return true;
  // IPv4-mapped form (::ffff:a.b.c.d) is handled by the caller; other mapped
  // forms are not expected from Node's socket.remoteAddress.
  const first = value.split(':')[0];
  if (!/^[0-9a-f]{1,4}$/.test(first)) return false;
  const hextet = Number.parseInt(first, 16);
  return (hextet & 0xfe00) === 0xfc00 // ULA fc00::/7
    || (hextet & 0xffc0) === 0xfe80; // link-local fe80::/10
}

// Health/metrics are allowed only from loopback, RFC1918, link-local or ULA
// sources. The socket address is authoritative; X-Forwarded-For, X-Real-IP and
// Host headers are intentionally ignored so a proxy cannot widen access.
// Nginx must not expose /__remote_filter__/*.
function isAdminSourceAddress(address) {
  if (typeof address !== 'string' || !address) return false;
  let host = address.trim().toLowerCase();
  const zone = host.indexOf('%');
  if (zone >= 0) host = host.slice(0, zone);
  if (host === '::1') return true;
  if (host.startsWith('::ffff:')) host = host.slice(7);
  const v4 = ipv4Octets(host);
  if (v4) return isPrivateIpv4(v4);
  if (host.includes(':')) return isPrivateIpv6(host);
  return false;
}

function isPrivateHttpHost(hostname) {
  let host = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return false;
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  if (host.startsWith('::ffff:')) host = host.slice(7);
  const v4 = ipv4Octets(host);
  if (v4) return isPrivateIpv4(v4);
  if (host.includes(':')) return isPrivateIpv6(host);
  // Single-label names are Docker/Kubernetes service names (e.g. sub2api).
  if (!host.includes('.')) return true;
  return /\.(?:internal|local|lan|docker|svc|cluster\.local)$/i.test(host);
}

function validateRemoteUpstream(value) {
  let url;
  try { url = new URL(String(value || '').trim()); }
  catch { throw new Error('REMOTE_FILTER_UPSTREAM must be an absolute http(s) URL, for example http://sub2api:8080.'); }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('REMOTE_FILTER_UPSTREAM must use http or https.');
  }
  if (url.username || url.password) throw new Error('REMOTE_FILTER_UPSTREAM must not contain credentials.');
  if (url.search || url.hash || url.pathname !== '/') {
    throw new Error('REMOTE_FILTER_UPSTREAM must be an origin without path, query or fragment.');
  }
  if (url.protocol === 'http:' && !isPrivateHttpHost(url.hostname)) {
    throw new Error('REMOTE_FILTER_UPSTREAM must use https for public hosts; plain HTTP is limited to loopback, private or Docker-internal hosts.');
  }
  return url.origin;
}

function dashboardTokenMatches(given, expected) {
  if (typeof given !== 'string' || typeof expected !== 'string' || !given || !expected) return false;
  const left = createHash('sha256').update(given).digest();
  const right = createHash('sha256').update(expected).digest();
  return timingSafeEqual(left, right);
}

function requestDashboardToken(req) {
  const headers = req?.headers || {};
  const cookie = String(headers.cookie || '');
  for (const part of cookie.split(';')) {
    const at = part.indexOf('=');
    if (at < 0 || part.slice(0, at).trim() !== DASHBOARD_COOKIE) continue;
    let value = part.slice(at + 1).trim();
    try { value = decodeURIComponent(value); } catch {}
    if (value) return value;
  }
  const bearer = /^Bearer[ \t]+(.+)$/i.exec(String(headers.authorization || '').trim());
  if (bearer && bearer[1].trim()) return bearer[1].trim();
  // Query-string tokens are intentionally not accepted for the remote
  // dashboard: they leak through history, referrers and access logs.
  return '';
}

function isHttpsDashboardRequest(req) {
  const forwarded = String(req?.headers?.['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return forwarded === 'https' || req?.socket?.encrypted === true;
}

function isSameOriginDashboardRequest(req) {
  const site = String(req?.headers?.['sec-fetch-site'] || '').trim().toLowerCase();
  if (site && site !== 'same-origin' && site !== 'none') return false;
  const origin = req?.headers?.origin;
  if (!origin) return true;
  try {
    return new URL(origin).host.toLowerCase() === String(req.headers.host || '').trim().toLowerCase();
  } catch {
    return false;
  }
}

function dashboardCookie(req, token, {clear = false} = {}) {
  const attributes = ['Path=' + DASHBOARD_COOKIE_PATH, 'HttpOnly', 'SameSite=Strict',
    'Max-Age=' + (clear ? 0 : DASHBOARD_SESSION_SECONDS)];
  if (isHttpsDashboardRequest(req)) attributes.push('Secure');
  return DASHBOARD_COOKIE + '=' + (clear ? '' : encodeURIComponent(token)) + '; ' + attributes.join('; ');
}

function readDashboardJson(req, limit = 4096) {
  return new Promise((resolve, reject) => {
    const contentType = String(req?.headers?.['content-type'] || '').toLowerCase();
    if (!contentType.startsWith('application/json')) {
      reject(Object.assign(new Error('Use application/json for the dashboard login request.'),
        {status: 415, code: 'unsupported_media_type'}));
      return;
    }
    let settled = false;
    let size = 0;
    const chunks = [];
    const fail = (status, code, message) => {
      if (settled) return;
      settled = true;
      reject(Object.assign(new Error(message), {status, code}));
    };
    req.on('data', chunk => {
      if (settled) return;
      size += chunk.length;
      if (size > limit) {
        fail(413, 'body_too_large', 'Dashboard login body is too large.');
        // Drain (without storing) so the client receives the 413 instead of a
        // reset connection. The reverse proxy caps login bodies independently.
        req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        settled = true;
        resolve(text ? JSON.parse(text) : {});
      } catch {
        fail(400, 'invalid_json', 'Dashboard login body is not valid JSON.');
      }
    });
    req.on('error', error => {
      if (settled) return;
      settled = true;
      reject(error);
    });
  });
}

// Reuse the single-file local dashboard for the remote filter. The local page
// talks to /__codex_filter__ and uses local tokens; the remote page talks to
// /__remote_filter__, authenticates through an HttpOnly session cookie, and
// omits local-only Codex/CC Switch and turn-window panels. Every structural
// cut is fail-closed so a future local dashboard change cannot silently leave
// local endpoints or token storage in the remote page.
function remoteDashboardHtml() {
  const marker = "var source = new EventSource(ADMIN + '/ui/stream?token=' + encodeURIComponent(token));";
  let html = DASHBOARD_HTML;
  const fail = reason => {
    throw new Error('Dashboard template changed; remote observatory adaptation is required (' + reason + ').');
  };
  const cut = (startMarker, endMarker, replacement = '') => {
    const start = html.indexOf(startMarker);
    const end = start < 0 ? -1 : html.indexOf(endMarker, start + startMarker.length);
    if (start < 0 || end < 0) fail(startMarker.slice(0, 48));
    html = html.slice(0, start) + replacement + html.slice(end);
  };
  if (!html.includes(marker)) fail('EventSource marker');

  // The remote page has no local turn-window plugin, iframe, polling or
  // localhost links. Remove its markup, helper function, timer and renderer.
  cut("  var TURN_WINDOW_URL = 'http://127.0.0.1:3447';", '  function esc(value) {');
  cut('  <div class="card" id="turnWindowCard">', '  <div class="card" id="activeCard" style="display:none">');
  cut("  var focusTurns = /[?&]view=turns(?:&|$)/.test(location.search || '');", '  function renderRequests(recent) {');
  const localRenderCall = '    renderLocalTurns(latestRecent, guard || {}, guardStats);\n';
  if (!html.includes(localRenderCall)) fail('renderLocalTurns call');
  html = html.replace(localRenderCall, '');

  const earlyAuth = `  var latestRecent = [];
  var hashToken = '';
  // Token is never persisted in browser storage. The URL fragment is consumed
  // once, validated by the server, then removed from browser history.
  if (location.hash.length > 1) {
    try { hashToken = decodeURIComponent(location.hash.slice(1)); } catch (_) { hashToken = ''; }
  }
  if (hashToken && typeof history !== 'undefined') history.replaceState(null, '', location.pathname + location.search);
  function showApp() {
    document.getElementById('login').style.display = 'none';
    document.getElementById('app').style.display = 'block';
  }
  function showLogin(message) {
    document.getElementById('login').style.display = 'block';
    document.getElementById('app').style.display = 'none';
    var note = document.getElementById('loginMessage');
    if (note) note.textContent = message || '';
  }
  function sessionValid() {
    return fetch(ADMIN + '/ui/session', {cache:'no-store',mode:'same-origin',credentials:'same-origin'}).then(function (response) {
      if (response.status === 401 || response.status === 403) return false;
      if (!response.ok) throw new Error('session check failed');
      return true;
    });
  }
  function remoteLogin(value) {
    return fetch(ADMIN + '/ui/login', {
      method:'POST', cache:'no-store', mode:'same-origin', credentials:'same-origin',
      headers:{'content-type':'application/json'}, body: JSON.stringify({token:value})
    }).then(function (response) {
      if (response.status === 401 || response.status === 403) throw new Error('访问令牌无效。');
      if (response.status === 429) throw new Error('尝试过于频繁，请稍后再试。');
      if (!response.ok) throw new Error('登录失败（HTTP ' + response.status + '）。');
      return true;
    }, function () { throw new Error('无法连接远程过滤器。'); });
  }
  function manualLogin(message) {
    showLogin(message || '请输入访问令牌；令牌不会保存在浏览器本地存储中。');
    var input = document.getElementById('token');
    var button = document.getElementById('go');
    input.value = '';
    button.disabled = false;
    button.onclick = function () {
      var value = input.value.trim();
      if (!value) return;
      button.disabled = true;
      remoteLogin(value).then(function () {
        input.value = '';
        showApp();
        authRecoveryAttempts = 0;
        connect();
      }).catch(function (error) {
        button.disabled = false;
        showLogin(error && error.message || '访问令牌无效。');
      });
    };
    try { input.focus(); } catch (e) {}
  }
`;
  cut("  var token = '';", '  var el = function (id) { return document.getElementById(id); };', earlyAuth);

  const lateAuth = `  var authRecoveryAttempts = 0;
  var remoteSource = null;
  function connect() {
    if (remoteSource) { try { remoteSource.close(); } catch (e) {} }
    var source = new EventSource(ADMIN + '/ui/stream');
    remoteSource = source;
    source.addEventListener('snapshot', function (event) {
      authRecoveryAttempts = 0;
      var payload = JSON.parse(event.data);
      el('connDot').className = 'dot live';
      el('connText').textContent = '实时';
      render(payload.snapshot, payload.state);
    });
    source.onerror = function () {
      if (remoteSource !== source) return;
      el('connDot').className = 'dot down';
      el('connText').textContent = '检查会话…';
      source.close();
      remoteSource = null;
      authRecoveryAttempts++;
      sessionValid().then(function (valid) {
        if (!valid) { manualLogin('会话已失效，请重新输入访问令牌。'); return; }
        retryConnection();
      }).catch(function () { retryConnection(); });
    };
  }
  function retryConnection() {
    var wait = Math.min(30000, 1000 * Math.pow(2, Math.min(5, Math.max(0, authRecoveryAttempts - 1))));
    el('connText').textContent = '连接断开，' + (wait / 1000) + ' 秒后重试';
    setTimeout(connect, wait);
  }
  var logoutButton = el('remoteLogout');
  if (logoutButton) logoutButton.addEventListener('click', function () {
    fetch(ADMIN + '/ui/logout', {method:'POST', mode:'same-origin', credentials:'same-origin', cache:'no-store'})
      .catch(function () {}).then(function () { location.reload(); });
  });
  if (hashToken) {
    remoteLogin(hashToken).then(function () {
      hashToken = '';
      showApp();
      connect();
    }).catch(function (error) {
      hashToken = '';
      manualLogin((error && error.message) || '访问令牌无效。');
    });
  } else if (typeof fetch === 'function') {
    sessionValid().then(function (valid) {
      if (valid) { showApp(); connect(); }
      else manualLogin('');
    }).catch(function () { manualLogin('无法连接远程过滤器，请稍后重试。'); });
  } else {
    manualLogin('当前浏览器无法检查会话，请重新登录。');
  }
`;
  cut('  var authRecoveryAttempts = 0;', "  ['reqSearch', 'reqOutcome'].forEach(function (id) {", lateAuth);

  return html
    .split('/__codex_filter__').join('/__remote_filter__')
    .split('Codex 过滤观测台').join('Codex 远程过滤观测台')
    .split('本页数据仅限本机访问。观测台会优先自动读取本机认证信息；自动连接失败时，检查过滤器服务状态并重新运行 <b>node filter.cjs ui</b>。')
    .join('远程过滤器观测台。请输入访问令牌；在 URL 末尾加上 #令牌 可自动登录本页。')
    .split('今日事件总览（本机日期）').join('今日事件总览（服务器日期）')
    .replace('placeholder="本机访问令牌"', 'placeholder="访问令牌"')
    .replace('<input id="token"', '<p class="hint" id="loginMessage" style="min-height:20px"></p>\n  <input id="token"')
    .replace('</header>', '<button id="remoteLogout" type="button" style="border:1px solid var(--border);background:var(--card);color:var(--muted);padding:3px 10px;border-radius:999px;font-size:12px;cursor:pointer">退出登录</button>\n</header>')
    .split('实时学习 · 本机 Codex 日志 → 渠道能力与限额').join('远程学习 · 响应头与持久证据 → 渠道能力与限额')
    .split('只读本机 Codex 会话、CC Switch 日志、过滤器日志与本机已配置的只读 Sub2API 运维接口；不保存提示词、图片、密钥或完整上游正文。')
    .join('只读远程过滤器的持久学习文件与 Sub2API 证据头；不读取本机 Codex/CC Switch 日志，不保存提示词、图片、密钥或完整上游正文。')
    .split('<div class="l">学习器状态</div>').join('<div class="l">学习文件状态</div>')
    .split('<div class="l">窗口内留存报错</div>').join('<div class="l">Codex 报错（不采集）</div>')
    .split('<div class="l">时间关联线索</div>').join('<div class="l">关联线索（不采集）</div>')
    .split('<div class="l">已见渠道</div>').join('<div class="l">已识别渠道</div>')
    .split('工具箱菜单 29 立即学习；守护进程随智能分流自动刷新。').join('证据来自远程响应头与持久学习文件；远程模式不运行本机学习器。')
    .split('<h3>本机 Codex 报错 ↔ 上游账号证据</h3>').join('<h3>本机 Codex 报错 ↔ 上游账号证据（远程不采集）</h3>')
    .split('同一时间窗、同一模型的本地失败与 Sub2API 账号记录关联；用于定位渠道能力，不把时间相关当作因果证明。')
    .join('本机 Codex 与 CC Switch 日志不在远程采集范围内；该区域仅保留说明，远程证据见“渠道能力与观察计数”和“最近学习证据”。')
    .split('数据来自过滤层内存聚合，每秒推送；重启后保留当日累计。原始日志仍可用 node filter.cjs logs 查看。')
    .join('数据来自远程过滤器内存聚合，每秒推送；重启后保留当日累计。远程模式不读取本机日志，证据头由 Sub2API 直接透传给过滤器。')
    .split('当前过滤器进程可能早于守卫代码启动；从 CPA 工具箱重新启动过滤器后会显示真实状态与计数。')
    .join('当前远程过滤器进程可能早于守卫代码启动；重建 cpa2sub2api-filter 容器后会显示真实状态与计数。')
    .replace("el('observerCodexErrors').textContent = '0';", "el('observerCodexErrors').textContent = '不采集';")
    .replace("el('observerLinks').textContent = '0';", "el('observerLinks').textContent = '不采集';")
    .replace("el('observerCodexErrors').textContent = fmtInt(windowErrors.length);", "el('observerCodexErrors').textContent = '不采集';")
    .replace("el('observerLinks').textContent = fmtInt(windowLinks.length);", "el('observerLinks').textContent = '不采集';")
    .replace("el('observerChannelsCount').textContent = fmtInt(Object.keys(observer.channels || {}).length);",
      "el('observerChannelsCount').textContent = fmtInt(counts.channels != null ? counts.channels : Object.keys(observer.channels || {}).length);")
    .replace("el('observerHint').textContent = '实时学习器尚未运行。请在 CPA 工具箱选择 29 立即学习；开启智能分流后守护进程会定时刷新。';",
      "el('observerHint').textContent = '远程学习数据暂不可用；请检查 cpa2sub2api-filter 的数据卷与健康状态。';")
    .replace("var OBS_SOURCE = {'sub2api-ops': '运维接口', 'screenshot-seed': '历史截图', 'codex-session': '本机日志'};",
      "OBS_KIND.limit_observed = '限额证据';\n  OBS_KIND.native_compaction_failed = '原生压缩被拒';\n  var OBS_SOURCE = {'remote-filter': '远程学习', 'remote-compaction': '远程压缩证据'};")
    .split('尚无本机 Codex 报错与上游账号的关联').join('远程模式不采集本机 Codex 报错与上游账号的关联')
    .replace("var errorCount = Object.values(channel.counts || {}).reduce(function (a, b) { return a + (Number(b) || 0); }, 0);",
      "var errorCount = null;")
    .replace("if (channel.hardTurnLimit) caps.push('回合上限 ' + fmtInt(channel.hardTurnLimit));",
      "if (channel.hardTurnLimit) caps.push('回合上限 ' + fmtInt(channel.hardTurnLimit));\n      if (channel.hardContextTokens) caps.push('硬上下文 ' + fmtInt(channel.hardContextTokens));\n      if (channel.softContextTokens) caps.push('软上下文 ' + fmtInt(channel.softContextTokens));")
    .replace("return [channel.host, caps.length ? caps.join('；') : '仅错误计数', (channel.models || []).join(', ') || '—',",
      "return [channel.host, caps.length ? caps.join('；') : '未记录硬限额', (channel.models || []).join(', ') || '—',")
    .replace("channel.lastSeenAt ? fmtClock(channel.lastSeenAt) : '—', fmtInt(errorCount)];",
      "channel.lastSeenAt ? fmtClock(channel.lastSeenAt) : '—', errorCount == null ? '—' : fmtInt(errorCount)];")
    .replace("obsTable(['渠道','状态 / 能力','模型','最近证据','错误计数'], channelRows, '尚无渠道学习记录');",
      "obsTable(['渠道','状态 / 能力','模型','最近证据','本机报错（远程不采集）'], channelRows, '尚无渠道学习记录');")
    .replace("el('observerHint').textContent = hint;",
      "el('observerHint').textContent = '远程过滤模式：证据来自 Sub2API 响应头与持久学习文件，不读取本机 Codex/CC Switch 日志' + ' · 更新 ' + (observer.generatedAt ? fmtClock(observer.generatedAt) : '无持久学习文件') + ' · 学习文件 ' + (observer.status === 'ready' ? '可用' : '不可用') + ' · 模型/窗口/账号 ' + fmtInt(counts.models || 0) + '/' + fmtInt(counts.learnedWindows || 0) + '/' + fmtInt(counts.learnedAccounts || 0) + ' · 已识别渠道 ' + fmtInt(counts.channels != null ? counts.channels : 0) + ' · 累计证据 ' + fmtInt(counts.evidence || 0);");
}

// ---------------------------------------------------------------------------
// Tenant identity: SHA-256 of the API key only. The raw key is never stored,
// logged, returned by health or persisted. Precedence matches common clients:
// Authorization: Bearer ... > x-api-key > x-goog-api-key.
// ---------------------------------------------------------------------------

function clientApiKey(headers = {}) {
  const authorization = headers?.authorization;
  if (typeof authorization === 'string') {
    const match = /^Bearer[ \t]+(.+)$/i.exec(authorization.trim());
    if (match && match[1].trim()) return match[1].trim();
  }
  for (const name of ['x-api-key', 'x-goog-api-key']) {
    const value = headers?.[name];
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return '';
}

function deriveTenantId(headers = {}) {
  const key = clientApiKey(headers);
  // Requests without a key share one explicitly anonymous scope rather than
  // mixing into keyed tenants (or local unsalted keys).
  if (!key) return 'anonymous';
  return createHash('sha256').update(TENANT_SALT).update('\0').update(key).digest('hex');
}

// ---------------------------------------------------------------------------
// Build provenance and safe logging/health helpers.
// ---------------------------------------------------------------------------

function safeCommit(value) {
  return typeof value === 'string' && /^[a-f0-9]{7,64}$/i.test(value.trim()) ? value.trim() : null;
}

function readBuildInfo(runtimeRoot = path.join(__dirname, '.runtime'), env = process.env) {
  const info = {
    manifest: '.runtime/upstream-sync.json', manifestFound: false,
    injectorCommit: null, commit: null, commitSource: null,
    retryCommit: null, updatedAt: null, lastSuccessfulAt: null,
    sources: [], references: []
  };
  try {
    const manifest = JSON.parse(fs.readFileSync(path.join(runtimeRoot, 'upstream-sync.json'), 'utf8'));
    info.manifestFound = true;
    info.updatedAt = typeof manifest.updatedAt === 'string' ? manifest.updatedAt : null;
    info.lastSuccessfulAt = typeof manifest.lastSuccessfulAt === 'string' ? manifest.lastSuccessfulAt : null;
    const topLevel = safeCommit(manifest.injectorCommit || manifest.buildCommit || manifest.injector || manifest.commit);
    if (topLevel) { info.injectorCommit = topLevel; info.commitSource = 'manifest:injectorCommit'; }
    const results = Array.isArray(manifest.results) ? manifest.results : [];
    const refs = Array.isArray(manifest.references) ? manifest.references : [];
    const summarize = row => row && typeof row === 'object'
      ? {name: typeof row.name === 'string' ? row.name.slice(0, 80) : null, commit: safeCommit(row.commit),
          ok: row.ok === true}
      : null;
    info.sources = results.map(summarize).filter(row => row && row.name && row.commit);
    info.references = refs.map(summarize).filter(row => row && row.name && row.commit);
    info.retryCommit = info.references.find(row => row.name === 'agentrouter')?.commit || null;
  } catch {}
  if (!info.injectorCommit) {
    try {
      const build = JSON.parse(fs.readFileSync(path.join(runtimeRoot, 'injector-build.json'), 'utf8'));
      const commit = safeCommit(build.commit || build.injectorCommit || build.sha);
      if (commit) { info.injectorCommit = commit; info.commitSource = 'injector-build.json'; }
    } catch {}
  }
  if (!info.injectorCommit) {
    const commit = safeCommit(env?.REMOTE_FILTER_BUILD_COMMIT);
    if (commit) { info.injectorCommit = commit; info.commitSource = 'env:REMOTE_FILTER_BUILD_COMMIT'; }
  }
  info.commit = info.injectorCommit || info.retryCommit || null;
  return info;
}

function sanitizeLogValue(value, depth = 0, seen = new WeakSet()) {
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'string') return value.length > 512 ? value.slice(0, 512) + '…' : value;
  if (typeof value !== 'object') return undefined;
  if (depth >= 6) return '[truncated]';
  if (seen.has(value)) return '[circular]';
  seen.add(value);
  if (Array.isArray(value)) {
    return value.slice(0, 64).map(item => sanitizeLogValue(item, depth + 1, seen));
  }
  const result = {};
  let count = 0;
  for (const key of Object.keys(value)) {
    if (count >= 64) { result._truncated = true; break; }
    count++;
    if (SENSITIVE_LOG_KEY.test(key)) { result[key] = '[redacted]'; continue; }
    if (BODY_LOG_KEY.test(key)) { result[key] = '[omitted]'; continue; }
    const clean = sanitizeLogValue(value[key], depth + 1, seen);
    if (clean !== undefined) result[key] = clean;
  }
  return result;
}

function guardSummary(options) {
  const source = options && typeof options === 'object' && !Array.isArray(options) ? options : {};
  const {windowPolicies, accountPolicies, compactionFailures, ...rest} = source;
  return {
    ...rest,
    windowPolicyCount: windowPolicies && typeof windowPolicies === 'object' ? Object.keys(windowPolicies).length : 0,
    accountPolicyCount: accountPolicies && typeof accountPolicies === 'object' ? Object.keys(accountPolicies).length : 0,
    compactionFailureCount: compactionFailures && typeof compactionFailures === 'object' ? Object.keys(compactionFailures).length : 0
  };
}

function learnedSummary(learnedPath) {
  let doc = null;
  try { doc = JSON.parse(fs.readFileSync(learnedPath, 'utf8')); } catch {}
  const count = value => value && typeof value === 'object' && !Array.isArray(value) ? Object.keys(value).length : 0;
  return {
    models: count(doc?.models),
    windows: count(doc?.windows),
    accounts: count(doc?.accounts),
    compactionFailures: count(doc?.compactionFailures),
    bufferModels: Array.isArray(doc?.bufferModels) ? doc.bufferModels.length : 0,
    bufferAlwaysModels: Array.isArray(doc?.bufferAlwaysModels) ? doc.bufferAlwaysModels.length : 0
  };
}

// ---------------------------------------------------------------------------
// Policy loading and hot reload. The base document is re-read on each request
// and cached by exact text; learned evidence is merged exactly like local
// filter.cjs does, so the real context guard logic stays authoritative. The
// remote guard is intentionally fail-closed for an invalid rollback: a bad
// edit keeps the last good policy (and reports the error in health) instead of
// silently disabling protection.
// ---------------------------------------------------------------------------

function createRemotePolicyLoader({policyPath, learnedPath, log = () => {}}) {
  let cachedText = null;
  let cachedBase = null;
  let cachedDocument = null;
  let loadedAt = null;
  let lastError = null;
  const fail = (code, message) => {
    if (lastError !== code) { lastError = code; log('policy-error', {code}); }
    if (cachedBase) return cachedBase;
    throw new Error(message);
  };
  const loadBase = () => {
    let text;
    try { text = fs.readFileSync(policyPath, 'utf8'); }
    catch (error) {
      return fail('read-' + String(error?.code || 'failed').toLowerCase(),
        'Remote context guard policy is not readable (' + (error?.code || 'read failed') + ').');
    }
    if (cachedBase && text === cachedText) return cachedBase;
    let document;
    try { document = JSON.parse(text); }
    catch { return fail('invalid-json', 'Remote context guard policy is not valid JSON.'); }
    if (!document || typeof document !== 'object' || Array.isArray(document)) {
      return fail('invalid-root', 'Remote context guard policy must be a JSON object.');
    }
    const normalized = normalizeContextGuardOptions(document);
    if (!normalized.configured || !normalized.enabled || normalized.status !== 'enabled') {
      return fail('disabled-or-invalid', 'Remote context guard policy must stay enabled with valid token settings.');
    }
    cachedText = text;
    cachedBase = normalized;
    cachedDocument = document;
    loadedAt = new Date().toISOString();
    lastError = null;
    log('policy-loaded', {
      enabled: normalized.enabled,
      turnLimit: normalized.turnLimit,
      inputItemLimit: normalized.inputItemLimit,
      contextWindowTokens: normalized.contextWindowTokens,
      autoCompactTokenLimit: normalized.autoCompactTokenLimit,
      signalTokens: normalized.signalTokens,
      modelPolicyCount: Object.keys(normalized.modelPolicies).length,
      bufferAlwaysModels: normalized.bufferAlwaysModels.length,
      compressionEnabled: normalized.compression?.enabled === true,
      ccrEnabled: normalized.compression?.strategies?.ccr?.enabled === true
    });
    return cachedBase;
  };
  const getContextGuardConfig = () => {
    const base = loadBase();
    let learned = {};
    try { learned = JSON.parse(fs.readFileSync(learnedPath, 'utf8')); } catch {}
    return mergeLearnedContextGuardConfig(base, learned, Date.now());
  };
  getContextGuardConfig.describe = () => ({
    path: policyPath, loaded: Boolean(cachedBase), loadedAt, document: cachedDocument, error: lastError
  });
  getContextGuardConfig.loadBase = loadBase;
  return getContextGuardConfig;
}

function defaultPolicyPath() {
  const candidates = [
    path.join(__dirname, 'remote-context-guard.json'),
    path.join(process.cwd(), 'remote-context-guard.json'),
    '/app/injector/remote-context-guard.json'
  ];
  for (const candidate of candidates) {
    try { if (fs.statSync(candidate).isFile()) return candidate; } catch {}
  }
  return candidates[0];
}

function resolveConfig(env = process.env) {
  const port = envInteger(env, 'REMOTE_FILTER_PORT', DEFAULT_PORT, {min: 0, max: 65535});
  const host = envString(env, 'REMOTE_FILTER_HOST') || '0.0.0.0';
  if (!/^[A-Za-z0-9.:\-[\]]+$/.test(host)) throw new Error('REMOTE_FILTER_HOST is not a valid bind address.');
  const stateDir = path.resolve(envString(env, 'REMOTE_FILTER_STATE_DIR') || DEFAULT_STATE_DIR);
  const policyOverride = envString(env, 'REMOTE_FILTER_POLICY_PATH');
  const policyPath = policyOverride ? path.resolve(policyOverride) : defaultPolicyPath();
  const upstreamRaw = envString(env, 'REMOTE_FILTER_UPSTREAM');
  if (!upstreamRaw) {
    throw new Error('REMOTE_FILTER_UPSTREAM is required and must be an explicit origin (for example http://sub2api:8080).');
  }
  const upstream = validateRemoteUpstream(upstreamRaw);
  const maxBodyBytes = envInteger(env, 'REMOTE_FILTER_MAX_BODY_BYTES', DEFAULT_MAX_BODY_BYTES, {min: 1});
  const maxActive = envInteger(env, 'REMOTE_FILTER_MAX_ACTIVE', DEFAULT_MAX_ACTIVE, {min: 0});
  const spoolThreshold = envInteger(env, 'REMOTE_FILTER_SPOOL_THRESHOLD_BYTES', DEFAULT_SPOOL_THRESHOLD_BYTES, {min: 0});
  const maxSessionEntries = envInteger(env, 'REMOTE_FILTER_MAX_SESSION_ENTRIES', DEFAULT_MAX_SESSION_ENTRIES, {min: 1});
  const maxWindowEntries = envInteger(env, 'REMOTE_FILTER_MAX_WINDOW_ENTRIES', DEFAULT_MAX_WINDOW_ENTRIES, {min: 1});
  const shutdownDrainMs = envInteger(env, 'REMOTE_FILTER_SHUTDOWN_DRAIN_MS', DEFAULT_SHUTDOWN_DRAIN_MS, {min: 100, max: 600000});
  const metricsFlushMs = envInteger(env, 'REMOTE_FILTER_METRICS_FLUSH_MS', DEFAULT_METRICS_FLUSH_MS, {min: 100, max: 3600000});
  const healthcheckTimeoutMs = envInteger(env, 'REMOTE_FILTER_HEALTHCHECK_TIMEOUT_MS', DEFAULT_HEALTHCHECK_TIMEOUT_MS, {min: 100, max: 60000});
  const overrides = {};
  for (const [key, name, min] of [
    ['deadlineMs', 'REMOTE_FILTER_DEADLINE_MS', 1],
    ['heartbeatMs', 'REMOTE_FILTER_HEARTBEAT_MS', 1],
    ['idleTimeoutMs', 'REMOTE_FILTER_IDLE_TIMEOUT_MS', 1],
    ['streamWaitBudgetMs', 'REMOTE_FILTER_STREAM_WAIT_BUDGET_MS', 0]
  ]) {
    if (env?.[name] !== undefined && env[name] !== '') overrides[key] = envInteger(env, name, undefined, {min});
  }
  const agentrouterModels = new Set((envString(env, 'REMOTE_FILTER_AGENTROUTER_MODELS') || '')
    .split(',').map(value => value.trim()).filter(Boolean));
  const dashboardToken = envString(env, 'REMOTE_FILTER_DASHBOARD_TOKEN');
  if (dashboardToken && (dashboardToken.length < 16 || dashboardToken.length > 256
      || !/^[A-Za-z0-9._~-]+$/.test(dashboardToken))) {
    throw new Error('REMOTE_FILTER_DASHBOARD_TOKEN must be 16-256 URL-safe characters when set.');
  }
  return {port, host, stateDir, policyPath, upstream, maxBodyBytes, maxActive, spoolThreshold,
    maxSessionEntries, maxWindowEntries, shutdownDrainMs, metricsFlushMs, healthcheckTimeoutMs,
    overrides, agentrouterModels, dashboardToken};
}

function ensureStateDir(stateDir) {
  fs.mkdirSync(stateDir, {recursive: true});
  const stat = fs.statSync(stateDir);
  if (!stat.isDirectory()) throw new Error('REMOTE_FILTER_STATE_DIR must be a directory.');
  fs.accessSync(stateDir, fs.constants.R_OK | fs.constants.W_OK);
}

// ---------------------------------------------------------------------------
// Remote service
// ---------------------------------------------------------------------------

async function startRemoteFilter(env = process.env, {output = process.stdout} = {}) {
  assertNode();
  const config = resolveConfig(env);
  requireOnlinePolicy();
  ensureStateDir(config.stateDir);
  const runtimeRoot = path.join(__dirname, '.runtime');
  const files = {
    affinity: path.join(config.stateDir, 'session-affinity.json'),
    windows: path.join(config.stateDir, 'context-guard-windows.json'),
    learned: path.join(config.stateDir, 'context-guard-learned.json'),
    metrics: path.join(config.stateDir, 'metrics.json')
  };
  const state = {stopping: false, startedAtMs: Date.now()};
  const activeUiStreams = new Set();
  let metricsTimer = null;
  const recorder = new Recorder();
  try { recorder.hydrate(JSON.parse(fs.readFileSync(files.metrics, 'utf8'))); } catch {}

  // Structured, redacted stdout logging only. No local log files, no bodies,
  // no Authorization/API keys, and no raw tenant identifiers.
  let flushMetrics = () => {};
  const log = (event, data = {}) => {
    try {
      const safe = sanitizeLogValue(data);
      const fields = safe && typeof safe === 'object' && !Array.isArray(safe) ? safe : {value: safe};
      output.write(JSON.stringify({time: new Date().toISOString(), service: REMOTE_SERVICE,
        event: String(event), ...fields}) + '\n');
    } catch {}
    if (event === 'request-finished' && !state.stopping && !metricsTimer) {
      metricsTimer = setTimeout(() => { metricsTimer = null; flushMetrics(); }, 250);
      metricsTimer.unref?.();
    }
  };
  const policyLoader = createRemotePolicyLoader({policyPath: config.policyPath, learnedPath: files.learned, log});
  // Fail fast at startup: invalid or disabled policy must not start a listener.
  policyLoader.loadBase();
  const getContextGuardConfig = policyLoader;
  const sessionAffinity = new SessionAffinityStore(files.affinity, {maxEntries: config.maxSessionEntries});
  const contextWindowStore = new ContextWindowStore(files.windows, {maxEntries: config.maxWindowEntries});
  const buildInfo = readBuildInfo(runtimeRoot, env);
  flushMetrics = () => {
    try { atomicWrite(files.metrics, JSON.stringify(recorder.toJSON())); }
    catch (error) { log('metrics-flush-error', {code: error?.code || 'failed'}); }
  };
  // Make sure the promised state file set exists from the start. All writes are
  // atomic renames; stores persist synchronously on every reservation/learning.
  flushMetrics();
  // Create only missing files: an existing (even if older) state file is never
  // rewritten or replaced during startup.
  if (!fs.existsSync(files.affinity)) sessionAffinity.persist();
  if (!fs.existsSync(files.windows)) contextWindowStore.persist();
  if (!fs.existsSync(files.learned)) {
    try { atomicWrite(files.learned, JSON.stringify({version: 1, models: {}}, null, 2) + '\n'); }
    catch (error) { log('state-init-error', {code: error?.code || 'failed'}); }
  }

  const objectOrEmpty = value => value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  let observerCache = {stamp: null, value: null};
  const addCapabilities = (entry, rule) => {
    for (const key of ['hardTurnLimit', 'hardInputItemLimit', 'hardContextTokens', 'softContextTokens']) {
      if (Number.isSafeInteger(rule?.[key]) && rule[key] > 0) {
        entry[key] = Math.min(entry[key] ?? Infinity, rule[key]);
      }
    }
    for (const key of ['textOnly', 'nativeCompactionUnsupported', 'newSessionRequired']) {
      if (rule?.[key] === true) entry[key] = true;
    }
    if (Number.isSafeInteger(rule?.imageLimitBytes) && rule.imageLimitBytes > 0) {
      entry.imageLimitBytes = rule.imageLimitBytes;
    }
    if (Array.isArray(rule?.unavailableModels)) {
      entry.unavailableModels = [...new Set([...(entry.unavailableModels || []), ...rule.unavailableModels.filter(v => typeof v === 'string')])];
    }
  };
  const ruleKind = rule => {
    if (rule?.hardTurnLimit || rule?.turnLimit) return 'session_turn_limit';
    if (rule?.hardInputItemLimit || rule?.inputItemLimit) return 'input_item_limit';
    if (rule?.hardContextTokens || rule?.softContextTokens) return 'context_limit';
    return 'limit_observed';
  };
  const ruleSummary = rule => {
    const parts = [];
    for (const [key, label] of [['hardTurnLimit', '硬轮次'], ['turnLimit', '轮次预警'],
      ['hardInputItemLimit', '硬输入项'], ['inputItemLimit', '输入项预警'],
      ['hardContextTokens', '硬上下文'], ['softContextTokens', '软上下文']]) {
      if (Number.isSafeInteger(rule?.[key]) && rule[key] > 0) parts.push(label + ' ' + rule[key]);
    }
    if (typeof rule?.source === 'string' && rule.source) parts.push('来源 ' + rule.source);
    return parts.join(' · ') || '已观测';
  };
  const observerEvidence = (at, source, host, model, kind, detail) => ({
    at: typeof at === 'string' ? at : null, source, host: host || '—',
    model: model || '—', kind: kind || 'limit_observed', detail: detail || '—'
  });
  const readGeneratedAt = stat => stat ? new Date(stat.mtimeMs).toISOString() : null;
  const remoteObserverState = () => {
    let stat = null;
    try { stat = fs.statSync(files.learned); } catch {}
    const stamp = stat ? stat.mtimeMs + ':' + stat.size : 'missing';
    if (observerCache.stamp === stamp && observerCache.value) return observerCache.value;
    let data = null;
    let readable = false;
    if (stat) {
      try {
        data = JSON.parse(fs.readFileSync(files.learned, 'utf8'));
        readable = !!data && typeof data === 'object' && !Array.isArray(data);
      } catch {}
    }
    const learned = readable ? data : {};
    const models = objectOrEmpty(learned.models);
    const accounts = objectOrEmpty(learned.accounts);
    const windows = objectOrEmpty(learned.windows);
    const failures = objectOrEmpty(learned.compactionFailures);
    const bufferEvidence = objectOrEmpty(learned.bufferAlwaysEvidence);
    const evidence = [];
    let modelRuleCount = 0;

    for (const [model, rawRule] of Object.entries(models)) {
      const rule = objectOrEmpty(rawRule);
      // Window-scoped rules are mirrored into learned.models by the core
      // learner. The canonical evidence already lives in learned.windows;
      // counting both would double every window observation.
      if (!Object.keys(rule).length || rule.scope === 'window') continue;
      modelRuleCount++;
      evidence.push(observerEvidence(rule.observedAt, 'remote-filter',
        rule.accountFingerprint ? '账号 ' + rule.accountFingerprint : '模型级',
        model, ruleKind(rule), ruleSummary(rule)));
    }

    const accountChannels = [];
    let accountRuleCount = 0;
    for (const [fingerprint, rawRules] of Object.entries(accounts)) {
      const rules = objectOrEmpty(rawRules);
      const entry = {host: '账号 ' + fingerprint, models: [], counts: {}, lastSeenAt: null};
      for (const [model, rawRule] of Object.entries(rules)) {
        const rule = objectOrEmpty(rawRule);
        if (!Object.keys(rule).length) continue;
        accountRuleCount++;
        if (!entry.models.includes(model)) entry.models.push(model);
        addCapabilities(entry, rule);
        if (typeof rule.observedAt === 'string' && (!entry.lastSeenAt || rule.observedAt > entry.lastSeenAt)) {
          entry.lastSeenAt = rule.observedAt;
        }
        evidence.push(observerEvidence(rule.observedAt, 'remote-filter', entry.host, model, ruleKind(rule), ruleSummary(rule)));
      }
      if (entry.models.length) accountChannels.push([fingerprint, entry]);
    }
    accountChannels.sort((a, b) => String(b[1].lastSeenAt || '').localeCompare(String(a[1].lastSeenAt || '')));

    for (const [windowKey, rawRule] of Object.entries(windows)) {
      const rule = objectOrEmpty(rawRule);
      if (!Object.keys(rule).length) continue;
      evidence.push(observerEvidence(rule.observedAt, 'remote-filter',
        '窗口 ' + String(windowKey).slice(0, 12), rule.model, ruleKind(rule), ruleSummary(rule)));
    }

    let failureCount = 0;
    for (const [windowKey, rawRule] of Object.entries(failures)) {
      const rule = objectOrEmpty(rawRule);
      if (!Object.keys(rule).length) continue;
      failureCount++;
      const detail = ['失败 ' + (Number(rule.failures) || 0) + ' 次'];
      if (typeof rule.lastErrorCode === 'string' && rule.lastErrorCode) detail.push('最近错误 ' + rule.lastErrorCode);
      if (typeof rule.source === 'string' && rule.source) detail.push('来源 ' + rule.source);
      evidence.push(observerEvidence(rule.observedAt, 'remote-compaction',
        '窗口 ' + String(windowKey).slice(0, 12), rule.model, 'native_compaction_failed', detail.join(' · ')));
    }

    let bufferAlwaysCount = 0;
    for (const [model, rawRule] of Object.entries(bufferEvidence)) {
      const rule = objectOrEmpty(rawRule);
      if (!Object.keys(rule).length) continue;
      bufferAlwaysCount++;
      const detail = ['全缓冲'];
      if (typeof rule.errorCode === 'string' && rule.errorCode) detail.push('错误 ' + rule.errorCode);
      if (typeof rule.kind === 'string' && rule.kind) detail.push('类型 ' + rule.kind);
      evidence.push(observerEvidence(rule.observedAt, 'remote-filter', '模型级', model,
        'post-content-retryable-error', detail.join(' · ')));
    }

    const channels = {};
    for (const [fingerprint, entry] of accountChannels.slice(0, MAX_UI_OBSERVER_CHANNELS)) channels[fingerprint] = entry;
    const value = {
      status: readable ? 'ready' : 'degraded',
      generatedAt: readGeneratedAt(stat),
      lookbackHours: 24,
      codexErrors: [],
      links: [],
      channels,
      recentEvidence: evidence.filter(item => item.at)
        .sort((a, b) => (Date.parse(b.at) || 0) - (Date.parse(a.at) || 0)).slice(0, 24),
      counts: {
        evidence: evidence.length,
        models: modelRuleCount,
        learnedWindows: Object.keys(windows).length,
        learnedAccounts: Object.keys(accounts).length,
        accountRules: accountRuleCount,
        channels: accountChannels.length,
        compactionFailures: failureCount,
        bufferAlwaysEvidence: bufferAlwaysCount,
        codexErrors: 0,
        adminRecords: 0,
        adminDetails: 0
      },
      sources: {
        codexSessions: {available: false, filesScanned: 0, errorsThisScan: 0, message: '远程模式不读取本机 Codex 日志'},
        ccSwitch: {available: false, lastSyncAt: null, message: '远程模式不读取本机 CC Switch 日志'},
        filterLog: {available: true, source: 'remote-filter-memory-and-learned'},
        sub2apiOps: {available: false, reachable: false, message: '远程模式不读取本机运维接口；证据来自响应头与持久学习文件'}
      },
      localConfig: {observedHostsNotInLocal: []}
    };
    observerCache = {stamp, value};
    return value;
  };
  const dashboardGuard = guard => guard ? {
    enabled: guard.enabled, configured: guard.configured, status: guard.status,
    turnLimit: guard.turnLimit, inputItemLimit: guard.inputItemLimit,
    contextWindowTokens: guard.contextWindowTokens, autoCompactTokenLimit: guard.autoCompactTokenLimit,
    overflowModel: guard.overflowModel, overflowAt: guard.overflowAt,
    models: guard.models, agents: guard.agents, protocols: guard.protocols,
    bufferModels: guard.bufferModels, bufferAlwaysModels: guard.bufferAlwaysModels,
    bufferMinTurns: guard.bufferMinTurns, compactionPausedModels: guard.compactionPausedModels,
    compression: guard.compression, turnWindow: guard.turnWindow
  } : null;
  const dashboardState = stats => {
    let guard = null;
    try { guard = getContextGuardConfig(); } catch {}
    return {
      state: state.stopping ? 'stopping' : 'filtering', filterVersion: FILTER_VERSION,
      upstream: config.upstream, startedAt: new Date(state.startedAtMs).toISOString(),
      contextGuard: dashboardGuard(guard), stats: stats ? {...stats} : null,
      contextGuardWindows: contextWindowStore.entries.size,
      contextGuardWindowLimit: contextWindowStore.maxEntries,
      sessionAffinityEntries: sessionAffinity.entries.size,
      sessionAffinityLimit: sessionAffinity.maxEntries,
      observer: remoteObserverState()
    };
  };
  const dashboardPayload = stats => ({snapshot: recorder.snapshot(), state: dashboardState(stats)});

  const sendJson = (res, status, payload, extraHeaders = {}) => {
    if (res.writableEnded || res.destroyed) return;
    res.writeHead(status, {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extraHeaders});
    res.end(JSON.stringify(payload));
  };
  const notFound = () => ({error: {type: 'invalid_request_error', code: 'not_found', message: 'Not found.'}});
  const sessionsPayload = () => ({
    sessionAffinityEntries: sessionAffinity.entries.size,
    contextGuardWindows: contextWindowStore.entries.size,
    maxSessionEntries: sessionAffinity.maxEntries,
    maxWindowEntries: contextWindowStore.maxEntries,
    learned: learnedSummary(files.learned)
  });
  const healthPayload = stats => {
    let guard = null;
    try { guard = getContextGuardConfig(); } catch {}
    return {
      ok: !state.stopping,
      service: REMOTE_SERVICE,
      proxyService: SERVICE,
      filterVersion: FILTER_VERSION,
      pid: process.pid,
      startedAt: new Date(state.startedAtMs).toISOString(),
      generatedAt: new Date().toISOString(),
      upstream: config.upstream,
      build: buildInfo,
      guard: guardSummary(guard || {}),
      policy: policyLoader.describe(),
      sessions: sessionsPayload(),
      recorder: recorder.snapshot(),
      stats: stats ? {...stats} : null
    };
  };
  const metricsPayload = stats => ({
    ok: !state.stopping,
    service: REMOTE_SERVICE,
    filterVersion: FILTER_VERSION,
    generatedAt: new Date().toISOString(),
    sessions: sessionsPayload(),
    metrics: recorder.snapshot(),
    stats: stats ? {...stats} : null
  });

  let lastStats = null;
  const requestGate = async ({req, res, route, stats}) => {
    lastStats = stats;
    const method = String(req.method || '').toUpperCase();
    const pathname = new URL(req.url, 'http://127.0.0.1').pathname;
    // 1. Remote observability routes. Loopback/private source is decided from
    // the socket only, never from X-Forwarded-For/X-Real-IP/Host.
    if (route === HEALTH_ROUTE || route === METRICS_ROUTE || route.startsWith(REMOTE_PREFIX)) {
      if (!isAdminSourceAddress(req.socket.remoteAddress)) {
        sendJson(res, 403, {error: {type: 'forbidden', code: 'admin_source_not_allowed',
          message: 'Remote filter observability endpoints are restricted to loopback or private network sources.'}});
        return true;
      }
      const uiRoutes = [UI_ROUTE, UI_LOGIN_ROUTE, UI_LOGOUT_ROUTE, UI_SESSION_ROUTE, UI_STREAM_ROUTE, UI_SNAPSHOT_ROUTE];
      if (uiRoutes.includes(route)) {
        if (!config.dashboardToken) {
          sendJson(res, 404, notFound());
          return true;
        }
        if (route === UI_ROUTE) {
          if (method !== 'GET') {
            sendJson(res, 405, {error: {type: 'invalid_request_error', code: 'method_not_allowed',
              message: 'Use GET for the remote dashboard.'}}, {allow: 'GET'});
            return true;
          }
          try {
            const html = remoteDashboardHtml();
            res.writeHead(200, UI_HTML_HEADERS);
            res.end(html);
          } catch (error) {
            log('dashboard-render-error', {code: error?.message || 'template-mismatch'});
            sendJson(res, 500, {error: {type: 'server_error', code: 'dashboard_unavailable',
              message: 'Remote dashboard template is unavailable.'}});
          }
          return true;
        }
        if (route === UI_LOGIN_ROUTE) {
          if (method !== 'POST') {
            sendJson(res, 405, {error: {type: 'invalid_request_error', code: 'method_not_allowed',
              message: 'Use POST for remote dashboard login.'}}, {allow: 'POST'});
            return true;
          }
          if (state.stopping) {
            sendJson(res, 503, {error: {type: 'server_error', code: 'shutting_down',
              message: 'Remote filter is shutting down.'}});
            return true;
          }
          if (!isSameOriginDashboardRequest(req)) {
            sendJson(res, 403, {error: {type: 'forbidden', code: 'cross_origin_dashboard_request',
              message: 'Dashboard login must be same-origin.'}});
            return true;
          }
          if (env.NODE_ENV === 'production' && !isHttpsDashboardRequest(req)) {
            sendJson(res, 400, {error: {type: 'invalid_request_error', code: 'https_required',
              message: 'Remote dashboard login requires HTTPS when NODE_ENV=production.'}});
            return true;
          }
          try {
            const body = await readDashboardJson(req);
            const given = typeof body?.token === 'string' ? body.token.trim() : '';
            if (!dashboardTokenMatches(given, config.dashboardToken)) {
              sendJson(res, 401, {error: {type: 'authentication_error', code: 'invalid_dashboard_token',
                message: 'Remote dashboard token is missing or invalid.'}}, {'www-authenticate': 'Bearer'});
              return true;
            }
            sendJson(res, 200, {ok: true}, {'set-cookie': dashboardCookie(req, config.dashboardToken)});
          } catch (error) {
            const status = Number.isInteger(error?.status) ? error.status : 400;
            sendJson(res, status, {error: {type: 'invalid_request_error',
              code: error?.code || 'invalid_login_request', message: error?.message || 'Invalid login request.'}});
          }
          return true;
        }
        if (route === UI_LOGOUT_ROUTE) {
          if (method !== 'POST') {
            sendJson(res, 405, {error: {type: 'invalid_request_error', code: 'method_not_allowed',
              message: 'Use POST for remote dashboard logout.'}}, {allow: 'POST'});
            return true;
          }
          if (!isSameOriginDashboardRequest(req)) {
            sendJson(res, 403, {error: {type: 'forbidden', code: 'cross_origin_dashboard_request',
              message: 'Dashboard logout must be same-origin.'}});
            return true;
          }
          sendJson(res, 200, {ok: true}, {'set-cookie': dashboardCookie(req, '', {clear: true})});
          return true;
        }
        if (method !== 'GET') {
          sendJson(res, 405, {error: {type: 'invalid_request_error', code: 'method_not_allowed',
            message: 'Use GET for the remote dashboard.'}}, {allow: 'GET'});
          return true;
        }
        if (!dashboardTokenMatches(requestDashboardToken(req), config.dashboardToken)) {
          sendJson(res, 401, {error: {type: 'authentication_error', code: 'invalid_dashboard_token',
            message: 'Remote dashboard token is missing or invalid.'}}, {'www-authenticate': 'Bearer'});
          return true;
        }
        if (route === UI_SESSION_ROUTE) {
          sendJson(res, 200, {authenticated: true});
          return true;
        }
        if (route === UI_SNAPSHOT_ROUTE) {
          sendJson(res, state.stopping ? 503 : 200, dashboardPayload(stats));
          return true;
        }
        if (state.stopping) {
          sendJson(res, 503, {error: {type: 'server_error', code: 'shutting_down',
            message: 'Remote filter is shutting down.'}});
          return true;
        }
        if (activeUiStreams.size >= MAX_UI_STREAMS) {
          sendJson(res, 429, {error: {type: 'rate_limit_error', code: 'too_many_dashboard_streams',
            message: 'Too many remote dashboard streams are open.'}});
          return true;
        }
        res.writeHead(200, {'content-type': 'text/event-stream; charset=utf-8',
          'cache-control': 'no-cache, no-store', 'connection': 'keep-alive',
          'x-accel-buffering': 'no', 'x-content-type-options': 'nosniff'});
        res.flushHeaders?.();
        let closed = false;
        let waitingDrain = false;
        let snapshotTimer = null;
        let pingTimer = null;
        let drainTimer = null;
        let stopStream;
        let push;
        const onDrain = () => {
          waitingDrain = false;
          if (drainTimer) {
            clearTimeout(drainTimer);
            drainTimer = null;
          }
          push();
        };
        const cleanup = () => {
          if (closed) return;
          closed = true;
          clearInterval(snapshotTimer);
          clearInterval(pingTimer);
          if (drainTimer) {
            clearTimeout(drainTimer);
            drainTimer = null;
          }
          res.removeListener('drain', onDrain);
          activeUiStreams.delete(stopStream);
        };
        stopStream = () => {
          cleanup();
          if (!res.writableEnded && !res.destroyed) {
            try { res.end(); } catch {}
          }
        };
        activeUiStreams.add(stopStream);
        push = () => {
          if (closed || res.writableEnded || res.destroyed) return;
          if (state.stopping) {
            stopStream();
            return;
          }
          if (waitingDrain) {
            if (res.writableLength > 1024 * 1024) {
              cleanup();
              res.destroy();
            }
            return;
          }
          let frame;
          try { frame = 'event: snapshot\ndata: ' + JSON.stringify(dashboardPayload(stats)) + '\n\n'; }
          catch { stopStream(); return; }
          let accepted;
          try { accepted = res.write(frame); }
          catch { stopStream(); return; }
          if (accepted === false) {
            waitingDrain = true;
            drainTimer = setTimeout(() => {
              if (closed || !waitingDrain) return;
              log('dashboard-stream-slow-client', {bufferedBytes: res.writableLength});
              cleanup();
              res.destroy();
            }, UI_STREAM_DRAIN_TIMEOUT_MS);
            drainTimer.unref?.();
            res.once('drain', onDrain);
          }
        };
        snapshotTimer = setInterval(push, 1000);
        pingTimer = setInterval(() => {
          if (!closed && !waitingDrain && !res.writableEnded && !res.destroyed) {
            try { res.write(': ping\n\n'); } catch { stopStream(); }
          }
        }, 15000);
        req.on('close', cleanup);
        res.on('close', cleanup);
        res.on('error', cleanup);
        push();
        return true;
      }
      if (route === HEALTH_ROUTE || route === METRICS_ROUTE) {
        if (method !== 'GET') {
          sendJson(res, 405, {error: {type: 'invalid_request_error', code: 'method_not_allowed',
            message: 'Use GET for remote filter observability endpoints.'}}, {allow: 'GET'});
          return true;
        }
        const payload = route === HEALTH_ROUTE ? healthPayload(stats) : metricsPayload(stats);
        sendJson(res, state.stopping ? 503 : 200, payload);
        return true;
      }
      sendJson(res, 404, notFound());
      return true;
    }
    // 2. Never expose the local control plane (health/observer/ui/stream/stop).
    if (route === ADMIN || route.startsWith(ADMIN)) {
      sendJson(res, 404, notFound());
      return true;
    }
    // 3. Strict API allowlist. Only exact Responses paths (with optional
    // single trailing slash and query string) and GET/POST are forwarded.
    if (!ALLOWED_API_PATHS.has(pathname)) {
      sendJson(res, 404, notFound());
      return true;
    }
    if (!ALLOWED_API_METHODS.has(method)) {
      sendJson(res, 405, {error: {type: 'invalid_request_error', code: 'method_not_allowed',
        message: 'Only GET and POST are forwarded by the remote filter.'}}, {allow: 'GET, POST'});
      return true;
    }
    if (state.stopping) {
      sendJson(res, 503, {error: {type: 'server_error', code: 'shutting_down',
        message: 'Remote filter is shutting down.'}});
      return true;
    }
    return false;
  };

  const proxyOptions = {
    getUpstream: () => config.upstream,
    upstreamValidator: validateRemoteUpstream,
    token: randomBytes(32).toString('hex'), // local control plane is disabled; never persisted/logged
    log,
    recorder,
    preserveHost: true,
    allowBrowserOrigin: true,
    adminEnabled: false,
    allowCompactGet: true,
    requestGate,
    getAgentrouterModels: () => config.agentrouterModels,
    getContextGuardConfig,
    sessionAffinity,
    contextWindowStore,
    contextGuardLearnedPath: files.learned,
    getTenantId: ({headers}) => deriveTenantId(headers),
    limit: config.maxBodyBytes,
    maxActive: config.maxActive,
    spoolThreshold: config.spoolThreshold,
    responseSpoolThreshold: config.spoolThreshold,
    ...config.overrides
  };
  const server = makeProxy(proxyOptions);
  server.requestTimeout = 120000;
  try {
    await new Promise((resolve, reject) => {
      const onError = error => { server.removeListener('listening', onListening); reject(error); };
      const onListening = () => { server.removeListener('error', onError); resolve(); };
      server.once('error', onError);
      server.once('listening', onListening);
      server.listen(config.port, config.host);
    });
  } catch (error) {
    throw new Error('Remote filter could not listen on ' + config.host + ':' + config.port + ' (' + (error?.code || error?.message || 'error') + ').');
  }
  const actualPort = server.address().port;
  server.on('error', error => log('server-error', {code: error?.code || 'error'}));

  const metricsInterval = setInterval(flushMetrics, config.metricsFlushMs);
  metricsInterval.unref?.();

  let shuttingDown = false, finished = false, drainTimer = null, forceTimer = null;
  let resolveStopped;
  const stopped = new Promise(resolve => { resolveStopped = resolve; });
  const finishShutdown = source => {
    if (finished) return;
    finished = true;
    clearInterval(metricsInterval);
    if (metricsTimer) { clearTimeout(metricsTimer); metricsTimer = null; }
    if (drainTimer) clearTimeout(drainTimer);
    if (forceTimer) clearTimeout(forceTimer);
    process.removeListener('SIGTERM', onSigterm);
    process.removeListener('SIGINT', onSigint);
    flushMetrics();
    log('remote-filter-stopped', {source, uptimeMs: Date.now() - state.startedAtMs});
    resolveStopped();
  };
  const shutdown = (source = 'signal') => {
    if (shuttingDown) return stopped;
    shuttingDown = true;
    state.stopping = true;
    for (const stop of [...activeUiStreams]) {
      try { stop(); } catch {}
    }
    log('remote-filter-stopping', {source, activeRequests: lastStats?.activeRequests ?? null});
    // Let any response currently being written finish; refuse new requests via
    // requestGate, stop accepting connections, then bound the drain.
    const beginDrain = () => {
      server.close(() => finishShutdown(source));
      server.closeIdleConnections?.();
      if (config.shutdownDrainMs > 0) {
        drainTimer = setTimeout(() => {
          log('remote-filter-force-close', {afterMs: config.shutdownDrainMs});
          server.closeAllConnections?.();
        }, config.shutdownDrainMs);
        drainTimer.unref?.();
      } else {
        server.closeAllConnections?.();
      }
    };
    forceTimer = setTimeout(beginDrain, 25);
    forceTimer.unref?.();
    return stopped;
  };
  const onSigterm = () => { shutdown('SIGTERM'); };
  const onSigint = () => { shutdown('SIGINT'); };
  process.once('SIGTERM', onSigterm);
  process.once('SIGINT', onSigint);

  log('remote-filter-started', {
    filterVersion: FILTER_VERSION,
    host: config.host,
    port: actualPort,
    upstream: config.upstream,
    stateDir: config.stateDir,
    policyPath: config.policyPath,
    maxBodyBytes: config.maxBodyBytes,
    maxActive: config.maxActive,
    maxSessionEntries: config.maxSessionEntries,
    maxWindowEntries: config.maxWindowEntries,
    agentrouterModels: config.agentrouterModels.size,
    storeLimits: {sessionAffinity: sessionAffinity.maxEntries, contextGuardWindows: contextWindowStore.maxEntries},
    buildCommit: buildInfo.injectorCommit,
    commitSource: buildInfo.commitSource
  });

  return {server, config, port: actualPort, shutdown, stopped, log, files, recorder, sessionAffinity, contextWindowStore,
    policyLoader, buildInfo};
}

// ---------------------------------------------------------------------------
// CLI helpers
// ---------------------------------------------------------------------------

async function runSelfCheck(env = process.env) {
  assertNode();
  const config = resolveConfig(env);
  requireOnlinePolicy();
  await loadCompression();
  await loadSummaryPromptDefaults();
  ensureStateDir(config.stateDir);
  const learnedPath = path.join(config.stateDir, 'context-guard-learned.json');
  const policyLoader = createRemotePolicyLoader({policyPath: config.policyPath, learnedPath, log: () => {}});
  const guard = policyLoader();
  if (!guard.configured || !guard.enabled) {
    throw new Error('Remote context guard policy is not enabled.');
  }
  // Load existing durable state to prove the files are readable. No listener
  // is started and no server state is modified.
  const sessionAffinity = new SessionAffinityStore(path.join(config.stateDir, 'session-affinity.json'),
    {maxEntries: config.maxSessionEntries});
  const contextWindowStore = new ContextWindowStore(path.join(config.stateDir, 'context-guard-windows.json'),
    {maxEntries: config.maxWindowEntries});
  return {
    ok: true,
    service: REMOTE_SERVICE,
    filterVersion: FILTER_VERSION,
    upstream: config.upstream,
    policyPath: config.policyPath,
    stateDir: config.stateDir,
    guard: guardSummary(guard),
    stores: {
      sessionAffinityEntries: sessionAffinity.entries.size,
      contextGuardWindows: contextWindowStore.entries.size,
      maxSessionEntries: sessionAffinity.maxEntries,
      maxWindowEntries: contextWindowStore.maxEntries
    },
    compressionLoaded: true,
    build: readBuildInfo(path.join(__dirname, '.runtime'), env)
  };
}

function runHealthcheck(env = process.env) {
  const port = envInteger(env, 'REMOTE_FILTER_PORT', DEFAULT_PORT, {min: 1, max: 65535});
  const timeoutMs = envInteger(env, 'REMOTE_FILTER_HEALTHCHECK_TIMEOUT_MS', DEFAULT_HEALTHCHECK_TIMEOUT_MS, {min: 100, max: 60000});
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (error, result) => {
      if (settled) return;
      settled = true;
      if (error) reject(error); else resolve(result);
    };
    const request = http.request({host: '127.0.0.1', port, path: HEALTH_ROUTE, method: 'GET',
      headers: {accept: 'application/json'}, timeout: timeoutMs}, response => {
      let text = '';
      response.setEncoding('utf8');
      response.on('data', chunk => {
        text += chunk;
        if (text.length > 1024 * 1024) request.destroy(new Error('Remote filter health response is too large.'));
      });
      response.on('error', error => done(error));
      response.on('end', () => {
        let payload = null;
        try { payload = JSON.parse(text); } catch {}
        if (response.statusCode !== 200 || !payload || payload.ok !== true || payload.service !== REMOTE_SERVICE) {
          done(new Error('Remote filter healthcheck failed' + (response.statusCode ? ' (HTTP ' + response.statusCode + ')' : '') + '.'));
          return;
        }
        done(null, {ok: true, filterVersion: payload.filterVersion ?? null, upstream: payload.upstream ?? null, port});
      });
    });
    request.on('timeout', () => request.destroy(new Error('Remote filter healthcheck timed out.')));
    request.on('error', error => done(error));
    request.end();
  });
}

async function main(argv = process.argv.slice(2)) {
  if (argv.length === 1 && argv[0] === '--self-check') {
    const result = await runSelfCheck(process.env);
    process.stdout.write(JSON.stringify({event: 'self-check', ...result}) + '\n');
    return;
  }
  if (argv.length === 1 && argv[0] === '--healthcheck') {
    const result = await runHealthcheck(process.env);
    process.stdout.write(JSON.stringify({event: 'healthcheck', ...result}) + '\n');
    return;
  }
  if (argv.length) throw new Error('Usage: node remote-filter.cjs [--self-check | --healthcheck]');
  const handle = await startRemoteFilter(process.env);
  await handle.stopped;
}

if (require.main === module) {
  main().catch(error => {
    process.stderr.write('remote-filter: ' + String(error?.message || error).slice(0, 500) + '\n');
    process.exitCode = 1;
  });
}

module.exports = {
  REMOTE_SERVICE, REMOTE_PREFIX, HEALTH_ROUTE, METRICS_ROUTE, ALLOWED_API_PATHS,
  deriveTenantId, clientApiKey, isAdminSourceAddress, isPrivateHttpHost, validateRemoteUpstream,
  defaultPolicyPath, resolveConfig, createRemotePolicyLoader, guardSummary, learnedSummary, remoteDashboardHtml,
  readBuildInfo, sanitizeLogValue, startRemoteFilter, runSelfCheck, runHealthcheck, main
};
