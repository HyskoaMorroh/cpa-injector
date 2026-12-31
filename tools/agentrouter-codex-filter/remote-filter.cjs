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
const {createHash, randomBytes} = require('node:crypto');
const {SERVICE, ADMIN, FILTER_VERSION, requireOnlinePolicy, makeProxy} = require('./proxy.cjs');
const {loadCompression, loadSummaryPromptDefaults} = require('./compression.cjs');
const {SessionAffinityStore, ContextWindowStore, normalizeContextGuardOptions} = require('./context-guard.cjs');
const {mergeLearnedContextGuardConfig} = require('./filter.cjs');
const {Recorder} = require('./metrics.cjs');
const {atomicWrite} = require('./config.cjs');

const REMOTE_SERVICE = 'cpa-remote-filter-v1';
const REMOTE_PREFIX = '/__remote_filter__';
const HEALTH_ROUTE = REMOTE_PREFIX + '/health';
const METRICS_ROUTE = REMOTE_PREFIX + '/metrics';
const TENANT_SALT = 'cpa-remote-tenant-v1';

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
  return {port, host, stateDir, policyPath, upstream, maxBodyBytes, maxActive, spoolThreshold,
    maxSessionEntries, maxWindowEntries, shutdownDrainMs, metricsFlushMs, healthcheckTimeoutMs,
    overrides, agentrouterModels};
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
  defaultPolicyPath, resolveConfig, createRemotePolicyLoader, guardSummary, learnedSummary,
  readBuildInfo, sanitizeLogValue, startRemoteFilter, runSelfCheck, runHealthcheck, main
};
