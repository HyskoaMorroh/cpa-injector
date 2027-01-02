'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const net = require('node:net');
const {spawn, execFile} = require('node:child_process');
const {randomBytes} = require('node:crypto');
const https = require('node:https');
const {SERVICE, ADMIN, FILTER_VERSION, makeProxy, localOrigin, upstreamOrigin} = require('./proxy.cjs');
const {ConfigRouter, discoverCcSwitch, atomicWrite, providerBase} = require('./config.cjs');
const {Recorder} = require('./metrics.cjs');
const {SessionAffinityStore, ContextWindowStore, mergeLearnedBufferPolicies, compactionPausedModels,
  createContextGuardLoader} = require('./context-guard.cjs');
const {readPublicObserverState, readObserverModelPolicies} = require('./codex-observer.cjs');

const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const LOG_MAX_BYTES = 4 * 1024 * 1024;
const LOG_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const DEFAULT_SHUTDOWN_DRAIN_MS = 30000;
// Persisted conversation-window and thread-affinity maps used to be capped at
// 512 entries (the ContextWindowStore constructor default). The live map hit
// that ceiling and began evicting active long-session state. Keep the library
// defaults backward compatible, but let the local service use configurable
// capacities that match its longer-running workload.
function envStoreLimit(name, fallback) {
  const raw = String(process.env[name] ?? '').trim();
  if (!/^\d+$/.test(raw)) return fallback;
  const value = Number(raw);
  return Number.isSafeInteger(value) && value >= 1 ? value : fallback;
}
const SESSION_AFFINITY_LIMIT = envStoreLimit('CPA_FILTER_MAX_SESSION_ENTRIES', 8192);
const CONTEXT_GUARD_WINDOW_LIMIT = envStoreLimit('CPA_FILTER_MAX_WINDOW_ENTRIES', 4096);
// Local operator override for the upstream streaming wait budget. The remote
// adapter already accepts REMOTE_FILTER_STREAM_WAIT_BUDGET_MS; this gives the
// local filter the same configurable, non-hardcoded recovery window.
function streamWaitBudgetOverride(env = process.env) {
  const raw = String(env?.CPA_FILTER_STREAM_WAIT_BUDGET_MS ?? '').trim();
  if (!/^\d+$/.test(raw)) return undefined;
  const value = Number(raw);
  return Number.isSafeInteger(value) && value >= 0 && value <= 0x7fffffff ? value : undefined;
}
const STREAM_WAIT_BUDGET_MS = streamWaitBudgetOverride();
function pruneLog(filename, now = Date.now(), maxBytes = LOG_MAX_BYTES) {
  if (!fs.existsSync(filename)) return;
  const original = fs.readFileSync(filename);
  const kept = [];
  let size = 0;
  for (const line of original.toString('utf8').trimEnd().split('\n').reverse()) {
    let time;
    try { time = Date.parse(JSON.parse(line).time); } catch { continue; }
    if (!Number.isFinite(time) || time < now - LOG_MAX_AGE_MS) continue;
    const bytes = Buffer.from(line + '\n');
    if (size + bytes.length > maxBytes) break;
    kept.push(bytes); size += bytes.length;
  }
  const retained = Buffer.concat(kept.reverse());
  if (original.equals(retained)) return;
  const temporary = filename + '.tmp';
  fs.writeFileSync(temporary, retained);
  try {
    fs.renameSync(temporary, filename);
  } catch (error) {
    // Windows can reject rename while an external log reader (dashboard,
    // editor, antivirus) holds the destination without delete sharing.
    // Retention must never crash the live proxy; retry on the next 60s tick.
    if (!['EPERM', 'EACCES', 'EBUSY'].includes(error.code)) throw error;
  }
}
// Buffered appender: request handling never waits on disk; the log file is
// reopened on every flush so retention/rotation can safely rename it.
function createLogWriter(filename, {maxBytes = LOG_MAX_BYTES, flushMs = 100} = {}) {
  let queue = [], timer = null, flushing = null, bytes = 0;
  try { bytes = fs.statSync(filename).size; } catch {}
  const schedule = () => {
    if (timer) return;
    timer = setTimeout(() => { timer = null; flush(); }, flushMs);
  };
  const flush = async () => {
    clearTimeout(timer);
    timer = null;
    if (flushing) { await flushing; return flush(); }
    if (!queue.length) return;
    const payload = queue.join('');
    queue = [];
    flushing = fs.promises.appendFile(filename, payload)
      .then(() => { bytes += Buffer.byteLength(payload); }).catch(() => {});
    await flushing;
    flushing = null;
    if (bytes > maxBytes) {
      try { pruneLog(filename); bytes = fs.statSync(filename).size; } catch { bytes = 0; }
    }
    if (queue.length) await flush();
  };
  const write = line => {
    queue.push(line + '\n');
    if (queue.length >= 128) flush();
    else schedule();
  };
  write.flush = flush;
  return write;
}
function jsonFile(filename) {
  try { return JSON.parse(fs.readFileSync(filename, 'utf8')); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}
function alive(pid) {
  if (!Number.isInteger(pid) || pid < 1) return false;
  try { process.kill(pid, 0); return true; }
  catch (error) { return error.code !== 'ESRCH'; }
}
function request(origin, route, token, method = 'GET') {
  return new Promise((resolve, reject) => {
    const req = http.request(origin + route, {method, headers: token ? {'x-filter-token': token} : {}}, res => {
      let body = '';
      res.setEncoding('utf8');
      const maximum = route === ADMIN + '/health' ? 4 * 1024 * 1024 : 65536;
      res.on('data', chunk => { body += chunk; if (body.length > maximum) res.destroy(new Error('Local service reply too large.')); });
      res.on('error', reject);
      res.on('end', () => {
        try {
          const result = JSON.parse(body);
          if (res.statusCode !== 200) throw new Error(result.error?.message || 'Local service returned HTTP ' + res.statusCode);
          resolve(result);
        } catch (error) { reject(error); }
      });
    });
    req.setTimeout(2000, () => req.destroy(new Error('Local service timed out.')));
    req.on('error', reject);
    req.end();
  });
}
async function health(record) {
  if (!record) return null;
  try {
    const result = await request(record.filterOrigin, ADMIN + '/health');
    return result.service === SERVICE && result.instance === record.instance ? result : null;
  } catch { return null; }
}
function reachable(origin) {
  const transport = String(origin).startsWith('https:') ? https : http;
  const url = new URL(origin);
  return new Promise(resolve => {
    const socket = net.connect({host: url.hostname.replace(/^\[|\]$/g, ''), port: Number(url.port || (url.protocol === 'https:' ? 443 : 80))});
    const done = ok => { socket.destroy(); resolve(ok); };
    socket.setTimeout(1200, () => done(false));
    socket.once('connect', () => done(true));
    socket.once('error', () => done(false));
  });
}
function releaseFeed(text, status) {
  if (status !== 200) throw new Error('GitHub release feed HTTP ' + status);
  const titles = [...text.matchAll(/<entry\b[^>]*>[\s\S]*?<title(?:\s[^>]*)?>([^<]*)<\/title>/gi)].map(m=>m[1].trim());
  const versions = [...new Set(titles.map(t=>/(?:^|[\s/-])v?(\d+\.\d+\.\d+)$/.exec(t)?.[1]).filter(Boolean))].slice(0,10);
  if (versions.length) return {versions,previewsOnly:false};
  if (titles.length && titles.every(t=>/(?:^|[\s/-])v?\d+\.\d+\.\d+-[\w.-]+$/.test(t))) return {versions:[],previewsOnly:true};
  throw new Error('unrecognized GitHub release feed');
}

function parseArgs(argv) {
  const command = (argv.shift() || 'help').toLowerCase();
  if (!['help', 'start', 'serve', 'stop', 'status', 'logs', 'ui'].includes(command)) {
    throw new Error('Use start, stop, status, logs, ui or serve.');
  }
  const values = {};
  const names = new Set(['port', 'upstream', 'config', 'runtime', 'cc-db', 'provider', 'agentrouter-models', 'header-profiles',
    'drain-timeout-ms']);
  const flags = new Set(['allow-public-upstream', 'follow', 'if-idle', 'keep-config', 'restore-config']);
  while (argv.length) {
    const key = argv.shift();
    if (!key.startsWith('--')) throw new Error('Invalid option: ' + key);
    const name = key.slice(2);
    if (flags.has(name)) { values[name] = true; continue; }
    if (!names.has(name) || !argv.length) throw new Error('Invalid option: ' + key);
    values[name] = argv.shift();
  }
  if (values['if-idle'] && command !== 'stop') throw new Error('--if-idle is only valid for stop.');
  if ((values['keep-config'] || values['restore-config']) && command !== 'stop') {
    throw new Error('--keep-config and --restore-config are only valid for stop.');
  }
  if (values['keep-config'] && values['restore-config']) {
    throw new Error('Choose either --keep-config or --restore-config, not both.');
  }
  const port = Number(values.port || 18181);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('Port must be an integer between 1024 and 65535.');
  const drainTimeoutMs = values['drain-timeout-ms'] === undefined
    ? DEFAULT_SHUTDOWN_DRAIN_MS : Number(values['drain-timeout-ms']);
  if (!Number.isInteger(drainTimeoutMs) || drainTimeoutMs < 100 || drainTimeoutMs > 600000) {
    throw new Error('--drain-timeout-ms must be an integer between 100 and 600000.');
  }
  const configHome = process.env.CODEX_HOME || path.join(os.homedir(), '.codex');
  return {command, port, filterOrigin: 'http://127.0.0.1:' + port,
    configPath: path.resolve(values.config || path.join(configHome, 'config.toml')),
    runtime: path.resolve(values.runtime || path.join(__dirname, '.runtime')),
    databasePath: values['cc-db'] && path.resolve(values['cc-db']),
    upstream: values.upstream && upstreamOrigin(values.upstream, values['allow-public-upstream'] === true),
    provider: values.provider || '',
    agentrouterModelsFile: values['agentrouter-models'] && path.resolve(values['agentrouter-models']),
    headerProfilesFile: path.resolve(values['header-profiles'] || path.join(__dirname, 'header-profiles.json')),
    follow: values.follow === true, ifIdle: values['if-idle'] === true,
    // Idle stops are the managed-restart path used by the toolbox, watcher and
    // upgrade scripts. Keeping the route avoids a direct-URL gap that a
    // long-running Codex process can cache for its entire lifetime.
    keepConfig: values['keep-config'] === true
      || (values['if-idle'] === true && values['restore-config'] !== true),
    restoreConfig: values['restore-config'] === true,
    drainTimeoutMs,
    allowPublicUpstream: values['allow-public-upstream'] === true};
}
function files(options) {
  return {state: path.join(options.runtime, 'service.json'), backup: path.join(options.runtime, 'routes.json'),
    log: path.join(options.runtime, 'filter.log'), metrics: path.join(options.runtime, 'metrics.json')};
}
function routerFor(options, backup, getUpstream, log) {
  return new ConfigRouter({configPath: options.configPath, filterOrigin: options.filterOrigin,
    backupPath: backup, getUpstream, log, allowPublicUpstream: options.allowPublicUpstream === true, provider: options.provider || ''});
}
function removeOwnState(filename, instance) {
  if (jsonFile(filename)?.instance === instance) fs.unlinkSync(filename);
}
// Learned one-dimension observations carry the other dimension as null. That
// null means "not observed in this error", not "disable the global default".
// Drop those nulls before normalizeContextGuardOptions so an unobserved
// dimension falls back to the global limit; explicit manual modelPolicies with
// a real null still disable that dimension as documented.
function sanitizeLearnedLimitRule(rule) {
  if (!rule || typeof rule !== 'object' || Array.isArray(rule)) return null;
  const clean = {...rule};
  if (clean.turnLimit === null || clean.turnLimit === undefined) delete clean.turnLimit;
  if (clean.inputItemLimit === null || clean.inputItemLimit === undefined) delete clean.inputItemLimit;
  return clean;
}

// Preserve the strictest observed boundary when two local learners disagree.
// A later observation on a more permissive account must never weaken a limit
// already learned from a stricter one.
function conservativeLimitRule(previous, observed) {
  const prior = previous && typeof previous === 'object' && !Array.isArray(previous) ? previous : {};
  if (!observed || typeof observed !== 'object' || Array.isArray(observed)) return {...prior};
  const merged = {...prior, ...observed};
  for (const key of ['hardTurnLimit', 'turnLimit', 'hardInputItemLimit', 'inputItemLimit', 'hardContextTokens']) {
    const values = [prior[key], observed[key]].filter(value => Number.isSafeInteger(value) && value > 0);
    if (values.length) merged[key] = Math.min(...values);
  }
  if (merged.turnLimit == null && Number.isSafeInteger(merged.hardTurnLimit) && merged.hardTurnLimit > 0) {
    merged.turnLimit = Math.max(1, Math.floor(merged.hardTurnLimit * 0.85));
  }
  if (merged.inputItemLimit == null && Number.isSafeInteger(merged.hardInputItemLimit) && merged.hardInputItemLimit > 0) {
    merged.inputItemLimit = Math.max(1, Math.floor(merged.hardInputItemLimit * 0.8));
  }
  return merged;
}

// Build a fresh config object for every request. Mutating the object returned
// by createContextGuardLoader's cache caused stale modelPolicies and stale
// compactionPausedModels to survive learned-file updates and expiry.
function mergeLearnedContextGuardConfig(base, learned = {}, now = Date.now(), observerModels = null) {
  const merged = JSON.parse(JSON.stringify(base && typeof base === 'object' ? base : {}));
  const source = learned && typeof learned === 'object' && !Array.isArray(learned) ? learned : {};
  const localModels = source.models && typeof source.models === 'object' && !Array.isArray(source.models)
    ? source.models : null;
  if (localModels || (observerModels && typeof observerModels === 'object' && !Array.isArray(observerModels))) {
    const learnedModels = {};
    for (const [model, rule] of Object.entries(localModels || {})) {
      const clean = sanitizeLearnedLimitRule(rule?.scope === 'window' ? rule.legacy : rule);
      if (clean) learnedModels[model] = clean;
    }
    // Local observer evidence from Codex logs + upstream ops is read-only and
    // merged conservatively. Explicit modelPolicies from context-guard.json
    // still win over both learned sources.
    if (observerModels && typeof observerModels === 'object' && !Array.isArray(observerModels)) {
      for (const [model, rawRule] of Object.entries(observerModels)) {
        const observed = sanitizeLearnedLimitRule(rawRule);
        if (!observed) continue;
        learnedModels[model] = conservativeLimitRule(learnedModels[model], observed);
      }
    }
    merged.modelPolicies = {...learnedModels, ...(merged.modelPolicies || {})};
  }
  if (source.windows && typeof source.windows === 'object' && !Array.isArray(source.windows)) {
    merged.windowPolicies = Object.fromEntries(Object.entries(source.windows)
      .filter(([key])=>/^[0-9a-f]{64}$/.test(key)).map(([key,rule])=>[key,sanitizeLearnedLimitRule(rule)]));
  }
  if (source.accounts && typeof source.accounts === 'object' && !Array.isArray(source.accounts)) {
    const learnedAccounts = {};
    for (const [account, modelMap] of Object.entries(source.accounts)) {
      if (!modelMap || typeof modelMap !== 'object' || Array.isArray(modelMap)) continue;
      const cleanMap = {};
      for (const [model, rule] of Object.entries(modelMap)) {
        const clean = sanitizeLearnedLimitRule(rule);
        if (clean) cleanMap[model] = clean;
      }
      learnedAccounts[account] = {...cleanMap, ...((merged.accountPolicies || {})[account] || {})};
    }
    merged.accountPolicies = {...(merged.accountPolicies || {}), ...learnedAccounts};
  }
  if (source.compactionFailures && typeof source.compactionFailures === 'object'
      && !Array.isArray(source.compactionFailures)) {
    // Window-scoped failures are evaluated per request; legacy windowless
    // entries still reach evaluateContextGuard through compactionPausedModels.
    merged.compactionFailures = source.compactionFailures;
  }
  Object.assign(merged, mergeLearnedBufferPolicies(merged, source));
  merged.compactionPausedModels = [...new Set([
    ...(Array.isArray(merged.compactionPausedModels) ? merged.compactionPausedModels : []),
    ...compactionPausedModels(source, now)
  ])];
  return merged;
}

async function serve(options) {
  const locations = files(options);
  const contextGuardPath = path.join(options.runtime, 'context-guard.json');
  const contextGuardLearnedPath = path.join(options.runtime, 'context-guard-learned.json');
  const getContextGuardBaseConfig = createContextGuardLoader(contextGuardPath, options.configPath);
  const getContextGuardConfig = () => {
    let learned = {};
    try {
      learned = JSON.parse(fs.readFileSync(contextGuardLearnedPath, 'utf8'));
    } catch {}
    return mergeLearnedContextGuardConfig(getContextGuardBaseConfig(), learned,
      Date.now(), readObserverModelPolicies(options.runtime));
  };
  const sessionAffinity = new SessionAffinityStore(path.join(options.runtime, 'session-affinity.json'),
    {maxEntries: SESSION_AFFINITY_LIMIT});
  const contextWindowStore = new ContextWindowStore(path.join(options.runtime, 'context-guard-windows.json'),
    {maxEntries: CONTEXT_GUARD_WINDOW_LIMIT});
  fs.mkdirSync(options.runtime, {recursive: true});
  let upstream = options.upstream || discoverCcSwitch(options.databasePath);
  if (new URL(upstream).port === String(options.port)) throw new Error('Filter port must differ from CC Switch port.');
  const instance = randomBytes(12).toString('hex');
  const tokenFile = path.join(options.runtime, 'dashboard-token');
  let dashboardToken = '';
  try { dashboardToken = fs.readFileSync(tokenFile, 'utf8').trim(); } catch {}
  if (!/^[0-9a-f]{64}$/i.test(dashboardToken)) dashboardToken = '';
  const previous = jsonFile(locations.state);
  if (!dashboardToken && /^[0-9a-f]{64}$/i.test(String(previous?.token || ''))) {
    dashboardToken = String(previous.token);
  }
  if (!dashboardToken) dashboardToken = randomBytes(32).toString('hex');
  try { fs.writeFileSync(tokenFile, dashboardToken + '\n', {mode: 0o600}); } catch {}
  const record = {service: SERVICE, pid: process.pid, instance, token: dashboardToken,
    filterOrigin: options.filterOrigin, configPath: options.configPath, startedAt: new Date().toISOString()};
  if (previous) {
    if (alive(previous.pid) || await health(previous)) throw new Error('A filter process is already running. Use status or stop.');
    fs.unlinkSync(locations.state);
  }
  const recorder = new Recorder();
  recorder.hydrate(jsonFile(locations.metrics));
  pruneLog(locations.log);
  // Exclusive creation serializes simultaneous starts; don't overwrite another instance.
  fs.writeFileSync(locations.state, JSON.stringify(record, null, 2), {flag: 'wx', mode: 0o600});
  let router, server, timer, logTimer, metricsTimer, stopping = false, lastError = null;
  let shutdownStartedAt = null, forcedCloseAt = null, drainWarningAt = null;
  let configWatcher = null, configDebounce = null;
  const writer = createLogWriter(locations.log);
  // Independent of the control instance, request, route and authentication token.
  const logInstance = randomBytes(12).toString('hex');
  const log = (event, data = {}) => {
    const line = JSON.stringify({time: new Date().toISOString(), event, ...data, logInstance});
    writer(line);
    console.log(line);
  };
  const flushMetrics = () => { try { atomicWrite(locations.metrics, JSON.stringify(recorder.toJSON())); } catch {} };
  const cleanup = () => removeOwnState(locations.state, instance);
  const shutdown = ({ifIdle = false, source = 'control', keepConfig = false} = {}) => {
    if (stopping) return;
    // If restoration fails, keep serving rather than leaving Codex pointing at a dead port.
    // Managed restarts keep the route attached; only an explicit stop restores
    // the direct URL. Exposing direct mid-upgrade lets Codex cache it forever.
    if (keepConfig) log('config-preserved', {source, ifIdle});
    else router.restore();
    stopping = true;
    shutdownStartedAt = new Date().toISOString();
    clearInterval(timer);
    clearInterval(logTimer);
    clearInterval(metricsTimer);
    if (configDebounce) clearTimeout(configDebounce);
    if (configWatcher) { try { configWatcher.close(); } catch {} }
    flushMetrics();
    log('stopping', {source, ifIdle, keepConfig, ...server.endDashboardStreams()});
    const drainTimeoutMs = Number.isInteger(options.drainTimeoutMs)
      ? options.drainTimeoutMs : DEFAULT_SHUTDOWN_DRAIN_MS;
    const beginDrain = () => {
      let forceTimer = null;
      const warning = setTimeout(() => {
        drainWarningAt = new Date().toISOString();
        log('shutdown-draining', {drainMs: Math.min(10000, drainTimeoutMs), forceCloseMs: drainTimeoutMs});
      }, Math.min(10000, drainTimeoutMs));
      server.close(async () => {
        clearTimeout(warning);
        if (forceTimer) clearTimeout(forceTimer);
        flushMetrics();
        log('stopped');
        await writer.flush();
        cleanup();
      });
      server.closeIdleConnections();
      // The warning above is informative only. A dashboard /ui/stream SSE or a
      // half-open keep-alive connection can otherwise keep server.close() open
      // for many minutes and leave Codex talking to a non-listening port. Bound
      // the drain, then close every remaining connection (including active SSE).
      forceTimer = setTimeout(() => {
        forcedCloseAt = new Date().toISOString();
        log('shutdown-force-close', {afterMs: drainTimeoutMs});
        server.closeAllConnections?.();
      }, drainTimeoutMs);
    };
    // An idle-only stop closes admission in the same event-loop turn as the
    // active counter check. The authenticated control reply can still finish.
    if (ifIdle) beginDrain(); else setTimeout(beginDrain, 50);
  };
  let agentrouterModels = null;
  let agentrouterModelsMtime = 0;
  const loadAgentrouterModels = () => {
    if (!options.agentrouterModelsFile) return;
    try {
      const stat = fs.statSync(options.agentrouterModelsFile);
      if (stat.mtimeMs === agentrouterModelsMtime) return;
      const modelDoc = JSON.parse(fs.readFileSync(options.agentrouterModelsFile, 'utf8'));
      const list = Array.isArray(modelDoc) ? modelDoc : modelDoc.models;
      agentrouterModels = new Set((list || []).map(String).filter(Boolean));
      agentrouterModelsMtime = stat.mtimeMs;
      log('model-routing-loaded', {file: options.agentrouterModelsFile, models: agentrouterModels.size});
    } catch (error) {
      log('model-routing-error', {file: options.agentrouterModelsFile, message: error.message});
    }
  };
  loadAgentrouterModels();
  const headerProfiles = [];
  const addHeaderProfile = (profile, source) => {
    if (!profile || typeof profile.userAgent !== 'string' || typeof profile.originator !== 'string') return;
    const name = String(profile.name || ('auto-' + headerProfiles.length));
    if (headerProfiles.some(p => p.name === name || p.userAgent === profile.userAgent)) return;
    headerProfiles.push({name, userAgent: profile.userAgent, originator: profile.originator});
    log('header-profile-added', {name, source, total: headerProfiles.length});
  };
  const loadProfileFile = (filename, source) => {
    try {
      const doc = JSON.parse(fs.readFileSync(filename, 'utf8'));
      const list = Array.isArray(doc) ? doc : doc.profiles;
      for (const profile of list || []) addHeaderProfile(profile, source);
    } catch (error) {
      if (error.code !== 'ENOENT') log('header-profiles-error', {file: filename, message: error.message});
    }
  };
  const learnedFile = path.join(options.runtime, 'header-profiles.learned.json');
  const githubCacheFile = path.join(options.runtime, 'header-profiles.github.json');
  loadProfileFile(learnedFile, 'learned');
  loadProfileFile(options.headerProfilesFile, 'static');
  const saveLearnedProfile = profile => {
    try {
      const doc = fs.existsSync(learnedFile) ? JSON.parse(fs.readFileSync(learnedFile, 'utf8')) : {version: 1, profiles: []};
      const list = Array.isArray(doc.profiles) ? doc.profiles : [];
      if (!list.some(p => p && p.userAgent === profile.userAgent)) list.unshift(profile);
      atomicWrite(learnedFile, JSON.stringify({version: 1, profiles: list.slice(0, 16)}, null, 2));
      log('header-profile-learned', {name: profile.name});
    } catch (error) {
      log('header-profile-learn-error', {message: error.message});
    }
  };
  const localVersion = () => new Promise(resolve => {
    const command = process.platform === 'win32' ? (process.env.ComSpec || 'cmd.exe') : 'codex';
    const args = process.platform === 'win32' ? ['/d', '/s', '/c', 'codex --version'] : ['--version'];
    execFile(command, args, {timeout: 4000, windowsHide: true}, (error, stdout) => {
      if (error) { log('header-version-unavailable', {message: error.message}); resolve(); return; }
      const match = /\b(\d+\.\d+\.\d+)\b/.exec(String(stdout));
      if (match) addHeaderProfile({name: 'local-codex-' + match[1],
        userAgent: 'codex_cli_rs/' + match[1] + ' (Windows 10; x86_64)', originator: 'codex_cli_rs'}, 'local-version');
      resolve();
    });
  });
  const githubVersions = () => new Promise(resolve => {
    let cached = null;
    try { cached = JSON.parse(fs.readFileSync(githubCacheFile, 'utf8')); } catch {}
    if (cached && Date.now() - Number(cached.fetchedAt || 0) < 24 * 60 * 60 * 1000) {
      for (const version of cached.versions || []) addHeaderProfile({name: 'github-codex-' + version,
        userAgent: 'codex_cli_rs/' + version + ' (Windows 10; x86_64)', originator: 'codex_cli_rs'}, 'github-cache');
      resolve(); return;
    }
    const req = https.get('https://github.com/openai/codex/releases.atom', {
      headers: {'User-Agent': 'cpa-injector-filter'}, timeout: 5000,
    }, response => {
      let text = '';
      response.setEncoding('utf8');
      response.on('data', chunk => { if (text.length < 500000) text += chunk; });
      response.on('end', () => {
        try {
          const result = releaseFeed(text,response.statusCode);
          const versions = result.previewsOnly
            ? (Array.isArray(cached?.versions) ? cached.versions.filter(v=>typeof v==='string' && /^\d+\.\d+\.\d+$/.test(v)).slice(0,10) : [])
            : result.versions;
          if (result.previewsOnly) log('header-github-prereleases-only',{retained:versions.length});
          atomicWrite(githubCacheFile, JSON.stringify({version: 1, fetchedAt: Date.now(), versions}));
          for (const version of versions) addHeaderProfile({name: 'github-codex-' + version,
            userAgent: 'codex_cli_rs/' + version + ' (Windows 10; x86_64)', originator: 'codex_cli_rs'}, 'github');
        } catch (error) { log('header-github-error', {message: error.message}); }
        resolve();
      });
    });
    req.on('timeout', () => { req.destroy(); log('header-github-timeout'); resolve(); });
    req.on('error', error => { log('header-github-error', {message: error.message}); resolve(); });
  });
  try {
    router = routerFor(options, locations.backup, () => upstream, log);
    server = makeProxy({getUpstream: () => upstream, token: record.token, onStop: shutdown, log, recorder,
      allowPublicUpstream: options.allowPublicUpstream === true,
      getAgentrouterModels: () => agentrouterModels, headerProfiles,
      getContextGuardConfig, sessionAffinity, contextWindowStore, contextGuardLearnedPath,
      getObserverState: () => readPublicObserverState(options.runtime),
      onAuthProfileAccepted: saveLearnedProfile,
      ...(STREAM_WAIT_BUDGET_MS !== undefined ? {streamWaitBudgetMs: STREAM_WAIT_BUDGET_MS} : {}),
      getState: () => ({instance, state: stopping ? 'stopping' : router.state, upstream,
        filterOrigin: options.filterOrigin, configPath: options.configPath, lastError,
        configAttachedAt: router.attachedAt || null,
        shutdown: stopping ? {startedAt: shutdownStartedAt, forcedCloseAt, drainWarningAt} : null,
        filterVersion: FILTER_VERSION, historyMode: 'lazy', headerProfiles: headerProfiles.length, bufferMode: 'stream',
         agentrouterModels: agentrouterModels ? agentrouterModels.size : null, contextGuard: getContextGuardConfig(),
         sessionAffinityEntries: sessionAffinity.entries.size, contextGuardWindows: contextWindowStore.entries.size,
         sessionAffinityLimit: sessionAffinity.maxEntries, contextGuardWindowLimit: contextWindowStore.maxEntries,
         dashboard: ADMIN + '/ui',
        logPolicy: {retentionHours: 24, maxBytes: LOG_MAX_BYTES, cleanupIntervalMs: 60000}})});
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(options.port, '127.0.0.1', resolve);
    });
    const tick = () => {
      if (stopping) return;
      try {
        loadAgentrouterModels();
        if (options.follow && fs.existsSync(options.configPath)) {
          const entry = providerBase(fs.readFileSync(options.configPath, 'utf8'));
          if (entry) {
            const alreadyFiltered = new URL(entry.url).origin === options.filterOrigin;
            if (!alreadyFiltered) {
              upstream = upstreamOrigin(new URL(entry.url).origin, options.allowPublicUpstream);
            }
            router.provider = entry.provider;
          }
        } else {
          upstream = options.upstream || discoverCcSwitch(options.databasePath);
        }
        if (new URL(upstream).port === String(options.port)) throw new Error('Filter port conflicts with CC Switch.');
        router.sync();
        lastError = null;
      } catch (error) {
        const message = error.message;
        if (lastError !== message) log('config-error', {message});
        lastError = message;
        router.changeState('config-error');
      }
    };
    tick();
    timer = setInterval(tick, 1000);
    // Watch the config directory, not the file inode: cc-switch replaces the
    // file atomically. The 1s interval stays as a fallback if watch is denied.
    try {
      configWatcher = fs.watch(path.dirname(options.configPath), (_event, filename) => {
        if (filename && path.basename(String(filename)) !== path.basename(options.configPath)) return;
        if (configDebounce) clearTimeout(configDebounce);
        configDebounce = setTimeout(tick, 50);
        configDebounce.unref();
      });
      configWatcher.on('error', error => log('config-watch-error', {message: error.message}));
      configWatcher.unref();
    } catch (error) {
      log('config-watch-unavailable', {message: error.message});
    }
    logTimer = setInterval(() => { try { pruneLog(locations.log); } catch {} }, 60000);
    logTimer.unref();
    metricsTimer = setInterval(flushMetrics, 60000);
    metricsTimer.unref();
    for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => {
      try { shutdown({source:signal, keepConfig: true}); }
      catch (error) { log('restore-failed', {message: error.message}); }
    });
    log('listening', {filterOrigin: options.filterOrigin, upstream, state: router.state, follow: options.follow === true,
      drainTimeoutMs: options.drainTimeoutMs});
    localVersion();
    githubVersions();
  } catch (error) {
    clearInterval(timer);
    clearInterval(logTimer);
    clearInterval(metricsTimer);
    if (configDebounce) clearTimeout(configDebounce);
    if (configWatcher) { try { configWatcher.close(); } catch {} }
    flushMetrics();
    log('service-error', {code: error.code || 'startup_failed'});
    if (server?.listening) server.close();
    cleanup();
    await writer.flush();
    throw error;
  }
}
async function status(options) {
  const record = jsonFile(files(options).state);
  const running = await health(record);
  if (running) {
    const {instance, ...publicState} = running;
    let ccSwitchReachable = false;
    try { ccSwitchReachable = await reachable(discoverCcSwitch(options.databasePath)); } catch {}
    return {...publicState, running: true,
      ccSwitchReachable, upstreamReachable: await reachable(running.upstream)};
  }
  return {service: SERVICE, running: false, state: record ? 'stale-state' : 'stopped',
    recoveryBackup: fs.existsSync(files(options).backup)};
}
async function start(options) {
  const locations = files(options);
  const running = await health(jsonFile(locations.state));
  if (running) {
    if (running.filterOrigin !== options.filterOrigin || running.configPath !== options.configPath) {
      throw new Error('Running filter has different options. Stop it before changing config/port.');
    }
    return status(options);
  }
  require('./proxy.cjs').requireOnlinePolicy();
  fs.mkdirSync(options.runtime, {recursive: true});
  // A stale listener without a matching service.json must never spawn another
  // filter. Multiple listeners on 18181 caused repeated dashboard disconnects
  // and route/state fights.
  if (await reachable(options.filterOrigin)) {
    throw new Error('Filter port is occupied by a stale process. Stop it first.');
  }
  const args = [__filename, 'serve', '--port', String(options.port), '--config', options.configPath, '--runtime', options.runtime];
  if (options.upstream) args.push('--upstream', options.upstream);
  if (options.databasePath) args.push('--cc-db', options.databasePath);
  if (options.allowPublicUpstream) args.push('--allow-public-upstream');
  if (options.provider) args.push('--provider', options.provider);
  if (options.follow) args.push('--follow');
  if (options.agentrouterModelsFile) args.push('--agentrouter-models', options.agentrouterModelsFile);
  if (options.headerProfilesFile) args.push('--header-profiles', options.headerProfilesFile);
  if (options.drainTimeoutMs) args.push('--drain-timeout-ms', String(options.drainTimeoutMs));
  const child = spawn(process.execPath, args, {cwd: __dirname, detached: true, windowsHide: true, stdio: 'ignore'});
  let failure;
  child.on('error', error => { failure = error; });
  child.unref();
  for (let count = 0; count < 40; count++) {
    if (failure) throw failure;
    const result = await health(jsonFile(locations.state));
    if (result) {
      if (result.state === 'config-error') throw new Error('Filter started but config was not attached: ' + result.lastError + '. Use stop to restore/stop.');
      return status(options);
    }
    if (child.exitCode !== null) break;
    await delay(150);
  }
  throw new Error('Filter did not become ready. See ' + locations.log);
}
async function stop(options) {
  const locations = files(options);
  const record = jsonFile(locations.state);
  const keepConfig = options.keepConfig === true || (options.ifIdle === true && options.restoreConfig !== true);
  const running = await health(record);
  if (running) {
    if (options.ifIdle && running.stats?.activeRequests !== 0) {
      throw new Error('Filter has active requests or unknown activity. Deferred idle stop.');
    }
    const stopQuery = [];
    if (options.ifIdle) stopQuery.push('ifIdle=1');
    if (keepConfig) stopQuery.push('keepConfig=1');
    await request(record.filterOrigin, ADMIN + '/stop' + (stopQuery.length ? '?' + stopQuery.join('&') : ''), record.token, 'POST');
    const drainTimeoutMs = Number.isInteger(options.drainTimeoutMs)
      ? options.drainTimeoutMs : DEFAULT_SHUTDOWN_DRAIN_MS;
    const attempts = Math.ceil(Math.max(15000, drainTimeoutMs + 5000) / 150);
    for (let count = 0; count < attempts; count++) {
      if (jsonFile(locations.state)?.instance !== record.instance) return {running: false, state: 'stopped', restored: !keepConfig};
      await delay(150);
    }
    throw new Error('Stop is still draining requests; retry status.');
  }
  if (record && alive(record.pid)) {
    throw new Error('Recorded process is alive but not responding. Refusing to kill an unverified PID; retry stop after it exits.');
  }
  const backup = jsonFile(locations.backup);
  if ((record || backup) && await reachable(options.filterOrigin)) {
    throw new Error('Unverified listener on filter port. Preserving service and route backup.');
  }
  if (record && (record.service !== SERVICE || record.configPath !== options.configPath ||
      record.filterOrigin !== options.filterOrigin || !record.instance)) {
    throw new Error('Service mismatch. Preserving recovery state for the original config.');
  }
  if (backup) {
    // A stale record is not authority to redirect an unrelated configuration.
    // Validate path, origin and version even for a keep-config stop so a
    // foreign recovery record is never silently left in place.
    const router = routerFor(options, locations.backup, () => options.upstream || discoverCcSwitch(options.databasePath));
    if (!keepConfig) {
      // Only restore lines that still point at the exact recorded filtered URL.
      if (!fs.existsSync(options.configPath)) throw new Error('Config unavailable. Preserving recovery state.');
      router.restore();
    }
  }
  if (record) removeOwnState(locations.state, record.instance);
  return {running: false, state: 'stopped', restored: !keepConfig && !!backup};
}
async function ui(options) {
  const locations = files(options);
  const record = jsonFile(locations.state);
  const running = await health(record);
  if (!running) throw new Error('Filter is not running. Start it first: node filter.cjs start');
  const url = running.filterOrigin + ADMIN + '/ui';
  let opened = false;
  if (process.platform === 'win32') {
    try {
      spawn('cmd', ['/c', 'start', '', url], {detached: true, windowsHide: true, stdio: 'ignore'}).unref();
      opened = true;
    } catch {}
  }
  return {url, opened};
}

function formatLog(row) {
  const time = row.time ? new Date(row.time).toLocaleTimeString('zh-CN', {hour12: false}) : '--:--:--';
  const id = row.requestId === undefined ? 'service' : '#' + row.requestId;
  const prefix = /^[a-f0-9]{24}$/.test(row.logInstance || '') ? '[' + row.logInstance.slice(0, 8) + '] ' : '';
  const code = row.errorCode || ({resource: 'different_azure', rateLimit: 'rate_limit', transport: 'stream_incomplete',
    availability: 'no_available_channel'})[row.kind] || row.code || 'other';
  const codeNote = ({different_azure: '历史记录属于另一个 Azure 资源', rate_limit: '上游临时限流',
    stream_incomplete: '上游断流或等待超时', alb_bad_request: '上游 ALB 网关返回 HTML 400',
    request_body_limit: '整份请求体超过上游上限', official_cpa_runtime_update_in_progress: '运行时正在更新',
    request_deadline: '请求总时间已耗尽',
    insufficient_quota: '上游配额不足', response_too_large: '暂存响应超过大小限制',
    ccswitch_unavailable: 'CC Switch 不可用或请求超时',
    upstream_failed_without_details: '上游报告 response.failed，但没有提供可用的错误详情',
    session_turn_limit_exceeded: '上游会话轮次硬限制，已停止重放请求',
    'response_incomplete:max_output_tokens': '生成上限或上下文边界待按 usage 判定',
    input_item_limit_exceeded: '输入项达到上游限制，需压缩会话',
    source_model_unavailable: '上游当前不提供该模型',
    upstream_http2_stream_error_after_content: 'HTTP/2 流在输出后中断，不重放',
    upstream_response_stream_interrupted_after_content: '上游在输出后中断，不重放',
    upstream_overloaded: '上游暂时过载，等待有界重试',
    'response.failed': '上游报告失败，旧日志没有记录具体错误详情',
    no_available_channel: '上游当前没有可用渠道'})[code] || '其他错误，查看英文错误码';
  let message, note;
  switch (row.event) {
    case 'request-started': message = `START model=${row.model || '?'} route=${row.filterRoute || '?'} streaming=${row.streaming} maxRetries=${row.maxRetries} maxOutputTokens=${row.maxOutputTokens ?? 'provider-default'} deadline=${row.deadlineMs / 1000}s`;
      note = `请求开始：输出预算 ${row.maxOutputTokens ?? '未显式指定'}，最多额外重试 ${row.maxRetries} 次，总期限 ${row.deadlineMs / 1000} 秒`; break;
    case 'response-incomplete': {
      const usage = row.usage && typeof row.usage === 'object' ? row.usage : {};
      message = `INCOMPLETE reason=${row.reason || 'unspecified'} source=${row.source || '?'} input=${usage.input_tokens ?? '?'} output=${usage.output_tokens ?? '?'} total=${usage.total_tokens ?? '?'}`;
      message += ' reportedBudget=' + (row.reportedBudget ?? '?') + ' modelMatches=' + (row.modelMatches ?? '?')
        + ' reasoning=' + (usage.reasoning_tokens ?? '?');
      note = `上游返回 response.incomplete；查看同一请求编号的 START maxOutputTokens。reason=max_output_tokens 可能表示输出预算耗尽，也可能表示模型上下文窗口边界。过滤器不会重试此响应或伪造 response.completed`;
      break;
    }
    case 'filtered': message = `FILTER removedReasoning=${row.removed} removedIds=${row.removedItemIds} keptReasoning=${row.kept ?? 0}`;
      note = row.mode === 'lazy'
        ? `历史过滤完成：保留 ${row.kept ?? 0} 项历史推理（懒模式）${row.removed || row.removedItemIds ? `，移除 ${row.removed} 项推理、${row.removedItemIds} 个历史 ID` : '，无需修改请求'}`
        : `历史过滤完成：移除 ${row.removed} 项推理、${row.removedItemIds} 个历史 ID`; break;
    case 'history-degraded': message = `DEGRADE removedReasoning=${row.removed} removedIds=${row.removedItemIds}`;
      note = `遇到历史资源归属类错误，从本次重试起改用移除历史思维链/ID 的保守请求体（相当于旧版行为）`; break;
    case 'http-error': case 'stream-error': case 'transport-error':
      message = `FAIL ${code}${row.status ? ' HTTP=' + row.status : ''}${row.code ? ' cause=' + row.code : ''}`;
      if (row.connectionPhase) message += ' phase=' + row.connectionPhase + ' ms=' + row.attemptMs
        + ' reused=' + Boolean(row.reusedSocket) + ' resets=' + (row.resetStreak || 0);
      if (code === 'request_body_limit') {
        note = (row.limitFloor ? '整包限制下界 ' : '整包限制 ') + row.limitBytes + ' B，检查能否无损精简，保留原图'; break;
      }
      note = `本次尝试失败：${codeNote}；${row.kind && row.kind !== 'other' ? '按分类进行有限重试，结果见后续记录' : '未命中可重试分类，本次直接返回客户端'}`; break;
    case 'context-guard-signal':
      message = 'COMPACT-SIGNAL turns=' + row.historyTurns + ' items=' + row.inputItems
        + ' usage=' + row.actualTokens + '->' + row.signalTokens;
      note = '已用成功响应中的 total_tokens 触发 Codex 原生 compact；只改 total_tokens，真实用量仍按上游 usage 统计'; break;
    case 'context-guard-skipped':
      message = 'COMPACT-SKIP ' + (row.reason || 'unknown') + ' turns=' + row.historyTurns + ' items=' + row.inputItems;
      note = '自动压缩未触发；原因 ' + (row.reason || 'unknown') + '，不会改写或丢弃会话输入'; break;
    case 'availability-session-rotated': case 'context-guard-session-rotated':
      message = 'SESSION-ROTATED reason=' + (row.reason || 'session_turn_limit_exceeded')
        + ' removed=' + (row.removed ?? 0) + ' encrypted=' + (row.removedEncrypted ?? 0);
      note = '仅轮换发往上游的会话标识并在原客户端会话内重试；客户端线程、可见消息与工具链保留，隐藏且不可移植的历史会被移除'; break;
    case 'context-guard-limit-rejected':
      message = 'LIMIT REJECTED model=' + (row.model || '?') + ' hardTurns='
        + (row.hardTurnLimit ?? '?') + ' retryable=' + Boolean(row.retryable)
        + (row.sessionRotated ? ' session-rotated' : '');
      note = row.sessionRotated && row.retryable
        ? '已仅轮换上游会话标识并重放同一请求，客户端会话不变'
        : row.retryable
          ? '已尝试安全折叠/恢复并重试；客户端会话不变'
          : row.sessionRotated
            ? '已轮换上游会话标识并重试一次，但新会话仍被拒绝；未继续折叠或丢弃可见历史'
            : '上游已拒绝本会话轮次，本请求未重放；已按明确响应学习未来预防阈值。'; break;
    case 'context-guard-input-trimmed':
      message = 'INPUT-TRIM removed=' + (row.removed ?? '?') + ' kept=' + (row.kept ?? '?');
      note = '上游拒绝超过输入项上限，已保留最新一组完整 user turn 后重试；这是紧急恢复路径'; break;
    case 'context-guard-overflow-model':
      message = 'OVERFLOW-MODEL ' + (row.from || '?') + ' -> ' + (row.to || '?');
      note = '达到 overflowAt 后按显式策略切换模型；不会猜测或自动改写未配置的模型'; break;
    case 'context-guard-buffer-mode':
      message = 'BUFFER-MODE ' + (row.model || '?') + ' mode=' + (row.mode || '?');
      note = row.mode === 'buffer'
        ? '该模型本次在输出交付前暂存完整 SSE，失败时可安全换路重试'
        : '该模型本次保持增量流式输出，输出后断流不重放'; break;
    case 'context-guard-buffer-learned':
      message = 'BUFFER-LEARNED ' + (row.model || '?') + ' mode=' + (row.mode || 'always');
      note = '已根据输出后可重试错误写入持久学习策略；后续请求会在内容交付前判断是否缓冲'; break;
    case 'context-guard-account-observed':
      message = 'ACCOUNT-FINGERPRINT ' + (row.accountFingerprint || 'unavailable');
      note = '收到网关提供的脱敏账号指纹，仅保存 SHA-256 前缀用于按账号学习限额；原始账号值未记录'; break;
    case 'context-guard-rapid-refill':
      message = 'RAPID-REFILL cycles=' + row.consecutive + ' turns=' + row.turns;
      note = '连续快速压缩，请检查首轮输入用量和实际窗口设置'; break;
    case 'native-compaction-request':
      message = 'COMPACT-START turns=' + row.historyTurns + ' items=' + row.inputItems;
      note = row.sessionBound ? 'Codex 原生压缩请求通过稳定 session_id 转发；可能产生上游调用费用' : '压缩请求缺少稳定会话绑定'; break;
    case 'native-compaction-completed':
      message = 'COMPACT-DONE turns=' + row.historyTurns + ' items=' + row.inputItems;
      note = '上游原生压缩请求返回 completed'; break;
    case 'retry-scheduled': message = `WAIT ${code} retry=${row.retry}/${row.maxRetries || 5} delay=${(row.delayMs / 1000).toFixed(3)}s`;
      note = `${codeNote}；等待 ${(row.delayMs / 1000).toFixed(3)} 秒后进行第 ${row.retry} 次重试`;
      if (row.maxKindRetries) note += `；该类 ${row.kindRetry}/${row.maxKindRetries} 次`; break;
    case 'retry-dispatched': message = `RETRY ${code} retry=${row.retry}/${row.maxRetries || 5}`;
      note = `已发出第 ${row.retry} 次重试：${codeNote}`;
      if (row.maxKindRetries) note += `；该类 ${row.kindRetry}/${row.maxKindRetries} 次`; break;
    case 'retry-exhausted':
      if (row.waitBudgetExceeded) {
        message = `EXHAUSTED ${code} retries=${row.retries}/${row.maxRetries || 5} reason=wait_budget`;
        note = '流式重试等待预算不足，停止重试';
        if (Number.isSafeInteger(row.plannedWaitMs)) note += '，计划等待 ' + row.plannedWaitMs + ' ms';
        if (Number.isSafeInteger(row.remainingWaitMs)) note += '，剩余 ' + row.remainingWaitMs + ' ms';
        if (Number.isSafeInteger(row.serverFloorMs)) note += '，上游等待下限 ' + row.serverFloorMs + ' ms';
        break;
      }
      message = `EXHAUSTED ${code} retries=${row.retries}/${row.maxRetries || 5} reason=${row.deadline ? 'deadline' : 'retry_limit'}`;
      note = row.deadline ? '总期限不足或已到期' : row.maxKindRetries && row.kindRetries >= row.maxKindRetries
        ? `${codeNote}已用完 ${row.maxKindRetries} 次额外重试` : `已用完合计 ${row.maxRetries || 5} 次额外重试`;
      note += '，本条请求停止重试'; break;
    case 'request-body-limit-retry': message = 'BODY RETRY bytes=' + row.previousBytes + '->' + row.requestBytes + (row.limitFloor ? ' limitFloorBytes=' : ' maxBytes=') + row.limitBytes;
      note = '整包超限后仅精简 JSON 表示，保留原图、工具历史和输出预算，重发一次'; break;
    case 'image-limit-retry': message = 'IMAGE RETRY count=' + row.changed + ' maxBytes=' + row.limitBytes;
      note = '上游明确拒绝超限图片，只调整超过单图上限的内嵌图'; break;
    case 'transport-recovered': message = 'RECOVERED remainingMs=' + row.remainingMs;
      note = '同一上游恢复，保留原等待下限，解除额外退避'; break;
    case 'retry-accepted': message = `ACCEPTED retries=${row.retries} HTTP=${row.status}`;
      note = `重试 ${row.retries} 次后上游接受，以请求结束事件确认结果`; break;
    case 'request-finished': message = `${String(row.outcome).toUpperCase()} duration=${(row.durationMs / 1000).toFixed(3)}s`;
      note = ({success: '请求成功完成', failed: '请求最终失败', canceled: '客户端连接已关闭，请求已取消'})[row.outcome] || '请求已结束';
      note += `；总耗时 ${(row.durationMs / 1000).toFixed(3)} 秒（含上游响应和重试等待）`; break;
    case 'request-progress': message = `PENDING ${row.phase} retries=${row.retries}/${row.maxRetries || 5} elapsed=${Math.floor(row.elapsedMs / 1000)}s remaining=${Math.ceil(row.remainingMs / 1000)}s`;
      note = row.phase === 'backoff' ? '正在等待重试间隔' : row.phase === 'streaming'
        ? '已开始向客户端流式转发上游内容' : '正在等待 CC Switch / 上游响应';
      note += `；已用 ${Math.floor(row.elapsedMs / 1000)} 秒，剩余 ${Math.ceil(row.remainingMs / 1000)} 秒`; break;
    case 'upstream-http-error': message = `HTTP ${row.status}`; note = '上游返回错误状态，具体分类见后续 FAIL'; break;
    case 'upstream-error': case 'blocked': case 'response-buffer-exceeded': case 'service-error': message = `FAIL ${code}`;
      note = row.event === 'blocked' ? '过滤器拒绝了该请求，查看英文错误码' : codeNote; break;
    case 'listening': message = `READY ${row.state} ${row.filterOrigin}`; note = '过滤服务已开始监听；网页观测台: node filter.cjs ui'; break;
    case 'shutdown-draining': message = `DRAINING elapsed=${Math.floor((row.drainMs || 0) / 1000)}s`;
      note = '过滤器正在等待活动请求自然结束；达到 ' + ((row.forceCloseMs || 30000) / 1000) + 's 后将强制关闭残留连接（含观测台 SSE）'; break;
    case 'shutdown-force-close': message = `FORCE CLOSE after=${((row.afterMs || 0) / 1000)}s`;
      note = '已到排空上限，强制关闭剩余连接并结束停止流程'; break;
    case 'context-guard-compaction-failed': message = `COMPACTION FAILED ${row.errorCode || 'unknown'} model=${row.model || '?'}`;
      note = '上游确定性拒绝压缩；会暂停该模型的主动压缩信号 6 小时，旧线程需新建会话'; break;
    case 'context-guard-compaction-recovered': message = `COMPACTION RECOVERED model=${row.model || '?'}`;
      note = '原生压缩已成功，解除该模型的主动压缩暂停'; break;
    case 'stopping': case 'stopped': message = row.event.toUpperCase(); note = row.event === 'stopping' ? '过滤服务正在停止' : '过滤服务已停止'; break;
    case 'state': case 'config-state': message = `STATE ${row.state}`; note = '配置接入状态变化'; break;
    default: return null;
  }
  return `[${time}] ${prefix}[${id}] ${message} // ${note}`;
}

async function logs(options) {
  const filename = files(options).log;
  const openedAt = Date.now();
  let offset = 0, identity = '', pending = Buffer.alloc(0), lastLine = '';
  if (fs.existsSync(filename)) {
    const current = fs.statSync(filename);
    offset = current.size; identity = `${current.dev}:${current.ino}`;
    lastLine = fs.readFileSync(filename, 'utf8').trimEnd().split('\n').pop() || '';
  }
  const state = await status(options);
  console.log(`Filter v${state.filterVersion || '?'} running=${state.running} state=${state.state} active=${state.stats?.activeRequests ?? 0} // 版本、运行状态、接入状态、正在处理的请求数`);
  console.log(`实时日志：SUCCESS 成功 / FAIL 本次失败 / WAIT 等待 / RETRY 重试 / EXHAUSTED 重试次数或期限耗尽 / DEGRADE 报错后降级历史。`);
  console.log('同一实例内同一编号对应同一请求；PENDING 每 15 秒更新等待进度。网页观测台（图表与聚合）：node filter.cjs ui。');
  console.log('仅显示本窗口打开后的新日志；原始日志保留最近 24 小时，最多 4 MiB，繁忙时优先保留最新记录。');
  const print = line => {
    try { const value = formatLog(JSON.parse(line)); if (value) console.log(value); }
    catch { console.log('[log] unreadable entry // 该条日志无法解析'); }
  };
  let lastActivity = Date.now(), checking = false;
  const timer = setInterval(() => {
    try {
      const current = fs.statSync(filename), length = current.size;
      const nextIdentity = `${current.dev}:${current.ino}`;
      const replaced = nextIdentity !== identity || length < offset;
      if (replaced) { offset = 0; pending = Buffer.alloc(0); identity = nextIdentity; }
      if (length === offset) return;
      const bytes = Buffer.alloc(length - offset), fd = fs.openSync(filename, 'r');
      let read;
      try { read = fs.readSync(fd, bytes, 0, bytes.length, offset); } finally { fs.closeSync(fd); }
      offset += read;
      const combined = Buffer.concat([pending, bytes.subarray(0, read)]);
      const end = combined.lastIndexOf(10);
      if (end < 0) { pending = combined; return; }
      let lines = combined.subarray(0, end).toString('utf8').split(/\r?\n/);
      pending = combined.subarray(end + 1);
      if (replaced) {
        const previous = lines.lastIndexOf(lastLine);
        lines = previous >= 0 ? lines.slice(previous + 1) : lines.filter(line => {
          try { return Date.parse(JSON.parse(line).time) >= openedAt; } catch { return false; }
        });
      }
      for (const line of lines) { print(line); lastLine = line; lastActivity = Date.now(); }
    } catch (error) { if (error.code !== 'ENOENT') console.log('[log] cannot read log: ' + error.code + ' // 无法读取日志文件'); }
  }, 500);
  const idleTimer = setInterval(async () => {
    if (checking || Date.now() - lastActivity < 30000) return;
    checking = true;
    try {
      const current = await status(options);
      console.log(`[status] running=${current.running} state=${current.state} active=${current.stats?.activeRequests ?? 0} requests=${current.stats?.requests ?? 0} // 近 30 秒无新日志；这里只显示经过本过滤服务的请求`);
      lastActivity = Date.now();
    } catch (error) {
      console.log('[status] cannot read status: ' + (error.code || error.name) + ' // 状态读取失败，下次继续检查');
      lastActivity = Date.now();
    } finally { checking = false; }
  }, 30000);
  const close = () => { clearInterval(timer); clearInterval(idleTimer); process.exitCode = 0; };
  process.once('SIGINT', close); process.once('SIGTERM', close);
}

function consoleStateJson(state) {
  // Windows PowerShell 5.1 may read native stdout using the console code page.
  // Keep machine-readable status JSON lossless even before a legacy launcher is reloaded.
  return JSON.stringify(state, null, 2).replace(/[^\x00-\x7f]/g,
    character => '\\u' + character.charCodeAt(0).toString(16).padStart(4, '0'));
}

async function main() {
  if (Number(process.versions.node.split('.')[0]) < 24) throw new Error('Node.js 24 or later is required (built-in SQLite and zstd).');
  const options = parseArgs(process.argv.slice(2));
  if (options.command === 'help') {
  console.log('node filter.cjs start|stop|status|logs|ui|serve [--port 18181] [--upstream http://127.0.0.1:15721] [--config PATH] [--runtime PATH] [--cc-db PATH] [stop [--if-idle [--restore-config]] [--keep-config]]');
  } else if (options.command === 'serve') await serve(options);
  else if (options.command === 'logs') await logs(options);
  else if (options.command === 'ui') {
    const result = await ui(options);
    console.log('本机观测台 ' + result.url);
    if (!result.opened) console.log('请手动在浏览器打开上述地址。');
  } else console.log(consoleStateJson(await ({start, stop, status}[options.command])(options)));
}
if (require.main === module) main().catch(error => { console.error('Filter: ' + error.message); process.exitCode = 1; });
module.exports = {releaseFeed, parseArgs, start, stop, status, serve, ui, request, formatLog, pruneLog, createLogWriter,
  mergeLearnedContextGuardConfig, sanitizeLearnedLimitRule, consoleStateJson, streamWaitBudgetOverride};
