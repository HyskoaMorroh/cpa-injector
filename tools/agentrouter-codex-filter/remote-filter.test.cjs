'use strict';

// End-to-end tests for the remote, multi-tenant adapter. Every service uses a
// temporary state directory, a temporary policy file, an ephemeral loopback
// port and a self-signed HTTP stub. Nothing here touches the live filter on
// 18181 or the live .runtime state.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const vm = require('node:vm');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {createHash} = require('node:crypto');
const remote = require('./remote-filter.cjs');
const {normalizeContextGuardOptions} = require('./context-guard.cjs');
const {Recorder} = require('./metrics.cjs');
const {isProxyLoopTarget, FILTER_VERSION} = require('./proxy.cjs');
const {listenTestServer} = require('./test-loopback.cjs');

const ROOT = __dirname;
const FILTER = path.join(ROOT, 'remote-filter.cjs');
const SHIPPED_POLICY = JSON.parse(fs.readFileSync(path.join(ROOT, 'remote-context-guard.json'), 'utf8'));
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

function cleanEnv(extra = {}) {
  const env = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!key.startsWith('REMOTE_FILTER_')) env[key] = value;
  }
  return {...env, ...extra};
}

async function removeTemp(directory) {
  for (let attempt = 0; attempt < 20; attempt++) {
    try { fs.rmSync(directory, {recursive: true, force: true}); return; }
    catch { await delay(100); }
  }
}

function remotePolicy(overrides = {}) {
  const policy = JSON.parse(JSON.stringify(SHIPPED_POLICY));
  return {...policy, ...overrides};
}

function sseFrame(event, value) {
  return 'event: ' + event + '\ndata: ' + JSON.stringify(value) + '\n\n';
}

function completedSse(usage = {input_tokens: 7, output_tokens: 3, total_tokens: 10}, {id = 'resp_stub_1', extraResponse = {}} = {}) {
  return [
    sseFrame('response.created', {type: 'response.created', response: {id, object: 'response', status: 'in_progress', output: []}}),
    sseFrame('response.output_text.delta', {type: 'response.output_text.delta', delta: 'ok', output_index: 0}),
    sseFrame('response.completed', {type: 'response.completed', response: {id, object: 'response', status: 'completed',
      output: [{type: 'message', role: 'assistant', content: [{type: 'output_text', text: 'ok'}]}], usage, ...extraResponse}})
  ];
}

function completedJson(usage = {input_tokens: 7, output_tokens: 3, total_tokens: 10}, {id = 'resp_stub_json', extraResponse = {}} = {}) {
  return {id, object: 'response', status: 'completed', output: [], usage, ...extraResponse};
}

function parseSse(text) {
  const events = [];
  for (const block of String(text).split(/\r?\n\r?\n/)) {
    if (!block.trim()) continue;
    const lines = block.split(/\r?\n/);
    const event = lines.find(line => line.startsWith('event:'))?.slice(6).trim() || null;
    const dataText = lines.filter(line => line.startsWith('data:')).map(line => line.slice(5).trim()).join('\n');
    let data = null;
    try { data = JSON.parse(dataText); } catch {}
    events.push({event, data});
  }
  return events;
}

function completedUsage(text) {
  const events = parseSse(text);
  const terminal = events.find(entry => entry.event === 'response.completed'
    || entry.data?.type === 'response.completed');
  return terminal?.data?.response?.usage || terminal?.data?.usage || null;
}

function requestRaw(origin, pathname, {method = 'POST', headers = {}, body, timeoutMs = 20000} = {}) {
  return new Promise((resolve, reject) => {
    const target = new URL(origin);
    const payload = body === undefined ? null : Buffer.isBuffer(body) ? body
      : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    const options = {hostname: target.hostname.replace(/^\[|\]$/g, ''), port: Number(target.port),
      path: pathname, method, headers: {...headers}};
    if (payload) options.headers['content-length'] = String(payload.length);
    let firstChunkAt = null;
    const chunks = [];
    const request = http.request(options, response => {
      response.on('data', chunk => {
        if (firstChunkAt === null) firstChunkAt = Date.now();
        chunks.push(chunk);
      });
      response.on('error', reject);
      response.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch {}
        resolve({status: response.statusCode, headers: response.headers, text, json, firstChunkAt, endedAt: Date.now()});
      });
    });
    request.setTimeout(timeoutMs, () => request.destroy(new Error('client request timed out')));
    request.on('error', reject);
    if (payload) request.write(payload);
    request.end();
  });
}

async function startStub(t, handler) {
  const requests = [];
  const server = http.createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const raw = Buffer.concat(chunks).toString('utf8');
    let body = null;
    try { body = JSON.parse(raw); } catch {}
    const record = {method: request.method, url: request.url, headers: {...request.headers}, raw, body, at: Date.now()};
    requests.push(record);
    try { await handler(request, response, record); }
    catch (error) {
      if (!response.headersSent) {
        response.writeHead(500, {'content-type': 'application/json'});
        response.end(JSON.stringify({error: {code: 'stub_failed', message: String(error?.message || error)}}));
      } else {
        response.destroy();
      }
    }
  });
  const origin = await listenTestServer(server);
  t.after(async () => {
    server.closeAllConnections?.();
    await new Promise(resolve => server.close(() => resolve()));
  });
  return {origin, requests, server};
}

function startSseStub(t, {usage = {input_tokens: 7, output_tokens: 3, total_tokens: 10}, extraHeaders = {},
  delayBeforeCompletedMs = 0, onBeforeCompleted = null} = {}) {
  let completedSentAt = null;
  return startStub(t, async (request, response) => {
    if (request.method === 'GET') {
      response.writeHead(200, {'content-type': 'application/json'});
      response.end(JSON.stringify({ok: true, method: 'GET', url: request.url}));
      return;
    }
    response.writeHead(200, {'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache', ...extraHeaders});
    response.write(sseFrame('response.created', {type: 'response.created', response: {id: 'resp_stub_1', object: 'response', status: 'in_progress', output: []}}));
    response.write(sseFrame('response.output_text.delta', {type: 'response.output_text.delta', delta: 'ok', output_index: 0}));
    if (delayBeforeCompletedMs > 0) await delay(delayBeforeCompletedMs);
    if (typeof onBeforeCompleted === 'function') await onBeforeCompleted();
    completedSentAt = Date.now();
    response.end(sseFrame('response.completed', {type: 'response.completed', response: {id: 'resp_stub_1', object: 'response',
      status: 'completed', output: [{type: 'message', role: 'assistant', content: [{type: 'output_text', text: 'ok'}]}], usage}}));
  }).then(stub => Object.assign(stub, {completedSentAt: () => completedSentAt}));
}

// A compact Sub2API stand-in: real password/2FA login endpoints, paginated
// admin user/API-key listing, and the Responses SSE path. No production data
// or credentials are involved.
async function startObservatoryStub(t, {adminKey = 'admin-key-for-tests-123456', twoFactor = [], totpCode = '123456'} = {}) {
  const accounts = [
    {id: 1, email: 'root@example.test', username: 'root', role: 'admin', password: 'root-pass-test-123'},
    {id: 2, email: 'alice@example.test', username: 'alice', role: 'user', password: 'alice-pass-test-123'}
  ];
  const keysByUser = {
    1: [{id: 101, key: 'sk-root-test-key-0001', name: 'root-key'}],
    2: [{id: 201, key: 'sk-alice-test-key-0001', name: 'alice-key'}]
  };
  const require2fa = new Set(twoFactor.map(value => String(value).toLowerCase()));
  const tempTokens = new Map();
  let tempCounter = 0;
  const publicUser = account => ({id: account.id, email: account.email, username: account.username,
    role: account.role, status: 'active'});
  const stub = await startStub(t, async (request, response, record) => {
    const url = new URL(request.url, 'http://stub.invalid');
    const send = (status, payload) => {
      response.writeHead(status, {'content-type': 'application/json'});
      response.end(JSON.stringify(payload));
    };
    if (request.method === 'POST' && url.pathname === '/api/v1/auth/login') {
      const email = String(record.body?.email || '').toLowerCase();
      const account = accounts.find(entry => entry.email === email);
      if (!account || account.password !== record.body?.password) {
        return send(401, {code: 401, message: 'invalid email or password', reason: 'INVALID_CREDENTIALS'});
      }
      if (require2fa.has(email) || require2fa.has('*')) {
        const temp = 'temp-token-' + (++tempCounter);
        tempTokens.set(temp, email);
        return send(200, {code: 0, message: 'success', data: {requires_2fa: true, temp_token: temp,
          user_email_masked: '***'}});
      }
      return send(200, {code: 0, message: 'success', data: {access_token: 'ACCESS-TOKEN-SECRET',
        refresh_token: 'REFRESH-TOKEN-SECRET', expires_in: 86400, token_type: 'Bearer', user: publicUser(account)}});
    }
    if (request.method === 'POST' && url.pathname === '/api/v1/auth/login/2fa') {
      const email = tempTokens.get(record.body?.temp_token);
      if (!email) return send(400, {code: 400, message: 'Invalid or expired 2FA session'});
      if (record.body?.totp_code !== totpCode) return send(400, {code: 400, message: 'invalid code'});
      tempTokens.delete(record.body.temp_token);
      const account = accounts.find(entry => entry.email === email);
      return send(200, {code: 0, message: 'success', data: {access_token: 'ACCESS-TOKEN-SECRET',
        refresh_token: 'REFRESH-TOKEN-SECRET', user: publicUser(account)}});
    }
    if (url.pathname === '/api/v1/admin/users') {
      if (request.headers['x-api-key'] !== adminKey) return send(401, {code: 401, message: 'invalid admin key'});
      const page = Math.max(1, Number(url.searchParams.get('page')) || 1);
      const pageSize = Math.min(1000, Math.max(1, Number(url.searchParams.get('page_size')) || 20));
      const items = accounts.map(publicUser);
      const start = (page - 1) * pageSize;
      return send(200, {code: 0, message: 'success', data: {items: items.slice(start, start + pageSize),
        total: items.length, page, page_size: pageSize, pages: Math.max(1, Math.ceil(items.length / pageSize))}});
    }
    const keyMatch = /^\/api\/v1\/admin\/users\/(\d+)\/api-keys$/.exec(url.pathname);
    if (keyMatch) {
      if (request.headers['x-api-key'] !== adminKey) return send(401, {code: 401, message: 'invalid admin key'});
      const userId = Number(keyMatch[1]);
      const keys = keysByUser[userId] || [];
      return send(200, {code: 0, message: 'success', data: {items: keys.map(key => ({...key, user_id: userId,
        status: 'active'})), total: keys.length, page: 1, page_size: 1000, pages: 1}});
    }
    if (url.pathname === '/v1/responses' && request.method === 'GET') {
      response.writeHead(200, {'content-type': 'application/json'});
      response.end(JSON.stringify({ok: true, method: 'GET', url: request.url}));
      return;
    }
    if (url.pathname === '/v1/responses' && request.method === 'POST') {
      response.writeHead(200, {'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache'});
      for (const frame of completedSse()) response.write(frame);
      response.end();
      return;
    }
    send(404, {error: 'not_found'});
  });
  return Object.assign(stub, {adminKey, accounts, keysByUser, require2fa, totpCode,
    userByEmail: email => publicUser(accounts.find(entry => entry.email === email))});
}

async function startRemote(t, {upstream, policy = null, env = {}, beforeStart = null} = {}) {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-remote-state-'));
  const policyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-remote-policy-'));
  if (typeof beforeStart === 'function') await beforeStart(stateDir);
  let policyPath = null;
  if (policy) {
    policyPath = path.join(policyDir, 'remote-context-guard.json');
    fs.writeFileSync(policyPath, JSON.stringify(policy, null, 2) + '\n');
  }
  const child = spawn(process.execPath, [FILTER], {
    cwd: ROOT,
    env: cleanEnv({
      REMOTE_FILTER_PORT: '0', REMOTE_FILTER_HOST: '127.0.0.1',
      REMOTE_FILTER_UPSTREAM: upstream, REMOTE_FILTER_STATE_DIR: stateDir,
      ...(policyPath ? {REMOTE_FILTER_POLICY_PATH: policyPath} : {}),
      ...env
    }),
    stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true
  });
  const logs = [];
  const rawStdout = [];
  let stderr = '';
  let started = null, startError = null;
  let resolveStarted, rejectStarted;
  const startedPromise = new Promise((resolve, reject) => { resolveStarted = resolve; rejectStarted = reject; });
  let buffer = '';
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  child.stdout.on('data', chunk => {
    buffer += chunk;
    let index;
    while ((index = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, index).replace(/\r$/, '');
      buffer = buffer.slice(index + 1);
      rawStdout.push(line);
      if (!line.trim()) continue;
      let parsed = null;
      try { parsed = JSON.parse(line); } catch { continue; }
      logs.push(parsed);
      if (!started && parsed.event === 'remote-filter-started') {
        started = parsed;
        resolveStarted(parsed);
      }
    }
  });
  child.stderr.on('data', chunk => { stderr += chunk; });
  child.once('error', error => {
    startError = error;
    if (!started) rejectStarted(error);
  });
  child.once('exit', (code, signal) => {
    if (!started && !startError) {
      startError = new Error('remote filter exited before startup (code=' + code + ', signal=' + signal + '): ' + stderr.trim());
      rejectStarted(startError);
    }
  });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exitedPromise = once(child, 'exit');
      child.kill('SIGTERM');
      let exitTimer;
      const exited = await Promise.race([exitedPromise.then(() => true),
        new Promise(resolve => { exitTimer = setTimeout(() => resolve(false), 2000); })]);
      clearTimeout(exitTimer);
      if (!exited && child.exitCode === null && child.signalCode === null) {
        const killed = once(child, 'exit');
        child.kill('SIGKILL');
        let killTimer;
        await Promise.race([killed, new Promise(resolve => { killTimer = setTimeout(resolve, 500); })]);
        clearTimeout(killTimer);
      }
      await delay(50);
    }
    await removeTemp(stateDir);
    await removeTemp(policyDir);
  });
  let startupTimer;
  let startup;
  try {
    startup = await Promise.race([
      startedPromise,
      new Promise((_, reject) => { startupTimer = setTimeout(() => reject(new Error('remote filter startup timed out: ' + stderr.trim())), 20000); })
    ]);
  } finally {
    clearTimeout(startupTimer);
  }
  const origin = 'http://127.0.0.1:' + startup.port;
  const setPolicy = document => {
    if (!policyPath) throw new Error('No temporary policy path is configured for this service.');
    const temporary = policyPath + '.tmp';
    fs.writeFileSync(temporary, JSON.stringify(document, null, 2) + '\n');
    fs.renameSync(temporary, policyPath);
  };
  return {origin, port: startup.port, child, logs, rawStdout, get stderr() { return stderr; },
    stateDir, policyDir, policyPath, setPolicy, startup};
}

function readJsonFile(filename) {
  try { return JSON.parse(fs.readFileSync(filename, 'utf8')); } catch { return null; }
}

function stateFiles(stateDir) {
  const files = {};
  for (const name of fs.readdirSync(stateDir)) {
    const full = path.join(stateDir, name);
    if (fs.statSync(full).isFile()) files[name] = fs.readFileSync(full, 'utf8');
  }
  return files;
}

function assertNoSecrets(files, secrets, label) {
  const joined = Object.entries(files).map(([name, text]) => name + '\n' + text).join('\n');
  for (const secret of secrets) {
    assert.equal(joined.includes(secret), false, label + ' leaked secret: ' + String(secret).slice(0, 8));
  }
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return {promise, resolve, reject};
}

async function waitFor(predicate, {timeoutMs = 5000, intervalMs = 20} = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await delay(intervalMs);
  }
  throw new Error('condition was not met before timeout');
}

function setCookieLines(headers) {
  if (!headers) return [];
  if (typeof headers.getSetCookie === 'function') return headers.getSetCookie();
  const value = typeof headers.get === 'function' ? headers.get('set-cookie') : headers['set-cookie'];
  if (Array.isArray(value)) return value;
  return value ? [value] : [];
}

function cookiesByName(headers) {
  const values = {};
  for (const line of setCookieLines(headers)) {
    const first = String(line).split(';')[0];
    const at = first.indexOf('=');
    if (at > 0) values[first.slice(0, at).trim()] = first.slice(at + 1);
  }
  return values;
}

function cookiePair(headers, name = 'cpa_remote_dashboard') {
  const value = cookiesByName(headers)[name];
  return value ? name + '=' + value : '';
}

function formEncode(fields) {
  return new URLSearchParams(fields).toString();
}

function loginHeaders(origin, extra = {}) {
  return {origin, 'sec-fetch-site': 'same-origin', 'x-forwarded-proto': 'https',
    'x-real-ip': '203.0.113.50', ...extra};
}

async function loginJson(service, identifier, password, {scope, headers = {}} = {}) {
  const pathname = '/__remote_filter__/ui/login' + (scope ? '?scope=' + encodeURIComponent(scope) : '');
  return requestRaw(service.origin, pathname, {
    method: 'POST',
    headers: {'content-type': 'application/json', ...loginHeaders(service.origin), ...headers},
    body: {identifier, password}
  });
}

async function waitForMapping(service) {
  await waitFor(async () => {
    const health = await requestRaw(service.origin, '/__remote_filter__/health', {method: 'GET'});
    return health.json?.auth?.mapping?.ready === true;
  });
}

function runCli(args, env, {timeoutMs = 30000} = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [FILTER, ...args], {cwd: ROOT, env: cleanEnv(env), stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true});
    let stdout = '', stderr = '', timedOut = false;
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, timeoutMs);
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('exit', (code, signal) => {
      clearTimeout(timer);
      if (timedOut) reject(new Error('CLI timed out: ' + args.join(' ')));
      else resolve({code, signal, stdout, stderr});
    });
  });
}

// ---------------------------------------------------------------------------
// Shipped policy + pure helpers
// ---------------------------------------------------------------------------

test('shipped remote guard policy keeps prevention thresholds and safe defaults', () => {
  assert.equal(SHIPPED_POLICY.enabled, true);
  assert.equal(SHIPPED_POLICY.turnLimit, 90);
  assert.equal(SHIPPED_POLICY.inputItemLimit, 800);
  assert.equal(SHIPPED_POLICY.contextWindowTokens, 1000000);
  assert.equal(SHIPPED_POLICY.autoCompactTokenLimit, 950000);
  assert.deepEqual(SHIPPED_POLICY.agents, ['codex']);
  assert.deepEqual(SHIPPED_POLICY.protocols, ['responses']);
  assert.deepEqual(SHIPPED_POLICY.models, []);
  assert.deepEqual(SHIPPED_POLICY.modelPolicies, {
    'gpt-6.2-sol': {turnLimit: 89},
    'gpt-6.3-astra': {turnLimit: 85},
    'deepseek-v4.1-flash': {inputItemLimit: 800}
  });
  assert.deepEqual(SHIPPED_POLICY.bufferAlwaysModels, ['gpt-6.3-astra', 'gpt-6-luna', 'gpt-6.2-sol']);
  assert.equal(SHIPPED_POLICY.bufferMinTurns, 60);
  assert.equal(SHIPPED_POLICY.compression.enabled, true);
  assert.equal(SHIPPED_POLICY.compression.maxBytes, 8388608);
  assert.equal(SHIPPED_POLICY.compression.strategies.ccr.enabled, false);
  // Live accounts/learned evidence/CCR content must never be copied into the shipped policy.
  for (const forbidden of ['accounts', 'windows', 'compactionFailures', 'evidence', 'ccrStore']) {
    assert.equal(Object.hasOwn(SHIPPED_POLICY, forbidden), false, 'unexpected runtime field in policy: ' + forbidden);
  }
  const normalized = normalizeContextGuardOptions(SHIPPED_POLICY);
  assert.equal(normalized.enabled, true);
  assert.equal(normalized.status, 'enabled');
  assert.equal(normalized.signalTokens, 900001); // min(950000, 90% of 1M) + 1
  assert.equal(normalized.modelPolicies['gpt-6.2-sol'].turnLimit, 89);
  assert.equal(normalized.modelPolicies['gpt-6.3-astra'].turnLimit, 85);
  assert.equal(normalized.modelPolicies['deepseek-v4.1-flash'].inputItemLimit, 800);
  // Core compression safety defaults remain in force.
  assert.equal(normalized.compression.minSavedBytes, 128);
  assert.equal(normalized.compression.minSavedRatio, 0.001);
  assert.equal(normalized.compression.lowYieldPauseAfter, 3);
  assert.equal(normalized.compression.lowYieldProbeEvery, 16);
  assert.equal(normalized.compression.strategies.ccr.enabled, false);
});

test('tenant derivation, upstream validation, admin source checks and log redaction are safe', () => {
  const key = 'sk-test-tenant-secret-1';
  const expected = createHash('sha256').update('cpa-remote-tenant-v1\0' + key).digest('hex');
  assert.equal(remote.deriveTenantId({authorization: 'Bearer ' + key}), expected);
  assert.equal(remote.deriveTenantId({authorization: 'bearer   ' + key}), expected);
  assert.equal(remote.deriveTenantId({'x-api-key': key}), expected);
  assert.equal(remote.deriveTenantId({'x-goog-api-key': key}), expected);
  assert.notEqual(remote.deriveTenantId({authorization: 'Bearer other-key'}), expected);
  assert.equal(remote.deriveTenantId({}), 'anonymous');
  assert.equal(remote.deriveTenantId(null), 'anonymous');
  assert.equal(remote.deriveTenantId({'x-api-key': 'key-a', authorization: 'Bearer key-b'}), remote.deriveTenantId({authorization: 'Bearer key-b'}));
  assert.equal(remote.deriveTenantId({authorization: 'Bearer ' + key}).includes(key), false);

  for (const allowed of ['127.0.0.1', '127.5.6.7', '::1', '::ffff:127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.254',
    '192.168.10.20', '169.254.1.2', '::ffff:172.17.0.2', 'fc00::1', 'fd12:3456::1', 'fe80::1']) {
    assert.equal(remote.isAdminSourceAddress(allowed), true, 'expected allowed: ' + allowed);
  }
  for (const denied of ['8.8.8.8', '172.32.0.1', '192.169.0.1', '1.2.3.4', '2001:4860:4860::8888', 'fec0::1',
    '', null, undefined, 'example.com', '0.0.0.0', 'not-an-address']) {
    assert.equal(remote.isAdminSourceAddress(denied), false, 'expected denied: ' + String(denied));
  }

  assert.equal(remote.validateRemoteUpstream('http://127.0.0.1:8080'), 'http://127.0.0.1:8080');
  assert.equal(remote.validateRemoteUpstream('http://sub2api:8080'), 'http://sub2api:8080');
  assert.equal(remote.validateRemoteUpstream('http://172.17.0.3:8080/'), 'http://172.17.0.3:8080');
  assert.equal(remote.validateRemoteUpstream('https://api.example.com'), 'https://api.example.com');
  assert.throws(() => remote.validateRemoteUpstream('http://example.com'), /https|private|Docker/i);
  assert.throws(() => remote.validateRemoteUpstream('ftp://127.0.0.1'), /http or https/);
  assert.throws(() => remote.validateRemoteUpstream('http://user:pass@127.0.0.1:8080'), /credentials/);
  assert.throws(() => remote.validateRemoteUpstream('http://127.0.0.1:8080/path'), /origin/);
  assert.throws(() => remote.validateRemoteUpstream(''), /REMOTE_FILTER_UPSTREAM/);

  const safe = remote.sanitizeLogValue({
    event: 'request-started', model: 'm', requestBytes: 12, reasons: ['turn_limit'],
    authorization: 'Bearer ' + key, token: 'abc', api_key: 'k', 'x-api-key': 'k2',
    body: {input: 'secret-body'}, input: 'secret-input', headers: {authorization: 'Bearer ' + key},
    nested: {authorization: 'Bearer ' + key, model: 'inner', sessionHash: 'abcdef0123456789'}
  });
  assert.equal(safe.authorization, '[redacted]');
  assert.equal(safe.token, '[redacted]');
  assert.equal(safe.api_key, '[redacted]');
  assert.equal(safe['x-api-key'], '[redacted]');
  assert.equal(safe.body, '[omitted]');
  assert.equal(safe.input, '[omitted]');
  assert.equal(safe.headers, '[omitted]');
  assert.equal(safe.nested.authorization, '[redacted]');
  assert.equal(safe.nested.model, 'inner');
  assert.equal(safe.event, 'request-started');
  assert.equal(safe.requestBytes, 12);
  assert.deepEqual(safe.reasons, ['turn_limit']);
  assert.equal(JSON.stringify(safe).includes(key), false);
});

test('build info prefers manifest injectorCommit, then injector-build.json, then environment', t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-remote-build-'));
  t.after(() => removeTemp(directory));
  const manifest = {
    version: 2, updatedAt: '2026-12-30T00:00:00.000Z', lastSuccessfulAt: '2026-12-30T00:00:00.000Z',
    results: [{name: 'magpie-compress-core', commit: 'a'.repeat(40), ok: true}],
    references: [{name: 'agentrouter', commit: 'b'.repeat(40), ok: true}]
  };
  const env = {REMOTE_FILTER_BUILD_COMMIT: 'c'.repeat(40)};
  fs.writeFileSync(path.join(directory, 'upstream-sync.json'), JSON.stringify(manifest));
  let info = remote.readBuildInfo(directory, env);
  assert.equal(info.injectorCommit, 'c'.repeat(40));
  assert.equal(info.commitSource, 'env:REMOTE_FILTER_BUILD_COMMIT');
  assert.equal(info.retryCommit, 'b'.repeat(40));
  assert.deepEqual(info.sources, [{name: 'magpie-compress-core', commit: 'a'.repeat(40), ok: true}]);
  fs.writeFileSync(path.join(directory, 'injector-build.json'), JSON.stringify({commit: 'd'.repeat(40)}));
  info = remote.readBuildInfo(directory, env);
  assert.equal(info.injectorCommit, 'd'.repeat(40));
  assert.equal(info.commitSource, 'injector-build.json');
  fs.writeFileSync(path.join(directory, 'upstream-sync.json'), JSON.stringify({...manifest, injectorCommit: 'e'.repeat(40)}));
  info = remote.readBuildInfo(directory, env);
  assert.equal(info.injectorCommit, 'e'.repeat(40));
  assert.equal(info.commitSource, 'manifest:injectorCommit');
  assert.equal(info.commit, 'e'.repeat(40));
  info = remote.readBuildInfo(directory, {});
  assert.equal(info.injectorCommit, 'e'.repeat(40));
  const empty = remote.readBuildInfo(path.join(directory, 'missing'), {});
  assert.equal(empty.manifestFound, false);
  assert.equal(empty.injectorCommit, null);
});

test('remote config defaults and environment overrides follow the documented contract', () => {
  const config = remote.resolveConfig({REMOTE_FILTER_UPSTREAM: 'http://127.0.0.1:8080'});
  assert.equal(config.port, 8080);
  assert.equal(config.host, '0.0.0.0');
  assert.equal(config.maxBodyBytes, 134217728);
  assert.equal(config.maxActive, 64);
  assert.equal(config.spoolThreshold, 8 * 1024 * 1024);
  assert.equal(config.maxSessionEntries, 8192);
  assert.equal(config.maxWindowEntries, 16384);
  assert.equal(config.policyPath, path.join(ROOT, 'remote-context-guard.json'));
  assert.deepEqual([...config.agentrouterModels], []);
  assert.deepEqual(config.overrides, {});
  assert.equal(config.dashboardToken, '');
  assert.equal(config.sub2apiCosts, false);
  const custom = remote.resolveConfig({
    REMOTE_FILTER_UPSTREAM: 'http://sub2api:8080', REMOTE_FILTER_PORT: '9000', REMOTE_FILTER_HOST: '127.0.0.1',
    REMOTE_FILTER_STATE_DIR: path.join(os.tmpdir(), 'cpa-remote-config'),
    REMOTE_FILTER_MAX_BODY_BYTES: '123456', REMOTE_FILTER_MAX_ACTIVE: '7',
    REMOTE_FILTER_DEADLINE_MS: '5000', REMOTE_FILTER_HEARTBEAT_MS: '1000',
    REMOTE_FILTER_STREAM_WAIT_BUDGET_MS: '480000',
    REMOTE_FILTER_MAX_SESSION_ENTRIES: '20', REMOTE_FILTER_MAX_WINDOW_ENTRIES: '30',
    REMOTE_FILTER_AGENTROUTER_MODELS: 'model-agt, model-two',
    REMOTE_FILTER_SUB2API_COSTS: '1',
    REMOTE_FILTER_DASHBOARD_TOKEN: 'dashboard-token-0123456789abcdef'
  });
  assert.equal(custom.port, 9000);
  assert.equal(custom.host, '127.0.0.1');
  assert.equal(custom.maxBodyBytes, 123456);
  assert.equal(custom.maxActive, 7);
  assert.equal(custom.maxSessionEntries, 20);
  assert.equal(custom.maxWindowEntries, 30);
  assert.equal(custom.overrides.deadlineMs, 5000);
  assert.equal(custom.overrides.heartbeatMs, 1000);
  assert.equal(custom.overrides.streamWaitBudgetMs, 480000);
  assert.deepEqual([...custom.agentrouterModels], ['model-agt', 'model-two']);
  assert.equal(custom.dashboardToken, 'dashboard-token-0123456789abcdef');
  assert.equal(custom.sub2apiCosts, true);
  assert.throws(() => remote.resolveConfig({REMOTE_FILTER_UPSTREAM: 'http://127.0.0.1:8080',
    REMOTE_FILTER_SUB2API_COSTS: 'sometimes'}), /REMOTE_FILTER_SUB2API_COSTS/);
  assert.throws(() => remote.resolveConfig({REMOTE_FILTER_UPSTREAM: 'http://127.0.0.1:8080', REMOTE_FILTER_MAX_ACTIVE: '-1'}), /REMOTE_FILTER_MAX_ACTIVE/);
  assert.throws(() => remote.resolveConfig({REMOTE_FILTER_UPSTREAM: 'http://127.0.0.1:8080', REMOTE_FILTER_MAX_BODY_BYTES: 'abc'}), /REMOTE_FILTER_MAX_BODY_BYTES/);
  assert.throws(() => remote.resolveConfig({REMOTE_FILTER_UPSTREAM: 'http://127.0.0.1:8080', REMOTE_FILTER_DASHBOARD_TOKEN: 'short'}), /REMOTE_FILTER_DASHBOARD_TOKEN/);
  assert.throws(() => remote.resolveConfig({}), /REMOTE_FILTER_UPSTREAM/);
});

// ---------------------------------------------------------------------------
// End-to-end service tests
// ---------------------------------------------------------------------------

test('remote service streams SSE, preserves Host, allows browser Origin, passes GET and exposes safe health', {timeout: 30000}, async t => {
  const stub = await startSseStub(t, {delayBeforeCompletedMs: 250});
  const service = await startRemote(t, {upstream: stub.origin});
  const browserHeaders = {
    authorization: 'Bearer browser-secret-key',
    host: 'public.example.test',
    origin: 'https://browser.example.test',
    'sec-fetch-site': 'cross-site',
    'content-type': 'application/json'
  };
  const body = {model: 'gpt-test-stream', stream: true, input: [{type: 'message', role: 'user', content: 'hello stream'}]};
  const response = await requestRaw(service.origin, '/v1/responses', {headers: browserHeaders, body});
  assert.equal(response.status, 200);
  assert.match(String(response.headers['content-type']), /^text\/event-stream/);
  const events = parseSse(response.text);
  assert.deepEqual(events.map(entry => entry.event), ['response.created', 'response.output_text.delta', 'response.completed']);
  assert.equal(events[1].data.delta, 'ok');
  assert.deepEqual(completedUsage(response.text), {input_tokens: 7, output_tokens: 3, total_tokens: 10});
  // Streaming: the first SSE bytes reach the client before the stub emits response.completed.
  assert.ok(response.firstChunkAt, 'client should observe an incremental first chunk');
  assert.ok(stub.completedSentAt(), 'stub should have completed the response');
  assert.ok(response.firstChunkAt < stub.completedSentAt(), 'delta must be forwarded before the delayed completion');

  assert.equal(stub.requests.length, 1);
  const upstreamRequest = stub.requests[0];
  assert.equal(upstreamRequest.method, 'POST');
  assert.equal(upstreamRequest.url, '/v1/responses');
  assert.equal(upstreamRequest.headers.host, 'public.example.test');
  assert.equal(upstreamRequest.headers.origin, 'https://browser.example.test');
  assert.equal(upstreamRequest.headers['sec-fetch-site'], 'cross-site');
  assert.equal(upstreamRequest.headers.authorization, 'Bearer browser-secret-key');
  assert.deepEqual(upstreamRequest.body, body);

  // The real compression/context-guard path ran under the shipped policy.
  await waitFor(() => service.logs.some(entry => entry.event === 'compression-skipped' || entry.event === 'compression-applied'));

  // GET passthrough on both allowed paths, with the original Host kept.
  for (const probe of ['/v1/responses?probe=1', '/v1/responses/compact?probe=2']) {
    const getResponse = await requestRaw(service.origin, probe, {method: 'GET', headers: {host: 'public.example.test', origin: 'https://browser.example.test'}});
    assert.equal(getResponse.status, 200, 'GET ' + probe);
    assert.deepEqual(getResponse.json, {ok: true, method: 'GET', url: probe});
  }
  const getRecords = stub.requests.filter(record => record.method === 'GET');
  assert.deepEqual(getRecords.map(record => record.url), ['/v1/responses?probe=1', '/v1/responses/compact?probe=2']);
  assert.equal(getRecords[0].headers.host, 'public.example.test');
  assert.equal(getRecords[0].headers.origin, 'https://browser.example.test');

  // Health and metrics are available on loopback even if a client spoofs forwarding headers.
  const health = await requestRaw(service.origin, '/__remote_filter__/health', {
    method: 'GET', headers: {'x-forwarded-for': '8.8.8.8', 'x-real-ip': '8.8.8.8', 'x-filter-token': 'not-the-token'}
  });
  assert.equal(health.status, 200);
  assert.equal(health.json.ok, true);
  assert.equal(health.json.service, remote.REMOTE_SERVICE);
  assert.equal(health.json.filterVersion, FILTER_VERSION);
  assert.equal(health.json.upstream, stub.origin);
  assert.equal(health.json.guard.enabled, true);
  assert.equal(health.json.guard.turnLimit, 90);
  assert.equal(health.json.guard.compression.enabled, true);
  assert.equal(health.json.guard.compression.strategies.ccr.enabled, false);
  assert.equal(health.json.policy.document.turnLimit, 90);
  assert.equal(health.json.policy.error, null);
  assert.equal(health.json.sessions.maxSessionEntries, 8192);
  assert.equal(health.json.sessions.maxWindowEntries, 16384);
  assert.equal(health.json.recorder.totals.requests, 3);
  assert.equal(health.json.build.manifestFound, true);
  assert.ok(Array.isArray(health.json.build.sources) && health.json.build.sources.length >= 1);
  assert.equal(JSON.stringify(health.json).includes('browser-secret-key'), false);
  assert.equal(JSON.stringify(health.json).includes('not-the-token'), false);
  const metrics = await requestRaw(service.origin, '/__remote_filter__/metrics', {method: 'GET'});
  assert.equal(metrics.status, 200);
  assert.equal(metrics.json.service, remote.REMOTE_SERVICE);
  assert.equal(metrics.json.metrics.totals.requests, 3);
  assert.equal(JSON.stringify(metrics.json).includes('browser-secret-key'), false);

  // Non-allowlisted paths, local admin routes and the local control plane are unavailable.
  const notFound = [
    ['GET', '/'], ['GET', '/health'], ['GET', '/v1/models'], ['POST', '/v1/chat/completions'],
    ['GET', '/v1/responses/extra'], ['POST', '/v1/responses/compact/extra'], ['GET', '/v1/responses%2Fcompact'],
    ['GET', '/__codex_filter__/health'], ['POST', '/__codex_filter__/stop'], ['GET', '/__codex_filter__/ui'],
    ['GET', '/__codex_filter__/observer'], ['GET', '/__codex_filter__/ui/stream'],
    ['GET', '/__remote_filter__/'], ['GET', '/__remote_filter__/stop'], ['GET', '/__remote_filter__/dashboard'],
    ['GET', '/__remote_filter__/ui/token']
  ];
  for (const [method, route] of notFound) {
    const denied = await requestRaw(service.origin, route, {method, headers: {'x-filter-token': 'guess', authorization: 'Bearer browser-secret-key'}});
    assert.equal(denied.status, 404, method + ' ' + route + ' should be 404');
    assert.equal(denied.json.error.code, 'not_found');
  }
  // The observatory HTML is available without configuration, but all data
  // endpoints still require a real session or the operator bearer token.
  const ui = await requestRaw(service.origin, '/__remote_filter__/ui', {method: 'GET'});
  assert.equal(ui.status, 200);
  assert.match(ui.text, /id="loginForm"/);
  assert.match(ui.text, /name="identifier"/);
  const anonymousSession = await requestRaw(service.origin, '/__remote_filter__/ui/session', {method: 'GET'});
  assert.equal(anonymousSession.status, 200);
  assert.deepEqual(anonymousSession.json, {authenticated: false});
  for (const suffix of ['snapshot', 'stream']) {
    const denied = await requestRaw(service.origin, '/__remote_filter__/ui/' + suffix, {method: 'GET'});
    assert.equal(denied.status, 401, suffix);
    assert.equal(denied.json.error.code, 'authentication_required');
  }
  const loginGet = await requestRaw(service.origin, '/__remote_filter__/ui/login', {method: 'GET'});
  assert.equal(loginGet.status, 405);
  assert.equal(loginGet.headers.allow, 'POST');
  const logout = await requestRaw(service.origin, '/__remote_filter__/ui/logout', {
    method: 'POST', headers: {origin: service.origin, 'sec-fetch-site': 'same-origin'}
  });
  assert.equal(logout.status, 200);
  const methodDenied = await requestRaw(service.origin, '/v1/responses', {method: 'DELETE'});
  assert.equal(methodDenied.status, 405);
  assert.equal(methodDenied.json.error.code, 'method_not_allowed');
  const healthMethodDenied = await requestRaw(service.origin, '/__remote_filter__/health', {method: 'POST'});
  assert.equal(healthMethodDenied.status, 405);
  assert.equal(healthMethodDenied.json.error.code, 'method_not_allowed');
  // A browser/unknown path never reaches the upstream or creates a request record.
  assert.equal(stub.requests.filter(record => record.url !== '/v1/responses' && !record.url.startsWith('/v1/responses?') && !record.url.startsWith('/v1/responses/compact?')).length, 0);
});

test('remote observatory serves the Sub2API login page, protects live data and reports real learned evidence', {timeout: 30000}, async t => {
  const token = 'dashboard-test-token-0123456789abcdef';
  const stub = await startSseStub(t);
  const service = await startRemote(t, {upstream: stub.origin,
    env: {REMOTE_FILTER_DASHBOARD_TOKEN: token}});
  const apiResponse = await requestRaw(service.origin, '/v1/responses', {
    headers: {authorization: 'Bearer secret-dashboard-client', 'content-type': 'application/json'},
    body: {model: 'gpt-dashboard-test', stream: true, input: [{type: 'message', role: 'user', content: 'live data'}]}
  });
  assert.equal(apiResponse.status, 200);

  const ui = await requestRaw(service.origin, '/__remote_filter__/ui', {method: 'GET'});
  assert.equal(ui.status, 200);
  assert.match(String(ui.headers['content-type']), /^text\/html/);
  assert.match(ui.text, /Codex 远程过滤观测台/);
  assert.match(ui.text, /var ADMIN = '\/__remote_filter__';/);
  assert.match(ui.text, /new EventSource\(ADMIN \+ '\/ui\/stream\?scope=' \+ encodeURIComponent\(currentScope\)\)/);
  assert.match(ui.text, /id="loginForm"/);
  assert.match(ui.text, /name="identifier"/);
  assert.match(ui.text, /autocomplete="username"/);
  assert.match(ui.text, /autocomplete="current-password"/);
  assert.match(ui.text, /action="\/__remote_filter__\/ui\/login"/);
  assert.match(ui.text, /id="totpForm"/);
  assert.match(ui.text, /action="\/__remote_filter__\/ui\/login\/2fa"/);
  assert.match(ui.text, /\/ui\/login/);
  assert.match(ui.text, /\/ui\/logout/);
  assert.match(ui.text, /\/ui\/session/);
  assert.match(ui.text, /id="loginMessage"/);
  assert.match(ui.text, /id="remoteLogout"/);
  assert.match(ui.text, /id="viewerChip"/);
  assert.match(ui.text, /id="scopeSwitch"/);
  assert.match(ui.text, /id="scopeNotice"/);
  assert.match(ui.text, /<th>调用者<\/th>/);
  for (const forbidden of ['/__codex_filter__', '/ui/token', '?token=', 'localStorage', '127.0.0.1',
    'renderLocalTurns', 'updateTurnWindowPanel', 'node filter.cjs', '本页数据仅限本机访问', '本机访问令牌',
    '今日事件总览（本机日期）', '__remote_filter__/turn-window', 'id="turnWindowCard"', 'turnWindowStatus',
    'remoteLogin', 'hashToken', 'manualLogin', 'sessionValid']) {
    assert.equal(ui.text.includes(forbidden), false, 'remote dashboard must not contain ' + forbidden);
  }
  assert.match(ui.text, /Sub2API 邮箱或用户名 \+ 密码/);
  assert.match(ui.text, /普通用户只能查看自己的调用数据/);
  assert.match(ui.text, /浏览器可按提示保存密码/);
  assert.match(ui.text, /证据来自 Sub2API 响应头与持久学习文件/);
  assert.match(ui.text, /远程学习 · 响应头与持久证据 → 渠道能力与限额/);
  assert.match(ui.text, /本机 Codex 与 CC Switch 日志不在远程采集范围内/);
  assert.equal(ui.text.includes('硬上下文'), true, 'remote channels must render context-cap evidence');
  assert.equal(ui.text.includes('未记录硬限额'), true, 'remote channels must not claim an uncollected error count');
  assert.equal(ui.text.includes(token), false);
  const csp = String(ui.headers['content-security-policy'] || '');
  assert.match(csp, /connect-src 'self'/);
  assert.match(csp, /form-action 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.equal(ui.headers['x-frame-options'], 'DENY');
  assert.equal(ui.headers['referrer-policy'], 'no-referrer');

  const loginGet = await requestRaw(service.origin, '/__remote_filter__/ui/login', {method: 'GET'});
  assert.equal(loginGet.status, 405);
  assert.equal(loginGet.headers.allow, 'POST');
  const loginForm = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: {'content-type': 'text/plain'}, body: 'identifier=root&password=x'
  });
  assert.equal(loginForm.status, 415);
  assert.equal(loginForm.json.error.code, 'unsupported_media_type');
  const oversizedLogin = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: {'content-type': 'application/json'},
    body: {identifier: 'root@example.test', password: 'x', padding: 'y'.repeat(9000)}
  });
  assert.equal(oversizedLogin.status, 413);
  assert.equal(oversizedLogin.json.error.code, 'body_too_large');
  const crossLogin = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: {'content-type': 'application/json', origin: 'https://evil.example',
      'sec-fetch-site': 'cross-site', host: 'api.example.test'}, body: {identifier: 'root@example.test', password: 'x'}
  });
  assert.equal(crossLogin.status, 403);
  assert.equal(crossLogin.json.error.code, 'cross_origin_dashboard_request');
  assert.equal(crossLogin.headers['set-cookie'], undefined);

  // Query-string tokens are never accepted. The optional operator bearer token
  // remains available for automation and always maps to the all-users scope.
  const sessionNone = await requestRaw(service.origin, '/__remote_filter__/ui/session', {method: 'GET'});
  assert.equal(sessionNone.status, 200);
  assert.deepEqual(sessionNone.json, {authenticated: false});
  const sessionBearer = await requestRaw(service.origin, '/__remote_filter__/ui/session', {
    method: 'GET', headers: {authorization: 'Bearer ' + token}
  });
  assert.equal(sessionBearer.status, 200);
  assert.equal(sessionBearer.json.authenticated, true);
  assert.equal(sessionBearer.json.scope, 'all');
  assert.equal(sessionBearer.json.viewer.kind, 'operator');
  assert.equal(sessionBearer.text.includes(token), false);
  const queryEncoded = encodeURIComponent(token);
  const sessionQuery = await requestRaw(service.origin, '/__remote_filter__/ui/session?token=' + queryEncoded, {method: 'GET'});
  assert.deepEqual(sessionQuery.json, {authenticated: false}, 'query-string tokens must not authenticate');
  const snapshotQuery = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot?token=' + queryEncoded, {method: 'GET'});
  assert.equal(snapshotQuery.status, 401, 'query-string tokens must not authenticate');
  for (const suffix of ['snapshot', 'stream']) {
    const denied = await requestRaw(service.origin, '/__remote_filter__/ui/' + suffix, {method: 'GET'});
    assert.equal(denied.status, 401, suffix);
    assert.equal(denied.json.error.code, 'authentication_required');
  }
  const tokenRoute = await requestRaw(service.origin, '/__remote_filter__/ui/token', {
    method: 'GET', headers: {authorization: 'Bearer ' + token}
  });
  assert.equal(tokenRoute.status, 404);

  const snapshot = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot', {
    method: 'GET', headers: {authorization: 'Bearer ' + token}
  });
  assert.equal(snapshot.status, 200);
  assert.ok(snapshot.json.snapshot.totals.requests >= 1);
  assert.equal(snapshot.json.state.filterVersion, FILTER_VERSION);
  assert.equal(snapshot.json.state.state, 'filtering');
  assert.equal(snapshot.json.state.upstream, stub.origin);
  assert.equal(snapshot.json.state.contextGuard.enabled, true);
  assert.equal(snapshot.json.state.contextGuard.bufferAlwaysModels.length, 3);
  assert.equal(snapshot.json.state.contextGuard.bufferModels.includes('gpt-6.3-astra'), true);
  assert.ok(snapshot.json.state.stats.requests >= 1);
  assert.equal(snapshot.json.state.contextGuardWindowLimit, 16384);
  assert.equal(snapshot.json.state.sessionAffinityLimit, 8192);
  assert.equal(snapshot.json.state.observer.status, 'ready');
  assert.equal(typeof snapshot.json.state.observer.channels, 'object');
  assert.equal(JSON.stringify(snapshot.json).includes(token), false);
  assert.equal(JSON.stringify(snapshot.json).includes('secret-dashboard-client'), false);

  const crossLogout = await requestRaw(service.origin, '/__remote_filter__/ui/logout', {
    method: 'POST', headers: {origin: 'https://evil.example', 'sec-fetch-site': 'cross-site', host: 'api.example.test'}
  });
  assert.equal(crossLogout.status, 403);
  assert.equal(crossLogout.json.error.code, 'cross_origin_dashboard_request');
  assert.equal(crossLogout.headers['set-cookie'], undefined);
  const logout = await requestRaw(service.origin, '/__remote_filter__/ui/logout', {
    method: 'POST', headers: {origin: service.origin, 'sec-fetch-site': 'same-origin'}
  });
  assert.equal(logout.status, 200);
  const clearCookieHeader = logout.headers['set-cookie'];
  const clearCookie = Array.isArray(clearCookieHeader) ? clearCookieHeader[0] : clearCookieHeader;
  assert.match(String(clearCookie), /Max-Age=0/);
  assert.match(String(clearCookie), /HttpOnly/);
  assert.match(String(clearCookie), /SameSite=Strict/);

  const controller = new AbortController();
  const live = await fetch(service.origin + '/__remote_filter__/ui/stream', {
    headers: {authorization: 'Bearer ' + token}, signal: controller.signal
  });
  assert.equal(live.status, 200);
  assert.match(String(live.headers.get('content-type')), /^text\/event-stream/);
  assert.equal(live.headers.get('x-accel-buffering'), 'no');
  const reader = live.body.getReader();
  let sseBuffer = '';
  const frames = [];
  const deadline = Date.now() + 6000;
  while (frames.length < 2 && Date.now() < deadline) {
    const {value, done} = await reader.read();
    if (done) break;
    sseBuffer += Buffer.from(value).toString('utf8');
    let split;
    while ((split = sseBuffer.indexOf('\n\n')) >= 0) {
      const block = sseBuffer.slice(0, split);
      sseBuffer = sseBuffer.slice(split + 2);
      if (block.includes('event: snapshot')) frames.push(block);
    }
  }
  assert.equal(frames.length, 2, 'observatory should stream repeated live snapshots');
  const payloads = frames.map(block => {
    const dataLine = block.split(/\r?\n/).find(line => line.startsWith('data: '));
    assert.ok(dataLine, 'SSE frame carries a snapshot');
    return JSON.parse(dataLine.slice(6));
  });
  assert.equal(payloads[0].state.filterVersion, FILTER_VERSION);
  assert.ok(payloads[1].snapshot.totals.requests >= 1);
  assert.equal(payloads[1].state.observer.status, 'ready');
  assert.equal(payloads[1].state.observer.counts.channels, 0);
  await reader.cancel().catch(() => {});
  controller.abort();

  // Learned evidence: windows and accounts must not be inflated into fake
  // channels, the channel map uses full fingerprints, and reads are cached by
  // file stamp. This also exercises truthfulness when the file becomes invalid.
  const learnedPath = path.join(service.stateDir, 'context-guard-learned.json');
  const at = index => `2026-12-31T03:0${index}:00.000Z`;
  const windowKey = letter => letter.repeat(64);
  const learnedDoc = {
    version: 1,
    models: {
      'model-one': {hardTurnLimit: 100, turnLimit: 85, observedAt: at(0), source: 'observed-upstream-error'},
      'model-two': {inputItemLimit: 800, observedAt: at(1), source: 'observed-upstream-error'},
      'model-three': {hardContextTokens: 200000, observedAt: at(2), source: 'observed-upstream-error'},
      'model-four': {hardTurnLimit: 120, observedAt: at(3), source: 'observed-upstream-error'},
      'model-five': {scope: 'window', hardTurnLimit: 130, observedAt: at(2), source: 'observed-upstream-error'}
    },
    windows: {
      [windowKey('a')]: {model: 'model-one', hardInputItemLimit: 900, observedAt: at(0), source: 'observed-upstream-error'},
      [windowKey('b')]: {model: 'model-two', hardTurnLimit: 110, observedAt: at(1), source: 'observed-upstream-error'},
      [windowKey('c')]: {model: 'model-three', hardContextTokens: 250000, observedAt: at(2), source: 'observed-upstream-error'},
      [windowKey('e')]: {model: 'model-five', hardTurnLimit: 130, observedAt: at(2), source: 'observed-upstream-error'}
    },
    accounts: {
      a1b2c3d4e5f60718: {
        'model-one': {hardTurnLimit: 99, observedAt: at(0), source: 'observed-upstream-error'},
        'model-two': {hardInputItemLimit: 790, observedAt: at(1), source: 'observed-upstream-error'}
      },
      b1c2d3e4f5a60718: {
        'model-three': {hardContextTokens: 180000, observedAt: at(2), source: 'observed-upstream-error'}
      }
    },
    compactionFailures: {
      [windowKey('d')]: {model: 'model-one', failures: 2, lastErrorCode: 'native_compaction_rejected',
        observedAt: at(3), source: 'native-compaction'}
    },
    bufferAlwaysEvidence: {
      'model-one': {observedAt: at(3), kind: 'stream-interrupted', errorCode: 'stream_incomplete'}
    }
  };
  fs.writeFileSync(learnedPath, JSON.stringify(learnedDoc, null, 2) + '\n', 'utf8');
  const learnedSnapshot = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot', {
    method: 'GET', headers: {authorization: 'Bearer ' + token}
  });
  assert.equal(learnedSnapshot.status, 200);
  const observer = learnedSnapshot.json.state.observer;
  assert.equal(observer.status, 'ready');
  assert.ok(observer.generatedAt, 'observer timestamp should come from the persistent file');
  assert.equal(observer.counts.models, 4, 'window-scoped model rollups must not be counted twice');
  assert.equal(observer.counts.learnedWindows, 4);
  assert.equal(observer.counts.learnedAccounts, 2);
  assert.equal(observer.counts.accountRules, 3);
  assert.equal(observer.counts.channels, 2);
  assert.equal(observer.counts.compactionFailures, 1);
  assert.equal(observer.counts.bufferAlwaysEvidence, 1);
  assert.equal(observer.counts.evidence, 13);
  assert.deepEqual(Object.keys(observer.channels).sort(), ['a1b2c3d4e5f60718', 'b1c2d3e4f5a60718']);
  assert.deepEqual(observer.channels.a1b2c3d4e5f60718.models.sort(), ['model-one', 'model-two']);
  assert.equal(observer.channels.a1b2c3d4e5f60718.hardTurnLimit, 99);
  assert.equal(observer.channels.a1b2c3d4e5f60718.hardInputItemLimit, 790);
  assert.equal(observer.channels.b1c2d3e4f5a60718.hardContextTokens, 180000);
  assert.equal(observer.recentEvidence.length, 13);
  assert.equal(observer.recentEvidence.some(item => item.host === '窗口模型规则'), false);
  assert.equal(observer.recentEvidence.some(item => item.source === 'remote-compaction'
    && item.kind === 'native_compaction_failed'), true);
  assert.equal(observer.sources.codexSessions.available, false);
  assert.equal(observer.sources.sub2apiOps.available, false);
  assert.equal(learnedSnapshot.text.includes(token), false);

  fs.writeFileSync(learnedPath, '{broken', 'utf8');
  const degraded = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot', {
    method: 'GET', headers: {authorization: 'Bearer ' + token}
  });
  assert.equal(degraded.status, 200);
  assert.equal(degraded.json.state.observer.status, 'degraded');
  assert.equal(degraded.json.state.observer.counts.channels, 0);
  assert.equal(degraded.json.state.observer.recentEvidence.length, 0);
});

test('remote dashboard production login requires HTTPS and caps concurrent streams', {timeout: 30000}, async t => {
  const token = 'dashboard-test-token-0123456789abcdef';
  const stub = await startObservatoryStub(t);
  const production = await startRemote(t, {upstream: stub.origin,
    env: {REMOTE_FILTER_DASHBOARD_TOKEN: token, REMOTE_FILTER_SUB2API_ADMIN_KEY: stub.adminKey,
      NODE_ENV: 'production'}});
  const httpLogin = await requestRaw(production.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: {'content-type': 'application/json', origin: production.origin, 'sec-fetch-site': 'same-origin'},
    body: {identifier: 'root', password: 'root-pass-test-123'}
  });
  assert.equal(httpLogin.status, 400);
  assert.equal(httpLogin.json.error.code, 'https_required');
  assert.equal(httpLogin.headers['set-cookie'], undefined);
  const httpsLogin = await requestRaw(production.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: {'content-type': 'application/json', 'x-forwarded-proto': 'https',
      origin: production.origin, 'sec-fetch-site': 'same-origin'},
    body: {identifier: 'root', password: 'root-pass-test-123'}
  });
  assert.equal(httpsLogin.status, 200);
  assert.equal(httpsLogin.json.authenticated, true);
  assert.equal(httpsLogin.json.scope, 'all');
  assert.equal(httpsLogin.text.includes('root-pass-test-123'), false);
  assert.equal(httpsLogin.text.includes('ACCESS-TOKEN-SECRET'), false);
  assert.match(String(httpsLogin.headers['set-cookie']), /; Secure/);
  assert.match(String(httpsLogin.headers['set-cookie']), /HttpOnly/);

  const service = await startRemote(t, {upstream: stub.origin,
    env: {REMOTE_FILTER_DASHBOARD_TOKEN: token, REMOTE_FILTER_SUB2API_ADMIN_KEY: stub.adminKey}});
  const streams = [];
  try {
    for (let index = 0; index < 8; index++) {
      const controller = new AbortController();
      const response = await fetch(service.origin + '/__remote_filter__/ui/stream', {
        headers: {authorization: 'Bearer ' + token}, signal: controller.signal
      });
      assert.equal(response.status, 200, 'stream ' + index + ' should open');
      const reader = response.body.getReader();
      await reader.read();
      streams.push({controller, reader});
    }
    const ninth = await fetch(service.origin + '/__remote_filter__/ui/stream', {
      headers: {authorization: 'Bearer ' + token}
    });
    assert.equal(ninth.status, 429);
    assert.equal((await ninth.json()).error.code, 'too_many_dashboard_streams');
  } finally {
    for (const stream of streams) {
      stream.controller.abort();
      await stream.reader.cancel().catch(() => {});
    }
  }
  let after = null;
  for (let attempt = 0; attempt < 20; attempt++) {
    await delay(100);
    after = await fetch(service.origin + '/__remote_filter__/ui/stream', {
      headers: {authorization: 'Bearer ' + token}
    });
    if (after.status === 200) {
      await after.body?.cancel().catch(() => {});
      break;
    }
    await after.body?.cancel().catch(() => {});
  }
  assert.equal(after?.status, 200, 'closed streams should release their slots');
});

test('remote dashboard browser auth uses Sub2API sessions, exposes scope switching and never stores credentials', async () => {
  const html = remote.remoteDashboardHtml();
  const start = html.indexOf('<script>');
  const end = html.lastIndexOf('</script>');
  assert.ok(start > 0 && end > start);
  const script = html.slice(start + '<script>'.length, end);

  function runBrowser({pathname = '/__remote_filter__/ui', search = '', fetchImpl}) {
    const elements = new Map();
    const element = id => {
      if (!elements.has(id)) {
        elements.set(id, {id, style: {}, value: '', disabled: false, hidden: false, textContent: '',
          className: '', innerHTML: '', dataset: {}, listeners: {}, focused: false,
          addEventListener(name, fn) { (this.listeners[name] ||= []).push(fn); },
          focus() { this.focused = true; }, scrollIntoView() {}});
      }
      return elements.get(id);
    };
    const eventSources = [];
    class FakeEventSource {
      constructor(url) {
        this.url = url;
        this.closed = false;
        this.listeners = {};
        this.errorHandler = null;
        eventSources.push(this);
      }
      addEventListener(name, fn) { this.listeners[name] = fn; }
      close() { this.closed = true; }
      set onerror(fn) { this.errorHandler = fn; }
      get onerror() { return this.errorHandler; }
    }
    let storageAccess = 0;
    const localStorage = new Proxy({}, {
      get() { storageAccess++; return () => { storageAccess++; return null; }; },
      set() { storageAccess++; return true; }
    });
    const timeouts = [];
    const assignments = [];
    const historyCalls = [];
    const location = {pathname, search, protocol: 'https:', origin: 'https://remote.example',
      href: 'https://remote.example' + pathname + search,
      assign(target) { assignments.push(String(target)); }};
    const body = {className: ''};
    const sandbox = {
      document: {getElementById: element, body, createElement() { return {style: {}, appendChild() {}}; }},
      location,
      history: {replaceState(...args) { historyCalls.push(args); }},
      localStorage,
      fetch: fetchImpl,
      EventSource: FakeEventSource,
      setTimeout: (fn, ms) => { timeouts.push(ms); return timeouts.length; },
      clearTimeout() {},
      setInterval() { return 0; },
      clearInterval() {},
      console, Date, JSON, Math, Number, String, Object, Array, Error, Promise, RegExp,
      parseInt, parseFloat, encodeURIComponent, decodeURIComponent, URLSearchParams
    };
    vm.runInNewContext(script, sandbox, {filename: 'remote-dashboard-inline.js'});
    return {elements, element, eventSources, timeouts, assignments, historyCalls, body, location,
      get storageAccess() { return storageAccess; }};
  }

  function makeSessionFetch(responses) {
    const calls = [];
    let sessionIndex = 0;
    const fetchImpl = async (url, options = {}) => {
      const target = String(url);
      calls.push({url: target, options});
      if (target.startsWith('/__remote_filter__/ui/session')) {
        const next = responses[Math.min(sessionIndex++, responses.length - 1)];
        return {ok: next.status >= 200 && next.status < 300, status: next.status,
          json: async () => next.body};
      }
      if (target.endsWith('/ui/logout')) return {ok: true, status: 200, json: async () => ({ok: true}), text: async () => '{"ok":true}'};
      throw new Error('unexpected dashboard fetch: ' + target);
    };
    return {fetchImpl, calls};
  }

  const alice = {
    authenticated: true, scope: 'own', availableScopes: ['own'],
    viewer: {kind: 'user', isAdmin: false, displayName: 'alice (alice@example.test)'},
    mapping: {status: 'ready', ready: true, keyCount: 1}
  };
  const adminOwn = {
    authenticated: true, scope: 'own', availableScopes: ['own', 'all'],
    viewer: {kind: 'user', isAdmin: true, displayName: 'root (root@example.test)'},
    mapping: {status: 'ready', ready: true, keyCount: 1}
  };
  const adminAll = {...adminOwn, scope: 'all'};

  // Unauthenticated at the aci root: show the native login form, preserve the
  // next path and display the server-provided error code without exposing it.
  let fetchSpec = makeSessionFetch([{status: 200, body: {authenticated: false}}]);
  let run = runBrowser({pathname: '/', search: '?login_error=invalid_credentials', fetchImpl: fetchSpec.fetchImpl});
  await delay(20);
  assert.equal(run.storageAccess, 0);
  assert.equal(run.eventSources.length, 0);
  assert.equal(run.timeouts.length, 0, 'the login screen must not schedule an auth retry loop');
  assert.equal(run.elements.get('login').style.display, 'block');
  assert.equal(run.elements.get('app').style.display, 'none');
  assert.equal(run.elements.get('loginForm').style.display, 'block');
  assert.equal(run.elements.get('totpForm').style.display, 'none');
  assert.match(run.elements.get('loginMessage').textContent, /邮箱\/用户名或密码不正确/);
  assert.equal(run.elements.get('loginNext').value, '/');
  assert.equal(run.elements.get('totpNext').value, '/');
  assert.equal(fetchSpec.calls.length, 1);
  assert.match(fetchSpec.calls[0].url, /^\/__remote_filter__\/ui\/session$/);

  // A pending 2FA challenge switches to the TOTP form and keeps the error text.
  fetchSpec = makeSessionFetch([{status: 200, body: {authenticated: false, requires2fa: true}}]);
  run = runBrowser({search: '?login_error=invalid_2fa', fetchImpl: fetchSpec.fetchImpl});
  await delay(20);
  assert.equal(run.elements.get('loginForm').style.display, 'none');
  assert.equal(run.elements.get('totpForm').style.display, 'block');
  assert.match(run.elements.get('loginMessage').textContent, /两步验证码不正确/);
  assert.equal(run.elements.get('totp_code').focused, true);
  assert.equal(run.elements.get('loginNext').value, '/__remote_filter__/ui');
  assert.equal(run.timeouts.length, 0);

  // An ordinary user only sees the own scope and opens a scoped EventSource.
  fetchSpec = makeSessionFetch([{status: 200, body: alice}]);
  run = runBrowser({fetchImpl: fetchSpec.fetchImpl});
  await delay(20);
  assert.equal(run.storageAccess, 0);
  assert.equal(run.elements.get('login').style.display, 'none');
  assert.equal(run.elements.get('app').style.display, 'block');
  assert.equal(run.body.className, 'remote-own-scope');
  assert.equal(run.elements.get('viewerName').textContent, 'alice (alice@example.test)');
  assert.equal(run.elements.get('viewerChip').style.display, 'inline-flex');
  assert.equal(run.elements.get('scopeSwitch').style.display, 'none');
  assert.equal(run.elements.get('scopeNotice').style.display, 'block');
  assert.match(run.elements.get('scopeNoticeText').textContent, /仅显示你自己的调用数据/);
  assert.equal(run.elements.get('scopeNoticeText').textContent.includes('未找到属于你的 API Key'), false);
  assert.equal(run.eventSources.length, 1);
  assert.equal(run.eventSources[0].url, '/__remote_filter__/ui/stream?scope=own');
  assert.equal(run.eventSources[0].url.includes('token'), false);
  assert.equal(run.timeouts.length, 0);

  // Logout calls the server, clears via the response cookie and returns to the
  // current page without retaining any client-side credential.
  run.element('identifier').value = 'alice';
  run.element('password').value = 'secret-password';
  run.elements.get('remoteLogout').listeners.click[0]();
  await delay(20);
  assert.equal(run.storageAccess, 0);
  assert.equal(fetchSpec.calls.at(-1).url, '/__remote_filter__/ui/logout');
  assert.equal(run.elements.get('login').style.display, 'block');
  assert.equal(run.elements.get('app').style.display, 'none');
  assert.equal(run.elements.get('viewerChip').style.display, 'none');
  assert.equal(run.elements.get('scopeSwitch').style.display, 'none');
  assert.equal(run.body.className, '');
  assert.equal(run.element('identifier').value, '');
  assert.equal(run.element('password').value, '');
  assert.match(run.elements.get('loginMessage').textContent, /已退出登录/);
  assert.equal(run.eventSources[0].closed, true, 'logout closes the live EventSource');
  assert.equal(run.historyCalls.at(-1)[2], '/__remote_filter__/ui', 'logout removes scope from the address bar');

  // Admin can view own; the scope switch navigates with ?scope=all. The all
  // scope hides the personal notice and opens a new scoped stream.
  fetchSpec = makeSessionFetch([{status: 200, body: adminOwn}]);
  run = runBrowser({search: '?scope=own', fetchImpl: fetchSpec.fetchImpl});
  await delay(20);
  assert.equal(run.elements.get('scopeSwitch').style.display, 'inline-flex');
  assert.equal(run.elements.get('scopeOwn').className, 'scope-btn active');
  assert.equal(run.elements.get('scopeAll').className, 'scope-btn');
  assert.equal(run.eventSources[0].url, '/__remote_filter__/ui/stream?scope=own');
  run.elements.get('scopeAll').listeners.click[0]();
  assert.deepEqual(run.assignments, ['/__remote_filter__/ui?scope=all']);

  fetchSpec = makeSessionFetch([{status: 200, body: adminAll}]);
  run = runBrowser({search: '?scope=all', fetchImpl: fetchSpec.fetchImpl});
  await delay(20);
  assert.equal(run.body.className, '');
  assert.equal(run.elements.get('scopeNotice').style.display, 'none');
  assert.equal(run.elements.get('scopeAll').className, 'scope-btn active');
  assert.equal(run.eventSources[0].url, '/__remote_filter__/ui/stream?scope=all');

  // A tampered ?scope=all from a non-admin falls back to the server's own scope
  // instead of looping or showing an error.
  fetchSpec = makeSessionFetch([
    {status: 403, body: {error: {code: 'scope_forbidden'}}},
    {status: 200, body: alice}
  ]);
  run = runBrowser({search: '?scope=all', fetchImpl: fetchSpec.fetchImpl});
  await delay(20);
  assert.equal(fetchSpec.calls.length, 2);
  assert.equal(fetchSpec.calls[0].url, '/__remote_filter__/ui/session?scope=all');
  assert.equal(fetchSpec.calls[1].url, '/__remote_filter__/ui/session');
  assert.equal(run.eventSources[0].url, '/__remote_filter__/ui/stream?scope=own');
  assert.equal(run.body.className, 'remote-own-scope');

  // If an admin loses all-scope while the stream is open, the next session
  // check falls back to the server's own scope and reconnects there instead of
  // retrying the forbidden scope forever.
  fetchSpec = makeSessionFetch([
    {status: 200, body: adminAll},
    {status: 403, body: {error: {code: 'scope_forbidden'}}},
    {status: 200, body: alice}
  ]);
  run = runBrowser({search: '?scope=all', fetchImpl: fetchSpec.fetchImpl});
  await delay(20);
  assert.equal(run.eventSources.length, 1);
  run.eventSources[0].errorHandler();
  await delay(30);
  assert.equal(fetchSpec.calls.length, 3);
  assert.equal(fetchSpec.calls[1].url, '/__remote_filter__/ui/session?scope=all');
  assert.equal(fetchSpec.calls[2].url, '/__remote_filter__/ui/session');
  assert.equal(run.eventSources.length, 2);
  assert.equal(run.eventSources[1].url, '/__remote_filter__/ui/stream?scope=own');
  assert.equal(run.body.className, 'remote-own-scope');
  assert.equal(run.elements.get('viewerName').textContent, 'alice (alice@example.test)');
  assert.equal(run.elements.get('scopeSwitch').style.display, 'none');
  assert.equal(run.timeouts.length, 0);

  // A valid session whose SSE connection is closed must re-check the session
  // and return to login when it is no longer valid, without opening another
  // EventSource or scheduling a retry loop.
  fetchSpec = makeSessionFetch([
    {status: 200, body: alice},
    {status: 200, body: {authenticated: false}}
  ]);
  run = runBrowser({fetchImpl: fetchSpec.fetchImpl});
  await delay(20);
  assert.equal(run.eventSources.length, 1);
  assert.equal(typeof run.eventSources[0].errorHandler, 'function');
  run.eventSources[0].errorHandler();
  await delay(20);
  assert.equal(run.elements.get('login').style.display, 'block');
  assert.equal(run.elements.get('loginForm').style.display, 'block');
  assert.match(run.elements.get('loginMessage').textContent, /会话已失效/);
  assert.equal(run.eventSources.length, 1, 'expired sessions must not create another EventSource');
  assert.equal(run.timeouts.length, 0, 'expired sessions must not schedule retries');
});

test('Sub2API users only see their own requests and admins can choose own or all', {timeout: 60000}, async t => {
  const stub = await startObservatoryStub(t);
  const operatorToken = 'operator-token-isolation-0123456789abcdef';
  const historical = new Recorder();
  historical.observe('request-started', {requestId: 900001, model: 'gpt-historical', streaming: false});
  historical.observe('request-finished', {requestId: 900001, outcome: 'success', durationMs: 12});
  const historicalDoc = historical.toJSON();
  const service = await startRemote(t, {
    upstream: stub.origin,
    beforeStart: stateDir => {
      fs.writeFileSync(path.join(stateDir, 'metrics.json'), JSON.stringify(historicalDoc) + '\n');
    },
    env: {
      REMOTE_FILTER_DASHBOARD_TOKEN: operatorToken,
      REMOTE_FILTER_SUB2API_ADMIN_KEY: stub.adminKey,
      REMOTE_FILTER_LOGIN_PER_MINUTE: '100',
      REMOTE_FILTER_GLOBAL_LOGIN_PER_MINUTE: '500'
    }
  });
  await waitForMapping(service);

  const aliceKey = stub.keysByUser[2][0].key;
  const rootKey = stub.keysByUser[1][0].key;
  const unknownKey = 'sk-unknown-test-key-0001';
  const send = (authorization, model) => requestRaw(service.origin, '/v1/responses', {
    headers: {...(authorization ? {authorization: 'Bearer ' + authorization} : {}), 'content-type': 'application/json'},
    body: {model, stream: true, input: [{role: 'user', content: 'isolation test'}]}
  });

  const badLogin = await loginJson(service, 'alice@example.test', 'wrong-password');
  assert.equal(badLogin.status, 401);
  assert.equal(badLogin.json.error.code, 'invalid_credentials');
  assert.equal(badLogin.headers['set-cookie'], undefined);
  assert.equal(badLogin.text.includes('alice-pass-test-123'), false);

  const aliceLogin = await loginJson(service, 'ALICE', 'alice-pass-test-123');
  assert.equal(aliceLogin.status, 200);
  assert.equal(aliceLogin.json.authenticated, true);
  assert.equal(aliceLogin.json.scope, 'own');
  assert.deepEqual(aliceLogin.json.availableScopes, ['own']);
  assert.equal(aliceLogin.json.viewer.displayName, 'alice (alice@example.test)');
  assert.equal(aliceLogin.json.mapping.keyCount, 1);
  assert.equal(aliceLogin.text.includes('alice-pass-test-123'), false);
  assert.equal(aliceLogin.text.includes('ACCESS-TOKEN-SECRET'), false);
  const aliceCookie = cookiePair(aliceLogin.headers);
  assert.ok(aliceCookie, 'alice session cookie');
  const aliceSetCookies = setCookieLines(aliceLogin.headers);
  const aliceSessionLine = aliceSetCookies.find(line => line.startsWith('cpa_remote_dashboard='));
  for (const attribute of ['HttpOnly', 'SameSite=Strict', 'Path=/__remote_filter__/', 'Max-Age=43200', 'Secure']) {
    assert.equal(aliceSessionLine.includes(attribute), true, 'session cookie should include ' + attribute);
  }
  assert.ok(aliceSetCookies.some(line => line.startsWith('cpa_remote_login=') && line.includes('Max-Age=0')),
    'successful password login clears any stale 2FA challenge');

  const rootLogin = await loginJson(service, 'root@example.test', 'root-pass-test-123');
  assert.equal(rootLogin.status, 200);
  assert.equal(rootLogin.json.authenticated, true);
  assert.equal(rootLogin.json.scope, 'all');
  assert.deepEqual(rootLogin.json.availableScopes, ['own', 'all']);
  assert.equal(rootLogin.json.viewer.isAdmin, true);
  assert.equal(rootLogin.json.mapping.userCount, 2);
  assert.equal(rootLogin.json.mapping.keyCount, 2);
  assert.equal(rootLogin.text.includes('root-pass-test-123'), false);
  const rootCookie = cookiePair(rootLogin.headers);
  assert.ok(rootCookie, 'root session cookie');

  for (const [key, model] of [[rootKey, 'gpt-root-1'], [aliceKey, 'gpt-alice-1'], [aliceKey, 'gpt-alice-2'],
    [null, 'gpt-anon-1'], [unknownKey, 'gpt-unknown-1']]) {
    const response = await send(key, model);
    assert.equal(response.status, 200, model);
  }
  const aliceGet = await requestRaw(service.origin, '/v1/responses?probe=alice', {
    method: 'GET', headers: {authorization: 'Bearer ' + aliceKey}
  });
  assert.equal(aliceGet.status, 200);
  await waitFor(async () => {
    const snapshot = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot?scope=own', {
      method: 'GET', headers: {cookie: aliceCookie}
    });
    return snapshot.status === 200 && snapshot.json.snapshot.totals.requests === 3;
  }, {timeoutMs: 10000});

  const aliceSnapshot = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot', {
    method: 'GET', headers: {cookie: aliceCookie}
  });
  assert.equal(aliceSnapshot.status, 200);
  assert.equal(aliceSnapshot.json.snapshot.totals.requests, 3);
  assert.deepEqual(aliceSnapshot.json.snapshot.recent.map(row => row.model).filter(Boolean).sort(),
    ['gpt-alice-1', 'gpt-alice-2']);
  for (const row of aliceSnapshot.json.snapshot.recent) {
    assert.equal(row.caller.label, 'alice (alice@example.test)');
    assert.equal(row.caller.keyName, '', 'own rows are labeled from the verified session, not a mutable request-id map');
  }
  assert.equal(aliceSnapshot.json.state.scope, 'own');
  assert.equal(aliceSnapshot.json.state.stats, null);
  assert.equal(aliceSnapshot.json.state.observer, null);
  assert.equal(aliceSnapshot.json.state.contextGuard, null);
  assert.equal(aliceSnapshot.json.state.upstream, undefined);
  assert.equal(aliceSnapshot.json.state.mapping.keyCount, 1);
  assert.equal(aliceSnapshot.json.state.viewer.user.email, 'alice@example.test');
  for (const forbidden of ['root@example.test', 'gpt-root-1', 'gpt-anon-1', 'gpt-unknown-1', 'gpt-historical',
    rootKey, aliceKey, unknownKey, 'alice-pass-test-123', 'root-pass-test-123', operatorToken]) {
    assert.equal(aliceSnapshot.text.includes(forbidden), false, 'alice snapshot leaked ' + forbidden);
  }

  const aliceAllScope = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot?scope=all', {
    method: 'GET', headers: {cookie: aliceCookie}
  });
  assert.equal(aliceAllScope.status, 403);
  assert.equal(aliceAllScope.json.error.code, 'scope_forbidden');
  assert.equal(aliceAllScope.text.includes('gpt-root-1'), false);
  const aliceAllSession = await requestRaw(service.origin, '/__remote_filter__/ui/session?scope=all', {
    method: 'GET', headers: {cookie: aliceCookie}
  });
  assert.equal(aliceAllSession.status, 403);
  const aliceAllStream = await requestRaw(service.origin, '/__remote_filter__/ui/stream?scope=all', {
    method: 'GET', headers: {cookie: aliceCookie}
  });
  assert.equal(aliceAllStream.status, 403);
  const aliceTamper = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot?scope=all&userId=1&user=root', {
    method: 'GET', headers: {cookie: aliceCookie}
  });
  assert.equal(aliceTamper.status, 403);

  const rootAll = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot', {
    method: 'GET', headers: {cookie: rootCookie}
  });
  assert.equal(rootAll.status, 200);
  assert.equal(rootAll.json.state.scope, 'all');
  assert.equal(rootAll.json.snapshot.totals.requests, 7);
  const allRows = rootAll.json.snapshot.recent;
  const labels = allRows.map(row => row.caller.label);
  assert.equal(labels.filter(label => label === 'alice (alice@example.test)').length, 3);
  assert.equal(labels.filter(label => label === 'root (root@example.test)').length, 1);
  assert.equal(labels.includes('匿名调用（未携带 API Key）'), true);
  assert.equal(labels.includes('未识别调用者（Key 未映射）'), true);
  const historicalRow = allRows.find(row => row.model === 'gpt-historical');
  assert.ok(historicalRow, 'historical record remains visible to admin-all');
  assert.equal(historicalRow.caller.label, '未归属（历史或未知）');
  const newIds = allRows.filter(row => row.model !== 'gpt-historical').map(row => row.id);
  assert.equal(newIds.every(id => id > 900001), true,
    'new request ids continue after hydrated historical ids instead of colliding');
  assert.equal(rootAll.json.state.observer.status, 'ready');
  assert.equal(typeof rootAll.json.state.stats, 'object');
  assert.equal(rootAll.json.state.contextGuard.enabled, true);
  assert.equal(rootAll.json.state.mapping.userCount, 2);
  assert.equal(rootAll.json.state.viewer.displayName, 'root (root@example.test)');
  for (const forbidden of [rootKey, aliceKey, unknownKey, 'alice-pass-test-123', 'root-pass-test-123',
    'ACCESS-TOKEN-SECRET', operatorToken]) {
    assert.equal(rootAll.text.includes(forbidden), false, 'admin snapshot leaked ' + forbidden);
  }

  const rootOwn = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot?scope=own', {
    method: 'GET', headers: {cookie: rootCookie}
  });
  assert.equal(rootOwn.status, 200);
  assert.equal(rootOwn.json.state.scope, 'own');
  assert.equal(rootOwn.json.state.stats, null);
  assert.equal(rootOwn.json.state.observer, null);
  assert.equal(rootOwn.json.snapshot.totals.requests, 1);
  assert.equal(rootOwn.json.snapshot.recent[0].model, 'gpt-root-1');
  assert.equal(rootOwn.json.snapshot.recent[0].caller.label, 'root (root@example.test)');
  for (const forbidden of ['alice@example.test', 'gpt-alice-1', 'gpt-anon-1', 'gpt-unknown-1', 'gpt-historical',
    aliceKey, unknownKey]) {
    assert.equal(rootOwn.text.includes(forbidden), false, 'admin own snapshot leaked ' + forbidden);
  }

  const operatorSession = await requestRaw(service.origin, '/__remote_filter__/ui/session', {
    method: 'GET', headers: {authorization: 'Bearer ' + operatorToken}
  });
  assert.equal(operatorSession.status, 200);
  assert.equal(operatorSession.json.viewer.kind, 'operator');
  assert.equal(operatorSession.json.scope, 'all');
  const operatorOwn = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot?scope=own', {
    method: 'GET', headers: {authorization: 'Bearer ' + operatorToken}
  });
  assert.equal(operatorOwn.status, 403);
  const operatorAll = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot', {
    method: 'GET', headers: {authorization: 'Bearer ' + operatorToken}
  });
  assert.equal(operatorAll.status, 200);
  assert.equal(operatorAll.json.snapshot.totals.requests, 7);

  // Per-tenant metrics persist only opaque hashes and safe fields. Raw keys,
  // passwords, tokens and e-mail addresses must never reach disk or logs.
  const tenantMetricsPath = path.join(service.stateDir, 'tenant-metrics.json');
  assert.equal(fs.existsSync(tenantMetricsPath), true);
  const rootTenant = remote.deriveTenantId({authorization: 'Bearer ' + rootKey});
  const aliceTenant = remote.deriveTenantId({authorization: 'Bearer ' + aliceKey});
  let tenantMetrics = null;
  await waitFor(async () => {
    const saved = readJsonFile(tenantMetricsPath);
    if (saved?.tenants?.[aliceTenant]?.totals?.requests === 3
        && saved?.tenants?.[rootTenant]?.totals?.requests === 1) {
      tenantMetrics = saved;
      return true;
    }
    return false;
  }, {timeoutMs: 5000});
  assert.ok(tenantMetrics.tenants[rootTenant], 'root tenant metrics persisted');
  assert.ok(tenantMetrics.tenants[aliceTenant], 'alice tenant metrics persisted');
  assert.equal(tenantMetrics.tenants[aliceTenant].totals.requests, 3);
  const stateDump = stateFiles(service.stateDir);
  assertNoSecrets(stateDump, [rootKey, aliceKey, unknownKey, 'alice-pass-test-123', 'root-pass-test-123',
    'ACCESS-TOKEN-SECRET', 'root@example.test', 'alice@example.test'], 'user isolation state');
  assertNoSecrets({'stdout.log': service.rawStdout.join('\n')}, [rootKey, aliceKey, unknownKey,
    'alice-pass-test-123', 'root-pass-test-123', 'ACCESS-TOKEN-SECRET', 'root@example.test', 'alice@example.test'], 'user isolation logs');
  const health = await requestRaw(service.origin, '/__remote_filter__/health', {method: 'GET'});
  assert.equal(health.json.auth.mapping.ready, true);
  assert.equal(health.json.auth.mapping.userCount, 2);
  assert.equal(health.json.auth.sessions.sessions >= 2, true);
  assert.equal(health.json.auth.tenantRecorders, 2,
    'only the two directory-known keys allocate tenant recorders; unknown keys stay global-only');
  assert.equal(health.text.includes('alice@example.test'), false);
  assert.equal(health.text.includes(aliceKey), false);
  // The admin API is queried with the server-side key only; callers' keys are
  // forwarded to the Responses path and never used for directory mapping.
  const adminListCall = stub.requests.find(record => record.url.startsWith('/api/v1/admin/users?'));
  assert.ok(adminListCall);
  assert.equal(adminListCall.headers['x-api-key'], stub.adminKey);
  assert.equal(adminListCall.url.includes('include_subscriptions=false'), true);
  const mappingCalls = stub.requests.filter(record => record.url.startsWith('/api/v1/admin/'));
  assert.equal(mappingCalls.every(record => record.headers['x-api-key'] === stub.adminKey), true);
});

test('native form login supports password managers, safe redirects and two-factor challenges', {timeout: 60000}, async t => {
  const stub = await startObservatoryStub(t, {twoFactor: ['root@example.test'], totpCode: '654321'});
  const service = await startRemote(t, {
    upstream: stub.origin,
    env: {
      REMOTE_FILTER_SUB2API_ADMIN_KEY: stub.adminKey,
      REMOTE_FILTER_LOGIN_PER_MINUTE: '100',
      REMOTE_FILTER_GLOBAL_LOGIN_PER_MINUTE: '500'
    }
  });
  await waitForMapping(service);
  const formHeaders = extra => ({'content-type': 'application/x-www-form-urlencoded',
    ...loginHeaders(service.origin), ...extra});

  const ui = await requestRaw(service.origin, '/__remote_filter__/ui', {method: 'GET'});
  assert.match(ui.text, /<form id="loginForm" method="post" action="\/__remote_filter__\/ui\/login" autocomplete="on">/);
  assert.match(ui.text, /<input id="identifier" name="identifier" type="text" autocomplete="username"/);
  assert.match(ui.text, /<input id="password" name="password" type="password" autocomplete="current-password"/);
  assert.match(ui.text, /<button id="go" type="submit">登录<\/button>/);
  assert.match(String(ui.headers['content-security-policy']), /form-action 'self'/);

  // A failed native form login redirects back with an error code, never the
  // submitted address or password.
  const failed = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: formHeaders(),
    body: formEncode({identifier: 'alice@example.test', password: 'wrong-password', next: '/'})
  });
  assert.equal(failed.status, 303);
  assert.equal(failed.headers.location, '/?login_error=invalid_credentials');
  assert.equal(cookiesByName(failed.headers).cpa_remote_dashboard, undefined);
  assert.equal(failed.text.includes('wrong-password'), false);
  assert.equal(failed.headers.location.includes('alice'), false);

  // Chrome sends Origin: null for a form POST from a no-referrer page, while
  // retaining Sec-Fetch-Site: same-origin. A null origin from a cross-site
  // request must still be rejected.
  const nullOriginCrossSite = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: formHeaders({origin: 'null', 'sec-fetch-site': 'cross-site'}),
    body: formEncode({identifier: 'alice', password: 'alice-pass-test-123', next: '/'})
  });
  assert.equal(nullOriginCrossSite.status, 403);
  assert.equal(nullOriginCrossSite.json.error.code, 'cross_origin_dashboard_request');

  // Username + password from a native form logs in and returns to the aci root.
  const aliceForm = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: formHeaders({origin: 'null'}),
    body: formEncode({identifier: 'alice', password: 'alice-pass-test-123', next: '/'})
  });
  assert.equal(aliceForm.status, 303);
  assert.equal(aliceForm.headers.location, '/');
  const aliceCookie = cookiePair(aliceForm.headers);
  assert.ok(aliceCookie);
  const aliceSessionLine = setCookieLines(aliceForm.headers).find(line => line.startsWith('cpa_remote_dashboard='));
  for (const attribute of ['HttpOnly', 'SameSite=Strict', 'Path=/__remote_filter__/', 'Secure']) {
    assert.equal(aliceSessionLine.includes(attribute), true, attribute);
  }
  const aliceSession = await requestRaw(service.origin, '/__remote_filter__/ui/session', {
    method: 'GET', headers: {cookie: aliceCookie}
  });
  assert.equal(aliceSession.status, 200);
  assert.equal(aliceSession.json.authenticated, true);
  assert.equal(aliceSession.json.viewer.user.email, 'alice@example.test');
  assert.equal(aliceSession.json.scope, 'own');

  // Open redirect attempts fall back to the observatory UI.
  const redirectAttempt = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: formHeaders(),
    body: formEncode({identifier: 'alice@example.test', password: 'alice-pass-test-123',
      next: 'https://evil.example/phish'})
  });
  assert.equal(redirectAttempt.status, 303);
  assert.equal(redirectAttempt.headers.location, '/__remote_filter__/ui');

  // Root has TOTP enabled: the password step only yields an opaque HttpOnly
  // challenge cookie; Sub2API's temp token stays on the server.
  const rootPassword = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: formHeaders(),
    body: formEncode({identifier: 'root', password: 'root-pass-test-123', next: '/__remote_filter__/ui'})
  });
  assert.equal(rootPassword.status, 303);
  assert.equal(rootPassword.headers.location, '/__remote_filter__/ui');
  const rootPasswordCookies = cookiesByName(rootPassword.headers);
  assert.equal(rootPasswordCookies.cpa_remote_dashboard, undefined);
  assert.ok(rootPasswordCookies.cpa_remote_login);
  const challengeLine = setCookieLines(rootPassword.headers).find(line => line.startsWith('cpa_remote_login='));
  for (const attribute of ['HttpOnly', 'SameSite=Strict', 'Path=/__remote_filter__/', 'Max-Age=300', 'Secure']) {
    assert.equal(challengeLine.includes(attribute), true, '2FA challenge cookie should include ' + attribute);
  }
  for (const forbidden of ['temp-token-', 'root-pass-test-123', 'ACCESS-TOKEN-SECRET']) {
    assert.equal(rootPassword.text.includes(forbidden), false);
    assert.equal(JSON.stringify(rootPassword.headers).includes(forbidden), false);
  }
  const challengeCookie = cookiePair(rootPassword.headers, 'cpa_remote_login');
  const pendingSession = await requestRaw(service.origin, '/__remote_filter__/ui/session', {
    method: 'GET', headers: {cookie: challengeCookie}
  });
  assert.equal(pendingSession.status, 200);
  assert.deepEqual(pendingSession.json, {authenticated: false, requires2fa: true});
  const challengeSnapshot = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot', {
    method: 'GET', headers: {cookie: challengeCookie}
  });
  assert.equal(challengeSnapshot.status, 401);

  // Wrong or malformed codes keep the challenge (unless attempts run out) and
  // redirect back to the TOTP form with a generic error code.
  for (const badCode of ['000000', '12345']) {
    const failed2fa = await requestRaw(service.origin, '/__remote_filter__/ui/login/2fa', {
      method: 'POST', headers: formHeaders({cookie: challengeCookie}),
      body: formEncode({totp_code: badCode, next: '/__remote_filter__/ui'})
    });
    assert.equal(failed2fa.status, 303);
    assert.equal(failed2fa.headers.location, '/__remote_filter__/ui?login_error=invalid_2fa');
    assert.equal(cookiesByName(failed2fa.headers).cpa_remote_dashboard, undefined);
    assert.equal(cookiesByName(failed2fa.headers).cpa_remote_login, undefined,
      'a retryable bad TOTP code must leave the existing challenge cookie in place');
  }

  const rootTwoFactor = await requestRaw(service.origin, '/__remote_filter__/ui/login/2fa', {
    method: 'POST', headers: formHeaders({cookie: challengeCookie}),
    body: formEncode({totp_code: '654321', next: '/__remote_filter__/ui?scope=all'})
  });
  assert.equal(rootTwoFactor.status, 303);
  assert.equal(rootTwoFactor.headers.location, '/__remote_filter__/ui?scope=all');
  assert.match(String(rootTwoFactor.headers['set-cookie']), /cpa_remote_dashboard=/);
  assert.match(String(rootTwoFactor.headers['set-cookie']), /cpa_remote_login=;/);
  assert.match(String(rootTwoFactor.headers['set-cookie']), /Max-Age=0/);
  assert.equal(rootTwoFactor.text.includes('654321'), false);
  const rootCookie = cookiePair(rootTwoFactor.headers);
  const rootSession = await requestRaw(service.origin, '/__remote_filter__/ui/session?scope=all', {
    method: 'GET', headers: {cookie: rootCookie}
  });
  assert.equal(rootSession.status, 200);
  assert.equal(rootSession.json.scope, 'all');
  assert.equal(rootSession.json.viewer.isAdmin, true);
  const replayChallenge = await requestRaw(service.origin, '/__remote_filter__/ui/session', {
    method: 'GET', headers: {cookie: challengeCookie}
  });
  assert.deepEqual(replayChallenge.json, {authenticated: false});
  const replay2fa = await requestRaw(service.origin, '/__remote_filter__/ui/login/2fa', {
    method: 'POST', headers: formHeaders({cookie: challengeCookie}),
    body: formEncode({totp_code: '654321', next: '/__remote_filter__/ui'})
  });
  assert.equal(replay2fa.status, 303);
  assert.equal(replay2fa.headers.location, '/__remote_filter__/ui?login_error=challenge_expired');
  assert.match(String(replay2fa.headers['set-cookie']), /cpa_remote_login=;/);

  // JSON clients can use the same server-side challenge flow; the temp token
  // and passwords never appear in response bodies or the final session cookie.
  const jsonPassword = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: {'content-type': 'application/json', ...loginHeaders(service.origin)},
    body: {identifier: 'root@example.test', password: 'root-pass-test-123'}
  });
  assert.equal(jsonPassword.status, 200);
  assert.deepEqual(jsonPassword.json, {ok: true, requires2fa: true});
  const jsonChallenge = cookiePair(jsonPassword.headers, 'cpa_remote_login');
  assert.ok(jsonChallenge);
  assert.equal(jsonPassword.text.includes('temp-token-'), false);
  const jsonTwoFactor = await requestRaw(service.origin, '/__remote_filter__/ui/login/2fa', {
    method: 'POST', headers: {'content-type': 'application/json', ...loginHeaders(service.origin),
      cookie: jsonChallenge},
    body: {totp_code: '654321'}
  });
  assert.equal(jsonTwoFactor.status, 200);
  assert.equal(jsonTwoFactor.json.authenticated, true);
  assert.equal(jsonTwoFactor.json.scope, 'all');
  assert.equal(jsonTwoFactor.text.includes('temp-token-'), false);
  assert.equal(jsonTwoFactor.text.includes('ACCESS-TOKEN-SECRET'), false);
  const jsonCookie = cookiePair(jsonTwoFactor.headers);
  assert.ok(jsonCookie);
  assert.equal((await requestRaw(service.origin, '/__remote_filter__/ui/session', {
    method: 'GET', headers: {cookie: jsonCookie}
  })).json.authenticated, true);
});

test('logout revokes the server session, clears cookies and closes live SSE streams', {timeout: 30000}, async t => {
  const stub = await startObservatoryStub(t);
  const service = await startRemote(t, {
    upstream: stub.origin,
    env: {REMOTE_FILTER_SUB2API_ADMIN_KEY: stub.adminKey, REMOTE_FILTER_LOGIN_PER_MINUTE: '100',
      REMOTE_FILTER_GLOBAL_LOGIN_PER_MINUTE: '500'}
  });
  await waitForMapping(service);
  const login = await loginJson(service, 'alice', 'alice-pass-test-123');
  assert.equal(login.status, 200);
  const cookie = cookiePair(login.headers);
  assert.ok(cookie);

  const controller = new AbortController();
  const live = await fetch(service.origin + '/__remote_filter__/ui/stream?scope=own', {
    headers: {cookie}, signal: controller.signal
  });
  assert.equal(live.status, 200);
  assert.match(String(live.headers.get('content-type')), /^text\/event-stream/);
  const reader = live.body.getReader();
  const firstChunk = await reader.read();
  assert.equal(firstChunk.done, false);
  const firstText = Buffer.from(firstChunk.value).toString('utf8');
  assert.match(firstText, /event: snapshot/);
  assert.match(firstText, /"scope":"own"/);

  const crossLogout = await requestRaw(service.origin, '/__remote_filter__/ui/logout', {
    method: 'POST', headers: {cookie, origin: 'https://evil.example', 'sec-fetch-site': 'cross-site',
      host: 'api.example.test'}
  });
  assert.equal(crossLogout.status, 403);
  assert.equal(crossLogout.headers['set-cookie'], undefined);
  const stillValid = await requestRaw(service.origin, '/__remote_filter__/ui/session', {
    method: 'GET', headers: {cookie}
  });
  assert.equal(stillValid.json.authenticated, true, 'cross-origin logout must not revoke the session');

  const logout = await requestRaw(service.origin, '/__remote_filter__/ui/logout', {
    method: 'POST', headers: {cookie, ...loginHeaders(service.origin)}
  });
  assert.equal(logout.status, 200);
  assert.equal(logout.json.ok, true);
  assert.equal(logout.text.includes(cookie.split('=')[1]), false);
  const logoutCookies = setCookieLines(logout.headers);
  const clearedSession = logoutCookies.find(line => line.startsWith('cpa_remote_dashboard='));
  assert.match(clearedSession, /Max-Age=0/);
  for (const attribute of ['HttpOnly', 'SameSite=Strict', 'Path=/__remote_filter__/']) {
    assert.equal(clearedSession.includes(attribute), true, 'cleared cookie should include ' + attribute);
  }
  assert.ok(logoutCookies.some(line => line.startsWith('cpa_remote_login=') && line.includes('Max-Age=0')));

  // The live stream is terminated by the server, not left to expire on its own.
  let streamEnded = false;
  for (let attempt = 0; attempt < 40; attempt++) {
    const result = await Promise.race([
      reader.read().catch(() => ({done: true})),
      delay(100).then(() => ({timeout: true}))
    ]);
    if (result.done === true) { streamEnded = true; break; }
  }
  assert.equal(streamEnded, true, 'logout must close the session SSE stream');
  controller.abort();
  await reader.cancel().catch(() => {});

  const afterLogoutSession = await requestRaw(service.origin, '/__remote_filter__/ui/session', {
    method: 'GET', headers: {cookie}
  });
  assert.equal(afterLogoutSession.status, 200);
  assert.deepEqual(afterLogoutSession.json, {authenticated: false});
  for (const suffix of ['snapshot', 'stream']) {
    const denied = await requestRaw(service.origin, '/__remote_filter__/ui/' + suffix, {
      method: 'GET', headers: {cookie}
    });
    assert.equal(denied.status, 401, suffix);
    assert.equal(denied.json.error.code, 'authentication_required');
  }
  const idempotent = await requestRaw(service.origin, '/__remote_filter__/ui/logout', {
    method: 'POST', headers: {cookie, ...loginHeaders(service.origin)}
  });
  assert.equal(idempotent.status, 200);
});

test('unknown API keys cannot allocate tenant recorders or evict a real user at capacity', {timeout: 30000}, async t => {
  const stub = await startObservatoryStub(t);
  const service = await startRemote(t, {
    upstream: stub.origin,
    env: {REMOTE_FILTER_SUB2API_ADMIN_KEY: stub.adminKey, REMOTE_FILTER_MAX_TENANT_RECORDERS: '1',
      REMOTE_FILTER_LOGIN_PER_MINUTE: '100', REMOTE_FILTER_GLOBAL_LOGIN_PER_MINUTE: '500'}
  });
  await waitForMapping(service);
  const aliceKey = stub.keysByUser[2][0].key;
  const login = await loginJson(service, 'alice', 'alice-pass-test-123');
  const cookie = cookiePair(login.headers);
  assert.ok(cookie);
  const send = authorization => requestRaw(service.origin, '/v1/responses', {
    headers: {authorization: 'Bearer ' + authorization, 'content-type': 'application/json'},
    body: {model: 'gpt-tenant-capacity', stream: true, input: [{role: 'user', content: 'capacity'}]}
  });
  assert.equal((await send(aliceKey)).status, 200);
  await waitFor(async () => {
    const snapshot = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot', {
      method: 'GET', headers: {cookie}
    });
    return snapshot.json?.snapshot?.totals?.requests === 1;
  });

  for (let index = 0; index < 20; index++) {
    const fake = await send('sk-fake-key-' + String(index).padStart(4, '0'));
    assert.equal(fake.status, 200);
  }
  await waitFor(async () => {
    const health = await requestRaw(service.origin, '/__remote_filter__/health', {method: 'GET'});
    return health.json?.recorder?.totals?.requests === 21;
  });
  const snapshot = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot', {
    method: 'GET', headers: {cookie}
  });
  assert.equal(snapshot.status, 200);
  assert.equal(snapshot.json.snapshot.totals.requests, 1, 'alice recorder must survive the fake-key flood');
  assert.equal(snapshot.json.snapshot.recent[0].caller.label, 'alice (alice@example.test)');
  assert.equal(snapshot.text.includes('sk-fake-key'), false);
  const health = await requestRaw(service.origin, '/__remote_filter__/health', {method: 'GET'});
  assert.equal(health.json.auth.tenantRecorders, 1);
  assert.equal(health.json.recorder.totals.requests, 21);
  assert.equal(health.text.includes('sk-fake-key'), false);
});

test('stateful previous_response_id/conversation/encrypted-compaction/store/background requests are preserved byte-for-byte', {timeout: 30000}, async t => {
  const stub = await startStub(t, async (request, response, record) => {
    response.writeHead(200, {'content-type': 'application/json'});
    response.end(JSON.stringify(completedJson()));
  });
  // Use the shipped policy (real compression enabled) so stateful requests are
  // exercised with the production configuration rather than a reduced test one.
  const service = await startRemote(t, {upstream: stub.origin});
  const bodies = [
    {model: 'gpt-test-stateful', previous_response_id: 'resp_prev_123', store: false,
      input: [{type: 'message', role: 'user', content: 'continue with previous id'}]},
    {model: 'gpt-test-stateful', conversation: 'conv_abc_123',
      input: [{role: 'user', content: 'continue conversation'}]},
    {model: 'gpt-test-stateful', store: true,
      input: [{role: 'user', content: 'store this response'}]},
    {model: 'gpt-test-stateful', background: true,
      input: [{role: 'user', content: 'continue in background'}]},
    {model: 'gpt-test-stateful', client_metadata: {thread_id: 'thread-encrypted'},
      input: [{type: 'compaction', encrypted_content: 'opaque-encrypted-state'}, {role: 'user', content: 'continue encrypted'}]}
  ];
  for (const body of bodies) {
    const response = await requestRaw(service.origin, '/v1/responses', {
      headers: {authorization: 'Bearer stateful-key', 'content-type': 'application/json'}, body
    });
    assert.equal(response.status, 200, JSON.stringify(response.json));
    assert.equal(response.json.status, 'completed');
    assert.equal(response.json.usage.total_tokens, 10);
  }
  assert.equal(stub.requests.length, bodies.length);
  for (let index = 0; index < bodies.length; index++) {
    assert.deepEqual(stub.requests[index].body, bodies[index], 'request body ' + index + ' must be unchanged');
  }
  // Stateful requests take the preserve-only lane instead of being rejected.
  await waitFor(() => service.logs.filter(entry => entry.event === 'state-preserved').length === bodies.length);
  assert.equal(service.logs.some(entry => entry.event === 'bypassed'), false);
  assert.equal(service.logs.some(entry => entry.event === 'filtered'), false);

  // An -agt model must not reintroduce the former local 400 for server state.
  const before = stub.requests.length;
  const filtered = await requestRaw(service.origin, '/v1/responses', {
    headers: {authorization: 'Bearer stateful-key', 'content-type': 'application/json'},
    body: {model: 'gpt-6.2-sol-agt', previous_response_id: 'resp_prev_123', input: 'hi'}
  });
  assert.equal(filtered.status, 200);
  assert.equal(stub.requests.length, before + 1, '-agt stateful request must reach upstream unchanged');
  assert.deepEqual(stub.requests.at(-1).body,
    {model: 'gpt-6.2-sol-agt', previous_response_id: 'resp_prev_123', input: 'hi'});
  assert.equal(filtered.text.includes('Start a new session'), false);
});

test('context guard emits synthetic usage at the threshold and hot-reloads the temporary policy', {timeout: 30000}, async t => {
  const stub = await startSseStub(t, {usage: {input_tokens: 5, output_tokens: 5, total_tokens: 10}});
  const policy = remotePolicy({
    turnLimit: 5, contextWindowTokens: 1000, autoCompactTokenLimit: 900,
    bufferAlwaysModels: [], bufferMinTurns: 60,
    compression: {enabled: false, strategies: {ccr: {enabled: false}}}
  });
  const service = await startRemote(t, {upstream: stub.origin, policy});
  const body = {model: 'gpt-test-guard', client_metadata: {thread_id: 'thread-guard-hot'},
    input: [{type: 'message', role: 'user', content: 'same guarded turn'}]};
  const send = () => requestRaw(service.origin, '/v1/responses', {
    headers: {authorization: 'Bearer guard-key', 'content-type': 'application/json'}, body
  });
  const first = await send();
  const second = await send();
  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
  assert.equal(completedUsage(first.text).total_tokens, 10);
  assert.equal(completedUsage(second.text).total_tokens, 10, 'below the configured turnLimit the usage stays untouched');

  // Hot reload: tighten turnLimit so the third request crosses the line.
  service.setPolicy(remotePolicy({
    turnLimit: 2, contextWindowTokens: 1000, autoCompactTokenLimit: 900,
    bufferAlwaysModels: [], bufferMinTurns: 60,
    compression: {enabled: false, strategies: {ccr: {enabled: false}}}
  }));
  const third = await send();
  assert.equal(third.status, 200);
  assert.equal(completedUsage(third.text).total_tokens, 901, 'synthetic usage must be raised to signalTokens');
  await waitFor(() => service.logs.some(entry => entry.event === 'context-guard-signal'));

  await waitFor(() => readJsonFile(path.join(service.stateDir, 'metrics.json'))?.totals?.requests === 3);
  const health = await requestRaw(service.origin, '/__remote_filter__/health', {method: 'GET'});
  assert.equal(health.json.guard.turnLimit, 2);
  assert.equal(health.json.policy.document.turnLimit, 2);
  assert.equal(health.json.policy.error, null);
  assert.equal(health.json.guard.signalTokens, 901);
  assert.equal(health.json.stats.contextGuardSignals, 1);
  assert.equal(health.json.sessions.contextGuardWindows, 1);
  assert.equal(health.json.sessions.sessionAffinityEntries, 1);
  const windows = readJsonFile(path.join(service.stateDir, 'context-guard-windows.json'));
  assert.equal(Object.keys(windows.windows).length, 1);
  assert.equal(Object.values(windows.windows)[0].requests, 3);
  const affinity = readJsonFile(path.join(service.stateDir, 'session-affinity.json'));
  assert.equal(Object.keys(affinity.sessions).length, 1);
  assert.match(Object.values(affinity.sessions)[0].sessionId, /^cpa-session-[0-9a-f]{40}$/);
  const metrics = readJsonFile(path.join(service.stateDir, 'metrics.json'));
  assert.equal(metrics.totals.requests, 3);
  assertNoSecrets(stateFiles(service.stateDir), ['guard-key', 'thread-guard-hot', 'same guarded turn'], 'guard state');
});

test('two tenants with identical thread/session/body keep isolated session and window state', {timeout: 30000}, async t => {
  const routeId = 'b'.repeat(40);
  const stub = await startSseStub(t, {usage: {input_tokens: 5, output_tokens: 5, total_tokens: 10},
    extraHeaders: {'x-cpa-route-id': routeId}});
  const policy = remotePolicy({
    turnLimit: 3, contextWindowTokens: 1000, autoCompactTokenLimit: 900,
    bufferAlwaysModels: [], bufferMinTurns: 60,
    compression: {enabled: false, strategies: {ccr: {enabled: false}}}
  });
  const service = await startRemote(t, {upstream: stub.origin, policy});
  const keyA = 'tenant-key-AAAA-secret';
  const keyB = 'tenant-key-BBBB-secret';
  const body = {model: 'gpt-test-tenant', client_metadata: {thread_id: 'shared-thread'},
    input: [{type: 'message', role: 'user', content: 'identical private body'}]};
  const send = authorization => requestRaw(service.origin, '/v1/responses', {
    headers: {authorization: 'Bearer ' + authorization, 'content-type': 'application/json'}, body
  });
  const a1 = await send(keyA), a2 = await send(keyA);
  const b1 = await send(keyB), b2 = await send(keyB);
  for (const [label, response] of [['A1', a1], ['A2', a2], ['B1', b1], ['B2', b2]]) {
    assert.equal(response.status, 200, label);
    assert.equal(completedUsage(response.text).total_tokens, 10, label + ' must stay below the per-tenant threshold');
  }
  // Tenant B's two requests must not inherit tenant A's reservation count (3 would signal).
  const a3 = await send(keyA);
  assert.equal(a3.status, 200);
  assert.equal(completedUsage(a3.text).total_tokens, 901, 'tenant A third request reaches its own turnLimit');

  // Each tenant gets a stable but different derived session identity for the same body/thread.
  assert.equal(stub.requests.length, 5);
  // Upstream order: A1, A2, B1, B2, A3.
  const sessionIds = stub.requests.map(record => record.headers.session_id);
  assert.ok(sessionIds.every(Boolean), 'derived session_id must be injected for all requests');
  assert.equal(new Set([sessionIds[0], sessionIds[1], sessionIds[4]]).size, 1, 'tenant A session must be stable');
  assert.equal(new Set([sessionIds[2], sessionIds[3]]).size, 1, 'tenant B session must be stable');
  assert.notEqual(sessionIds[0], sessionIds[2], 'different tenants must derive different session ids');
  assert.equal(stub.requests[0].headers.authorization, 'Bearer ' + keyA);
  assert.equal(stub.requests[3].headers.authorization, 'Bearer ' + keyB);

  const affinity = readJsonFile(path.join(service.stateDir, 'session-affinity.json'));
  const windows = readJsonFile(path.join(service.stateDir, 'context-guard-windows.json'));
  assert.equal(Object.keys(affinity.sessions).length, 2);
  assert.equal(Object.keys(windows.windows).length, 2);
  const windowEntries = Object.values(windows.windows);
  assert.deepEqual(windowEntries.map(entry => entry.requests).sort((left, right) => left - right), [2, 3]);
  const routeFingerprint = createHash('sha256').update(routeId).digest('hex').slice(0, 16);
  assert.ok(windowEntries.every(entry => entry.accountFingerprint === routeFingerprint),
    'x-cpa-route-id must be learned only as a hashed account fingerprint');

  const health = await requestRaw(service.origin, '/__remote_filter__/health', {method: 'GET'});
  assert.equal(health.json.sessions.sessionAffinityEntries, 2);
  assert.equal(health.json.sessions.contextGuardWindows, 2);
  assert.equal(health.json.sessions.maxSessionEntries, 8192);
  assert.equal(health.json.sessions.maxWindowEntries, 16384);
  assert.equal(health.json.stats.contextGuardSignals, 1);

  assertNoSecrets(stateFiles(service.stateDir), [keyA, keyB, 'shared-thread', 'identical private body', routeId], 'tenant state');
  assertNoSecrets({'health.json': health.text, 'metrics.json': (await requestRaw(service.origin, '/__remote_filter__/metrics', {method: 'GET'})).text},
    [keyA, keyB, 'shared-thread', 'identical private body', routeId], 'tenant health/metrics');
  assertNoSecrets({'stdout.log': service.rawStdout.join('\n')}, [keyA, keyB, 'shared-thread', 'identical private body', routeId], 'tenant logs');
  assert.equal(service.rawStdout.join('\n').includes('Bearer '), false, 'Authorization must never be logged');
  const loggedRequests = service.logs.filter(row => row.requestId != null);
  assert.ok(loggedRequests.length > 0);
  assert.match(loggedRequests[0].logInstance, /^[a-f0-9]{24}$/);
  assert.equal(new Set(loggedRequests.map(row => row.logInstance)).size, 1);
});

test('x-cpa-route-id limit evidence is learned into hashed accounts and no raw id is persisted', {timeout: 30000}, async t => {
  const routeId = 'c'.repeat(40);
  const stub = await startStub(t, async (request, response) => {
    response.writeHead(400, {'content-type': 'application/json', 'x-cpa-route-id': routeId});
    response.end(JSON.stringify({error: {code: 'session_turn_limit_exceeded', message: 'Session reached 100 model turns'}}));
  });
  const policy = remotePolicy({compression: {enabled: false, strategies: {ccr: {enabled: false}}}});
  const service = await startRemote(t, {upstream: stub.origin, policy});
  const response = await requestRaw(service.origin, '/v1/responses', {
    headers: {authorization: 'Bearer learn-key', 'content-type': 'application/json'},
    body: {model: 'gpt-test-learn', input: [{role: 'user', content: 'trigger a learned limit'}]}
  });
  assert.equal(response.status, 400);
  assert.equal(response.json.error.code, 'session_turn_limit_exceeded');
  assert.equal(stub.requests.length, 2,
    'a hard turn-limit rejection rotates the upstream session once before returning the deterministic failure');
  const sessionHeader = record => record.headers['session-id'] || record.headers.session_id || '';
  assert.match(sessionHeader(stub.requests[0]), /^cpa-session-/);
  assert.match(sessionHeader(stub.requests[1]), /^cpa-rotated-/);
  assert.deepEqual(stub.requests[1].body.input, stub.requests[0].body.input,
    'the rotation retry must keep the same visible client input');

  const fingerprint = createHash('sha256').update(routeId).digest('hex').slice(0, 16);
  const learned = readJsonFile(path.join(service.stateDir, 'context-guard-learned.json'));
  assert.ok(learned.accounts, 'learned accounts map must exist');
  assert.ok(learned.accounts[fingerprint], 'route id must be stored as its opaque fingerprint');
  const rule = learned.accounts[fingerprint]['gpt-test-learn'];
  assert.equal(rule.hardTurnLimit, 100);
  assert.equal(rule.turnLimit, 85);
  assert.equal(learned.accounts?.[routeId], undefined);
  assert.equal(fs.readFileSync(path.join(service.stateDir, 'context-guard-learned.json'), 'utf8').includes(routeId), false);

  const health = await requestRaw(service.origin, '/__remote_filter__/health', {method: 'GET'});
  assert.equal(health.json.sessions.learned.accounts, 1);
  assert.equal(health.json.sessions.learned.compactionFailures, 0);
  assert.equal(health.text.includes(routeId), false);
  assertNoSecrets(stateFiles(service.stateDir), [routeId, 'learn-key'], 'learned state');
  assertNoSecrets({'stdout.log': service.rawStdout.join('\n')}, [routeId, 'learn-key', 'trigger a learned limit'], 'learned logs');
});

test('remote resource limits answer JSON 413 and 429 and keep serving', {timeout: 30000}, async t => {
  const hold = deferred();
  t.after(() => hold.resolve());
  const stub = await startStub(t, async (request, response, record) => {
    if (record.headers['x-test-hold'] === '1') await hold.promise;
    response.writeHead(200, {'content-type': 'text/event-stream; charset=utf-8'});
    for (const frame of completedSse()) response.write(frame);
    response.end();
  });
  const service = await startRemote(t, {upstream: stub.origin,
    env: {REMOTE_FILTER_MAX_BODY_BYTES: '2048', REMOTE_FILTER_MAX_ACTIVE: '1'}});
  const oversized = {model: 'gpt-test-size', input: [{role: 'user', content: 'x'.repeat(4000)}]};
  assert.ok(Buffer.byteLength(JSON.stringify(oversized)) > 2048);
  const tooLarge = await requestRaw(service.origin, '/v1/responses', {
    headers: {authorization: 'Bearer size-key', 'content-type': 'application/json'}, body: oversized
  });
  assert.equal(tooLarge.status, 413);
  assert.equal(tooLarge.json.error.code, 'request_too_large');
  assert.equal(stub.requests.length, 0, 'oversized request must be rejected before upstream dispatch');

  const first = requestRaw(service.origin, '/v1/responses', {
    headers: {authorization: 'Bearer hold-key', 'content-type': 'application/json', 'x-test-hold': '1'},
    body: {model: 'gpt-test-hold', input: [{role: 'user', content: 'hold this turn'}]}
  });
  await waitFor(() => stub.requests.length === 1);
  const second = await requestRaw(service.origin, '/v1/responses', {
    headers: {authorization: 'Bearer hold-key', 'content-type': 'application/json'},
    body: {model: 'gpt-test-hold', input: [{role: 'user', content: 'second concurrent turn'}]}
  });
  assert.equal(second.status, 429);
  assert.equal(second.json.error.code, 'filter_concurrency_limit');
  assert.match(String(second.headers['content-type']), /application\/json/);
  hold.resolve();
  const firstResult = await first;
  assert.equal(firstResult.status, 200);
  assert.equal(completedUsage(firstResult.text).total_tokens, 10);

  // The service is still healthy and accepts a new request after the limits fired.
  const health = await requestRaw(service.origin, '/__remote_filter__/health', {method: 'GET'});
  assert.equal(health.status, 200);
  assert.equal(health.json.ok, true);
  assert.equal(health.json.stats.blockedRequests, 2);
  const third = await requestRaw(service.origin, '/v1/responses', {
    headers: {authorization: 'Bearer hold-key', 'content-type': 'application/json'},
    body: {model: 'gpt-test-hold', input: [{role: 'user', content: 'after limits'}]}
  });
  assert.equal(third.status, 200);
  assert.equal(completedUsage(third.text).total_tokens, 10);
});

test('CLI --self-check and --healthcheck succeed on valid configuration and fail non-zero otherwise', {timeout: 60000}, async t => {
  const stub = await startSseStub(t);
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-remote-cli-state-'));
  const policyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-remote-cli-policy-'));
  const policyPath = path.join(policyDir, 'remote-context-guard.json');
  fs.writeFileSync(policyPath, JSON.stringify(SHIPPED_POLICY, null, 2) + '\n');
  t.after(async () => { await removeTemp(stateDir); await removeTemp(policyDir); });
  const baseEnv = {REMOTE_FILTER_UPSTREAM: stub.origin, REMOTE_FILTER_STATE_DIR: stateDir, REMOTE_FILTER_POLICY_PATH: policyPath};

  const selfCheck = await runCli(['--self-check'], {...baseEnv, REMOTE_FILTER_PORT: '1'}, {timeoutMs: 30000});
  assert.equal(selfCheck.code, 0, selfCheck.stderr);
  const selfJson = JSON.parse(selfCheck.stdout.trim().split(/\r?\n/).pop());
  assert.equal(selfJson.event, 'self-check');
  assert.equal(selfJson.ok, true);
  assert.equal(selfJson.filterVersion, FILTER_VERSION);
  assert.equal(selfJson.upstream, stub.origin);
  assert.equal(selfJson.policyPath, policyPath);
  assert.equal(selfJson.guard.enabled, true);
  assert.equal(selfJson.guard.compression.strategies.ccr.enabled, false);
  assert.equal(selfJson.stores.maxSessionEntries, 8192);
  assert.equal(selfJson.stores.maxWindowEntries, 16384);
  assert.equal(selfJson.compressionLoaded, true);
  assert.equal(selfJson.build.manifestFound, true);
  assert.equal(selfCheck.stdout.includes('Bearer'), false);

  // Missing upstream, public plaintext HTTP upstream, missing policy and disabled policy all fail.
  // These exercise the exact functions behind the CLI without paying for repeated Node startups
  // and snapshot verification on a busy CI runner; the CLI entry itself is covered above/below.
  await assert.rejects(remote.runSelfCheck({REMOTE_FILTER_STATE_DIR: stateDir, REMOTE_FILTER_POLICY_PATH: policyPath}),
    /REMOTE_FILTER_UPSTREAM/);
  await assert.rejects(remote.runSelfCheck({...baseEnv, REMOTE_FILTER_UPSTREAM: 'http://example.com'}),
    /https|private|Docker/i);
  await assert.rejects(remote.runSelfCheck({...baseEnv, REMOTE_FILTER_POLICY_PATH: path.join(policyDir, 'missing.json')}),
    /policy/i);
  const disabledPath = path.join(policyDir, 'disabled.json');
  fs.writeFileSync(disabledPath, JSON.stringify({...SHIPPED_POLICY, enabled: false}));
  await assert.rejects(remote.runSelfCheck({...baseEnv, REMOTE_FILTER_POLICY_PATH: disabledPath}),
    /enabled|policy/i);
  await assert.rejects(remote.main(['--unknown']), /Usage: node remote-filter\.cjs/);

  // --healthcheck against a real service on a temporary port.
  const service = await startRemote(t, {upstream: stub.origin, policy: SHIPPED_POLICY});
  const healthy = await runCli(['--healthcheck'], {REMOTE_FILTER_PORT: String(service.port)}, {timeoutMs: 30000});
  assert.equal(healthy.code, 0, healthy.stderr);
  const healthJson = JSON.parse(healthy.stdout.trim().split(/\r?\n/).pop());
  assert.equal(healthJson.event, 'healthcheck');
  assert.equal(healthJson.ok, true);
  assert.equal(healthJson.filterVersion, FILTER_VERSION);
  assert.equal(healthJson.upstream, stub.origin);

  // A closed loopback port must make --healthcheck fail.
  const closed = http.createServer();
  const closedOrigin = await listenTestServer(closed);
  const closedPort = new URL(closedOrigin).port;
  await new Promise(resolve => closed.close(resolve));
  const unhealthy = await runCli(['--healthcheck'], {REMOTE_FILTER_PORT: closedPort, REMOTE_FILTER_HEALTHCHECK_TIMEOUT_MS: '1500'});
  assert.notEqual(unhealthy.code, 0);
  assert.match(unhealthy.stderr, /healthcheck|ECONNREFUSED|timed out/i);
});

test('graceful shutdown stops accepting requests and flushes atomic state/metrics', {timeout: 30000}, async t => {
  const stub = await startSseStub(t);
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-remote-shutdown-state-'));
  const policyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-remote-shutdown-policy-'));
  const policyPath = path.join(policyDir, 'remote-context-guard.json');
  fs.writeFileSync(policyPath, JSON.stringify(SHIPPED_POLICY, null, 2) + '\n');
  t.after(async () => { await removeTemp(stateDir); await removeTemp(policyDir); });
  const handle = await remote.startRemoteFilter({
    REMOTE_FILTER_PORT: '0', REMOTE_FILTER_HOST: '127.0.0.1', REMOTE_FILTER_UPSTREAM: stub.origin,
    REMOTE_FILTER_STATE_DIR: stateDir, REMOTE_FILTER_POLICY_PATH: policyPath,
    REMOTE_FILTER_METRICS_FLUSH_MS: '60000'
  }, {output: {write() { return true; }}});
  let stopped = false;
  t.after(async () => { if (!stopped) { await handle.shutdown('test-cleanup'); stopped = true; } });
  const origin = 'http://127.0.0.1:' + handle.port;
  const body = {model: 'gpt-test-shutdown', client_metadata: {thread_id: 'shutdown-thread'},
    input: [{role: 'user', content: 'finish before shutdown'}]};
  const response = await requestRaw(origin, '/v1/responses', {
    headers: {authorization: 'Bearer shutdown-secret-key', 'content-type': 'application/json'}, body
  });
  assert.equal(response.status, 200);
  assert.equal(completedUsage(response.text).total_tokens, 10);
  // request-finished schedules a debounced metrics flush; wait for it before shutting down.
  await waitFor(() => readJsonFile(path.join(stateDir, 'metrics.json'))?.totals?.requests === 1);
  await handle.shutdown('test');
  stopped = true;
  assert.equal(handle.server.listening, false);
  const files = stateFiles(stateDir);
  for (const name of ['session-affinity.json', 'context-guard-windows.json', 'context-guard-learned.json', 'metrics.json']) {
    assert.equal(Object.hasOwn(files, name), true, 'missing state file ' + name);
    assert.doesNotThrow(() => JSON.parse(files[name]), name + ' must be valid JSON');
  }
  assert.deepEqual(JSON.parse(files['context-guard-learned.json']).models, {});
  const metrics = JSON.parse(files['metrics.json']);
  assert.equal(metrics.totals.requests, 1);
  assert.equal(metrics.totals.success, 1);
  assertNoSecrets(files, ['shutdown-secret-key', 'shutdown-thread', 'finish before shutdown'], 'shutdown state');
  await assert.rejects(requestRaw(origin, '/__remote_filter__/health', {method: 'GET', timeoutMs: 1500}));
});

test('proxy loop guard is host-aware when a Docker service shares the local numeric port', () => {
  const localPort = 8080;
  assert.equal(isProxyLoopTarget(new URL('http://sub2api:8080'), localPort), false);
  assert.equal(isProxyLoopTarget(new URL('http://sub2api:18080'), localPort), false);
  assert.equal(isProxyLoopTarget(new URL('http://127.0.0.1:8080'), localPort), true);
  assert.equal(isProxyLoopTarget(new URL('http://localhost:8080'), localPort), true);
  assert.equal(isProxyLoopTarget(new URL('http://[::1]:8080'), localPort), true);
  assert.equal(isProxyLoopTarget(new URL('http://127.0.0.1:8081'), localPort), false);
  assert.equal(isProxyLoopTarget(new URL('https://127.0.0.1:443'), 443), true);
});


test('a transient metrics rename failure recovers without another client request', {timeout:15000}, async t=>{
  const stub=await startSseStub(t);
  const stateDir=fs.mkdtempSync(path.join(os.tmpdir(),'cpa-flush-test-'));
  const rows=[];
  const app=await remote.startRemoteFilter(cleanEnv({REMOTE_FILTER_PORT:'0',REMOTE_FILTER_HOST:'127.0.0.1',
    REMOTE_FILTER_METRICS_FLUSH_MS:'60000',REMOTE_FILTER_UPSTREAM:stub.origin,REMOTE_FILTER_STATE_DIR:stateDir}),
    {output:{write:line=>rows.push(JSON.parse(line))}});
  const rename=fs.renameSync;
  let busy=2;
  try {
    fs.renameSync=function(source,target) {
      if (target===app.files.metrics && busy>0) {
        busy--;
        throw Object.assign(new Error('temporary file contention'),{code:'EBUSY'});
      }
      return rename.call(fs,source,target);
    };
    const response=await requestRaw('http://127.0.0.1:'+app.port,'/v1/responses',{
      headers:{authorization:'Bearer test-key','content-type':'application/json'},body:{model:'fixture',input:'test'}});
    assert.equal(response.status,200);
    await waitFor(()=>rows.some(row=>row.event==='metrics-flush-error'));
    await waitFor(()=>readJsonFile(app.files.metrics)?.totals.requests===1);
    assert.equal(busy,0);assert.equal(stub.requests.length,1);
    assert.equal(rows.filter(x=>x.event==='metrics-flush-error').length,2);
  } finally {
    fs.renameSync=rename;
    await app.shutdown('test');await removeTemp(stateDir);
  }
});

test('a remote hot reload cannot activate a local-only CCR store and recovers after restoring the policy',async t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'remote-ccr-'));
  t.after(()=>removeTemp(root));
  const policyPath=path.join(root,'policy.json'), learnedPath=path.join(root,'learned.json');
  const create=()=>remote.createRemotePolicyLoader({policyPath,learnedPath});
  const write=spec=>fs.writeFileSync(policyPath,JSON.stringify({...SHIPPED_POLICY,compression:{enabled:true,...spec}}));
  const safe={strategies:{ccr:{enabled:false},ultra:true},ccr:true};
  write(safe);
  const policy=create(), initial=policy.loadBase();
  assert.ok(initial.compression.strategies.ultra);
  for(const ccr of [true,{}, {enabled:true},{enabled:0},{requireRetrieveTool:false}]) {
    for(const spec of [{strategies:{ccr}},{ccr}]) {
      write(spec);
      assert.throws(()=>create().loadBase(),/CCR/);
      assert.equal(policy.loadBase(),initial);
      assert.equal(policy.describe().error,'remote-ccr');
      assert.equal(policy().compression.strategies.ccr.enabled,false);
      write(safe);
      assert.equal(policy.loadBase(),initial);
      assert.equal(policy.describe().error,null);
    }
  }
  for (const spec of [{strategies:{ccr:false}},{ccr:{enabled:false}},{strategies:{ultra:true}},{}]) {
    write(spec); assert.equal(policy.loadBase().compression.enabled,true);
  }
});
