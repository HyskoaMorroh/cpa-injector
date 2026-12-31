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
const {isProxyLoopTarget} = require('./proxy.cjs');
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

async function startRemote(t, {upstream, policy = null, env = {}} = {}) {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-remote-state-'));
  const policyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-remote-policy-'));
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
  const custom = remote.resolveConfig({
    REMOTE_FILTER_UPSTREAM: 'http://sub2api:8080', REMOTE_FILTER_PORT: '9000', REMOTE_FILTER_HOST: '127.0.0.1',
    REMOTE_FILTER_STATE_DIR: path.join(os.tmpdir(), 'cpa-remote-config'),
    REMOTE_FILTER_MAX_BODY_BYTES: '123456', REMOTE_FILTER_MAX_ACTIVE: '7',
    REMOTE_FILTER_DEADLINE_MS: '5000', REMOTE_FILTER_HEARTBEAT_MS: '1000',
    REMOTE_FILTER_MAX_SESSION_ENTRIES: '20', REMOTE_FILTER_MAX_WINDOW_ENTRIES: '30',
    REMOTE_FILTER_AGENTROUTER_MODELS: 'model-agt, model-two',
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
  assert.deepEqual([...custom.agentrouterModels], ['model-agt', 'model-two']);
  assert.equal(custom.dashboardToken, 'dashboard-token-0123456789abcdef');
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
  assert.ok(service.logs.some(entry => entry.event === 'compression-skipped' || entry.event === 'compression-applied'));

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
  assert.equal(health.json.filterVersion, 48);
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
    ['GET', '/__remote_filter__/ui'], ['GET', '/__remote_filter__/ui/stream'], ['GET', '/__remote_filter__/ui/snapshot'],
    ['GET', '/__remote_filter__/ui/login'], ['POST', '/__remote_filter__/ui/login'], ['POST', '/__remote_filter__/ui/logout'],
    ['GET', '/__remote_filter__/ui/session'], ['GET', '/__remote_filter__/ui/token']
  ];
  for (const [method, route] of notFound) {
    const denied = await requestRaw(service.origin, route, {method, headers: {'x-filter-token': 'guess', authorization: 'Bearer browser-secret-key'}});
    assert.equal(denied.status, 404, method + ' ' + route + ' should be 404');
    assert.equal(denied.json.error.code, 'not_found');
  }
  const methodDenied = await requestRaw(service.origin, '/v1/responses', {method: 'DELETE'});
  assert.equal(methodDenied.status, 405);
  assert.equal(methodDenied.json.error.code, 'method_not_allowed');
  const healthMethodDenied = await requestRaw(service.origin, '/__remote_filter__/health', {method: 'POST'});
  assert.equal(healthMethodDenied.status, 405);
  assert.equal(healthMethodDenied.json.error.code, 'method_not_allowed');
  // A browser/unknown path never reaches the upstream or creates a request record.
  assert.equal(stub.requests.filter(record => record.url !== '/v1/responses' && !record.url.startsWith('/v1/responses?') && !record.url.startsWith('/v1/responses/compact?')).length, 0);
});

test('remote observatory uses an HttpOnly login session, protects live data and reports real learned evidence', {timeout: 30000}, async t => {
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
  assert.match(ui.text, /new EventSource\(ADMIN \+ '\/ui\/stream'\)/);
  assert.match(ui.text, /remoteLogin/);
  assert.match(ui.text, /\/ui\/login/);
  assert.match(ui.text, /\/ui\/logout/);
  assert.match(ui.text, /\/ui\/session/);
  assert.match(ui.text, /id="loginMessage"/);
  assert.match(ui.text, /id="remoteLogout"/);
  for (const forbidden of ['/__codex_filter__', '/ui/token', '?token=', 'localStorage', '127.0.0.1',
    'renderLocalTurns', 'updateTurnWindowPanel', 'node filter.cjs', '本页数据仅限本机访问', '本机访问令牌',
    '今日事件总览（本机日期）', '__remote_filter__/turn-window', 'id="turnWindowCard"', 'turnWindowStatus']) {
    assert.equal(ui.text.includes(forbidden), false, 'remote dashboard must not contain ' + forbidden);
  }
  assert.match(ui.text, /远程过滤器观测台。请输入访问令牌/);
  assert.match(ui.text, /证据来自 Sub2API 响应头与持久学习文件/);
  assert.match(ui.text, /远程学习 · 响应头与持久证据 → 渠道能力与限额/);
  assert.match(ui.text, /本机 Codex 与 CC Switch 日志不在远程采集范围内/);
  assert.equal(ui.text.includes('硬上下文'), true, 'remote channels must render context-cap evidence');
  assert.equal(ui.text.includes('未记录硬限额'), true, 'remote channels must not claim an uncollected error count');
  assert.equal(ui.text.includes(token), false);
  const csp = String(ui.headers['content-security-policy'] || '');
  assert.match(csp, /connect-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.equal(ui.headers['x-frame-options'], 'DENY');
  assert.equal(ui.headers['referrer-policy'], 'no-referrer');

  const loginGet = await requestRaw(service.origin, '/__remote_filter__/ui/login', {method: 'GET'});
  assert.equal(loginGet.status, 405);
  assert.equal(loginGet.headers.allow, 'POST');
  const loginWrong = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: {'content-type': 'application/json'}, body: {token: 'wrong-token-0123456789'}
  });
  assert.equal(loginWrong.status, 401);
  assert.equal(loginWrong.json.error.code, 'invalid_dashboard_token');
  assert.equal(loginWrong.headers['set-cookie'], undefined);
  const loginForm = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: {'content-type': 'text/plain'}, body: {token}
  });
  assert.equal(loginForm.status, 415);
  assert.equal(loginForm.json.error.code, 'unsupported_media_type');
  const oversizedLogin = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: {'content-type': 'application/json'}, body: {token, padding: 'x'.repeat(4500)}
  });
  assert.equal(oversizedLogin.status, 413);
  assert.equal(oversizedLogin.json.error.code, 'body_too_large');
  const crossLogin = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: {'content-type': 'application/json', origin: 'https://evil.example',
      'sec-fetch-site': 'cross-site', host: 'api.example.test'}, body: {token}
  });
  assert.equal(crossLogin.status, 403);
  assert.equal(crossLogin.json.error.code, 'cross_origin_dashboard_request');
  assert.equal(crossLogin.headers['set-cookie'], undefined);
  const login = await requestRaw(service.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: {'content-type': 'application/json', 'x-forwarded-proto': 'https',
      origin: service.origin, 'sec-fetch-site': 'same-origin'}, body: {token}
  });
  assert.equal(login.status, 200);
  assert.equal(login.json.ok, true);
  assert.equal(login.text.includes(token), false);
  const setCookieHeader = login.headers['set-cookie'];
  const setCookie = Array.isArray(setCookieHeader) ? setCookieHeader[0] : setCookieHeader;
  assert.match(String(setCookie), /^cpa_remote_dashboard=/);
  for (const attribute of ['HttpOnly', 'SameSite=Strict', 'Path=/__remote_filter__/', 'Max-Age=43200', 'Secure']) {
    assert.equal(String(setCookie).includes(attribute), true, 'login cookie should include ' + attribute);
  }
  const cookie = String(setCookie).split(';')[0];

  const session = await requestRaw(service.origin, '/__remote_filter__/ui/session', {method: 'GET', headers: {cookie}});
  assert.equal(session.status, 200);
  assert.deepEqual(session.json, {authenticated: true});
  assert.equal(session.text.includes(token), false);
  const sessionBearer = await requestRaw(service.origin, '/__remote_filter__/ui/session', {
    method: 'GET', headers: {authorization: 'Bearer ' + token}
  });
  assert.equal(sessionBearer.status, 200);
  const sessionNone = await requestRaw(service.origin, '/__remote_filter__/ui/session', {method: 'GET'});
  assert.equal(sessionNone.status, 401);
  assert.match(sessionNone.json.error.code, /dashboard_token/);
  const queryEncoded = encodeURIComponent(token);
  const sessionQuery = await requestRaw(service.origin, '/__remote_filter__/ui/session?token=' + queryEncoded, {method: 'GET'});
  assert.equal(sessionQuery.status, 401, 'query-string tokens must not authenticate');
  const snapshotQuery = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot?token=' + queryEncoded, {method: 'GET'});
  assert.equal(snapshotQuery.status, 401, 'query-string tokens must not authenticate');
  for (const suffix of ['snapshot', 'stream']) {
    const denied = await requestRaw(service.origin, '/__remote_filter__/ui/' + suffix, {method: 'GET'});
    assert.equal(denied.status, 401, suffix);
    assert.match(denied.json.error.code, /dashboard_token/);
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
  assert.equal(snapshot.json.state.filterVersion, 48);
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

  const cookieSnapshot = await requestRaw(service.origin, '/__remote_filter__/ui/snapshot', {
    method: 'GET', headers: {cookie}
  });
  assert.equal(cookieSnapshot.status, 200);
  assert.equal(cookieSnapshot.json.state.filterVersion, 48);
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
    headers: {cookie}, signal: controller.signal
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
  assert.equal(payloads[0].state.filterVersion, 48);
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
  const stub = await startSseStub(t);
  const production = await startRemote(t, {upstream: stub.origin,
    env: {REMOTE_FILTER_DASHBOARD_TOKEN: token, NODE_ENV: 'production'}});
  const httpLogin = await requestRaw(production.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: {'content-type': 'application/json', origin: production.origin, 'sec-fetch-site': 'same-origin'},
    body: {token}
  });
  assert.equal(httpLogin.status, 400);
  assert.equal(httpLogin.json.error.code, 'https_required');
  assert.equal(httpLogin.headers['set-cookie'], undefined);
  const httpsLogin = await requestRaw(production.origin, '/__remote_filter__/ui/login', {
    method: 'POST', headers: {'content-type': 'application/json', 'x-forwarded-proto': 'https',
      origin: production.origin, 'sec-fetch-site': 'same-origin'},
    body: {token}
  });
  assert.equal(httpsLogin.status, 200);
  assert.match(String(httpsLogin.headers['set-cookie']), /; Secure/);

  const service = await startRemote(t, {upstream: stub.origin,
    env: {REMOTE_FILTER_DASHBOARD_TOKEN: token}});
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

test('remote dashboard browser auth never stores tokens and returns to login instead of looping', async () => {
  const html = remote.remoteDashboardHtml();
  const start = html.indexOf('<script>');
  const end = html.lastIndexOf('</script>');
  assert.ok(start > 0 && end > start);
  const script = html.slice(start + '<script>'.length, end);

  function runBrowser({hash = '', fetchImpl}) {
    const elements = new Map();
    const element = id => {
      if (!elements.has(id)) {
        elements.set(id, {id, style: {}, value: '', disabled: false, hidden: false, textContent: '',
          className: '', innerHTML: '', dataset: {}, addEventListener() {}, focus() {}, scrollIntoView() {}});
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
    const location = {hash, pathname: '/__remote_filter__/ui', search: '', protocol: 'https:', origin: 'https://remote.example'};
    const historyCalls = [];
    const sandbox = {
      document: {getElementById: element, createElement() { return {style: {}, appendChild() {}}; }},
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
    return {elements, eventSources, timeouts, historyCalls, get storageAccess() { return storageAccess; }};
  }

  function makeFetch({loginStatuses = [200], sessionStatuses = [401]} = {}) {
    const calls = [];
    let loginIndex = 0;
    let sessionIndex = 0;
    const fetchImpl = async (url, options = {}) => {
      calls.push({url, options});
      let status;
      if (String(url).endsWith('/ui/login')) status = loginStatuses[Math.min(loginIndex++, loginStatuses.length - 1)];
      else if (String(url).endsWith('/ui/session')) status = sessionStatuses[Math.min(sessionIndex++, sessionStatuses.length - 1)];
      else if (String(url).endsWith('/ui/logout')) status = 200;
      else throw new Error('unexpected dashboard fetch: ' + url);
      return {ok: status >= 200 && status < 300, status};
    };
    return {fetchImpl, calls};
  }

  // A stale fragment token is rejected, never persisted, and never opens SSE.
  const stale = makeFetch({loginStatuses: [401]});
  let run = runBrowser({hash: '#stale-token', fetchImpl: stale.fetchImpl});
  await delay(20);
  assert.equal(run.storageAccess, 0);
  assert.equal(run.eventSources.length, 0);
  assert.equal(run.timeouts.length, 0, 'rejected credentials must not schedule an auth retry loop');
  assert.equal(run.elements.get('login').style.display, 'block');
  assert.equal(run.elements.get('app').style.display, 'none');
  assert.match(run.elements.get('loginMessage').textContent, /访问令牌无效/);
  assert.equal(stale.calls.length, 1);
  assert.match(stale.calls[0].url, /\/ui\/login$/);
  assert.match(stale.calls[0].options.body, /stale-token/);

  // The operator can correct the token on the login screen; success opens SSE
  // without putting the token in the URL, browser storage, or cookies set by JS.
  const wrongThenRight = makeFetch({loginStatuses: [401, 200]});
  run = runBrowser({hash: '#stale-token', fetchImpl: wrongThenRight.fetchImpl});
  await delay(20);
  run.elements.get('token').value = 'good-token-0123456789';
  run.elements.get('go').onclick();
  await delay(20);
  assert.equal(run.storageAccess, 0);
  assert.equal(run.elements.get('login').style.display, 'none');
  assert.equal(run.elements.get('app').style.display, 'block');
  assert.equal(run.eventSources.length, 1);
  assert.equal(run.eventSources[0].url, '/__remote_filter__/ui/stream');
  assert.equal(run.eventSources[0].url.includes('token'), false);
  assert.equal(wrongThenRight.calls.length, 2);
  assert.equal(run.timeouts.length, 0);

  // A valid session whose SSE connection later receives 401 must return to the
  // login screen instead of retrying forever with a dead cookie.
  const expired = makeFetch({sessionStatuses: [200, 401]});
  run = runBrowser({fetchImpl: expired.fetchImpl});
  await delay(20);
  assert.equal(run.eventSources.length, 1);
  assert.equal(run.elements.get('login').style.display, 'none');
  assert.equal(typeof run.eventSources[0].errorHandler, 'function');
  run.eventSources[0].errorHandler();
  await delay(20);
  assert.equal(run.storageAccess, 0);
  assert.equal(run.elements.get('login').style.display, 'block');
  assert.match(run.elements.get('loginMessage').textContent, /会话已失效/);
  assert.equal(run.eventSources.length, 1, 'expired sessions must not create another EventSource');
  assert.equal(run.timeouts.length, 0, 'expired sessions must not schedule retries');
});

test('stateful previous_response_id/conversation/encrypted-compaction requests bypass history filtering and reach upstream unchanged', {timeout: 30000}, async t => {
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
  // Stateful requests were not rejected by filterResponsesRequest and stayed on the bypass path.
  assert.ok(service.logs.some(entry => entry.event === 'bypassed'));
  assert.equal(service.logs.some(entry => entry.event === 'filtered'), false);

  // -agt models remain AgentRouter-filtered by the existing core logic.
  const before = stub.requests.length;
  const filtered = await requestRaw(service.origin, '/v1/responses', {
    headers: {authorization: 'Bearer stateful-key', 'content-type': 'application/json'},
    body: {model: 'gpt-6.2-sol-agt', previous_response_id: 'resp_prev_123', input: 'hi'}
  });
  assert.equal(filtered.status, 400);
  assert.equal(filtered.json.error.code, 'response_reference_not_portable');
  assert.equal(stub.requests.length, before, '-agt stateful rejection must happen locally before dispatch');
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
  assert.ok(service.logs.some(entry => entry.event === 'context-guard-signal'));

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
  assert.equal(stub.requests.length, 1, 'deterministic limit rejections are not replayed');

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
  assert.equal(selfJson.filterVersion, 48);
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
  assert.equal(healthJson.filterVersion, 48);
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
