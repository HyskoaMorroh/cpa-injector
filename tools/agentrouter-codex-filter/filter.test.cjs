'use strict';

const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const net = require('node:net');
const zlib = require('node:zlib');
const {once} = require('node:events');
const {spawn} = require('node:child_process');
const {DatabaseSync} = require('node:sqlite');
const {makeProxy, filterResponsesRequest, statePreserveReason, localOrigin, ADMIN, FILTER_VERSION} = require('./proxy.cjs');
const {ConfigRouter, providerBase} = require('./config.cjs');
const {start, stop, status, parseArgs, formatLog, pruneLog, createLogWriter, streamWaitBudgetOverride} = require('./filter.cjs');

const {listenTestServer: listen} = require('./test-loopback.cjs');

test('local Fetch fixtures use a private dynamic port and recover from a competing listener', async t => {
  const busy = http.createServer(), server = http.createServer((req, res) => res.end('ready'));
  t.after(() => { busy.close(); server.close(); });
  await listen(busy);
  let calls = 0;
  const origin = await listen(server, () => ++calls === 1 ? busy.address().port : require('node:crypto').randomInt(49152, 65536));
  assert.ok(calls >= 2);
  assert.ok(server.address().port >= 49152);
  assert.equal(await (await fetch(origin)).text(), 'ready');
});
async function close(server) {
  if (!server.listening) return;
  server.closeAllConnections?.();
  await new Promise(resolve => server.close(resolve));
}
function call(origin, route, {body, headers = {}, method = 'POST'} = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request(origin + route, {method, headers}, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('error', reject);
      res.on('end', () => resolve({status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString()}));
    });
    request.setTimeout(5000, () => request.destroy(new Error('test request timeout')));
    request.on('error', reject);
    request.end(body);
  });
}
function fixture(t) {
  const root = path.join(__dirname, '.runtime');
  fs.mkdirSync(root, {recursive: true});
  const directory = fs.mkdtempSync(path.join(root, 'test-'));
  t.after(() => {
    // Only remove the temporary directory this test created under the workspace.
    assert.equal(path.dirname(fs.realpathSync(directory)), fs.realpathSync(root));
    assert.match(path.basename(directory), /^test-/);
    fs.rmSync(directory, {recursive: true, force: true});
  });
  return directory;
}
const sample = {
  model: 'mock-model', store: false, stream: true, reasoning: {effort: 'xhigh', summary: 'auto'},
  include: ['reasoning.encrypted_content', 'message.output_text.logprobs'],
  input: [
    {role: 'user', content: [{type: 'input_text', text: '你好'}, {type: 'input_image', image_url: 'data:image/png;base64,AAAA'}]},
    {type: 'reasoning', id: 'rs_old', encrypted_content: 'foreign-account-ciphertext', summary: []},
    {type: 'function_call', id: 'fc_1', call_id: 'call_1', name: 'lookup', arguments: '{"x":1}'},
    {type: 'function_call_output', id: 'fco_1', call_id: 'call_1', output: 'result'},
    {type: 'custom_tool_call', id: 'ctc_1', call_id: 'call_2', name: 'exec', input: 'a'},
    {type: 'custom_tool_call_output', id: 'ctco_1', call_id: 'call_2', output: 'ok'},
    {type: 'message', id: 'msg_old', role: 'assistant', phase: 'final_answer',
      content: [{type: 'output_text', text: 'done', annotations: [{type: 'file_citation', file_id: 'file_keep', index: 0, filename: 'evidence.txt'}]}]}
  ]
};

test('removes historical reasoning while preserving tools, images, effort, and original input', () => {
  const snapshot = JSON.stringify(sample);
  const result = filterResponsesRequest(sample);
  assert.equal(result.removed, 1);
  assert.equal(result.removedItemIds, 5);
  assert.equal(result.body.store, false);
  assert.deepEqual(result.body.include, ['message.output_text.logprobs']);
  assert.deepEqual(result.body.input, [
    sample.input[0],
    {type: 'function_call', call_id: 'call_1', name: 'lookup', arguments: '{"x":1}'},
    {type: 'function_call_output', call_id: 'call_1', output: 'result'},
    {type: 'custom_tool_call', call_id: 'call_2', name: 'exec', input: 'a'},
    {type: 'custom_tool_call_output', call_id: 'call_2', output: 'ok'},
    {type: 'message', role: 'assistant', phase: 'final_answer', content: sample.input[6].content}
  ]);
  assert.deepEqual(result.body.reasoning, sample.reasoning);
  assert.equal(JSON.stringify(sample), snapshot);
  assert.deepEqual(filterResponsesRequest({input: 'hello'}).body, {input: 'hello', store: false});
});

test('strips only optional history item IDs, keeping call IDs and resource references', () => {
  const input = [
    {id: 'msg_shorthand', role: 'user', content: [{type: 'input_file', file_id: 'file_keep'}]},
    {type: 'function_call', id: 'fc_outer', call_id: 'call_keep', name: 'lookup', arguments: '{"id":"business_1"}'},
    {type: 'function_call_output', id: 'fco_outer', call_id: 'call_keep', output: [{type: 'input_text', text: '{"id":"business_2"}'}]},
    {type: 'file_search_call', id: 'fs_required', status: 'completed', queries: ['test'], results: []},
    {type: 'message', role: 'assistant', content: [{type: 'output_text', text: 'ok'}]}
  ];
  const result = filterResponsesRequest({input});
  assert.equal(result.removedItemIds, 3);
  assert.equal(result.body.input[0].id, undefined);
  assert.equal(result.body.input[0].content[0].file_id, 'file_keep');
  assert.equal(result.body.input[1].call_id, result.body.input[2].call_id);
  assert.equal(result.body.input[1].arguments, input[1].arguments);
  assert.deepEqual(result.body.input[2].output, input[2].output);
  assert.deepEqual(result.body.input.slice(3), input.slice(3));
  assert.equal(input[0].id, 'msg_shorthand');
  assert.equal(filterResponsesRequest(result.body).removedItemIds, 0);
});

test('upstream accepts replayed history with no resource-bound item IDs and intact tool pairs', async t => {
  let received;
  const upstream = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    received = JSON.parse(Buffer.concat(chunks));
    const foreign = received.input.some(item => item.id !== undefined || item.type === 'reasoning');
    const tools = received.input.filter(item => item.call_id);
    const paired = tools.length === 4 && tools[0].call_id === tools[1].call_id && tools[2].call_id === tools[3].call_id;
    res.writeHead(foreign || !paired ? 400 : 200, {'content-type': 'application/json'});
    res.end(JSON.stringify(foreign ? {error: 'The requested item was created under a different resource.'} : {paired}));
  });
  const upstreamOrigin = await listen(upstream);
  const proxy = makeProxy({getUpstream: () => upstreamOrigin, historyMode: 'strip'});
  const origin = await listen(proxy);
  t.after(async () => { await close(proxy); await close(upstream); });
  const body = JSON.stringify(sample);
  assert.equal((await call(upstreamOrigin, '/responses', {body})).status, 400);
  const result = await call(origin, '/responses', {body});
  assert.equal(result.status, 200);
  assert.equal(JSON.parse(result.body).paired, true);
  assert.equal(received.input.at(-1).content[0].annotations[0].file_id, 'file_keep');
});
test('preserves server-state and encrypted references byte-for-byte without new-session guidance', () => {
  for (const body of [
    {previous_response_id: 'resp_old'}, {conversation: {id: 'conv_old'}},
    {store: true, input: 'continue'}, {background: true, input: 'continue'},
    {input: [{type: 'compaction', encrypted_content: 'x'}]}, {input: [{type: 'item_reference', id: 'old'}]},
    {input: [{type: 'new_opaque_type', encrypted_content: 'x'}]}, {context_management: [{type: 'compaction'}]}
  ]) {
    const snapshot = JSON.stringify(body);
    const reason = statePreserveReason(body);
    assert.ok(reason, 'must classify server-state request');
    const result = filterResponsesRequest(body);
    assert.equal(result.preserved, true);
    assert.equal(result.preserveReason, reason);
    assert.equal(result.changed, false);
    assert.equal(result.body, body);
    assert.equal(JSON.stringify(body), snapshot);
  }
  assert.equal(statePreserveReason({store: false, input: [{type: 'reasoning', encrypted_content: 'x'}]}), null);
  assert.equal(statePreserveReason({store: false, input: [{role: 'user', content: [
    {type: 'input_text', text: 'keep'}, {type: 'encrypted_content', encrypted_content: 'nested'}]}]}), null);
  const stored = {store: true, include: ['reasoning.encrypted_content'], input: [
    {type: 'message', role: 'user', content: 'keep'},
    {type: 'reasoning', id: 'rs', encrypted_content: 'hidden'}]};
  assert.equal(filterResponsesRequest(stored).body, stored);
  const degraded = filterResponsesRequest(stored, 'strip', {allowStoreDegradation: true});
  assert.equal(degraded.changed, true);
  assert.equal(degraded.removed, 1);
  assert.equal(degraded.body.store, false);
  assert.equal(degraded.body.input.length, 1);
  assert.doesNotMatch(fs.readFileSync(path.join(__dirname, 'proxy.cjs'), 'utf8'),
    /Start a new session|Use a text summary and start a new session/i);
  for (const body of [null, [], {include: 'x'}, {input: {type: 'message'}}]) {
    assert.throws(() => filterResponsesRequest(body));
  }
  assert.throws(() => localOrigin('https://example.com'));
  assert.throws(() => localOrigin('http://127.0.0.1:15721/v1'));
});

test('state-bound bytes reach a filtered model route without guard, compression or history rewriting', async t => {
  let received = '';
  const events = [];
  const upstream = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    received = Buffer.concat(chunks).toString('utf8');
    res.writeHead(200, {'content-type': 'application/json'});
    res.end('{"ok":true}');
  });
  const upstreamOrigin = await listen(upstream);
  const proxy = makeProxy({
    getUpstream: () => upstreamOrigin,
    log: (event, data) => events.push({event, ...data}),
    getAgentrouterModels: () => new Set(['stateful-model']),
    getContextGuardConfig: () => ({
      enabled: true, agents: ['codex'], protocols: ['responses'], models: [],
      turnLimit: 1, inputItemLimit: 1, contextWindowTokens: 1000, autoCompactTokenLimit: 900,
      bufferAlwaysModels: ['stateful-model'], bufferMinTurns: 0,
      compression: {enabled: true, strategies: {ccr: {enabled: false}}}
    })
  });
  const origin = await listen(proxy);
  t.after(async () => { await close(proxy); await close(upstream); });
  const raw = '{"model":"stateful-model","store":true, "stream":false, "input":[{"role":"user","content":"keep me"}]}';
  const result = await call(origin, '/responses', {body: raw,
    headers: {'content-type': 'application/json', session_id: 'stateful-bytes'}});
  assert.equal(result.status, 200);
  assert.equal(received, raw, 'the upstream must receive the exact original bytes');
  const health = JSON.parse((await call(origin, ADMIN + '/health', {method: 'GET'})).body);
  assert.equal(health.stats.statePreservedRequests, 1);
  assert.equal(health.stats.filteredRequests, 0);
  assert.equal(health.stats.contextGuardBufferDecisions, 0);
  assert.ok(events.some(event => event.event === 'state-preserved' && event.reason === 'store'));
  assert.equal(events.some(event => event.event === 'filtered' || event.event === 'context-guard-buffer-mode'), false);
});

test('health keeps policy evidence private and exposes only a source category', async t => {
  const source = 'error screenshot account=private-account-42 host=private-host.invalid';
  const contextGuard = {enabled: true, modelPolicies: {
    'offline-model': {turnLimit: 89, inputItemLimit: null, source}
  }};
  const proxy = makeProxy({getUpstream: () => 'http://127.0.0.1:1',
    getState: () => ({contextGuard})});
  const origin = await listen(proxy);
  t.after(() => close(proxy));
  const response = await call(origin, ADMIN + '/health', {method: 'GET'});
  assert.equal(response.status, 200);
  const health = JSON.parse(response.body);
  assert.equal(health.filterVersion, FILTER_VERSION);
  assert.equal(health.contextGuard.modelPolicies['offline-model'].source, 'seeded-error-evidence');
  assert.doesNotMatch(response.body, /private-account-42|private-host\.invalid/);
  assert.equal(contextGuard.modelPolicies['offline-model'].source, source);
});
test('observer learning state is exposed on health and through the authenticated local route', async t => {
  const observer = {status: 'ready', generatedAt: '2026-12-29T03:19:40.000Z',
    channels: {'provider-b.example.com': {textOnly: {models: ['gpt-6.3-astra']}}},
    localConfig: {observedHostsNotInLocal: ['provider-b.example.com']}};
  const proxy = makeProxy({getUpstream: () => 'http://127.0.0.1:1', token: 'observer-token-123',
    getObserverState: () => observer});
  const origin = await listen(proxy);
  t.after(() => close(proxy));
  const health = JSON.parse((await call(origin, ADMIN + '/health', {method: 'GET'})).body);
  assert.deepEqual(health.observer, observer);
  assert.equal((await call(origin, ADMIN + '/observer', {method: 'GET'})).status, 403);
  const allowed = await call(origin, ADMIN + '/observer', {method: 'GET',
    headers: {'x-filter-token': 'observer-token-123'}});
  assert.equal(allowed.status, 200);
  assert.deepEqual(JSON.parse(allowed.body), observer);
});
test('HTTP filtering handles all compressed forms and preserves authorization, path and errors', {timeout: 15000}, async t => {
  const captured = [];
  const upstream = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    captured.push({path: req.url, headers: req.headers, body: Buffer.concat(chunks)});
    res.writeHead(req.url.includes('quota') ? 429 : 200, {'content-type': 'application/json', 'x-test': 'unchanged'});
    res.end('{"from":"upstream"}');
  });
  const upstreamOrigin = await listen(upstream);
  const proxy = makeProxy({getUpstream: () => upstreamOrigin, historyMode: 'strip'});
  const origin = await listen(proxy);
  t.after(async () => { await close(proxy); await close(upstream); });
  const raw = Buffer.from(JSON.stringify(sample));
  for (const [encoding, body] of [
    ['identity', raw], ['gzip', zlib.gzipSync(raw)], ['deflate', zlib.deflateSync(raw)],
    ['br', zlib.brotliCompressSync(raw)], ['zstd', zlib.zstdCompressSync(raw)]
  ]) {
    const result = await call(origin, '/v1/responses?mode=quota', {body, headers: {
      'content-encoding': encoding, 'content-length': String(body.length), authorization: 'Bearer mock-secret',
      'x-session-id': 'session-1', connection: 'x-hop', 'x-hop': 'remove'
    }});
    assert.equal(result.status, 429);
    assert.equal(result.headers['x-test'], 'unchanged');
    const received = captured.at(-1);
    assert.equal(received.path, '/v1/responses?mode=quota');
    assert.equal(received.headers.authorization, 'Bearer mock-secret');
    assert.equal(received.headers['x-session-id'], 'session-1');
    assert.equal(received.headers['x-hop'], undefined);
    assert.equal(received.headers['content-encoding'], undefined);
    assert.equal(Number(received.headers['content-length']), received.body.length);
    assert.deepEqual(JSON.parse(received.body), filterResponsesRequest(sample).body);
  }
  await call(origin, '/responses/', {body: raw});
  await call(origin, '/api/codex/v1/responses', {body: raw});
  assert.deepEqual(JSON.parse(captured.at(-1).body), filterResponsesRequest(sample).body);
  const health = JSON.parse((await call(origin, ADMIN + '/health', {method: 'GET'})).body);
  assert.equal(health.stats.filteredRequests, 7);
  assert.equal(health.stats.removedReasoningItems, 7);
  assert.equal(health.filterVersion, FILTER_VERSION);
  assert.equal(health.stats.removedItemIds, 35);
  assert.equal(health.stats.upstreamHttpErrors, 5);
  assert.equal(health.stats.lastUpstreamStatus, 200);
  assert.ok(Number.isFinite(Date.parse(health.stats.lastFilteredAt)));
  const previousCount = captured.length;
  for (const [route, body, expected] of [
    ['/v1/responses', '{', 400],
    ['/v1/responses/compact', '{}', 200],
    ['/responses', '{"previous_response_id":"x"}', 200],
    ['/v1/responses', '{"input":[{"type":"compaction"}]}', 200]
  ]) assert.equal((await call(origin, route, {body})).status, expected);
  assert.equal((await call(origin, '/responses', {body: raw, headers: {origin: 'http://example.com'}})).status, 403);
  assert.equal(captured.length, previousCount + 3);
  assert.equal((await call(origin, ADMIN + '/stop', {body: '{}'})).status, 403);
  await call(origin, '/models', {method: 'GET'});
  assert.equal(captured.at(-1).path, '/models');
});
test('SSE content streams to the client before upstream completion; cancel closes upstream', {timeout: 10000}, async t => {
  const activeIdleWatchdogs = new Set();
  const realSetTimeout = global.setTimeout;
  const realClearTimeout = global.clearTimeout;
  global.setTimeout = function setTimeoutTracking(callback, delay, ...args) {
    const tracked = Number(delay) === 180000;
    let timer;
    const wrapped = function (...callbackArgs) {
      if (tracked) activeIdleWatchdogs.delete(timer);
      return callback.apply(this, callbackArgs);
    };
    timer = realSetTimeout(wrapped, delay, ...args);
    if (tracked) activeIdleWatchdogs.add(timer);
    return timer;
  };
  global.clearTimeout = function clearTimeoutTracking(timer) {
    activeIdleWatchdogs.delete(timer);
    return realClearTimeout(timer);
  };
  let finish;
  const gate = new Promise(resolve => { finish = resolve; });
  let disconnected;
  const canceled = new Promise(resolve => { disconnected = resolve; });
  const upstream = http.createServer(async (req, res) => {
    req.resume();
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.write('event: response.output_text.delta\ndata: {"delta":"first"}\n\n');
    if (req.url.includes('cancel')) res.on('close', disconnected);
    else { await gate; res.end('event: response.completed\ndata: {"done":true}\n\n'); }
  });
  const upstreamOrigin = await listen(upstream);
  const proxy = makeProxy({getUpstream: () => upstreamOrigin, heartbeatMs: 10});
  const origin = await listen(proxy);
  t.after(async () => {
    try { finish(); await close(proxy); await close(upstream); }
    finally { global.setTimeout = realSetTimeout; global.clearTimeout = realClearTimeout; }
  });
  await new Promise((resolve, reject) => {
    const req = http.request(origin + '/responses', {method: 'POST'}, res => {
      let received = '', streamed = false;
      res.on('data', chunk => {
        received += chunk;
        if (!streamed && received.includes('"first"')) {
          streamed = true;
          try { assert.doesNotMatch(received, /response\.completed/); }
          catch (error) { reject(error); }
          // Content arrived before upstream completion: release the gate so the
          // upstream can finish and the completion event can be observed.
          finish();
        }
      });
      res.on('end', () => {
        try { assert.match(received, /"first"/); assert.match(received, /response\.completed/); resolve(); }
        catch (error) { reject(error); }
      });
      res.on('error', reject);
    });
    req.on('error', reject);
    req.end(JSON.stringify(sample));
  });
  await new Promise((resolve, reject) => {
    const req = http.request(origin + '/responses?cancel=1', {method: 'POST'}, res => {
      res.once('data', () => { res.destroy(); resolve(); });
    });
    req.on('error', reject);
    req.end(JSON.stringify(sample));
  });
  await canceled;
  assert.equal(activeIdleWatchdogs.size, 0, 'closed client streams must clear the idle watchdog');
});
test('size limit, upstream offline, proxy loops and WebSocket fail explicitly', {timeout: 10000}, async t => {
  const unused = http.createServer();
  const unavailableOrigin = await listen(unused);
  await close(unused);
  const proxy = makeProxy({getUpstream: () => unavailableOrigin, limit: 32, retryDelay: () => 10});
  const origin = await listen(proxy);
  t.after(() => close(proxy));
  assert.equal((await call(origin, '/responses', {body: 'x'.repeat(100)})).status, 413);
  assert.equal((await call(origin, '/responses', {body: '{}'})).status, 502);
  const expanded = zlib.gzipSync(Buffer.from('x'.repeat(1000)));
  assert.equal((await call(origin, '/responses', {body: expanded, headers: {'content-encoding': 'gzip'}})).status, 413);
  const loop = makeProxy({getUpstream: () => loopOrigin});
  const loopOrigin = await listen(loop);
  t.after(() => close(loop));
  assert.equal((await call(loopOrigin, '/responses', {body: '{}'})).status, 503);
  const handshake = await new Promise((resolve, reject) => {
    const socket = net.connect(proxy.address().port, '127.0.0.1');
    let data = '';
    socket.on('connect', () => socket.write('GET /responses HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'));
    socket.on('data', chunk => { data += chunk; });
    socket.on('end', () => resolve(data));
    socket.on('error', reject);
  });
  assert.match(handshake, /^HTTP\/1.1 426 Upgrade Required\r\n/);
});

test('spooled request file is removed when compressed-body decoding fails', {timeout: 10000}, async t => {
  let upstreamRequests = 0;
  const upstream = http.createServer((req, res) => { upstreamRequests++; res.end('{}'); });
  const upstreamOrigin = await listen(upstream);
  const proxyEvents = [];
  const filterServer = makeProxy({getUpstream: () => upstreamOrigin, spoolThreshold: 1,
    log: (event, details) => proxyEvents.push({event, details})});
  const filterOrigin = await listen(filterServer);
  t.after(async () => { await close(filterServer); await close(upstream); });

  const prefix = 'codex-filter-' + process.pid + '-';
  const before = new Set(fs.readdirSync(os.tmpdir()).filter(name => name.startsWith(prefix)));
  const body = Buffer.concat([Buffer.from('invalid-gzip-body:'), Buffer.alloc(4096, 0x61)]);
  let result;
  try { result = await call(filterOrigin, '/v1/responses', {
    body,
    headers: {'content-type': 'application/json', 'content-encoding': 'gzip', 'content-length': String(body.length)},
  }); } catch (error) {
    assert.fail(error.message + '; proxy events=' + JSON.stringify(proxyEvents));
  }
  assert.equal(result.status, 400);
  assert.match(result.body, /invalid_compressed_request/);
  assert.equal(upstreamRequests, 0);
  const after = new Set(fs.readdirSync(os.tmpdir()).filter(name => name.startsWith(prefix)));
  assert.deepEqual([...after].filter(name => !before.has(name)), []);
});
test('configuration attach/restore preserves BOM, CRLF, comments and unrelated providers', t => {
  const directory = fixture(t);
  const configPath = path.join(directory, 'config.toml');
  const backupPath = path.join(directory, 'routes.json');
  const original = '\uFEFFmodel_provider = "custom"\r\nmodel = "example"\r\n'
    + '[model_providers.other]\r\nbase_url = \'http://127.0.0.1:15721/v1\' # keep\r\n'
    + '[model_providers."custom"]\r\nbase_url = \'http://127.0.0.1:15721/v1\' # keep\r\nwire_api = "responses"\r\n';
  fs.writeFileSync(configPath, original);
  const options = {configPath, backupPath, filterOrigin: 'http://127.0.0.1:18181', getUpstream: () => 'http://127.0.0.1:15721'};
  const router = new ConfigRouter(options);
  router.sync();
  const attached = fs.readFileSync(configPath, 'utf8');
  assert.equal(providerBase(attached).url, 'http://127.0.0.1:18181/v1');
  assert.equal(providerBase(attached, 'other').url, 'http://127.0.0.1:15721/v1');
  assert.equal(router.state, 'filtering');
  router.sync();
  assert.equal(fs.readFileSync(configPath, 'utf8'), attached);
  new ConfigRouter(options).restore(); // Recovers even after the original process is lost.
  assert.equal(fs.readFileSync(configPath, 'utf8'), original);
  router.sync();
  fs.appendFileSync(configPath, '# user edit\r\n');
  router.restore();
  assert.equal(fs.readFileSync(configPath, 'utf8'), original + '# user edit\r\n');
  router.sync();
  fs.writeFileSync(configPath, original.replaceAll('http://127.0.0.1:15721/v1', 'https://provider.example/v1'));
  const direct = fs.readFileSync(configPath, 'utf8');
  router.sync();
  assert.equal(router.state, 'waiting-for-ccswitch');
  router.restore();
  assert.equal(fs.readFileSync(configPath, 'utf8'), direct);
});
test('route continuity timestamp survives a keep-config restart and resets on a fresh attach', t => {
  const directory = fixture(t);
  const configPath = path.join(directory, 'config.toml');
  const backupPath = path.join(directory, 'routes.json');
  const original = 'model_provider = "custom"\n[model_providers.custom]\nbase_url = "http://127.0.0.1:15721/v1"\n';
  fs.writeFileSync(configPath, original);
  const options = {configPath, backupPath, filterOrigin: 'http://127.0.0.1:18181',
    getUpstream: () => 'http://127.0.0.1:15721'};
  new ConfigRouter(options).sync();
  const firstBackup = JSON.parse(fs.readFileSync(backupPath, 'utf8'));
  assert.ok(firstBackup.attachedAt && Number.isFinite(Date.parse(firstBackup.attachedAt)));
  // Simulate an upgrade that keeps the filtered URL attached while the process restarts.
  const oldTimestamp = '2020-01-01T00:00:00.000Z';
  firstBackup.attachedAt = oldTimestamp;
  fs.writeFileSync(backupPath, JSON.stringify(firstBackup));
  const restarted = new ConfigRouter(options);
  restarted.sync();
  assert.equal(restarted.state, 'filtering');
  assert.equal(restarted.attachedAt, oldTimestamp);
  // Only an explicit restore ends the continuity interval.
  restarted.restore();
  assert.equal(fs.readFileSync(configPath, 'utf8'), original);
  assert.equal(restarted.attachedAt, null);
  const fresh = new ConfigRouter(options);
  fresh.sync();
  assert.ok(fresh.attachedAt && Date.parse(fresh.attachedAt) > Date.parse(oldTimestamp));
  assert.equal(JSON.parse(fs.readFileSync(backupPath, 'utf8')).attachedAt, fresh.attachedAt);
});
test('explicit provider attaches and restores even when another provider or no provider is active', t => {
  const directory = fixture(t);
  for (const active of ['model_provider = "other"\r\n', '']) {
    const configPath = path.join(directory, active ? 'other.toml' : 'unset.toml');
    const options = {configPath, backupPath: configPath + '.json', provider: 'pinned',
      filterOrigin: 'http://127.0.0.1:18181', getUpstream: () => 'http://localhost:15721'};
    const original = '\uFEFF' + active + '[model_providers.other]\r\nbase_url = "https://other.invalid/v1"\r\n'
      + "[model_providers.pinned]\r\n  base_url = 'http://localhost:15721/custom/v1'  # pinned\r\n";
    fs.writeFileSync(configPath, original);
    new ConfigRouter(options).sync();
    const attached = fs.readFileSync(configPath, 'utf8');
    assert.equal(attached, original.replace("'http://localhost:15721/custom/v1'", '"http://127.0.0.1:18181/custom/v1"'));
    const route = JSON.parse(fs.readFileSync(options.backupPath, 'utf8')).routes[0][1];
    assert.equal(route.filteredLine, providerBase(attached, 'pinned').line);
    new ConfigRouter(options).restore();
    assert.equal(fs.readFileSync(configPath, 'utf8'), original);
    // Older backups saved the active provider's line when a different one was pinned.
    route.filteredLine = providerBase(attached, 'other').line;
    const backup = JSON.parse(fs.readFileSync(options.backupPath, 'utf8'));
    backup.routes = [['pinned', route]];
    fs.writeFileSync(options.backupPath, JSON.stringify(backup));
    fs.writeFileSync(configPath, attached);
    new ConfigRouter(options).restore();
    assert.equal(fs.readFileSync(configPath, 'utf8'), original);
    fs.writeFileSync(configPath, attached.replace('# pinned', '# edited'));
    new ConfigRouter(options).restore();
    assert.equal(providerBase(fs.readFileSync(configPath, 'utf8'), 'pinned').url, route.originalUrl);
    assert.match(fs.readFileSync(configPath, 'utf8'), /# edited/);
  }
});
test('missing backup restores a valid upstream and the parsed TOML value without changing its comment', t => {
  const directory = fixture(t), configPath = path.join(directory, 'config.toml');
  const options = {configPath, backupPath: path.join(directory, 'routes.json'),
    filterOrigin: 'http://127.0.0.1:18181', allowPublicUpstream: true};
  const attached = '\uFEFFmodel_provider = "pinned"\r\n[model_providers.pinned]\r\n'
    + '  base_url = "http://127.0.0.1:18181/\\u0063ustom/v1"  # http://127.0.0.1:18181/custom/v1\r\n';
  fs.writeFileSync(configPath, attached);
  for (const upstream of ['', 'https://example.invalid/wrong-path', options.filterOrigin]) {
    const router = new ConfigRouter({...options, getUpstream: () => upstream});
    assert.throws(() => router.sync());
    assert.equal(fs.readFileSync(configPath, 'utf8'), attached);
    assert.equal(fs.existsSync(options.backupPath), false);
  }
  const recovery = {...options, getUpstream: () => 'https://example.invalid'};
  new ConfigRouter(recovery).sync();
  new ConfigRouter(recovery).restore();
  assert.equal(fs.readFileSync(configPath, 'utf8'),
    attached.replace('"http://127.0.0.1:18181/\\u0063ustom/v1"', '"https://example.invalid/custom/v1"'));
});
test('CC Switch rewrites are reattached; unsupported config is not overwritten and missing backup recovers the live route', t => {
  const directory = fixture(t), configPath = path.join(directory, 'config.toml');
  const options = {configPath, backupPath: path.join(directory, 'routes.json'),
    filterOrigin: 'http://127.0.0.1:18181', getUpstream: () => 'http://127.0.0.1:15721'};
  const router = new ConfigRouter(options);
  const original = 'model_provider = "custom"\n[model_providers.custom]\nbase_url = "http://127.0.0.1:15721/v1"\n';
  fs.writeFileSync(configPath, original);
  router.sync();
  fs.writeFileSync(configPath, original + '# new provider choice\n');
  router.sync();
  assert.equal(providerBase(fs.readFileSync(configPath, 'utf8')).url, 'http://127.0.0.1:18181/v1');
  router.restore();
  assert.equal(fs.readFileSync(configPath, 'utf8'), original + '# new provider choice\n');
  fs.writeFileSync(configPath, original.replace('15721', '18181'));
  const recovered = new ConfigRouter({...options, backupPath: path.join(directory, 'missing.json')});
  recovered.sync();
  assert.equal(recovered.state, 'filtering');
  assert.equal(providerBase(fs.readFileSync(configPath, 'utf8')).url, 'http://127.0.0.1:18181/v1');
  const duplicate = original + 'base_url = "http://127.0.0.1:15721/v1"\n';
  fs.writeFileSync(configPath, duplicate);
  assert.throws(() => router.sync(), /Duplicate/);
  assert.equal(fs.readFileSync(configPath, 'utf8'), duplicate);
});
test('offline recovery preserves unknown listeners, foreign route backups and manual config edits', async t => {
  const directory = fixture(t);
  const server = http.createServer((req, res) => res.end('{}'));
  const filterOrigin = await listen(server);
  t.after(() => { if (server.listening) server.close(); });
  const configPath = path.join(directory, 'config.toml');
  const options = parseArgs(['stop', '--port', String(server.address().port), '--config', configPath,
    '--runtime', directory, '--if-idle']);
  const backupPath = path.join(directory, 'routes.json');
  const source = 'model_provider = "custom"\n[model_providers.custom]\nbase_url = "http://127.0.0.1:7777/v1" # keep\n';
  fs.writeFileSync(configPath, source);
  new ConfigRouter({configPath, backupPath, filterOrigin, getUpstream:()=> 'http://127.0.0.1:7777'}).sync();
  const filtered = fs.readFileSync(configPath, 'utf8');
  const originalBackup = fs.readFileSync(backupPath, 'utf8');
  assert.notEqual(filtered, source);
  await assert.rejects(stop(options), /listener|occupied/i);
  assert.equal(fs.readFileSync(configPath, 'utf8'), filtered);
  await close(server);
  const other = path.join(directory, 'another.toml');
  fs.writeFileSync(other, filtered);
  fs.writeFileSync(backupPath, JSON.stringify({...JSON.parse(originalBackup), configPath:other}));
  await assert.rejects(stop(options), /another config|mismatch/i);
  assert.equal(fs.readFileSync(other, 'utf8'), filtered);
  fs.writeFileSync(backupPath, originalBackup);
  const manual = source.replace('7777', '8888');
  fs.writeFileSync(configPath, manual);
  await stop(options);
  assert.equal(fs.readFileSync(configPath, 'utf8'), manual);
  assert.equal(fs.readFileSync(backupPath, 'utf8'), originalBackup);
});

test('background start/status/idempotent start/stop and offline recovery', {timeout: 25000}, async t => {
  const directory = fixture(t);
  const upstream = http.createServer((req, res) => { req.resume(); res.end('{}'); });
  const upstreamOrigin = await listen(upstream);
  const reservation = http.createServer();
  const filterOrigin = await listen(reservation);
  const port = reservation.address().port;
  await close(reservation);
  const configPath = path.join(directory, 'config.toml');
  const ccSwitchDbPath = path.join(directory, 'cc-switch.db');
  const ccSwitchDb = new DatabaseSync(ccSwitchDbPath);
  ccSwitchDb.exec('CREATE TABLE proxy_config (app_type TEXT, listen_address TEXT, listen_port INTEGER)');
  ccSwitchDb.prepare('INSERT INTO proxy_config (app_type, listen_address, listen_port) VALUES (?, ?, ?)')
    .run('codex', '127.0.0.1', 0);
  ccSwitchDb.close();
  const original = 'model_provider = "custom"\n[model_providers.custom]\nbase_url = "' + upstreamOrigin + '/v1"\nwire_api = "responses"\n';
  fs.writeFileSync(configPath, original);
  const options = parseArgs(['start', '--port', String(port), '--upstream', upstreamOrigin, '--config', configPath,
    '--runtime', path.join(directory, 'runtime'), '--cc-db', ccSwitchDbPath]);
  t.after(async () => { await stop(options); await close(upstream); });
  const first = await start(options);
  assert.equal(first.running, true);
  assert.equal(first.state, 'filtering');
  assert.equal(first.ccSwitchReachable, false);
  assert.equal(first.upstreamReachable, true);
  assert.equal(providerBase(fs.readFileSync(configPath, 'utf8')).url, filterOrigin + '/v1');
  assert.equal((await start(options)).pid, first.pid);
  await call(filterOrigin, '/responses', {body: JSON.stringify(sample)});
  // Lazy mode keeps codex's reasoning history; nothing needs stripping here.
  const afterRequest = await status(options);
  assert.equal(afterRequest.stats.reasoningKept, 1);
  assert.equal(afterRequest.stats.removedReasoningItems, 0);
  const attachedAt = afterRequest.configAttachedAt;
  assert.ok(attachedAt && Number.isFinite(Date.parse(attachedAt)));
  const idleStopped = await stop({...options, ifIdle: true});
  assert.deepEqual(idleStopped, {running: false, state: 'stopped', restored: false});
  const idleLog = fs.readFileSync(path.join(options.runtime, 'filter.log'), 'utf8')
    .split('\n').map(line => { try { return JSON.parse(line); } catch { return null; } }).filter(Boolean);
  const firstId = idleLog.find(row => row.event === 'request-finished').logInstance;
  assert.match(firstId, /^[a-f0-9]{24}$/);
  assert.ok(idleLog.filter(row => row.requestId != null).every(row => row.logInstance === firstId));
  assert.ok(idleLog.some(row => row.event === 'stopped'));
  assert.ok(idleLog.some(row => row.event === 'config-preserved'));
  assert.ok(idleLog.some(row => row.event === 'stopping' && row.keepConfig === true));
  assert.equal(providerBase(fs.readFileSync(configPath, 'utf8')).url, filterOrigin + '/v1');
  assert.equal((await status(options)).running, false);
  // A managed restart reuses the kept route and must not reset continuity.
  const restarted = await start(options);
  assert.equal(restarted.running, true);
  assert.equal(restarted.configAttachedAt, attachedAt);
  assert.equal(providerBase(fs.readFileSync(configPath, 'utf8')).url, filterOrigin + '/v1');
  const restoredStop = await stop({...options, ifIdle: true, restoreConfig: true});
  assert.deepEqual(restoredStop, {running: false, state: 'stopped', restored: true});
  const restarts = fs.readFileSync(path.join(options.runtime, 'filter.log'), 'utf8').trim().split('\n')
    .map(line => JSON.parse(line)).filter(row => row.event === 'stopped');
  assert.match(restarts.at(-1).logInstance, /^[a-f0-9]{24}$/);
  assert.notEqual(restarts.at(-1).logInstance, firstId);
  assert.equal(fs.readFileSync(configPath, 'utf8'), original);
  assert.equal((await status(options)).running, false);
  // Emulate an abrupt exit after config rewrite, with no server or live state file.
  fs.writeFileSync(configPath, original.replace(upstreamOrigin, filterOrigin));
  assert.equal((await stop(options)).restored, true);
  assert.equal(fs.readFileSync(configPath, 'utf8'), original);
});

test('filter shutdown drains active SSE beyond the warning threshold without closing it', {timeout: 30000}, async t => {
  const directory = fixture(t);
  let releaseUpstream = () => {};
  let upstreamStarted;
  const upstreamReady = new Promise(resolve => { upstreamStarted = resolve; });
  const upstream = http.createServer((req, res) => {
    req.resume();
    req.once('end', () => {
      res.writeHead(200, {'content-type': 'text/event-stream'});
      res.write('event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"still active"}\n\n');
      releaseUpstream = () => {
        res.end('event: response.completed\ndata: {"type":"response.completed","response":{"status":"completed","output":[]}}\n\n');
      };
      upstreamStarted();
    });
  });
  const upstreamOrigin = await listen(upstream);
  const reservation = http.createServer();
  const filterOrigin = await listen(reservation);
  const port = new URL(filterOrigin).port;
  await close(reservation);
  const configPath = path.join(directory, 'config.toml');
  const original = 'model_provider = "custom"\n[model_providers.custom]\nbase_url = "' + upstreamOrigin + '/v1"\nwire_api = "responses"\n';
  fs.writeFileSync(configPath, original);
  const options = parseArgs(['start', '--port', port, '--upstream', upstreamOrigin, '--config', configPath, '--runtime', path.join(directory, 'runtime')]);
  t.after(async () => { releaseUpstream(); await stop(options).catch(() => {}); await close(upstream); });
  await start(options);
  const response = await fetch(filterOrigin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'shutdown-drain-thread'},
    body: JSON.stringify({model: 'mock-model', stream: true, input: [{type: 'message', role: 'user', content: 'keep this stream open'}]})});
  assert.equal(response.status, 200);
  const reader = response.body.getReader();
  const first = await reader.read();
  assert.match(Buffer.from(first.value).toString('utf8'), /still active/);
  await upstreamReady;
  assert.equal(parseArgs(['stop','--if-idle']).ifIdle,true);
  assert.equal(parseArgs(['stop','--if-idle']).keepConfig,true);
  assert.equal(parseArgs(['stop']).keepConfig,false);
  assert.equal(parseArgs(['stop','--keep-config']).keepConfig,true);
  assert.equal(parseArgs(['stop','--if-idle','--restore-config']).keepConfig,false);
  assert.equal(parseArgs(['stop','--if-idle','--restore-config']).restoreConfig,true);
  assert.throws(() => parseArgs(['start','--keep-config']), /only valid for stop/);
  assert.throws(() => parseArgs(['stop','--keep-config','--restore-config']), /not both/);
  await assert.rejects(stop({...options,ifIdle:true}), /active requests/i);
  const busy = await status(options);
  assert.equal(busy.running,true);
  assert.equal(busy.stats.activeRequests,1);
  assert.equal(busy.state,'filtering');
  const rec = JSON.parse(fs.readFileSync(path.join(options.runtime,'service.json'),'utf8'));
  const deferred = await fetch(filterOrigin+ADMIN+'/stop?ifIdle=1',{method:'POST',headers:{'x-filter-token':rec.token}});
  assert.equal(deferred.status,409);
  await deferred.text();
  assert.equal((await status(options)).stats.activeRequests,1);

  const stopping = stop(options);
  await new Promise(resolve => setTimeout(resolve, 10200));
  const pendingRead = reader.read();
  const closedEarly = await Promise.race([pendingRead.then(result => result.done),
    new Promise(resolve => setTimeout(() => resolve(false), 250))]);
  assert.equal(closedEarly, false, 'the active SSE connection must remain open after the old 10s hard-close threshold');
  const logPath = path.join(options.runtime, 'filter.log');
  const logText = fs.readFileSync(logPath, 'utf8');
  assert.match(logText, /"event":"shutdown-draining"/);
  assert.doesNotMatch(logText, /shutdown-force-close/);
  const drainRow = logText.split('\n').map(line => { try { return JSON.parse(line); } catch { return null; } })
    .find(row => row?.event === 'shutdown-draining');
  assert.match(formatLog(drainRow), /DRAINING elapsed=10s/);
  assert.match(formatLog(drainRow), /将强制关闭残留连接/);

  releaseUpstream();
  let streamed = Buffer.from((await pendingRead).value || []).toString('utf8');
  let done = false;
  while (!done) {
    const next = await reader.read();
    done = next.done;
    if (next.value) streamed += Buffer.from(next.value).toString('utf8');
  }
  assert.match(streamed, /response\.completed/);
  assert.deepEqual(await stopping, {running: false, state: 'stopped', restored: true});
  assert.equal(fs.readFileSync(configPath, 'utf8'), original);
});

test('filter shutdown ends dashboard SSE without consuming the request drain timeout', {timeout: 10000}, async t => {
  const directory = fixture(t);
  const upstream = http.createServer((req, res) => {
    req.resume();
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end('event: response.completed\ndata: {"type":"response.completed","response":{"status":"completed","output":[]}}\n\n');
  });
  const upstreamOrigin = await listen(upstream);
  const reservation = http.createServer();
  const filterOrigin = await listen(reservation);
  const port = new URL(filterOrigin).port;
  await close(reservation);
  const configPath = path.join(directory, 'config.toml');
  const runtime = path.join(directory, 'runtime');
  fs.writeFileSync(configPath, 'model_provider = "custom"\n[model_providers.custom]\nbase_url = "' + upstreamOrigin + '/v1"\nwire_api = "responses"\n');
  const options = parseArgs(['start', '--port', port, '--upstream', upstreamOrigin, '--config', configPath,
    '--runtime', runtime, '--drain-timeout-ms', '300']);
  let streamRequest;
  t.after(async () => {
    streamRequest?.destroy();
    await stop(options).catch(() => {});
    await close(upstream);
  });
  await start(options);
  const token = fs.readFileSync(path.join(runtime, 'dashboard-token'), 'utf8').trim();
  const dashboardOpened = new Promise((resolve, reject) => {
    streamRequest = http.get(filterOrigin + ADMIN + '/ui/stream?token=' + token, res => {
      assert.equal(res.statusCode, 200);
      res.on('data', () => {});
      res.on('error', () => {});
      resolve();
    });
    streamRequest.on('error', reject);
  });
  await dashboardOpened;
  const started = Date.now();
  const result = await stop(options);
  const elapsed = Date.now() - started;
  assert.deepEqual(result, {running: false, state: 'stopped', restored: true});
  assert.ok(elapsed < 5000, 'stop must not wait for an indefinitely open dashboard SSE');
  const logText = fs.readFileSync(path.join(runtime, 'filter.log'), 'utf8');
  assert.match(logText, /"dashboardStreams":1/);
  assert.doesNotMatch(logText, /shutdown-draining|shutdown-force-close/);
  assert.match(logText, /"event":"stopped"/);
});

test('live logs follow real request outcomes without printing bodies or credentials', {timeout: 15000}, async t => {
  const directory = fixture(t), filename = path.join(directory, 'filter.log');
  fs.writeFileSync(filename, JSON.stringify({time: new Date().toISOString(), event: 'request-finished',
    requestId: 999, outcome: 'success', durationMs: 1}) + '\n');
  let attempts = 0;
  const upstream = http.createServer((req, res) => {
    req.resume(); attempts++;
    if (attempts === 1) {
      res.writeHead(429, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {code: 'rate_limit_exceeded', message: 'exceeded token rate limit'}}));
    } else {
      res.writeHead(200, {'content-type': 'text/event-stream'});
      res.end('event: response.completed\ndata: {"type":"response.completed","response":{"output":[]}}\n\n');
    }
  });
  const upstreamOrigin = await listen(upstream);
  const proxy = makeProxy({getUpstream: () => upstreamOrigin, retryDelay: () => 10,
    log: (event, data) => fs.appendFileSync(filename, JSON.stringify({time: new Date().toISOString(), event, ...data}) + '\n')});
  const origin = await listen(proxy);
  const child = spawn(process.execPath, [path.join(__dirname, 'filter.cjs'), 'logs', '--runtime', directory],
    {windowsHide: true, stdio: ['ignore', 'pipe', 'pipe']});
  let text = '';
  child.stdout.on('data', chunk => { text += chunk; }); child.stderr.resume();
  t.after(async () => { child.kill(); await close(proxy); await close(upstream); });
  // The full suite starts several Node processes at once; module loading for
  // the logs CLI can exceed a 1.5 s startup budget on a loaded runner. Wait
  // for the prompt instead of treating scheduler delay as missing output.
  const readyBy = Date.now() + 5000;
  while (!text.includes('仅显示本窗口打开后的新日志') && Date.now() < readyBy) await new Promise(resolve => setTimeout(resolve, 20));
  assert.match(text, /仅显示本窗口打开后的新日志/);
  await call(origin, '/responses', {body: JSON.stringify({stream: true, input: 'do_not_log_body'}),
    headers: {authorization: 'Bearer do_not_log_credential'}});
  const deadline = Date.now() + 2500;
  while (!text.includes('[#1] SUCCESS duration=') && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 50));
  assert.match(text, /\[#1\] FAIL rate_limit/);
  assert.match(text, /\[#1\] WAIT rate_limit retry=1\/20/);
  assert.match(text, /\[#1\] SUCCESS duration=/);
  // Replace the file as retention does, retaining already observed rows.
  const rotated = filename + '.tmp';
  fs.writeFileSync(rotated, fs.readFileSync(filename, 'utf8') + JSON.stringify({time: new Date().toISOString(),
    event: 'request-finished', requestId: 2, outcome: 'success', durationMs: 2}) + '\n');
  fs.renameSync(rotated, filename);
  const rotatedBy = Date.now() + 1200;
  while (!text.includes('[#2] SUCCESS') && Date.now() < rotatedBy) await new Promise(resolve => setTimeout(resolve, 20));
  assert.match(text, /\[#2\] SUCCESS/);
  assert.equal(text.match(/\[#1\] SUCCESS/g).length, 1);
  assert.doesNotMatch(text, /\[#999\]/);
  assert.doesNotMatch(text, /do_not_log_body|do_not_log_credential/);
});

test('incomplete response logs show the output budget and token usage without request content', () => {
  const started = formatLog({time: new Date().toISOString(), event: 'request-started', requestId: 78,
    model: 'gpt-6.3-astra', filterRoute: 'direct', streaming: true, maxRetries: 20,
    maxOutputTokens: 2048, deadlineMs: 1800000});
  assert.match(started, /model=gpt-6.3-astra route=direct/);
  assert.match(started, /maxOutputTokens=2048/);
  const incomplete = formatLog({time: new Date().toISOString(), event: 'response-incomplete', requestId: 78,
    reason: 'max_output_tokens', source: 'sse-buffered',
    usage: {input_tokens: 81855, output_tokens: 608, total_tokens: 82463}});
  assert.match(incomplete, /INCOMPLETE reason=max_output_tokens/);
  assert.match(incomplete, /input=81855 output=608 total=82463/);
  assert.match(incomplete, /可能表示输出预算耗尽，也可能表示模型上下文窗口边界/);
  assert.doesNotMatch(incomplete, /prompt|request body/i);
});

test('raw logs expire after 24 hours and keep newest complete entries within the byte limit', t => {
  const directory = fixture(t), filename = path.join(directory, 'filter.log');
  const now = Date.now();
  const row = (age, requestId) => JSON.stringify({time: new Date(now - age).toISOString(), event: 'filtered', requestId}) + '\n';
  const old = row(24 * 60 * 60 * 1000 + 1, 1), boundary = row(24 * 60 * 60 * 1000, 2), recent = row(0, 3);
  fs.writeFileSync(filename, old + boundary + recent);
  pruneLog(filename, now);
  assert.equal(fs.readFileSync(filename, 'utf8'), boundary + recent);
  pruneLog(filename, now, Buffer.byteLength(recent));
  assert.equal(fs.readFileSync(filename, 'utf8'), recent);
  assert.ok(fs.statSync(filename).size <= Buffer.byteLength(recent));
  pruneLog(filename, now + 24 * 60 * 60 * 1000 + 1);
  assert.equal(fs.statSync(filename).size, 0);
  assert.equal(fs.existsSync(filename + '.tmp'), false);
});

test('buffered logs drain before ordinary process exit', {timeout: 5000}, async t => {
  const filename = path.join(fixture(t), 'exit.log');
  const script = "const {createLogWriter}=require(process.argv[1]); createLogWriter(process.argv[2])('final-entry');";
  const child = spawn(process.execPath, ['-e', script, path.join(__dirname, 'filter.cjs'), filename],
    {windowsHide: true, stdio: 'ignore'});
  const [code] = await once(child, 'exit');
  assert.equal(code, 0);
  assert.equal(fs.readFileSync(filename, 'utf8'), 'final-entry\n');
});

test('explicit log flush drains queued writes in order during an active append', async t => {
  const filename = path.join(fixture(t), 'drain.log');
  const write = createLogWriter(filename, {flushMs: 1000});
  const expected = Array.from({length: 300}, (_, index) => 'entry-' + index);
  for (const line of expected) write(line);
  await write.flush();
  assert.equal(fs.readFileSync(filename, 'utf8'), expected.join('\n') + '\n');
});

test('GitHub prerelease-only feed is distinct from stable releases, malformed input and HTTP errors',()=>{
 const {releaseFeed}=require('./filter.cjs');
 const feed=titles=>'<feed>'+titles.map(v=>'<entry><title>'+v+'</title></entry>').join('')+'</feed>';
 assert.deepEqual(releaseFeed(feed(['0.181.0-alpha.12','rust-v0.180.0-beta.1']),200),{versions:[],previewsOnly:true});
 assert.deepEqual(releaseFeed(feed(['0.181.0-alpha.1','rust-v0.180.0','0.180.0']),200),{versions:['0.180.0'],previewsOnly:false});
 assert.throws(()=>releaseFeed('<html>gateway</html>',200),/unrecognized/);
 assert.throws(()=>releaseFeed('',503),/HTTP 503/);
});


test('command status JSON decodes losslessly through legacy Windows console code pages', () => {
  const {consoleStateJson} = require('./filter.cjs');
  const state = {running:true, state:'filtering', stats:{detail:'状态正常，中文与图片 🖼️', escaped:'\\u5316', labels:{'来源':'通道'}}};
  const wire = consoleStateJson(state);
  assert.match(wire, /^[\x00-\x7f]+$/);
  assert.deepEqual(JSON.parse(wire), state);
});

test('local stream wait budget override accepts only bounded non-negative integers', () => {
  assert.equal(streamWaitBudgetOverride({}), undefined);
  assert.equal(streamWaitBudgetOverride({CPA_FILTER_STREAM_WAIT_BUDGET_MS: ''}), undefined);
  assert.equal(streamWaitBudgetOverride({CPA_FILTER_STREAM_WAIT_BUDGET_MS: '480000'}), 480000);
  assert.equal(streamWaitBudgetOverride({CPA_FILTER_STREAM_WAIT_BUDGET_MS: '0'}), 0);
  assert.equal(streamWaitBudgetOverride({CPA_FILTER_STREAM_WAIT_BUDGET_MS: '2147483647'}), 2147483647);
  assert.equal(streamWaitBudgetOverride({CPA_FILTER_STREAM_WAIT_BUDGET_MS: '2147483648'}), undefined);
  assert.equal(streamWaitBudgetOverride({CPA_FILTER_STREAM_WAIT_BUDGET_MS: '-1'}), undefined);
  assert.equal(streamWaitBudgetOverride({CPA_FILTER_STREAM_WAIT_BUDGET_MS: '480s'}), undefined);
});
