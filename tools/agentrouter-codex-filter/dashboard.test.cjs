'use strict';

const {test} = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const vm = require('node:vm');
const {makeProxy, ADMIN} = require('./proxy.cjs');
const {Recorder} = require('./metrics.cjs');
const DASHBOARD_HTML = require('./dashboard.cjs');
const {formatLog} = require('./filter.cjs');

test('turn tables label narrow rows and offline plugins leave no empty action tile', () => {
  assert.ok(DASHBOARD_HTML.includes('id="turnWindowOpenCard" hidden'));
  assert.ok(DASHBOARD_HTML.includes("el('turnWindowOpenCard').hidden = true"));
  assert.ok(DASHBOARD_HTML.includes("el('turnWindowOpenCard').hidden = false"));
  assert.ok(DASHBOARD_HTML.includes('#turnWindowCard td::before'));
  assert.ok(DASHBOARD_HTML.includes('data-label=\"'));
  assert.ok(DASHBOARD_HTML.includes('esc(headers[index] || \'\')'));
  assert.ok(DASHBOARD_HTML.includes('id="token" type="password"'));
  assert.ok(!DASHBOARD_HTML.includes('可获取带令牌的完整链接'));
  assert.ok(DASHBOARD_HTML.includes('费用（Sub2API）'));
  assert.ok(!DASHBOARD_HTML.includes('<th class="num">输出预算</th>'));
  assert.ok(DASHBOARD_HTML.includes('跟随上游默认'));
  assert.ok(DASHBOARD_HTML.includes('计费暂不可用'));
  assert.ok(DASHBOARD_HTML.includes('r.costStatus'));
});

test('dashboard exposes turn-window activity with separate request accounting', () => {
  assert.match(DASHBOARD_HTML, /id="turnWindowCard"/);
  assert.match(DASHBOARD_HTML, /TURN_WINDOW_URL = 'http:\/\/127\.0\.0\.1:\d{4,5}'/);
  assert.match(DASHBOARD_HTML, /TURN_WINDOW_URL \+ '\/health'/);
  assert.match(DASHBOARD_HTML, /turnWindowFrame/);
  assert.match(DASHBOARD_HTML, /不并入上方过滤器请求总数/);
  assert.match(DASHBOARD_HTML, /菜单 26 可检查已加载插件/);
});

test('turn window check, link and frame use the same validated loopback port and stay out of the remote dashboard', async () => {
  const {execFileSync} = require('node:child_process');
  const render = value => JSON.parse(execFileSync(process.execPath, ['-e',
    "process.stdout.write(JSON.stringify([require('./dashboard.cjs'),require('./remote-filter.cjs').remoteDashboardHtml()]))"],
    {cwd:__dirname, encoding:'utf8', env:{...process.env,TURN_WINDOW_SERVICE_PORT:value}}));
  for (const [value,port] of [[' 4567 ',4567],['1024',1024],['65535',65535],['1023',3447],['65536',3447],['3448/foo',3447],['1e4',3447]]) {
    const [local,remote] = render(value);
    const origin = 'http://127.0.0.1:' + port;
    assert.ok(local.includes('id="turnWindowOpen" href="' + origin + '/"'));
    assert.ok(local.includes("var TURN_WINDOW_URL = '" + origin + "'"));
    assert.ok(local.includes('127.0.0.1:' + port));
    assert.doesNotMatch(remote,/127\.0\.0\.1|TURN_WINDOW_URL|turnWindowFrame|turnWindowOpen|updateTurnWindowPanel/);
    if (port !== 4567) continue;
    const nodes = new Map(), calls = [];
    const el = id => {
      if (!nodes.has(id)) nodes.set(id,{dataset:{},addEventListener(name,fn){this[name]=fn;}});
      return nodes.get(id);
    };
    const script=local.slice(local.indexOf('  var TURN_WINDOW_URL = '),local.indexOf('  function esc(value) {'));
    let service = 'unrelated';
    const sandbox = {el,setInterval(){},fetch:async (url,options)=>{
      calls.push([url,options.redirect]);
      return {ok:true,json:async()=>({ok:true,provider:service})};
    }};
    vm.runInNewContext(script,sandbox);
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(el('turnWindowDetails').hidden,true);
    assert.equal(el('turnWindowFrame').src,undefined);
    service='turn-window';
    assert.equal(await sandbox.updateTurnWindowPanel(true),true);
    assert.equal(el('turnWindowFrame').src,origin+'/');
    assert.deepEqual(calls,[[origin+'/health','error'],[origin+'/health','error']]);
  }
});

test('local turn activity and reset evidence survive restart without external panel or raw errors', () => {
  const recorder = new Recorder();
  const requestId=77;
  recorder.observe('request-started',{requestId,model:'fixture',context:{turns:7,inputItems:42}});
  recorder.observe('context-guard-input-trimmed',{requestId,removed:21,kept:21,folded:3,mode:'verbatim',omitted:0});
  recorder.observe('transport-error',{requestId,connectionPhase:'awaiting-headers',stage:'before-headers',
    reusedSocket:false,attemptMs:2478,resetStreak:6,code:'ECONNRESET',errorCode:'stream_incomplete',private:'ignore-me'});
  recorder.observe('retry-scheduled',{requestId,delayMs:30000,extraWaitMs:15000,kind:'transport'});
  recorder.observe('transport-recovered',{requestId});
  recorder.observe('request-finished',{requestId,outcome:'success'});
  const saved=JSON.stringify(recorder);
  const next=new Recorder(); next.hydrate(JSON.parse(saved));
  const row=next.snapshot().recent[0];
  assert.equal(row.context.folded,3);
  assert.equal(row.context.mode,'verbatim');
  assert.equal(row.transport.connectionPhase,'awaiting-headers');
  assert.equal(row.transport.reusedSocket,false);
  assert.equal(row.transport.attemptMs,2478);
  assert.equal(row.transport.extraWaitMs,15000);
  assert.ok(row.transport.woken);
  assert.doesNotMatch(saved,/ignore-me/);
  assert.match(DASHBOARD_HTML,/id="localTurnRows"/);
  assert.match(DASHBOARD_HTML,/id="learnedTurnRules"/);
});

test('dashboard reconnects after service downtime with an unchanged or rotated local token', async () => {
  const nodes = new Map(), timers = [], streams = [];
  const document={getElementById(id) {
    if (!nodes.has(id)) nodes.set(id,{style:{},dataset:{},addEventListener(){}});
    return nodes.get(id);
  }};
  class EventSource { constructor(url){this.url=url;streams.push(this);} addEventListener(){} close(){this.closed=true;} }
  const script=DASHBOARD_HTML.match(/<script>([\s\S]*?)<\/script>/)[1];
  let replies = [null,'fixture','replacement'];
  const fetch=async url=>{
    if(!url.endsWith('/ui/token'))return {ok:false};
    const token=replies.shift(); if (!token) throw new Error('temporarily stopped');
    return {ok:true,json:async()=>({token})};
  };
  vm.runInNewContext(script,{document,EventSource,location:{hash:''},fetch,setInterval(){},
    localStorage:{getItem:()=> 'fixture',setItem(){}},setTimeout(fn){timers.push(fn);}});
  for (let i=0;i<3;i++) {
    const current=streams.at(-1);
    if (!current.closed) { current.readyState=2; current.onerror(); }
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(timers.length,1);
    timers.shift()();
    await new Promise(resolve=>setImmediate(resolve));
  }
  assert.match(streams.at(-1).url,/replacement/);
});

test('dashboard exposes adaptive buffer and low-yield compression status', () => {
  assert.match(DASHBOARD_HTML, /guard\.bufferMinTurns/);
  assert.match(DASHBOARD_HTML, /guard\.bufferAlwaysModels/);
  assert.match(DASHBOARD_HTML, /输出后失败强制缓冲/);
  assert.match(DASHBOARD_HTML, /阈值缓冲/);
  assert.match(DASHBOARD_HTML, /contextGuardBufferStreamSelections/);
  assert.match(DASHBOARD_HTML, /contextGuardBufferBufferedSelections/);
  assert.match(DASHBOARD_HTML, /compressionLowGainSkips/);
  assert.match(DASHBOARD_HTML, /compressionBackoffSkips/);
  assert.match(DASHBOARD_HTML, /compressionErrors/);
  assert.match(DASHBOARD_HTML, /compressionCcrReplacements/);
  assert.match(DASHBOARD_HTML, /CCR 持久替换/);
  assert.match(DASHBOARD_HTML, /compressionCcrGateBlocked/);
  assert.match(DASHBOARD_HTML, /CCR 门控阻塞/);
  assert.match(DASHBOARD_HTML, /compressionProbes/);
  assert.match(DASHBOARD_HTML, /guard.agents/);
  assert.match(DASHBOARD_HTML, /guard.protocols/);
  assert.match(DASHBOARD_HTML, /guard.overflowModel/);
  assert.match(DASHBOARD_HTML, /guard.overflowAt/);
});

test('dashboard reports observed upstream limits without fixed session-rotation advice', () => {
  assert.match(DASHBOARD_HTML, /contextGuardLimitRejections/);
  assert.match(DASHBOARD_HTML, /已配置或已学习的上游限制/);
  assert.match(DASHBOARD_HTML, /硬限额拒绝不会换会话 ID 自动重放/);
  assert.doesNotMatch(DASHBOARD_HTML, /自动轮换会话|上游 105 轮/);
});

const {listenTestServer: listen} = require('./test-loopback.cjs');
async function close(server) {
  if (!server.listening) return;
  server.closeAllConnections?.();
  await new Promise(resolve => server.close(resolve));
}

test('recorder aggregates a request lifecycle into classified totals', () => {
  const recorder = new Recorder();
  recorder.observe('request-started', {requestId: 1, model: 'gpt-test', streaming: true, requestBytes: 10});
  recorder.observe('filtered', {requestId: 1, kept: 2, removed: 0, removedItemIds: 0});
  recorder.observe('retry-scheduled', {requestId: 1, kind: 'rateLimit', delayMs: 5000});
  recorder.observe('retry-dispatched', {requestId: 1, kind: 'rateLimit'});
  recorder.observe('forwarded', {requestId: 1, ttfbMs: 7500, status: 200, streaming: true});
  recorder.observe('response-usage', {requestId: 1, usage: {input_tokens: 10, output_tokens: 5,
    input_tokens_details: {cached_tokens: 4}}});
  recorder.observe('http-error', {requestId: 1, status: 429, kind: 'rateLimit', errorCode: 'rate_limit'});
  recorder.observe('retry-accepted', {requestId: 1, retries: 1, status: 200});
  recorder.observe('request-finished', {requestId: 1, outcome: 'success', durationMs: 12000});
  const snapshot = recorder.snapshot();
  assert.equal(snapshot.totals.requests, 1);
  assert.equal(snapshot.totals.success, 1);
  assert.equal(snapshot.totals.reasoningKept, 2);
  assert.equal(snapshot.totals.clientErrorsAvoided, 1);
  assert.equal(snapshot.totals.retriesExecuted, 1);
  assert.equal(snapshot.totals.inputTokens, 10);
  assert.equal(snapshot.totals.outputTokens, 5);
  assert.equal(snapshot.totals.cachedTokens, 4);
  assert.equal(snapshot.retry.rateLimit.scheduled, 1);
  assert.equal(snapshot.retry.rateLimit.executed, 1);
  assert.equal(snapshot.retry.rateLimit.recoveredRequests, 1);
  assert.equal(snapshot.retry.rateLimit.waitMs, 5000);
  assert.equal(snapshot.errorsByCode.rate_limit, 1);
  assert.equal(snapshot.errorsByKind.rateLimit, 1);
  assert.equal(snapshot.active.length, 0);
  assert.equal(snapshot.ttfb.counts.some(count => count > 0), true);
  const record = snapshot.recent.at(-1);
  assert.equal(record.outcome, 'success');
  assert.equal(record.ttfbMs, 7500);
  assert.equal(record.durationMs, 12000);
  assert.deepEqual(record.tokens, {input: 10, output: 5, cached: 4});
  assert.deepEqual(record.kinds, ['rateLimit']);
  assert.deepEqual(record.codes, ['rate_limit']);
});

test('recorder separates known transport failures while excluding arbitrary diagnostic text', () => {
  const recorder = new Recorder();
  recorder.observe('transport-error', {requestId: 1, kind: 'transport', errorCode: 'stream_incomplete',
    code: 'ECONNRESET'});
  recorder.observe('transport-error', {requestId: 2, kind: 'transport', errorCode: 'stream_incomplete',
    code: 'upstream_idle_timeout'});
  recorder.observe('stream-error', {requestId: 3, kind: 'transport', errorCode: 'stream_incomplete',
    diagnosticCode: 'stream_closed_after_forward'});
  recorder.observe('transport-error', {requestId: 4, kind: 'transport', errorCode: 'stream_incomplete',
    code: 'Bearer-secret-must-not-be-aggregated'});
  recorder.observe('stream-error', {requestId: 5, kind: 'transport', errorCode: 'stream_incomplete',
    diagnosticCode: 'upstream_response_stream_interrupted'});
  recorder.observe('stream-error', {requestId: 6, kind: 'transport', errorCode: 'stream_incomplete',
    diagnosticCode: 'upstream_http2_stream_error'});
  const snapshot = recorder.snapshot();
  assert.equal(snapshot.errorsByKind.transport, 6);
  assert.equal(snapshot.errorsByCode.ECONNRESET, 1);
  assert.equal(snapshot.errorsByCode.upstream_idle_timeout, 1);
  assert.equal(snapshot.errorsByCode.stream_closed_after_forward, 1);
  assert.equal(snapshot.errorsByCode.upstream_response_stream_interrupted, 1);
  assert.equal(snapshot.errorsByCode.upstream_http2_stream_error, 1);
  assert.equal(snapshot.errorsByCode.stream_incomplete, 1);
  assert.equal(Object.keys(snapshot.errorsByCode).some(code => code.includes('secret')), false);
});

test('resource diagnostics preserve only explicit signature codes without inferring the provider', () => {
  const recorder = new Recorder();
  for (const event of ['stream-error','http-error']) {
    for (const diagnosticCode of ['thinking_signature_invalid','invalid_encrypted_content','arbitrary-private-text',null]) {
      recorder.observe(event,{kind:'resource',errorCode:'different_azure',diagnosticCode});
    }
  }
  const snapshot = recorder.snapshot();
  assert.equal(snapshot.errorsByKind.resource,8);
  assert.equal(snapshot.errorsByCode.thinking_signature_invalid,2);
  assert.equal(snapshot.errorsByCode.invalid_encrypted_content,2);
  assert.equal(snapshot.errorsByCode.different_azure,4);
  assert.equal(JSON.stringify(snapshot).includes('arbitrary-private-text'),false);
});

test('recorder keeps active requests and daily persistence merges same-day aggregates only', () => {
  const recorder = new Recorder();
  recorder.observe('request-started', {requestId: 1, model: 'gpt-test'});
  assert.equal(recorder.snapshot().active.length, 1);
  recorder.observe('retry-scheduled', {requestId: 1, kind: 'transport', delayMs: 1000});
  recorder.observe('retry-scheduled', {requestId: 1, kind: 'transport', delayMs: 2000});
  recorder.observe('history-degraded', {requestId: 1, removed: 1, removedItemIds: 2});
  recorder.observe('request-finished', {requestId: 1, outcome: 'failed', durationMs: 100});
  const failed = recorder.snapshot();
  assert.equal(failed.totals.degradedRequests, 1);
  assert.equal(failed.totals.reasoningRemoved, 1);
  assert.equal(failed.totals.itemIdsRemoved, 2);
  assert.equal(failed.totalFailed.counts.some(count => count > 0), true);
  const saved = JSON.parse(JSON.stringify(recorder.toJSON()));
  const next = new Recorder();
  assert.equal(next.hydrate(saved), true);
  assert.equal(next.snapshot().totals.failed, 1);
  assert.equal(next.snapshot().totals.degradedRequests, 1);
  assert.equal(next.snapshot().retry.transport.scheduled, 2);
  const stale = new Recorder();
  assert.equal(stale.hydrate({...saved, date: '1999-01-01'}), false);
  assert.equal(stale.snapshot().totals.failed, 0);
});

test('dashboard page is served and the data stream requires the control token', async t => {
  const upstream = http.createServer((req, res) => {
    req.resume();
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end('event: response.completed\ndata: {"type":"response.completed","response":{"output":[]}}\n\n');
  });
  const upstreamOrigin = await listen(upstream);
  const recorder = new Recorder();
  const policySource = 'error screenshot account=dashboard-private-42 host=dashboard-private.invalid';
  const accountPolicySource = 'explicit account=dashboard-account-private-73 host=account-private.invalid';
  const contextGuard = {enabled: true, windowPolicies: {
    'never-export-window-key':{model:'offline-window',hardTurnLimit:105,turnLimit:89,source:policySource}
  }, modelPolicies: {
    'offline-model': {turnLimit: 89, inputItemLimit: null, source: policySource}
  }, accountPolicies: {
    'opaque-account-fingerprint': {'offline-model': {turnLimit: 80, inputItemLimit: null, source: accountPolicySource}}
  }};
  const proxy = makeProxy({getUpstream: () => upstreamOrigin, token: 'test-only-secret', recorder,
    getState: () => ({state: 'filtering', upstream: upstreamOrigin, contextGuard})});
  const origin = await listen(proxy);
  t.after(async () => { await close(proxy); await close(upstream); });
  const page = await fetch(origin + ADMIN + '/ui');
  assert.equal(page.status, 200);
  assert.match(page.headers.get('content-type'), /text\/html/);
  assert.match(await page.text(), /Codex 过滤观测台/);
  const health = await fetch(origin + ADMIN + '/health');
  assert.equal(health.status, 200);
  assert.equal(health.headers.get('cache-control'), 'no-store');
  const healthState = await health.json();
  assert.equal(healthState.state, 'filtering');
  assert.equal(Object.hasOwn(healthState, 'token'), false);
  assert.doesNotMatch(JSON.stringify(healthState),/never-export-window-key/);
  assert.equal(healthState.contextGuard.windowLimits[0].hardTurnLimit,105);
  assert.equal(healthState.contextGuard.modelPolicies['offline-model'].source, 'seeded-error-evidence');
  assert.equal(healthState.contextGuard.accountPolicies['opaque-account-fingerprint']['offline-model'].source, 'configured-policy');
  assert.doesNotMatch(JSON.stringify(healthState), /dashboard-private-42|dashboard-private\.invalid|dashboard-account-private-73|account-private\.invalid/);
  const denied = await fetch(origin + ADMIN + '/ui/stream');
  assert.equal(denied.status, 403);
  await denied.text();
  const wrongToken = await fetch(origin + ADMIN + '/ui/stream?token=nope');
  assert.equal(wrongToken.status, 403);
  await wrongToken.text();
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  await response.text();
  const stream = await fetch(origin + ADMIN + '/ui/stream?token=test-only-secret');
  assert.equal(stream.status, 200);
  assert.match(stream.headers.get('content-type'), /text\/event-stream/);
  const reader = stream.body.getReader();
  const chunks = [];
  const deadline = Date.now() + 3000;
  let text = '';
  while (Date.now() < deadline && !text.includes('snapshot')) {
    const part = await reader.read();
    if (part.done) break;
    chunks.push(Buffer.from(part.value));
    text = Buffer.concat(chunks).toString('utf8');
  }
  await reader.cancel().catch(() => {});
  assert.match(text, /^event: snapshot\n/m);
  const payload = JSON.parse(text.match(/^data: (.*)$/m)[1]);
  assert.equal(payload.snapshot.totals.requests, 1);
  assert.equal(payload.snapshot.totals.success, 1);
  assert.equal(payload.state.contextGuard.modelPolicies['offline-model'].source, 'seeded-error-evidence');
  assert.equal(payload.state.contextGuard.accountPolicies['opaque-account-fingerprint']['offline-model'].source, 'configured-policy');
  assert.doesNotMatch(text, /dashboard-private-42|dashboard-private\.invalid|dashboard-account-private-73|account-private\.invalid/);
  assert.ok(payload.state.upstream.includes('127.0.0.1'));
  assert.equal(typeof payload.snapshot.version, 'number');
});

test('recovery events are visible without exposing raw account identifiers', () => {
  const rows = [
    {event: 'context-guard-session-rotated', reason: 'session_turn_limit_exceeded'},
    {event: 'context-guard-input-trimmed', removed: 7, kept: 650},
    {event: 'context-guard-overflow-model', from: 'gpt-main', to: 'gpt-fallback'},
    {event: 'context-guard-buffer-mode', model: 'gpt-main', mode: 'buffer'},
    {event: 'context-guard-buffer-learned', model: 'gpt-main', mode: 'always'},
    {event: 'context-guard-account-observed', accountFingerprint: '0123456789abcdef'},
  ];
  const output = rows.map(row => formatLog({time: new Date().toISOString(), requestId: 1, ...row})).join('\n');
  assert.match(output, /SESSION-ROTATED/);
  assert.match(output, /INPUT-TRIM removed=7 kept=650/);
  assert.match(output, /OVERFLOW-MODEL gpt-main -> gpt-fallback/);
  assert.match(output, /BUFFER-MODE gpt-main mode=buffer/);
  assert.match(output, /BUFFER-LEARNED gpt-main mode=always/);
  assert.match(output, /ACCOUNT-FINGERPRINT 0123456789abcdef/);
  assert.doesNotMatch(output, /api[-_]?key|token|cookie|secret/i);
});

test('daily rollover preserves in-flight requests and attributes new events to the new date', t => {
  t.mock.timers.enable({apis: ['Date'], now: new Date(2026, 9, 26, 23, 59)});
  const recorder = new Recorder();
  recorder.observe('request-started', {requestId: 1});
  recorder.observe('forwarded', {requestId: 1, ttfbMs: 1000, status: 200});
  recorder.observe('request-finished', {requestId: 1, outcome: 'success', durationMs: 2000});
  recorder.observe('request-started', {requestId: 2, model: 'cross-midnight'});
  const yesterday = JSON.parse(JSON.stringify(recorder.toJSON()));
  t.mock.timers.tick(120000);
  const midnight = recorder.snapshot();
  assert.equal(midnight.date, '2026-10-27');
  assert.equal(midnight.totals.requests, 0);
  assert.equal(midnight.totals.success, 0);
  assert.equal(midnight.totals.ttfbSamples, 0);
  assert.deepEqual(midnight.active.map(record => record.id), [2]);
  assert.equal(midnight.recent.length, 2);
  recorder.observe('forwarded', {requestId: 2, ttfbMs: 120500, status: 200});
  recorder.observe('response-usage', {requestId: 2, usage: {input_tokens: 8, output_tokens: 3}});
  recorder.observe('request-finished', {requestId: 2, outcome: 'success', durationMs: 121000});
  const saved = JSON.parse(JSON.stringify(recorder.toJSON()));
  assert.equal(saved.date, '2026-10-27');
  assert.equal(saved.totals.requests, 0);
  assert.equal(saved.totals.success, 1);
  assert.equal(saved.totals.inputTokens, 8);
  assert.equal(saved.totals.ttfbMs, 120500);
  assert.equal(saved.totals.ttfbSamples, 1);
  assert.equal(recorder.snapshot().active.length, 0);
  assert.equal(recorder.snapshot().recent.at(-1).outcome, 'success');
  const restarted = new Recorder();
  assert.equal(restarted.hydrate(yesterday), false);
  assert.equal(restarted.hydrate(saved), true);
  assert.equal(restarted.snapshot().totals.success, 1);
  assert.equal(restarted.snapshot().totals.ttfbMs, 120500);
  assert.equal(restarted.snapshot().recent.length, 2);
  assert.equal(restarted.snapshot().recent.at(-1).outcome, 'success');
});

test('serialization rolls an idle day and first-packet averages survive minute retention and restart', t => {
  t.mock.timers.enable({apis: ['Date'], now: new Date(2026, 9, 26, 12)});
  const recorder = new Recorder();
  for (let id = 1; id <= 181; id++) {
    recorder.observe('request-started', {requestId: id});
    recorder.observe('forwarded', {requestId: id, ttfbMs: id === 1 ? 2000 : 1000, status: 200});
    recorder.observe('request-finished', {requestId: id, outcome: 'success', durationMs: 3000});
    t.mock.timers.tick(60000);
  }
  assert.equal(recorder.snapshot().series.length, 180);
  const sameDay = JSON.parse(JSON.stringify(recorder.toJSON()));
  const restarted = new Recorder();
  assert.equal(restarted.hydrate(sameDay), true);
  assert.equal(restarted.snapshot().totals.ttfbSamples, 181);
  assert.equal(restarted.snapshot().totals.ttfbMs, 182000);
  t.mock.timers.tick(24 * 60 * 60000);
  const nextDay = JSON.parse(JSON.stringify(recorder.toJSON()));
  assert.equal(nextDay.date, '2026-10-27');
  assert.equal(nextDay.totals.requests, 0);
  assert.equal(nextDay.totals.success, 0);
});

test('recorder bounds recent entries without losing active requests and classifies transport errors', () => {
  const recorder = new Recorder({maxRecent: 2});
  for (let id = 1; id <= 3; id++) recorder.observe('request-started', {requestId: id});
  assert.deepEqual(recorder.snapshot().recent.map(record => record.id), [2, 3]);
  assert.equal(recorder.snapshot().active.length, 3);
  recorder.observe('transport-error', {requestId: 1, errorCode: 'stream_incomplete'});
  recorder.observe('request-finished', {requestId: 1, outcome: 'failed', durationMs: 100});
  assert.equal(recorder.snapshot().errorsByKind.transport, 1);
  assert.equal(recorder.snapshot().totals.failed, 1);
  assert.equal(recorder.snapshot().active.length, 2);
});

test('dashboard renders request and error strings as text and does not invent retry recovery rates', () => {
  const elements = new Map();
  const node = () => ({style: {}, innerHTML: '', textContent: '', children: [],
    appendChild(child) { this.children.push(child); }, addEventListener() {}});
  const document = {getElementById(id) {
    if (!elements.has(id)) elements.set(id, node());
    return elements.get(id);
  }, createElement: node};
  const listeners = {};
  class EventSource {
    addEventListener(name, listener) { listeners[name] = listener; }
  }
  const script = DASHBOARD_HTML.match(/<script>([\s\S]*?)<\/script>/)[1];
  vm.runInNewContext(script, {document, EventSource, location: {hash: ''},
    localStorage: {getItem: () => 'test-only-secret', setItem() {}}});
  const payload = '<img src=x onerror="globalThis.reviewXss=1">&\'';
  const recorder = new Recorder();
  recorder.observe('request-started', {requestId: 1, model: payload, maxOutputTokens: null, filterRoute: 'direct'});
  recorder.observe('stream-error', {requestId: 1, kind: payload, errorCode: payload});
  recorder.observe('retry-scheduled', {requestId: 1, kind: 'transport', delayMs: 10000});
  recorder.observe('cost-observed', {requestId: 1, status: 'ready',
    cost: {actualCost: 0.0207846, totalCost: 0.0415692, accountCost: 0.0311769, longContext: true}});
  const snapshot = recorder.snapshot();
  listeners.snapshot({data: JSON.stringify({snapshot, state: {state: 'filtering'}})});
  for (const html of [elements.get('activeList').children[0].innerHTML,
    elements.get('reqRows').innerHTML, elements.get('errCodes').innerHTML,
    elements.get('errKinds').innerHTML]) {
    assert.doesNotMatch(html, /<img\b/);
    assert.match(html, /&lt;img src=x onerror=&quot;globalThis\.reviewXss=1&quot;&gt;&amp;&#39;/);
  }
  const retry = elements.get('retryTable').innerHTML;
  assert.match(retry, /计划等待/);
  assert.match(retry, /取消前未等满也计入/);
  assert.doesNotMatch(retry, /0%/);
  const requests = elements.get('reqRows').innerHTML;
  assert.match(requests, /\$0\.020785/);
  assert.match(requests, /A \$0\.031177/);
  assert.match(requests, /长上下文/);
  assert.match(requests, /跟随上游默认/);
  const persistedAverage = {...snapshot, totals: {...snapshot.totals, ttfbMs: 5000, ttfbSamples: 2}, series: []};
  listeners.snapshot({data: JSON.stringify({snapshot: persistedAverage, state: {}})});
  assert.equal(elements.get('kTtfb').textContent, '2.50s');
  const state = {stats:{routeHeaderDefault:false,observedChannelResponses:17,unboundResponses:11,verifiedSources:8},
    contextGuard:{windowLimits:[{model:'window-only',hardTurnLimit:105,turnLimit:89}]}};
  listeners.snapshot({data: JSON.stringify({snapshot:persistedAverage,state})});
  assert.match(elements.get('routeEvidence').textContent,/17.*11.*默认过滤/);
  assert.match(elements.get('learnedTurnRules').innerHTML,/window-only.*会话窗口.*105.*89/);
});


test('a retry is only recovered after final success and never on cancel or interruption', () => {
  const r = new Recorder();
  for (const [requestId, outcome] of [[1, 'canceled'], [2, 'failed'], [3, 'success']]) {
    r.observe('request-started', {requestId});
    r.observe('retry-scheduled', {requestId, kind: 'transport', delayMs: 8000});
    r.observe('retry-dispatched', {requestId, kind: 'transport'});
    r.observe('retry-accepted', {requestId});
    r.observe('retry-accepted', {requestId});
    assert.equal(r.snapshot().totals.clientErrorsAvoided, 0);
    r.observe('request-finished', {requestId, outcome});
  }
  assert.equal(r.snapshot().retry.transport.recoveredRequests, 1);
  assert.equal(r.snapshot().totals.clientErrorsAvoided, 1);
  assert.deepEqual(r.snapshot().recent.map(row => row.recovered), [false, false, true]);
});

test('the same request retains budget, incomplete usage, limits and recovery with no raw evidence', () => {
  const r = new Recorder();
  const requestId = 18, privateValue = 'sensitive-fixture';
  r.observe('request-started', {requestId, maxOutputTokens: 817, filterRoute: 'direct', context: {
    turns: 8, windowRequests: 7, inputItems: 72, turnLimit: 65, inputItemLimit: 50, unknown: privateValue}});
  r.observe('context-guard-account-observed', {requestId, accountFingerprint: 'ab0123456789cd12'});
  r.observe('context-guard-learned', {requestId, hardTurnLimit: 77, hardInputItemLimit: 69,
    accountFingerprint: 'ab0123456789cd12'});
  r.observe('context-guard-input-trimmed', {requestId, removed: 12, kept: 61});
  r.observe('response-incomplete', {requestId, reason: 'max_output_tokens', source: 'json',
    usage: {input_tokens: 1234, output_tokens: 817, total_tokens: 2051, reasoning_tokens: 701, raw: privateValue}});
  r.observe('request-finished', {requestId, outcome: 'failed'});
  r.observe('request-started', {requestId: 19, maxOutputTokens: null, filterRoute: privateValue});
  r.observe('response-incomplete', {requestId: 19, source: privateValue, reason: privateValue,
    usage: {input_tokens: privateValue, output_tokens: -1, reasoning_tokens: NaN}});
  const saved = JSON.stringify(r);
  assert.doesNotMatch(saved, /sensitive-fixture|ab0123456789cd12/);
  const restored = new Recorder();
  assert.ok(restored.hydrate(JSON.parse(saved)));
  for (const result of [r.snapshot(), restored.snapshot()]) {
    const [row, next] = result.recent;
    assert.equal(row.maxOutputTokens, 817);
    assert.equal(row.filterRoute, 'direct');
    assert.equal(row.context.inputItems, 72);
    assert.equal(row.context.turnLimit, 65);
    assert.equal(row.context.windowRequests, 7);
    assert.equal(row.context.hardTurnLimit, 77);
    assert.equal(row.context.hardInputItemLimit, 69);
    assert.equal(row.context.scope, 'channel');
    assert.equal(row.context.removed, 12);
    assert.equal(row.context.kept, 61);
    assert.deepEqual(row.incomplete, {source: 'json', reason: 'max_output_tokens',
      input: 1234, output: 817, total: 2051, reasoning: 701});
    assert.equal(next.maxOutputTokens, null);
    assert.equal(next.incomplete.output, null);
    assert.equal(result.totals.usageReports, 0);
    assert.doesNotMatch(JSON.stringify(result), /sensitive-fixture|ab0123456789cd12/);
  }
});

test('late Sub2API cost evidence survives snapshot, persistence and hydration without unknown fields', () => {
  const recorder = new Recorder();
  const requestId = 91;
  recorder.observe('request-started', {requestId, model: 'cost-fixture', filterRoute: 'direct'});
  recorder.observe('request-finished', {requestId, outcome: 'success', durationMs: 25});
  recorder.observe('cost-observed', {requestId, status: 'ready',
    cost: {actualCost: 0.0207846, totalCost: 0.0415692, accountCost: 0.0623538,
      accountRateMultiplier: 1.5, longContext: true, rawResponse: 'must-not-persist'}});
  const row = recorder.snapshot().recent[0];
  assert.deepEqual(row.cost, {
    actualCost: 0.0207846, totalCost: 0.0415692, accountCost: 0.0623538,
    accountRateMultiplier: 1.5, longContext: true
  });
  const persisted = JSON.stringify(recorder);
  assert.doesNotMatch(persisted, /must-not-persist|rawResponse/);
  const restored = new Recorder();
  assert.equal(restored.hydrate(JSON.parse(persisted)), true);
  assert.deepEqual(restored.snapshot().recent[0].cost, row.cost);
  restored.observe('cost-observed', {requestId, status: 'unavailable'});
  assert.equal(restored.snapshot().recent[0].cost, undefined);
  assert.equal(restored.snapshot().recent[0].costStatus, 'unavailable');
});

test('transport counters deduplicate failures and survive daily hydration without exposing data',()=>{
 const recorder=new Recorder();
 for (const [id,outcome] of [[1,'success'],[2,'failed'],[3,'canceled']]) {
  const data={requestId:id,kind:'transport',connectionPhase:'tls',privateText:'do-not-persist'};
  recorder.observe('request-started',data);recorder.observe('transport-error',data);recorder.observe('transport-error',data);
  if (id===2) {recorder.observe('retry-exhausted',data);recorder.observe('retry-exhausted',data);}
  else recorder.observe('retry-accepted',data);
  recorder.observe('request-finished',{requestId:id,outcome});
 }
 const saved=JSON.stringify(recorder);assert.doesNotMatch(saved,/do-not-persist/);
 const next=new Recorder();next.hydrate(JSON.parse(saved));const snapshot=next.snapshot(),m=snapshot.totals;
 assert.deepEqual([m.transportEvents,m.transportRequests,m.transportRecovered,m.transportExhausted,m.transportCanceled,m.transportFailed],[6,3,1,1,1,1]);
 assert.equal(snapshot.retry.transport.exhaustedRequests,1);
});

test('safe history compression and both fold phases survive restart',()=>{
 const rec=new Recorder(), requestId=22;
 rec.observe('request-started',{requestId,context:{inputItems:34,sentItems:15,originalBytes:10000}});
 rec.observe('compression-applied',{requestId,beforeBytes:10000,afterBytes:7000,savedBytes:3000,ccrReplacements:2,secret:'never-retain'});
 rec.observe('context-guard-input-trimmed',{requestId,removed:19,kept:15,mode:'verbatim',planned:true,partial:true,omitted:0,folded:3});
 rec.observe('context-guard-input-trimmed',{requestId,removed:3,kept:12,mode:'excerpts',retry:1,partial:3,omitted:2,folded:1});
 rec.observe('context-guard-token-rejected',{requestId,hardContextTokens:435});
 rec.observe('request-finished',{requestId,outcome:'failed'});
 const next=new Recorder();next.hydrate(JSON.parse(JSON.stringify(rec)));
 const ctx=next.snapshot().recent[0].context;
 assert.deepEqual([ctx.originalBytes,ctx.inputItems,ctx.sentItems,ctx.beforeBytes,ctx.afterBytes,ctx.savedBytes,ctx.ccrReplacements],[10000,34,12,10000,7000,3000,2]);
 assert.deepEqual([ctx.planned,ctx.reactive,ctx.partial,ctx.omitted,ctx.folded,ctx.removed,ctx.tokenRejected],[true,true,true,2,4,22,true]);
 assert.equal(ctx.partialCount,3);
 assert.doesNotMatch(JSON.stringify(rec),/never-retain/);
 assert.match(DASHBOARD_HTML,/原始输入/);
});

test('dashboard exposes local Codex learning evidence, channel capabilities and config drift', () => {
  assert.match(DASHBOARD_HTML, /id="observerCard"/);
  assert.match(DASHBOARD_HTML, /实时学习 · 本机 Codex 日志 → 渠道能力与限额/);
  assert.match(DASHBOARD_HTML, /本机 Codex 报错 ↔ 上游账号证据/);
  assert.match(DASHBOARD_HTML, /仅文本/);
  assert.match(DASHBOARD_HTML, /不支持原生压缩/);
  assert.match(DASHBOARD_HTML, /上游不支持原生压缩/);
  assert.match(DASHBOARD_HTML, /能力 400 重试恢复 \/ 失败/);
  assert.match(DASHBOARD_HTML, /本地 config\/accounts 未包含已观测渠道/);
  assert.match(DASHBOARD_HTML, /工具栏菜单 29|工具箱菜单 29/);
  assert.match(DASHBOARD_HTML, /renderObserver\(state && state\.observer, snapshot\)/);
  const ids = [...DASHBOARD_HTML.matchAll(/\sid="([^"]+)"/g)].map(match => match[1]);
  const duplicates = [...new Set(ids.filter((id, index) => ids.indexOf(id) !== index))];
  assert.deepEqual(duplicates, [], 'dashboard element ids must be unique');
  assert.match(DASHBOARD_HTML, /id="observerLinksTable"/);
  assert.match(DASHBOARD_HTML, /时间关联线索/);
  assert.doesNotMatch(DASHBOARD_HTML, /已归因上游账号/);
  assert.match(DASHBOARD_HTML, /observer\.lookbackHours/);
  assert.match(DASHBOARD_HTML, /窗口内留存/);
});

test('capability and native-compaction HTTP 400 outcomes persist without double counting retries', () => {
  const recorder = new Recorder();
  recorder.observe('request-started', {requestId: 1, model: 'm', streaming: true});
  recorder.observe('retry-scheduled', {requestId: 1, kind: 'transport', delayMs: 50});
  recorder.observe('retry-dispatched', {requestId: 1, kind: 'transport'});
  recorder.observe('capability-http400-retry', {requestId: 1, attempt: 2});
  recorder.observe('retry-accepted', {requestId: 1, retries: 2, status: 200});
  recorder.observe('request-finished', {requestId: 1, outcome: 'success'});
  const failed = new Recorder();
  failed.observe('request-started', {requestId: 2, model: 'm', streaming: true, nativeCompaction: true});
  failed.observe('retry-scheduled', {requestId: 2, kind: 'transport', delayMs: 50});
  failed.observe('retry-dispatched', {requestId: 2, kind: 'transport'});
  failed.observe('compaction-http400-retry', {requestId: 2, attempt: 2});
  failed.observe('request-finished', {requestId: 2, outcome: 'failed'});
  const snapshot = recorder.snapshot();
  assert.deepEqual([snapshot.recent[0].context.capabilityRetry, snapshot.recent[0].retries], [2, 1],
    'the custom marker reports attempt count without double-counting retry-scheduled');
  assert.deepEqual([snapshot.totals.capabilityRetryRequests, snapshot.totals.capabilityRetryRecovered,
    snapshot.totals.capabilityRetryFailed], [1, 1, 0]);
  assert.equal(snapshot.totals.retriesExecuted, 1);
  const second = failed.snapshot();
  assert.deepEqual([second.recent[0].context.compactionRetry, second.totals.compactionRetryRequests,
    second.totals.compactionRetryRecovered, second.totals.compactionRetryFailed], [2, 1, 0, 1]);
});

test('524 wait budget survives hydration without reporting a retry count limit', () => {
  const recorder = new Recorder();
  const data = {requestId: 52, kind:'transport', status:524, errorCode:'stream_incomplete', retries:0,
    maxRetries:20, waitBudgetExceeded:true, plannedWaitMs:120081, remainingWaitMs:120000, serverFloorMs:120000,
    outageExtraMs:0, privateText:'private-fixture'};
  for (const event of ['request-started','http-error','retry-exhausted','request-finished']) recorder.observe(event,data);
  const saved = JSON.stringify(recorder);
  assert.doesNotMatch(saved,/private-fixture/);
  const next = new Recorder(); next.hydrate(JSON.parse(saved));
  const row = next.snapshot().recent[0];
  assert.deepEqual(row.codes,['http_524']); assert.equal(row.retries,0);
  assert.deepEqual(row.retryStop,{reason:'wait_budget',plannedWaitMs:120081,remainingWaitMs:120000,serverFloorMs:120000,outageExtraMs:0});
  const log = formatLog({...data,event:'retry-exhausted',time:new Date().toISOString()});
  assert.match(log,/reason=wait_budget/); assert.doesNotMatch(log,/已用完|retry_limit/);
});


test('turn panel ignores stale probes and clears a loaded frame until service recovery',async()=>{
  const html=require('./dashboard.cjs');
  const script=html.slice(html.indexOf('  var TURN_WINDOW_URL = '),html.indexOf('  function esc(value) {'));
  const nodes=new Map(),pending=[],timeouts=[];
  const el=id=>{
    if(!nodes.has(id))nodes.set(id,{dataset:{},addEventListener(){},removeAttribute(key){delete this[key];}});
    return nodes.get(id);
  };
  const sandbox={el,AbortController,setInterval(){},setTimeout(fn,ms){timeouts.push({fn,ms});return timeouts.length;},
    clearTimeout(){},fetch:(url,options)=>new Promise((resolve,reject)=>pending.push({options,resolve,reject}))};
  const healthy=revision=>({ok:true,json:async()=>({ok:true,provider:'turn-window',uiRev:revision})});
  vm.runInNewContext(script,sandbox);
  const frame=el('turnWindowFrame');el('turnWindowDetails').open=true;
  const fresh=sandbox.updateTurnWindowPanel(true);
  pending[1].resolve(healthy('one'));assert.equal(await fresh,true);
  assert.equal(frame.dataset.loaded,'true');assert.ok(frame.src.endsWith('/'));
  pending[0].reject(new Error('old request'));await new Promise(resolve=>setImmediate(resolve));
  assert.equal(el('turnWindowDetails').hidden,false);
  const offline=sandbox.updateTurnWindowPanel(false);pending[2].resolve({ok:false});
  assert.equal(await offline,false);assert.equal(el('turnWindowDetails').hidden,true);
  assert.equal(frame.src,undefined);assert.notEqual(frame.dataset.loaded,'true');
  const back=sandbox.updateTurnWindowPanel(false);pending[3].resolve(healthy('two'));
  assert.equal(await back,true);assert.equal(frame.dataset.loaded,'true');assert.equal(frame.dataset.uiRev,'two');
  const next=sandbox.updateTurnWindowPanel(false);pending[4].resolve(healthy('three'));
  assert.equal(await next,true);assert.equal(frame.dataset.uiRev,'three');
  const slow=sandbox.updateTurnWindowPanel(false);
  assert.ok(timeouts.at(-1).ms>0 && timeouts.at(-1).ms<15000);timeouts.at(-1).fn();
  assert.equal(pending[5].options.signal.aborted,true);
  pending[5].reject(new Error('timeout'));assert.equal(await slow,false);
  assert.equal(frame.src,undefined);
});


test('learning table shows local errors without attribution and warns for stale or partial snapshots',()=>{
  const script=DASHBOARD_HTML.slice(DASHBOARD_HTML.indexOf('var OBS_KIND ='),DASHBOARD_HTML.indexOf('function svgOpen'));
  const nodes={},el=id=>nodes[id]??={style:{}};
  const scope={el,SHOW_CALLER:false,focusLearning:false,fmtInt:String,fmtClock:String,esc:s=>String(s).replaceAll('<','&lt;')};
  vm.runInNewContext(script,scope);
  const generatedAt='2026-01-01T01:23:45Z',snapshot={totals:{},generatedAt:'2026-01-02T01:23:45Z'};
  const observer={status:'ready',generatedAt,codexErrors:[{at:generatedAt,kind:'max_output_tokens',model:'demo',message:'private-body',session:'secret-name'}],
    sources:{codexSessions:{pendingFiles:1,pendingBytes:503}}};
  scope.renderObserver(observer,snapshot);assert.match(el('observerStatus').textContent,/快照过期/);
  assert.match(el('observerHint').textContent,/2026-01-01.*待续读.*503/);
  assert.match(el('observerLocalErrors').innerHTML,/demo.*单次输出未完成/);
  observer.codexErrors[0].responseUsage={input:321,output:700,total:1021,verifiedDelta:true};
  scope.renderObserver(observer,snapshot);
  assert.match(el('observerLocalErrors').innerHTML,/输入 321.*输出 700.*与累计差一致.*未推定输出预算/);
  assert.doesNotMatch(el('observerLocalErrors').innerHTML,/private-body|secret-name/);
  scope.renderObserver(observer,{...snapshot,generatedAt});assert.match(el('observerStatus').textContent,/待续读/);
  scope.renderObserver(null,snapshot);assert.doesNotMatch(el('observerLocalErrors').innerHTML,/demo/);
});


test('local compaction delivery persists separately from upstream retry success',()=>{
  const recorder=new Recorder();
  const send=(event,fields={})=>recorder.observe(event,{requestId:3,...fields});
  send('request-started',{nativeCompaction:true,model:'m'});
  send('transport-error',{stage:'before-headers',code:'ECONNRESET'});
  send('retry-scheduled',{kind:'transport',delayMs:100});send('retry-dispatched',{kind:'transport'});
  send('compaction-http400-retry',{attempt:1});send('retry-accepted',{retries:1,status:200});
  send('native-compaction-local-fallback');send('native-compaction-local-fallback');send('request-finished',{outcome:'success'});
  const copy=new Recorder();assert.equal(copy.hydrate(JSON.parse(JSON.stringify(recorder))),true);
  for(const current of [recorder,copy]){
    const {totals,recent,retry}=current.snapshot();
    assert.deepEqual([totals.success,totals.transportRecovered,totals.clientErrorsAvoided,totals.compactionRetryRecovered,totals.compactionRetryFailed,totals.compactionLocalDelivered],[1,0,0,0,0,1]);
    assert.equal(recent[0].context.compactionLocalFallback,true);assert.equal(recent[0].recovered,false);
    assert.equal(retry.transport.recoveredRequests,0);
  }
  send('request-started',{nativeCompaction:true});send('native-compaction-local-fallback');send('request-finished',{outcome:'canceled'});
  assert.equal(recorder.snapshot().totals.compactionLocalDelivered,1);
});


test('privacy counter includes delegated text without retaining identity or history',()=>{
  const recorder=new Recorder();
  for (const delegated of [undefined,4]) {
    const requestId=delegated||1;
    recorder.observe('request-started',{requestId,model:'fixture',context:{turns:1}});
    recorder.observe('history-privacy-applied',{requestId,results:1,calls:2,replies:3,delegated,extra:'discard-this'});
    recorder.observe('request-finished',{requestId,outcome:'success'});
    const saved=JSON.stringify(recorder);const next=new Recorder();next.hydrate(JSON.parse(saved));
    assert.equal(next.snapshot().recent.at(-1).context.privacyChanges,6+(delegated||0));
    assert.doesNotMatch(saved,/discard-this/);
  }
});


test('quality evidence retains only whitelisted facts after restart',()=>{
  const recorder=new Recorder();const requestId=88;
  recorder.observe('request-started',{requestId,model:'fixture',context:{turns:7,inputItems:42}});
  recorder.observe('turn-window-quality',{requestId,counts:{user:1,assistant:2,raw:'discard-this'},tools:0,
    missing:['tools','tool_calls','tools','discard-this'],body:'discard-this'});
  recorder.observe('request-finished',{requestId,outcome:'success'});
  const saved=JSON.stringify(recorder);assert.doesNotMatch(saved,/discard-this/);
  const next=new Recorder();next.hydrate(JSON.parse(saved));
  assert.deepEqual(next.snapshot().recent[0].context.quality,{counts:{user:1,assistant:2},tools:0,missing:['tools','tool_calls']});
  assert.match(DASHBOARD_HTML,/质量检查/);
});


test('whole request retry sizes survive refresh, stay separate from photos and count confirmed recovery only',()=>{
  const recorder=new Recorder();
  const emit=(event,data={})=>recorder.observe(event,{requestId:55,...data});
  emit('request-started',{model:'body-test'});
  emit('http-error',{status:413,errorCode:'request_body_limit',limitBytes:401,requestBytes:999});
  emit('request-body-limit-retry',{limitBytes:401,previousBytes:999,requestBytes:384,raw:'never-public'});
  emit('retry-accepted',{status:200,retries:1});
  emit('request-finished',{outcome:'success'});
  const reloaded=new Recorder();const saved=JSON.stringify(recorder);
  assert.ok(!saved.includes('never-public'));assert.ok(reloaded.hydrate(JSON.parse(saved)));
  for(const item of [recorder,reloaded]) {
    const report=item.snapshot();const request=report.recent[0];
    assert.equal(report.totals.retriesExecuted,1);assert.equal(request.recovered,true);
    assert.deepEqual(request.kinds,['requestBody']);assert.equal(request.context.imageCount,null);
    assert.equal(request.context.bodyBefore,999);assert.equal(request.context.bodyAfter,384);assert.equal(request.context.bodyLimit,401);
  }
});


test('whole request diagnostics have distinct local log and dashboard labels',()=>{
  const log=formatLog({event:'request-body-limit-retry',previousBytes:999,requestBytes:384,limitBytes:401,raw:'not-public'});
  assert.match(log,/999->384/);assert.match(log,/保留原图/);assert.doesNotMatch(log,/not-public/);
  assert.match(formatLog({event:'http-error',errorCode:'official_cpa_runtime_update_in_progress'}),/运行时正在更新/);
  assert.match(DASHBOARD_HTML,/整份请求体上限/);assert.match(DASHBOARD_HTML,/无损精简/);
});
