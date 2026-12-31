'use strict';

const {test} = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const {Sub2apiCostTracker, normalizeUsageCost, normalizeCorrelationId} = require('./sub2api-costs.cjs');
const {makeProxy} = require('./proxy.cjs');
const {listenTestServer} = require('./test-loopback.cjs');

const owner = {userId: 1, keyId: 35};
const correlationId = 'client:test-cost-request';
const usageRow = {
  request_id: correlationId, user_id: 1, api_key_id: 35,
  actual_cost: 0.0207846, total_cost: 0.0415692, account_stats_cost: 0.0415692,
  account_rate_multiplier: 1.5, long_context_billing_applied: false
};

async function waitFor(predicate, timeoutMs = 1500) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise(resolve => setTimeout(resolve, 5));
  }
  throw new Error('Timed out waiting for the test condition.');
}

test('usage cost sums only the exact request and verified owner', () => {
  const result = normalizeUsageCost([
    usageRow,
    {...usageRow, actual_cost: 0.01, total_cost: 0.02, account_stats_cost: null, account_rate_multiplier: 2,
      long_context_billing_applied: true},
    {...usageRow, request_id: 'client:someone-else', actual_cost: 999},
    {...usageRow, user_id: 2, actual_cost: 999},
    {...usageRow, api_key_id: 36, actual_cost: 999}
  ], owner, correlationId);
  assert.deepEqual(result, {
    actualCost: 0.0207846 + 0.01,
    totalCost: 0.0415692 + 0.02,
    accountCost: 0.0415692 * 1.5 + 0.02 * 2,
    longContext: true
  });
  assert.equal(normalizeUsageCost([usageRow], owner, 'client:wrong'), null);
  assert.equal(normalizeCorrelationId('client:ok'), 'client:ok');
  assert.equal(normalizeCorrelationId('bad value'), null);
  assert.equal(normalizeCorrelationId('x'.repeat(257)), null);
});

test('cost tracker queries the admin usage API with request, user and API key filters', async t => {
  const calls = [];
  const observed = [];
  const tracker = new Sub2apiCostTracker({
    origin: 'http://sub2api:8080',
    adminKey: 'test-admin-key',
    directory: {lookupTenant: () => owner},
    observe: value => observed.push(value),
    fetchImpl: async (url, init) => {
      calls.push({url: String(url), headers: init.headers});
      return {ok: true, status: 200, json: async () => ({code: 0, data: {items: [usageRow]}})};
    },
    initialDelayMs: 0,
    retryDelaysMs: [0]
  });
  t.after(() => tracker.stop());
  assert.equal(tracker.begin({requestId: 17, correlationId, tenantId: 'tenant-a'}), true);
  assert.equal(tracker.finish({requestId: 17, outcome: 'success'}), true);
  await waitFor(() => observed.length === 1);
  assert.equal(calls.length, 1);
  const url = new URL(calls[0].url);
  assert.equal(url.pathname, '/api/v1/admin/usage');
  assert.equal(url.searchParams.get('request_id'), correlationId);
  assert.equal(url.searchParams.get('user_id'), '1');
  assert.equal(url.searchParams.get('api_key_id'), '35');
  assert.equal(calls[0].headers['x-api-key'], 'test-admin-key');
  assert.deepEqual(observed[0], {
    requestId: 17,
    status: 'ready',
    cost: {
      actualCost: 0.0207846, totalCost: 0.0415692,
      accountCost: 0.0415692 * 1.5
    }
  });
  assert.equal(tracker.pending.size, 0);
});

test('cost tracker retries delayed usage and gives up without affecting forwarding', async t => {
  let calls = 0;
  const observed = [];
  const tracker = new Sub2apiCostTracker({
    origin: 'http://sub2api:8080',
    adminKey: 'test-admin-key',
    directory: {lookupTenant: () => owner},
    observe: value => observed.push(value),
    fetchImpl: async () => {
      calls++;
      return {ok: true, status: 200,
        json: async () => ({code: 0, data: {items: calls === 1 ? [] : [usageRow]}})};
    },
    initialDelayMs: 0,
    retryDelaysMs: [1, 1]
  });
  t.after(() => tracker.stop());
  tracker.begin({requestId: 18, correlationId, tenantId: 'tenant-a'});
  tracker.finish({requestId: 18, outcome: 'success'});
  await waitFor(() => observed.length === 1);
  assert.equal(calls, 2);
  assert.equal(observed[0].status, 'ready');

  const unavailable = [];
  const unmapped = new Sub2apiCostTracker({
    origin: 'http://sub2api:8080',
    adminKey: 'test-admin-key',
    directory: {lookupTenant: () => null},
    observe: value => unavailable.push(value),
    fetchImpl: async () => { throw new Error('must not be called'); },
    initialDelayMs: 0,
    retryDelaysMs: [1]
  });
  t.after(() => unmapped.stop());
  unmapped.begin({requestId: 19, correlationId, tenantId: 'tenant-unknown'});
  unmapped.finish({requestId: 19, outcome: 'success'});
  await waitFor(() => unavailable.length === 1);
  assert.deepEqual(unavailable[0], {requestId: 19, status: 'unavailable'});
  assert.equal(unmapped.pending.size, 0);
});

test('proxy exposes request correlation and finish hooks without changing a client request id', async t => {
  const upstreamHeaders = [];
  const upstream = http.createServer(async (req, res) => {
    for await (const _chunk of req) { /* consume the body */ }
    upstreamHeaders.push(req.headers['x-request-id']);
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end('event: response.completed\ndata: {"response":{"id":"resp_cost","status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}\n\n');
  });
  const upstreamOrigin = await listenTestServer(upstream);
  const correlations = [], finished = [];
  const proxy = makeProxy({
    getUpstream: () => upstreamOrigin,
    ensureCorrelationId: true,
    onRequestCorrelation: info => correlations.push(info),
    onRequestFinished: info => finished.push(info)
  });
  const origin = await listenTestServer(proxy);
  t.after(async () => {
    proxy.closeAllConnections?.();
    upstream.closeAllConnections?.();
    await Promise.all([
      new Promise(resolve => proxy.close(resolve)),
      new Promise(resolve => upstream.close(resolve))
    ]);
  });
  const body = JSON.stringify({model: 'offline-only', stream: true, store: false, input: 'test'});
  const response = await fetch(origin + '/responses', {
    method: 'POST', headers: {'content-type': 'application/json', 'x-request-id': correlationId}, body
  });
  assert.equal(response.status, 200);
  await response.text();
  await waitFor(() => finished.length === 1);
  assert.equal(upstreamHeaders[0], correlationId);
  assert.equal(correlations[0].correlationId, correlationId);
  assert.equal(correlations[0].requestId, finished[0].requestId);

  const generated = await fetch(origin + '/responses', {
    method: 'POST', headers: {'content-type': 'application/json'}, body
  });
  assert.equal(generated.status, 200);
  await generated.text();
  await waitFor(() => finished.length === 2);
  assert.match(upstreamHeaders[1], /^cpa-filter-[0-9a-f]{32}$/);
  assert.equal(correlations[1].correlationId, upstreamHeaders[1]);
});
