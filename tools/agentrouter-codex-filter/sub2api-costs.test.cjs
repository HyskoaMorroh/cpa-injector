'use strict';

const {test} = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const {Sub2apiCostTracker, normalizeUsageCost, normalizeCorrelationId,
  normalizeUsageRequestIds, combineCosts} = require('./sub2api-costs.cjs');
const {makeProxy} = require('./proxy.cjs');
const {listenTestServer} = require('./test-loopback.cjs');

const owner = {userId: 1, keyId: 35};
const clientRequestId = 'test-cost-request';
const correlationId = 'client:' + clientRequestId;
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
  assert.deepEqual(normalizeUsageRequestIds([clientRequestId, clientRequestId, 'client:already']),
    [correlationId, 'client:already']);
  assert.deepEqual(combineCosts([
    {actualCost: 0.1, totalCost: 0.2, accountCost: 0.3},
    {actualCost: 0.2, totalCost: 0.4, accountCost: 0.5, longContext: true}
  ]), {actualCost: 0.30000000000000004, totalCost: 0.6000000000000001, accountCost: 0.8, longContext: true});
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
  assert.equal(tracker.finish({requestId: 17, tenantId: 'tenant-a',
    clientRequestIds: [clientRequestId]}), true);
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
  tracker.finish({requestId: 18, tenantId: 'tenant-a', clientRequestIds: [clientRequestId]});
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
  unmapped.finish({requestId: 19, tenantId: 'tenant-unknown', clientRequestIds: [clientRequestId]});
  await waitFor(() => unavailable.length === 1);
  assert.deepEqual(unavailable[0], {requestId: 19, status: 'unavailable'});
  assert.equal(unmapped.pending.size, 0);
});

test('cost tracker sums each billed Sub2API attempt and tolerates an unbilled failed attempt', async t => {
  const observed = [];
  const queried = [];
  const tracker = new Sub2apiCostTracker({
    origin: 'http://sub2api:8080',
    adminKey: 'test-admin-key',
    directory: {lookupTenant: () => owner},
    observe: value => observed.push(value),
    fetchImpl: async (url, init) => {
      const requestId = new URL(url).searchParams.get('request_id');
      queried.push(requestId);
      const items = requestId === 'client:attempt-a'
        ? [{...usageRow, request_id: requestId, actual_cost: 0.1, total_cost: 0.2, account_stats_cost: 0.2}]
        : requestId === 'client:attempt-b'
          ? [{...usageRow, request_id: requestId, actual_cost: 0.3, total_cost: 0.4, account_stats_cost: 0.4}]
          : [];
      return {ok: true, status: 200, json: async () => ({code: 0, data: {items}})};
    },
    initialDelayMs: 0,
    retryDelaysMs: [1]
  });
  t.after(() => tracker.stop());
  tracker.finish({requestId: 20, tenantId: 'tenant-a',
    clientRequestIds: ['attempt-a', 'attempt-b', 'attempt-not-billed']});
  await waitFor(() => observed.length === 1, 2500);
  assert.deepEqual([...new Set(queried)].sort(), [
    'client:attempt-a', 'client:attempt-b', 'client:attempt-not-billed']);
  assert.equal(observed[0].status, 'ready');
  assert.equal(observed[0].cost.actualCost, 0.4);
  assert.equal(observed[0].cost.totalCost, 0.6000000000000001);
  assert.ok(Math.abs(observed[0].cost.accountCost - 0.9) < 1e-12);
});

test('proxy captures Sub2API response client request ids and reports them on finish', async t => {
  const upstreamHeaders = [];
  let attempts = 0;
  const upstream = http.createServer(async (req, res) => {
    for await (const _chunk of req) { /* consume the body */ }
    upstreamHeaders.push(req.headers['x-request-id']);
    attempts++;
    res.writeHead(200, {'content-type': 'text/event-stream', 'x-client-request-id': 'sub2api-attempt-' + attempts});
    res.end('event: response.completed\ndata: {"response":{"id":"resp_cost","status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}\n\n');
  });
  const upstreamOrigin = await listenTestServer(upstream);
  const finished = [];
  const proxy = makeProxy({
    getUpstream: () => upstreamOrigin,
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
  assert.deepEqual(finished[0].clientRequestIds, ['sub2api-attempt-1']);

  const generated = await fetch(origin + '/responses', {
    method: 'POST', headers: {'content-type': 'application/json'}, body
  });
  assert.equal(generated.status, 200);
  await generated.text();
  await waitFor(() => finished.length === 2);
  assert.equal(upstreamHeaders[1], undefined);
  assert.deepEqual(finished[1].clientRequestIds, ['sub2api-attempt-2']);
  assert.notEqual(finished[1].requestId, finished[0].requestId);
});
