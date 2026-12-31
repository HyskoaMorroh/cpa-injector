'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {Recorder, TTFB_BUCKETS, TOTAL_BUCKETS, localDate} = require('./metrics.cjs');
const {TenantRecorderRouter, mergeSnapshots, emptySnapshot} = require('./tenant-metrics.cjs');

// Opaque tenant IDs look like SHA-256(API key); no raw credential appears here.
const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const C = 'c'.repeat(64);
const D = 'd'.repeat(64);
const E = 'e'.repeat(64);
const ANON = 'anonymous';
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

function makeRouter(options = {}) {
  const globalRecorder = options.globalRecorder || new Recorder();
  const logs = [];
  const router = new TenantRecorderRouter({
    globalRecorder,
    maxTenantRecorders: options.maxTenantRecorders,
    maxRequestOwners: options.maxRequestOwners,
    isKnownTenant: options.isKnownTenant,
    log: (...args) => logs.push(args)
  });
  return {router, globalRecorder, logs};
}

function startRequest(router, requestId, tenantId, data = {}) {
  router.resolve({requestId, tenantId});
  router.observe('request-started', {requestId, model: 'gpt-test', ...data});
}

function finishRequest(router, requestId, outcome = 'success', data = {}) {
  router.observe('request-finished', {requestId, outcome, durationMs: 10, ...data});
}

function seriesSum(snapshot, field) {
  return snapshot.series.reduce((total, row) => total + (Number.isFinite(row[field]) ? row[field] : 0), 0);
}

test('router fans out to global and only the owning tenant; own views are strict', async () => {
  const {router, logs} = makeRouter();
  const sensitive = {authorization: 'Bearer sk-secret-123', email: 'alice@example.com'};

  // Tenant A: retry, then success.
  router.resolve({requestId: 'a1', tenantId: A});
  router.observe('request-started', {requestId: 'a1', model: 'gpt-5.1', streaming: true, requestBytes: 128, ...sensitive});
  router.observe('filtered', Object.freeze({requestId: 'a1', kept: 2, removed: 1, removedItemIds: 1}));
  router.observe('http-error', {requestId: 'a1', status: 429, errorCode: 'rate_limit', kind: 'rateLimit'});

  await sleep(15);

  // Tenant B: request that eventually fails.
  router.resolve({requestId: 'b1', tenantId: B});
  router.observe('request-started', {requestId: 'b1', model: 'gpt-5.1-mini', streaming: false, requestBytes: 64});

  // Anonymous caller: owner label only, never a tenant recorder.
  router.resolve({requestId: 'n1', tenantId: ANON});
  router.observe('request-started', {requestId: 'n1', model: 'gpt-5.1'});

  // While requests are in flight: labels and active/recent ordering.
  assert.equal(router.requestTenant('a1'), A);
  assert.equal(router.requestTenant('b1'), B);
  assert.equal(router.requestTenant('n1'), ANON);
  const activeOwn = router.snapshotOwn([B, A]);
  assert.deepEqual(activeOwn.active.map(row => row.id), ['a1', 'b1'], 'active rows sort by startedAt');
  assert.deepEqual(activeOwn.recent.map(row => row.id), ['a1', 'b1'], 'recent rows sort by startTs');
  assert.equal(router.requestTenant('not-seen'), null);

  // Remaining events.
  router.observe('retry-scheduled', {requestId: 'a1', kind: 'rateLimit', delayMs: 250});
  router.observe('retry-dispatched', {requestId: 'a1', kind: 'rateLimit'});
  router.observe('retry-accepted', {requestId: 'a1', kind: 'rateLimit'});
  router.observe('forwarded', {requestId: 'a1', status: 200, ttfbMs: 120, streaming: true});
  router.observe('response-usage', {requestId: 'a1', usage: {
    input_tokens: 100, output_tokens: 20,
    input_tokens_details: {cached_tokens: 10}, output_tokens_details: {reasoning_tokens: 5}}});

  router.observe('forwarded', {requestId: 'b1', status: 502, ttfbMs: 80, streaming: false});
  router.observe('response-usage', {requestId: 'b1', usage: {input_tokens: 30, output_tokens: 7}});
  router.observe('http-error', {requestId: 'b1', status: 502, errorCode: 'bad_gateway', kind: 'upstream'});

  router.observe('response-usage', {requestId: 'n1', usage: {input_tokens: 5, output_tokens: 2}});

  router.observe('request-finished', {requestId: 'a1', outcome: 'success', durationMs: 900});
  router.observe('request-finished', {requestId: 'b1', outcome: 'failed', durationMs: 500});
  router.observe('request-finished', {requestId: 'n1', outcome: 'success', durationMs: 50});

  // Unknown request: never resolved, global-only.
  router.observe('request-started', {requestId: 'g1', model: 'gpt-5.1'});
  router.observe('request-finished', {requestId: 'g1', outcome: 'success', durationMs: 60});

  // Invalid tenant ID: no tenant recorder, no owner label, global-only.
  assert.equal(router.resolve({requestId: 'bad1', tenantId: ''}), null);
  router.observe('request-started', {requestId: 'bad1', model: 'gpt-5.1'});
  router.observe('request-finished', {requestId: 'bad1', outcome: 'success', durationMs: 70});
  assert.equal(router.requestTenant('bad1'), null);
  assert.equal(router.requestTenant('g1'), null);
  assert.equal(router.requestTenant('n1'), ANON, 'anonymous label survives completion');

  // Only A and B own recorders; happy-path observation never logs.
  assert.deepEqual(router.tenantIds().sort(), [A, B].sort());
  assert.equal(router.tenantCount(), 2);
  assert.equal(logs.length, 0);

  const ownA = router.snapshotOwn([A]);
  assert.equal(ownA.totals.requests, 1);
  assert.equal(ownA.totals.success, 1);
  assert.equal(ownA.totals.failed, 0);
  assert.equal(ownA.totals.filteredRequests, 1);
  assert.equal(ownA.totals.reasoningKept, 2);
  assert.equal(ownA.totals.reasoningRemoved, 1);
  assert.equal(ownA.totals.itemIdsRemoved, 1);
  assert.equal(ownA.totals.retriesExecuted, 1);
  assert.equal(ownA.totals.retryWaitMs, 250);
  assert.equal(ownA.totals.clientErrorsAvoided, 1);
  assert.equal(ownA.totals.inputTokens, 100);
  assert.equal(ownA.totals.outputTokens, 20);
  assert.equal(ownA.totals.cachedTokens, 10);
  assert.equal(ownA.totals.usageReports, 1);
  assert.equal(ownA.totals.ttfbMs, 120);
  assert.equal(ownA.totals.ttfbSamples, 1);
  assert.deepEqual(ownA.retry.rateLimit, {scheduled: 1, executed: 1, recoveredRequests: 1,
    exhaustedRequests: 0, waitMs: 250});
  assert.equal(ownA.retry.transport.scheduled, 0);
  assert.deepEqual(ownA.errorsByCode, {rate_limit: 1});
  assert.deepEqual(ownA.errorsByKind, {rateLimit: 1});
  assert.deepEqual(ownA.active, []);
  assert.deepEqual(ownA.recent.map(row => row.id), ['a1']);
  assert.equal(ownA.recent[0].outcome, 'success');
  assert.equal(ownA.recent[0].durationMs, 900);
  assert.equal(ownA.recent[0].status, 200);
  assert.equal(ownA.recent[0].ttfbMs, 120);
  assert.equal(ownA.recent[0].retries, 1);
  assert.deepEqual(ownA.recent[0].kinds, ['rateLimit']);
  assert.deepEqual(ownA.recent[0].codes, ['rate_limit']);
  assert.deepEqual(ownA.recent[0].tokens, {input: 100, output: 20, cached: 10});
  assert.equal(ownA.recent[0].reasoningTokens, 5);
  assert.equal(seriesSum(ownA, 'started'), 1);
  assert.equal(seriesSum(ownA, 'success'), 1);
  assert.equal(seriesSum(ownA, 'failed'), 0);
  assert.equal(seriesSum(ownA, 'retries'), 1);
  assert.equal(seriesSum(ownA, 'ttfbMs'), 120);
  assert.equal(seriesSum(ownA, 'totalMs'), 900);
  assert.equal(seriesSum(ownA, 'inputTokens'), 100);
  assert.equal(seriesSum(ownA, 'outputTokens'), 20);
  assert.deepEqual(ownA.ttfb.bounds, TTFB_BUCKETS);
  assert.equal(ownA.ttfb.counts[0], 1);
  assert.equal(ownA.total.counts[0], 1);
  assert.equal(ownA.totalFailed.counts[0], 0);
  assert.ok(!JSON.stringify(ownA).includes('b1'));
  assert.ok(!JSON.stringify(ownA).includes('n1'));
  assert.ok(!JSON.stringify(ownA).includes('sk-secret-123'));

  const ownB = router.snapshotOwn([B]);
  assert.equal(ownB.totals.requests, 1);
  assert.equal(ownB.totals.success, 0);
  assert.equal(ownB.totals.failed, 1);
  assert.equal(ownB.totals.filteredRequests, 0);
  assert.equal(ownB.totals.clientErrorsAvoided, 0);
  assert.equal(ownB.totals.inputTokens, 30);
  assert.equal(ownB.totals.outputTokens, 7);
  assert.equal(ownB.totals.cachedTokens, 0);
  assert.equal(ownB.totals.usageReports, 1);
  assert.equal(ownB.totals.ttfbMs, 80);
  assert.equal(ownB.totals.ttfbSamples, 1);
  assert.deepEqual(ownB.errorsByCode, {bad_gateway: 1});
  assert.deepEqual(ownB.errorsByKind, {upstream: 1});
  assert.deepEqual(ownB.retry.rateLimit, {scheduled: 0, executed: 0, recoveredRequests: 0, exhaustedRequests: 0, waitMs: 0});
  assert.deepEqual(ownB.active, []);
  assert.deepEqual(ownB.recent.map(row => row.id), ['b1']);
  assert.equal(ownB.recent[0].outcome, 'failed');
  assert.equal(ownB.recent[0].durationMs, 500);
  assert.equal(ownB.recent[0].status, 502);
  assert.equal(ownB.recent[0].retries, 0);
  assert.deepEqual(ownB.recent[0].kinds, []);
  assert.deepEqual(ownB.recent[0].codes, ['bad_gateway']);
  assert.deepEqual(ownB.recent[0].tokens, {input: 30, output: 7, cached: 0});
  assert.equal(seriesSum(ownB, 'started'), 1);
  assert.equal(seriesSum(ownB, 'failed'), 1);
  assert.equal(seriesSum(ownB, 'totalMs'), 0);
  assert.equal(ownB.ttfb.counts[0], 1);
  assert.equal(ownB.total.counts[0], 0);
  assert.equal(ownB.totalFailed.counts[0], 1);
  assert.ok(!JSON.stringify(ownB).includes('a1'));

  // Merge across both tenants, with duplicates/anonymous/unknown/invalid IDs ignored.
  const merged = router.snapshotOwn([A, B, A, ANON, '', null, 'missing', 42]);
  assert.equal(merged.totals.requests, 2);
  assert.equal(merged.totals.success, 1);
  assert.equal(merged.totals.failed, 1);
  assert.equal(merged.totals.filteredRequests, 1);
  assert.equal(merged.totals.inputTokens, 130);
  assert.equal(merged.totals.outputTokens, 27);
  assert.equal(merged.totals.cachedTokens, 10);
  assert.equal(merged.totals.usageReports, 2);
  assert.equal(merged.totals.ttfbMs, 200);
  assert.equal(merged.totals.ttfbSamples, 2);
  assert.deepEqual(merged.errorsByCode, {rate_limit: 1, bad_gateway: 1});
  assert.deepEqual(merged.errorsByKind, {rateLimit: 1, upstream: 1});
  assert.deepEqual(merged.retry.rateLimit, {scheduled: 1, executed: 1, recoveredRequests: 1,
    exhaustedRequests: 0, waitMs: 250});
  assert.deepEqual(merged.retry.resource, {scheduled: 0, executed: 0, recoveredRequests: 0, exhaustedRequests: 0, waitMs: 0});
  assert.deepEqual(merged.active, []);
  assert.deepEqual(merged.recent.map(row => row.id), ['a1', 'b1']);
  assert.equal(merged.ttfb.counts[0], 2);
  assert.equal(merged.total.counts[0], 1);
  assert.equal(merged.totalFailed.counts[0], 1);
  assert.equal(seriesSum(merged, 'started'), 2);
  assert.equal(seriesSum(merged, 'success'), 1);
  assert.equal(seriesSum(merged, 'failed'), 1);
  assert.equal(seriesSum(merged, 'inputTokens'), 130);
  assert.equal(seriesSum(merged, 'outputTokens'), 27);

  // No match -> valid empty Recorder-shaped snapshot, and never a recorder.
  for (const ids of [[ANON], ['missing'], [], [null, 42, '', '  ', ANON]]) {
    const empty = router.snapshotOwn(ids);
    assert.equal(empty.totals.requests, 0);
    assert.deepEqual(empty.series, []);
    assert.deepEqual(empty.active, []);
    assert.deepEqual(empty.recent, []);
    assert.equal(empty.retry.rateLimit.scheduled, 0);
    assert.equal(empty.ttfb.counts.length, TTFB_BUCKETS.length + 1);
    assert.equal(empty.totalFailed.counts.length, TOTAL_BUCKETS.length + 1);
    assert.equal(empty.date, localDate());
    assert.equal(empty.version, 0);
    assert.equal(empty.uptimeMs, 0);
  }
  assert.deepEqual(router.tenantIds().sort(), [A, B].sort(), 'own views never create recorders');

  // Global contains everything, including anonymous/invalid/unknown traffic.
  const global = router.snapshot();
  const all = router.snapshotAll();
  assert.equal(global.totals.requests, 5);
  assert.equal(all.totals.requests, 5);
  assert.equal(global.totals.success, 4);
  assert.equal(global.totals.failed, 1);
  assert.equal(global.totals.filteredRequests, 1);
  assert.equal(global.totals.inputTokens, 135);
  assert.equal(global.totals.outputTokens, 29);
  assert.equal(global.totals.cachedTokens, 10);
  assert.equal(global.totals.usageReports, 3);
  assert.equal(global.totals.ttfbMs, 200);
  assert.equal(global.totals.ttfbSamples, 2);
  assert.equal(global.totals.retryWaitMs, 250);
  assert.equal(global.totals.retriesExecuted, 1);
  assert.equal(global.totals.clientErrorsAvoided, 1);
  assert.deepEqual(global.errorsByCode, {rate_limit: 1, bad_gateway: 1});
  assert.deepEqual(global.errorsByKind, {rateLimit: 1, upstream: 1});
  assert.equal(global.active.length, 0);
  assert.deepEqual(global.recent.map(row => row.id), ['a1', 'b1', 'n1', 'g1', 'bad1']);
  assert.equal(global.ttfb.counts[0], 2);
  assert.equal(global.total.counts[0], 4);
  assert.equal(global.totalFailed.counts[0], 1);
  assert.equal(seriesSum(global, 'started'), 5);
  assert.equal(seriesSum(global, 'success'), 4);
  assert.equal(seriesSum(global, 'failed'), 1);
  assert.equal(seriesSum(global, 'inputTokens'), 135);
  assert.equal(seriesSum(global, 'outputTokens'), 29);
  assert.equal(global.date, localDate());
  assert.equal(all.date, localDate());
});

test('resolve validates attribution and owner maps are FIFO-bounded', () => {
  const {router} = makeRouter();
  assert.equal(router.resolve(), null);
  assert.equal(router.resolve(null), null);
  assert.equal(router.resolve({requestId: 'invalid1', tenantId: ''}), null);
  assert.equal(router.resolve({requestId: 'invalid1', tenantId: '   '}), null);
  assert.equal(router.resolve({requestId: 'invalid1', tenantId: 42}), null);
  assert.equal(router.resolve({requestId: 'invalid1', tenantId: {hash: A}}), null);
  assert.equal(router.resolve({requestId: 'invalid1', tenantId: null}), null);
  assert.equal(router.resolve({requestId: 'invalid1', tenantId: undefined}), null);
  assert.equal(router.resolve({requestId: 'invalid1'}), null);
  assert.equal(router.resolve({tenantId: A}), null);
  assert.equal(router.resolve({requestId: '', tenantId: A}), null);
  router.observe('request-started', {requestId: 'invalid1', model: 'gpt-test'});
  assert.equal(router.requestTenant('invalid1'), null);
  assert.equal(router.tenantCount(), 0, 'invalid tenant IDs never create a recorder');
  assert.equal(router.snapshotOwn([A]).totals.requests, 0);

  assert.equal(router.resolve({requestId: 'anon-1', tenantId: ANON}), ANON);
  assert.equal(router.requestTenant('anon-1'), ANON);
  assert.equal(router.tenantCount(), 0, 'anonymous never creates a recorder');

  const bounded = makeRouter({maxRequestOwners: 2, maxTenantRecorders: 10}).router;
  for (const [requestId, tenantId] of [['r1', A], ['r2', B], ['r3', A]]) {
    assert.equal(bounded.resolve({requestId, tenantId}), tenantId);
  }
  assert.equal(bounded.activeOwners.size, 2);
  assert.equal(bounded.recentOwners.size, 2);
  assert.equal(bounded.requestTenant('r1'), null, 'oldest owner is evicted FIFO');
  assert.equal(bounded.requestTenant('r2'), B);
  assert.equal(bounded.requestTenant('r3'), A);

  bounded.observe('request-started', {requestId: 'r2', model: 'gpt-test'});
  bounded.observe('request-started', {requestId: 'r3', model: 'gpt-test'});
  bounded.observe('request-finished', {requestId: 'r2', outcome: 'success', durationMs: 5});
  bounded.observe('request-finished', {requestId: 'r3', outcome: 'success', durationMs: 5});
  assert.equal(bounded.snapshotOwn([A]).totals.requests, 1);
  assert.equal(bounded.snapshotOwn([B]).totals.requests, 1);
  assert.equal(bounded.requestTenant('r2'), B, 'finished request stays labelled until FIFO eviction');

  bounded.resolve({requestId: 'r4', tenantId: C});
  assert.equal(bounded.requestTenant('r2'), null, 'recent owner map is FIFO-bounded too');
  assert.equal(bounded.requestTenant('r3'), A);
  assert.equal(bounded.requestTenant('r4'), C);
  assert.equal(bounded.snapshotOwn([A, B]).totals.requests, 2);
});

test('request-finished reaches the tenant before cleanup; only late cost evidence follows the retained owner', () => {
  const backing = new Recorder();
  const seen = [];
  const globalRecorder = {
    observe(event, data) {
      seen.push(event);
      return backing.observe(event, data);
    },
    snapshot() {
      return backing.snapshot();
    }
  };
  const {router, logs} = makeRouter({globalRecorder});
  router.resolve({requestId: 'a1', tenantId: A});
  router.observe('request-started', Object.freeze({requestId: 'a1', model: 'gpt-5.1'}));
  router.observe('response-usage', {requestId: 'a1', usage: {input_tokens: 11, output_tokens: 2}});
  assert.equal(router.requestTenant('a1'), A);
  assert.equal(router.activeOwners.has('a1'), true);

  router.observe('request-finished', {requestId: 'a1', outcome: 'success', durationMs: 20});
  assert.equal(router.activeOwners.has('a1'), false, 'active owner removed after routing');
  assert.equal(router.requestTenant('a1'), A, 'recent owner retained for labels');
  let own = router.snapshotOwn([A]);
  assert.equal(own.totals.requests, 1);
  assert.equal(own.totals.success, 1, 'tenant received request-finished before cleanup');
  assert.equal(own.active.length, 0);
  assert.equal(own.recent[0].outcome, 'success');
  let global = router.snapshot();
  assert.equal(global.totals.success, 1);

  // Late events for the finished request must not touch the tenant Recorder.
  router.observe('response-usage', {requestId: 'a1', usage: {input_tokens: 999, output_tokens: 999}});
  router.observe('http-error', {requestId: 'a1', status: 500, errorCode: 'late_error', kind: 'other'});
  router.observe('request-finished', {requestId: 'a1', outcome: 'failed', durationMs: 30});

  own = router.snapshotOwn([A]);
  assert.equal(own.totals.inputTokens, 11);
  assert.equal(own.totals.outputTokens, 2);
  assert.equal(own.totals.success, 1);
  assert.equal(own.totals.failed, 0);
  assert.deepEqual(own.errorsByCode, {});
  assert.equal(own.recent.length, 1);
  assert.equal(own.recent[0].outcome, 'success');

  global = router.snapshot();
  assert.equal(global.totals.inputTokens, 1010, 'late usage still updates global');
  assert.equal(global.totals.outputTokens, 1001);
  assert.equal(global.totals.success, 1);
  assert.equal(global.totals.failed, 1, 'late finish still updates global');
  assert.equal(global.totals.requests, 1);
  assert.deepEqual(global.errorsByCode, {late_error: 1});
  assert.equal(global.recent.length, 1);
  assert.equal(global.recent[0].outcome, 'success', 'Recorder never rewrites a finished row');
  assert.equal(global.totalFailed.counts[0], 1);
  // Sub2API billing rows are written after the response. That one late event
  // may update the tenant row while the recent owner is still retained.
  router.observe('cost-observed', {requestId: 'a1', status: 'ready',
    cost: {actualCost: 0.012345, totalCost: 0.02469}});
  own = router.snapshotOwn([A]);
  assert.equal(own.recent[0].cost.actualCost, 0.012345);
  global = router.snapshot();
  assert.equal(global.recent[0].cost.actualCost, 0.012345);
  // Global received each event exactly once.
  assert.deepEqual(seen, ['request-started', 'response-usage', 'request-finished',
    'response-usage', 'http-error', 'request-finished', 'cost-observed']);
  assert.equal(logs.length, 0);
});

test('numeric request IDs are attributed, labelled and restored like string IDs', () => {
  const {router} = makeRouter();
  router.resolve({requestId: 7, tenantId: A});
  router.observe('request-started', {requestId: 7, model: 'gpt-test'});
  router.observe('response-usage', {requestId: 7, usage: {input_tokens: 2, output_tokens: 1}});
  assert.equal(router.requestTenant(7), A);
  router.observe('request-finished', {requestId: 7, outcome: 'success', durationMs: 5});
  assert.equal(router.requestTenant(7), A);
  assert.equal(router.requestTenant('7'), null, 'string and numeric request IDs are distinct');
  const own = router.snapshotOwn([A]);
  assert.equal(own.totals.requests, 1);
  assert.equal(own.recent[0].id, 7);
  const global = router.snapshot();
  assert.equal(global.totals.requests, 1);
  assert.equal(global.recent[0].id, 7);

  router.markKnownTenants([A]);
  const restored = makeRouter();
  assert.equal(restored.router.hydrate(JSON.parse(JSON.stringify(router.serialize()))), 1);
  assert.equal(restored.router.requestTenant(7), A, 'numeric recent-owner label survives hydration');
  assert.equal(restored.router.snapshotOwn([A]).recent[0].id, 7);
  assert.equal(restored.router.snapshotOwn([A]).totals.requests, 1);
});

test('LRU evicts the earliest idle recorder and protects an active one while an idle exists', () => {
  // Two idle tenants: the less recently used one is evicted.
  let env = makeRouter({maxTenantRecorders: 2});
  let router = env.router;
  startRequest(router, 'a1', A);
  finishRequest(router, 'a1');
  startRequest(router, 'b1', B);
  finishRequest(router, 'b1');
  startRequest(router, 'c1', C);
  assert.deepEqual(router.tenantIds().sort(), [B, C].sort());
  assert.equal(router.tenantCount(), 2);
  assert.equal(router.snapshotOwn([A]).totals.requests, 0);
  assert.equal(router.snapshotOwn([B]).totals.requests, 1);
  assert.equal(router.snapshotOwn([C]).totals.requests, 1);
  assert.equal(router.requestTenant('a1'), A, 'evicted tenant still labelled via owner map');
  assert.equal(env.globalRecorder.snapshot().totals.requests, 3);

  // Older tenant is active, newer one is idle: the active recorder is kept.
  env = makeRouter({maxTenantRecorders: 2});
  router = env.router;
  startRequest(router, 'a1', A);
  startRequest(router, 'b1', B);
  finishRequest(router, 'b1');
  startRequest(router, 'c1', C);
  assert.deepEqual(router.tenantIds().sort(), [A, C].sort());
  assert.equal(router.snapshotOwn([A]).totals.requests, 1);
  assert.equal(router.snapshotOwn([A]).active.length, 1);
  assert.equal(router.snapshotOwn([B]).totals.requests, 0);
  finishRequest(router, 'a1');
  assert.equal(router.snapshotOwn([A]).totals.success, 1);

  // Recency, not creation order, decides which idle recorder is evicted.
  env = makeRouter({maxTenantRecorders: 2});
  router = env.router;
  startRequest(router, 'a1', A);
  finishRequest(router, 'a1');
  startRequest(router, 'b1', B);
  finishRequest(router, 'b1');
  startRequest(router, 'a2', A);
  finishRequest(router, 'a2');
  startRequest(router, 'c1', C);
  assert.deepEqual(router.tenantIds().sort(), [A, C].sort(), 'B is the least recently used idle recorder');
  assert.equal(router.snapshotOwn([A]).totals.requests, 2);
  assert.equal(router.snapshotOwn([B]).totals.requests, 0);
});

test('overflow is allowed only while every recorder is active and is trimmed by the next new tenant', () => {
  const {router, globalRecorder} = makeRouter({maxTenantRecorders: 2});
  startRequest(router, 'a1', A);
  startRequest(router, 'b1', B);
  assert.equal(router.tenantCount(), 2);

  startRequest(router, 'c1', C);
  assert.equal(router.tenantCount(), 3, 'all slots active: overflow is allowed');
  assert.deepEqual(router.tenantIds().sort(), [A, B, C].sort());
  assert.equal(router.snapshotOwn([C]).totals.requests, 1);

  // Completed overflow data is kept until a new tenant needs a slot.
  finishRequest(router, 'c1');
  assert.equal(router.tenantCount(), 3);
  assert.equal(router.snapshotOwn([C]).totals.requests, 1);
  assert.equal(router.snapshotOwn([C]).totals.success, 1);
  assert.equal(router.requestTenant('c1'), C);

  // Next new tenant: C is the earliest (only) idle recorder, so C is evicted.
  startRequest(router, 'd1', D);
  assert.deepEqual(router.tenantIds().sort(), [A, B, D].sort());
  assert.equal(router.tenantCount(), 3);
  assert.equal(router.snapshotOwn([C]).totals.requests, 0);
  assert.equal(router.snapshotOwn([C]).totals.success, 0);
  assert.equal(router.snapshotOwn([A]).totals.requests, 1);
  assert.equal(router.snapshotOwn([B]).totals.requests, 1);
  assert.equal(router.snapshotOwn([D]).totals.requests, 1);

  finishRequest(router, 'd1');
  finishRequest(router, 'a1');
  finishRequest(router, 'b1');
  assert.equal(router.tenantCount(), 3, 'finished overflow recorders remain until the next creation');
  assert.equal(router.snapshotOwn([A]).totals.success, 1);
  assert.equal(router.snapshotOwn([B]).totals.success, 1);
  assert.equal(router.snapshotOwn([D]).totals.success, 1);

  // All idle now: the next creation evicts idle recorders (earliest first) until in bounds.
  startRequest(router, 'e1', E);
  assert.deepEqual(router.tenantIds().sort(), [B, E].sort());
  assert.equal(router.tenantCount(), 2);
  assert.equal(router.snapshotOwn([A]).totals.requests, 0);
  assert.equal(router.snapshotOwn([D]).totals.requests, 0);
  assert.equal(router.snapshotOwn([B]).totals.requests, 1);
  assert.equal(router.snapshotOwn([E]).totals.requests, 1);
  assert.equal(globalRecorder.snapshot().totals.requests, 5);
});

test('serialize persists only marked-known non-empty tenants; hydrate restores metrics and labels', () => {
  const {router, logs} = makeRouter();
  const record = (requestId, tenantId, outcome, inputTokens) => {
    router.resolve({requestId, tenantId});
    router.observe('request-started', {requestId, model: 'gpt-test', streaming: false, requestBytes: 42});
    router.observe('response-usage', {requestId, usage: {input_tokens: inputTokens, output_tokens: 2}});
    router.observe('request-finished', {requestId, outcome, durationMs: 35});
  };
  record('a1', A, 'success', 10);
  record('b1', B, 'failed', 20);

  // Newly created tenants are not persisted until marked known.
  let saved = router.serialize();
  assert.equal(saved.version, 1);
  assert.equal(saved.date, localDate());
  assert.ok(!Number.isNaN(Date.parse(saved.savedAt)));
  assert.deepEqual(saved.tenants, {});

  // Marking replaces the eligible set; invalid / anonymous / duplicate IDs are ignored.
  assert.equal(router.markKnownTenants([A, B, A, ANON, '', '  ', null, 42]), 2);
  assert.deepEqual(router.knownTenantIds().sort(), [A, B].sort());
  assert.equal(router.knownTenantCount(), 2);
  saved = router.serialize();
  assert.deepEqual(Object.keys(saved.tenants).sort(), [A, B].sort());
  assert.equal(saved.tenants[A].totals.requests, 1);
  assert.equal(saved.tenants[A].totals.success, 1);
  assert.equal(saved.tenants[A].totals.inputTokens, 10);
  assert.equal(saved.tenants[B].totals.failed, 1);
  assert.equal(saved.tenants[B].totals.inputTokens, 20);
  assert.equal(saved.tenants[A].date, localDate());
  assert.deepEqual(saved.tenants[A].recent.map(row => row.id), ['a1']);
  assert.ok(!Object.prototype.hasOwnProperty.call(saved.tenants, ANON));

  // serialize() returns a detached copy; mutating it cannot corrupt live state.
  const beforeOwn = router.snapshotOwn([A]);
  saved.tenants[A].totals.requests = 999;
  saved.tenants[A].recent[0].tokens.input = 999;
  const afterOwn = router.snapshotOwn([A]);
  assert.equal(afterOwn.totals.requests, beforeOwn.totals.requests);
  assert.equal(afterOwn.recent[0].tokens.input, beforeOwn.recent[0].tokens.input);

  // Empty recorders are skipped even when marked known.
  router.resolve({requestId: 'c-pending', tenantId: C});
  router.markKnownTenants([A, B, C]);
  saved = router.serialize();
  assert.deepEqual(Object.keys(saved.tenants).sort(), [A, B].sort());
  assert.equal(router.tenantCount(), 3);
  assert.equal(router.snapshotOwn([C]).totals.requests, 0);

  // markKnownTenants replaces (does not union) the eligible set.
  router.markKnownTenants([B]);
  assert.deepEqual(Object.keys(router.serialize().tenants), [B]);
  router.markKnownTenants([A, B]);
  saved = router.serialize();
  assert.deepEqual(Object.keys(saved.tenants).sort(), [A, B].sort());

  // Hydrate into a fresh router: metrics, recent rows and owner labels come back.
  const restored = makeRouter();
  assert.equal(restored.router.hydrate(JSON.parse(JSON.stringify(saved))), 2);
  assert.deepEqual(restored.router.tenantIds().sort(), [A, B].sort());
  assert.deepEqual(restored.router.knownTenantIds().sort(), [A, B].sort());
  assert.equal(restored.router.knownTenantCount(), 2);
  const ownA = restored.router.snapshotOwn([A]);
  assert.equal(ownA.totals.requests, 1);
  assert.equal(ownA.totals.success, 1);
  assert.equal(ownA.totals.inputTokens, 10);
  assert.equal(ownA.totals.outputTokens, 2);
  assert.equal(ownA.totals.usageReports, 1);
  assert.equal(ownA.recent.length, 1);
  assert.equal(ownA.recent[0].id, 'a1');
  assert.equal(ownA.recent[0].outcome, 'success');
  assert.equal(ownA.recent[0].tokens.input, 10);
  assert.deepEqual(ownA.active, []);
  const ownB = restored.router.snapshotOwn([B]);
  assert.equal(ownB.totals.requests, 1);
  assert.equal(ownB.totals.failed, 1);
  assert.equal(ownB.recent[0].outcome, 'failed');
  assert.equal(restored.router.requestTenant('a1'), A, 'recent-owner labels survive a restart');
  assert.equal(restored.router.requestTenant('b1'), B);
  assert.equal(restored.router.requestTenant('c-pending'), null, 'the empty recorder was not persisted');
  assert.equal(restored.router.requestTenant('never-seen'), null);

  // Hydrated IDs stay eligible for persistence until the first markKnownTenants.
  assert.deepEqual(Object.keys(restored.router.serialize().tenants).sort(), [A, B].sort());
  // A new tenant is not persisted until it is marked known.
  startRequest(restored.router, 'd1', D);
  finishRequest(restored.router, 'd1');
  assert.deepEqual(Object.keys(restored.router.serialize().tenants).sort(), [A, B].sort());
  restored.router.markKnownTenants([A, B, D]);
  assert.deepEqual(Object.keys(restored.router.serialize().tenants).sort(), [A, B, D].sort());
  // The first directory mark also drops hydrated IDs no longer in the directory.
  restored.router.markKnownTenants([B]);
  assert.deepEqual(Object.keys(restored.router.serialize().tenants), [B]);
  assert.equal(restored.router.snapshotOwn([A]).totals.requests, 1, 'eligibility does not erase the recorder');
  assert.equal(restored.logs.length, 0);
  assert.equal(logs.length, 0);
});

test('hydrate rejects wrong dates and malformed payloads and is capped at maxTenantRecorders', () => {
  const source = makeRouter({maxTenantRecorders: 10}).router;
  for (const [requestId, tenantId] of [['a1', A], ['b1', B], ['c1', C]]) {
    startRequest(source, requestId, tenantId);
    finishRequest(source, requestId);
  }
  source.markKnownTenants([A, B, C]);
  const saved = source.serialize();
  assert.deepEqual(Object.keys(saved.tenants), [A, B, C]);
  const clone = value => JSON.parse(JSON.stringify(value));

  // Wrong date at the entry level (Recorder.hydrate's own check).
  const wrongEntries = clone(saved);
  for (const entry of Object.values(wrongEntries.tenants)) entry.date = '1999-12-31';
  let target = makeRouter().router;
  assert.equal(target.hydrate(wrongEntries), 0);
  assert.equal(target.tenantCount(), 0);
  assert.equal(target.knownTenantCount(), 0);
  assert.deepEqual(target.serialize().tenants, {});

  // Wrong date on the envelope is rejected too.
  const wrongEnvelope = clone(saved);
  wrongEnvelope.date = '1999-12-31';
  target = makeRouter().router;
  assert.equal(target.hydrate(wrongEnvelope), 0);
  assert.equal(target.tenantCount(), 0);

  // Malformed input never throws and hydrates nothing.
  const throwingEnvelope = {};
  Object.defineProperty(throwingEnvelope, 'tenants', {get() { throw new Error('bad getter'); }});
  const throwingEntry = {version: 1, tenants: {}};
  Object.defineProperty(throwingEntry.tenants, A, {enumerable: true, get() { throw new Error('bad entry'); }});
  const malformed = [
    null, undefined, 'garbage', 42, [], {},
    {tenants: clone(saved.tenants)},
    {version: 2, tenants: clone(saved.tenants)},
    {version: 1},
    {version: 1, tenants: []},
    {version: 1, tenants: {[A]: null}},
    {version: 1, tenants: {[A]: 'not-an-entry'}},
    {version: 1, tenants: {[ANON]: clone(saved.tenants[A])}},
    {version: 1, tenants: {[A]: {date: '1999-12-31'}}},
    throwingEnvelope,
    throwingEntry
  ];
  for (const payload of malformed) {
    const fresh = makeRouter().router;
    let hydrated;
    assert.doesNotThrow(() => { hydrated = fresh.hydrate(payload); });
    assert.equal(hydrated, 0);
    assert.equal(fresh.tenantCount(), 0);
    assert.equal(fresh.knownTenantCount(), 0);
  }

  // More saved tenants than the cap: only the first max are restored.
  const capped = makeRouter({maxTenantRecorders: 2}).router;
  assert.equal(capped.hydrate(clone(saved)), 2);
  assert.equal(capped.tenantCount(), 2);
  assert.equal(capped.knownTenantCount(), 2);
  assert.deepEqual(capped.tenantIds(), [A, B]);
  assert.equal(capped.snapshotOwn([C]).totals.requests, 0);
  assert.equal(capped.requestTenant('a1'), A);
  assert.equal(capped.requestTenant('b1'), B);
  assert.equal(capped.requestTenant('c1'), null);
  assert.deepEqual(Object.keys(capped.serialize().tenants), [A, B]);

  // Entries from another local date are skipped while today's entries still hydrate.
  const mixed = clone(saved);
  mixed.tenants[A].date = '1999-12-31';
  target = makeRouter().router;
  assert.equal(target.hydrate(mixed), 2);
  assert.deepEqual(target.tenantIds().sort(), [B, C].sort());
  assert.equal(target.requestTenant('a1'), null);
});

test('persisted JSON, own snapshots and router logs never contain raw keys, e-mails or bodies', () => {
  const {router, logs} = makeRouter();
  const key = 'sk-live-SECRET-KEY-0123456789';
  const email = 'alice@example.com';
  const prompt = 'TOP-SECRET-PROMPT';
  const body = 'TOP-SECRET-BODY';
  const secrets = [key, email, prompt, body, 'Bearer ' + key];

  router.resolve({requestId: 'a1', tenantId: A});
  router.observe('request-started', {requestId: 'a1', model: 'gpt-5.1', streaming: true, requestBytes: 10,
    authorization: 'Bearer ' + key, apiKey: key, headers: {authorization: 'Bearer ' + key},
    email, prompt, body, input: [{role: 'user', content: prompt}]});
  router.observe('forwarded', {requestId: 'a1', status: 200, ttfbMs: 12,
    authorization: 'Bearer ' + key, body});
  router.observe('response-usage', {requestId: 'a1', usage: {input_tokens: 3, output_tokens: 2}, email});
  router.observe('request-finished', {requestId: 'a1', outcome: 'success', durationMs: 20, body});
  router.markKnownTenants([A, ANON]);

  const saved = router.serialize();
  const text = JSON.stringify(saved);
  for (const secret of secrets) assert.ok(!text.includes(secret), 'persisted JSON leaked ' + secret);
  assert.deepEqual(Object.keys(saved.tenants), [A]);
  assert.equal(saved.tenants[A].totals.requests, 1);
  assert.equal(saved.tenants[A].totals.inputTokens, 3);
  assert.equal(saved.tenants[A].recent[0].id, 'a1');

  const ownText = JSON.stringify(router.snapshotOwn([A]));
  for (const secret of secrets) assert.ok(!ownText.includes(secret), 'own snapshot leaked ' + secret);
  assert.ok(!JSON.stringify(router.snapshot()).includes(key));
  assert.ok(!JSON.stringify([...router.activeOwners, ...router.recentOwners]).includes(key));
  assert.ok(!JSON.stringify([...router.knownTenantIds()]).includes(key));
  assert.equal(router.requestTenant('a1'), A);
  assert.equal(logs.length, 0, 'normal observation does not log event payloads');

  // A forced tenant failure logs metadata only: no body, e-mail, key or request ID.
  router.resolve({requestId: 'a2', tenantId: A});
  router.observe('request-started', {requestId: 'a2', model: 'gpt-5.1'});
  const tenantRecorder = router.recorders.get(A);
  tenantRecorder.observe = () => { throw new Error('forced failure ' + body); };
  router.observe('forwarded', {requestId: 'a2', status: 200, ttfbMs: 1, body, email, authorization: 'Bearer ' + key});
  assert.equal(logs.length, 1);
  const logged = JSON.stringify(logs);
  for (const secret of secrets) assert.ok(!logged.includes(secret), 'router log leaked ' + secret);
  assert.ok(!logged.includes('a2'), 'router log carries no request ID');
  assert.ok(!logged.includes('request-started'), 'router log carries no event payload');
});

test('tenant recorder failures are contained; events pass through untouched and global is always updated', () => {
  const backing = new Recorder();
  const received = [];
  let globalCalls = 0;
  const globalRecorder = {
    observe(event, data) {
      globalCalls++;
      received.push([event, data]);
      return backing.observe(event, data);
    },
    snapshot() {
      return backing.snapshot();
    }
  };
  const logs = [];
  const router = new TenantRecorderRouter({globalRecorder, log: (...args) => logs.push(args)});

  const startedData = Object.freeze({requestId: 'a1', model: 'gpt-5.1', streaming: true, requestBytes: 9});
  router.resolve({requestId: 'a1', tenantId: A});
  router.observe('request-started', startedData);
  assert.equal(received.length, 1);
  assert.equal(received[0][1], startedData, 'global receives the exact event object');
  assert.deepEqual(Object.keys(startedData).sort(), ['model', 'requestBytes', 'requestId', 'streaming']);
  assert.equal(globalCalls, 1);

  // Observe exactly what the tenant receives: the same object with no extra fields.
  const tenantRecorder = router.recorders.get(A);
  const originalObserve = tenantRecorder.observe.bind(tenantRecorder);
  const tenantReceived = [];
  tenantRecorder.observe = (event, data) => {
    tenantReceived.push([event, data]);
    return originalObserve(event, data);
  };
  const forwardedData = Object.freeze({requestId: 'a1', status: 200, ttfbMs: 15, streaming: true});
  router.observe('forwarded', forwardedData);
  assert.equal(received.length, 2);
  assert.equal(received[1][1], forwardedData);
  assert.equal(tenantReceived.length, 1);
  assert.equal(tenantReceived[0][1], forwardedData, 'tenant receives the exact event object');
  assert.deepEqual(Object.keys(forwardedData).sort(), ['requestId', 'status', 'streaming', 'ttfbMs']);
  assert.equal(globalCalls, 2);
  assert.equal(router.snapshotOwn([A]).totals.ttfbSamples, 1);
  assert.equal(router.snapshotOwn([A]).totals.ttfbMs, 15);
  assert.equal(router.snapshot().totals.ttfbSamples, 1);

  // A tenant failure must not throw or stop global accounting, and request-finished
  // cleanup still happens after routing.
  tenantRecorder.observe = () => { throw new Error('tenant exploded'); };
  const finishData = Object.freeze({requestId: 'a1', outcome: 'success', durationMs: 25});
  assert.doesNotThrow(() => router.observe('request-finished', finishData));
  assert.equal(globalCalls, 3);
  assert.equal(received[2][1], finishData);
  assert.equal(backing.snapshot().totals.success, 1);
  assert.equal(router.activeOwners.has('a1'), false, 'attribution cleanup still happens');
  assert.equal(router.requestTenant('a1'), A, 'recent label survives');
  assert.equal(logs.length, 1);
  assert.equal(logs[0][0], 'tenant-observe-error');
  assert.ok(!JSON.stringify(logs).includes('tenant exploded'), 'log carries metadata, not the error message');

  // The tenant missed its finish; late events are global-only.
  tenantRecorder.observe = originalObserve;
  router.observe('response-usage', {requestId: 'a1', usage: {input_tokens: 4, output_tokens: 1}});
  assert.equal(backing.snapshot().totals.inputTokens, 4);
  assert.equal(router.snapshotOwn([A]).totals.inputTokens, 0);
  assert.equal(backing.snapshot().totals.requests, 1);

  // The tenant recorder remains usable for later events and requests.
  router.resolve({requestId: 'a2', tenantId: A});
  router.observe('request-started', {requestId: 'a2', model: 'gpt-test'});
  router.observe('request-finished', {requestId: 'a2', outcome: 'success', durationMs: 5});
  assert.equal(router.snapshotOwn([A]).totals.requests, 2);
  assert.equal(router.snapshotOwn([A]).totals.success, 1);
});

test('emptySnapshot matches Recorder shape with zeroed metrics and fresh arrays', () => {
  const empty = emptySnapshot();
  const reference = new Recorder().snapshot();
  assert.deepEqual(Object.keys(empty).sort(), Object.keys(reference).sort());
  assert.deepEqual(empty.totals, reference.totals);
  assert.deepEqual(empty.retry, reference.retry);
  assert.deepEqual(empty.errorsByCode, {});
  assert.deepEqual(empty.errorsByKind, {});
  assert.deepEqual(empty.ttfb, reference.ttfb);
  assert.deepEqual(empty.total, reference.total);
  assert.deepEqual(empty.totalFailed, reference.totalFailed);
  assert.deepEqual(empty.series, []);
  assert.deepEqual(empty.active, []);
  assert.deepEqual(empty.recent, []);
  assert.equal(empty.date, localDate());
  assert.equal(Object.keys(empty.retry).length, 4);

  const second = emptySnapshot();
  assert.notEqual(second.totals, empty.totals);
  assert.notEqual(second.retry, empty.retry);
  assert.notEqual(second.ttfb.counts, empty.ttfb.counts);
  assert.notEqual(second.ttfb.bounds, empty.ttfb.bounds);
  empty.ttfb.bounds.push(123456);
  assert.ok(!TTFB_BUCKETS.includes(123456), 'emptySnapshot must not expose Recorder bounds constants');
  assert.equal(second.ttfb.counts.length, TTFB_BUCKETS.length + 1);
  assert.equal(second.total.counts.length, TOTAL_BUCKETS.length + 1);
  assert.equal(second.totalFailed.counts.length, TOTAL_BUCKETS.length + 1);
});

test('mergeSnapshots sums metrics, deep-copies, dedupes/sorts rows and caps series/recent', () => {
  const snapA = emptySnapshot();
  const snapB = emptySnapshot();
  snapA.date = '2026-01-02';
  snapB.date = '2026-01-03';
  snapA.version = 3;
  snapB.version = 4;
  snapA.uptimeMs = 100;
  snapB.uptimeMs = 250;

  snapA.totals.requests = 2;
  snapA.totals.success = 1;
  snapA.totals.customCounter = 5;
  snapA.totals.zeroTotal = 0;
  snapB.totals.requests = 3;
  snapB.totals.success = 2;
  snapB.totals.failed = 1;
  snapB.totals.customCounter = 7;

  snapA.retry.resource.scheduled = 2;
  snapA.retry.resource.waitMs = 100;
  snapB.retry.resource.scheduled = 1;
  snapB.retry.resource.executed = 2;
  snapB.retry.rateLimit.waitMs = 50;

  snapA.errorsByCode = {rate_limit: 2, zero_code: 0};
  snapB.errorsByCode = {rate_limit: 1, bad_gateway: 3};
  snapA.errorsByKind = {upstream: 1};
  snapB.errorsByKind = {upstream: 2, other: 4};

  snapA.ttfb.counts[0] = 2;
  snapA.ttfb.counts[9] = 1;
  snapB.ttfb.counts[0] = 1;
  snapB.ttfb.counts[1] = 3;
  snapA.total.counts[0] = 4;
  snapB.totalFailed.counts[2] = 5;

  snapA.series = [
    {minute: 3, started: 1, success: 1, failed: 0, canceled: 0, retries: 0, ttfbMs: 10,
      ttfbSamples: 1, totalMs: 20, totalSamples: 1, inputTokens: 5, outputTokens: 2, custom: 7, note: 'first'},
    {minute: 1, started: 2, success: 0, failed: 0, canceled: 0, retries: 1, ttfbMs: 0,
      ttfbSamples: 0, totalMs: 0, totalSamples: 0, inputTokens: 0, outputTokens: 0, custom: 1}
  ];
  snapB.series = [
    {minute: 2, started: 3, success: 0, failed: 1, canceled: 0, retries: 2, ttfbMs: 5,
      ttfbSamples: 1, totalMs: 0, totalSamples: 0, inputTokens: 1, outputTokens: 1, custom: 2},
    {minute: 1, started: 1, success: 0, failed: 0, canceled: 0, retries: 0, ttfbMs: 0,
      ttfbSamples: 0, totalMs: 0, totalSamples: 0, inputTokens: 0, outputTokens: 0, custom: 3, note: 'second'}
  ];

  snapA.active = [
    {id: 'x', startedAt: 30, phase: 'waiting', marker: 'old'},
    {id: 'y', startedAt: 10, phase: 'streaming'}
  ];
  snapB.active = [
    {id: 'x', startedAt: 30, phase: 'done', marker: 'new'},
    {id: 'z', startedAt: 20, phase: 'waiting'}
  ];

  snapA.recent = [
    {id: 'r2', startTs: 200, endTs: 250, outcome: 'failed', marker: 'old', kinds: ['rateLimit']},
    {id: 'rb', startTs: 100, endTs: 120, outcome: 'success', kinds: []},
    {id: 'r3', startTs: 300, endTs: 350, outcome: 'success', kinds: ['transport']}
  ];
  snapB.recent = [
    {id: 'r2', startTs: 200, endTs: 260, outcome: 'success', marker: 'new', kinds: []},
    {id: 'ra', startTs: 100, endTs: 110, outcome: 'failed', kinds: ['resource']},
    {id: 'r4', startTs: 400, endTs: 450, outcome: 'canceled', kinds: []}
  ];

  const beforeA = JSON.stringify(snapA);
  const beforeB = JSON.stringify(snapB);
  const merged = mergeSnapshots([snapA, snapB]);
  assert.equal(merged.date, '2026-01-02', 'first date wins');
  assert.equal(merged.version, 7);
  assert.equal(merged.uptimeMs, 250);
  assert.ok(Math.abs(Date.now() - Date.parse(merged.generatedAt)) < 10000);

  assert.equal(merged.totals.requests, 5);
  assert.equal(merged.totals.success, 3);
  assert.equal(merged.totals.failed, 1);
  assert.equal(merged.totals.customCounter, 12);
  assert.equal(merged.totals.zeroTotal, 0);
  assert.equal(merged.totals.canceled, 0, 'standard totals keys are present even when zero');

  assert.deepEqual(merged.retry.resource, {scheduled: 3, executed: 2, recoveredRequests: 0, exhaustedRequests: 0, waitMs: 100});
  assert.deepEqual(merged.retry.rateLimit, {scheduled: 0, executed: 0, recoveredRequests: 0, exhaustedRequests: 0, waitMs: 50});
  assert.deepEqual(merged.retry.transport, {scheduled: 0, executed: 0, recoveredRequests: 0, exhaustedRequests: 0, waitMs: 0});
  assert.deepEqual(merged.retry.availability, {scheduled: 0, executed: 0, recoveredRequests: 0, exhaustedRequests: 0, waitMs: 0});
  assert.deepEqual(merged.errorsByCode, {rate_limit: 3, zero_code: 0, bad_gateway: 3});
  assert.deepEqual(merged.errorsByKind, {upstream: 3, other: 4});

  assert.deepEqual(merged.ttfb.bounds, TTFB_BUCKETS);
  assert.equal(merged.ttfb.counts.length, TTFB_BUCKETS.length + 1);
  assert.equal(merged.ttfb.counts[0], 3);
  assert.equal(merged.ttfb.counts[1], 3);
  assert.equal(merged.ttfb.counts[9], 1);
  assert.equal(merged.total.counts[0], 4);
  assert.equal(merged.totalFailed.counts[2], 5);

  assert.deepEqual(merged.series.map(row => row.minute), [1, 2, 3]);
  const minute1 = merged.series[0];
  assert.equal(minute1.started, 3);
  assert.equal(minute1.retries, 1);
  assert.equal(minute1.custom, 4, 'all numeric row fields are summed');
  assert.equal(minute1.note, 'second');
  assert.equal(merged.series[2].custom, 7);
  assert.equal(merged.series[2].note, 'first');

  assert.deepEqual(merged.active.map(row => row.id), ['y', 'z', 'x']);
  assert.equal(merged.active.find(row => row.id === 'x').marker, 'new', 'duplicate active IDs prefer the latest state');
  assert.deepEqual(merged.recent.map(row => row.id), ['ra', 'rb', 'r2', 'r3', 'r4']);
  assert.equal(merged.recent.find(row => row.id === 'r2').outcome, 'success');
  assert.equal(merged.recent.find(row => row.id === 'r2').marker, 'new');

  // The merged snapshot is fully detached from both inputs.
  assert.notEqual(merged.totals, snapA.totals);
  assert.notEqual(merged.retry.resource, snapA.retry.resource);
  assert.notEqual(merged.errorsByCode, snapA.errorsByCode);
  assert.notEqual(merged.ttfb.bounds, snapA.ttfb.bounds);
  assert.notEqual(merged.ttfb.counts, snapA.ttfb.counts);
  assert.notEqual(merged.series[0], snapA.series[1]);
  assert.notEqual(merged.recent.find(row => row.id === 'r2'), snapB.recent[0]);
  assert.notEqual(merged.recent.find(row => row.id === 'r2').kinds, snapB.recent[0].kinds);
  merged.totals.requests = 999;
  merged.retry.resource.scheduled = 999;
  merged.errorsByCode.rate_limit = 999;
  merged.ttfb.counts[0] = 999;
  merged.ttfb.bounds.push(123456);
  merged.series[0].started = 999;
  merged.series[0].note = 'mutated';
  merged.active[0].phase = 'mutated';
  merged.recent.find(row => row.id === 'r2').kinds.push('mutated');
  merged.recent[0].id = 'mutated';
  assert.equal(JSON.stringify(snapA), beforeA);
  assert.equal(JSON.stringify(snapB), beforeB);
  assert.ok(!TTFB_BUCKETS.includes(123456), 'merging must not mutate Recorder bucket constants');

  // Empty/invalid input returns a valid empty snapshot.
  for (const input of [[], null, undefined, 'nope']) {
    const empty = mergeSnapshots(input);
    assert.equal(empty.version, 0);
    assert.equal(empty.uptimeMs, 0);
    assert.equal(empty.date, localDate());
    assert.equal(empty.totals.requests, 0);
    assert.deepEqual(empty.series, []);
    assert.deepEqual(empty.active, []);
    assert.deepEqual(empty.recent, []);
    assert.equal(empty.ttfb.counts.length, TTFB_BUCKETS.length + 1);
  }

  // Series cap: sorted ascending, keep the last 180 minutes, sum overlaps.
  const seriesRow = (minute, started) => ({minute, started, success: 0, failed: 0, canceled: 0, retries: 0,
    ttfbMs: 0, ttfbSamples: 0, totalMs: 0, totalSamples: 0, inputTokens: 0, outputTokens: 0});
  const seriesA = emptySnapshot();
  seriesA.series = Array.from({length: 190}, (_, index) => seriesRow(index, 1));
  const seriesB = emptySnapshot();
  seriesB.series = Array.from({length: 20}, (_, index) => seriesRow(180 + index, 2));
  const seriesMerged = mergeSnapshots([seriesA, seriesB]);
  assert.equal(seriesMerged.series.length, 180);
  assert.equal(seriesMerged.series[0].minute, 20);
  assert.equal(seriesMerged.series.at(-1).minute, 199);
  assert.equal(seriesMerged.series.find(row => row.minute === 180).started, 3);
  assert.deepEqual(seriesMerged.series.map(row => row.minute), seriesMerged.series.map(row => row.minute).slice().sort((a, b) => a - b));

  // Recent cap: >200 unique rows keep the latest 200 (sorted by startTs, then id).
  const recentA = emptySnapshot();
  recentA.recent = Array.from({length: 150}, (_, index) => ({
    id: 'r' + String(index).padStart(3, '0'), startTs: index, outcome: 'success'}));
  const recentB = emptySnapshot();
  recentB.recent = Array.from({length: 105}, (_, index) => ({
    id: 'r' + String(100 + index).padStart(3, '0'), startTs: 100 + index, outcome: 'success',
    ...(index === 20 ? {marker: 'updated'} : {})}));
  const recentMerged = mergeSnapshots([recentA, recentB]);
  assert.equal(recentMerged.recent.length, 200);
  assert.equal(recentMerged.recent[0].id, 'r005');
  assert.equal(recentMerged.recent.at(-1).id, 'r204');
  assert.equal(recentMerged.recent.find(row => row.id === 'r120').marker, 'updated');

  // Recent tie-break by id when startTs is equal.
  const tieA = emptySnapshot();
  tieA.recent = [{id: 'b', startTs: 10}, {id: 'a', startTs: 10}];
  tieA.active = [{id: 'b', startedAt: 10}, {id: 'a', startedAt: 5}];
  const tieMerged = mergeSnapshots([tieA]);
  assert.deepEqual(tieMerged.recent.map(row => row.id), ['a', 'b']);
  assert.deepEqual(tieMerged.active.map(row => row.id), ['a', 'b']);

  // Merging a live Recorder snapshot never exposes its internal state.
  const recorder = new Recorder();
  recorder.observe('request-started', {requestId: 'live1', model: 'gpt-test'});
  recorder.observe('request-finished', {requestId: 'live1', outcome: 'success', durationMs: 5});
  const source = recorder.snapshot();
  const sourceBefore = JSON.stringify(source);
  const mergedReal = mergeSnapshots([source]);
  mergedReal.totals.requests = 99;
  mergedReal.recent[0].kinds.push('mutated');
  mergedReal.ttfb.bounds.push(123456);
  assert.equal(JSON.stringify(source), sourceBefore);
  const live = recorder.snapshot();
  assert.equal(live.totals.requests, 1);
  assert.deepEqual(live.recent[0].kinds, []);
  assert.deepEqual(live.ttfb.bounds, TTFB_BUCKETS);
  assert.ok(!live.ttfb.bounds.includes(123456));
});

test('unknown tenants never allocate recorders or evict known users', () => {
  const known = new Set([A]);
  const {router} = makeRouter({maxTenantRecorders: 2, isKnownTenant: tenantId => known.has(tenantId)});
  startRequest(router, 1, A, {model: 'gpt-known'});
  finishRequest(router, 1);
  for (let index = 0; index < 10; index++) {
    startRequest(router, 100 + index, B, {model: 'gpt-fake-' + index});
    finishRequest(router, 100 + index);
  }
  assert.equal(router.tenantCount(), 1);
  assert.equal(router.snapshotOwn([A]).totals.requests, 1);
  assert.equal(router.snapshotOwn([B]).totals.requests, 0);
  assert.equal(router.requestTenant(100), B, 'unknown callers remain labeled in admin-all');
  assert.equal(router.snapshotAll().totals.requests, 11, 'global still sees every request exactly once');
  assert.equal(router.activeOwners.size, 0);
});

test('ownership changes purge the old tenant history and owner metadata survives restart', () => {
  const {router, logs} = makeRouter();
  router.markKnownTenants([A], {[A]: 'user-1'});
  startRequest(router, 1, A, {model: 'gpt-old-owner'});
  finishRequest(router, 1);
  assert.equal(router.snapshotOwn([A]).totals.requests, 1);
  let saved = router.serialize();
  assert.equal(saved.owners[A], 'user-1');

  // Same key hash, different Sub2API user: old requests must disappear.
  router.markKnownTenants([A], {[A]: 'user-2'});
  assert.equal(router.tenantCount(), 0);
  assert.equal(router.snapshotOwn([A]).totals.requests, 0);
  assert.equal(router.requestTenant(1), null);
  assert.equal(router.snapshotAll().totals.requests, 1, 'global history remains for admin-all');
  assert.equal(logs.some(entry => entry[0] === 'tenant-ownership-reset'), true);
  startRequest(router, 2, A, {model: 'gpt-new-owner'});
  finishRequest(router, 2);
  saved = router.serialize();
  assert.deepEqual(saved.tenants[A].recent.map(row => row.model), ['gpt-new-owner']);
  assert.equal(saved.owners[A], 'user-2');

  // A process restart hydrates the owner map. If the key moved while offline,
  // the first directory mark purges the loaded history before it can be shown.
  const restored = makeRouter().router;
  assert.equal(restored.hydrate(saved), 1);
  assert.equal(restored.snapshotOwn([A]).totals.requests, 1);
  restored.markKnownTenants([A], {[A]: 'user-2'});
  assert.equal(restored.snapshotOwn([A]).totals.requests, 1, 'unchanged owner keeps history');
  restored.markKnownTenants([A], {[A]: 'user-3'});
  assert.equal(restored.snapshotOwn([A]).totals.requests, 0);
  assert.equal(restored.serialize().tenants[A], undefined);
});

test('maxRequestId covers hydrated global and tenant rows for restart-safe numbering', () => {
  const first = makeRouter().router;
  first.markKnownTenants([A]);
  startRequest(first, 900001, A);
  finishRequest(first, 900001);
  assert.equal(first.maxRequestId(), 900001);

  const globalRecorder = new Recorder();
  globalRecorder.observe('request-started', {requestId: 900010, model: 'gpt-global'});
  globalRecorder.observe('request-finished', {requestId: 900010, outcome: 'success', durationMs: 1});
  const restored = makeRouter().router;
  assert.equal(restored.hydrate(first.serialize()), 1);
  restored.globalRecorder.hydrate(globalRecorder.toJSON());
  assert.equal(restored.maxRequestId(), 900010);
  assert.equal(restored.maxRequestId() < Number.MAX_SAFE_INTEGER, true);
});
