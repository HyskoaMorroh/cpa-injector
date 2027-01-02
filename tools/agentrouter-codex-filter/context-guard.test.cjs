'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  SessionAffinityStore, ContextWindowStore, normalizeContextGuardOptions, contextGuardBufferDecision, mergeLearnedBufferPolicies, contextGuardScopeMatches,
  historyReplies, evaluateContextGuard,
  patchCompletedUsage, createSseUsageTransform, rewriteSseBody, errorDiagnostic, observedLimitPolicy, mergeObservedLimitRule,
  extractAccountFingerprint, contextWindowKey,
  createContextGuardLoader, compactionPausedModels, COMPACTION_FAILURE_PAUSE_MS,
  isCompactionRejection
} = require('./context-guard.cjs');

function options(extra = {}) {
  return {enabled: true, turnLimit: 90, inputItemLimit: 800, contextWindowTokens: 1000,
    autoCompactTokenLimit: 900, ...extra};
}

function assistantHistory(count) {
  return Array.from({length: count}, () => ({type: 'message', role: 'assistant', content: 'done'}));
}

function sseFrame(event, value) {
  return 'event: ' + event + '\ndata: ' + JSON.stringify(value) + '\n\n';
}

test('guard defaults remain disabled and invalid token limits cannot activate it', () => {
  assert.equal(normalizeContextGuardOptions().enabled, false);
  assert.equal(normalizeContextGuardOptions(options({autoCompactTokenLimit: 1000})).enabled, false);
  assert.equal(normalizeContextGuardOptions(options({contextWindowTokens: 0})).enabled, false);
});

test('compression safety defaults and valid overrides survive guard normalization', () => {
  const defaults = normalizeContextGuardOptions(options({compression: {enabled: true}})).compression;
  assert.equal(defaults.minSavedBytes, 128);
  assert.equal(defaults.minSavedRatio, 0.001);
  assert.equal(defaults.lowYieldPauseAfter, 3);
  assert.equal(defaults.lowYieldProbeEvery, 16);
  const custom = normalizeContextGuardOptions(options({compression: {
    enabled: true, minSavedBytes: 256, minSavedRatio: 0.005,
    lowYieldPauseAfter: 4, lowYieldProbeEvery: 24
  }})).compression;
  assert.equal(custom.minSavedBytes, 256);
  assert.equal(custom.minSavedRatio, 0.005);
  assert.equal(custom.lowYieldPauseAfter, 4);
  assert.equal(custom.lowYieldProbeEvery, 24);
});

test('configured and learned model buffering follows its turn threshold while explicit always-buffer models remain buffered', () => {
  const policy = normalizeContextGuardOptions(options({bufferModels: ['model-a'], bufferMinTurns: 60}));
  assert.deepEqual(contextGuardBufferDecision('model-a', 59, policy),
    {mode: 'stream', reason: 'below-min-turns', turns: 59, minTurns: 60});
  assert.deepEqual(contextGuardBufferDecision('model-a', 60, policy),
    {mode: 'buffer', reason: 'threshold-met', turns: 60, minTurns: 60});
  assert.equal(contextGuardBufferDecision('model-b', 100, policy).reason, 'model-not-learned');
  assert.equal(contextGuardBufferDecision('model-b', 1, normalizeContextGuardOptions(options({bufferModels: ['*']}))).mode, 'buffer');
  assert.equal(contextGuardBufferDecision('model-a', 1, normalizeContextGuardOptions(options({bufferModels: ['model-a']}))).mode, 'buffer');
  const learned = normalizeContextGuardOptions(mergeLearnedBufferPolicies(
    options({bufferModels: ['configured-model'], bufferAlwaysModels: ['always-model'], bufferMinTurns: 60}),
    {bufferModels: ['model-a', ' model-a '], bufferAlwaysModels: ['always-model']}));
  assert.deepEqual(learned.bufferModels, ['configured-model', 'model-a']);
  assert.deepEqual(learned.bufferAlwaysModels, ['always-model']);
  assert.deepEqual(contextGuardBufferDecision('model-a', 59, learned),
    {mode: 'stream', reason: 'below-min-turns', turns: 59, minTurns: 60});
  assert.deepEqual(contextGuardBufferDecision('model-a', 60, learned),
    {mode: 'buffer', reason: 'threshold-met', turns: 60, minTurns: 60});
  assert.deepEqual(contextGuardBufferDecision('always-model', 1, learned),
    {mode: 'buffer', reason: 'learned-after-content-error', turns: 1, minTurns: 60});
  assert.equal(contextGuardBufferDecision('model-b', 1, learned).mode, 'stream');
});

test('legacy duplicate always-buffer learning is thresholded unless explicit or backed by after-content evidence', () => {
  const base = options({bufferModels: [], bufferAlwaysModels: [], bufferMinTurns: 60});
  const legacy = normalizeContextGuardOptions(mergeLearnedBufferPolicies(base, {
    bufferModels: ['legacy-model'], bufferAlwaysModels: ['legacy-model']
  }));
  assert.deepEqual(legacy.bufferModels, ['legacy-model']);
  assert.deepEqual(legacy.bufferAlwaysModels, []);
  assert.equal(contextGuardBufferDecision('legacy-model', 59, legacy).mode, 'stream');
  assert.equal(contextGuardBufferDecision('legacy-model', 60, legacy).mode, 'buffer');

  const evidenceBacked = normalizeContextGuardOptions(mergeLearnedBufferPolicies(base, {
    bufferModels: ['legacy-model'], bufferAlwaysModels: ['legacy-model'],
    bufferAlwaysEvidence: {
      'legacy-model': {source: 'post-content-retryable-error', kind: 'transport',
        errorCode: 'upstream_http2_stream_error_after_content', observedAt: '2026-12-20T00:00:00.000Z'}
    }
  }));
  assert.deepEqual(evidenceBacked.bufferAlwaysModels, ['legacy-model']);
  assert.equal(contextGuardBufferDecision('legacy-model', 1, evidenceBacked).mode, 'buffer');

  const explicit = normalizeContextGuardOptions(mergeLearnedBufferPolicies(
    options({bufferAlwaysModels: ['configured-model'], bufferMinTurns: 60}),
    {bufferModels: ['configured-model'], bufferAlwaysModels: ['configured-model']}));
  assert.deepEqual(explicit.bufferAlwaysModels, ['configured-model']);
  assert.equal(contextGuardBufferDecision('configured-model', 1, explicit).mode, 'buffer');

  const standaloneLegacy = normalizeContextGuardOptions(mergeLearnedBufferPolicies(base, {
    bufferAlwaysModels: ['standalone-legacy-model']
  }));
  assert.deepEqual(standaloneLegacy.bufferAlwaysModels, ['standalone-legacy-model']);
});

test('agent and protocol scopes require exact membership or an explicit wildcard', () => {
  const codexResponses = normalizeContextGuardOptions(options({agents: ['codex'], protocols: ['responses']}));
  assert.equal(contextGuardScopeMatches(codexResponses, 'codex', 'responses'), true);
  assert.equal(contextGuardScopeMatches(codexResponses, 'claude', 'responses'), false);
  assert.equal(contextGuardScopeMatches(codexResponses, 'codex', 'messages'), false);
  assert.deepEqual(normalizeContextGuardOptions(options()).agents, ['codex']);
  assert.deepEqual(normalizeContextGuardOptions(options()).protocols, ['responses']);
  const wildcard = normalizeContextGuardOptions(options({agents: ['*'], protocols: ['responses', 'messages']}));
  assert.equal(contextGuardScopeMatches(wildcard, 'other-agent', 'messages'), true);
  assert.equal(contextGuardScopeMatches(wildcard, 'other-agent', 'chat-completions'), false);
});

test('guard decisions expose the configured overflow threshold only for an active scoped request', () => {
  const policy = options({overflowAt: 95, overflowModel: 'safe-overflow-model'});
  const atThreshold = evaluateContextGuard({model: 'model-a', input: assistantHistory(94)},
    '/v1/responses', policy, {sessionStable: true});
  assert.equal(atThreshold.overflowAt, 95);
  assert.equal(atThreshold.overflow, true);
  assert.equal(atThreshold.overflowModel, 'safe-overflow-model');
  const below = evaluateContextGuard({model: 'model-a', input: assistantHistory(93)},
    '/v1/responses', policy, {sessionStable: true});
  assert.equal(below.overflow, false);
  const outOfScope = evaluateContextGuard({model: 'model-a', input: assistantHistory(94)},
    '/v1/responses', {...policy, agents: ['other-agent']}, {sessionStable: true});
  assert.equal(outOfScope.overflow, false);
  assert.equal(outOfScope.skippedReason, 'agent_out_of_scope');
});

test('history count includes assistant and tool-call replies but not user messages', () => {
  const body = {input: [
    {type: 'message', role: 'user', content: 'start'},
    {type: 'message', role: 'assistant', content: 'plan'},
    {type: 'reasoning'},
    {type: 'function_call', name: 'tool'},
    {type: 'function_call_output', output: 'result'},
    {type: 'message', role: 'assistant', content: 'done'}
  ]};
  assert.equal(historyReplies(body), 3);
});

test('guard triggers before either upstream limit and skips native compaction calls', () => {
  const turns = evaluateContextGuard({model: 'model-a', input: assistantHistory(89)}, '/v1/responses', options(), {sessionStable: true});
  assert.equal(turns.turns, 90);
  assert.deepEqual(turns.reasons, ['turn_limit']);
  assert.equal(turns.signalTokens, 901);
  const items = evaluateContextGuard({model: 'model-a', input: Array.from({length: 800}, () => ({type: 'message', role: 'user', content: 'x'}))}, '/v1/responses', options(), {sessionStable: true});
  assert.deepEqual(items.reasons, ['input_item_limit']);
  const compact = evaluateContextGuard({model: 'model-a', input: assistantHistory(99)}, '/v1/responses/compact', options(), {sessionStable: true});
  assert.equal(compact.compactionRequest, true);
  assert.equal(compact.shouldSignal, false);
});

test('guard requires stable session identity and honors exact model scope', () => {
  const body = {model: 'model-a', input: assistantHistory(90)};
  assert.equal(evaluateContextGuard(body, '/v1/responses', options(), {sessionStable: false}).shouldSignal, false);
  assert.equal(evaluateContextGuard(body, '/v1/responses', options({models: ['model-b']}), {sessionStable: true}).shouldSignal, false);
});

test('usage signal changes only total_tokens and is applied once', () => {
  const decision = evaluateContextGuard({model: 'model-a', input: assistantHistory(89)}, '/v1/responses', options(), {sessionStable: true});
  const incomplete = {type: 'response.incomplete', response: {status: 'incomplete',
    incomplete_details: {reason: 'max_output_tokens'}, usage: {input_tokens: 20, output_tokens: 3, total_tokens: 23}}};
  assert.deepEqual(patchCompletedUsage(incomplete, decision), {changed: false, reason: 'not-completed'});
  assert.equal(incomplete.response.usage.total_tokens, 23);
  const value = {type: 'response.completed', response: {status: 'completed', usage: {input_tokens: 20, output_tokens: 3, total_tokens: 23}}};
  const result = patchCompletedUsage(value, decision);
  assert.deepEqual(result, {changed: true, actualTokens: 23, signalTokens: 901, reasons: ['turn_limit']});
  assert.deepEqual(value.response.usage, {input_tokens: 20, output_tokens: 3, total_tokens: 901});
  assert.equal(patchCompletedUsage(value, decision).changed, false);
});

test('SSE usage signal survives arbitrary UTF-8 chunk boundaries and preserves prior events', async () => {
  const decision = evaluateContextGuard({model: 'model-a', input: assistantHistory(89)}, '/v1/responses', options(), {sessionStable: true});
  const source = sseFrame('response.output_text.delta', {type: 'response.output_text.delta', delta: 'hello'})
    + sseFrame('response.completed', {type: 'response.completed', response: {status: 'completed', usage: {input_tokens: 20, output_tokens: 3, total_tokens: 23}}});
  const bytes = Buffer.from(source, 'utf8');
  const signalRows = [];
  const stream = createSseUsageTransform(decision, row => signalRows.push(row));
  const parts = [bytes.subarray(0, 7), bytes.subarray(7, 39), bytes.subarray(39, 79), bytes.subarray(79)];
  const output = await new Promise((resolve, reject) => {
    const chunks = [];
    stream.on('data', chunk => chunks.push(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    for (const part of parts) stream.write(part);
    stream.end();
  });
  assert.match(output, /delta":"hello/);
  const completedData = output.split(/\r?\n/).find(line => line.startsWith('data: ') && line.includes('response.completed'));
  const completed = JSON.parse(completedData.slice(6));
  assert.equal(completed.response.usage.total_tokens, 901);
  assert.equal(completed.response.usage.input_tokens, 20);
  assert.equal(signalRows.length, 1);
  assert.equal(signalRows[0].actualTokens, 23);
});

test('buffered SSE usage signal rewrites only the completed event', () => {
  const decision = evaluateContextGuard({model: 'model-a', input: assistantHistory(89)}, '/v1/responses', options(), {sessionStable: true});
  const source = sseFrame('response.completed', {type: 'response.completed', response: {usage: {input_tokens: 7, output_tokens: 2, total_tokens: 9}}});
  const rewritten = rewriteSseBody(Buffer.from(source), decision).toString('utf8');
  assert.equal(JSON.parse(rewritten.match(/^data: (.+)$/m)[1]).response.usage.total_tokens, 901);
});

test('diagnostics distinguish turn, item, model, and post-output stream errors', () => {
  assert.equal(errorDiagnostic({error: {code: 'session_turn_limit_exceeded'}}).code, 'session_turn_limit_exceeded');
  assert.equal(errorDiagnostic({error: {type: 'invalid_request_error', message: 'Maximum of 1000 items allowed in input'}}).code, 'input_item_limit_exceeded');
  assert.equal(errorDiagnostic({error: {code: 'source_model_unavailable'}}).kind, 'modelUnavailable');
  assert.equal(errorDiagnostic({error: {code: 'upstream_http2_stream_error'}}).kind, 'transport');
  const capacity = errorDiagnostic({error: {type: 'invalid_request_error', code: 'model_not_found',
    message: 'Request body buffering capacity is exhausted; retry later'}});
  assert.equal(capacity.kind, 'availability');
  assert.equal(capacity.code, 'request_body_buffering_capacity');
  assert.equal(errorDiagnostic({error: {type: 'service_unavailable_error', code: 'server_is_overloaded',
    message: 'Request body buffering capacity is exhausted; retry later'}}).kind, 'availability');
  assert.equal(errorDiagnostic({error: {code: 'model_not_found', message: 'model not found'}}).kind, 'modelUnavailable');
});

test('thread affinity persists only a hashed key and survives compaction changing the first message', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-context-guard-'));
  t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
  const filename = path.join(dir, 'session-affinity.json');
  const threadId = 'thread-private-test-id';
  const first = new SessionAffinityStore(filename);
  const session = first.getOrCreate(threadId, () => 'cpa-session-' + 'a'.repeat(40));
  assert.equal(session.sessionId, 'cpa-session-' + 'a'.repeat(40));
  const raw = fs.readFileSync(filename, 'utf8');
  assert.equal(raw.includes(threadId), false);
  const second = new SessionAffinityStore(filename);
  assert.equal(second.getOrCreate(threadId, () => 'cpa-session-' + 'b'.repeat(40)).sessionId, session.sessionId);
});

test('session affinity set persists only accepted generated session identities', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-session-set-'));
  t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
  const filename = path.join(dir, 'session-affinity.json');
  const store = new SessionAffinityStore(filename);
  const sessionId = 'cpa-rotated-' + 'b'.repeat(40);
  assert.equal(store.set('thread-set-test', sessionId), true);
  assert.equal(store.get('thread-set-test'), sessionId);
  assert.equal(store.set('thread-set-test', 'external-session-value'), false);
  assert.equal(new SessionAffinityStore(filename).get('thread-set-test'), sessionId);
});

test('configured guard is disabled when Codex compact settings drift', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-context-policy-'));
  t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
  const policyPath = path.join(dir, 'context-guard.json');
  const configPath = path.join(dir, 'config.toml');
  fs.writeFileSync(policyPath, JSON.stringify(options()));
  fs.writeFileSync(configPath, 'model_context_window = 1000\nmodel_auto_compact_token_limit = 900\n');
  const load = createContextGuardLoader(policyPath, configPath);
  assert.equal(load().enabled, true);
  fs.writeFileSync(configPath, 'model_context_window = 1000\nmodel_auto_compact_token_limit = 850\n');
  assert.equal(load().enabled, false);
  assert.equal(load().status, 'codex-settings-changed');
});

test('window counter advances across failed/restarted attempts and resets for a new Codex window', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-context-window-'));
  t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
  const filename = path.join(dir, 'context-guard-windows.json');
  const threadId = 'private-thread-id';
  const body = {model: 'model-a', prompt_cache_key: threadId, client_metadata: {'x-codex-window-id': 'w1'}, input: []};
  const first = new ContextWindowStore(filename);
  assert.equal(first.reserve(body, body.model).requests, 1);
  assert.equal(first.reserve(body, body.model).requests, 2);
  // Failed requests/tool attempts that vanish from input history still count
  // after the filter process restarts.
  const second = new ContextWindowStore(filename);
  assert.equal(second.reserve(body, body.model).requests, 3);
  assert.equal(second.reserve({...body, client_metadata: {'x-codex-window-id': 'w2'}}, body.model).requests, 1);
  // Only a hash of the thread/window is persisted, not the private ids.
  const raw = fs.readFileSync(filename, 'utf8');
  assert.equal(raw.includes(threadId), false);
  assert.equal(raw.includes('w1'), false);
});

test('guard turns use the durable request count as a lower bound over history', () => {
  const body = {model: 'model-a', input: assistantHistory(2)};
  const fromHistory = evaluateContextGuard(body, '/v1/responses', options(), {sessionStable: true});
  assert.equal(fromHistory.turns, 3);
  const fromCounter = evaluateContextGuard(body, '/v1/responses', options(), {sessionStable: true, priorRequests: 90});
  assert.equal(fromCounter.turns, 90);
  assert.equal(fromCounter.shouldSignal, true);
  assert.deepEqual(fromCounter.reasons, ['turn_limit']);
});

test('per-model policies can disable one dimension or both without changing other models', () => {
  const policy = options({modelPolicies: {
    'gpt-turn-only': {turnLimit: 90, inputItemLimit: null},
    'deepseek-items-only': {turnLimit: null, inputItemLimit: 800},
    'unlimited-model': {turnLimit: null, inputItemLimit: null}
  }});
  const turnOnly = evaluateContextGuard({model: 'gpt-turn-only', input: Array.from({length: 900}, (_, i) =>
    ({type: 'message', role: i % 2 ? 'assistant' : 'user'}))}, '/v1/responses', policy, {sessionStable: true});
  assert.deepEqual(turnOnly.reasons, ['turn_limit']);
  assert.equal(turnOnly.inputItemLimit, null);
  const itemsOnly = evaluateContextGuard({model: 'deepseek-items-only', input: Array.from({length: 800}, () =>
    ({type: 'message', role: 'assistant'}))}, '/v1/responses', policy, {sessionStable: true});
  assert.deepEqual(itemsOnly.reasons, ['input_item_limit']);
  assert.equal(itemsOnly.turnLimit, null);
  const unlimited = evaluateContextGuard({model: 'unlimited-model', input: Array.from({length: 900}, () =>
    ({type: 'message', role: 'assistant'}))}, '/v1/responses', policy, {sessionStable: true});
  assert.deepEqual(unlimited.reasons, []);
  assert.equal(unlimited.shouldSignal, false);
});

test('observed upstream errors produce conservative learned policies only for recognized limit errors', () => {
  const turn = observedLimitPolicy('gpt-6.3-astra', {error: {code: 'session_turn_limit_exceeded',
    message: '当前会话模型已回复 105 轮，达到上限。'}});
  assert.deepEqual({turnLimit: turn.turnLimit, hardTurnLimit: turn.hardTurnLimit},
    {turnLimit: 89, hardTurnLimit: 105});
  const items = observedLimitPolicy('deepseek-v4.1-flash', {error: {type: 'invalid_request_error',
    message: 'Invalid input: Maximum of 1000 items allowed in input. Request id: x'}});
  assert.equal(items.inputItemLimit, 800);
  assert.equal(items.hardInputItemLimit, 1000);
  assert.equal(observedLimitPolicy('gpt-6.3-astra', {error: {message: 'Upstream request failed'}}), null);
});

test('learning one hard-limit dimension keeps the other previously learned limit', () => {
  const turn = observedLimitPolicy('same-model', {error: {code: 'session_turn_limit_exceeded',
    message: 'current model has reached 105 model turns'}});
  const items = observedLimitPolicy('same-model', {error: {type: 'invalid_request_error',
    message: 'Invalid input: Maximum of 1000 items allowed in input.'}});
  const both = mergeObservedLimitRule(mergeObservedLimitRule(null, turn), items);
  assert.equal(both.turnLimit, 89);
  assert.equal(both.hardTurnLimit, 105);
  assert.equal(both.inputItemLimit, 800);
  assert.equal(both.hardInputItemLimit, 1000);
  const still = mergeObservedLimitRule(both, observedLimitPolicy('same-model', {
    error: {code: 'session_turn_limit_exceeded', message: 'reached 105 model turns'}}));
  assert.equal(still.turnLimit, 89);
  assert.equal(still.inputItemLimit, 800);
  assert.equal(still.hardInputItemLimit, 1000, 'earlier evidence survives another turn-limit error');
  assert.deepEqual(mergeObservedLimitRule(null, turn), {
    ...turn, turnLimit: 89, inputItemLimit: null
  });
});

test('message-only limit errors are recognized and only invalid_prompt arms the compaction pause', () => {
  assert.equal(errorDiagnostic({error: {type: 'invalid_request_error',
    message: '当前会话模型已回复 105 轮，达到上限。'}}).code, 'session_turn_limit_exceeded');
  assert.equal(errorDiagnostic({error: {type: 'invalid_request_error',
    message: 'session reached 105 model turns'}}).code, 'session_turn_limit_exceeded');
  assert.equal(errorDiagnostic({error: {code: 'input_item_limit_exceeded'}}).code,
    'input_item_limit_exceeded');
  assert.equal(errorDiagnostic({error: {type: 'invalid_request_error',
    message: 'Maximum of 1000 items allowed in input'}}).hardInputItemLimit, 1000);
  assert.equal(isCompactionRejection('invalid_prompt'), true);
  assert.equal(isCompactionRejection('invalid_compaction_prompt'), true);
  assert.equal(isCompactionRejection('invalid_request_error', '{"error":{"message":"invalid prompt"}}'), true);
  assert.equal(isCompactionRejection('invalid_request_error', '{"error":{"message":"prompt is invalid"}}'), true);
  for (const code of ['invalid_api_key', 'insufficient_quota', 'rate_limit_exceeded',
    'source_model_unavailable', 'session_turn_limit_exceeded', 'upstream_error'])
    assert.equal(isCompactionRejection(code), false, code);
});

test('route identity wins, conflicting or missing evidence cannot make a window sticky',()=>{
  const {ContextWindowStore}=require('./context-guard.cjs');
  const route={'x-cpa-route-id':'a'.repeat(40)};
  const point=extractAccountFingerprint(route);
  assert.ok(point);
  assert.equal(extractAccountFingerprint({...route,'x-cpa-account-id':'untrusted'}),point);
  assert.equal(extractAccountFingerprint({'x-cpa-route-id':'a'.repeat(40)+', '+'b'.repeat(40)}),'');
  const store=new ContextWindowStore(null);
  const body={input:[],model:'m'};
  store.reserve(body,'m',{});store.noteAccount(body,'m',point,{});
  assert.equal(store.reserve(body,'m',{}).accountFingerprint,point);
  store.noteAccount(body,'m','',{});
  assert.equal(store.reserve(body,'m',{}).accountFingerprint,'');
});

test('account headers hash to a stable opaque fingerprint and account policy wins over model policy', () => {
  const first = extractAccountFingerprint({'x-cpa-account-id': 'account-private-example'});
  const second = extractAccountFingerprint({'x-cpa-account-id': 'account-private-example'});
  assert.match(first, /^[0-9a-f]{16}$/);
  assert.equal(first, second);
  assert.notEqual(first, extractAccountFingerprint({'x-cpa-account-id': 'another-account'}));
  const policy = options({modelPolicies: {'model-a': {turnLimit: 90, inputItemLimit: 800}},
    accountPolicies: {[first]: {'model-a': {turnLimit: 5, inputItemLimit: null}}}});
  const decision = evaluateContextGuard({model: 'model-a', input: assistantHistory(5)}, '/v1/responses',
    policy, {sessionStable: true, accountFingerprint: first});
  assert.deepEqual(decision.reasons, ['turn_limit']);
  assert.equal(decision.turnLimit, 5);
  assert.equal(decision.inputItemLimit, null);
});

test('synthetic usage clears the effective 90% auto-compact threshold, not the full 1M window', () => {
  const normalized = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000});
  assert.equal(normalized.signalTokens, 900001, 'min(950000, 90% of 1000000) + 1');
  assert.equal(normalizeContextGuardOptions(options()).signalTokens, 901);
});

test('recent compaction rejection pauses only proactive signaling and automatically expires', () => {
  const now = Date.parse('2026-12-23T12:00:00.000Z');
  const learned = {compactionFailures: {
    'model-a': {failures: 2, lastErrorCode: 'invalid_prompt', observedAt: '2026-12-23T10:53:03.000Z'},
    'model-b': {failures: 1, lastErrorCode: 'invalid_prompt', observedAt: '2026-12-23T04:00:00.000Z'}
  }};
  assert.deepEqual(compactionPausedModels(learned, now), ['model-a']);
  const paused = evaluateContextGuard({model: 'model-a', input: assistantHistory(99)}, '/v1/responses',
    options({contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, compactionPausedModels: ['model-a']}),
    {sessionStable: true});
  assert.equal(paused.compactionPaused, true);
  assert.equal(paused.shouldSignal, false);
  assert.equal(paused.overflow, false);
  assert.equal(paused.skippedReason, 'compaction-failed-recently');
  assert.deepEqual(paused.reasons, ['turn_limit'], 'the original trigger stays visible for diagnosis');
  const other = evaluateContextGuard({model: 'model-b', input: assistantHistory(99)}, '/v1/responses',
    options({contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, compactionPausedModels: ['model-a']}),
    {sessionStable: true});
  assert.equal(other.shouldSignal, true);
  assert.deepEqual(compactionPausedModels(learned, now + COMPACTION_FAILURE_PAUSE_MS), []);
});

test('a window-scoped compaction failure pauses only that conversation window', () => {
  const observedAt = new Date().toISOString();
  const metadata = windowId => ({'x-codex-window-id': windowId});
  const bodyA = {model: 'model-a', client_metadata: metadata('window-a'), input: assistantHistory(99)};
  const bodyB = {model: 'model-a', client_metadata: metadata('window-b'), input: assistantHistory(99)};
  const bodyNew = {model: 'model-a', client_metadata: metadata('window-c-new'), input: assistantHistory(99)};
  const keyA = contextWindowKey(bodyA, 'model-a');
  const keyB = contextWindowKey(bodyB, 'model-a');
  const learned = {compactionFailures: {
    [keyA]: {model: 'model-a', windowKey: keyA, failures: 2, lastErrorCode: 'invalid_prompt', observedAt},
    // A second failed window must remain paused independently while a third
    // window still receives its proactive signal.
    [keyB]: {model: 'model-a', windowKey: keyB, failures: 1, lastErrorCode: 'invalid_prompt', observedAt}
  }};
  assert.deepEqual(compactionPausedModels(learned), [],
    'a window-scoped record must not become a model-wide pause list');
  const guard = options({contextWindowTokens: 1000000, autoCompactTokenLimit: 950000,
    compactionFailures: learned.compactionFailures});
  const sameWindow = evaluateContextGuard(bodyA, '/v1/responses', guard, {sessionStable: true});
  assert.equal(sameWindow.compactionPaused, true);
  assert.equal(sameWindow.shouldSignal, false);
  assert.equal(sameWindow.skippedReason, 'compaction-failed-recently');
  assert.equal(sameWindow.compactionWindowKey, keyA);
  const otherWindow = evaluateContextGuard(bodyB, '/v1/responses', guard, {sessionStable: true});
  assert.equal(otherWindow.compactionPaused, true, 'a second failed window keeps its own pause');
  assert.equal(otherWindow.shouldSignal, false);
  const newWindow = evaluateContextGuard(bodyNew, '/v1/responses', guard, {sessionStable: true});
  assert.equal(newWindow.compactionPaused, false);
  assert.equal(newWindow.shouldSignal, true, 'a new Codex window is not blocked by older failed windows');
  const expired = JSON.parse(JSON.stringify(learned));
  for (const entry of Object.values(expired.compactionFailures)) {
    entry.observedAt = new Date(Date.now() - COMPACTION_FAILURE_PAUSE_MS - 1000).toISOString();
  }
  const expiredDecision = evaluateContextGuard(bodyA, '/v1/responses',
    options({contextWindowTokens: 1000000, autoCompactTokenLimit: 950000,
      compactionFailures: expired.compactionFailures}), {sessionStable: true});
  assert.equal(expiredDecision.shouldSignal, true, 'the per-window pause expires after six hours');
});

test('learned guard config is rebuilt per request, inherits global limits, and expires sticky pauses', () => {
  const {mergeLearnedContextGuardConfig} = require('./filter.cjs');
  const base = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, modelPolicies: {}});
  const learned = {models: {m: {turnLimit: 89, inputItemLimit: null, hardTurnLimit: 105}}};
  const first = mergeLearnedContextGuardConfig(base, learned, Date.now());
  assert.equal(first.modelPolicies.m.turnLimit, 89);
  assert.equal(first.modelPolicies.m.inputItemLimit, undefined,
    'the unobserved learned dimension is omitted so normalize uses the global 800 limit');
  assert.equal(base.modelPolicies.m, undefined, 'the loader cache is never mutated');
  const body = {model: 'm', input: [
    ...assistantHistory(89),
    ...Array.from({length: 711}, () => ({type: 'message', role: 'user', content: 'x'}))
  ]};
  const effective = evaluateContextGuard(body, '/v1/responses', first, {sessionStable: true});
  assert.equal(effective.turnLimit, 89);
  assert.equal(effective.inputItemLimit, 800);
  assert.deepEqual(effective.reasons, ['turn_limit', 'input_item_limit']);

  const updated = mergeLearnedContextGuardConfig(base, {
    models: {m: {turnLimit: 50, inputItemLimit: 700}}
  }, Date.now());
  assert.deepEqual({turnLimit: updated.modelPolicies.m.turnLimit,
    inputItemLimit: updated.modelPolicies.m.inputItemLimit}, {turnLimit: 50, inputItemLimit: 700});
  assert.equal(first.modelPolicies.m.turnLimit, 89, 'a prior result keeps its own snapshot');
  assert.equal(base.modelPolicies.m, undefined);

  const expired = new Date(Date.now() - 7 * 60 * 60 * 1000).toISOString();
  const expiredConfig = mergeLearnedContextGuardConfig(base,
    {compactionFailures: {m: {failures: 2, lastErrorCode: 'invalid_prompt', observedAt: expired}}}, Date.now());
  assert.deepEqual(expiredConfig.compactionPausedModels, []);
  const freshConfig = mergeLearnedContextGuardConfig(base,
    {compactionFailures: {m: {failures: 2, lastErrorCode: 'invalid_prompt', observedAt: new Date().toISOString()}}}, Date.now());
  assert.deepEqual(freshConfig.compactionPausedModels, ['m']);
  const after = mergeLearnedContextGuardConfig(base,
    {compactionFailures: {m: {failures: 2, lastErrorCode: 'invalid_prompt', observedAt: expired}}}, Date.now());
  assert.deepEqual(after.compactionPausedModels, [],
    'a later call drops the expired pause instead of retaining it on a cached object');
  assert.deepEqual(base.compactionPausedModels, [], 'base cache still has no pause');
});

test('observer limits work without a local model map and retain explicit overrides', () => {
  const {mergeLearnedContextGuardConfig} = require('./filter.cjs');
  const base = {modelPolicies: {manual: {turnLimit: null}}};
  const observed = {fresh: {hardTurnLimit: 80}, manual: {turnLimit: 50}};
  for (const learned of [{}, null, {windows: {}}, {models: null}, {models: []}, {models: 'invalid'}]) {
    const merged = mergeLearnedContextGuardConfig(base, learned, Date.now(), observed);
    assert.equal(merged.modelPolicies.fresh?.turnLimit, 68);
    assert.equal(merged.modelPolicies.manual.turnLimit, null);
    assert.equal(base.modelPolicies.fresh, undefined);
  }
});

test('observer model policies merge conservatively without weakening stricter learned limits', () => {
  const {mergeLearnedContextGuardConfig} = require('./filter.cjs');
  const base = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, modelPolicies: {}});
  const learned = {models: {'observer-model': {hardTurnLimit: 100, turnLimit: 85}}};
  const observed = {
    'observer-model': {hardTurnLimit: 105, turnLimit: 89},
    'observer-new-model': {hardInputItemLimit: 1000, inputItemLimit: 800}
  };
  const merged = mergeLearnedContextGuardConfig(base, learned, Date.now(), observed);
  assert.equal(merged.modelPolicies['observer-model'].hardTurnLimit, 100);
  assert.equal(merged.modelPolicies['observer-model'].turnLimit, 85);
  assert.equal(merged.modelPolicies['observer-new-model'].inputItemLimit, 800);
  assert.equal(merged.modelPolicies['observer-new-model'].turnLimit, undefined,
    'an unobserved dimension stays omitted and inherits the global limit');
  assert.equal(base.modelPolicies['observer-model'], undefined);
  const explicit = mergeLearnedContextGuardConfig({...base,
    modelPolicies: {'observer-model': {hardTurnLimit: 90, turnLimit: 80}}},
    learned, Date.now(), observed);
  assert.equal(explicit.modelPolicies['observer-model'].hardTurnLimit, 90,
    'explicit configured policies still win over local observations');
});


test('read limits only from the rejecting error, across supported localizations and wrappers', () => {
  for (const [message, turns] of [['session reached 41 model turns', 41], ['本会话最多支持 53 轮', 53],
    ['The maximum number of model turns per session is 67.', 67], ['session turn limit: 49', 49]]) {
    const rule = observedLimitPolicy('m', {error: {message}});
    assert.equal(rule?.hardTurnLimit, turns, message);
  }
  for (const [message, items] of [['Maximum of 756 items allowed in input', 756],
    ['input must contain at most 231 items', 231], ['最多允许 343 个输入项', 343],
    ['input array too long. Expected an array with at most 511 items, but got 702 items instead.', 511]]) {
    assert.equal(observedLimitPolicy('m', {error: {message}})?.hardInputItemLimit, items, message);
  }
  assert.equal(observedLimitPolicy('m', {error: {code: 'session_turn_limit_exceeded'},
    output: 'Session reached 81 model turns'}), null);
  for (const message of ['at most 300 tokens', '99 items received', '最大输出 11 轮', 'quota exceeded',
    'array too long. Expected an array with at most 2 items', 'input must contain at most 0 items']) {
    assert.equal(observedLimitPolicy('m', {error: {message}}), null, message);
  }
});

test('high session caps retain model-turn counting while time-bucket quotas stay separate', () => {
  const reached = errorDiagnostic({error:{message:'This conversation has reached 1000 turns'}});
  assert.deepEqual(reached,{code:'session_turn_limit_exceeded',kind:'contextLimit',hardTurnLimit:1000,countBy:'assistant'});
  const field = errorDiagnostic({error:{code:'session_turn_limit_exceeded',max_turns:1000}});
  assert.equal(field.hardTurnLimit,1000);assert.equal(field.countBy,'assistant');
  assert.equal(errorDiagnostic({error:{message:'maximum of 105 turns per day'}}).code,'other');
  assert.equal(errorDiagnostic({error:{message:'maximum of 105 model turns per day'}}).kind,null);
});

test('a delayed response cannot overwrite a newer reservation and a folded input retains its window', () => {
  const store = new ContextWindowStore(null);
  const body = {model:'m',input:[{role:'user',content:'original'}]};
  const older = store.reserve(body,'m');
  const newer = store.reserve(body,'m');
  store.noteAccount({...body,input:[]},'m','0123456789abcdef',{},newer);
  store.noteAccount(body,'m','abcdef0123456789',{},older);
  assert.equal(store.reserve(body,'m').accountFingerprint,'0123456789abcdef');
  assert.equal(store.reserve({...body,input:[]},'m').accountFingerprint,'');
});

test('a caller session separates identical prefixes without exposing the supplied identity', () => {
  const store = new ContextWindowStore(null);
  const body = {model: 'm', input: [{role:'user', content:'same'}]};
  const a = {'session-id':'first-private'}, b = {session_id:'second-private'};
  store.reserve(body,'m',a);
  store.noteAccount(body,'m','0123456789abcdef',a);
  assert.equal(store.reserve(body,'m',b).requests, 1);
  assert.equal(store.reserve(body,'m',b).accountFingerprint, '');
  assert.equal(store.reserve(body,'m',a).accountFingerprint, '0123456789abcdef');
  assert.notEqual(contextWindowKey(body,'m',a), contextWindowKey(body,'m',b));
  assert.doesNotMatch(JSON.stringify([...store.entries]), /first-private|second-private/);
});


test('explicit context capacity is bound to the rejecting scope and never inferred from output, usage or a quota',()=>{
 const body={model:'context-fixture',thread_id:'A',input:[]};
 const error={error:{code:'invalid_request_error',message:"This model's maximum context length is 8,192 tokens. You requested 9430 tokens."}};
 assert.equal(errorDiagnostic(error).kind,'contextLimit');
 const learned=observedLimitPolicy(body.model,error);
 assert.equal(learned.hardContextTokens,8192);
 for (const message of ['上下文窗口上限为 8192 tokens，当前使用 9430 tokens','maximum context length of 8192 tokens'])
   assert.equal(observedLimitPolicy(body.model,{error:{message}})?.hardContextTokens,8192);
 for(const value of [{error:{code:'prompt_too_long',message:'requested 9430 tokens'}},{error:{code:'context_length_exceeded'}},
  {error:{code:'quota_exhausted', message:'maximum context length is 8192 tokens'}},
  {error:{message:'max_output_tokens must be 8192'}},{type:'response.incomplete',incomplete_details:{reason:'max_output_tokens'},usage:{total_tokens:8192}}])
   assert.equal(observedLimitPolicy(body.model,value),null);
 const opts=options({contextWindowTokens:100000,autoCompactTokenLimit:92000,windowPolicies:{[contextWindowKey(body,body.model)]:learned}});
 const decision=evaluateContextGuard(body,'/v1/responses',opts,{sessionStable:true});
 assert.equal(decision.hardContextTokens,8192);
 const response=n=>({status:'completed',usage:{total_tokens:n}});
 assert.equal(patchCompletedUsage(response(500),decision).changed,false);
 assert.equal(patchCompletedUsage(response(8000),decision).changed,true);
 assert.ok(decision.reasons.includes('context_token_limit'));
 const other=evaluateContextGuard({...body,thread_id:'B'},'/v1/responses',opts,{sessionStable:true});
 assert.ok(!other.hardContextTokens);assert.equal(patchCompletedUsage(response(8000),other).changed,false);
});

test('parallel calls count once, sequential results still separate replies',()=>{
 const batch=[{type:'function_call',call_id:'x'},{type:'custom_tool_call',call_id:'y'},
   {type:'function_call_output',call_id:'x'},{type:'custom_tool_call_output',call_id:'y'}];
 const before=JSON.stringify(batch);
 assert.equal(historyReplies({input:batch}),1);
 assert.equal(historyReplies({input:[...batch,...batch]}),2);
 assert.equal(JSON.stringify(batch),before);
});

test('oversized partial frame streams before its separator and resumes parsing',async()=>{
  const transform=createSseUsageTransform(null,()=>{},128);let text='';transform.setEncoding('utf8');transform.on('data',chunk=>text+=chunk);
  const prefix='data: '+ '文'.repeat(256);const bytes=Buffer.from(prefix);
  transform.write(bytes.subarray(0,500));assert.ok(text.length>0);
  transform.write(bytes.subarray(500));transform.write('\r\n\r');
  const done='data: {"type":"response.done","response":{"status":"completed"}}\n\n';
  transform.end('\n'+done);await require('node:events').once(transform,'end');
  assert.equal(text,prefix+'\r\n\r\n'+done.replace('response.done','response.completed'));
});

test('optional tenant scope isolates affinity/window keys while local derivations stay byte-identical', () => {
  const {createHash} = require('node:crypto');
  const legacyThreadKey = createHash('sha256').update('codex-thread:shared-thread').digest('hex');
  const legacySessionId = 'cpa-session-' + createHash('sha256').update(JSON.stringify(['m', '', 'same'])).digest('hex').slice(0, 40);

  // Same thread id in one store must resolve to separate durable identities per tenant.
  const affinity = new SessionAffinityStore(null);
  assert.equal(affinity.key('shared-thread'), legacyThreadKey);
  assert.equal(affinity.key('shared-thread', null), legacyThreadKey);
  assert.notEqual(affinity.key('shared-thread', 'tenant-a'), legacyThreadKey);
  assert.notEqual(affinity.key('shared-thread', 'tenant-a'), affinity.key('shared-thread', 'tenant-b'));
  const first = affinity.getOrCreate('shared-thread', () => 'cpa-session-' + 'a'.repeat(40), 'tenant-a');
  const second = affinity.getOrCreate('shared-thread', () => 'cpa-session-' + 'b'.repeat(40), 'tenant-b');
  assert.equal(first.existing, false);
  assert.equal(second.existing, false);
  assert.notEqual(first.sessionId, second.sessionId);
  assert.equal(affinity.get('shared-thread', 'tenant-a'), first.sessionId);
  assert.equal(affinity.get('shared-thread', 'tenant-b'), second.sessionId);
  assert.equal(affinity.get('shared-thread'), null);
  assert.equal(affinity.set('second-thread', legacySessionId, 'tenant-a'), true);
  assert.equal(affinity.get('second-thread', 'tenant-a'), legacySessionId);
  assert.equal(affinity.get('second-thread'), null);
  assert.equal(affinity.entries.size, 3);

  // A single window identity (same thread/session/body) is partitioned by tenant.
  const body = {model: 'm', client_metadata: {thread_id: 'shared-thread'}, input: [{role: 'user', content: 'same'}]};
  const localKey = contextWindowKey(body, 'm', {});
  assert.equal(contextWindowKey(body, 'm', {}, undefined), localKey);
  assert.equal(contextWindowKey(body, 'm', {}, null), localKey);
  const keyA = contextWindowKey(body, 'm', {}, 'tenant-a');
  const keyB = contextWindowKey(body, 'm', {}, 'tenant-b');
  assert.match(keyA, /^[0-9a-f]{64}$/);
  assert.notEqual(keyA, keyB);
  assert.notEqual(keyA, localKey);

  const windows = new ContextWindowStore(null);
  assert.equal(windows.reserve(body, 'm', {}, 'tenant-a').requests, 1);
  assert.equal(windows.reserve(body, 'm', {}, 'tenant-b').requests, 1);
  assert.equal(windows.reserve(body, 'm', {}, 'tenant-a').requests, 2);
  assert.equal(windows.reserve(body, 'm', {}).requests, 1);
  assert.equal(windows.entries.size, 3);
  assert.equal(windows.entries.get(keyA).requests, 2);
  assert.equal(windows.entries.get(keyB).requests, 1);
  // Account evidence without a reservation uses the caller's tenant scope.
  assert.equal(windows.noteAccount(body, 'm', '0123456789abcdef', {}, undefined, 'tenant-b'), true);
  assert.equal(windows.entries.get(keyB).accountFingerprint, '0123456789abcdef');
  assert.equal(windows.entries.get(keyA).accountFingerprint, undefined);
  assert.equal(windows.entries.get(localKey).accountFingerprint, undefined);

  // The guard's compaction-failure window key follows the same tenant scope.
  const guardOptions = options({turnLimit: 2});
  const scoped = evaluateContextGuard(body, '/v1/responses', guardOptions, {sessionStable: true, tenantId: 'tenant-a'});
  const other = evaluateContextGuard(body, '/v1/responses', guardOptions, {sessionStable: true, tenantId: 'tenant-b'});
  const local = evaluateContextGuard(body, '/v1/responses', guardOptions, {sessionStable: true});
  assert.equal(scoped.compactionWindowKey, keyA);
  assert.equal(other.compactionWindowKey, keyB);
  assert.equal(local.compactionWindowKey, localKey);
});


test('an explicit longer model or account window cannot trigger overflow at a lower global threshold',()=>{
  const body={model:'primary',input:[{role:'user',content:'hello'}]};
  const fp='a'.repeat(40);
  for (const policy of [{modelPolicies:{primary:{turnLimit:150}}},{accountPolicies:{[fp]:{primary:{turnLimit:150}}}}]) {
    const config=options({overflowModel:'fallback',overflowAt:95,...policy});
    const evaluate=priorRequests=>evaluateContextGuard(body,'/responses',config,{sessionStable:true,priorRequests,accountFingerprint:fp});
    const before=evaluate(95);assert.equal(before.turnLimit,150);assert.deepEqual(before.reasons,[]);
    assert.equal(before.overflow,false);assert.equal(before.overflowAt,150);assert.equal(before.shouldSignal,false);
    const after=evaluate(150);assert.equal(after.shouldSignal,true);assert.equal(after.overflow,true);
  }
});
