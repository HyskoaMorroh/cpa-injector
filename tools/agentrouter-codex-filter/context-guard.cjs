'use strict';

const fs = require('node:fs');
const path = require('node:path');
const {createHash} = require('node:crypto');
const {Transform} = require('node:stream');
const {StringDecoder} = require('node:string_decoder');
const {uniqueJsonMembers} = require('./image-recovery.cjs');
const {build: upstreamBuild} = require('./online-policy.cjs');

const {turnLimitError} = require('./turn-window.cjs');
const SESSION_HEADER_NAMES = ['session_id', 'session-id', 'conversation_id', 'x-session-affinity', 'x-session-id', 'x-conversation-id', 'x-opencode-session'];
const DEFAULT_AGENTS = Object.freeze(['codex']);
const DEFAULT_PROTOCOLS = Object.freeze(['responses']);
const DEFAULT_COMPACTION_PROMPT = 'You are performing a CONTEXT CHECKPOINT COMPACTION.';
// A deterministic compaction rejection (for example invalid_prompt) means the
// next proactive compaction for this model is likely to fail the same way.
// Pause only the synthetic-usage signal. A stateless guard-enabled session-turn
// rejection can rotate only the upstream session identifier and retry in the
// same client conversation; bound/stateful requests are never rotated. Explicit
// numeric input-item limits may still use the separate one-time emergency trim
// path. A successful compaction clears the pause immediately.
const COMPACTION_FAILURE_PAUSE_MS = 6 * 60 * 60 * 1000;
function validPersistedSessionId(value) {
  return typeof value === 'string' && (value.startsWith('cpa-session-') || value.startsWith('cpa-rotated-'));
}
const DEFAULTS = Object.freeze({
  version: 1, enabled: false, turnLimit: 90, inputItemLimit: 800,
  contextWindowTokens: 0, autoCompactTokenLimit: 0, models: []
});

function positiveInteger(value, fallback, maximum = Number.MAX_SAFE_INTEGER) {
  return Number.isSafeInteger(value) && value > 0 && value <= maximum ? value : fallback;
}

function nonNegativeInteger(value, fallback, maximum = Number.MAX_SAFE_INTEGER) {
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) && parsed >= 0 && parsed <= maximum ? parsed : fallback;
}

function normalizedStringList(value, fallback) {
  return Array.isArray(value)
    ? value.filter(item => typeof item === 'string' && item.trim()).map(item => item.trim())
    : [...fallback];
}

function contextGuardScopeMatches(options, agent = 'codex', protocol = 'responses') {
  const normalized = options && Array.isArray(options.agents) && Array.isArray(options.protocols)
    ? options : normalizeContextGuardOptions(options);
  const matches = (scope, value) => scope.includes('*') || scope.includes(value);
  return matches(normalized.agents, agent) && matches(normalized.protocols, protocol);
}

function normalizeContextGuardOptions(options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) options = {};
  const contextWindowTokens = positiveInteger(options.contextWindowTokens, 0);
  const autoCompactTokenLimit = positiveInteger(options.autoCompactTokenLimit, 0);
  const settingsValid = contextWindowTokens > 0 && autoCompactTokenLimit > 0
    && autoCompactTokenLimit < contextWindowTokens && autoCompactTokenLimit < Number.MAX_SAFE_INTEGER;
  const models = Array.isArray(options.models)
    ? options.models.filter(value => typeof value === 'string' && value.trim()).map(value => value.trim()) : [];
  // Optional per-model overrides.  A null dimension explicitly means "do not
  // apply this guard for this model" (for upstreams/models without that
  // limit).  This is exact-match only: a model absent here keeps the global
  // defaults instead of guessing a limit.
  const modelPolicies = {};
  if (options.modelPolicies && typeof options.modelPolicies === 'object' && !Array.isArray(options.modelPolicies)) {
    for (const [rawModel, rawRule] of Object.entries(options.modelPolicies)) {
      const modelName = typeof rawModel === 'string' ? rawModel.trim() : '';
      const rule = rawRule && typeof rawRule === 'object' && !Array.isArray(rawRule) ? rawRule : {};
      if (!modelName) continue;
      modelPolicies[modelName] = {
        turnLimit: rule.turnLimit === null ? null : positiveInteger(rule.turnLimit, options.turnLimit, 100000),
        inputItemLimit: rule.inputItemLimit === null ? null
          : positiveInteger(rule.inputItemLimit, options.inputItemLimit, 1000000)
      };
    }
  }
  const configured = options.enabled === true;
  const compressionSource = options.compression && typeof options.compression === 'object' && !Array.isArray(options.compression)
    ? options.compression : null;
  const compression = compressionSource ? {
    ...compressionSource,
    minSavedBytes: nonNegativeInteger(compressionSource.minSavedBytes, 128, 100000000),
    minSavedRatio: Number.isFinite(Number(compressionSource.minSavedRatio))
      && Number(compressionSource.minSavedRatio) >= 0 && Number(compressionSource.minSavedRatio) <= 1
      ? Number(compressionSource.minSavedRatio) : 0.001,
    lowYieldPauseAfter: nonNegativeInteger(compressionSource.lowYieldPauseAfter, 3, 1000),
    lowYieldProbeEvery: positiveInteger(compressionSource.lowYieldProbeEvery, 16, 10000)
  } : null;
  const agents = normalizedStringList(options.agents, DEFAULT_AGENTS);
  const protocols = normalizedStringList(options.protocols, DEFAULT_PROTOCOLS);
  const turnLimit = positiveInteger(options.turnLimit, DEFAULTS.turnLimit, 100000);
  const overflowModel = typeof options.overflowModel === 'string' ? options.overflowModel.trim() : '';
  const overflowAt = Math.max(turnLimit, positiveInteger(options.overflowAt, Math.max(turnLimit, 95), 100000));
  return {
    version: 1, configured, enabled: configured && settingsValid,
    status: !configured ? 'disabled' : settingsValid ? 'enabled' : 'invalid-token-settings',
    turnLimit: turnLimit,
    inputItemLimit: positiveInteger(options.inputItemLimit, DEFAULTS.inputItemLimit, 1000000),
    overflowAt, overflowModel,
    contextWindowTokens, autoCompactTokenLimit,
    // Codex treats min(configured auto-compact limit, 90% of the window) as its
    // automatic-compaction threshold. Exceed that exact line instead of the
    // wider full-window line: it avoids claiming the whole 1M window is full
    // when the guard is merely forcing a turn-limit rollover.
    signalTokens: settingsValid
      ? Math.min(autoCompactTokenLimit, Math.floor(contextWindowTokens * 0.9)) + 1 : 0,
    models, modelPolicies, compression, agents, protocols,
    pirten: {providers: Array.isArray(options.pirten?.providers)
      ? options.pirten.providers.filter(host=>typeof host==='string' && /^[a-z0-9.-]+$/i.test(host)).map(host=>host.toLowerCase()) : [],
      protectTools:options.pirten?.protectTools !== false,
      ...Object.fromEntries(['rewriteToolCalls','rewriteReplies','protectSubagents']
        .filter(key=>typeof options.pirten?.[key]==='boolean').map(key=>[key,options.pirten[key]]))},
    turnWindow: options.turnWindow && typeof options.turnWindow === 'object' ? options.turnWindow : {},
    windowPolicies: options.windowPolicies && typeof options.windowPolicies === 'object' ? options.windowPolicies : {},
    bufferModels: Array.isArray(options.bufferModels)
      ? options.bufferModels.filter(x => typeof x === 'string' && x.trim()).map(x => x.trim()) : [],
    bufferAlwaysModels: Array.isArray(options.bufferAlwaysModels)
      ? options.bufferAlwaysModels.filter(x => typeof x === 'string' && x.trim()).map(x => x.trim()) : [],
    bufferMinTurns: Number.isFinite(Number(options.bufferMinTurns))
      ? Math.max(0, Math.floor(Number(options.bufferMinTurns))) : 0,
    compactionPausedModels: Array.isArray(options.compactionPausedModels)
      ? [...new Set(options.compactionPausedModels.filter(x => typeof x === 'string' && x.trim()).map(x => x.trim()))]
      : [],
    // Raw learned compaction-failure records. Model-wide legacy records live in
    // compactionPausedModels; records carrying a windowKey are evaluated for the
    // current conversation window only (see evaluateContextGuard).
    compactionFailures: options.compactionFailures && typeof options.compactionFailures === 'object'
      && !Array.isArray(options.compactionFailures) ? options.compactionFailures : {},
    accountPolicies: options.accountPolicies && typeof options.accountPolicies === 'object'
      && !Array.isArray(options.accountPolicies) ? options.accountPolicies : null
  };
}

function contextGuardBufferDecision(model, turns, options = {}) {
  const bufferModels = Array.isArray(options.bufferModels) ? options.bufferModels : [];
  const bufferAlwaysModels = Array.isArray(options.bufferAlwaysModels) ? options.bufferAlwaysModels : [];
  const minTurns = nonNegativeInteger(options.bufferMinTurns, 0, 1000000);
  const observedTurns = nonNegativeInteger(turns, 0, 1000000);
  if (bufferAlwaysModels.includes('*') || bufferAlwaysModels.includes(model)) {
    return {mode: 'buffer', reason: 'learned-after-content-error', turns: observedTurns, minTurns};
  }
  const modelLearned = bufferModels.includes('*') || bufferModels.includes(model);
  if (!modelLearned) return {mode: 'stream', reason: 'model-not-learned', turns: observedTurns, minTurns};
  if (observedTurns < minTurns) return {mode: 'stream', reason: 'below-min-turns', turns: observedTurns, minTurns};
  return {mode: 'buffer', reason: 'threshold-met', turns: observedTurns, minTurns};
}

function mergeLearnedBufferPolicies(options = {}, learned = {}) {
  const mergeNames = (...lists) => [...new Set(lists.flatMap(list => Array.isArray(list) ? list : [])
    .filter(name => typeof name === 'string' && name.trim()).map(name => name.trim()))];
  const configuredAlways = mergeNames(options.bufferAlwaysModels);
  const learnedBuffer = mergeNames(learned.bufferModels);
  const learnedAlways = mergeNames(learned.bufferAlwaysModels);
  const evidence = learned.bufferAlwaysEvidence && typeof learned.bufferAlwaysEvidence === 'object'
    && !Array.isArray(learned.bufferAlwaysEvidence) ? learned.bufferAlwaysEvidence : {};
  const hasAfterContentEvidence = model => {
    if (!Object.prototype.hasOwnProperty.call(evidence, model)) return false;
    const item = evidence[model];
    return Boolean(item && typeof item === 'object' && !Array.isArray(item)
      && item.source === 'post-content-retryable-error'
      && typeof item.kind === 'string' && item.kind.trim()
      && typeof item.errorCode === 'string' && /_after_content$/i.test(item.errorCode.trim())
      && Number.isFinite(Date.parse(item.observedAt)));
  };
  const evidenceBackedAlways = learnedAlways.filter(hasAfterContentEvidence);
  // Older releases copied bufferModels into bufferAlwaysModels without recording
  // why. Treat only that duplicate as a legacy promotion and put it back behind
  // bufferMinTurns. Keep explicit rules, evidenced recurrences, and standalone
  // legacy always-buffer rules intact because their origin cannot be disproved.
  const legacyDuplicatePromotions = learnedAlways.filter(model =>
    learnedBuffer.includes(model) && !hasAfterContentEvidence(model));
  const standaloneLegacyAlways = learnedAlways.filter(model =>
    !learnedBuffer.includes(model) && !hasAfterContentEvidence(model));
  return {
    ...options,
    bufferModels: mergeNames(options.bufferModels, learnedBuffer, legacyDuplicatePromotions),
    bufferAlwaysModels: mergeNames(configuredAlways, evidenceBackedAlways, standaloneLegacyAlways)
  };
}

function activeCompactionFailure(evidence, now = Date.now(), pauseMs = COMPACTION_FAILURE_PAUSE_MS) {
  const at = Number(now), ttl = Math.max(0, Number(pauseMs) || 0);
  const observed = Date.parse(evidence?.observedAt);
  return Number.isFinite(observed) && observed <= at + 60000 && at - observed < ttl;
}

// Only a rejection of the compaction prompt itself justifies suppressing the
// proactive compaction signal. Quota, auth, quota/billing and other
// deterministic business errors are unrelated to whether a later compaction
// prompt will succeed.
function isCompactionRejection(errorCode, errorText = '') {
  const code = String(errorCode || '').trim().toLowerCase();
  if (code === 'invalid_prompt' || /(?:invalid|unsupported).*(?:prompt)/.test(code)) return true;
  // Some gateways use a generic invalid_request_error code and put the real
  // reason only in the message.
  return /\binvalid[_\s-]*prompt\b|prompt\s+(?:is\s+)?invalid/i.test(String(errorText || ''));
}

function compactionPausedModels(learned, now = Date.now(), pauseMs = COMPACTION_FAILURE_PAUSE_MS) {
  const failures = learned?.compactionFailures;
  if (!failures || typeof failures !== 'object' || Array.isArray(failures)) return [];
  const paused = [];
  for (const [key, evidence] of Object.entries(failures)) {
    // Window-scoped records are checked per request. Only legacy model-wide
    // records belong in this global list.
    if (evidence?.windowKey) continue;
    const model = evidence?.model || key;
    if (model && activeCompactionFailure(evidence, now, pauseMs)) paused.push(model);
  }
  return paused.sort();
}

function getThreadId(body) {
  const value = body?.client_metadata?.thread_id || body?.thread_id;
  return typeof value === 'string' ? value.trim() : '';
}

function hasSessionHeader(headers = {}) {
  return SESSION_HEADER_NAMES.some(name => typeof headers[name] === 'string' && headers[name].trim());
}

function hasCompactionState(body) {
  const items = Array.isArray(body?.input) ? body.input : [];
  return items.some(item => item && typeof item === 'object'
    && (item.type === 'compaction' || item.type === 'item_reference'
      || (item.type !== 'reasoning' && item.encrypted_content !== undefined)));
}

function historyReplies(body) {
  // Adjacent tool calls before their outputs belong to one assistant reply.
  // Only project the counting view. Never rewrite the upstream conversation.
  if (Array.isArray(body?.input)) {
    const call = item => typeof item?.type === 'string' && item.type.endsWith('_call');
    const overlapping = (item, i, items) => i > 0 && call(item) && call(items[i-1])
      && item.call_id && items[i-1].call_id && item.call_id !== items[i-1].call_id;
    if (body.input.some(overlapping)) body = {...body, input:body.input.filter((...args)=>!overlapping(...args))};
  }
  if (upstreamBuild.policy && body) {
    try {
      const count = upstreamBuild.policy.historyReplies(body);
      if (Number.isSafeInteger(count) && count >= 0) return count;
    } catch { /* Preserve the compatibility fallback on unexpected request shapes. */ }
  }
  const items = Array.isArray(body?.input) ? body.input : [];
  let count = 0;
  let reasoningOnly = 0;
  for (const item of items) {
    const kind = item?.type || 'message';
    if (kind === 'reasoning') { reasoningOnly++; continue; }
    if ((kind === 'message' && item.role === 'assistant') || /_call$/.test(kind) || kind === 'computer_call') {
      count++;
      reasoningOnly = 0;
    } else if (item?.role || /_output$/.test(kind)) {
      if (reasoningOnly) { count += reasoningOnly; reasoningOnly = 0; }
    }
  }
  return count + reasoningOnly;
}

function isNativeCompactionRequest(body, requestPath = '', compactionPrompt = DEFAULT_COMPACTION_PROMPT) {
  if (/\/responses\/compact\/?$/.test(requestPath)) return true;
  if (upstreamBuild.policy && body && compactionPrompt === DEFAULT_COMPACTION_PROMPT) {
    try {
      // Only pass the canonical compact path. Arbitrary paths containing the
      // substring /compact must not opt a request into native compaction.
      if (upstreamBuild.policy.compacting(body, {path: ''}, {})) return true;
    } catch { /* A malformed request cannot disable local classification. */ }
  }
  const metadata = body?.client_metadata || {};
  let turn = metadata['x-codex-turn-metadata'];
  if (typeof turn === 'string') { try { turn = JSON.parse(turn); } catch { turn = null; } }
  if (turn?.request_kind === 'compaction') return true;
  const items = Array.isArray(body?.input) ? body.input : [];
  if (items.some(item => item?.type === 'compaction_trigger')) return true;
  for (let i = items.length - 1; i >= 0; i--) {
    if (items[i]?.role !== 'user') continue;
    const content = items[i].content;
    const texts = typeof content === 'string' ? [content]
      : Array.isArray(content) ? content.map(part => part?.text).filter(value => typeof value === 'string') : [];
    return texts.some(value => typeof compactionPrompt === 'string' && compactionPrompt
      && value.trimStart().startsWith(compactionPrompt));
  }
  return false;
}

function evaluateContextGuard(body, requestPath, rawOptions,
  {sessionStable = false, priorRequests = 0, accountFingerprint = '', sessionHeaders, originalDecision = null, agent = 'codex', protocol = 'responses', tenantId = null} = {}) {
  const options = normalizeContextGuardOptions(rawOptions);
  const model = originalDecision?.model ?? (typeof body?.model === 'string' ? body.model : '');
  const modelMatches = options.models.length === 0 || options.models.includes(model);
  const replies = originalDecision?.historyReplies ?? historyReplies(body);
  // The durable window counter (below) includes failed attempts and tool
  // continuations that are no longer present in the visible input history.
  // The history count is a lower bound after a restart or a lost state file.
  const countedTurns = Number.isSafeInteger(priorRequests) && priorRequests > 0 ? priorRequests : replies + 1;
  const turns = Math.max(replies + 1, countedTurns);
  const inputItems = originalDecision ? originalDecision.inputItems : (Array.isArray(body?.input) ? body.input.length : null);
  const compactionRequest = originalDecision?.compactionRequest ?? isNativeCompactionRequest(body, requestPath, DEFAULT_COMPACTION_PROMPT);
  const reasons = [];
  const modelPolicy = Object.prototype.hasOwnProperty.call(options.modelPolicies, model)
    ? options.modelPolicies[model] : null;
  const accountMap = accountFingerprint && options.accountPolicies?.[accountFingerprint];
  const accountPolicy = accountMap && typeof accountMap === 'object'
    && Object.prototype.hasOwnProperty.call(accountMap, model) ? accountMap[model] : null;
  const windowKey = originalDecision?.compactionWindowKey ?? contextWindowKey(body, model, sessionHeaders, tenantId);
  const windowPolicy = !accountFingerprint && options.windowPolicies?.[windowKey];
  function limitFor(key) {
    if (accountPolicy && Object.hasOwn(accountPolicy,key)) return accountPolicy[key];
    if (modelPolicy && modelPolicy[key] === null) return null;
    if (windowPolicy && windowPolicy.model === model && Number.isSafeInteger(windowPolicy[key]) && windowPolicy[key] > 0) {
      return Math.min(windowPolicy[key], modelPolicy?.[key] ?? options[key]);
    }
    return modelPolicy?.[key] ?? options[key];
  }
  const cap = accountPolicy?.hardContextTokens ?? (windowPolicy?.model===model ? windowPolicy.hardContextTokens : null);
  const hardContextTokens = Number.isSafeInteger(cap) && cap > 0 ? cap : null;
  const hardTurnLimit = accountPolicy?.hardTurnLimit ?? (windowPolicy?.model===model ? windowPolicy.hardTurnLimit : null);
  const hardItemLimit = accountPolicy?.hardInputItemLimit ?? (windowPolicy?.model===model ? windowPolicy.hardInputItemLimit : null);
  const blocking = (Number.isSafeInteger(hardTurnLimit) && turns+1 >= hardTurnLimit) ||
    (Number.isSafeInteger(hardItemLimit) && inputItems!=null && inputItems+1 >= hardItemLimit);
  const turnLimit = limitFor('turnLimit');
  const overflowAt = Math.max(options.overflowAt, turnLimit ?? 0);
  const inputItemLimit = limitFor('inputItemLimit');
  if (turnLimit !== null && turns >= turnLimit) reasons.push('turn_limit');
  if (inputItemLimit !== null && inputItems !== null && inputItems >= inputItemLimit) reasons.push('input_item_limit');
  const active = options.enabled && modelMatches && sessionStable;
  const agentMatches = options.agents.includes('*') || options.agents.includes(agent);
  const protocolMatches = options.protocols.includes('*') || options.protocols.includes(protocol);
  const scopedActive = active && agentMatches && protocolMatches;
  const windowFailure = Object.entries(options.compactionFailures || {}).find(([key, evidence]) =>
    evidence && typeof evidence === 'object' && evidence.windowKey === windowKey
    && (evidence.model === model || (evidence.model === undefined && key === model))
    && activeCompactionFailure(evidence));
  const windowPaused = Boolean(windowFailure);
  const compactionPaused = scopedActive && !compactionRequest
    && (options.compactionPausedModels.includes(model) || windowPaused);
  let skippedReason = null;
  if (!options.configured) skippedReason = 'disabled';
  else if (!options.enabled) skippedReason = 'invalid_token_settings';
  else if (!modelMatches) skippedReason = 'model_out_of_scope';
  else if (!agentMatches) skippedReason = 'agent_out_of_scope';
  else if (!protocolMatches) skippedReason = 'protocol_out_of_scope';
  else if (!sessionStable) skippedReason = 'no_stable_session';
  else if (compactionRequest) skippedReason = 'native_compaction_request';
  else if (compactionPaused) skippedReason = 'compaction-failed-recently';
  return {
    configured: options.configured, enabled: scopedActive, status: scopedActive ? 'enabled' : options.status,
     model, turns, historyReplies: replies, inputItems, turnLimit, overflowAt,
    inputItemLimit, hardContextTokens, contextWindowTokens: options.contextWindowTokens,
    autoCompactTokenLimit: options.autoCompactTokenLimit, signalTokens: options.signalTokens,
    modelMatches, agent, protocol, agentMatches, protocolMatches, sessionStable, compactionRequest, reasons, skippedReason,
    blocking, compactionPaused, compactionWindowKey: windowKey,
    overflow: scopedActive && !compactionRequest && !compactionPaused && turnLimit !== null
      && turns >= overflowAt && Boolean(options.overflowModel),
    overflowModel: scopedActive && turnLimit !== null && options.overflowModel ? options.overflowModel : '',
    shouldSignal: scopedActive && !compactionRequest && !compactionPaused && reasons.length > 0, signalAttempted: false
  };
}

function patchCompletedUsage(value, decision) {
  if (decision && !decision.shouldSignal && !decision.signalAttempted && decision.enabled && !decision.compactionRequest
      && (!decision.compactionPaused || decision.skippedReason==='compact-min-turns') && decision.hardContextTokens && responseTerminal(value?.type || 'response.completed',value)==='completed'
      && (value?.type==='response.completed'||value?.status==='completed'||value?.response?.status==='completed')) {
    const total = (value?.response?.usage || value?.usage)?.total_tokens;
    if (Number.isSafeInteger(total) && total > 0 && total >= Math.floor(decision.hardContextTokens*0.9)) {
      decision.shouldSignal = true;
      decision.reasons.push('context_token_limit');
    }
  }
  if (!decision?.shouldSignal || decision.signalAttempted) return {changed: false, reason: 'not-eligible'};
  if ((value?.type !== 'response.completed' && value?.status !== 'completed'
      && value?.response?.status !== 'completed') || responseTerminal(value?.type,value) !== 'completed') {
    return {changed: false, reason: 'not-completed'};
  }
  const usage = value?.response?.usage || value?.usage;
  if (!usage || !Number.isSafeInteger(usage.total_tokens) || usage.total_tokens < 0) {
    decision.signalAttempted = true;
    return {changed: false, reason: 'usage-unavailable'};
  }
  decision.signalAttempted = true;
  const actualTokens = usage.total_tokens;
  if (actualTokens >= decision.signalTokens) return {changed: false, reason: 'already-over-threshold', actualTokens};
  usage.total_tokens = decision.signalTokens;
  return {changed: true, actualTokens, signalTokens: decision.signalTokens, reasons: [...decision.reasons]};
}

function sseBoundary(text) {
  const match = /\r\n\r\n|\n\n|\r\r/.exec(text);
  return match ? {index: match.index, separator: match[0]} : null;
}

// An alias is only made into response.completed when the upstream actually
// confirms completion. Cancellation, errors and incomplete states take precedence.
function responseTerminal(event, value) {
  const kinds = [event,value?.type];
  if ((event!=null && typeof event!=='string') || (value && Object.hasOwn(value,'type') &&
      (typeof value.type!=='string' || !value.type.trim()))) return '';
  const statuses = [value?.response?.status,value?.status];
  // A delta, item or lifecycle event can carry its own status. Only the
  // enclosing response or a terminal event can finish an entire turn.
  if (kinds.some(k=>k && !['response','response.completed','response.done','response.failed','error',
      'response.incomplete','response.canceled','response.cancelled'].includes(k))) return '';
  if (statuses.some(s=>['cancelled','canceled'].includes(s)) || kinds.some(k=>['response.cancelled','response.canceled'].includes(k))) return 'canceled';
  if (statuses.includes('incomplete') || kinds.includes('response.incomplete')) return 'incomplete';
  if (!kinds.some(k=>['response.completed','response.done'].includes(k)) && !statuses.includes('completed')) return '';
  if (value && Object.hasOwn(value,'response') && (!value.response || typeof value.response !== 'object' || Array.isArray(value.response))) return '';
  if (value?.incomplete_details != null || value?.response?.incomplete_details != null) return 'incomplete';
  if (value?.error != null || value?.response?.error != null || kinds.some(k=>k==='error'||k==='response.failed') ||
      statuses.some(s=>s!=null && !['completed','done'].includes(s))) return 'failed';
  if (kinds.includes('response.done') && !statuses.includes('completed')) return 'unconfirmed';
  return 'completed';
}
function rewriteSseFrame(frame, decision, onSignal = () => {}) {
  if (!decision?.shouldSignal && !decision?.hardContextTokens && !frame.includes('response.done') && !frame.includes('response.completed')) return frame;
  const lines = frame.split(/\r\n|\r|\n/);
  const dataLines = lines.filter(line => /^data:/.test(line));
  if (!dataLines.length) return frame;
  const data = dataLines.map(line => line.slice(5).replace(/^ /, '')).join('\n');
  let value;
  try { value = JSON.parse(data); } catch { return frame; }
  const event = lines.find(line => line.startsWith('event:'))?.slice(6).trim() || value?.type;
  if (!['response.completed','response.done'].includes(event) && !['response.done','response.completed'].includes(value?.type)) return frame;
  if (lines.filter(line => line.startsWith('event:')).length > 1 || !uniqueJsonMembers(data)) return frame;
  const terminal = responseTerminal(event,value);
  if (!terminal || terminal === 'unconfirmed') return frame;
  const alias = event === 'response.done' || value?.type === 'response.done';
  if (alias && terminal==='completed' && value?.response?.status!=='completed' && value?.status!=='completed') return frame;
  const target = terminal==='canceled' && [value?.status,value?.response?.status].includes('cancelled') ? 'response.cancelled' : 'response.'+terminal;
  const translate = alias || terminal !== 'completed';
  if (translate) value.type = target;
  const result = terminal === 'completed' ? patchCompletedUsage(value, decision) : {};
  if (result.changed || translate) {
    let inserted = false;
    const rewritten = lines.filter(line => {
      if (!/^data:/.test(line)) return true;
      if (inserted) return false;
      inserted = true;
      return true;
    }).map(line => /^data:/.test(line) ? 'data: ' + JSON.stringify(value) : translate && /^event:/.test(line) ? 'event: ' + target : line)
      .join(frame.includes('\r\n') ? '\r\n' : frame.includes('\r') ? '\r' : '\n');
    if (result.changed || result.reason === 'usage-unavailable') onSignal(result);
    return rewritten;
  }
  if (result.reason === 'usage-unavailable') onSignal(result);
  return frame;
}

function rewriteSseBody(buffer, decision, onSignal = () => {}) {
  const text = Buffer.isBuffer(buffer) ? buffer.toString('utf8') : String(buffer || '');
  let output = '';
  let pending = text;
  let boundary;
  while ((boundary = sseBoundary(pending))) {
    const frame = pending.slice(0, boundary.index);
    output += rewriteSseFrame(frame, decision, onSignal) + boundary.separator;
    pending = pending.slice(boundary.index + boundary.separator.length);
  }
  output += rewriteSseFrame(pending, decision, onSignal);
  return Buffer.from(output, 'utf8');
}

function createSseUsageTransform(decision, onSignal = () => {}, frameLimit = 8 * 1024 * 1024) {
  let bypass = false;
  const decoder = new StringDecoder('utf8');
  let pending = '';
  return new Transform({
    transform(chunk, encoding, callback) {
      pending += decoder.write(chunk);
      let boundary;
      while ((boundary = sseBoundary(pending))) {
        const frame = pending.slice(0, boundary.index);
        pending = pending.slice(boundary.index + boundary.separator.length);
        this.push(Buffer.from((bypass || frame.length > frameLimit ? frame : rewriteSseFrame(frame, decision, onSignal)) + boundary.separator, 'utf8'));
        bypass = false;
      }
      if (bypass || pending.length > frameLimit) {
        bypass = true;
        const tail = pending.match(/[\r\n]{1,3}$/)?.[0] || '';
        this.push(pending.slice(0,pending.length-tail.length));
        pending = tail;
      }
      callback();
    },
    flush(callback) {
      pending += decoder.end();
      if (pending) this.push(Buffer.from(bypass ? pending : rewriteSseFrame(pending, decision, onSignal), 'utf8'));
      callback();
    }
  });
}

const REQUEST_BODY_CAPACITY_PATTERN = /request body buffering capacity is exhausted|request body memory budget (?:is )?exhausted/i;
function ingressMessageRemainder(message, build = upstreamBuild) {
    const lower = message.trim().toLowerCase();
    if (build.ingressCapacity?.messages.includes(lower)) return '';
    return message.replace(REQUEST_BODY_CAPACITY_PATTERN, '');
}
// Inspect only bounded error metadata. Payload echoes and conversation text cannot
// decide whether a request may be replayed or teach the guard a limit.
function terminalRejectionEvidence(value, includeThrottling = false, build = upstreamBuild) {
  const terminal = /quota|budget|billing|balance|credit|spend.limit|usage[ _-]limit|model_cooldown|invalid[ _-]api[ _-]key|(?:expired|invalid|revoked)[ _-](?:access[ _-])?token|unauthorized|forbidden|authentication(?:[ _-](?:error|required|failed|failure))?|permission[ _-]denied|max[ _-]output[ _-]tokens|额度(?:已用完|不足|耗尽)|配额(?:不足|用尽|耗尽)|鉴权失败/i;
  const throttle = /rate[ _-]limit|too[ _-]many[ _-]requests|请求过于频繁/i;
  const inspect = field => {
    if (typeof field !== 'string' && typeof field !== 'number') return false;
    const text = String(field).trim();
    if (['401','402','403'].includes(text) || (includeThrottling && text === '429')
        || build.opsRejections?.auth.includes(text.toLowerCase()) || build.opsRejections?.business.includes(text.toLowerCase())
        || /^(?:payment[ _-](?:required|failed)|insufficient[ _-]funds|subscription_error|permission_error)$/i.test(text)
        || build.poolLimitTypes?.includes(text.toLowerCase())) return true;
    if (/\bpayment[ _-]+(?:required|failed)\b|\binsufficient[ _-]+funds\b|(?:需要|要求|请先)(?:付款|付费|支付|充值)/i.test(text)) return true;
    const remainder = ingressMessageRemainder(text, build);
    return terminal.test(remainder) || (includeThrottling && throttle.test(remainder));
  };
  const pending = [value];
  for (let i=0; i<pending.length; i++) {
    if (i>=64) return true;
    const item = pending[i];
    if (Array.isArray(item)) {
      if (item.length>64) return true;
      pending.push(...item);
    } else if (typeof item === 'string') {
      if (inspect(item)) return true;
    } else if (item && typeof item === 'object') {
      if (item.is_business_limited === true || ['code','type','message','reason','status','status_code','http_status','param','upstream_status_code','upstream_error_code','http_status_code','upstream_error_message','error_message','codex_error_info'].some(key=>inspect(item[key]))) return true;
      for (const key of ['response','error','errors','cause','detail','details','inner_error','incomplete_details','codex_error_info','upstream_error_message','error_message','upstream_message','upstream_error_detail']) {
        const child = item[key];
        if (child && (typeof child==='object' || typeof child==='string')) pending.push(child);
      }
    }
  }
  return false;
}

function requestBodyCapacityError(value) {
  const error = value?.error || value?.response?.error || value;
  const message = typeof error === 'string' ? error : (typeof error?.message === 'string' ? error.message : '');
  if (!REQUEST_BODY_CAPACITY_PATTERN.test(message)
      && !upstreamBuild.ingressCapacity?.messages.includes(message.trim().toLowerCase())) return null;
  if (terminalRejectionEvidence(value, true)) return null;
  // Never convert a mixed authorization, billing or rate rejection into a 503.
  const evidence = [value,value?.response,error].flatMap(v=>['code','type','reason','status','status_code','http_status']
    .map(k=>v?.[k]).filter(field=>typeof field==='string'||typeof field==='number')).join(' ');
  if (/quota|budget|billing|balance|credit|spend.limit|(?:usage|rate)[ _-]limit|too_many_requests|model_cooldown|invalid_api_key|unauthorized|forbidden|authentication_error|permission_denied|source_model_unavailable|max_output_tokens|额度|配额|(?:^|\s)(?:401|403|429)(?:\s|$)/i.test(
      evidence+' '+ingressMessageRemainder(message))) return null;
  return error && typeof error === 'object' ? error : {message};
}

// A learned cap or a session change requires a single consistent rejection.
// Compare only diagnostic members. Never infer limits from input, output, tools,
// metadata, usage or the number of tokens the caller happened to request.
// A diagnostic can quote a previous limit while explicitly withdrawing it.
function limitDisclaimed(text) {
  return /(?:\b(?:no|without)\s+(?:[a-z_-]+[ -]){0,5}(?:caps?|limits?|ceilings?|upper bounds?|maximums?)\b|\b(?:caps?|limits?|ceilings?|upper bounds?|maximums?)\s+(?:(?:is|are|was|were|has|have|been|now|no longer)\s+){0,4}(?:disabled|revoked|rescinded|lifted|removed|withdrawn|inactive|not applicable|not in effect)\b|\bno longer (?:limited|restricted|capped|enforced)\b|\b(?:per|each|every)\s+(?:account|user|api[ -]?key|tenant|client)s?\b|(?:未设(?:定|置)?|不存在|无|没有|不设|已解除|已取消)(?:单图|单张|图片|图像|大小|容量|字节数?|上游|硬性|强制|会话|轮数|轮次|次数|输入项|上下文|的){0,6}(?:上限|限制|封顶)|不再限(?:定|制)|不限(?:轮数|轮次|次数|大小|制)|(?:轮次|轮数|次数|大小|容量|字节数?)不限|不封顶|不受(?:此|该|本)?限制|(?:限制|上限)(?:已(?:经)?(?:被)?(?:解除|取消|移除|废止)|不适用|无效)|仅用于(?:说明|示例)|(?:可以|允许|可)(?:超过|大于)|\b(?:more|greater|larger) than\s+[\d.,]+\s*(?:bytes?|[KMGT]i?B)\s+(?:is|are)\s+(?:acceptable|allowed|permitted)\b)/i.test(text);
}
function limitEvidenceConflict(value, diagnostic) {
  const fields=['hardTurnLimit','hardInputItemLimit','hardContextTokens','hardImageBytes','hardBodyBytes'];
  const chosen=fields.find(key=>Number.isSafeInteger(diagnostic?.[key]) && diagnostic[key]>0);
  const imageLimit=diagnostic?.kind==='imageLimit';
  if (!chosen && !imageLimit && diagnostic?.kind!=='contextLimit') return false;
  const {observedImageBytes,observedRequestBytes}=require('./image-recovery.cjs');
  const found=new Map();
  const add=(key,amount)=>{
    if (!Number.isSafeInteger(amount) || amount<1) return;
    if (found.has(key) && found.get(key)!==amount) found.set(key,null);
    else found.set(key,amount);
  };
  if (chosen) add(chosen,diagnostic[chosen]);
  const pending=[value], seen=new Set(), messages=new Set();
  let remaining=65536;
  for (let i=0;i<pending.length;i++) {
    if (pending.length>64) return true;
    const row=pending[i];
    if (typeof row==='string') {
      const text=row.trim();
      if (!text || messages.has(text)) continue;
      if (text.length>8192 || (remaining-=text.length)<0) return true;
      messages.add(text);
      if (/^[\[{]/.test(text)) {
        try {
          if (!uniqueJsonMembers(text)) return true;
          pending.push(JSON.parse(text));
        } catch { return true; }
        continue;
      }
      if (/\b(?:per|each|every)\s+(?:\d+\s+)?(?:second|minute|hour|day|week|month)s?\b|每\s*(?:\d+\s*)?(?:秒|分钟|小时|天|日|周|月)|\b(?:no|without|not an?|not the)\s+(?:[a-z_-]+[ -]){0,5}(?:cap|limit|ceiling|maximum)\b|\b(?:unlimited|unrestricted|no longer enforced|not enforced|disabled limit)\b|(?:并无|没有|取消|不设|不限|无)(?:单张|图片|大小|上下文|会话|轮次|次数|字节|输入项|的){0,4}(?:限制|上限)|不限制/i.test(text)) return true;
      if (terminalRejectionEvidence(text,true) || limitDisclaimed(text)) return true;
      const singleImage=imageLimit && observedImageBytes(text);
      if (singleImage) add('hardImageBytes',singleImage);
      const parts=text.split(/(?:[;；。\r\n]|[.,，](?!\d)|\s+(?:and|but|while|or)\s+|(?:但是|但|或者))+/i);
      if (parts.length>64) return true;
      for (const part of parts.length>1?[text,...parts]:parts) {
        if (!/\d/.test(part)) continue;
        const other=primaryErrorDiagnostic({message:part});
        for (const key of fields) add(key,other[key]);
        if (!singleImage && /image|图片|图像|附件/i.test(part)) add('hardImageBytes',observedImageBytes(part));
        if (/body|request|请求体/i.test(part)) add('hardBodyBytes',observedRequestBytes(part));
      }
      continue;
    }
    if (!row || typeof row!=='object' || seen.has(row)) continue;
    seen.add(row);
    if (Array.isArray(row)) {
      if (row.length>64) return true;
      pending.push(...row);continue;
    }
    for (const key of ['turn_limit','max_turns','maximum_turns']) add('hardTurnLimit',row[key]);
    for (const key of ['response','error','errors','cause','detail','details','inner_error','incomplete_details',
        'codex_error_info','message','reason','upstream_error_message','error_message','upstream_message','upstream_error_detail']) {
      if (row[key]!=null) pending.push(row[key]);
    }
  }
  if (found.size>1 || [...found.values()].includes(null)) return true;
  if (imageLimit) return found.size>0 && !found.has('hardImageBytes');
  if (!chosen && found.size) {
    const key={session_turn_limit_exceeded:'hardTurnLimit',input_item_limit_exceeded:'hardInputItemLimit',
      context_length_exceeded:'hardContextTokens'}[diagnostic.code];
    if (!found.has(key)) return true;
  }
  return false;
}

function errorDiagnostic(value) {
  const diagnostic=primaryErrorDiagnostic(value);
  return diagnostic.kind==='contextLimit' && limitEvidenceConflict(value,diagnostic)
    ? {code:'ambiguous_limit_evidence',kind:null} : diagnostic;
}

function primaryErrorDiagnostic(value) {
  const error = value?.error || value?.response?.error || value;
  const message = typeof error === 'string' ? error : String(error?.message || '');
  const code = String(error?.code || error?.type || '').toLowerCase();
  // Some Sub2API deployments report temporary ingress request-body buffer
  // exhaustion as model_not_found. That is a retryable availability failure,
  // not a missing model. Keep the distinction narrow so genuine model_not_found
  // remain terminal; also recognize the corrected upstream shape.
  if (requestBodyCapacityError(value)) return {code:'request_body_buffering_capacity',kind:'availability'};
  if (terminalRejectionEvidence(value, true)) return {code:code.replace(/[^a-z0-9_.-]/g,'').slice(0,80)||'other',kind:null};
  if (code === 'server_is_overloaded' && !REQUEST_BODY_CAPACITY_PATTERN.test(message)) return {code:'upstream_overloaded',kind:'availability'};
  // Consult the rejecting envelope only. Generated output, the rest of the
  // conversation and unrelated usage numbers cannot establish a hard cap.
  // Only an explicit context-capacity statement is usable as a number. A
  // reported request size, a generation limit or a quota is never a window.
  const evidence = [value,value?.response,error].flatMap(v=>['code','type','message','reason','detail','status','status_code','http_status']
    .map(k=>v?.[k]).filter(field=>typeof field==='string'||typeof field==='number')).join(' ');
  const quota = /quota|(?:rate|usage)[_ -]limit|billing|credit|额度|配额|每(?:秒|分钟|小时|天|日|周|月)|(?:per|each|every)\s+(?:\d+\s+)?(?:second|minute|hour|day|week|month)s?\b|(?:^|\s)429(?:\s|$)/i.test(evidence+' '+message);
  // Account quotas and time buckets cannot establish a per-thread limit.
  if (quota || /^(?:max_output_tokens|too_many_requests|invalid_api_key|authentication_error|permission_denied|unauthorized|forbidden)$/.test(code)) return {code:code.replace(/[^a-z0-9_.-]/g,'').slice(0,80)||'other',kind:null};
  const pirten = !quota && require('./pirten-adapter.cjs').recognizeSignal(message,upstreamBuild.pirten?.signals);
  if (pirten?.nearK) return pirten;
  const capacity = /(?:\bmax(?:imum)?\s+context\s+(?:length|size|window)(?:\s+(?:is|of))?|\bcontext\s+(?:length|window)\s+(?:limit|maximum)(?:\s+(?:is|of))?|上下文(?:长度|窗口)?(?:的)?(?:上限|最大值|最大长度)(?:为|是)?)\s*[:=：]?\s*(\d{1,3}(?:,\d{3})+|\d+)\s*(?:tokens?\b|个?令牌)/ig;
  const caps = new Set([...message.matchAll(capacity)].map(m=>Number(m[1].replaceAll(',',''))));
  const contextCode = /^(?:context_length_exceeded|prompt_too_long|context_window_exceeded|context_limit_exceeded|input_too_long)$/.test(code);
  if (!quota && (contextCode || caps.size || /\b(?:context (?:window|length) (?:has been )?exceeded|prompt (?:is )?too long)\b|超出上下文(?:窗口|长度)限制/i.test(message))) {
    const limit = caps.size === 1 ? [...caps][0] : null;
    return {code:'context_length_exceeded',kind:'contextLimit',
      hardContextTokens:Number.isSafeInteger(limit) && limit > 0 ? limit : null};
  }
  if (pirten) return pirten;
  const turns = /(?:已回复|reached)\s*(\d+)\s*(?:轮|model turns?\b)/i.exec(message)
    || /(?:maximum (?:number )?of (?:model )?turns (?:per|in (?:a|this)) session|session[_\s-]*turn[_\s-]*limit)\s*(?:is|of|:|=)?\s*(\d+)\b/i.exec(message)
    || /(?:本|当前|每个|单个)?会话(?:最多(?:支持|允许)?|轮次上限(?:为)?)\s*[：:]?\s*(\d+)\s*轮/.exec(message);
  const turnWindow = !turns && !/tokens?|rate[_ -]?limit|quota|billing/i.test(code + ' ' + message)
    ? turnLimitError(error) : null;
  if (code === 'session_turn_limit_exceeded' || turns || turnWindow || /session[_\s-]*turn[_\s-]*limit/i.test(message)) {
    const hardTurnLimit = turns ? Number(turns[1]) : turnWindow?.limit ?? null;
    const countBy = turnWindow?.countBy || (code === 'session_turn_limit_exceeded'
      || /\b(?:model\s+)?turns?\b|(?:model\s+)?calls?\s+(?:limit|reached)/i.test(message) ? 'assistant' : '');
    return {code: 'session_turn_limit_exceeded', kind: 'contextLimit',
      hardTurnLimit: Number.isSafeInteger(hardTurnLimit) && hardTurnLimit > 0 ? hardTurnLimit : null,
      ...(countBy ? {countBy} : {})};
  }
  const itemLimit = /maximum of\s*(\d+)\s*items allowed in input\b/i.exec(message)
    || /\binput(?: array)? (?:must (?:have|contain)|may contain|supports) (?:at most|no more than)\s*(\d+)\s*items?\b/i.exec(message)
    || /\binput array too long[.: ]+expected an array with at most\s*(\d+)\s*items?\b/i.exec(message)
    || /最多(?:允许|支持)?\s*(\d+)\s*个?输入项/.exec(message);
  if (code === 'input_item_limit_exceeded' || itemLimit) {
    const limit = itemLimit ? Number(itemLimit[1]) : null;
    return {code: 'input_item_limit_exceeded', kind: 'contextLimit',
      hardInputItemLimit: itemLimit && Number.isSafeInteger(limit) && limit > 0 ? limit : null};
  }
  if (code==='model_not_found' || /(?:^|\b)model[_ ]not[_ ]found\b|\bmodel\s+[^\n]{1,128}\s+does not exist\b/i.test(message)) return {code:'model_not_found',kind:'modelUnavailable'};
  if (code==='unsupported_input_modality' || /(?:本站|本渠道|当前模型)?(?:仅支持|只收|只支持)(?:纯)?文本|(?:only (?:accepts?|supports?) (?:plain )?text|text[- ]only (?:model|input|endpoint))/i.test(message))
    return {code:'unsupported_input_modality',kind:'inputUnsupported'};
  if (code==='upstream_stream_duration_exceeded' || /upstream response exceeded the maximum stream duration/i.test(message))
    return {code:'upstream_stream_duration_exceeded',kind:'streamLimit'};
  if (code === 'source_model_unavailable' || /source_model_unavailable/i.test(message)) return {code: 'source_model_unavailable', kind: 'modelUnavailable'};
  if (upstreamBuild.streamCodes && Object.values(upstreamBuild.streamCodes).includes(code)) return {code, kind:'transport'};
  if (code === 'upstream_http2_stream_error' || /upstream http\/?2 stream failed/i.test(message)) return {code: 'upstream_http2_stream_error', kind: 'transport'};
  if (/upstream response stream was interrupted/i.test(message)) return {code: 'upstream_response_stream_interrupted', kind: 'transport'};
  if (/servers are currently overloaded|service temporarily unavailable/i.test(message)) return {code: 'upstream_overloaded', kind: 'availability'};
  return {code: code.replace(/[^a-z0-9_.-]/g, '').slice(0, 80) || 'other', kind: null};
}

// Convert an actual upstream rejection into a conservative learned policy.
// This is evidence-driven: no entry is produced for a generic stream failure
// or a guessed model limit.  The learned value is model-scoped until an
// account fingerprint is available from the gateway.
function observedLimitPolicy(model, value) {
  if (!model) return null;
  const diagnostic = errorDiagnostic(value);
  if (diagnostic.code === 'context_length_exceeded') {
    const hard = diagnostic.hardContextTokens;
    if (!Number.isSafeInteger(hard) || hard < 1) return null;
    return {model,hardContextTokens:hard,observedAt:new Date().toISOString(),source:'upstream-error-body'};
  }
  if (diagnostic.code === 'session_turn_limit_exceeded') {
    const hard = diagnostic.hardTurnLimit;
    if (!Number.isSafeInteger(hard) || hard < 1) return null;
    return {model, hardTurnLimit: hard, turnLimit: Math.max(1, Math.floor(hard * 0.85)),
      inputItemLimit: null, observedAt: new Date().toISOString(), source: 'upstream-error-body'};
  }
  if (diagnostic.code === 'input_item_limit_exceeded') {
    const hard = diagnostic.hardInputItemLimit;
    if (!Number.isSafeInteger(hard) || hard < 1) return null;
    return {model, hardInputItemLimit: hard, inputItemLimit: Math.max(1, Math.floor(hard * 0.8)),
      turnLimit: null, observedAt: new Date().toISOString(), source: 'upstream-error-body'};
  }
  return null;
}

// A single rejection reports only the dimension whose hard limit was hit; the
// other dimension is null because it was not observed, not because it was
// disabled. Preserve the previously learned limit for that other dimension.
// Explicit null/undefined still means "no learned limit yet".
function mergeObservedLimitRule(previous, observed) {
  const prior = previous && typeof previous === 'object' && !Array.isArray(previous) ? previous : {};
  if (!observed || typeof observed !== 'object' || Array.isArray(observed)) return {...prior};
  return {
    ...prior,
    ...observed,
    turnLimit: observed.turnLimit == null ? (prior.turnLimit ?? null) : observed.turnLimit,
    inputItemLimit: observed.inputItemLimit == null ? (prior.inputItemLimit ?? null) : observed.inputItemLimit
  };
}

function parseTopLevelInteger(text, name) {
  let inSection = false;
  for (const line of String(text || '').split(/\r?\n/)) {
    if (/^\s*\[/.test(line)) { inSection = true; continue; }
    if (inSection) continue;
    const match = new RegExp('^\\s*' + name + '\\s*=\\s*(\\d+)\\s*(?:#.*)?$').exec(line);
    if (match) return Number(match[1]);
  }
  return 0;
}

function readCodexCompactLimits(configPath) {
  try {
    const text = fs.readFileSync(configPath, 'utf8');
    return {
      contextWindowTokens: parseTopLevelInteger(text, 'model_context_window'),
      autoCompactTokenLimit: parseTopLevelInteger(text, 'model_auto_compact_token_limit')
    };
  } catch { return {contextWindowTokens: 0, autoCompactTokenLimit: 0}; }
}

function createContextGuardLoader(policyPath, codexConfigPath) {
  let cachedPolicySignature = '';
  let cachedConfigSignature = '';
  let cached = normalizeContextGuardOptions();
  return function getContextGuardConfig() {
    let policyText = '', configText = '';
    try { policyText = fs.readFileSync(policyPath, 'utf8'); } catch {}
    try { configText = fs.readFileSync(codexConfigPath, 'utf8'); } catch {}
    const policySignature = createHash('sha256').update(policyText).digest('hex');
    const configSignature = createHash('sha256').update(configText).digest('hex');
    if (policySignature === cachedPolicySignature && configSignature === cachedConfigSignature) return cached;
    cachedPolicySignature = policySignature;
    cachedConfigSignature = configSignature;
    let policy = {};
    try { policy = JSON.parse(policyText); } catch {}
    const normalized = normalizeContextGuardOptions(policy);
    if (!normalized.configured) { cached = normalized; return cached; }
    const current = readCodexCompactLimits(codexConfigPath);
    const matches = current.contextWindowTokens === normalized.contextWindowTokens
      && current.autoCompactTokenLimit === normalized.autoCompactTokenLimit;
    cached = matches ? normalized : {...normalized, enabled: false, status: 'codex-settings-changed'};
    return cached;
  };
}

class SessionAffinityStore {
  constructor(filename, {maxEntries = 512} = {}) {
    this.filename = filename || null;
    this.maxEntries = maxEntries;
    this.entries = new Map();
    this.load();
  }

  // `tenantId` is an optional, already-opaque scope supplied by a remote
  // adapter. Without it the historical key derivation stays byte-identical so
  // existing local state keeps matching. A tenant is mixed only into the hash.
  key(threadId, tenantId = null) {
    const material = tenantId
      ? 'codex-thread-tenant:' + String(tenantId) + ':' + String(threadId)
      : 'codex-thread:' + String(threadId);
    return createHash('sha256').update(material).digest('hex');
  }

  get(threadId, tenantId = null) {
    if (!threadId) return null;
    const key = this.key(threadId, tenantId);
    const entry = this.entries.get(key);
    if (!entry) return null;
    entry.seenAt = Date.now();
    return entry.sessionId;
  }

  has(threadId, tenantId = null) { return Boolean(threadId && this.entries.has(this.key(threadId, tenantId))); }

  getOrCreate(threadId, createSessionId, tenantId = null) {
    if (!threadId) return {sessionId: null, durable: false, existing: false};
    const key = this.key(threadId, tenantId);
    const current = this.entries.get(key);
    if (current) { current.seenAt = Date.now(); return {sessionId: current.sessionId, durable: true, existing: true}; }
    if (typeof createSessionId !== 'function') return {sessionId: null, durable: false, existing: false};
    const sessionId = createSessionId();
    if (!validPersistedSessionId(sessionId)) return {sessionId: null, durable: false, existing: false};
    this.entries.set(key, {sessionId, seenAt: Date.now()});
    this.trim();
    const durable = this.persist();
    if (!this.filename) return {sessionId, durable: true, existing: false};
    return {sessionId, durable, existing: false};
  }

  set(threadId, sessionId, tenantId = null) {
    if (!threadId || !validPersistedSessionId(sessionId)) return false;
    this.entries.set(this.key(threadId, tenantId), {sessionId, seenAt: Date.now()});
    this.trim();
    return this.persist();
  }

  trim() {
    if (this.entries.size <= this.maxEntries) return;
    const sorted = [...this.entries.entries()].sort((a, b) => b[1].seenAt - a[1].seenAt);
    this.entries = new Map(sorted.slice(0, this.maxEntries));
  }

  load() {
    if (!this.filename) return;
    try {
      const value = JSON.parse(fs.readFileSync(this.filename, 'utf8'));
      if (value?.version !== 1 || !value.sessions || typeof value.sessions !== 'object') return;
      for (const [key, entry] of Object.entries(value.sessions)) {
        if (/^[0-9a-f]{64}$/.test(key) && validPersistedSessionId(entry?.sessionId)) {
          this.entries.set(key, {sessionId: entry.sessionId, seenAt: Number(entry.seenAt) || 0});
        }
      }
      this.trim();
    } catch {}
  }

  persist() {
    if (!this.filename) return true;
    try {
      fs.mkdirSync(path.dirname(this.filename), {recursive: true});
      const sessions = Object.fromEntries(this.entries);
      const temporary = this.filename + '.tmp';
      fs.writeFileSync(temporary, JSON.stringify({version: 1, sessions}, null, 2) + '\n', {mode: 0o600});
      fs.renameSync(temporary, this.filename);
      return true;
    } catch { return false; }
  }
}

// Shared conversation-window identity. Kept at module scope so the durable
// counter and the per-window compaction-failure circuit breaker use the exact
// same key; a new Codex window therefore resets both independently.
function contextWindowKey(body, model, sessionHeaders = {}, tenantId = null) {
  const metadata = body?.client_metadata && typeof body.client_metadata === 'object' ? body.client_metadata : {};
  // Keep the existing thread/window keys stable. A caller-supplied session
  // separates otherwise identical, threadless conversations (including string
  // inputs). Only the final digest is retained in the durable window store.
  const session = SESSION_HEADER_NAMES.map(name => sessionHeaders?.[name])
    .find(value => typeof value === 'string' && value.trim());
  // Cache keys may be shared across conversations. Prefer the actual thread
  // and partition a threadless cache by caller-supplied session when present.
  const thread = metadata.thread_id || body?.thread_id || (session && body?.prompt_cache_key && !validPersistedSessionId(session)
    ? ['session',session.trim(),body.prompt_cache_key] : body?.prompt_cache_key || (session ? ['session',session.trim()] : ''));
  const window = metadata['x-codex-window-id'];
  let identity;
  if (typeof window === 'string' && window) {
    identity = ['window', model || body?.model || '', thread, window];
  } else {
    const prefix = [];
    for (const item of Array.isArray(body?.input) ? body.input : []) {
      if (item?.role === 'assistant' || /_call$/.test(item?.type || '') || item?.type === 'reasoning') break;
      prefix.push(item);
    }
    identity = ['prefix', model || body?.model || '', thread, JSON.stringify(prefix)];
  }
  // Tenant-scoped callers add one trailing element. Local callers (tenantId
  // absent) keep the exact historical input and therefore the same keys.
  if (tenantId) identity.push(tenantId);
  return createHash('sha256').update(JSON.stringify(identity)).digest('hex');
}

// Durable per-conversation-window request counter, ported from
// magpie-save-xingchi-100's counter.hooks.js.  historyReplies(body) alone
// undercounts after failed attempts and after the history is replaced by a
// compaction summary; this counter is advanced for every eligible request and
// is keyed by the conversation window (a new window = a fresh budget).
class ContextWindowStore {
  constructor(filename, {maxEntries = 512} = {}) {
    this.filename = filename || null;
    this.maxEntries = maxEntries;
    this.entries = new Map();
    this.load();
  }

  key(body, model, sessionHeaders, tenantId = null) {
    return contextWindowKey(body, model, sessionHeaders, tenantId);
  }

  reserve(body, model, sessionHeaders, tenantId = null) {
    const key = this.key(body, model, sessionHeaders, tenantId);
    const previous = this.entries.get(key);
    const replies = historyReplies(body);
    const seed = Math.max(previous?.requests || 0, replies);
    const requests = seed + 1;
    this.entries.set(key, {requests, seenAt: Date.now(),
      ...(previous?.accountFingerprint ? {accountFingerprint: previous.accountFingerprint} : {})});
    this.trim();
    this.persist();
    const reservation = {requests, historyReplies: replies, previousRequests: previous?.requests || 0,
      accountFingerprint: previous?.accountFingerprint || ''};
    // Keep the original identity across body rewrites without exposing it in logs
    // or allowing an older in-flight response to change a newer association.
    this.reservations ??= new WeakMap();
    this.reservations.set(reservation, {key, entry:this.entries.get(key)});
    return reservation;
  }

  noteAccount(body, model, accountFingerprint, sessionHeaders, reservation, tenantId = null) {
    if (accountFingerprint !== '' && !/^[0-9a-f]{16}$/.test(accountFingerprint)) return false;
    const target = reservation && this.reservations?.get(reservation);
    const key = target ? target.key : this.key(body, model, sessionHeaders, tenantId);
    const entry = this.entries.get(key);
    if (reservation && (!target || entry !== target.entry)) return false;
    if (!entry || (entry.accountFingerprint || '') === accountFingerprint) return false;
    if (accountFingerprint) entry.accountFingerprint = accountFingerprint;
    else delete entry.accountFingerprint;
    this.persist();
    return true;
  }

  trim() {
    if (this.entries.size <= this.maxEntries) return;
    const sorted = [...this.entries.entries()].sort((a, b) => b[1].seenAt - a[1].seenAt);
    this.entries = new Map(sorted.slice(0, this.maxEntries));
  }

  load() {
    if (!this.filename) return;
    try {
      const value = JSON.parse(fs.readFileSync(this.filename, 'utf8'));
      if (value?.version !== 1 || !value.windows || typeof value.windows !== 'object') return;
      for (const [key, entry] of Object.entries(value.windows)) {
        if (/^[0-9a-f]{64}$/.test(key) && Number.isSafeInteger(entry?.requests) && entry.requests > 0) {
          this.entries.set(key, {requests: entry.requests, seenAt: Number(entry.seenAt) || 0,
            ...(typeof entry.accountFingerprint === 'string' && /^[0-9a-f]{16}$/.test(entry.accountFingerprint)
              ? {accountFingerprint: entry.accountFingerprint} : {})});
        }
      }
      this.trim();
    } catch {}
  }

  persist() {
    if (!this.filename) return true;
    try {
      fs.mkdirSync(path.dirname(this.filename), {recursive: true});
      const windows = Object.fromEntries(this.entries);
      const temporary = this.filename + '.tmp';
      fs.writeFileSync(temporary, JSON.stringify({version: 1, windows}, null, 2) + '\n', {mode: 0o600});
      fs.renameSync(temporary, this.filename);
      return true;
    } catch { return false; }
  }
}

module.exports = {DEFAULTS, DEFAULT_COMPACTION_PROMPT, COMPACTION_FAILURE_PAUSE_MS, SESSION_HEADER_NAMES, SessionAffinityStore, ContextWindowStore,
  normalizeContextGuardOptions, contextGuardBufferDecision, mergeLearnedBufferPolicies, compactionPausedModels,
  activeCompactionFailure, isCompactionRejection, contextWindowKey,
  contextGuardScopeMatches,
  getThreadId, hasSessionHeader, hasCompactionState, historyReplies, isNativeCompactionRequest,
  evaluateContextGuard, responseTerminal, patchCompletedUsage, rewriteSseFrame, rewriteSseBody, createSseUsageTransform,
  errorDiagnostic, limitEvidenceConflict, limitDisclaimed, requestBodyCapacityError, ingressMessageRemainder, terminalRejectionEvidence, observedLimitPolicy, mergeObservedLimitRule, extractAccountFingerprint, readCodexCompactLimits,
  createContextGuardLoader};

const ACCOUNT_HEADERS = ['x-cpa-route-id','x-cpa-account-fingerprint', 'x-sub2api-account-id', 'x-cpa-account-id',
  'x-account-id', 'x-upstream-account', 'x-cpa-route-fingerprint'];
function extractAccountFingerprint(headers, names = ACCOUNT_HEADERS) {
  if (!headers || typeof headers !== 'object') return '';
  for (const name of names) {
    const value = headers[name] ?? headers[name.toLowerCase()];
    if (value != null && (typeof value !== 'string' || value.includes(',') || !value.trim())) return '';
    if (name === 'x-cpa-route-id' && value && !/^[a-f0-9]{40}$/.test(value.trim())) return '';
    if (typeof value === 'string' && value.trim()) {
      return createHash('sha256').update(value.trim()).digest('hex').slice(0, 16);
    }
  }
  return '';
}
