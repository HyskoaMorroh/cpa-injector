'use strict';

// In-memory aggregation for the local dashboard. Events mirror the structured
// log; this module never records request bodies or credentials.

const RETRY_KINDS = ['resource', 'rateLimit', 'transport', 'availability'];
const SAFE_TRANSPORT_DIAGNOSTIC_CODES = new Set([
  'ECONNRESET', 'stream_closed_after_forward', 'upstream_aborted', 'upstream_idle_timeout',
  'upstream_http2_stream_error', 'upstream_response_stream_interrupted'
]);
const TTFB_BUCKETS = [1000, 2000, 5000, 10000, 30000, 60000, 120000, 300000, 600000];
const TOTAL_BUCKETS = [1000, 5000, 15000, 30000, 60000, 120000, 300000, 600000, 1200000];
const MAX_RECENT = 200;
const MAX_SERIES = 180;

// These projections also validate snapshots from versions predating the new fields.
// Never persist a raw response, channel identifier, or arbitrary failure text.
const count = value => Number.isSafeInteger(value) && value >= 0 ? value : null;
const enumValue = (value, choices, fallback = null) => choices.includes(value) ? value : fallback;
function costNumber(value) {
  if (value === null || value === undefined || value === '') return null;
  const number = Number(value);
  return Number.isFinite(number) && number >= 0 && number <= 1e12 ? number : null;
}
// Sub2API usage rows expose actual_cost, total_cost, account_stats_cost and
// account_rate_multiplier. Keep only the fields needed to render the same two
// amounts as its usage page; never persist response bodies or billing details.
function normalizeCost(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const actualCost = costNumber(value.actualCost);
  const totalCost = costNumber(value.totalCost);
  if (actualCost === null || totalCost === null) return null;
  const accountCost = costNumber(value.accountCost);
  const accountRateMultiplier = costNumber(value.accountRateMultiplier);
  return {
    actualCost, totalCost,
    ...(accountCost !== null ? {accountCost} : {}),
    ...(accountRateMultiplier !== null ? {accountRateMultiplier} : {}),
    ...(value.longContext === true ? {longContext: true} : {})
  };
}
function incompleteReason(reason) {
  return enumValue(reason, ['max_output_tokens', 'content_filter', 'context_length_exceeded',
    'max_tokens', 'max_tool_calls', 'unspecified'], 'other');
}
function qualityEvidence(value) {
  const user=count(value?.counts?.user), assistant=count(value?.counts?.assistant), tools=count(value?.tools);
  if (user===null || assistant===null || tools===null || !Array.isArray(value?.missing)) return null;
  const fields=['system','tools','user_min','assistant_min','assistant_max','tool_calls'];
  return {counts:{user,assistant},tools,missing:fields.filter(field=>value.missing.includes(field))};
}
function requestEvidence(record) {
  const ctx = record.context || {};
  const inc = record.incomplete;
  const cost = normalizeCost(record.cost);
  return {
    maxOutputTokens: count(record.maxOutputTokens), budgetKnown: record.budgetKnown === true,
    ...(cost ? {cost} : {}),
    ...(record.costStatus === 'unavailable' && !cost ? {costStatus: 'unavailable'} : {}),
    filterRoute: enumValue(record.filterRoute, ['agentrouter', 'direct', 'non-responses']),
    nativeCompaction: record.nativeCompaction === true, recovered: record.recovered === true,
    retryStop: record.retryStop ? {
      reason: enumValue(record.retryStop.reason, ['wait_budget','deadline','retry_limit']),
      plannedWaitMs: count(record.retryStop.plannedWaitMs), remainingWaitMs: count(record.retryStop.remainingWaitMs),
      serverFloorMs: count(record.retryStop.serverFloorMs), outageExtraMs: count(record.retryStop.outageExtraMs)} : null,
    reasoningTokens: count(record.reasoningTokens),
    transport: record.transport ? {
      connectionPhase: enumValue(record.transport.connectionPhase, ['queued','connecting','dns','tcp','tls','sending','awaiting-headers','receiving','after-output']),
      attemptMs: count(record.transport.attemptMs), resetStreak: count(record.transport.resetStreak),
      reusedSocket: typeof record.transport.reusedSocket === 'boolean' ? record.transport.reusedSocket : null,
      extraWaitMs: count(record.transport.extraWaitMs), woken: record.transport.woken === true} : null,
    context: {...(ctx.quality ? {quality:qualityEvidence(ctx.quality)} : {}),turns: count(ctx.turns), inputItems: count(ctx.inputItems), windowRequests: count(ctx.windowRequests),
      turnLimit: count(ctx.turnLimit), inputItemLimit: count(ctx.inputItemLimit),
      originalBytes: count(ctx.originalBytes), sentItems: count(ctx.sentItems),
      beforeBytes: count(ctx.beforeBytes), afterBytes: count(ctx.afterBytes), savedBytes: count(ctx.savedBytes),
      compression: enumValue(ctx.compression, ['applied','skipped']), ccrReplacements: count(ctx.ccrReplacements),
      planned: ctx.planned === true, reactive: ctx.reactive === true, partial: ctx.partial === true, partialCount: count(ctx.partialCount),
      tokenRejected: ctx.tokenRejected === true,
      hardTurnLimit: count(ctx.hardTurnLimit), hardInputItemLimit: count(ctx.hardInputItemLimit), hardContextTokens: count(ctx.hardContextTokens),
      scope: enumValue(ctx.scope, ['channel', 'model', 'window']), kept: count(ctx.kept), removed: count(ctx.removed),
      imageCount: count(ctx.imageCount), imageLimit: count(ctx.imageLimit),
      ...(count(ctx.bodyLimit)>0 ? {bodyLimit:count(ctx.bodyLimit),...(ctx.bodyLimitFloor===true ? {bodyLimitFloor:true} : {}),bodyBefore:count(ctx.bodyBefore),bodyAfter:count(ctx.bodyAfter)} : {}),
      folded: count(ctx.folded), mode: enumValue(ctx.mode, ['verbatim','excerpts']), omitted: count(ctx.omitted),
      privacyChanges: count(ctx.privacyChanges), compactFailurePause:ctx.compactFailurePause===true, rapidRefills: count(ctx.rapidRefills), signaled: ctx.signaled === true, channelObserved: ctx.channelObserved === true,
      capabilityRetry: count(ctx.capabilityRetry), compactionRetry: count(ctx.compactionRetry),
      compactionLocalFallback: ctx.compactionLocalFallback === true},
    incomplete: inc ? {source: enumValue(inc.source, ['json', 'sse-streamed', 'sse-buffered']),
      reason: incompleteReason(inc.reason), input: count(inc.input), output: count(inc.output),
      total: count(inc.total), reasoning: count(inc.reasoning),
      ...(count(inc.reportedBudget) != null ? {reportedBudget: count(inc.reportedBudget)} : {}),
      ...(typeof inc.modelMatches === 'boolean' ? {modelMatches: inc.modelMatches} : {})} : null
  };
}

function bucketIndex(buckets, value) {
  let index = 0;
  while (index < buckets.length && value > buckets[index]) index++;
  return index;
}

function histogram(buckets) {
  return {bounds: buckets, counts: new Array(buckets.length + 1).fill(0)};
}

function addHistogram(target, value) {
  if (!Number.isFinite(value) || value < 0) return;
  target.counts[bucketIndex(target.bounds, value)]++;
}

function emptyKindStats() {
  return {scheduled: 0, executed: 0, recoveredRequests: 0, exhaustedRequests: 0, waitMs: 0};
}

function emptyTotals() {
  return {requests: 0, success: 0, failed: 0, canceled: 0, filteredRequests: 0,
    reasoningKept: 0, reasoningRemoved: 0, itemIdsRemoved: 0, degradedRequests: 0,
    retriesExecuted: 0, retryWaitMs: 0, clientErrorsAvoided: 0,
    capabilityRetryRequests: 0, capabilityRetryRecovered: 0, capabilityRetryFailed: 0,
    compactionRetryRequests: 0, compactionRetryRecovered: 0, compactionRetryFailed: 0,
    compactionLocalDelivered: 0,
    transportEvents: 0, transportRequests: 0, transportRecovered: 0, transportFailed: 0, transportExhausted: 0, transportCanceled: 0,
    inputTokens: 0, outputTokens: 0, cachedTokens: 0, usageReports: 0, ttfbMs: 0, ttfbSamples: 0};
}

function emptySeriesRow(minute) {
  return {minute, started: 0, success: 0, failed: 0, canceled: 0, retries: 0,
    ttfbMs: 0, ttfbSamples: 0, totalMs: 0, totalSamples: 0, inputTokens: 0, outputTokens: 0};
}

function trimSeries(series) {
  while (series.length > MAX_SERIES) series.shift();
}

class Recorder {
  constructor({maxRecent = MAX_RECENT} = {}) {
    this.maxRecent = maxRecent;
    this.startedAt = Date.now();
    this.version = 1;
    this.resetDaily(localDate());
    this.recent = [];
    this.active = new Map();
  }

  resetDaily(date) {
    this.date = date;
    this.totals = emptyTotals();
    this.errorsByCode = {};
    this.errorsByKind = {};
    this.retry = {};
    for (const kind of RETRY_KINDS) this.retry[kind] = emptyKindStats();
    this.ttfb = histogram(TTFB_BUCKETS);
    this.total = histogram(TOTAL_BUCKETS);
    this.totalFailed = histogram(TOTAL_BUCKETS);
    this.series = [];
  }

  // Attribute each event to its local calendar date. Preserve live requests so
  // their completion and usage can be counted on the new date after midnight.
  rollDay() {
    const date = localDate();
    if (date === this.date) return;
    this.resetDaily(date);
    this.version++;
  }

  observe(event, data = {}) {
    this.rollDay();
    switch (event) {
      case 'request-started': {
        const record = {id: data.requestId, model: data.model || null, streaming: !!data.streaming,
          requestBytes: data.requestBytes || 0, startTs: Date.now(), endTs: null, outcome: null,
          durationMs: null, ttfbMs: null, status: null, retries: 0, kinds: [], codes: [],
          tokens: null, degraded: false, phase: 'waiting',
          ...requestEvidence({maxOutputTokens: data.maxOutputTokens, budgetKnown: Object.hasOwn(data, 'maxOutputTokens'),
            filterRoute: data.filterRoute, nativeCompaction: data.nativeCompaction, context: data.context})};
        this.active.set(record.id, record);
        this.recent.push(record);
        if (this.recent.length > this.maxRecent) this.recent.shift();
        this.totals.requests++;
        this.row().started++;
        break;
      }
      case 'context-guard-response-policy': {
        this.touch(data.requestId, ({context}) => {
          context.channelObserved = data.channelObserved === true;
          context.turnLimit = count(data.turnLimit);
          context.inputItemLimit = count(data.inputItemLimit);
          context.hardContextTokens = count(data.hardContextTokens);
        });
        break;
      }
      case 'compression-applied': case 'compression-skipped': {
        this.touch(data.requestId, ({context}) => {
          const applied = event === 'compression-applied';
          context.compression = applied ? 'applied' : 'skipped';
          context.beforeBytes = count(data.beforeBytes);
          context.afterBytes = count(data.afterBytes);
          context.savedBytes = applied ? count(data.savedBytes) : 0;
          context.ccrReplacements = applied ? count(data.ccrReplacements) : 0;
        });
        break;
      }
      case 'context-guard-token-rejected': {
        this.touch(data.requestId, ({context}) => {
          context.tokenRejected = true;
          context.hardContextTokens = count(data.hardContextTokens) ?? context.hardContextTokens;
        });
        break;
      }
      case 'filtered': {
        this.totals.filteredRequests++;
        this.totals.reasoningKept += data.kept || 0;
        this.totals.reasoningRemoved += data.removed || 0;
        this.totals.itemIdsRemoved += data.removedItemIds || 0;
        break;
      }
      case 'history-degraded': {
        this.totals.degradedRequests++;
        this.totals.reasoningRemoved += data.removed || 0;
        this.totals.itemIdsRemoved += data.removedItemIds || 0;
        this.touch(data.requestId, record => {
          record.degraded = true;
          if (count(data.sentItems) !== null) record.context.sentItems = data.sentItems;
        });
        break;
      }
      case 'retry-scheduled': {
        const kind = this.retry[data.kind];
        if (kind) { kind.scheduled++; kind.waitMs += data.delayMs || 0; }
        this.touch(data.requestId, record => {
          record.retries++;
          if (data.kind && !record.kinds.includes(data.kind)) record.kinds.push(data.kind);
          if (data.kind === 'transport' && data.extraWaitMs > 0) {
            record.transport = {...record.transport, extraWaitMs: count(data.extraWaitMs), woken: false};
          }
          record.phase = 'backoff';
        });
        this.totals.retryWaitMs += data.delayMs || 0;
        this.row().retries++;
        break;
      }
      case 'transport-recovered': {
        this.touch(data.requestId, record => { if (record.transport) record.transport.woken = true; });
        break;
      }
      case 'retry-dispatched': {
        const kind = this.retry[data.kind];
        if (kind) { kind.executed++; this.totals.retriesExecuted++; }
        this.touch(data.requestId, record => { record.phase = 'waiting'; });
        break;
      }
      case 'forwarded': {
        const ttfb = data.ttfbMs;
        this.touch(data.requestId, record => {
          record.status = data.status ?? record.status;
          if (record.ttfbMs === null && Number.isFinite(ttfb)) {
            record.ttfbMs = ttfb;
            record.phase = data.streaming ? 'streaming' : record.phase;
            addHistogram(this.ttfb, ttfb);
            this.totals.ttfbMs += ttfb;
            this.totals.ttfbSamples++;
            const row = this.row();
            row.ttfbMs += ttfb; row.ttfbSamples++;
          }
        });
        break;
      }
      case 'response-usage': {
        const usage = data.usage || {};
        const input = Number(usage.input_tokens) || 0;
        const output = Number(usage.output_tokens) || 0;
        const cached = Number(usage.input_tokens_details?.cached_tokens) || 0;
        this.totals.inputTokens += input;
        this.totals.outputTokens += output;
        this.totals.cachedTokens += cached;
        this.totals.usageReports++;
        const row = this.row();
        row.inputTokens += input; row.outputTokens += output;
        this.touch(data.requestId, record => {
          record.tokens = {input, output, cached};
          record.reasoningTokens = count(usage.output_tokens_details?.reasoning_tokens);
        });
        break;
      }
      case 'cost-observed': {
        // Sub2API writes usage after the response has completed. The request is
        // no longer active, so update its retained recent row instead.
        let record = this.active.get(data.requestId);
        if (!record) {
          for (let index = this.recent.length - 1; index >= 0; index--) {
            if (this.recent[index].id === data.requestId) {
              record = this.recent[index];
              break;
            }
          }
        }
        if (!record) break;
        const cost = normalizeCost(data.cost);
        if (cost) {
          record.cost = cost;
          delete record.costStatus;
        } else if (data.status === 'unavailable') {
          delete record.cost;
          record.costStatus = 'unavailable';
        } else {
          break;
        }
        break;
      }
      case 'request-body-limit-retry': {
        this.touch(data.requestId, record => {
          record.context.bodyLimit = count(data.limitBytes);
          record.context.bodyLimitFloor = data.limitFloor===true;
          record.context.bodyBefore = count(data.previousBytes);
          record.context.bodyAfter = count(data.requestBytes);
          record.retries++;
          if (!record.kinds.includes('requestBody')) record.kinds.push('requestBody');
          record.phase='waiting';
        });
        this.totals.retriesExecuted++;
        this.row().retries++;
        break;
      }
      case 'image-limit-retry': {
        this.touch(data.requestId, record => {
          record.context.imageCount = count(data.changed);
          record.context.imageLimit = count(data.limitBytes);
          record.retries++;
          if (!record.kinds.includes('image')) record.kinds.push('image');
          record.phase='waiting';
        });
        this.totals.retriesExecuted++;
        this.row().retries++;
        break;
      }
      case 'native-compaction-local-fallback': {
        this.touch(data.requestId, ({context}) => { context.compactionLocalFallback = true; });
        break;
      }
      case 'capability-http400-retry': case 'compaction-http400-retry': {
        this.touch(data.requestId, ({context}) => {
          if (event === 'capability-http400-retry') context.capabilityRetry = count(data.attempt);
          else context.compactionRetry = count(data.attempt);
        });
        break;
      }
      case 'turn-window-quality': {
        const quality=qualityEvidence(data);
        if (quality) this.touch(data.requestId, ({context}) => { context.quality=quality; });
        break;
      }
      case 'history-privacy-applied': {
        this.touch(data.requestId, ({context}) => { context.privacyChanges = count(data.results)+count(data.calls)+count(data.replies)+count(data.delegated); });
        break;
      }
      case 'context-guard-compact-pause': {
        this.touch(data.requestId, ({context}) => { context.compactFailurePause = true; });
        break;
      }
      case 'context-guard-rapid-refill': {
        this.touch(data.requestId, ({context}) => { context.rapidRefills = count(data.consecutive); });
        break;
      }
      case 'context-guard-learned': case 'context-guard-account-observed':
      case 'context-guard-input-trimmed': case 'context-guard-signal': {
        if (event === 'context-guard-input-trimmed' && data.retry) {
          this.touch(data.requestId, record => {
            record.retries++;
            if (!record.kinds.includes('input')) record.kinds.push('input');
            record.phase='waiting';
          });
          this.totals.retriesExecuted++;
          this.row().retries++;
        }
        this.touch(data.requestId, ({context}) => {
          if (event === 'context-guard-learned') {
            context.scope = data.accountFingerprint ? 'channel' : data.scope === 'window' ? 'window' : 'model';
            context.hardTurnLimit = count(data.hardTurnLimit);
            context.hardInputItemLimit = count(data.hardInputItemLimit);
            context.hardContextTokens = count(data.hardContextTokens);
          } else if (event === 'context-guard-account-observed') context.channelObserved = true;
          else if (event === 'context-guard-signal') context.signaled = true;
          else {
            context.removed = (context.removed || 0) + (count(data.removed) || 0);
            context.kept = count(data.kept);
            context.sentItems = context.kept ?? context.sentItems;
            context.folded = (context.folded || 0) + (count(data.folded) || 0);
            context.mode = enumValue(data.mode, ['verbatim','excerpts']);
            context.omitted = (context.omitted || 0) + (count(data.omitted) || 0);
            context.partial ||= data.partial === true || count(data.partial) > 0;
            context.partialCount = (context.partialCount || 0) + (count(data.partial) || 0);
            context.planned ||= data.planned === true;
            context.reactive ||= Boolean(data.retry);
          }
        });
        break;
      }
      case 'http-error': case 'stream-error': case 'transport-error': case 'response-incomplete':
      case 'upstream-error': case 'blocked': case 'response-buffer-exceeded':
      case 'context-guard-limit-rejected': {
        if (event === 'transport-error') {
          this.touch(data.requestId, record => {
            this.totals.transportEvents++;
            if (!record.transportSeen) { record.transportSeen = true; this.totals.transportRequests++; }
            record.transport = {...record.transport, connectionPhase: data.connectionPhase || data.stage,
              reusedSocket: data.reusedSocket, attemptMs: data.attemptMs, resetStreak: data.resetStreak};
          });
        }
        if (event === 'response-incomplete') {
          this.touch(data.requestId, record => {
            record.incomplete = {reason: incompleteReason(data.reason || 'unspecified'), source: data.source,
              reportedBudget: data.reportedBudget, modelMatches: data.modelMatches,
              input: data.usage?.input_tokens, output: data.usage?.output_tokens,
              total: data.usage?.total_tokens, reasoning: data.usage?.reasoning_tokens};
          });
        }
        const fallbackCode = data.errorCode || (event === 'response-incomplete'
          ? 'response_incomplete:' + incompleteReason(data.reason || 'unspecified')
          : event === 'context-guard-limit-rejected' ? 'upstream_turn_limit_rejected' : data.code) || 'other';
        const diagnosticCode = event === 'transport-error' ? data.code
          : (event === 'stream-error' || event === 'http-error') ? data.diagnosticCode : null;
        const code = event === 'http-error' && data.status === 524 && fallbackCode === 'stream_incomplete'
          ? 'http_524' : fallbackCode === 'stream_incomplete' && SAFE_TRANSPORT_DIAGNOSTIC_CODES.has(diagnosticCode)
          ? diagnosticCode : fallbackCode === 'different_azure' && ['thinking_signature_invalid', 'invalid_encrypted_content'].includes(diagnosticCode) ? diagnosticCode : fallbackCode;
        if (code==='request_body_limit' && data.limitBytes) this.touch(data.requestId,record=>{
          record.context.bodyLimit=count(data.limitBytes);
          record.context.bodyLimitFloor=data.limitFloor===true;
          record.context.bodyBefore ??= count(data.requestBytes);
        });
        this.errorsByCode[code] = (this.errorsByCode[code] || 0) + 1;
        const kind = data.kind || (event === 'context-guard-limit-rejected' ? 'context_limit'
          : event === 'response-incomplete' ? 'incomplete'
            : event === 'transport-error' ? 'transport' : 'other');
        this.errorsByKind[kind] = (this.errorsByKind[kind] || 0) + 1;
        this.touch(data.requestId, record => {
          if (!record.codes.includes(code)) record.codes.push(code);
        });
        break;
      }
      case 'retry-accepted': {
        this.touch(data.requestId, record => { record.retryAccepted = true; });
        break;
      }
      case 'retry-exhausted': {
        const kind = this.retry[data.kind];
        const record = this.active.get(data.requestId);
        if (record) {
          record.exhaustedKinds ??= new Set();
          if (record.exhaustedKinds.has(data.kind)) break;
          record.exhaustedKinds.add(data.kind);
          record.retryStop = {reason: data.waitBudgetExceeded ? 'wait_budget' : data.deadline ? 'deadline' : 'retry_limit',
            plannedWaitMs: data.plannedWaitMs, remainingWaitMs: data.remainingWaitMs,
            serverFloorMs: data.serverFloorMs, outageExtraMs: data.outageExtraMs};
        }
        if (kind) kind.exhaustedRequests++;
        break;
      }
      case 'request-finished': {
        const outcome = data.outcome || 'failed';
        this.totals[outcome] = (this.totals[outcome] || 0) + 1;
        const record = this.active.get(data.requestId);
        if (record) {
          record.outcome = outcome;
          // A completed local summary keeps the client moving but says nothing about upstream recovery.
          const delivered = outcome === 'success' && !record.incomplete;
          const upstreamSuccess = delivered && !record.context?.compactionLocalFallback;
          if (delivered && record.context?.compactionLocalFallback) this.totals.compactionLocalDelivered++;
          record.recovered = upstreamSuccess && record.retryAccepted === true;
          if (record.transportSeen) {
            if (record.recovered) this.totals.transportRecovered++;
            if (record.exhaustedKinds?.size) this.totals.transportExhausted++;
            if (outcome === 'failed') this.totals.transportFailed++;
            if (outcome === 'canceled') this.totals.transportCanceled++;
          }
          if (record.recovered) {
            this.totals.clientErrorsAvoided++;
            for (const kind of record.kinds) {
              if (this.retry[kind]) this.retry[kind].recoveredRequests++;
            }
          }
          if (record.context?.capabilityRetry) {
            this.totals.capabilityRetryRequests++;
            if (upstreamSuccess) this.totals.capabilityRetryRecovered++;
            else if (outcome === 'failed') this.totals.capabilityRetryFailed++;
          }
          if (record.context?.compactionRetry) {
            this.totals.compactionRetryRequests++;
            if (upstreamSuccess) this.totals.compactionRetryRecovered++;
            else if (outcome === 'failed') this.totals.compactionRetryFailed++;
          }
          record.endTs = Date.now();
          record.durationMs = data.durationMs ?? (record.endTs - record.startTs);
          record.phase = 'done';
          this.active.delete(data.requestId);
        }
        const duration = record ? record.durationMs : data.durationMs;
        if (Number.isFinite(duration)) {
          if (outcome === 'success') {
            addHistogram(this.total, duration);
            const row = this.row();
            row.totalMs += duration; row.totalSamples++;
          } else if (outcome === 'failed') {
            addHistogram(this.totalFailed, duration);
          }
        }
        const row = this.row();
        row[outcome === 'canceled' ? 'canceled' : outcome]++;
        break;
      }
      default: return;
    }
    this.version++;
  }

  row() {
    const minute = Math.floor(Date.now() / 60000);
    const last = this.series[this.series.length - 1];
    if (last && last.minute === minute) return last;
    const row = emptySeriesRow(minute);
    this.series.push(row);
    trimSeries(this.series);
    return row;
  }

  touch(requestId, update) {
    const record = this.active.get(requestId);
    if (record) update(record);
  }

  snapshot() {
    this.rollDay();
    return {
      date: this.date,
      version: this.version,
      generatedAt: new Date().toISOString(),
      uptimeMs: Date.now() - this.startedAt,
      totals: {...this.totals},
      retry: Object.fromEntries(RETRY_KINDS.map(kind => [kind, {...this.retry[kind]}])),
      errorsByCode: {...this.errorsByCode},
      errorsByKind: {...this.errorsByKind},
      ttfb: {bounds: this.ttfb.bounds, counts: [...this.ttfb.counts]},
      total: {bounds: this.total.bounds, counts: [...this.total.counts]},
      totalFailed: {bounds: this.totalFailed.bounds, counts: [...this.totalFailed.counts]},
      series: this.series.map(row => ({...row})),
      active: [...this.active.values()].map(record => ({
        id: record.id, model: record.model, streaming: record.streaming, phase: record.phase,
        startedAt: record.startTs, elapsedMs: Date.now() - record.startTs,
        retries: record.retries, kinds: [...record.kinds], degraded: record.degraded})),
      recent: this.recent.map(record => ({
        id: record.id, model: record.model, streaming: record.streaming,
        startTs: record.startTs, endTs: record.endTs, outcome: record.outcome,
        durationMs: record.durationMs, ttfbMs: record.ttfbMs, status: record.status,
        retries: record.retries, kinds: [...record.kinds], codes: [...record.codes],
        tokens: record.tokens, requestBytes: record.requestBytes, degraded: record.degraded,
        phase: record.phase, ...requestEvidence(record)}))
    };
  }

  // Daily aggregate persistence: survives restarts within the same local date.
  toJSON() {
    this.rollDay();
    return {date: this.date, savedAt: new Date().toISOString(), totals: this.totals,
      errorsByCode: this.errorsByCode, errorsByKind: this.errorsByKind,
      retry: this.retry, ttfb: this.ttfb, total: this.total, totalFailed: this.totalFailed,
      recent: this.recent.slice(-this.maxRecent).map(record => ({
        id: record.id, model: record.model, streaming: record.streaming,
        startTs: record.startTs, endTs: record.endTs, outcome: record.outcome,
        durationMs: record.durationMs, ttfbMs: record.ttfbMs, status: record.status,
        retries: record.retries, kinds: [...record.kinds], codes: [...record.codes],
        tokens: record.tokens, requestBytes: record.requestBytes, degraded: record.degraded,
        phase: record.phase, ...requestEvidence(record)
      }))};
  }

  hydrate(saved) {
    this.rollDay();
    if (!saved || saved.date !== this.date) return false;
    const mergeCounts = (target, source) => {
      for (const [key, value] of Object.entries(source || {})) {
        if (Number.isFinite(value)) target[key] = (target[key] || 0) + value;
      }
    };
    for (const key of Object.keys(emptyTotals())) {
      if (Number.isFinite(saved.totals?.[key])) this.totals[key] += saved.totals[key];
    }
    mergeCounts(this.errorsByCode, saved.errorsByCode);
    mergeCounts(this.errorsByKind, saved.errorsByKind);
    for (const kind of RETRY_KINDS) {
      const source = saved.retry?.[kind] || {};
      for (const key of Object.keys(emptyKindStats())) {
        if (Number.isFinite(source[key])) this.retry[kind][key] += source[key];
      }
    }
    const mergeHistogram = (target, source) => {
      if (!source || !Array.isArray(source.counts)) return;
      source.counts.forEach((count, index) => {
        if (Number.isFinite(count) && index < target.counts.length) target.counts[index] += count;
      });
    };
    mergeHistogram(this.ttfb, saved.ttfb);
    mergeHistogram(this.total, saved.total);
    mergeHistogram(this.totalFailed, saved.totalFailed);
    if (Array.isArray(saved.recent)) {
      this.recent = saved.recent.slice(-this.maxRecent).map(record => ({
        ...record, ...requestEvidence(record),
        kinds: Array.isArray(record.kinds) ? [...record.kinds] : [],
        codes: Array.isArray(record.codes) ? [...record.codes] : [],
        phase: record.outcome ? 'done' : 'interrupted',
        outcome: record.outcome || 'interrupted',
        endTs: record.endTs || record.startTs || Date.now(),
        durationMs: Number.isFinite(record.durationMs) ? record.durationMs : null
      }));
    }
    this.version++;
    return true;
  }
}

function localDate(now = new Date()) {
  return now.getFullYear() + '-' + String(now.getMonth() + 1).padStart(2, '0') + '-' + String(now.getDate()).padStart(2, '0');
}

module.exports = {Recorder, RETRY_KINDS, TTFB_BUCKETS, TOTAL_BUCKETS, localDate, normalizeCost};
