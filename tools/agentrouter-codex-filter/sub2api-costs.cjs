'use strict';

// Read-only Sub2API cost enrichment for the remote observatory.
//
// The response path never waits for this module. A request's X-Request-ID is
// remembered while it is active; after the client response finishes, one
// bounded admin usage query fetches the corresponding billing row and sends a
// late `cost-observed` event to the in-memory Recorder. The admin key, raw
// request headers and response bodies are never logged or persisted here.

const DEFAULT_INITIAL_DELAY_MS = 1000;
const DEFAULT_RETRY_DELAYS_MS = [1500, 3000, 6000, 12000, 20000];
const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_PENDING = 2048;
const MAX_CORRELATION_ID_LENGTH = 256;

function safeCostNumber(value) {
  if (value === null || value === undefined || value === '') return null;
  const number = Number(value);
  return Number.isFinite(number) && number >= 0 && number <= 1e12 ? number : null;
}

function isRequestId(value) {
  return (Number.isSafeInteger(value) && value >= 0)
    || (typeof value === 'string' && value.length > 0 && value.length <= 256);
}

function normalizeCorrelationId(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > MAX_CORRELATION_ID_LENGTH || !/^[\x21-\x7e]+$/.test(trimmed)) return null;
  return trimmed;
}

function usageItems(payload) {
  const data = payload && typeof payload === 'object' ? payload.data : null;
  if (Array.isArray(data)) return data;
  if (data && typeof data === 'object' && Array.isArray(data.items)) return data.items;
  return null;
}

// Sum every usage row that belongs to this exact filter request and to the
// directory-verified owner. Sub2API retries can leave more than one row with
// the same request id; the displayed amounts must match the total charge.
function normalizeUsageCost(items, owner, correlationId) {
  if (!Array.isArray(items) || !owner || owner.userId == null || owner.keyId == null) return null;
  const wantedUser = String(owner.userId);
  const wantedKey = String(owner.keyId);
  let actualCost = 0, totalCost = 0, accountCost = 0, matched = 0;
  let accountComplete = true, accountSeen = false;
  let longContext = false;
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    if (String(item.request_id ?? '') !== correlationId) continue;
    if (String(item.user_id ?? '') !== wantedUser || String(item.api_key_id ?? '') !== wantedKey) continue;
    const actual = safeCostNumber(item.actual_cost);
    const total = safeCostNumber(item.total_cost);
    if (actual === null || total === null) continue;
    matched++;
    actualCost += actual;
    totalCost += total;
    if (item.long_context_billing_applied === true) longContext = true;
    const rate = safeCostNumber(item.account_rate_multiplier);
    if (rate === null) {
      accountComplete = false;
    } else {
      accountSeen = true;
      const base = safeCostNumber(item.account_stats_cost);
      accountCost += (base === null ? total : base) * rate;
    }
  }
  if (!matched) return null;
  return {
    actualCost, totalCost,
    ...(accountComplete && accountSeen ? {accountCost} : {}),
    ...(longContext ? {longContext: true} : {})
  };
}

class Sub2apiCostTracker {
  constructor(options = {}) {
    this.origin = options.origin;
    this.adminKey = typeof options.adminKey === 'string' ? options.adminKey.trim() : '';
    this.directory = options.directory || null;
    this.observe = typeof options.observe === 'function' ? options.observe : null;
    this.log = typeof options.log === 'function' ? options.log : () => {};
    this.fetchImpl = options.fetchImpl || globalThis.fetch;
    this.timeoutMs = Number.isFinite(options.timeoutMs) ? Math.max(100, options.timeoutMs) : DEFAULT_TIMEOUT_MS;
    this.initialDelayMs = Number.isFinite(options.initialDelayMs)
      ? Math.max(0, options.initialDelayMs) : DEFAULT_INITIAL_DELAY_MS;
    this.retryDelaysMs = Array.isArray(options.retryDelaysMs)
      ? options.retryDelaysMs.map(value => Math.max(0, Number(value) || 0)) : DEFAULT_RETRY_DELAYS_MS.slice();
    this.maxPending = Number.isFinite(options.maxPending)
      ? Math.max(1, Math.floor(options.maxPending)) : DEFAULT_MAX_PENDING;
    this.concurrency = Number.isFinite(options.concurrency)
      ? Math.max(1, Math.floor(options.concurrency)) : 2;
    this.setTimer = options.setTimer || ((callback, delay) => setTimeout(callback, delay));
    this.clearTimer = options.clearTimer || (timer => clearTimeout(timer));

    this.pending = new Map();
    this.queue = [];
    this.controllers = new Set();
    this.active = 0;
    this.stopping = false;
    this.capacityDrops = 0;
    this.lastFailureLogAt = 0;
    let origin = null;
    try { origin = new URL(String(this.origin || '')); } catch {}
    this.endpoint = origin && (origin.protocol === 'http:' || origin.protocol === 'https:')
      ? new URL('/api/v1/admin/usage', origin) : null;
  }

  get enabled() {
    return Boolean(this.endpoint && this.adminKey && this.directory
      && typeof this.directory.lookupTenant === 'function' && this.observe && typeof this.fetchImpl === 'function');
  }

  begin(info) {
    if (!this.enabled || this.stopping || !info || typeof info !== 'object') return false;
    if (!isRequestId(info.requestId)) return false;
    const correlationId = normalizeCorrelationId(info.correlationId);
    if (!correlationId) return false;
    if (this.pending.size >= this.maxPending) {
      this.capacityDrops++;
      return false;
    }
    const previous = this.pending.get(info.requestId);
    if (previous && previous.timer) this.clearTimer(previous.timer);
    this.pending.set(info.requestId, {
      requestId: info.requestId, correlationId,
      tenantId: typeof info.tenantId === 'string' ? info.tenantId : null,
      attempts: 0, timer: null, inFlight: false, controller: null
    });
    return true;
  }

  finish(info) {
    if (!info || typeof info !== 'object') return false;
    const entry = this.pending.get(info.requestId);
    if (!entry || entry.timer || entry.inFlight) return false;
    this._schedule(entry, this.initialDelayMs);
    return true;
  }

  _schedule(entry, delay) {
    if (this.stopping || !this.pending.has(entry.requestId)) return;
    if (entry.timer) this.clearTimer(entry.timer);
    entry.timer = this.setTimer(() => {
      entry.timer = null;
      if (this.stopping || !this.pending.has(entry.requestId)) return;
      this.queue.push(entry);
      this._pump();
    }, delay);
    entry.timer?.unref?.();
  }

  _pump() {
    while (!this.stopping && this.active < this.concurrency && this.queue.length) {
      const entry = this.queue.shift();
      if (!entry || entry.inFlight || !this.pending.has(entry.requestId)) continue;
      entry.inFlight = true;
      this.active++;
      this._fetch(entry).finally(() => {
        entry.inFlight = false;
        this.active--;
        this._pump();
      });
    }
  }

  async _fetch(entry) {
    entry.attempts++;
    const owner = this.directory.lookupTenant(entry.tenantId);
    if (!owner || owner.userId == null || owner.keyId == null) {
      this._retryOrUnavailable(entry, 'tenant_not_mapped');
      return;
    }
    const url = new URL(this.endpoint.toString());
    url.searchParams.set('request_id', entry.correlationId);
    url.searchParams.set('user_id', String(owner.userId));
    url.searchParams.set('api_key_id', String(owner.keyId));
    url.searchParams.set('page', '1');
    url.searchParams.set('page_size', '100');
    const controller = new AbortController();
    entry.controller = controller;
    this.controllers.add(controller);
    const timeout = this.setTimer(() => controller.abort(), this.timeoutMs);
    timeout?.unref?.();
    try {
      const response = await this.fetchImpl(url, {
        method: 'GET',
        headers: {'x-api-key': this.adminKey, accept: 'application/json'},
        signal: controller.signal
      });
      let payload = null;
      try { payload = await response.json(); } catch {}
      if (!response.ok) {
        const retryable = response.status === 429 || response.status >= 500;
        if (retryable) this._retryOrUnavailable(entry, 'http-' + response.status);
        else this._unavailable(entry, 'http-' + response.status);
        return;
      }
      const items = usageItems(payload);
      if (!items) {
        this._retryOrUnavailable(entry, 'invalid_usage_response');
        return;
      }
      const cost = normalizeUsageCost(items, owner, entry.correlationId);
      if (!cost) {
        // Usage rows are normally written immediately after the gateway
        // response; retry for a bounded period before declaring it absent.
        this._retryOrUnavailable(entry, 'usage_not_ready');
        return;
      }
      this._complete(entry, cost);
    } catch (error) {
      if (this.stopping) return;
      this._retryOrUnavailable(entry, error?.name === 'AbortError' ? 'timeout' : 'network');
    } finally {
      this.clearTimer(timeout);
      this.controllers.delete(controller);
      if (entry.controller === controller) entry.controller = null;
    }
  }

  _retryOrUnavailable(entry, code) {
    if (this.stopping || !this.pending.has(entry.requestId)) return;
    const retries = this.retryDelaysMs.length;
    if (entry.attempts <= retries) {
      this._schedule(entry, this.retryDelaysMs[Math.max(0, entry.attempts - 1)]);
    } else {
      this._unavailable(entry, code);
    }
  }

  _complete(entry, cost) {
    if (this.stopping || !this.pending.has(entry.requestId)) return;
    this.pending.delete(entry.requestId);
    if (entry.timer) this.clearTimer(entry.timer);
    entry.timer = null;
    try { this.observe({requestId: entry.requestId, cost, status: 'ready'}); } catch {}
  }

  _unavailable(entry, code) {
    if (!this.pending.has(entry.requestId)) return;
    this.pending.delete(entry.requestId);
    if (entry.timer) this.clearTimer(entry.timer);
    entry.timer = null;
    try { this.observe({requestId: entry.requestId, status: 'unavailable'}); } catch {}
    const now = Date.now();
    if (now - this.lastFailureLogAt >= 60000) {
      this.lastFailureLogAt = now;
      try { this.log('sub2api-cost-unavailable', {code}); } catch {}
    }
  }

  stop() {
    if (this.stopping) return;
    this.stopping = true;
    for (const entry of this.pending.values()) {
      if (entry.timer) this.clearTimer(entry.timer);
    }
    this.pending.clear();
    this.queue = [];
    for (const controller of this.controllers) {
      try { controller.abort(); } catch {}
    }
    this.controllers.clear();
  }
}

module.exports = {
  Sub2apiCostTracker, normalizeCorrelationId, normalizeUsageCost, usageItems,
  DEFAULT_INITIAL_DELAY_MS, DEFAULT_RETRY_DELAYS_MS, DEFAULT_TIMEOUT_MS, DEFAULT_MAX_PENDING
};
