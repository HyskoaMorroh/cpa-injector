'use strict';

// Per-tenant observability for the remote (Sub2API) filter.
//
// Tenant IDs are already-opaque identifiers (in production a SHA-256 of the
// caller's API key); only those IDs, request IDs and Recorder snapshots are
// stored here. The router never reads Authorization/API-key headers, e-mails,
// prompts or bodies, and the Recorder it delegates to whitelists its fields.
//
// A TenantRecorderRouter sits in front of the existing global Recorder:
//   * every event reaches the global Recorder exactly once;
//   * events for an attributed, non-anonymous request also reach that tenant's
//     Recorder exactly once;
//   * attribution is dropped on request-finished, so late events for a finished
//     request are global-only;
//   * a tenant's own view is a strict merge of only that tenant's recorders.

const {Recorder, TTFB_BUCKETS, TOTAL_BUCKETS, localDate} = require('./metrics.cjs');

const ANONYMOUS_TENANT = 'anonymous';
// Must match metrics.cjs (it does not export these two limits).
const MAX_RECENT = 200;
const MAX_SERIES = 180;
const SNAPSHOT_VERSION = 1;
const DEFAULT_MAX_TENANT_RECORDERS = 512;
const DEFAULT_MAX_REQUEST_OWNERS = 4096;
// Matches emptySeriesRow() in metrics.cjs. Extra numeric fields are summed too.
const SERIES_FIELDS = ['started', 'success', 'failed', 'canceled', 'retries',
  'ttfbMs', 'ttfbSamples', 'totalMs', 'totalSamples', 'inputTokens', 'outputTokens'];

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isRequestId(value) {
  return (typeof value === 'string' && value.length > 0)
    || (typeof value === 'number' && Number.isFinite(value));
}

// Valid opaque tenant IDs are non-empty strings; 'anonymous' shares the owner
// maps for UI labels but never owns a Recorder or a persisted entry.
function isTenantId(value) {
  return typeof value === 'string' && value.trim() !== '' && value !== ANONYMOUS_TENANT;
}

function isOwnerTenantId(value) {
  return typeof value === 'string' && value.trim() !== '';
}

function hasOwn(target, key) {
  return Object.prototype.hasOwnProperty.call(target, key);
}

// Assignment would invoke the __proto__ setter for a tenant/error key with that
// name. Defining an own property keeps plain objects and is JSON-safe.
function defineOwn(target, key, value) {
  Object.defineProperty(target, key, {value, enumerable: true, configurable: true, writable: true});
}

function toBound(value, fallback) {
  if (value === undefined || value === null) return fallback;
  const numeric = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(numeric)) return fallback;
  return Math.max(1, Math.floor(numeric));
}

function canonicalOwner(value) {
  if (typeof value === 'string' && value.trim()) return value.trim().slice(0, 128);
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return '';
}

function timeValue(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

function isIdle(recorder) {
  return !recorder || !recorder.active || typeof recorder.active.size !== 'number'
    || recorder.active.size === 0;
}

function compareIds(left, right) {
  if (typeof left === 'number' && typeof right === 'number') return left - right;
  const a = String(left);
  const b = String(right);
  return a < b ? -1 : a > b ? 1 : 0;
}

function cloneRow(row) {
  try {
    return JSON.parse(JSON.stringify(row));
  } catch {
    return {...row};
  }
}

function addNumeric(target, key, value) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return;
  const current = hasOwn(target, key) && typeof target[key] === 'number' && Number.isFinite(target[key])
    ? target[key] : 0;
  defineOwn(target, key, current + value);
}

function mergeErrorCounts(target, source) {
  if (!isObject(source)) return;
  for (const [key, value] of Object.entries(source)) addNumeric(target, key, value);
}

function mergeRetry(target, source) {
  if (!isObject(source)) return;
  for (const [kind, stats] of Object.entries(source)) {
    if (!isObject(stats)) continue;
    let destination = hasOwn(target, kind) && isObject(target[kind]) ? target[kind] : null;
    if (!destination) {
      destination = {};
      defineOwn(target, kind, destination);
    }
    for (const [key, value] of Object.entries(stats)) addNumeric(destination, key, value);
  }
}

// Histogram bounds always come from Recorder's constants; only counts are
// summed. Sources with shorter counts contribute what they have.
function mergeHistogram(target, source) {
  if (!isObject(source) || !Array.isArray(source.counts)) return;
  for (let index = 0; index < target.counts.length && index < source.counts.length; index++) {
    const value = source.counts[index];
    if (typeof value === 'number' && Number.isFinite(value)) target.counts[index] += value;
  }
}

function collectRows(rows, target) {
  if (!Array.isArray(rows)) return;
  for (const row of rows) {
    if (!isObject(row) || !isRequestId(row.id)) continue;
    // A later occurrence replaces an earlier one (prefer the latest state).
    target.set(row.id, cloneRow(row));
  }
}

function collectIds(values) {
  const ids = [];
  try {
    if (Array.isArray(values)) ids.push(...values);
    else if (values instanceof Map) ids.push(...values.keys());
    else if (values instanceof Set) ids.push(...values);
    else if (values && typeof values !== 'string' && typeof values[Symbol.iterator] === 'function') {
      for (const value of values) ids.push(value);
    } else if (isObject(values)) ids.push(...Object.keys(values));
  } catch {
    // A malformed iterable contributes nothing rather than breaking a view.
  }
  return ids;
}

// Fresh Recorder-shaped snapshot with zeroed metrics. Recorder.snapshot() reuses
// its module-level bounds arrays, so detach them to keep callers from mutating
// shared state.
function emptySnapshot() {
  const snapshot = new Recorder().snapshot();
  for (const key of ['ttfb', 'total', 'totalFailed']) {
    snapshot[key] = {bounds: [...snapshot[key].bounds], counts: [...snapshot[key].counts]};
  }
  return snapshot;
}

// Pure merge used by snapshotOwn and exported for tests. The result shares no
// mutable state with its inputs or with any live Recorder.
function mergeSnapshots(snapshots) {
  const list = Array.isArray(snapshots) ? snapshots.filter(isObject) : [];
  const merged = emptySnapshot();
  merged.version = 0;
  merged.uptimeMs = 0;
  merged.date = localDate();
  merged.generatedAt = new Date().toISOString();

  const seriesByMinute = new Map();
  const activeById = new Map();
  const recentById = new Map();
  let dateFound = false;

  for (const snapshot of list) {
    if (!dateFound && typeof snapshot.date === 'string' && snapshot.date.length > 0) {
      merged.date = snapshot.date;
      dateFound = true;
    }
    if (typeof snapshot.version === 'number' && Number.isFinite(snapshot.version)) merged.version += snapshot.version;
    if (typeof snapshot.uptimeMs === 'number' && Number.isFinite(snapshot.uptimeMs)) {
      merged.uptimeMs = Math.max(merged.uptimeMs, snapshot.uptimeMs);
    }
    if (isObject(snapshot.totals)) {
      for (const [key, value] of Object.entries(snapshot.totals)) addNumeric(merged.totals, key, value);
    }
    mergeRetry(merged.retry, snapshot.retry);
    mergeErrorCounts(merged.errorsByCode, snapshot.errorsByCode);
    mergeErrorCounts(merged.errorsByKind, snapshot.errorsByKind);
    mergeHistogram(merged.ttfb, snapshot.ttfb);
    mergeHistogram(merged.total, snapshot.total);
    mergeHistogram(merged.totalFailed, snapshot.totalFailed);

    if (Array.isArray(snapshot.series)) {
      for (const row of snapshot.series) {
        if (!isObject(row) || typeof row.minute !== 'number' || !Number.isFinite(row.minute)) continue;
        let target = seriesByMinute.get(row.minute);
        if (!target) {
          target = {minute: row.minute};
          for (const field of SERIES_FIELDS) defineOwn(target, field, 0);
          seriesByMinute.set(row.minute, target);
        }
        for (const [key, value] of Object.entries(row)) {
          if (key === 'minute') continue;
          if (typeof value === 'number' && Number.isFinite(value)) addNumeric(target, key, value);
          else if (!hasOwn(target, key)) defineOwn(target, key, cloneRow(value));
        }
      }
    }

    collectRows(snapshot.active, activeById);
    collectRows(snapshot.recent, recentById);
  }

  merged.series = [...seriesByMinute.values()]
    .sort((left, right) => left.minute - right.minute)
    .slice(-MAX_SERIES);
  merged.active = [...activeById.values()]
    .sort((left, right) => timeValue(left.startedAt) - timeValue(right.startedAt));
  merged.recent = [...recentById.values()]
    .sort((left, right) => {
      const delta = timeValue(left.startTs) - timeValue(right.startTs);
      return delta !== 0 ? delta : compareIds(left.id, right.id);
    })
    .slice(-MAX_RECENT);
  return merged;
}

class TenantRecorderRouter {
  constructor(options = {}) {
    const settings = options && typeof options === 'object' ? options : {};
    const {globalRecorder, maxTenantRecorders, maxRequestOwners, log, isKnownTenant} = settings;
    if (!globalRecorder || typeof globalRecorder.observe !== 'function') {
      throw new TypeError('TenantRecorderRouter requires a globalRecorder with observe(event, data).');
    }
    this.globalRecorder = globalRecorder;
    this.maxTenantRecorders = toBound(maxTenantRecorders, DEFAULT_MAX_TENANT_RECORDERS);
    this.maxRequestOwners = toBound(maxRequestOwners, DEFAULT_MAX_REQUEST_OWNERS);
    this.log = typeof log === 'function' ? log : () => {};
    // The remote filter supplies the directory predicate so unauthenticated
    // fake API keys cannot allocate or evict tenant recorders. Unit callers
    // default to accepting every non-anonymous tenant id.
    this.isKnownTenant = typeof isKnownTenant === 'function' ? isKnownTenant : () => true;
    // Insertion order is LRU order: every resolve/attributed event refreshes it.
    this.recorders = new Map();
    this.activeOwners = new Map();
    this.recentOwners = new Map();
    // IDs allowed into serialize(). Hydration adds to it; markKnownTenants()
    // replaces it with the latest directory snapshot.
    this.eligibleTenantIds = new Set();
    // tenantId -> owning Sub2API user id (canonical string), used to purge a
    // recorder when a custom/shared key changes owner.
    this.tenantOwners = new Map();
  }

  // Remember a request's owner in a bounded FIFO map. Re-resolving refreshes the
  // entry's position instead of duplicating it.
  _rememberOwner(map, requestId, tenantId) {
    map.delete(requestId);
    map.set(requestId, tenantId);
    while (map.size > this.maxRequestOwners) {
      map.delete(map.keys().next().value);
    }
  }

  _touchRecorder(tenantId, recorder) {
    if (this.recorders.get(tenantId) !== recorder) return;
    this.recorders.delete(tenantId);
    this.recorders.set(tenantId, recorder);
  }

  // Make room for a new tenant recorder. Only idle recorders (no in-flight
  // Recorder.active requests) are evicted, oldest first. If every recorder is
  // busy, overflow is allowed so the active requests keep their attribution.
  // Overflow recorders are kept once their request finishes; the next creation
  // that needs a slot evicts the earliest idle recorder (which may be one of
  // those completed overflow tenants). This preserves completed data for display.
  _makeRoomForTenant() {
    while (this.recorders.size >= this.maxTenantRecorders) {
      let victim = null;
      for (const [tenantId, recorder] of this.recorders) {
        if (isIdle(recorder)) {
          victim = tenantId;
          break;
        }
      }
      if (victim === null) return;
      this.recorders.delete(victim);
    }
  }

  // Called once per proxied request before any request event. Anonymous callers
  // are tracked for UI labels only; invalid tenant IDs are ignored entirely.
  resolve(attribution) {
    try {
      if (!isObject(attribution)) return null;
      const {requestId, tenantId} = attribution;
      if (!isRequestId(requestId) || !isOwnerTenantId(tenantId)) return null;
      this._rememberOwner(this.activeOwners, requestId, tenantId);
      this._rememberOwner(this.recentOwners, requestId, tenantId);
      if (tenantId === ANONYMOUS_TENANT) return tenantId;
      let known = false;
      try { known = this.isKnownTenant(tenantId) === true; } catch { known = false; }
      // Unknown keys are still visible in the global/admin-all recorder, but
      // they must not allocate per-tenant recorders or evict known users.
      if (!known) return tenantId;
      let recorder = this.recorders.get(tenantId);
      if (recorder) {
        this._touchRecorder(tenantId, recorder);
      } else {
        this._makeRoomForTenant();
        recorder = new Recorder();
        this.recorders.set(tenantId, recorder);
      }
      return tenantId;
    } catch (error) {
      let tenantId;
      try {
        tenantId = isObject(attribution) && typeof attribution.tenantId === 'string'
          ? attribution.tenantId : undefined;
      } catch {
        tenantId = undefined;
      }
      this._logError('tenant-resolve-error', {tenantId}, error);
      return null;
    }
  }

  // Fan an event out to the global Recorder and (for attributed, non-anonymous
  // active requests) to that request's tenant Recorder. Cost evidence arrives
  // after Sub2API has written its usage row, so that one event may also reach
  // the still-retained recent owner. The event object is forwarded untouched;
  // nothing is added to it. A tenant failure is contained and logged without
  // body data. Global errors are re-thrown after the tenant has still received
  // the event and attribution cleanup has happened.
  observe(event, data = {}) {
    let requestId = null;
    try {
      if (isObject(data) && isRequestId(data.requestId)) requestId = data.requestId;
    } catch {
      requestId = null;
    }
    let owner = requestId !== null ? this.activeOwners.get(requestId) : undefined;
    if (owner === undefined && requestId !== null && event === 'cost-observed') {
      owner = this.recentOwners.get(requestId);
    }
    try {
      this.globalRecorder.observe(event, data);
    } finally {
      try {
        if (owner !== undefined && owner !== null && owner !== ANONYMOUS_TENANT) {
          const recorder = this.recorders.get(owner);
          if (recorder) {
            this._touchRecorder(owner, recorder);
            try {
              recorder.observe(event, data);
            } catch (error) {
              this._logError('tenant-observe-error', {event, tenantId: owner}, error);
            }
          }
        }
      } finally {
        if (event === 'request-finished' && requestId !== null) {
          this.activeOwners.delete(requestId);
        }
      }
    }
  }

  // Recorder-compatible global snapshot.
  snapshot() {
    return this.globalRecorder.snapshot();
  }

  // Admin "all" view: the global snapshot. Rows are labelled separately with
  // requestTenant(row.id).
  snapshotAll() {
    return this.globalRecorder.snapshot();
  }

  // Strict own view: only the supplied, existing tenant recorders. Unknown /
  // anonymous / invalid IDs are ignored, never created, and never fall back to
  // global data.
  snapshotOwn(tenantIds) {
    const seen = new Set();
    const snapshots = [];
    for (const tenantId of collectIds(tenantIds)) {
      if (!isTenantId(tenantId) || seen.has(tenantId)) continue;
      seen.add(tenantId);
      const recorder = this.recorders.get(tenantId);
      if (!recorder) continue;
      try {
        snapshots.push(recorder.snapshot());
      } catch (error) {
        this._logError('tenant-snapshot-error', {tenantId}, error);
      }
    }
    return mergeSnapshots(snapshots);
  }

  // Active or recent owner (including 'anonymous'), or null when unknown.
  requestTenant(requestId) {
    if (!isRequestId(requestId)) return null;
    if (this.activeOwners.has(requestId)) return this.activeOwners.get(requestId);
    if (this.recentOwners.has(requestId)) return this.recentOwners.get(requestId);
    return null;
  }

  // Drop a tenant's history and request labels. Called when the directory
  // reports that the same raw key moved to a different Sub2API user, so the
  // new owner cannot inherit the previous owner's requests.
  _resetTenant(tenantId) {
    this.recorders.delete(tenantId);
    for (const [requestId, owner] of [...this.activeOwners]) {
      if (owner === tenantId) this.activeOwners.delete(requestId);
    }
    for (const [requestId, owner] of [...this.recentOwners]) {
      if (owner === tenantId) this.recentOwners.delete(requestId);
    }
    try { this.log('tenant-ownership-reset', {}); } catch {}
  }

  // Replace the persistence-eligible set after a successful directory refresh.
  // When an owner map is supplied, detect key ownership changes and purge the
  // old history before the new owner can view it.
  markKnownTenants(tenantIds, owners = null) {
    const next = new Set();
    for (const tenantId of collectIds(tenantIds)) {
      if (isTenantId(tenantId)) next.add(tenantId);
    }
    this.eligibleTenantIds = next;
    if (isObject(owners)) {
      for (const [tenantId, rawOwner] of Object.entries(owners)) {
        if (!isTenantId(tenantId)) continue;
        const owner = canonicalOwner(rawOwner);
        if (!owner) continue;
        const previous = this.tenantOwners.get(tenantId);
        if (previous !== undefined && previous !== owner) this._resetTenant(tenantId);
        this.tenantOwners.set(tenantId, owner);
      }
    }
    return this.eligibleTenantIds.size;
  }

  // Highest numeric request id visible in global or tenant recents. The remote
  // filter uses it to continue numbering after a restart instead of reusing
  // ids that already have caller labels in persisted rows.
  maxRequestId() {
    let max = 0;
    const scan = rows => {
      if (!Array.isArray(rows)) return;
      for (const row of rows) {
        if (!isObject(row)) continue;
        const value = typeof row.id === 'number' ? row.id
          : (typeof row.id === 'string' && /^\d+$/.test(row.id) ? Number(row.id) : NaN);
        if (Number.isSafeInteger(value) && value > max) max = value;
      }
    };
    scan(this.globalRecorder.recent);
    for (const recorder of this.recorders.values()) scan(recorder.recent);
    return max;
  }

  // Restore today's persisted per-tenant Recorders. Never throws; returns how
  // many entries were hydrated. Recent-owner labels are rebuilt so admin-all
  // labelling survives a restart.
  hydrate(saved) {
    let hydrated = 0;
    try {
      if (!isObject(saved)) return 0;
      if (saved.version !== SNAPSHOT_VERSION) return 0;
      if (!isObject(saved.tenants)) return 0;
      // Entries carry their own date and Recorder.hydrate checks it. Reject a
      // stale top-level file too, so a wrong-date payload never restores.
      if (typeof saved.date === 'string' && saved.date.length > 0 && saved.date !== localDate()) return 0;
      if (isObject(saved.owners)) {
        for (const [tenantId, rawOwner] of Object.entries(saved.owners)) {
          if (!isTenantId(tenantId)) continue;
          const owner = canonicalOwner(rawOwner);
          if (owner) this.tenantOwners.set(tenantId, owner);
        }
      }
      const owners = [];
      let order = 0;
      for (const [tenantId, entry] of Object.entries(saved.tenants)) {
        if (hydrated >= this.maxTenantRecorders) break;
        if (!isTenantId(tenantId) || !isObject(entry)) continue;
        try {
          let recorder = this.recorders.get(tenantId);
          if (!recorder) {
            if (this.recorders.size >= this.maxTenantRecorders) continue;
            const candidate = new Recorder();
            if (!candidate.hydrate(entry)) continue;
            recorder = candidate;
            this.recorders.set(tenantId, recorder);
          } else {
            if (!recorder.hydrate(entry)) continue;
            this._touchRecorder(tenantId, recorder);
          }
          hydrated++;
          this.eligibleTenantIds.add(tenantId);
          const recent = Array.isArray(recorder.recent) ? recorder.recent : [];
          for (const record of recent) {
            if (!isObject(record) || !isRequestId(record.id)) continue;
            owners.push({id: record.id, tenantId,
              startTs: timeValue(record.startTs), order: order++});
          }
        } catch {
          // Skip a malformed entry; keep hydrating the rest.
        }
      }
      owners.sort((left, right) => left.startTs - right.startTs || left.order - right.order);
      for (const owner of owners) this._rememberOwner(this.recentOwners, owner.id, owner.tenantId);
      return hydrated;
    } catch {
      return hydrated;
    }
  }

  // Persistable shape: {version, date, savedAt, tenants:{[opaqueId]: recorderJSON},
  // owners:{[opaqueId]: userId}}. Only eligible, non-empty recorders are included.
  // The owner map lets a later process purge history if a key changes owner.
  // The caller writes this to disk; the returned object is a detached copy.
  serialize() {
    const tenants = {};
    const owners = {};
    for (const [tenantId, recorder] of this.recorders) {
      if (!this.eligibleTenantIds.has(tenantId) || !isTenantId(tenantId)) continue;
      try {
        const json = recorder.toJSON();
        const activeEmpty = !recorder.active || recorder.active.size === 0;
        const recentEmpty = !Array.isArray(json.recent) || json.recent.length === 0;
        const requestsEmpty = !json.totals || json.totals.requests === 0;
        if (activeEmpty && recentEmpty && requestsEmpty) continue;
        defineOwn(tenants, tenantId, cloneRow(json));
        const owner = this.tenantOwners.get(tenantId);
        if (owner) defineOwn(owners, tenantId, owner);
      } catch (error) {
        this._logError('tenant-serialize-error', {tenantId}, error);
      }
    }
    return {version: SNAPSHOT_VERSION, date: localDate(), savedAt: new Date().toISOString(), tenants, owners};
  }

  tenantIds() {
    return [...this.recorders.keys()];
  }

  knownTenantIds() {
    return [...this.eligibleTenantIds];
  }

  tenantCount() {
    return this.recorders.size;
  }

  knownTenantCount() {
    return this.eligibleTenantIds.size;
  }

  // Logging is metadata-only: event names, opaque tenant IDs and the error
  // class. Never event data, bodies, request IDs or raw credentials.
  _logError(event, meta, error) {
    try {
      const errorName = error && typeof error.name === 'string' ? error.name : typeof error;
      this.log(event, {...meta, error: errorName});
    } catch {
      // Logging must never break forwarding or observation.
    }
  }
}

module.exports = {TenantRecorderRouter, mergeSnapshots, emptySnapshot};
