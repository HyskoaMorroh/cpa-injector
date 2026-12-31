'use strict';

// Server-side Sub2API user directory.
//
// The remote filter authenticates dashboard users and attributes traffic by
// API key. This module asks the Sub2API admin API for users and their keys,
// then keeps an in-memory mapping from the existing opaque tenant id
// (sha256("cpa-remote-tenant-v1\0" + raw key)) to a safe owner record.
//
// Privacy and atomicity rules:
//   * Raw API keys and the admin key are never logged, returned or persisted.
//     A raw key is hashed as soon as it is validated and then discarded.
//   * Every refresh builds a complete new mapping and swaps it only after the
//     full user + key walk succeeds. Any failure keeps the old mapping.
//   * Duplicate tenant ids across different users are ambiguous and fail
//     closed; they are hidden from both the owner's view and lookupTenant().
//   * describe() and log events contain only counts, timestamps, booleans and
//     fixed error codes. Email addresses, usernames, keys and numeric user ids
//     are never logged.

const {createHash} = require('node:crypto');

const TENANT_SALT = 'cpa-remote-tenant-v1';
const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_REFRESH_INTERVAL_MS = 60000;
const ADMIN_PAGE_SIZE = 1000;
// Both the user walk and every per-user key walk are bounded. Hitting the cap
// fails the refresh instead of publishing an incomplete directory.
const ADMIN_MAX_PAGES = 100;
// Per-user key walks run with bounded concurrency to avoid bursts.
const KEY_FETCH_CONCURRENCY = 5;
const MAX_TIMER_MS = 2147483647;

const SAFE_ERROR_CODES = new Set([
  'admin_key_missing',
  'upstream_invalid',
  'fetch_unavailable',
  'timeout',
  'network-error',
  'invalid-json',
  'invalid-envelope',
  'too-many-pages',
  'refresh-failed'
]);

function tenantIdForKey(rawKey) {
  if (typeof rawKey !== 'string') throw new TypeError('API key must be a string.');
  return createHash('sha256').update(TENANT_SALT).update('\0').update(rawKey).digest('hex');
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function codedError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

// Only fixed codes ever reach describe().error or the error log event.
function safeErrorCode(error) {
  const code = isObject(error) ? error.code : null;
  if (typeof code === 'string') {
    if (SAFE_ERROR_CODES.has(code)) return code;
    if (/^http-[1-5]\d{2}$/.test(code)) return code;
  }
  return 'refresh-failed';
}

function positiveInteger(value, fallback) {
  const number = Number(value);
  if (!Number.isFinite(number) || number <= 0) return fallback;
  return Math.min(MAX_TIMER_MS, Math.max(1, Math.floor(number)));
}

function optionalCount(value) {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value;
  if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
    const number = Number(value.trim());
    if (Number.isSafeInteger(number)) return number;
  }
  return null;
}

// The caller validates the configured upstream origin. This repeats the
// origin-only check so every endpoint is built from an origin that passed here
// even when the class is constructed directly. Invalid input fails closed
// instead of producing requests against an unexpected base URL.
function normalizeUpstreamOrigin(value) {
  let url;
  try { url = new URL(String(value ?? '').trim()); }
  catch { return null; }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  if (url.username || url.password) return null;
  if (url.search || url.hash || url.pathname !== '/') return null;
  return url.origin;
}

function canonicalUserId(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'string' && value.trim()) return value.trim();
  return null;
}

function normalizeUsername(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function normalizeEmail(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function normalizeKeyId(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim()) return value.trim();
  return null;
}

function validateUser(item) {
  if (!isObject(item)) return null;
  const rawId = item.id;
  let userId;
  let idKey;
  if (typeof rawId === 'number' && Number.isFinite(rawId)) {
    userId = rawId;
    idKey = String(rawId);
  } else if (typeof rawId === 'string' && rawId.trim()) {
    userId = rawId.trim();
    idKey = userId;
  } else {
    return null;
  }
  const email = typeof item.email === 'string' ? item.email.trim() : '';
  if (!idKey || !email) return null;
  if (typeof item.role !== 'string') return null;
  const username = typeof item.username === 'string' && item.username.trim()
    ? item.username.trim()
    : null;
    return {userId, idKey, email, username, role: item.role, isAdmin: item.role === 'admin',
      status: typeof item.status === 'string' ? item.status : null};
}

function keyBelongsToUser(item, userKey) {
  const owner = item.user_id;
  // The endpoint is already scoped to the user. When the payload carries an
  // owner id it must agree; mismatches are dropped rather than trusted.
  if (owner === undefined || owner === null || owner === '') return true;
  const ownerKey = canonicalUserId(owner);
  return ownerKey !== null && ownerKey === userKey;
}

// Sub2API hands out full `sk-...` API keys. Skip empty, short, whitespace or
// masked placeholders. Dots are treated as masking (for example `sk-ab...yz`
// or bullet runs); real Sub2API keys do not contain dots.
const MASKED_KEY_PATTERN = /[\s*.]|[\u2026\u2022\u00b7\u25cf\u25cb\u25e6\u25aa\u25ab]/;

function isUsableRawKey(value) {
  if (typeof value !== 'string') return false;
  if (value.length < 8) return false;
  if (/[\u0000-\u001f\u007f]/.test(value)) return false;
  if (MASKED_KEY_PATTERN.test(value)) return false;
  return true;
}

function assertEnvelope(payload) {
  if (!isObject(payload)) throw codedError('invalid-envelope');
  if (!(payload.code === 0 || payload.code === '0')) throw codedError('invalid-envelope');
  const data = payload.data;
  if (!isObject(data) || !Array.isArray(data.items)) throw codedError('invalid-envelope');
  return data;
}

// Walk a paginated admin listing. The callback consumes each raw page before
// the next request; key pages therefore never accumulate raw API keys.
async function walkPages(fetchPage, consume) {
  let page = 1;
  let reportedPages = null;
  let reportedTotal = null;
  let collected = 0;
  for (;;) {
    if (page > ADMIN_MAX_PAGES) throw codedError('too-many-pages');
    const data = await fetchPage(page);
    const batch = data.items;
    if (typeof consume === 'function') consume(batch);
    collected += batch.length;
    const pages = optionalCount(data.pages);
    if (pages !== null) reportedPages = pages;
    const total = optionalCount(data.total);
    if (total !== null) reportedTotal = total;
    if (reportedPages !== null && reportedPages > ADMIN_MAX_PAGES) throw codedError('too-many-pages');
    if (!batch.length) {
      // A listing that stops before its own declared page/total count is
      // truncated; refuse to publish an incomplete mapping.
      if (reportedPages !== null && page < reportedPages) throw codedError('invalid-envelope');
      if (reportedTotal !== null && collected < reportedTotal) throw codedError('invalid-envelope');
      break;
    }
    if (reportedPages !== null && page >= reportedPages) break;
    if (reportedTotal !== null && collected >= reportedTotal) break;
    // Without pagination metadata, only a full page implies another page.
    if (reportedPages === null && reportedTotal === null && batch.length < ADMIN_PAGE_SIZE) break;
    page += 1;
  }
  return collected;
}

// Wait for all started workers to settle before surfacing a failure so a
// failed refresh does not leave background requests running unattended.
async function mapLimit(items, limit, worker) {
  const results = new Array(items.length);
  let next = 0;
  let failure = null;
  const runners = Array.from({length: Math.min(limit, items.length)}, async () => {
    while (failure === null && next < items.length) {
      const index = next++;
      try {
        results[index] = await worker(items[index], index);
      } catch (error) {
        if (failure === null) failure = error;
      }
    }
  });
  await Promise.all(runners);
  if (failure !== null) throw failure;
  return results;
}

class Sub2apiDirectory {
  #origin;
  #adminKey;
  #configured;
  #fetchImpl;
  #timeoutMs;
  #refreshIntervalMs;
  #log;
  #mapping;
  #inflight;
  #timer;
  #updatedAt;
  #lastAttemptAt;
  #error;

  constructor({
    upstream = '',
    adminKey = '',
    fetchImpl = globalThis.fetch,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    refreshIntervalMs = DEFAULT_REFRESH_INTERVAL_MS,
    log = () => {}
  } = {}) {
    this.#origin = normalizeUpstreamOrigin(upstream);
    const rawAdminKey = typeof adminKey === 'string' ? adminKey.trim() : '';
    this.#adminKey = rawAdminKey && !/[\u0000-\u001f\u007f]/.test(rawAdminKey) ? rawAdminKey : '';
    this.#configured = Boolean(this.#origin && this.#adminKey);
    this.#fetchImpl = typeof fetchImpl === 'function' ? fetchImpl : globalThis.fetch;
    this.#timeoutMs = positiveInteger(timeoutMs, DEFAULT_TIMEOUT_MS);
    this.#refreshIntervalMs = positiveInteger(refreshIntervalMs, DEFAULT_REFRESH_INTERVAL_MS);
    this.#log = typeof log === 'function' ? log : () => {};
    this.#mapping = null;
    this.#inflight = null;
    this.#timer = null;
    this.#updatedAt = null;
    this.#lastAttemptAt = null;
    this.#error = this.#adminKey && !this.#origin ? 'upstream_invalid' : null;
  }

  // Starts periodic background refreshes and one initial refresh. Background
  // failures never escape as unhandled rejections; they are reflected in
  // describe() and reported through the safe error log event.
  start() {
    if (!this.#configured || this.#timer !== null) return;
    const tick = () => {
      try {
        const pending = this.refreshNow();
        if (pending && typeof pending.catch === 'function') pending.catch(() => {});
      } catch {}
    };
    const timer = setInterval(tick, this.#refreshIntervalMs);
    timer.unref?.();
    this.#timer = timer;
    tick();
  }

  stop() {
    if (this.#timer !== null) {
      clearInterval(this.#timer);
      this.#timer = null;
    }
  }

  // Fetches users and every user's keys. Concurrent callers share the same
  // in-flight promise. Resolves true only after a complete atomic swap;
  // every failure keeps the previous mapping and resolves false.
  refreshNow() {
    if (this.#inflight) return this.#inflight;
    if (!this.#adminKey) return this.#failImmediate('admin_key_missing');
    if (!this.#origin) return this.#failImmediate('upstream_invalid');
    const run = this.#runRefresh().catch(error => {
      // #runRefresh handles its own failures; this is a final guard so
      // refreshNow never rejects with an unexpected error.
      const code = safeErrorCode(error);
      this.#error = code;
      this.#emit('sub2api-directory-error', {code, hasPrevious: this.#mapping !== null});
      return false;
    });
    const tracked = run.finally(() => {
      if (this.#inflight === tracked) this.#inflight = null;
    });
    this.#inflight = tracked;
    return tracked;
  }

  // Resolves an email or username to the email Sub2API expects for password
  // login. Email identifiers always pass through unchanged (trimmed) so email
  // login keeps working when the Admin API is unavailable. Username lookups
  // are case-insensitive and never logged.
  async identify(identifier) {
    const value = typeof identifier === 'string' ? identifier.trim() : '';
    try {
      if (!value) return {ok: false, reason: 'invalid_identifier'};
      if (value.includes('@')) {
        return {ok: true, email: value, userId: this.#userIdForEmail(value)};
      }
      if (!this.#configured) return {ok: false, reason: 'directory_unavailable'};
      // If a refresh is already running, wait for it before deciding. This
      // covers the startup race and periodic refreshes without starting a
      // parallel walk. Only a ready directory with a missing username gets
      // one additional retry, so an identify call never triggers more than one
      // refresh of its own.
      if (this.#inflight) {
        try { await this.#inflight; } catch {}
      }
      let lookup = this.#lookupUsername(value);
      if (lookup.status === 'ok') {
        return {ok: true, email: lookup.user.email, userId: lookup.user.userId};
      }
      if (lookup.status === 'ambiguous') return {ok: false, reason: 'invalid_identifier'};
      if (lookup.status !== 'missing') return {ok: false, reason: 'directory_unavailable'};
      await this.refreshNow();
      lookup = this.#lookupUsername(value);
      if (lookup.status === 'ok') {
        return {ok: true, email: lookup.user.email, userId: lookup.user.userId};
      }
      if (this.#mapping === null) return {ok: false, reason: 'directory_unavailable'};
      return {ok: false, reason: 'invalid_identifier'};
    } catch {
      if (value.includes('@')) return {ok: true, email: value, userId: null};
      return {ok: false, reason: 'directory_unavailable'};
    }
  }

  // Returns a fresh safe owner record for a mapped tenant id. Ambiguous and
  // unknown tenant ids return null.
  lookupTenant(tenantId) {
    if (typeof tenantId !== 'string' || !tenantId) return null;
    const mapping = this.#mapping;
    if (!mapping || mapping.ambiguousTenants.has(tenantId)) return null;
    const owner = mapping.ownerByTenant.get(tenantId);
    if (!owner) return null;
    return {
      userId: owner.userId,
      email: owner.email,
      username: owner.username,
      role: owner.role,
      isAdmin: owner.isAdmin,
      keyId: owner.keyId,
      keyName: owner.keyName
    };
  }

  // All currently mapped, non-ambiguous tenant ids. Callers get a copy.
  tenantIds() {
    return this.#mapping ? Array.from(this.#mapping.ownerByTenant.keys()) : [];
  }

  tenantIdsForUser(userId) {
    const idKey = canonicalUserId(userId);
    const mapping = this.#mapping;
    if (!idKey || !mapping) return [];
    const tenants = mapping.userTenants.get(idKey);
    return tenants ? tenants.slice() : [];
  }

  hasUser(userId) {
    const idKey = canonicalUserId(userId);
    return Boolean(idKey && this.#mapping && this.#mapping.usersById.has(idKey));
  }

  // Current directory identity for session revalidation. Returns a copy so
  // callers cannot mutate the mapping. A missing user means deleted/unknown.
  lookupUser(userId) {
    const idKey = canonicalUserId(userId);
    const mapping = this.#mapping;
    if (!idKey || !mapping) return null;
    const user = mapping.usersById.get(idKey);
    if (!user) return null;
    return {userId: user.userId, email: user.email, username: user.username,
      role: user.role, isAdmin: user.isAdmin, status: user.status};
  }

  // Opaque tenant -> owning user id map for ownership-change detection. The
  // raw keys never leave the directory.
  tenantOwners() {
    const owners = {};
    const mapping = this.#mapping;
    if (!mapping) return owners;
    for (const [tenantId, owner] of mapping.ownerByTenant) {
      owners[tenantId] = owner.userId;
    }
    return owners;
  }

  get userCount() {
    return this.#mapping ? this.#mapping.userCount : 0;
  }

  describe() {
    const mapping = this.#mapping;
    return {
      configured: this.#configured,
      status: this.#status(),
      ready: Boolean(this.#configured && mapping),
      updatedAt: this.#updatedAt,
      lastAttemptAt: this.#lastAttemptAt,
      userCount: mapping ? mapping.userCount : 0,
      keyCount: mapping ? mapping.keyCount : 0,
      mappedTenantCount: mapping ? mapping.mappedTenantCount : 0,
      ambiguousTenantCount: mapping ? mapping.ambiguousTenantCount : 0,
      error: this.#error,
      refreshIntervalMs: this.#refreshIntervalMs
    };
  }

  #status() {
    if (!this.#configured) return 'unconfigured';
    if (this.#mapping && !this.#error) return 'ready';
    if (this.#mapping || this.#error) return 'degraded';
    return 'syncing';
  }

  #emit(event, data) {
    try { this.#log(event, data); } catch {}
  }

  #failImmediate(code) {
    this.#lastAttemptAt = new Date().toISOString();
    this.#error = code;
    this.#emit('sub2api-directory-error', {code, hasPrevious: this.#mapping !== null});
    return Promise.resolve(false);
  }

  #lookupUsername(value) {
    const mapping = this.#mapping;
    if (!mapping) return {status: 'no-directory'};
    const key = normalizeUsername(value);
    if (!key) return {status: 'missing'};
    if (mapping.ambiguousUsernames.has(key)) return {status: 'ambiguous'};
    const idKey = mapping.usernameOwners.get(key);
    if (idKey === undefined) return {status: 'missing'};
    const user = mapping.usersById.get(idKey);
    return user ? {status: 'ok', user} : {status: 'missing'};
  }

  #userIdForEmail(email) {
    const mapping = this.#mapping;
    if (!mapping) return null;
    const key = normalizeEmail(email);
    if (!key || mapping.ambiguousEmails.has(key)) return null;
    const user = mapping.usersById.get(mapping.emailOwners.get(key));
    return user ? user.userId : null;
  }

  async #runRefresh() {
    const startedAt = Date.now();
    this.#lastAttemptAt = new Date(startedAt).toISOString();
    const hadPrevious = this.#mapping !== null;
    try {
      const mapping = await this.#buildMapping();
      this.#mapping = mapping;
      this.#updatedAt = new Date().toISOString();
      this.#error = null;
      this.#emit('sub2api-directory-refreshed', {
        userCount: mapping.userCount,
        keyCount: mapping.keyCount,
        mappedTenantCount: mapping.mappedTenantCount,
        ambiguousTenantCount: mapping.ambiguousTenantCount,
        skippedUserCount: mapping.skippedUserCount,
        skippedKeyCount: mapping.skippedKeyCount,
        durationMs: Math.max(0, Date.now() - startedAt)
      });
      return true;
    } catch (error) {
      const code = safeErrorCode(error);
      this.#error = code;
      this.#emit('sub2api-directory-error', {code, hasPrevious: hadPrevious});
      return false;
    }
  }

  async #buildMapping() {
    if (typeof this.#fetchImpl !== 'function') throw codedError('fetch_unavailable');

    const users = [];
    const seenUserIds = new Set();
    let skippedUserCount = 0;
    await walkPages(
      page => {
        const query = new URLSearchParams({
          page: String(page),
          page_size: String(ADMIN_PAGE_SIZE),
          include_subscriptions: 'false'
        });
        return this.#requestEnvelope('/api/v1/admin/users', query);
      },
      batch => {
        for (const item of batch) {
          const user = validateUser(item);
          if (!user || seenUserIds.has(user.idKey)) {
            skippedUserCount += 1;
            continue;
          }
          seenUserIds.add(user.idKey);
          users.push(user);
        }
      }
    );

    const keyResults = await mapLimit(users, KEY_FETCH_CONCURRENCY, async user => {
      const keys = [];
      let skipped = 0;
      await walkPages(
        page => {
          const query = new URLSearchParams({
            page: String(page),
            page_size: String(ADMIN_PAGE_SIZE)
          });
          const pathname = '/api/v1/admin/users/' + encodeURIComponent(user.idKey) + '/api-keys';
          return this.#requestEnvelope(pathname, query);
        },
        batch => {
          for (const item of batch) {
            if (!isObject(item) || !keyBelongsToUser(item, user.idKey) || !isUsableRawKey(item.key)) {
              skipped += 1;
              continue;
            }
            // Hash immediately; only the opaque tenant id survives this loop.
            keys.push({
              tenantId: tenantIdForKey(item.key),
              keyId: normalizeKeyId(item.id),
              keyName: typeof item.name === 'string' && item.name.trim() ? item.name.trim() : null
            });
          }
        }
      );
      return {user, keys, skipped};
    });

    const usersById = new Map();
    const usernameOwners = new Map();
    const ambiguousUsernames = new Set();
    const emailOwners = new Map();
    const ambiguousEmails = new Set();
    for (const user of users) {
      usersById.set(user.idKey, user);
      const usernameKey = normalizeUsername(user.username);
      if (usernameKey && !ambiguousUsernames.has(usernameKey)) {
        const existing = usernameOwners.get(usernameKey);
        if (existing === undefined) usernameOwners.set(usernameKey, user.idKey);
        else if (existing !== user.idKey) {
          usernameOwners.delete(usernameKey);
          ambiguousUsernames.add(usernameKey);
        }
      }
      const emailKey = normalizeEmail(user.email);
      if (emailKey && !ambiguousEmails.has(emailKey)) {
        const existing = emailOwners.get(emailKey);
        if (existing === undefined) emailOwners.set(emailKey, user.idKey);
        else if (existing !== user.idKey) {
          emailOwners.delete(emailKey);
          ambiguousEmails.add(emailKey);
        }
      }
    }

    const ownerByTenant = new Map();
    const tenantOwnerKeys = new Map();
    const ambiguousTenants = new Set();
    const userTenantSets = new Map(users.map(user => [user.idKey, new Set()]));
    let skippedKeyCount = 0;
    for (const result of keyResults) {
      skippedKeyCount += result.skipped;
      const user = result.user;
      const ownedTenants = userTenantSets.get(user.idKey);
      for (const entry of result.keys) {
        const tenantId = entry.tenantId;
        if (ambiguousTenants.has(tenantId)) continue;
        const existingOwnerKey = tenantOwnerKeys.get(tenantId);
        if (existingOwnerKey === undefined) {
          ownerByTenant.set(tenantId, Object.freeze({
            userId: user.userId,
            email: user.email,
            username: user.username,
            role: user.role,
            isAdmin: user.isAdmin,
            keyId: entry.keyId,
            keyName: entry.keyName
          }));
          tenantOwnerKeys.set(tenantId, user.idKey);
          ownedTenants.add(tenantId);
        } else if (existingOwnerKey !== user.idKey) {
          // The same raw key appears under two different users: fail closed.
          // Remove it from the owner map and from every own-view tenant list.
          ownerByTenant.delete(tenantId);
          tenantOwnerKeys.delete(tenantId);
          ambiguousTenants.add(tenantId);
        }
        // Duplicate keys within one user are harmless; keep the first key's
        // metadata and a single tenant entry.
      }
    }

    const userTenants = new Map();
    for (const [idKey, tenants] of userTenantSets) {
      userTenants.set(idKey, Object.freeze(
        Array.from(tenants).filter(tenantId => !ambiguousTenants.has(tenantId))
      ));
    }

    return Object.freeze({
      usersById,
      usernameOwners,
      ambiguousUsernames,
      emailOwners,
      ambiguousEmails,
      ownerByTenant,
      ambiguousTenants,
      userTenants,
      userCount: users.length,
      keyCount: ownerByTenant.size + ambiguousTenants.size,
      mappedTenantCount: ownerByTenant.size,
      ambiguousTenantCount: ambiguousTenants.size,
      skippedUserCount,
      skippedKeyCount
    });
  }

  async #requestEnvelope(pathname, query) {
    const url = this.#origin + pathname + '?' + query.toString();
    const controller = new AbortController();
    let timer = null;
    const request = (async () => {
      let response;
      try {
        response = await this.#fetchImpl(url, {
          method: 'GET',
          headers: {'x-api-key': this.#adminKey, accept: 'application/json'},
          redirect: 'error',
          signal: controller.signal
        });
      } catch (error) {
        const name = String(error?.name || '').toLowerCase();
        throw codedError(name === 'timeouterror' || name === 'aborterror' ? 'timeout' : 'network-error');
      }
      if (!isObject(response)) throw codedError('network-error');
      const status = Number(response.status);
      const ok = response.ok === true || (Number.isInteger(status) && status >= 200 && status < 300);
      if (!ok) {
        try { await response.body?.cancel?.(); } catch {}
        const safeStatus = Number.isInteger(status) && status >= 100 && status <= 599 ? status : null;
        throw codedError(safeStatus === null ? 'network-error' : 'http-' + safeStatus);
      }
      let payload;
      try {
        if (typeof response.json === 'function') payload = await response.json();
        else if (typeof response.text === 'function') payload = JSON.parse(await response.text());
        else throw new Error('response body unavailable');
      } catch {
        throw codedError('invalid-json');
      }
      return assertEnvelope(payload);
    })();
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => {
        try { controller.abort(); } catch {}
        reject(codedError('timeout'));
      }, this.#timeoutMs);
      timer.unref?.();
    });
    // The request may settle after a timeout wins; observe it so a late
    // rejection can never become an unhandled rejection.
    request.catch(() => {});
    try {
      return await Promise.race([request, timeout]);
    } finally {
      clearTimeout(timer);
    }
  }
}

module.exports = {Sub2apiDirectory, tenantIdForKey, TENANT_SALT};
