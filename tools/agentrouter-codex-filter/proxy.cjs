'use strict';

const http = require('node:http');
const https = require('node:https');
const zlib = require('node:zlib');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {timingSafeEqual, createHash, randomBytes} = require('node:crypto');
const {StringDecoder} = require('node:string_decoder');
const {DEFAULTS: DEFAULT_CONTEXT_GUARD, COMPACTION_FAILURE_PAUSE_MS, SESSION_HEADER_NAMES, getThreadId, hasSessionHeader,
  hasCompactionState, historyReplies,
  evaluateContextGuard, responseTerminal, patchCompletedUsage, rewriteSseBody, createSseUsageTransform, errorDiagnostic, requestBodyCapacityError, ingressMessageRemainder, terminalRejectionEvidence, observedLimitPolicy,
  mergeObservedLimitRule, contextWindowKey, isCompactionRejection,
  extractAccountFingerprint,
  isNativeCompactionRequest, contextGuardBufferDecision, contextGuardScopeMatches} = require('./context-guard.cjs');
const DASHBOARD_HTML = require('./dashboard.cjs');
const {build: upstreamBuild, CompactMonitor} = require('./online-policy.cjs');
const {applyCompression, createCompressionYieldGuard, compressionWasEvaluated} = require('./compression.cjs');
const SERVICE = 'ccswitch-codex-reasoning-filter-v1';
const FILTER_VERSION = 68;
const imageRecovery = require('./image-recovery.cjs');
const ADMIN = '/__codex_filter__';
const SESSION_LOG_SALT = randomBytes(32);
// 默认不设逻辑上限；实际仍受 Node Buffer 和本机内存约束。
// 需要明确上限时设置 CPA_FILTER_MAX_BODY_BYTES / FILTER_MAX_BODY_BYTES（字节）。
const DEFAULT_FILTER_BODY_BYTES = Number.MAX_SAFE_INTEGER;
const LIMIT = (() => {
  const raw = process.env.CPA_FILTER_MAX_BODY_BYTES || process.env.FILTER_MAX_BODY_BYTES || '';
  const n = Number(raw);
  if (raw !== '' && Number.isFinite(n) && n >= 0) {
    return n === 0 ? Number.MAX_SAFE_INTEGER : Math.floor(n);
  }
  return DEFAULT_FILTER_BODY_BYTES;
})();
const ERROR_LIMIT = 64 * 1024;
const {foldRejectedItems,planLocalWindow,localCompactionSummary} = require('./turn-window.cjs');
// 超过此大小的 Responses 请求改为落盘后流式转发，避免把大图/长上下文整个读进内存。
const SPOOL_THRESHOLD = (() => {
  const n = Number(process.env.CPA_FILTER_SPOOL_THRESHOLD_BYTES || 16 * 1024 * 1024);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 16 * 1024 * 1024;
})();
// Buffered Responses are retained until response.completed so a failed attempt
// can be discarded safely. Spill after this threshold to a private temp file so
// a long reasoning stream does not keep its entire body in the Node heap. The
// response is still delivered in full and the file is removed on every exit.
const RESPONSE_SPOOL_THRESHOLD = (() => {
  const n = Number(process.env.CPA_FILTER_RESPONSE_SPOOL_THRESHOLD_BYTES || 8 * 1024 * 1024);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 8 * 1024 * 1024;
})();
const HTTP_AGENT = new http.Agent({keepAlive: true, maxSockets: 64, maxFreeSockets: 16});
const HTTPS_AGENT = new https.Agent({keepAlive: true, maxSockets: 64, maxFreeSockets: 16});
const {RESOURCE: RESOURCE_RETRY_DELAYS, RATE: RATE_RETRY_DELAYS,
  TRANSPORT: TRANSPORT_RETRY_DELAYS, AVAILABILITY: AVAILABILITY_RETRY_DELAYS} = upstreamBuild.delays || {};
// Keep the running generation immutable. Status and stop remain usable on
// old manifests, but starting a new listener requires a complete verified policy.
const transportPolicy = upstreamBuild.retryPolicy || {};
const MAX_RETRIES = transportPolicy.maxRetries;
const MAX_AUTH_FALLBACKS = 3;
// Unlimited by default: Codex keeps retry/backoff turns open, so a low hard
// cap turns ordinary multi-session use into an immediate 429 storm. Operators
// can still opt into a limit with CODEX_FILTER_MAX_ACTIVE.
const DEFAULT_MAX_ACTIVE_RESPONSES = 0;
const RETRY_LIMITS = transportPolicy.limits;
const LEARNED_WINDOW_LIMIT = (() => {
  const raw = Number(process.env.CPA_FILTER_MAX_LEARNED_WINDOWS || '');
  return Number.isSafeInteger(raw) && raw > 0 ? raw : 4096;
})();
function requireOnlinePolicy(candidate = upstreamBuild) {
  if (candidate.modulesReady!==true || !RETRY_LIMITS || !candidate.retryPolicy?.limits || !candidate.delays || !candidate.replay || !candidate.rapidRefill ||
      !Number.isSafeInteger(candidate.streamWaitBudgetMs)) {
    throw new Error('Missing compatible online policy. Run npm run build or toolbox 22 before starting the filter.');
  }
}
// These input forms carry their own contents; the server-issued item id is optional.
// Other tool/resource types may require their IDs, so don't recursively strip IDs.
const PORTABLE_ITEMS = new Set(['message', 'function_call', 'function_call_output',
  'custom_tool_call', 'custom_tool_call_output']);

class FilterError extends Error {
  constructor(code, message, status = 400) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

// Strip encrypted content nested inside message/content parts while preserving
// the surrounding text.  Top-level encrypted items are handled separately and
// remain non-portable because dropping the whole item would lose its meaning.
function scrubEncryptedFields(node, depth = 0) {
  if (depth > 16 || node == null || typeof node !== 'object') {
    return {value: node, removed: 0};
  }
  if (Array.isArray(node)) {
    let changed = false, removed = 0;
    const out = [];
    for (const entry of node) {
      const result = scrubEncryptedFields(entry, depth + 1);
      removed += result.removed;
      if (result.value === undefined) {
        changed = true;
        if (!result.removed) removed++;
      } else {
        if (result.removed) changed = true;
        out.push(result.value);
      }
    }
    return {value: changed ? out : node, removed};
  }
  const encryptedOnly = node.type === 'encrypted_content' || node.type === 'reasoning.encrypted_content';
  let changed = false, removed = 0;
  const out = {};
  for (const [key, value] of Object.entries(node)) {
    if (key === 'encrypted_content') {
      changed = true; removed++;
      continue;
    }
    const result = scrubEncryptedFields(value, depth + 1);
    removed += result.removed;
    if (result.value === undefined) {
      changed = true;
      if (!result.removed) removed++;
    } else {
      if (result.removed) changed = true;
      out[key] = result.value;
    }
  }
  if (encryptedOnly) return {value: undefined, removed: Math.max(1, removed)};
  return {value: changed ? out : node, removed};
}

// Server-side state and opaque references cannot be reconstructed from visible
// text. Preserve these requests byte-for-byte instead of stripping history or
// telling the client to start another session. Encrypted reasoning is the
// normal lazy Codex history shape and stays on the existing filter path.
function statePreserveReason(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  if (body.previous_response_id) return 'previous_response_id';
  if (body.conversation) return 'conversation';
  if (Array.isArray(body.context_management)
      && body.context_management.some(item => item?.type === 'compaction')) return 'context_management';
  if (Array.isArray(body.input)) {
    for (const item of body.input) {
      if (!item || typeof item !== 'object') continue;
      if (item.type === 'compaction') return 'compaction';
      if (item.type === 'item_reference') return 'item_reference';
      if (item.type !== 'reasoning' && item.encrypted_content !== undefined) return 'encrypted_context';
    }
  }
  if (body.background === true) return 'background';
  if (body.store === true) return 'store';
  return null;
}

// mode 'strip' (v10): history reasoning and portable item ids are always removed.
// mode 'lazy' (v11 default): history is forwarded intact for reasoning continuity
// when accepted by the upstream. Only a reported cross-resource error causes
// that request to degrade to the stripped form and retry.
function filterResponsesRequest(body, mode = 'strip', options = {}) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new FilterError('invalid_request_json', 'Responses request must be a JSON object.');
  }
  const preserveReason = statePreserveReason(body);
  const allowStoreDegradation = options?.allowStoreDegradation === true;
  if (preserveReason && !(allowStoreDegradation && preserveReason === 'store')) {
    return {body, removed: 0, removedItemIds: 0, removedEncrypted: 0, kept: 0, changed: false,
      preserved: true, preserveReason};
  }
  if (body.include !== undefined && !Array.isArray(body.include)) {
    throw new FilterError('invalid_include', 'include must be an array.');
  }
  if (body.input !== undefined && typeof body.input !== 'string' && !Array.isArray(body.input)) {
    throw new FilterError('invalid_input', 'input must be a string or an array.');
  }
  const clean = {...body, store: false};
  const lazy = mode === 'lazy';
  let removed = 0, removedItemIds = 0, removedEncrypted = 0, kept = 0, changed = body.store !== false;
  if (body.include && !lazy) {
    const filtered = body.include.filter(value => value !== 'reasoning.encrypted_content');
    if (filtered.length !== body.include.length) changed = true;
    clean.include = filtered;
  }
  if (Array.isArray(body.input)) {
    if (lazy) {
      clean.input = body.input.map(item => {
        if (item?.type === 'compaction' || item?.type === 'item_reference') return item;
        if (item?.type === 'reasoning') { kept++; return item; }
        if (item?.encrypted_content) return item;
        return item;
      });
    } else {
      clean.input = body.input.filter(item => {
        if (item?.type === 'reasoning') { removed++; return false; }
        return true;
      });
      clean.input = clean.input.map(item => {
        if (item?.type === 'compaction' || item?.type === 'item_reference') return item;
        // Codex can attach encrypted content to a nested content part (for
        // example an agent_message with input_text + encrypted_content). The
        // top-level check above cannot see that shape. Drop only encrypted
        // parts/fields while preserving adjacent text and tool records.
        const scrubbed = scrubEncryptedFields(item);
        if (scrubbed.removed) {
          removedEncrypted += scrubbed.removed;
          changed = true;
          item = scrubbed.value;
        }
        if (item === undefined) return null;
        const isMessage = item && item.type === undefined && typeof item.role === 'string' && item.content !== undefined;
        if (item && (PORTABLE_ITEMS.has(item.type) || isMessage) && Object.hasOwn(item, 'id')) {
          const portable = {...item};
          delete portable.id;
          removedItemIds++;
          return portable;
        }
        return item;
      }).filter(Boolean);
      if (removed || removedItemIds) changed = true;
    }
  }
  // call_id pairs calls/results and is not the server-side item id.
  // Preserve it, this turn's effort, all message contents, and nested resource IDs.
  return {body: clean, removed, removedItemIds, removedEncrypted, kept, changed};
}

function localOrigin(value) {
  const url = new URL(value);
  if (url.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)
      || url.username || url.password || url.search || url.hash || url.pathname !== '/') {
    throw new Error('Upstream must be a loopback HTTP origin, such as http://127.0.0.1:15721');
  }
  return url.origin;
}

function healthStateSnapshot(state) {
  const snapshot = state && typeof state === 'object' && !Array.isArray(state) ? {...state} : {};
  const guard = snapshot.contextGuard;
  if (!guard || typeof guard !== 'object' || Array.isArray(guard)) {
    return snapshot;
  }
  const redactPolicyMap = policies => {
    if (!policies || typeof policies !== 'object' || Array.isArray(policies)) return policies;
    const result = {};
    for (const [name, rawRule] of Object.entries(policies)) {
      if (!rawRule || typeof rawRule !== 'object' || Array.isArray(rawRule)
          || !Object.prototype.hasOwnProperty.call(rawRule, 'source') || rawRule.source == null || rawRule.source === '') {
        result[name] = rawRule;
        continue;
      }
      const source = typeof rawRule.source === 'string' ? rawRule.source.trim().toLowerCase() : '';
      const label = source === 'upstream-error-body' ? 'observed-upstream-error'
        : source.includes('screenshot') ? 'seeded-error-evidence'
          : source.startsWith('config') || source.startsWith('explicit') ? 'configured-policy'
            : 'recorded-evidence';
      result[name] = {...rawRule, source: label};
    }
    return result;
  };
  const {windowPolicies, ...publicGuard} = guard;
  const windowLimits = Object.values(windowPolicies || {}).filter(rule=>typeof rule?.model === 'string')
    .map(rule=>({model:rule.model, ...Object.fromEntries(['hardTurnLimit','hardInputItemLimit','hardContextTokens','turnLimit','inputItemLimit']
      .filter(key=>Number.isSafeInteger(rule[key]) && rule[key] > 0).map(key=>[key,rule[key]]))}));
  snapshot.contextGuard = {...publicGuard, ccrBinding:require('./compression.cjs').ccrBinding(upstreamBuild.snapshotSelection),
    compressionCatalog:require('./compression.cjs').compressionCatalog(guard.compression,upstreamBuild.snapshotSelection),
    windowLimitCount:windowLimits.length, windowLimits:windowLimits.slice(-32),
    modelPolicies: redactPolicyMap(guard.modelPolicies),
    accountPolicies: guard.accountPolicies && typeof guard.accountPolicies === 'object'
      && !Array.isArray(guard.accountPolicies)
      ? Object.fromEntries(Object.entries(guard.accountPolicies).map(([account, policies]) =>
          [account, redactPolicyMap(policies)]))
      : guard.accountPolicies};
  return snapshot;
}

function upstreamOrigin(value, allowPublic = false) {
  const url = new URL(value);
  const loopback = url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
  const publicHttps = allowPublic && url.protocol === 'https:';
  if ((!loopback && !publicHttps) || url.username || url.password || url.search || url.hash
      || url.pathname !== '/') {
    throw new Error('Upstream must be loopback HTTP, or public HTTPS with --allow-public-upstream');
  }
  return url.origin;
}

// A same numeric port is only a loop when the upstream points back at this
// host. Remote/Docker deployments use distinct hostnames (for example
// http://sub2api:8080 while this process listens on :8080), which is not a
// loop and must not be rejected.
function isProxyLoopTarget(upstream, localPort) {
  if (!upstream || typeof upstream !== 'object') return false;
  const host = String(upstream.hostname || '').replace(/^\[|\]$/g, '').toLowerCase();
  if (!['127.0.0.1', 'localhost', '::1', '0.0.0.0', '::'].includes(host)) return false;
  const defaultPort = upstream.protocol === 'https:' ? 443 : 80;
  return Number(upstream.port || defaultPort) === Number(localPort);
}

function cleanHeaders(headers) {
  const clean = {...headers};
  const named = String(clean.connection || '').split(',').map(value => value.trim().toLowerCase());
  for (const key of [...named, 'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
    'te', 'trailer', 'transfer-encoding', 'upgrade']) delete clean[key];
  return clean;
}

async function spoolBodyToFile(req) {
  const file = path.join(os.tmpdir(), `codex-filter-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  const out = fs.createWriteStream(file, {flags: 'wx', mode: 0o600});
  let size = 0;
  try {
    for await (const chunk of req.iterator({destroyOnReturn: false})) {
      size += chunk.length;
      if (!out.write(chunk)) await new Promise(resolve => out.once('drain', resolve));
    }
    await new Promise((resolve, reject) => {
      out.end(resolve);
      out.once('error', reject);
    });
    return {file, size};
  } catch (error) {
    out.destroy();
    try { fs.unlinkSync(file); } catch {}
    throw error;
  }
}

async function readBodyOrSpool(req, limit, spoolThreshold = SPOOL_THRESHOLD) {
  const chunks = [];
  let size = 0, out = null, file = null;
  const startSpool = () => {
    file = path.join(os.tmpdir(), `codex-filter-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
    out = fs.createWriteStream(file, {flags: 'wx', mode: 0o600});
    for (const chunk of chunks) out.write(chunk);
    chunks.length = 0;
  };
  const cleanup = () => {
    if (out) out.destroy();
    if (file) { try { fs.unlinkSync(file); } catch {} }
  };
  try {
    for await (const chunk of req.iterator({destroyOnReturn: false})) {
      size += chunk.length;
      if (size > limit) throw new FilterError('request_too_large', 'Request exceeds filter size limit.', 413);
      if (!out && size > spoolThreshold) startSpool();
      if (out) {
        if (!out.write(chunk)) await new Promise(resolve => out.once('drain', resolve));
      } else {
        chunks.push(chunk);
      }
    }
    if (out) {
      await new Promise((resolve, reject) => {
        out.end(resolve);
        out.once('error', reject);
      });
      return {file, size};
    }
    return {buffer: Buffer.concat(chunks), size};
  } catch (error) {
    cleanup();
    throw error;
  }
}

async function readBody(req, limit) {
  const chunks = [];
  let size = 0;
  // Keep the socket open so oversized requests can receive JSON 413.
  for await (const chunk of req.iterator({destroyOnReturn: false})) {
    size += chunk.length;
    if (size > limit) {
      req.resume();
      throw new FilterError('request_too_large', 'Request exceeds filter size limit.', 413);
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function decodeBody(buffer, encoding, limit) {
  const options = {maxOutputLength: limit};
  try {
    switch (String(encoding || 'identity').toLowerCase()) {
      case 'identity': return buffer;
      case 'gzip': return zlib.gunzipSync(buffer, options);
      case 'deflate': return zlib.inflateSync(buffer, options);
      case 'br': return zlib.brotliDecompressSync(buffer, options);
      case 'zstd': return zlib.zstdDecompressSync(buffer, options);
      default: throw new FilterError('unsupported_content_encoding', 'Unsupported request Content-Encoding.', 415);
    }
  } catch (error) {
    if (error instanceof FilterError) throw error;
    if (error.code === 'ERR_BUFFER_TOO_LARGE') throw new FilterError('request_too_large', 'Decoded request exceeds filter size limit.', 413);
    throw new FilterError('invalid_compressed_request', 'Cannot decode compressed request.');
  }
}

function sendError(res, error) {
  if (res.destroyed) return;
  if (res.headersSent) { res.destroy(); return; }
  res.writeHead(error.status || 502, {'content-type': 'application/json; charset=utf-8'});
  res.end(JSON.stringify({error: {type: 'invalid_request_error', code: error.code || 'local_filter_error', message: error.message}}));
}

function writeAllSync(fd, buffer) {
  let offset = 0;
  while (offset < buffer.length) {
    const written = fs.writeSync(fd, buffer, offset, buffer.length - offset);
    if (!written) throw new Error('response_spool_write_failed');
    offset += written;
  }
}

// Keeps only a small prefix in memory and spills the rest to a 0600 temp file.
// This is deliberately synchronous because it runs on the already paused
// upstream response path and avoids racing a retry/discard cleanup.
function createResponseAccumulator(threshold = RESPONSE_SPOOL_THRESHOLD) {
  const chunks = [];
  let size = 0, file = null, fd = null, closed = false;
  const startSpill = () => {
    if (fd !== null) return;
    file = path.join(os.tmpdir(), `codex-filter-response-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.sse`);
    fd = fs.openSync(file, 'wx', 0o600);
    for (const chunk of chunks) writeAllSync(fd, chunk);
    chunks.length = 0;
  };
  return {
    append(chunk) {
      if (closed) throw new Error('response_spool_closed');
      if (!Buffer.isBuffer(chunk)) chunk = Buffer.from(chunk);
      size += chunk.length;
      if (fd === null && size > threshold) startSpill();
      if (fd !== null) writeAllSync(fd, chunk);
      else chunks.push(chunk);
    },
    get size() { return size; },
    get spilled() { return fd !== null || file !== null; },
    toBuffer() {
      if (closed) return Buffer.alloc(0);
      if (fd !== null) {
        fs.closeSync(fd);
        fd = null;
        const output = fs.readFileSync(file);
        closed = true;
        return output;
      }
      closed = true;
      return Buffer.concat(chunks);
    },
    cleanup() {
      if (fd !== null) { try { fs.closeSync(fd); } catch {} fd = null; }
      closed = true;
      if (file) { try { fs.unlinkSync(file); } catch {} file = null; }
      chunks.length = 0;
    }
  };
}

function isAlbBadRequestPage(text) {
  return typeof text === 'string' && /<html\b[^>]*>/i.test(text) && /<\/html>/i.test(text)
    && /<title>\s*400\s+Bad\s+Request\s*<\/title>/i.test(text)
    && /<h1>\s*400\s+Bad\s+Request\s*<\/h1>/i.test(text)
    && /<center>\s*alb\s*<\/center>/i.test(text);
}

function authUnavailable(value) {
  const detail = value?.error || value?.response?.error || value;
  const message = typeof detail === 'string' ? detail : detail?.message;
  return [detail?.code,detail?.type].includes('auth_unavailable') ||
    (typeof message === 'string' && /\bauth_unavailable\b|\bno auth available\b/i.test(message));
}

function nonRetryableBusiness(value) {
  const error = value?.error || value?.response?.error || value;
  if (!error) return false;
  const message = typeof error === 'string' ? error : (typeof error.message === 'string' ? error.message : '');
  const codes = typeof error === 'object'
    ? [error.code, error.type].map(value => String(value || '').toLowerCase())
    : [''];
  // Only discount the recognized ingress memory phrase. The rest of the
  // envelope, including any second financial limit, remains authoritative.
  const capacityMessage = ingressMessageRemainder(message) !== message.trim() && !!requestBodyCapacityError({message});
  if (terminalRejectionEvidence(value, capacityMessage)) return true;
  const combined = (requestBodyCapacityError(value) ? ingressMessageRemainder(message) : message) + ' ' + codes.join(' ');
  // A runtime/version/agent binding failure is a configuration fact, not a
  // transient relay failure. Retrying it only holds Codex in Thinking for
  // minutes and amplifies load on a known-unready gateway.
  if (/official_(?:cpa|runtime)_[a-z0-9_]+/i.test(combined)) return true;
  // Quota/billing errors can share HTTP 429 with temporary token throttling.
  if (/quota|budget|billing|balance|credit|spend.limit|\busage[ _-]limit(?:[ _-](?:has[ _-]been[ _-])?(?:reached|exceeded))?\b|subscription_sharing_usage_limit_exceeded|model_cooldown|额度(?:已用完|不足|耗尽)|配额(?:不足|用尽)/i.test(combined)
      || codes.some(code=>upstreamBuild.poolLimitTypes?.includes(code))) return true;
  // Session/input limits and unavailable models are deterministic request facts.
  const diagnostic=errorDiagnostic(value);
  if (diagnostic.code==='ambiguous_limit_evidence' || ['contextLimit','inputUnsupported','streamLimit','modelUnavailable'].includes(diagnostic.kind)) return true;
  if (/session_turn_limit_exceeded|input_item_limit_exceeded|source_model_unavailable|maximum of\s*\d+\s*items allowed in input|(?:已回复|reached)\s*\d+\s*(?:轮|model turns)/i.test(combined)) return true;
  return codes.some(code => /^(invalid_api_key|authentication_error|permission_denied|unauthorized|forbidden)$/.test(code));
}

// Native compaction is handled by its own retry path. A request carrying an
// image/file/audio can be rejected by a text-only upstream account with a
// generic wrapper even though other accounts for the same model accept it.
function hasNonTextInput(input) {
  const nonTextTypes = new Set(['input_image', 'input_file', 'input_audio', 'image_url', 'file', 'audio']);
  const visit = (value, depth = 0) => {
    if (!value || depth > 4) return false;
    if (Array.isArray(value)) return value.some(item => visit(item, depth + 1));
    if (typeof value !== 'object') return false;
    if (nonTextTypes.has(value.type) || typeof value.image_url === 'string') return true;
    return ['content', 'output', 'input'].some(key => visit(value[key], depth + 1));
  };
  const items = Array.isArray(input?.input) ? input.input : [];
  return items.some(item => visit(item, 0));
}

// A few relays emit an empty response.audio.done marker on text requests.
// Only ignore that marker when the request itself is non-audio: an actual
// audio request or a preceding audio delta still represents generated content
// that must not be discarded by a replay.
function requestsAudio(body) {
  if (!body || typeof body !== 'object') return false;
  if (/audio/i.test(String(body.model || ''))) return true;
  if (body.audio && typeof body.audio === 'object') return true;
  const modalities = Array.isArray(body.modalities) ? body.modalities : [];
  const outputModalities = Array.isArray(body.output_modalities) ? body.output_modalities : [];
  if ([...modalities, ...outputModalities].some(value => String(value).toLowerCase() === 'audio')) return true;
  const audioTypes = new Set(['input_audio', 'audio', 'audio_url']);
  const visit = (value, depth = 0) => {
    if (!value || depth > 4) return false;
    if (Array.isArray(value)) return value.some(entry => visit(entry, depth + 1));
    if (typeof value !== 'object') return false;
    if (audioTypes.has(value.type) || typeof value.audio_url === 'string') return true;
    return ['content', 'input', 'output'].some(key => visit(value[key], depth + 1));
  };
  return visit(body.input, 0);
}

function retryErrorClass(value, httpStatus) {
  const reported = value?.error || value?.response?.error;
  if (value?.type === 'response.failed' && (!reported || (typeof reported === 'object'
      && !reported.code && !reported.type && !reported.message))) return 'transport';
  const error = value?.error || value?.response?.error || value;
  if (!error || typeof error !== 'object') return null;
  if (nonRetryableBusiness(value)) return null;
  const message = typeof error.message === 'string' ? error.message : '';
  const code = String(error.code || error.type || '').toLowerCase();
  // A 5xx auth_unavailable is an upstream pool availability failure, not a
  // rejection of the caller's credential.  Retry it within the bounded
  // availability budget so another account/channel can serve the turn.  Real
  // 401/403 authentication failures are still stopped by the HTTP/Sse paths.
  if (authUnavailable(error)) return 'availability';
  const crossResource = /created under a different[\s\S]*?OpenAI resource/i.test(message)
    && /Use the same resource that created the item to access it/i.test(message);
  // Encrypted reasoning/function-output state is bound to the account that
  // created it.  If the relay rotates accounts, the next request fails with
  // thinking_signature_invalid (or an equivalent decryption message).  Treat
  // it like a cross-resource error so the lazy path degrades to the stripped
  // body and retries instead of returning 400/502 to Codex.
  const encryptedState = /thinking_signature_invalid|invalid_encrypted_content|encrypted.*(?:could not|cannot|failed).*?(?:decrypt|decode)|encrypted function output/i.test(
    code + ' ' + message);
  if (encryptedState) return 'resource';
  if ((error.type === 'invalid_request_error' || value?.type === 'error' || value?.type === 'response.failed')
      && crossResource) return 'resource';
  if (/gateway_concurrency_limit/i.test(code) || /gateway concurrency limit/i.test(message)) return 'rateLimit';
  if (/^(429|rate_limit|rate_limit_exceeded|rate_limit_error|too_many_requests)$/.test(code)
      || /exceeded token rate limit/i.test(message)
      || (/rate limit exceeded/i.test(message) && /your requests|token|requests per minute/i.test(message))) return 'rateLimit';
  if (/currently\s+experiencing\s+high\s+demand\b/i.test(message)) return 'transport';
  if (/^(stream_incomplete|stream_disconnected|stream_timeout|upstream_idle_timeout|upstream_aborted|upstream_http2_stream_error|upstream_response_stream_interrupted)$/.test(code)
      || /stream closed before response\.completed|idle timeout waiting for SSE|stream disconnected before completion/i.test(message)) return 'transport';
  // Sub2API sends response.failed with upstream_error after a mid-stream
  // disconnect. In buffered mode nothing reached the client yet, so a fresh
  // request is safe and may be dispatched to another account.
  if ((code === 'upstream_error' && httpStatus !== 400) || errorDiagnostic(value).kind === 'transport') return 'transport';
  if (errorDiagnostic(value).kind === 'availability') return 'availability';
  if (code === 'no_available_channel' || /无可用渠道|没有可用渠道|no available channels?/i.test(message)) return 'availability';
  // Relay forwarding failures and malformed/server responses use the bounded
  // transport retry allowance before any output has been delivered.
  if (code === 'cc_switch_forward_failed') return 'transport';
  if (code === 'bad_response' || code === 'server_error') return 'transport';
  return null;
}

function sseBoundary(text) {
  const match = /\r\n\r\n|\n\n|\r\r/.exec(text);
  return match ? {index: match.index, length: match[0].length} : null;
}

function serverWaitMs(headers, now = Date.now()) {
  let serverDelay = 0;
  for (const name of ['retry-after-ms', 'x-ms-retry-after-ms']) {
    const value = Number(headers[name]);
    if (Number.isFinite(value) && value >= 0) serverDelay = Math.max(serverDelay, value);
  }
  if (headers['retry-after'] !== undefined) {
    const seconds = Number(headers['retry-after']);
    const value = Number.isFinite(seconds) ? seconds * 1000 : Date.parse(headers['retry-after']) - now;
    if (Number.isFinite(value) && value >= 0) serverDelay = Math.max(serverDelay, value);
  }
  return serverDelay;
}

function ingressHeaders(response, overloaded) {
  // A regenerated JSON body must not inherit the old encoding, size or cookies.
  const source = cleanHeaders(response?.headers || {});
  const headers = {'content-type':'application/json'};
  const veto = upstreamBuild.replay?.veto;
  if (veto && String(source[veto] || '').trim().toLowerCase() === 'false') headers[veto] = 'false';
  if (source['x-cpa-image-retried'] === '1') headers['x-cpa-image-retried'] = '1';
  if (source['x-cpa-body-retried'] === '1') headers['x-cpa-body-retried'] = '1';
  if (!overloaded && !headers[veto]) {
    const floor = Math.ceil(serverWaitMs(source));
    if (Number.isSafeInteger(floor) && floor>0) headers['retry-after-ms']=String(floor);
    else if (floor>0 && veto) headers[veto]='false';
  }
  if (overloaded && !headers[veto]) {
    const serverFloor = serverWaitMs(source);
    const seconds = serverFloor > 0 ? Math.ceil(serverFloor / 1000) : upstreamBuild.ingressCapacity?.retryAfterSeconds;
    if (Number.isSafeInteger(seconds) && seconds > 0) headers['retry-after'] = String(seconds);
    for (const name of ['retry-after-ms','x-ms-retry-after-ms']) {
      if (/^\d{1,15}$/.test(source[name] || '')) headers[name] = source[name];
    }
  }
  return headers;
}

function retryDelayMs(kind, index, headers, now = Date.now(), random = Math.random, waitRoom = Infinity) {
  const delays = kind === 'rateLimit' ? RATE_RETRY_DELAYS
    : kind === 'transport' ? TRANSPORT_RETRY_DELAYS
    : kind === 'availability' ? AVAILABILITY_RETRY_DELAYS : RESOURCE_RETRY_DELAYS;
  const serverDelay = serverWaitMs(headers, now);
  // No verified build: never issue an immediate retry or invent a provider schedule.
  if (!delays) return serverDelay > 0 ? serverDelay : Infinity;
  const floor = Math.max(delays[Math.min(index, delays.length - 1)], serverDelay);
  // Only the optional jitter may shrink at the stream budget boundary.
  // Neither the verified policy nor Retry-After may be shortened.
  const jitterRoom = Math.max(0, Math.min(1000, Math.floor(waitRoom - floor) + 1));
  return floor
    // A gateway reset can wake every session at once. Add only positive
    // jitter so each policy delay and the server's Retry-After stay intact.
    + (['rateLimit', 'transport', 'availability'].includes(kind) ? Math.floor(random() * jitterRoom) : 0);
}

// A burst of fresh connections failing before response headers can outlast
// the upstream's normal plateau. Spend time, never extra requests. Keep the
// configured floor and most of the remaining deadline for upstream work.
function outageDelay(minimum, streak, remaining, waitRoom = Infinity) {
  if (!TRANSPORT_RETRY_DELAYS || !(minimum > 0) || !Number.isFinite(minimum) || streak <= TRANSPORT_RETRY_DELAYS.length) return minimum;
  const step = Math.min(streak - TRANSPORT_RETRY_DELAYS.length, RETRY_LIMITS.transport);
  // Only the optional outage extension may consume unused stream wait time.
  // A required floor above the remaining budget must still stop the retry.
  return Math.max(minimum, Math.min(minimum * 2 ** step, Math.floor(remaining / 3), Math.floor(waitRoom)));
}
const CONNECTION_LOSS = new Set(['ECONNRESET','EPIPE','ECONNREFUSED','EHOSTUNREACH','ENETUNREACH','ETIMEDOUT','EAI_AGAIN']);

function connectionPhaseOf(state) {
  if (state.received) return 'receiving';
  if (!state.socket) return 'queued';
  if (state.lookup) return 'dns';
  if (!state.tcp) return 'tcp';
  if (state.https && !state.tls) return 'tls';
  return state.sent ? 'awaiting-headers' : 'sending';
}
function permanentTransportError(code) {
  return /^(?:CERT_|ERR_TLS_CERT_|ERR_SSL_(?:WRONG_VERSION_NUMBER|UNSUPPORTED_PROTOCOL|NO_SHARED_CIPHER|TLSV1_ALERT_PROTOCOL_VERSION)|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_(?:VERIFY_LEAF_SIGNATURE|GET_ISSUER_CERT)|ERR_TLS_INVALID_PROTOCOL)/.test(String(code));
}

function responseDecoder(encoding) {
  switch (String(encoding || 'identity').toLowerCase()) {
    case 'identity': return null;
    case 'gzip': return zlib.createGunzip();
    case 'deflate': return zlib.createInflate();
    case 'br': return zlib.createBrotliDecompress();
    case 'zstd': return zlib.createZstdDecompress();
    default: throw new Error('unsupported_response_encoding');
  }
}

// Sub2API can only keep one upstream account for an encrypted Codex turn if it
// receives a stable session identity.  Codex does not always send one, and a
// changing prompt_cache_key defeats the content fallback.  Derive a stable id
// from the conversation's first user message and inject it as session_id.
function stableSessionHeader(headers, body, sessionAffinity = null, contextGuardEnabled = false, tenantId = null) {
  if (hasSessionHeader(headers)) return null;
  if (!body || typeof body !== 'object') return null;
  const threadId = getThreadId(body);
  if (threadId && sessionAffinity) {
    const existing = sessionAffinity.get(threadId, tenantId);
    if (existing) return existing;
    if (contextGuardEnabled && hasCompactionState(body)) return null;
  }
  let first = '';
  if (Array.isArray(body.input)) {
    const item = body.input.find(value => value && typeof value === 'object'
      && (value.type === 'message' || (value.type === undefined && value.role === 'user')));
    if (item) first = typeof item.content === 'string' ? item.content : JSON.stringify(item.content || '');
  } else if (typeof body.input === 'string') {
    first = body.input;
  }
  const seed = JSON.stringify([body.model || '', body.instructions || '', first]);
  // A remote adapter supplies an opaque tenant id. Only then is the derived
  // session salted; local callers keep the historical digest byte-for-byte.
  const digest = tenantId
    ? createHash('sha256').update('cpa-tenant-session\0').update(String(tenantId)).update('\0').update(seed).digest('hex')
    : createHash('sha256').update(seed).digest('hex');
  const legacySessionId = 'cpa-session-' + digest.slice(0, 40);
  if (contextGuardEnabled && threadId && sessionAffinity) {
    const stored = sessionAffinity.getOrCreate(threadId, () => legacySessionId, tenantId);
    return stored.durable ? stored.sessionId : null;
  }
  return legacySessionId;
}

function makeProxy({getUpstream, token, onStop = () => {}, getState = () => ({}), log = () => {}, limit = LIMIT,
    spoolThreshold = SPOOL_THRESHOLD,
    retryDelay = retryDelayMs, heartbeatMs = transportPolicy.heartbeatMs,
    streamWaitBudgetMs = upstreamBuild.streamWaitBudgetMs,
    idleTimeoutMs = transportPolicy.idleTimeoutMs, deadlineMs = transportPolicy.deadlineMs,
    recorder = null, historyMode = 'lazy', bufferMode = 'stream', allowPublicUpstream = false,
    getAgentrouterModels = null, headerProfiles = [], onAuthProfileAccepted = null,
    getContextGuardConfig = () => DEFAULT_CONTEXT_GUARD, sessionAffinity = null, contextWindowStore = null,
    contextGuardLearnedPath = null, getObserverState = null,
    // Optional remote-adapter features. Every default preserves the local
    // loopback filter behavior byte-for-byte.
    getTenantId = null, onTenantResolved = null, requestIdStart = 1, preserveHost = false, allowBrowserOrigin = false, adminEnabled = true,
    allowCompactGet = false, upstreamValidator = null, requestGate = null,
    onRequestFinished = null,
    maxActive: configuredMaxActiveOption = undefined,
    frameLimit = Number(process.env.CPA_FILTER_SSE_FRAME_CHARS) || RESPONSE_SPOOL_THRESHOLD || ERROR_LIMIT,
    responseSpoolThreshold = RESPONSE_SPOOL_THRESHOLD}) {
  requireOnlinePolicy();
  if (!Number.isSafeInteger(frameLimit) || frameLimit <= 0) frameLimit = RESPONSE_SPOOL_THRESHOLD || ERROR_LIMIT;
  const configuredMaxActive = Number.parseInt(process.env.CODEX_FILTER_MAX_ACTIVE || '', 10);
  const maxActive = configuredMaxActiveOption !== undefined
    ? Math.max(0, Number(configuredMaxActiveOption) || 0)
    : (Number.isFinite(configuredMaxActive) && configuredMaxActive >= 0
      ? configuredMaxActive : DEFAULT_MAX_ACTIVE_RESPONSES);
  const compactMonitor = new CompactMonitor(upstreamBuild.rapidRefill);
  const applyCompactPause = (key, decision) => {
    if (!decision.enabled || decision.compactionRequest || decision.compactionPaused) return;
    const reason = compactMonitor.pauseReason(key, decision.blocking);
    if (!reason || (!decision.shouldSignal && !decision.hardContextTokens)) return;
    decision.shouldSignal = false;
    decision.compactionPaused = true;
    decision.overflow = false;
    decision.skippedReason = reason;
  };
  const stats = {verifiedSources: upstreamBuild.verifiedSources || 0, retrySource:upstreamBuild.retrySource,
    plannedWindows:0, upstreamImageRetries:0,
    routeHeaderDefault: upstreamBuild.routeHeaderDefault ?? null, imageRetryHeaderDefault: upstreamBuild.imageRetryHeaderDefault ?? null, observedChannelResponses: 0, unboundResponses: 0,
    rapidRefills: 0, compactFailurePauses:0, requests: 0, filteredRequests: 0, removedReasoningItems: 0, removedItemIds: 0, removedEncryptedParts: 0, reasoningKept: 0,
    blockedRequests: 0, upstreamErrors: 0, upstreamHttpErrors: 0, lastFilteredAt: null, lastUpstreamStatus: null,
    resourceRetries: 0, resourceRetryAccepted: 0, resourceRetryExhausted: 0,
    rateLimitRetries: 0, rateLimitRetryAccepted: 0, rateLimitRetryExhausted: 0,
    transportRetries: 0, transportRetryAccepted: 0, transportRetryExhausted: 0,
    availabilityRetries: 0, availabilityRetryAccepted: 0, availabilityRetryExhausted: 0,
    availabilitySessionRotations: 0,
    streamRetryErrors: 0, activeRequests: 0, bypassedRequests: 0, statePreservedRequests: 0,
    agentrouterRequests: 0, directRequests: 0, otherRequests: 0,
    authFallbacks: 0, authFallbackAccepted: 0,
    contextGuardSignals: 0, nativeCompactionRequests: 0, nativeCompactionCompleted: 0, contextGuardSkipped: 0,
    nativeCompactionLocalFallbacks: 0, contextGuardLocalFolds: 0,
    contextGuardLimitRejections: 0, contextGuardInputTrims: 0, contextGuardSessionRotations: 0,
    compressedRequests: 0, compressedBytesSaved: 0, compressionCcrReplacements: 0, compressionCcrGateBlocked: 0,
    compressionSkipped: 0,
    compressionLowGainSkips: 0, compressionBackoffSkips: 0, compressionErrors: 0, compressionProbes: 0,
    contextGuardBufferDecisions: 0, contextGuardBufferStreamSelections: 0, contextGuardBufferBufferedSelections: 0,
    historyProactiveStrips: 0,
    responseBufferSpills: 0, responseBufferSpillBytes: 0,
    lastRoute: null, lastModel: null};
  const compressionYieldGuard = createCompressionYieldGuard();
  // A session that already proved its encrypted history cannot cross its
  // current channel should not pay one failed attempt on every later turn.
  // This map only stores a salted, bounded session identity and an expiry;
  // it never stores prompts or payloads. Effective stripped context is
  // identical to the already-successful lazy→strip retry path.
  const historyRepairSessions = new Map();
  const HISTORY_REPAIR_TTL_MS = 30 * 60 * 1000;
  // Upstream-session overrides for stateless hard-turn-limit recovery. Keys
  // include the opaque tenant id; values are only opaque session identifiers.
  // Persisted through SessionAffinityStore when available so a restart does
  // not send the next turn back to an already exhausted upstream session.
  const sessionRotations = new Map();
  const SESSION_ROTATION_LIMIT = 1024;
  const rememberHistoryRepair = key => {
    if (!key) return;
    const now = Date.now();
    historyRepairSessions.set(key, now + HISTORY_REPAIR_TTL_MS);
    if (historyRepairSessions.size <= 4096) return;
    for (const [candidate, expiresAt] of historyRepairSessions) {
      if (expiresAt <= now) historyRepairSessions.delete(candidate);
    }
    while (historyRepairSessions.size > 4096) {
      historyRepairSessions.delete(historyRepairSessions.keys().next().value);
    }
  };
  const historyRepairActive = key => {
    if (!key) return false;
    const expiresAt = historyRepairSessions.get(key);
    if (!expiresAt) return false;
    if (expiresAt > Date.now()) return true;
    historyRepairSessions.delete(key);
    return false;
  };
  // Only pending extensions are held. A recovered origin releases them
  // without polling a provider or sharing any request data between clients.
  const waitingForOrigin = new Map();
  // Remote callers may resume numbering after a restart so persisted recent
  // rows never share an id with a new caller. The local filter keeps 1,2,3...
  let nextRequestId = Number.isSafeInteger(requestIdStart) && requestIdStart > 0 && requestIdStart <= Number.MAX_SAFE_INTEGER
    ? requestIdStart - 1 : 0;
  const authProfileCache = new Map();
  // Observation must never take down the forwarding path.
  const observe = (event, data = {}) => {
    if (!recorder) return;
    try { recorder.observe(event, data); } catch {}
  };
  const emit = (event, data = {}) => { log(event, data); observe(event, data); };
  const dashboardStreams = new Set();
  const server = http.createServer(async (req, res) => {
    let upstreamRequest, upstreamResponse, responseStream, responseTransform, retryTimer, deadlineTimer, heartbeatTimer;
    let active = false, reservedActive = false, stopped = false, requestId, outcome, progressTimer, responseAccumulator = null;
    let compactThreadKey = null;
    let contextGuardDecision = null, contextGuardAttempts = null, isCompactionEndpoint = false, stableSession = false, allowStableCompaction = false;
    let tenantId = null;
    let inputItemsTrimmed = false, retriedInternal = false;
    let resetStreak = 0, freshSocket = false, unregisterWait = null;
    let imageWorker = null, imageRetryDispatched = false;
    let bodyRetryDispatched = false;
    const startedAt = Date.now();
    // Sub2API's billing request id is "client:" + the X-Client-Request-ID it
    // generates for each upstream attempt and returns in the response headers.
    // Keep every attempt's id so the remote observatory can look up the exact
    // usage rows after the client response has finished.
    const upstreamClientRequestIds = new Set();
    const errorLabel = kind => ({resource: 'different_azure', rateLimit: 'rate_limit', transport: 'stream_incomplete',
      availability: 'no_available_channel'})[kind] || 'other';
    const cancel = () => {
      if (stopped) return;
      stopped = true;
      imageWorker?.abort();
      clearTimeout(retryTimer);
      unregisterWait?.();
      clearTimeout(deadlineTimer);
      clearInterval(heartbeatTimer);
      clearInterval(progressTimer);
      upstreamRequest?.destroy();
      upstreamResponse?.destroy();
      responseStream?.destroy();
      responseTransform?.destroy();
      responseAccumulator?.cleanup();
      responseAccumulator = null;
      if (active) {
        stats.activeRequests--; active = false;
        const finishedOutcome = outcome || 'canceled';
        emit('request-finished', {requestId, outcome: finishedOutcome, durationMs: Date.now() - startedAt});
        if (typeof onRequestFinished === 'function') {
          try {
            onRequestFinished({requestId, outcome: finishedOutcome, tenantId,
              clientRequestIds: [...upstreamClientRequestIds]});
          } catch {}
        }
      }
    };
    res.once('close', cancel);
    res.once('finish', cancel);
    req.once('aborted', cancel);
    try {
      if (!req.url.startsWith('/') || req.url.startsWith('//') || req.url.includes('\\')) {
        throw new FilterError('invalid_target', 'Only origin-form HTTP requests are accepted.');
      }
      const route = decodeURIComponent(new URL(req.url, 'http://127.0.0.1').pathname);
      // The remote adapter installs a gate for its own health/metrics routes and
      // a strict path allowlist. Local callers leave this unset.
      if (typeof requestGate === 'function') {
        const handled = await requestGate({req, res, route, stats});
        if (handled || res.writableEnded || res.destroyed) return;
      }
      if (!adminEnabled && route.startsWith(ADMIN)) {
        throw new FilterError('not_found', 'Not found.', 404);
      }
      const adminAuthorized = () => {
        const given = Buffer.from(String(req.headers['x-filter-token']
          || new URL(req.url, 'http://127.0.0.1').searchParams.get('token') || ''));
        const expected = Buffer.from(String(token || ''));
        return Boolean(expected.length) && expected.length === given.length && timingSafeEqual(given, expected);
      };
      if (route === ADMIN + '/health' && req.method === 'GET') {
        res.writeHead(200, {'content-type': 'application/json', 'cache-control': 'no-store'});
        res.end(JSON.stringify({service: SERVICE, filterVersion: FILTER_VERSION, pid: process.pid, stats,
          retryPolicy: {maxRetries: MAX_RETRIES, limits: RETRY_LIMITS, deadlineMs, heartbeatMs, idleTimeoutMs,
            source: upstreamBuild.retrySource, commit: upstreamBuild.retryCommit},
          streamWaitBudgetMs, compactPolicy: upstreamBuild.rapidRefill,
          maxActiveRequests: maxActive, ...healthStateSnapshot(getState()),
          observer: typeof getObserverState === 'function' ? getObserverState() : null}));
        return;
      }
      if (route === ADMIN + '/observer' && req.method === 'GET') {
        if (!adminAuthorized()) throw new FilterError('invalid_control_token', 'Invalid local control token.', 403);
        res.writeHead(200, {'content-type': 'application/json', 'cache-control': 'no-store'});
        res.end(JSON.stringify((typeof getObserverState === 'function' ? getObserverState() : null)
          || {status: 'not-started'}));
        return;
      }
      // The dashboard is local-only static HTML; its data stream still requires
      // the control token, so serving the page before the browser-origin check
      // does not expose anything the token does not already guard.
      if (route === ADMIN + '/ui' && req.method === 'GET') {
        res.writeHead(200, {'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store'});
        res.end(DASHBOARD_HTML);
        return;
      }
      if (route === ADMIN + '/ui/token' && req.method === 'GET') {
        // Same-origin dashboard recovery only. The filter is loopback-only;
        // this endpoint lets an already-open tab follow a rotated local token
        // instead of staying stuck on "connection lost".
        const remote = String(req.socket.remoteAddress || '');
        const host = String(req.headers.host || '').toLowerCase();
        const localHosts = ['127.0.0.1','localhost','[::1]'].map(h => h + ':' + req.socket.localPort);
        if (!['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(remote) || !localHosts.includes(host)
            || (req.headers.origin && req.headers.origin !== 'http://' + host)
            || (req.headers['sec-fetch-site'] && req.headers['sec-fetch-site'] !== 'same-origin')) {
          throw new FilterError('local_only', 'Dashboard token is local-only.', 403);
        }
        res.writeHead(200, {'content-type': 'application/json', 'cache-control': 'no-store'});
        res.end(JSON.stringify({token}));
        return;
      }
      if (route === ADMIN + '/ui/stream' && req.method === 'GET') {
        if (!adminAuthorized()) throw new FilterError('invalid_control_token', 'Invalid local control token.', 403);
        res.writeHead(200, {'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache'});
        const push = () => {
          if (res.destroyed || !recorder?.snapshot) return;
          const snapshot = recorder.snapshot();
        // Include the live counters so the console can show whether the
        // context guard actually fired, skipped, or completed a native
        // compaction — not merely whether its configuration file exists.
          res.write('event: snapshot\ndata: ' + JSON.stringify({snapshot, state: {
            ...healthStateSnapshot(getState()), stats,
            observer: typeof getObserverState === 'function' ? getObserverState() : null}}) + '\n\n');
        };
        push();
        const pushTimer = setInterval(push, 1000);
        const pingTimer = setInterval(() => { if (!res.destroyed) res.write(': ping\n\n'); }, 15000);
        dashboardStreams.add(res);
        res.once('close', () => { dashboardStreams.delete(res); clearInterval(pushTimer); clearInterval(pingTimer); });
        return;
      }
      if (route.startsWith(ADMIN)) {
        if (!adminAuthorized()) throw new FilterError('invalid_control_token', 'Invalid local control token.', 403);
        if (route !== ADMIN + '/stop' || req.method !== 'POST') throw new FilterError('unknown_control_route', 'Unknown control route.', 404);
const stopParams = new URL(req.url,'http://127.0.0.1').searchParams;
const ifIdle = stopParams.get('ifIdle') === '1';
const keepConfig = stopParams.get('keepConfig') === '1';
if (ifIdle && stats.activeRequests !== 0) {
throw new FilterError('filter_busy','Filter has active requests. Deferred idle stop.',409);
}
await onStop({ifIdle, keepConfig});
        res.writeHead(200, {'content-type': 'application/json'});
        res.end('{"stopping":true}');
        return;
      }
      if (!allowBrowserOrigin && (req.headers.origin || req.headers['sec-fetch-site'])) {
        throw new FilterError('browser_request_rejected', 'Browser requests are not supported.', 403);
      }
      isCompactionEndpoint = /\/responses\/compact\/?$/.test(route) && req.method === 'POST';
      if (/\/responses\/compact\/?$/.test(route) && !isCompactionEndpoint && !allowCompactGet) {
        throw new FilterError('method_not_allowed', 'Responses compaction requires POST.', 405);
      }
      const upstream = new URL(typeof upstreamValidator === 'function'
        ? upstreamValidator(getUpstream()) : upstreamOrigin(getUpstream(), allowPublicUpstream));
      // A numeric port collision is only a loop when the upstream is on this
      // host. Remote deployments legitimately use a Docker service name on a
      // port that also exists inside the filter container (for example
      // http://sub2api:8080 while the filter itself listens on 8080); treating
      // different hosts as a loop would reject every real request.
      if (isProxyLoopTarget(upstream, server.address().port)) {
        throw new FilterError('proxy_loop', 'CC Switch and filter must use different ports.', 503);
      }
      const headers = cleanHeaders(req.headers);
      delete headers['x-cpa-image-retried'];
      delete headers['x-cpa-body-retried'];
      if (!preserveHost) headers.host = upstream.host;
      let body, requestedStream = false, input, shouldFilter = true, compressionChanged = false, modelChanged = false;
      let guardOptions = DEFAULT_CONTEXT_GUARD, privacyChanged = false;
    let requestBufferMode = bufferMode, compressionMode = 'none';
      let requestBytes = 0, originalBytes = null, sentItems = null, requestHasNonText = false, clientBound = false;
      let preserveOnly = false, preserveReason = null;
      let rotationIdentity = '', rotationStoreKey = '', sessionRotationKey = '', sessionRotated = false;
      let sessionThreadId = '';
      let repairKey = '';
      // A request-local list avoids global or orphaned records on invalid/aborted requests.
      const preprocessing = [];
      const afterRegistration = (event, data) => preprocessing.push([event,data]);
      const isResponses = /\/responses(?:\/compact)?\/?$/.test(route) && req.method === 'POST';
      requestId = ++nextRequestId;
      if (isResponses) {
        if (maxActive > 0 && stats.activeRequests >= maxActive) {
          throw new FilterError('filter_concurrency_limit',
            'Too many active Responses requests (' + maxActive + '). Wait for an existing Codex turn to finish.',
            429);
        }
        stats.activeRequests++;
        active = true;
        reservedActive = true;
        const received = await readBodyOrSpool(req, limit, spoolThreshold);
        let raw;
        if (received.file) {
          // Stage large bodies on disk first (avoids a huge initial buffer),
          // then use the exact same JSON filter path as small requests.
          try {
            raw = decodeBody(await fs.promises.readFile(received.file),
              req.headers['content-encoding'], limit);
          } finally {
            try { fs.unlinkSync(received.file); } catch {}
          }
          emit('spooled-filtered', {requestId, bytes: raw.length, threshold: SPOOL_THRESHOLD});
        } else {
          raw = decodeBody(received.buffer, req.headers['content-encoding'], limit);
        }
        requestBytes = originalBytes = raw.length;
        const requestJson = raw.toString('utf8');
        try { input = JSON.parse(requestJson); }
        catch { throw new FilterError('invalid_request_json', 'Responses request is not valid JSON.'); }
        preserveReason = statePreserveReason(input);
        preserveOnly = preserveReason !== null;
        clientBound = Boolean(input?.previous_response_id || input?.conversation || input?.store === true || input?.background === true);
        requestHasNonText = hasNonTextInput(input);
        if (requestHasNonText && !clientBound && !imageRecovery.uniqueJsonMembers(requestJson)) clientBound = true;
        let requestedModel = String(input?.model || '');
        // New AgentRouter aliases must not depend on a stale JSON list.
        // Any -agt suffixed model is an AgentRouter route, even after
        // cc-switch refreshes the model catalog.
        const routeModels = typeof getAgentrouterModels === 'function' ? getAgentrouterModels() : null;
        shouldFilter = !routeModels || routeModels.has(requestedModel)
          || /-agt(?:$|[-.:])/i.test(requestedModel);
        guardOptions = typeof getContextGuardConfig === 'function' ? getContextGuardConfig() : DEFAULT_CONTEXT_GUARD;
        if (preserveOnly) {
          guardOptions = {...guardOptions, enabled: false,
            compression: {...(guardOptions.compression || {}), enabled: false}};
        }
        // Resolve an opaque tenant before any state key, derived session or
        // guard window is touched. A missing/throwing hook leaves local keys.
        if (typeof getTenantId === 'function') {
          try {
            const scoped = await getTenantId({headers, input, req});
            if (typeof scoped === 'string' && scoped.trim()) tenantId = scoped.trim();
          } catch {}
        }
        // Let the remote adapter attribute this request before any observation
        // event is emitted. Local callers leave the hook unset.
        if (tenantId && typeof onTenantResolved === 'function') {
          try { onTenantResolved({requestId, tenantId}); } catch {}
        }
        // Derive the window from the unmodified client history. A CCR instruction,
        // a low-yield skip or a local fold must never move a session to another key.
        const modelInGuardScope = !guardOptions.models?.length || guardOptions.models.includes(requestedModel);
        const threadId = getThreadId(input);
        sessionThreadId = threadId;
        const hadSessionHeader = hasSessionHeader(headers);
        const incomingSessionValue = SESSION_HEADER_NAMES
          .map(name => headers[name])
          .find(value => typeof value === 'string' && value.trim());
        const guardScopeMatches = contextGuardScopeMatches(guardOptions, 'codex', 'responses');
        const baseSessionHeader = preserveOnly ? null : stableSessionHeader(headers, input, sessionAffinity,
          guardOptions.enabled && modelInGuardScope && guardScopeMatches, tenantId);
        rotationIdentity = threadId ? 'thread:' + threadId
          : incomingSessionValue ? 'header:' + incomingSessionValue.trim()
            : baseSessionHeader ? 'derived:' + baseSessionHeader : '';
        sessionRotationKey = rotationIdentity ? String(tenantId ?? '') + '\0' + rotationIdentity : '';
        rotationStoreKey = rotationIdentity ? 'upstream-rotation:v1:' + rotationIdentity : '';
        let rotatedSession = '';
        if (!preserveOnly && sessionRotationKey) {
          rotatedSession = sessionRotations.get(sessionRotationKey) || '';
          if (!rotatedSession && rotationStoreKey && sessionAffinity) {
            try { rotatedSession = sessionAffinity.get(rotationStoreKey, tenantId) || ''; } catch {}
          }
        }
        if (rotatedSession) {
          for (const name of SESSION_HEADER_NAMES) {
            if (headers[name] !== undefined) headers[name] = rotatedSession;
          }
          headers.session_id = rotatedSession;
          headers['session-id'] = rotatedSession;
        } else if (baseSessionHeader) {
          headers.session_id = baseSessionHeader;
          const sessionHash = createHash('sha256').update(SESSION_LOG_SALT).update(String(baseSessionHeader))
            .digest('hex').slice(0, 16);
          emit('session-injected', {requestId, sessionHash});
        }
        // A derived cpa-session-* identity is stable even when Codex omitted
        // thread_id and all session headers. Treat it as eligible for the
        // context guard and use it as the rotation key; v57 rotation still
        // requires an enabled guard and a non-bound, stateless request.
        stableSession = hadSessionHeader || Boolean(baseSessionHeader) || Boolean(rotatedSession)
          || Boolean(threadId && sessionAffinity?.has(threadId, tenantId));
        const repairSessionValue = SESSION_HEADER_NAMES
          .map(name => headers[name])
          .find(value => typeof value === 'string' && value.trim());
        const repairSessionSeed = repairSessionValue || threadId;
        repairKey = repairSessionSeed
          ? createHash('sha256').update(SESSION_LOG_SALT).update('\0')
            .update(String(tenantId || '')).update('\0').update(repairSessionSeed).digest('hex')
          : '';
        contextGuardAttempts = null;
        contextGuardDecision = evaluateContextGuard(input, route, guardOptions,
          {sessionStable: stableSession, sessionHeaders: headers, agent: 'codex', protocol: 'responses', tenantId});
        if (contextGuardDecision.enabled && !contextGuardDecision.compactionRequest && contextWindowStore) {
          try {
            // Count every eligible attempt (including failed upstream requests
            // and tool continuations) in a persisted per-window counter,
            // matching magpie-save-xingchi-100's counter.hooks.js.  The body's
            // history count remains a lower bound after a restart.
            contextGuardAttempts = contextWindowStore.reserve(input, requestedModel, headers, tenantId);
            contextGuardDecision = evaluateContextGuard(input, route, guardOptions,
              {sessionStable: stableSession, sessionHeaders: headers, priorRequests: contextGuardAttempts.requests,
                agent: 'codex', protocol: 'responses', tenantId,
                accountFingerprint: contextGuardAttempts.accountFingerprint || ''});
          } catch {}
        }
        if (upstreamBuild.rapidRefill && contextGuardDecision.enabled) {
          const thread = getThreadId(input) || (hadSessionHeader && SESSION_HEADER_NAMES.map(k=>headers[k]).find(Boolean));
          if (typeof thread === 'string' && thread) {
            const compactSeed = tenantId === null ? [thread, requestedModel || ''] : [tenantId, thread, requestedModel || ''];
            compactThreadKey = createHash('sha256').update(SESSION_LOG_SALT)
              .update(JSON.stringify(compactSeed)).digest('hex');
            applyCompactPause(compactThreadKey,contextGuardDecision);
          }
        }
        if (!preserveOnly && guardScopeMatches && modelInGuardScope) {
          // Only the host owns the attempt counter. A copied private marker must
          // never influence local admission or escape to an ordinary upstream.
          const counterMarker = upstreamBuild.policy?.MARKER;
          if (guardOptions.enabled && isResponses && !isCompactionEndpoint && !clientBound && !contextGuardDecision?.compactionRequest &&
              !isNativeCompactionRequest(input) && typeof counterMarker==='string' && /^x-[a-z0-9_-]{3,100}$/.test(counterMarker) &&
              input?.client_metadata && typeof input.client_metadata==='object' && !Array.isArray(input.client_metadata) &&
              Object.hasOwn(input.client_metadata,counterMarker) &&
              !['content-digest','content-md5','digest','signature','signature-input','x-amz-content-sha256'].some(key=>headers[key]!=null) &&
              imageRecovery.uniqueJsonMembers(requestJson)) {
            delete input.client_metadata[counterMarker];
            privacyChanged = true;
          }
          if (guardOptions.enabled && guardOptions.turnWindow?.qualityGuard===true) {
            try {
              const quality=require('./turn-window.cjs').qualityDiagnostics(input,guardOptions.turnWindow);
              if (quality) afterRegistration('turn-window-quality',{requestId,...quality});
            } catch { /* Read-only diagnostics must never interrupt forwarding. */ }
          }
          try {
            const redactions = require('./pirten-adapter.cjs').protectHistory(input, upstream.hostname,
              guardOptions.pirten, upstreamBuild.pirten, incomingSessionValue);
            if (redactions) {
              privacyChanged = true;
              afterRegistration('history-privacy-applied',{requestId,...redactions});
            }
          } catch {
            throw new FilterError('history_privacy_unavailable','Selected history privacy filter unavailable. Check the online build.',503);
          }
        }
        if (!preserveOnly && isResponses && !isCompactionEndpoint && !isNativeCompactionRequest(input)
            && modelInGuardScope && guardScopeMatches
            && guardOptions.compression?.enabled === true) {
          const compressionOptions = guardOptions.compression;
          const ccrStrategyValue = compressionOptions.strategies
            && Object.prototype.hasOwnProperty.call(compressionOptions.strategies, 'ccr')
            ? compressionOptions.strategies.ccr : compressionOptions.ccr;
          const ccrStrategyEnabled = ccrStrategyValue === true
            || (ccrStrategyValue && typeof ccrStrategyValue === 'object' && ccrStrategyValue.enabled !== false);
          // Structured CCR observability only: modes, reasons and counts. Never
          // log block text, hashes, prompts or credentials.
          const ccrLogFields = compression => ({
            ccrReplacements: Math.max(0, Number(compression?.ccrReplacements) || 0),
            ccrStoreDurable: compression?.ccrStoreDurable === true,
            ccrStrategyEnabled,
            ccrRetrievalMode: compression?.ccrRetrievalMode || 'unknown',
            ccrGateReason: compression?.ccrGateReason || null,
            ccrSkipReason: compression?.ccrSkipReason || null,
            ccrVia: compression?.ccrVia || null
          });
          const compressionGate = compressionYieldGuard.shouldAttempt(requestedModel, compressionOptions);
          if (!compressionGate.attempt) {
            stats.compressionSkipped++;
            stats.compressionBackoffSkips++;
            afterRegistration('compression-skipped', {requestId, model: requestedModel, reason: compressionGate.reason,
              skipsRemaining: compressionGate.skipsRemaining, ccrStrategyEnabled, ccrRetrievalMode: 'not-evaluated'});
          } else {
            if (compressionGate.probe === true) stats.compressionProbes++;
            try {
              const beforeCompression = requestBytes;
              const compression = await applyCompression(input,
                {model: requestedModel, session: getThreadId(input) || '', options: compressionOptions,
                  originalBytes: beforeCompression, snapshotSelection:upstreamBuild.snapshotSelection});
              const useful = compression?.changed === true;
              compressionYieldGuard.recordOutcome(requestedModel, useful, compressionOptions,
                compressionGate.probe === true, compressionWasEvaluated(compression));
              if (useful) {
                compressionChanged = true;
                compressionMode = 'history';
                body = Buffer.from(JSON.stringify(input));
                requestBytes = body.length;
                const savedBytes = Math.max(0, beforeCompression - body.length);
                stats.compressedRequests++;
                stats.compressedBytesSaved += savedBytes;
                const ccrReplacements = Math.max(0, Number(compression.ccrReplacements) || 0);
                stats.compressionCcrReplacements += ccrReplacements;
                if (compression.ccrGateReason === 'no_retrieve_tool') stats.compressionCcrGateBlocked++;
                afterRegistration('compression-applied', {requestId, model: requestedModel, beforeBytes: beforeCompression,
                  afterBytes: body.length, savedBytes, candidateSavedBytes: compression.candidateSavedBytes,
                  minimumSavedBytes: compression.minimumSavedBytes, ...ccrLogFields(compression),
                  ccrApplied: ccrReplacements > 0, probe: compressionGate.probe === true});
              } else {
                stats.compressionSkipped++;
                if (compression?.ccrGateReason === 'no_retrieve_tool') stats.compressionCcrGateBlocked++;
                if (compression?.reason === 'below-minimum-savings' || compression?.reason === 'unchanged'
                    || compression?.reason === 'no-size-reduction'
                    || compression?.reason === 'protected-summary-prompt-changed') stats.compressionLowGainSkips++;
                if (compression?.reason === 'upstream-error' || compression?.reason === 'ccr-store-write-failed' || compression?.reason === 'ccr-store-readback-failed') {
                  stats.compressionErrors++;
                }
                afterRegistration('compression-skipped', {requestId, model: requestedModel,
                  reason: compression?.reason || 'unchanged', beforeBytes: beforeCompression,
                  afterBytes: beforeCompression, savedBytes: 0,
                  ...ccrLogFields(compression), ccrApplied: false,
                  candidateAfterBytes: compression?.candidateAfterBytes,
                  candidateSavedBytes: compression?.candidateSavedBytes, probe: compressionGate.probe === true,
                  minimumSavedBytes: compression?.minimumSavedBytes});
              }
            } catch (error) {
              compressionYieldGuard.recordOutcome(requestedModel, false, compressionOptions,
                compressionGate.probe === true, false);
              stats.compressionSkipped++;
              stats.compressionErrors++;
              afterRegistration('compression-skipped', {requestId, model: requestedModel, reason: 'local-error',
                ccrStrategyEnabled, ccrRetrievalMode: 'unknown'});
            }
          }
        }
        if (contextGuardDecision.overflow && contextGuardDecision.overflowModel
            && contextGuardDecision.shouldSignal && !contextGuardDecision.compactionPaused
            && contextGuardDecision.overflowModel !== requestedModel) {
          const originalModel = requestedModel;
          requestedModel = contextGuardDecision.overflowModel;
          input.model = requestedModel;
          modelChanged = true;
          body = Buffer.from(JSON.stringify(input));
          headers['content-length'] = String(body.length);
          stats.contextGuardOverflowReroutes = (stats.contextGuardOverflowReroutes || 0) + 1;
          emit('context-guard-overflow-model', {requestId, from: originalModel, to: requestedModel,
            turns: contextGuardDecision.turns, overflowAt: contextGuardDecision.overflowAt});
        }
        if (isResponses && !isCompactionEndpoint && contextGuardDecision.enabled && !contextGuardDecision.compactionRequest
            && !modelChanged && !compressionChanged && guardOptions.turnWindow?.enabled === true) {
          const plan = planLocalWindow(input, guardOptions.turnWindow);
          if (plan) {
            input.input = plan.input;
            compressionChanged = true;
            compressionMode = 'turn-window';
            stats.plannedWindows = (stats.plannedWindows || 0) + 1;
            afterRegistration('context-guard-input-trimmed',{requestId,removed:plan.removed,kept:input.input.length,
              folded:plan.folded,mode:plan.mode,omitted:plan.omitted,partial:plan.partial,planned:true});
          }
        }
        // Once a native compaction has been rejected for this window, the
        // guard intentionally pauses synthetic usage signals. Do not leave the
        // conversation to grow until a hard upstream rejection: fall back to a
        // safe local fold for in-scope turns while that pause is active.
        if (isResponses && !isCompactionEndpoint && contextGuardDecision?.enabled
            && !contextGuardDecision.compactionRequest && contextGuardDecision.compactionPaused
            && contextGuardDecision.reasons?.includes('turn_limit')
            && !modelChanged && !compressionChanged && guardOptions.turnWindow?.enabled !== true) {
          const target = Math.max(2, Math.min(500,
            Math.floor((Number(contextGuardDecision.turnLimit) || 85) * 0.6)));
          const allowExcerpts = guardOptions.turnWindow?.allowExcerpts !== false;
          const plan = planLocalWindow(input, {enabled: true, limit: target, foldTo: 0, countBy: 'assistant',
            pinFirst: true, mergeOriginal: !allowExcerpts, allowExcerpts,
            digestBudget: guardOptions.turnWindow?.digestBudget ?? 16000, digestChars: 600});
          if (plan) {
            input.input = plan.input;
            compressionChanged = true;
            compressionMode = 'turn-window';
            stats.plannedWindows = (stats.plannedWindows || 0) + 1;
            stats.contextGuardLocalFolds = (stats.contextGuardLocalFolds || 0) + 1;
            afterRegistration('context-guard-input-trimmed', {requestId, removed: plan.removed,
              kept: input.input.length, folded: plan.folded, mode: plan.mode, omitted: plan.omitted,
              partial: plan.partial, planned: true, fallback: 'compaction-paused'});
          }
        }
        // Buffer only when the model has actual after-content failure evidence
        // (or explicit wildcard) AND this is a long-enough request. Short
        // requests retain incremental streaming; the threshold is configurable.
        if (!preserveOnly && isResponses && !isCompactionEndpoint && (guardScopeMatches || contextGuardDecision.compactionRequest)) {
          let bufferDecision;
          if (contextGuardDecision.compactionRequest) {
            // Hold a compaction response until it is complete so a rejected
            // compaction can still be replaced by the local fallback summary.
            requestBufferMode = 'buffer';
            bufferDecision = {mode: 'buffer', reason: 'compaction-local-fallback',
              turns: contextGuardDecision.turns, minTurns: Number(guardOptions.bufferMinTurns) || 0};
          } else if (bufferMode === 'stream') {
            bufferDecision = contextGuardBufferDecision(requestedModel, contextGuardDecision.turns, guardOptions);
            if (bufferDecision.mode === 'buffer') requestBufferMode = 'buffer';
          } else {
            bufferDecision = {mode: requestBufferMode === 'buffer' ? 'buffer' : 'stream',
              reason: 'global-' + String(bufferMode || 'stream'),
              turns: contextGuardDecision.turns, minTurns: Number(guardOptions.bufferMinTurns) || 0};
          }
          stats.contextGuardBufferDecisions++;
          if (requestBufferMode === 'buffer') stats.contextGuardBufferBufferedSelections++;
          else stats.contextGuardBufferStreamSelections++;
          emit('context-guard-buffer-mode', {requestId, model: requestedModel,
            mode: requestBufferMode === 'buffer' ? 'buffer' : 'stream', reason: bufferDecision.reason,
            turns: bufferDecision.turns, minTurns: bufferDecision.minTurns});
        }
        allowStableCompaction = stableSession && (contextGuardDecision.enabled
          || Boolean(threadId && sessionAffinity?.has(threadId, tenantId)) || hadSessionHeader);
        requestedStream = input?.stream === true;
        if (preserveOnly) {
          // Do not re-serialize, trim, compress or reroute a request that
          // references server-side state. The original bytes are the only
          // representation guaranteed to match that state.
          body = raw;
          // A store-only request has no opaque input reference. Once this
          // session has already proven that its hidden reasoning cannot cross
          // the current resource, strip only that unportable history while
          // keeping the client's store/include choices and all visible turns.
          if (preserveReason === 'store' && isResponses && !isCompactionEndpoint
              && historyRepairActive(repairKey)) {
            try {
              const repaired = filterResponsesRequest(input, 'strip', {allowStoreDegradation: true});
              if (repaired.changed) {
                input = {...input, input: repaired.body.input};
                body = Buffer.from(JSON.stringify(input));
                stats.historyProactiveStrips++;
                stats.removedReasoningItems += repaired.removed;
                stats.removedItemIds += repaired.removedItemIds;
                stats.removedEncryptedParts = (stats.removedEncryptedParts || 0) + (repaired.removedEncrypted || 0);
                emit('history-proactively-degraded', {requestId, removed: repaired.removed,
                  removedItemIds: repaired.removedItemIds, removedEncrypted: repaired.removedEncrypted || 0,
                  filterRoute: shouldFilter ? 'agentrouter' : 'direct',
                  sentItems: Array.isArray(input.input) ? input.input.length : null, preservedState: 'store'});
              }
            } catch {}
          }
          sentItems = Array.isArray(input?.input) ? input.input.length : contextGuardDecision.inputItems;
          stats.statePreservedRequests++;
          emit('state-preserved', {requestId, reason: preserveReason, model: requestedModel,
            filterRoute: shouldFilter ? 'agentrouter' : 'direct', historyTurns: contextGuardDecision.turns,
            inputItems: contextGuardDecision.inputItems, sentItems, nativeCompaction: isCompactionEndpoint,
            sessionBound: stableSession});
          if (isCompactionEndpoint) {
            stats.nativeCompactionRequests++;
            emit('native-compaction-request', {requestId, model: requestedModel,
              historyTurns: contextGuardDecision.turns, inputItems: contextGuardDecision.inputItems,
              sessionBound: stableSession, preserved: true});
          }
        } else if (isCompactionEndpoint) {
          body = privacyChanged ? Buffer.from(JSON.stringify(input)) : raw;
          sentItems = contextGuardDecision.inputItems;
          stats.nativeCompactionRequests++;
          emit('native-compaction-request', {requestId, model: requestedModel,
            historyTurns: contextGuardDecision.turns, inputItems: contextGuardDecision.inputItems, sessionBound: stableSession});
        } else if (shouldFilter) {
          const filtered = filterResponsesRequest(input, historyMode, {allowStableCompaction});
          requestedStream = filtered.body.stream === true;
          sentItems = Array.isArray(filtered.body.input) ? filtered.body.input.length : null;
          // Unchanged lazy requests skip re-serialization entirely. Compression
          // mutates `input` in place before this branch, so `raw` is only safe
          // when neither compression nor the history filter changed anything.
          body = (privacyChanged || compressionChanged || modelChanged || filtered.changed) ? Buffer.from(JSON.stringify(filtered.body)) : raw;
          // Subsequent recovery must start with the exact upstream representation.
          // Retain the client's original state binding separately from store:false.
          input = filtered.body;
          stats.filteredRequests++;
          stats.removedReasoningItems += filtered.removed;
          stats.removedItemIds += filtered.removedItemIds;
          stats.reasoningKept += filtered.kept || 0;
          stats.lastFilteredAt = new Date().toISOString();
          emit('filtered', {requestId, removed: filtered.removed, removedItemIds: filtered.removedItemIds,
            kept: filtered.kept || 0, unchanged: !filtered.changed, mode: historyMode,
            stableCompaction: allowStableCompaction && hasCompactionState(input)});
        } else {
          // AgentRouter model-list bypass skips history filtering, not an
          // already-applied compression result. Dropping back to `raw` here
          // silently discarded CCR markers/instructions while logs claimed
          // they were delivered.
          body = (privacyChanged || compressionChanged || modelChanged) ? Buffer.from(JSON.stringify(input)) : raw;
          if (!preserveOnly && isResponses && !isCompactionEndpoint && !clientBound
              && !contextGuardDecision.compactionRequest && historyRepairActive(repairKey)) {
            try {
              const repaired = filterResponsesRequest(input, 'strip', {allowStableCompaction: false});
              if (repaired.changed) {
                // A direct request cannot carry the non-portable reasoning that
                // already failed on this session. Strip exactly as the proven
                // retry would, but before the first upstream attempt.
                input = {...input, input: repaired.body.input};
                body = Buffer.from(JSON.stringify(input));
                stats.historyProactiveStrips++;
                stats.removedReasoningItems += repaired.removed;
                stats.removedItemIds += repaired.removedItemIds;
                stats.removedEncryptedParts += repaired.removedEncrypted || 0;
                emit('history-proactively-degraded', {requestId, removed: repaired.removed,
                  removedItemIds: repaired.removedItemIds, removedEncrypted: repaired.removedEncrypted || 0,
                  filterRoute: 'direct', sentItems: Array.isArray(input.input) ? input.input.length : null});
              }
            } catch (error) {
              if (!(error instanceof FilterError)) throw error;
            }
          }
          sentItems = Array.isArray(input?.input) ? input.input.length : null;
          stats.bypassedRequests++;
          emit('bypassed', {requestId, model: input?.model || ''});
        }
        requestBytes = body.length;
        if (!isCompactionEndpoint && contextGuardDecision.compactionRequest) {
          stats.nativeCompactionRequests++;
          emit('native-compaction-request', {requestId, model: requestedModel,
            historyTurns: contextGuardDecision.turns, inputItems: contextGuardDecision.inputItems,
            sessionBound: stableSession, reason: 'context_guard_signal'});
        }
        if (contextGuardDecision.shouldSignal === false
            && (contextGuardDecision.reasons.length || contextGuardDecision.compactionPaused)
            && guardOptions.enabled && !contextGuardDecision.compactionRequest) {
          stats.contextGuardSkipped++;
          emit('context-guard-skipped', {requestId, reason: contextGuardDecision.skippedReason || 'not-eligible',
            historyTurns: contextGuardDecision.turns, inputItems: contextGuardDecision.inputItems});
        }
        delete headers['content-encoding'];
        delete headers.expect;
        headers['content-type'] = 'application/json';
        headers['content-length'] = String(body.length);
      }
      if (res.destroyed || req.aborted) return;
      stats.requests++;
      if (!reservedActive) {
        stats.activeRequests++;
        active = true;
      }
      let retries = 0, compactionHttp400Retries = 0, capabilityHttp400Retries = 0, streamLimitRetries = 0;
      let contextFoldRetried = false;
      let phase = 'upstream', authProfileAttempts = 0, activeAuthProfile = null;
      const attemptedAuthProfiles = new Set();
      const retriesByKind = {resource: 0, rateLimit: 0, transport: 0, availability: 0};
      const retryKinds = new Set();
      let everForwarded = false, headerTimeouts = 0;
      const requestLog = (event, data = {}) => emit(event, {requestId, ...data});
      const logIncompleteResponse = (value, source, opening = {}) => {
        const responseValue = value?.response && typeof value.response === 'object' ? value.response : value;
        const details = responseValue?.incomplete_details || value?.incomplete_details;
        const usage = responseValue?.usage || value?.usage;
        const usageSummary = {};
        for (const key of ['input_tokens', 'output_tokens', 'total_tokens']) {
          if (Number.isSafeInteger(usage?.[key]) && usage[key] >= 0) usageSummary[key] = usage[key];
        }
        if (Number.isSafeInteger(usage?.output_tokens_details?.reasoning_tokens)
            && usage.output_tokens_details.reasoning_tokens >= 0) {
          usageSummary.reasoning_tokens = usage.output_tokens_details.reasoning_tokens;
        }
        const reason = String(details?.reason || 'unspecified').replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 80) || 'unspecified';
        const reportedBudget = responseValue?.max_output_tokens ?? opening.budget;
        const modelMatches = typeof responseValue?.model === 'string' && typeof input?.model === 'string'
          ? responseValue.model === input.model : opening.modelMatches;
        requestLog('response-incomplete', {reason, source, usage: Object.keys(usageSummary).length ? usageSummary : null,
          ...(Number.isSafeInteger(reportedBudget) && reportedBudget > 0 ? {reportedBudget} : {}),
          ...(modelMatches !== undefined ? {modelMatches} : {})});
      };
      const onGuardSignal = result => {
        if (result.changed) {
          stats.contextGuardSignals++;
          requestLog('context-guard-signal', {reasons: contextGuardDecision?.reasons || [],
            historyTurns: contextGuardDecision?.turns ?? null, inputItems: contextGuardDecision?.inputItems ?? null,
            actualTokens: result.actualTokens, signalTokens: result.signalTokens});
        } else {
          stats.contextGuardSkipped++;
          requestLog('context-guard-skipped', {reason: result.reason || 'signal_not_applied',
            historyTurns: contextGuardDecision?.turns ?? null, inputItems: contextGuardDecision?.inputItems ?? null});
        }
      };
      const writeLearned = learned => {
        if (!contextGuardLearnedPath) return;
        fs.mkdirSync(path.dirname(contextGuardLearnedPath), {recursive: true});
        const temp = contextGuardLearnedPath + '.tmp';
        fs.writeFileSync(temp, JSON.stringify(learned, null, 2) + '\n', 'utf8');
        fs.renameSync(temp, contextGuardLearnedPath);
      };
      const compactionLearnedModel = () => String(contextGuardDecision?.model || input?.model || '').trim();
      // A deterministic compaction rejection is evidence that the next forced
      // compaction for this window is likely to fail the same way. Remember it
      // so the guard stops injecting synthetic usage for a cooling-off period.
      let compactFailureRecorded = false;
      const recordCompactionFailure = (errorCode, value, httpStatus = null) => {
        if (compactFailureRecorded || !contextGuardDecision?.compactionRequest
            || compactionEvidenceBlocked(value)) return;
        let errorText = '';
        try {
          errorText = value == null ? '' : (typeof value === 'string' ? value : JSON.stringify(value)).slice(0, 4096);
        } catch {}
        // A native compaction request rejected with a generic HTTP 400 is also a
        // compaction failure even when the gateway hides the real reason in
        // "upstream_error".  Observed 2026-12-29: one upstream account returned
        // HTTP 400 {"error":{"type":"upstream_error","message":"Upstream request
        // failed"}} for every native compaction while normal requests on that
        // same account worked.  Retry-once can move to another account; once the
        // retry budget is spent, pause the proactive signal for THIS window so we
        // do not inject the same doomed compaction request on every later turn.
        // Quota/auth/model/business errors remain excluded: they are not evidence
        // that a compaction prompt itself is unsupported.
        const promptRejected = isCompactionRejection(errorCode, errorText);
        const genericCompaction400 = Number(httpStatus) === 400
          && (errorCode === 'upstream_error' || errorCode === 'invalid_request_error');
        if (!promptRejected && !genericCompaction400) return;
        compactFailureRecorded = true;
        if (compactMonitor.failed(compactThreadKey)) {
          stats.compactFailurePauses++;
          requestLog('context-guard-compact-pause',{reason:'compact-failure-limit'});
        }
        if (!contextGuardLearnedPath) return;
        const model = compactionLearnedModel();
        if (!model) return;
        try {
          let learned = {version: 1, models: {}};
          try { learned = JSON.parse(fs.readFileSync(contextGuardLearnedPath, 'utf8')); } catch {}
          if (!learned.compactionFailures || typeof learned.compactionFailures !== 'object'
              || Array.isArray(learned.compactionFailures)) learned.compactionFailures = {};
          const windowKey = contextGuardDecision?.compactionWindowKey || contextWindowKey(input, model, headers, tenantId);
          // Flat map keyed by window hash: two recovering windows of the same
          // model must stay paused independently, and a stale legacy entry
          // keyed by model is migrated on the next failure.
          const previous = Object.values(learned.compactionFailures).find(entry =>
            entry && typeof entry === 'object' && entry.model === model && entry.windowKey === windowKey);
          const legacy = learned.compactionFailures[model];
          const legacyCount = legacy && typeof legacy === 'object' && !legacy.windowKey
            && (legacy.model === undefined || legacy.model === model) ? Number(legacy.failures) || 0 : 0;
          const entry = {
            // A failure belongs to the conversation window whose original
            // context was rejected. Other windows/threads must keep their
            // proactive compaction guard instead of inheriting a model-wide
            // outage. Legacy windowless records are still treated as global.
            model, windowKey,
            failures: Math.max(Number(previous?.failures) || 0, legacyCount) + 1,
            lastErrorCode: String(errorCode || 'unknown').replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 80) || 'unknown',
            observedAt: new Date().toISOString()
          };
          if (genericCompaction400) {
            entry.failureSource = 'generic_http_400';
            entry.httpStatus = Number(httpStatus);
          }
          learned.compactionFailures[windowKey] = entry;
          if (legacy && !legacy.windowKey && (legacy.model === undefined || legacy.model === model)) {
            delete learned.compactionFailures[model];
          }
          writeLearned(learned);
          requestLog('context-guard-compaction-failed', {model,
            errorCode: entry.lastErrorCode, failures: entry.failures, pauseMs: COMPACTION_FAILURE_PAUSE_MS,
            ...(entry.failureSource ? {failureSource: entry.failureSource, httpStatus: entry.httpStatus} : {})});
        } catch {}
      };
      const clearCompactionFailure = () => {
        if (!contextGuardLearnedPath) return;
        const model = compactionLearnedModel();
        if (!model) return;
        try {
          let learned = {version: 1, models: {}};
          try { learned = JSON.parse(fs.readFileSync(contextGuardLearnedPath, 'utf8')); } catch {}
          if (!learned.compactionFailures || typeof learned.compactionFailures !== 'object'
              || Array.isArray(learned.compactionFailures)) return;
          const windowKey = contextGuardDecision?.compactionWindowKey || contextWindowKey(input, model, headers, tenantId);
          // A successful compaction clears the pause for this window (or a
          // legacy model-wide record), never an unrelated window's pause.
          let changed = false;
          for (const [key, entry] of Object.entries(learned.compactionFailures)) {
            if (!entry || typeof entry !== 'object') continue;
            const sameWindow = entry.windowKey === windowKey
              && (entry.model === undefined || entry.model === model);
            const legacyModel = key === model && !entry.windowKey
              && (entry.model === undefined || entry.model === model);
            if (sameWindow || legacyModel) { delete learned.compactionFailures[key]; changed = true; }
          }
          if (!changed) return;
          writeLearned(learned);
          requestLog('context-guard-compaction-recovered', {model});
        } catch {}
      };
      const recordCompactionCompleted = usage => {
        // Track across Codex window changes only when there is an explicit
        // thread/session. Never store its cleartext value or the prompt.
        if (compactThreadKey && contextGuardDecision?.enabled && input?.model===contextGuardDecision.model) {
          const alert = compactMonitor.note(compactThreadKey,contextGuardDecision.compactionRequest,
            usage?.input_tokens,Math.min(contextGuardDecision.signalTokens-1,contextGuardDecision.hardContextTokens
              ? Math.floor(contextGuardDecision.hardContextTokens*0.9) : Infinity));
          if (alert) {
            stats.rapidRefills++;
            requestLog('context-guard-rapid-refill', alert);
          }
        }
        if (!contextGuardDecision?.compactionRequest) return;
        stats.nativeCompactionCompleted++;
        requestLog('native-compaction-completed', {historyTurns: contextGuardDecision.turns,
          inputItems: contextGuardDecision.inputItems, status: 'completed'});
        clearCompactionFailure();
      };
      let bufferLearningAttempted = false;
      const learnBufferedModel = evidence => {
        // `requestedModel` is block-scoped inside the isResponses parsing block.
        // Read the request-scoped input model here (it also reflects overflow).
        const learnedModel = String(input?.model || '').trim();
        if (bufferLearningAttempted || !contextGuardLearnedPath || !learnedModel) return;
        bufferLearningAttempted = true;
        try {
          let learned = {version: 1, models: {}};
          try { learned = JSON.parse(fs.readFileSync(contextGuardLearnedPath, 'utf8')); } catch {}
          if (!Array.isArray(learned.bufferAlwaysModels)) learned.bufferAlwaysModels = [];
          if (learned.bufferAlwaysModels.includes('*')) return;
          if (!learned.bufferAlwaysModels.includes(learnedModel)) learned.bufferAlwaysModels.push(learnedModel);
          if (!learned.bufferAlwaysEvidence || typeof learned.bufferAlwaysEvidence !== 'object'
              || Array.isArray(learned.bufferAlwaysEvidence)) learned.bufferAlwaysEvidence = {};
          learned.bufferAlwaysEvidence[learnedModel] = {
            observedAt: new Date().toISOString(),
            source: 'post-content-retryable-error',
            kind: evidence.kind,
            errorCode: evidence.errorCode
          };
          fs.mkdirSync(path.dirname(contextGuardLearnedPath), {recursive: true});
          const temp = contextGuardLearnedPath + '.tmp';
          fs.writeFileSync(temp, JSON.stringify(learned, null, 2) + '\n', 'utf8');
          fs.renameSync(temp, contextGuardLearnedPath);
          requestLog('context-guard-buffer-learned', {model: learnedModel, mode: 'always',
            source: 'post-content-retryable-error', kind: evidence.kind, errorCode: evidence.errorCode});
        } catch {}
      };
      // Learn conservative per-model/per-account hard limits from a rejection.
      // Used by both HTTP 4xx and pre-content SSE response.failed errors; the
      // latter are how the upstream currently reports session_turn_limit_exceeded.
      const learnObservedLimit = (value, responseHeaders = {}) => {
        if (!contextGuardLearnedPath) return null;
        try {
          const observed = observedLimitPolicy(String(input?.model || ''), value);
          if (!observed) return null;
          let learned = {version: 1, models: {}};
          try { learned = JSON.parse(fs.readFileSync(contextGuardLearnedPath, 'utf8')); } catch {}
          if (!learned.models || typeof learned.models !== 'object' || Array.isArray(learned.models)) learned.models = {};
          // A retry may land on another channel. Only this response can
          // attribute a rejection to a particular channel.
          const accountFingerprint = extractAccountFingerprint(responseHeaders);
          let savedRule;
          if (accountFingerprint) {
            if (!learned.accounts || typeof learned.accounts !== 'object' || Array.isArray(learned.accounts)) learned.accounts = {};
            const byModel = learned.accounts[accountFingerprint] && typeof learned.accounts[accountFingerprint] === 'object'
              && !Array.isArray(learned.accounts[accountFingerprint])
              ? learned.accounts[accountFingerprint] : {};
            savedRule = mergeObservedLimitRule(byModel[observed.model], observed);
            savedRule.accountFingerprint = accountFingerprint;
            byModel[observed.model] = savedRule;
            learned.accounts[accountFingerprint] = byModel;
          } else {
            // A response without channel evidence is useful to this window,
            // but cannot establish a global limit for all routes of the model.
            const windowKey = contextGuardDecision?.compactionWindowKey || contextWindowKey(input,observed.model,headers,tenantId);
            if (!learned.windows || typeof learned.windows !== 'object' || Array.isArray(learned.windows)) learned.windows = {};
            const previous = learned.models[observed.model];
            const prior = learned.windows[windowKey] || (previous?.scope === 'window' ? previous.legacy : previous);
            savedRule = mergeObservedLimitRule(prior, observed);
            learned.windows[windowKey] = savedRule;
            learned.models[observed.model] = {...savedRule, scope:'window',
              legacy:previous?.scope === 'window' ? previous.legacy : previous};
            const keys = Object.keys(learned.windows);
            if (keys.length > LEARNED_WINDOW_LIMIT) {
              keys.sort((a,b)=>Date.parse(learned.windows[b]?.observedAt) - Date.parse(learned.windows[a]?.observedAt));
              for (const key of keys.slice(LEARNED_WINDOW_LIMIT)) delete learned.windows[key];
            }
          }
          writeLearned(learned);
          requestLog('context-guard-learned', {model: observed.model,
            accountFingerprint: accountFingerprint || null, scope: accountFingerprint ? 'channel' : 'window',
            hardTurnLimit: savedRule.hardTurnLimit ?? null,
            hardInputItemLimit: savedRule.hardInputItemLimit ?? null,
            hardContextTokens: savedRule.hardContextTokens ?? null,
            turnLimit: savedRule.turnLimit ?? null,
            inputItemLimit: savedRule.inputItemLimit ?? null});
          return observed;
        } catch { return null; }
      };
      // Learn explicit upstream limits for future in-scope turns. A hard
      // session-turn rejection may rotate only the upstream session identifier
      // for stateless guard-enabled requests while preserving the client thread
      // and visible history. Bound/stateful requests are never rotated. Keep
      // the input-item compatibility path limited to a stated hard cap.
      const boundRequest = () => clientBound;
      const hasGeneratedContent = value => [value, value?.response, value?.error, value?.response?.error].some(v => v && (
        ['completed','incomplete'].includes(v.status) || ['response.completed','response.incomplete'].includes(v.type)
        || v.item || v.output?.length || v.choices?.length || v.tool_calls?.length || v.output_text || v.delta
        || v.function_call || v.tool_call || v.refusal || v.result || v.part
        || v.required_action != null || v.incomplete_details != null || v.status==='requires_action'
        || v.usage?.output_tokens > 0 || v.usage?.completion_tokens > 0));
      // A wrapper is compatible with a pre-generation refusal only if it is
      // exactly the known empty-detail Sub2API form. A qualifier (including
      // nested output, usage, a parameter or a second error) is not generic.
      const maskedRejection = (value, response) => {
        if (response.statusCode!==400 || everForwarded || boundRequest() || !value ||
            nonRetryableBusiness(value) || hasGeneratedContent(value) ||
            imageReplayOccurred(response) || imageWorker ||
            Object.keys(value).some(key=>key!=='error')) return false;
        const detail=value.error;
        return detail && typeof detail==='object' && !Array.isArray(detail) &&
          Object.keys(detail).every(k=>['code','type','message'].includes(k)) &&
          [detail.type,detail.code].every(v=>v==null || v==='upstream_error') &&
          [detail.type,detail.code].includes('upstream_error') &&
          /^Upstream request failed\.?$/i.test(String(detail.message||'').trim());
      };
      // Explicit account-capability 400s are deterministic for the account that
      // produced them, but another account in the pool may accept the same
      // request.  Only use this for non-text requests on a text-only account
      // and for an account that lacks the requested source model; ordinary
      // invalid-parameter, auth and quota 400s keep their own handling.
      const accountCapabilityReason = (diagnostic, value) => {
        if (terminalRejectionEvidence(value, true)) return null;
        const detail = value?.error || value?.response?.error || value;
        const message = typeof detail === 'string' ? detail : String(detail?.message || '');
        if (diagnostic?.kind === 'inputUnsupported' && requestHasNonText) {
          // Mixed image-size/quota/policy evidence is not a pure capability
          // rejection; keep the original response instead of guessing.
          if (/quota|billing|(?:image|file|audio)[^\n]{0,80}(?:size|limit|exceed|bytes?|\bmb\b)|content[ _-]?(?:policy|filter)|safety|too many requests/i.test(message)) return null;
          return 'nontext-input';
        }
        if (diagnostic?.code === 'source_model_unavailable') {
          if (/quota|billing|invalid_api_key|authentication|permission|forbidden/i.test(message)) return null;
          return 'model-unavailable';
        }
        return null;
      };
      const observedUnavailableModel = () => {
        const model = String(input?.model || '').trim();
        if (!model || typeof getObserverState !== 'function') return false;
        try {
          const state = getObserverState();
          const channels = state && state.channels && typeof state.channels === 'object'
            ? Object.values(state.channels) : [];
          return channels.some(channel => Array.isArray(channel?.unavailableModels)
            && channel.unavailableModels.includes(model));
        } catch { return false; }
      };
      const emergencyFoldOptions = () => {
        const options = guardOptions.turnWindow
          && Object.prototype.hasOwnProperty.call(guardOptions.turnWindow, 'allowExcerpts')
          ? guardOptions.turnWindow : {...(guardOptions.turnWindow || {}), allowExcerpts: true};
        return {...options, losslessTranscript: true};
      };
      // A hard context/turn rejection before any output may be recoverable by
      // folding the oldest complete turns. Reuse the standalone planner's safe
      // history gates (opaque/encrypted items, tool pairing, stateful bodies,
      // media preservation) instead of rewriting arbitrary history here.
      const attemptContextFold = (kind, diagnostic, observed, value, unsafe) => {
        if (contextFoldRetried || isCompactionEndpoint || contextGuardDecision?.compactionRequest) return null;
        if (!Array.isArray(input?.input) || everForwarded || unsafe || stopped || res.destroyed
            || retries >= MAX_RETRIES || Date.now() >= deadlineAt || boundRequest()
            || replayBlocked(upstreamResponse) || hasGeneratedContent(value)) return null;
        const currentTurns = Math.max(2, Number(contextGuardDecision?.turns) || 2);
        let target = Math.max(2, Math.min(500, Math.ceil(currentTurns / 2)));
        let contextTokens = 0, pressure = false;
        let replyCeiling = 0;
        if (kind === 'context_length_exceeded') {
          const cap = Number.isSafeInteger(diagnostic.hardContextTokens) && diagnostic.hardContextTokens > 0
            ? diagnostic.hardContextTokens
            : (Number.isSafeInteger(diagnostic.nearK) && diagnostic.nearK > 0 ? diagnostic.nearK * 1024 : 0);
          if (cap > 0) {
            const requested = !diagnostic.nearK && Number.isSafeInteger(input.max_output_tokens) && input.max_output_tokens > 0
              ? input.max_output_tokens : 0;
            contextTokens = Math.min(cap - requested, Math.max(1024, Math.floor(cap * (diagnostic.nearK ? 0.72 : 0.8))));
            if (contextTokens < 1) return null;
          }
          pressure = true;
        } else if (kind === 'session_turn_limit_exceeded') {
          const hard = Number.isSafeInteger(diagnostic.hardTurnLimit) && diagnostic.hardTurnLimit > 0
            ? diagnostic.hardTurnLimit
            : (Number.isSafeInteger(observed?.hardTurnLimit) && observed.hardTurnLimit > 0 ? observed.hardTurnLimit : 0);
          replyCeiling = hard;
          if (hard > 0) target = Math.max(2, Math.floor(hard * 0.45));
        }
        target = Math.min(target, currentTurns - 1);
        if (target < 2) return null;
        const allowExcerpts = guardOptions.turnWindow?.allowExcerpts !== false;
        const countBy = diagnostic?.countBy === 'assistant' || kind === 'session_turn_limit_exceeded'
          ? 'assistant' : 'user';
        const plan = planLocalWindow(input, {enabled: true, limit: target, foldTo: 0, countBy,
          contextTokens, pinFirst: true, mergeOriginal: !allowExcerpts, allowExcerpts,
          digestBudget: guardOptions.turnWindow?.digestBudget ?? 16000, digestChars: 600});
        if (!plan) return null;
        // The window uses whole turns and a sticky cut. Verify the actual output
        // before changing the request or spending the only safe retry.
        const foldedBody = {...input, input:plan.input};
        if (replyCeiling && historyReplies(foldedBody) + 1 > replyCeiling) return null;
        if (contextTokens) {
          const {estimatedInput,parseTurns} = require('./turn-window/turn-window.core.js');
          const parsed = parseTurns('responses',foldedBody,countBy);
          if (!parsed || estimatedInput(foldedBody,parsed) > contextTokens) return null;
        }
        input.input = plan.input;
        body = Buffer.from(JSON.stringify(input));
        headers['content-length'] = String(body.length);
        contextFoldRetried = true;
        retries++;
        stats.contextGuardLocalFolds = (stats.contextGuardLocalFolds || 0) + 1;
        if (pressure && contextGuardDecision && !contextGuardDecision.compactionPaused) {
          // The response to this folded retry is still a safe point to ask
          // Codex to compact natively (the local fallback covers no-compact
          // accounts). This makes a near-window signal actionable.
          contextGuardDecision.shouldSignal = true;
          contextGuardDecision.continuitySignal = true;
          contextGuardDecision.signalAttempted = false;
          if (!Array.isArray(contextGuardDecision.reasons)) contextGuardDecision.reasons = [];
          if (!contextGuardDecision.reasons.includes('continuity_fold')) contextGuardDecision.reasons.push('continuity_fold');
        }
        requestLog('context-guard-local-fold', {retry: retries, trigger: kind, removed: plan.removed,
          folded: plan.folded, mode: plan.mode, omitted: plan.omitted, partial: plan.partial,
          kept: input.input.length, targetTurns: target,
          ...(contextTokens ? {contextTokens} : {}), ...(diagnostic.nearK ? {nearK: diagnostic.nearK} : {}),
          pressureSignal: pressure});
        return 'folded';
      };
      // v58 lets buffer-mode callers pass the v56 replay proof for generated,
      // undelivered output; without it, only content-free failures rotate.
      const trySessionRotation = (value, responseHeaders = {}, unsafe = false,
          replayableGenerated = false, options = {}) => {
        const allowWithoutGuard = options.allowWithoutGuard === true;
        const countRetry = options.countRetry !== false;
        const repeat = options.repeat === true;
        const reason = options.reason || 'session_turn_limit_exceeded';
        if ((!contextGuardDecision?.enabled && !allowWithoutGuard) || preserveOnly || boundRequest()
            || (sessionRotated && !repeat) || !sessionRotationKey) return false;
        if (!isResponses || isCompactionEndpoint || contextGuardDecision.compactionRequest
            || everForwarded || stopped || res.destroyed) return false;
        // Buffer mode may already hold provider output that was never delivered.
        // The SSE caller passes the same v56 safety proof used for generic
        // buffered recovery; without that proof, generated content or any
        // unsafe frame still blocks rotation.
        const generatedReplayAllowed = replayableGenerated && requestBufferMode === 'buffer'
          && !everForwarded;
        if ((unsafe || hasGeneratedContent(value)) && !generatedReplayAllowed) return false;
        if (replayBlocked(upstreamResponse) || (!options.ignoreRetryBudget && retries >= MAX_RETRIES)
            || Date.now() >= deadlineAt) return false;
        // A new upstream session cannot validate old encrypted reasoning. Strip
        // only hidden/unportable history; visible messages and tool pairs stay.
        let stripped;
        try {
          stripped = filterResponsesRequest(input, 'strip', {allowStoreDegradation: false});
        } catch { return false; }
        if (stripped.preserved) return false;
        let nextInput = input;
        if (!shouldFilter) {
          if (stripped.removed || stripped.removedItemIds || stripped.removedEncrypted) {
            nextInput = {...input, input: stripped.body.input};
          }
        } else nextInput = stripped.body;
        const fresh = 'cpa-rotated-' + randomBytes(20).toString('hex');
        sessionRotated = true;
        input = nextInput;
        body = Buffer.from(JSON.stringify(input));
        headers['content-length'] = String(body.length);
        requestBytes = body.length;
        for (const name of SESSION_HEADER_NAMES) {
          if (headers[name] !== undefined) headers[name] = fresh;
        }
        headers.session_id = fresh;
        headers['session-id'] = fresh;
        sessionRotations.delete(sessionRotationKey);
        sessionRotations.set(sessionRotationKey, fresh);
        while (sessionRotations.size > SESSION_ROTATION_LIMIT) {
          sessionRotations.delete(sessionRotations.keys().next().value);
        }
        if (rotationStoreKey && sessionAffinity) {
          try { sessionAffinity.set(rotationStoreKey, fresh, tenantId); } catch {}
        }
        if (sessionThreadId && sessionAffinity) {
          try { sessionAffinity.set(sessionThreadId, fresh, tenantId); } catch {}
        }
        if (reason === 'session_turn_limit_exceeded') {
          stats.contextGuardSessionRotations = (stats.contextGuardSessionRotations || 0) + 1;
        } else {
          stats.availabilitySessionRotations = (stats.availabilitySessionRotations || 0) + 1;
        }
        stats.removedReasoningItems += stripped.removed;
        stats.removedItemIds += stripped.removedItemIds;
        stats.removedEncryptedParts = (stats.removedEncryptedParts || 0) + (stripped.removedEncrypted || 0);
        if (countRetry) retries++;
        requestLog(reason === 'session_turn_limit_exceeded'
          ? 'context-guard-session-rotated' : 'availability-session-rotated', {reason,
          removed: stripped.removed, removedItemIds: stripped.removedItemIds,
          removedEncrypted: stripped.removedEncrypted || 0});
        return true;
      };
      // A 200 SSE capacity failure can leave Sub2API's sticky session pinned to
      // the failing account. Its EWMA error rate starts at 0.2 after one
      // failure, below the default 0.5 escape threshold, so retrying with the
      // same identity can replay the same bad channel. Rotate the synthetic
      // upstream session on each capacity retry so selection re-enters the
      // multi-account pool; strip hidden history only as already required for
      // any cross-account rotation.
      const rotateCapacitySession = (value, response, unsafe, replayableGenerated, diagnostic) => {
        const code = diagnostic?.code;
        if (diagnostic?.kind !== 'availability'
            || !['request_body_buffering_capacity', 'upstream_overloaded'].includes(code)) return false;
        return trySessionRotation(value, response?.headers, unsafe, replayableGenerated,
          {allowWithoutGuard: true, countRetry: false, repeat: true, ignoreRetryBudget: true, reason: code});
      };
      const prepareContextLimitRecovery = (diagnostic, value, responseHeaders = {}, unsafe = false,
          replayableGenerated = false) => {
        if (terminalRejectionEvidence(value, true)) return null;
        const observed = learnObservedLimit(value, responseHeaders);
        if (!isResponses || !diagnostic) return null;
        if (diagnostic.code === 'context_length_exceeded') {
          const folded = attemptContextFold('context_length_exceeded', diagnostic, observed, value, unsafe);
          requestLog('context-guard-token-rejected',{hardContextTokens: diagnostic.nearK ? null : diagnostic.hardContextTokens,
            ...(diagnostic.nearK ? {softContextTokens: diagnostic.nearK * 1024, nearK: diagnostic.nearK} : {}),
            retryable: Boolean(folded), ...(folded ? {localFold: true} : {})});
          return folded;
        }
        if (diagnostic.code === 'session_turn_limit_exceeded') {
          stats.contextGuardLimitRejections = (stats.contextGuardLimitRejections || 0) + 1;
          const rotated = trySessionRotation(value, responseHeaders, unsafe, replayableGenerated);
          if (rotated) {
            requestLog('context-guard-limit-rejected', {model: String(input?.model || ''),
              hardTurnLimit: diagnostic.hardTurnLimit ?? observed?.hardTurnLimit ?? null,
              retryable: true, sessionRotated: true});
            return 'rotated';
          }
          if (sessionRotated) {
            // The one allowed upstream-session rotation already happened and
            // the replacement session was still rejected. Do not now fold away
            // older visible turns: preserve the client's conversation and let
            // the upstream rejection surface after the bounded retry.
            requestLog('context-guard-limit-rejected', {model: String(input?.model || ''),
              hardTurnLimit: diagnostic.hardTurnLimit ?? observed?.hardTurnLimit ?? null,
              retryable: false, sessionRotated: true, rotationExhausted: true});
            return null;
          }
          const folded = attemptContextFold('session_turn_limit_exceeded', diagnostic, observed, value, unsafe);
          requestLog('context-guard-limit-rejected', {model: String(input?.model || ''),
            hardTurnLimit: diagnostic.hardTurnLimit ?? observed?.hardTurnLimit ?? null,
            retryable: Boolean(folded), ...(folded ? {localFold: true} : {})});
          return folded;
        }
        if (!isCompactionEndpoint && diagnostic.code === 'input_item_limit_exceeded'
            && !everForwarded && !stopped && !res.destroyed && retries < MAX_RETRIES && Date.now() < deadlineAt
            && !unsafe && !replayBlocked(upstreamResponse) && !boundRequest() && !hasGeneratedContent(value)
            && Array.isArray(input?.input) && !inputItemsTrimmed) {
          const originalItemCount = input.input.length;
          const hardItemLimit = diagnostic.hardInputItemLimit;
          let stripped = null;
          try {
            stripped = filterResponsesRequest(input, 'strip', {allowStoreDegradation: false});
          } catch {}
          const hiddenStripped = Boolean(stripped && !stripped.preserved && stripped.body
            && Array.isArray(stripped.body.input));
          const base = hiddenStripped
            ? (shouldFilter ? stripped.body : {...input, input: stripped.body.input})
            : input;
          const recovered = hiddenStripped && base.input.length < hardItemLimit
            ? {input: base.input, folded: 0, mode: 'hidden-strip', omitted: 0, partial: 0}
            : foldRejectedItems(base, hardItemLimit, emergencyFoldOptions());
          if (recovered) {
            inputItemsTrimmed = true;
            retries++;
            input = {...base, input: recovered.input};
            body = Buffer.from(JSON.stringify(input));
            headers['content-length'] = String(body.length);
            if (hiddenStripped) {
              stats.removedReasoningItems += stripped.removed;
              stats.removedItemIds += stripped.removedItemIds;
              stats.removedEncryptedParts += stripped.removedEncrypted || 0;
            }
            stats.contextGuardInputTrims = (stats.contextGuardInputTrims || 0) + 1;
            requestLog('context-guard-input-trimmed', {retry:retries,
              removed: originalItemCount - input.input.length, kept: input.input.length,
              folded: recovered.folded, mode: recovered.mode, omitted: recovered.omitted, partial: recovered.partial,
              hiddenStripped, hiddenReasoningRemoved: hiddenStripped ? stripped.removed : 0,
              hiddenEncryptedRemoved: hiddenStripped ? (stripped.removedEncrypted || 0) : 0});
            return 'trimmed';
          }
        }
        return null;
      };
      const filterRoute = isResponses ? (shouldFilter ? 'agentrouter' : 'direct') : 'non-responses';
      // Non-POST allowed paths (compact GET probes) are still observed by the
      // dashboard. Attribute them to their opaque tenant before any event is
      // emitted, using the same header-derived identity as Responses POSTs.
      if (!isResponses && typeof getTenantId === 'function') {
        try {
          const scoped = await getTenantId({headers, input, req});
          if (typeof scoped === 'string' && scoped.trim()) tenantId = scoped.trim();
        } catch {}
        if (tenantId && typeof onTenantResolved === 'function') {
          try { onTenantResolved({requestId, tenantId}); } catch {}
        }
      }
      if (isResponses) {
        stats.lastRoute = filterRoute;
        stats.lastModel = String(input?.model || '');
        if (filterRoute === 'agentrouter') stats.agentrouterRequests++;
        else if (filterRoute === 'direct') stats.directRequests++;
        else stats.otherRequests++;
      }
      requestLog('request-started', {streaming: requestedStream, maxRetries: MAX_RETRIES, retryLimits: RETRY_LIMITS,
        deadlineMs, model: isResponses ? input?.model : undefined,
        maxOutputTokens: Number.isSafeInteger(input?.max_output_tokens) ? input.max_output_tokens : null,
        filterRoute, requestBytes, ...(preserveOnly ? {preserved: preserveReason} : {}),
        context: contextGuardDecision ? {turns: contextGuardDecision.turns, inputItems: contextGuardDecision.inputItems,
          originalBytes, sentItems, windowRequests: contextGuardAttempts?.requests ?? null,
          turnLimit: contextGuardDecision.turnLimit, inputItemLimit: contextGuardDecision.inputItemLimit,
          enabled: contextGuardDecision.enabled, compaction: contextGuardDecision.compactionRequest} : null,
        nativeCompaction: isCompactionEndpoint || Boolean(contextGuardDecision?.compactionRequest)});
      for (const [event,data] of preprocessing) emit(event,data);
      progressTimer = setInterval(() => requestLog('request-progress', {
        phase, retries, maxRetries: MAX_RETRIES,
        elapsedMs: Date.now() - startedAt, remainingMs: Math.max(0, deadlineMs - (Date.now() - startedAt))
      }), 15000);
      const deadlineAt = Date.now() + deadlineMs;
      let disposeAttempt = () => {};
      const startHeartbeat = () => {
        if (!requestedStream || heartbeatTimer) return;
        const beat = () => {
          if (stopped || res.destroyed) return;
          if (!res.headersSent) {
            res.writeHead(200, {'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache'});
            res.flushHeaders();
          }
          res.write('event: response.in_progress\ndata: '
            + JSON.stringify({type: 'response.in_progress', response: {id: 'resp_filter_' + requestId,
              object: 'response', status: 'in_progress', output: []}}) + '\n\n');
        };
        heartbeatTimer = setInterval(beat, heartbeatMs);
      };
      const stopHeartbeat = () => { clearInterval(heartbeatTimer); heartbeatTimer = null; };
      // A heartbeat already committed this request to SSE. A strict Responses
      // reader needs a terminal response.failed carrying the real provider error.
      // Keep the flat error event for existing non-Codex stream consumers.
      const strictResponses = isResponses && (/(?:^|[^a-z0-9])codex(?:$|[^a-z0-9])/i.test(
        String(req.headers.originator || '') + ' ' + String(req.headers['user-agent'] || '')) ||
        Object.keys(req.headers).some(key=>key.startsWith('x-codex-')));
      const endStreamError = (detail, fallback = 'Upstream request failed.', headers = {}) => {
        const failure = typeof detail === 'string' ? {message:detail}
          : detail && typeof detail === 'object' && !Array.isArray(detail) ? detail : {};
        // Validate independently: an unreadable message must not erase a valid error code.
        const errorType = typeof failure.type === 'string' && failure.type.trim() || 'upstream_error';
        const code = Number.isFinite(failure.code) ? String(failure.code)
          : typeof failure.code === 'string' && failure.code.trim() || errorType;
        const errorMessage = typeof failure.message === 'string' && failure.message.trim() ? failure.message : fallback;
        // A heartbeat committed HTTP 200. Convey only validated scheduling hints
        // on the one terminal event. Never expose response headers or cookies.
        const retryHints = {};
        if (retries>0 || String(headers[upstreamBuild.replay?.veto] || '').trim().toLowerCase() === 'false') {
          retryHints.retryable = false;
        } else if (headers['x-cpa-image-retried'] === '1' || headers['x-cpa-body-retried'] === '1') {
          retryHints.retryable = false;
        } else {
          const floor = Math.ceil(serverWaitMs(headers));
          if (Number.isSafeInteger(floor) && floor > 0) retryHints.retry_after_ms = floor;
          else if (floor > 0) retryHints.retryable = false;
        }
        if (strictResponses) {
          const error = {type:errorType,code,message:errorMessage,...retryHints};
          if (typeof failure.param === 'string') error.param = failure.param;
          res.end('event: response.failed\ndata: ' + JSON.stringify({type:'response.failed',response:{
            id:'resp_filter_' + requestId, object:'response', status:'failed', output:[], error}}) + '\n\n');
        } else {
          res.end('event: error\ndata: ' + JSON.stringify({...failure,type:'error',code,message:errorMessage,...retryHints}) + '\n\n');
        }
      };
      const localSse = (event, data) => 'event: ' + event + '\ndata: ' + JSON.stringify(data) + '\n\n';
      const compactionEvidenceBlocked = value => {
        if (terminalRejectionEvidence(value, true)) return true;
        const queue = [value];
        for (let index=0; index<queue.length; index++) {
          if (index>=64) return true;
          const node = queue[index];
          if (!node || typeof node !== 'object') continue;
          if (Array.isArray(node)) {
            if (node.length>64) return true;
            queue.push(...node);
            continue;
          }
          if (hasGeneratedContent(node) || node.incomplete_details != null || node.required_action != null
              || ['cancelled','canceled','requires_action'].includes(node.status)
              || /^response\.(?:done|cancelled|canceled|output_|content_part|function_call|custom_tool|[a-z_]+_call\.)/.test(node.type)) return true;
          for (const key of ['response','error','errors','cause','detail','details','inner_error','codex_error_info']) {
            if (node[key] && typeof node[key] === 'object') queue.push(node[key]);
          }
        }
        return false;
      };
      const fallbackBlockedByAuthOrQuota = (response, errorBody) => {
        if ([401, 402, 403, 429].includes(Number(response?.statusCode))) return true;
        let detail = null;
        let text;
        try { text = decodeBody(errorBody, response?.headers?.['content-encoding'], ERROR_LIMIT).toString('utf8').trim(); }
        catch { return true; }
        try { detail = JSON.parse(text); }
        catch {
          // An unreadable envelope or a framed response may conceal output or a second rejection.
          if (/^[\[{]|^(?:data|event)\s*:/m.test(text) || text.includes('\uFFFD')) return true;
          detail = text;
        }
        if (compactionEvidenceBlocked(detail)) return true;
        const parts = [detail?.error, detail?.response?.error, typeof detail === 'string' ? detail : '',
          detail?.error?.message, detail?.response?.error?.message].filter(Boolean)
          .map(value => typeof value === 'string' ? value : JSON.stringify(value)).join(' ');
        return /invalid_api_key|authentication_error|permission_denied|unauthorized|forbidden|insufficient_quota|quota|billing|balance|credit|额度|配额/i.test(parts);
      };
      // A rejected native compaction must not end the Codex session. Codex
      // installs an ordinary assistant message as replacement history, so a
      // bounded extractive summary of the existing conversation can keep the
      // original thread alive when an account/model has no compaction support.
      // Never do this after output was delivered, and never mask an explicit
      // credential/quota rejection as a successful upstream compaction.
      const tryLocalCompactionFallback = (response, errorBody, source = 'http-error') => {
        if (preserveOnly || !contextGuardDecision?.compactionRequest || everForwarded
            || res.writableEnded || res.destroyed) return false;
        const alreadyStreaming = res.headersSent;
        if (alreadyStreaming && (!requestedStream || isCompactionEndpoint)) return false;
        if (fallbackBlockedByAuthOrQuota(response, errorBody)) return false;
        let summary;
        try { summary = localCompactionSummary(input, {digestBudget: 12000}); } catch { summary = null; }
        if (!summary || summary.turns < 2) return false;
        const now = Math.floor(Date.now() / 1000);
        const responseId = 'resp_local_compact_' + requestId;
        const itemId = 'msg_local_compact_' + requestId;
        const item = {id: itemId, type: 'message', role: 'assistant', status: 'completed',
          phase: 'final_answer', content: [{type: 'output_text', text: summary.text, annotations: []}]};
        const summaryTokens = Math.max(1, Math.ceil(summary.text.length / 4));
        const usage = {input_tokens: summaryTokens, output_tokens: summaryTokens, total_tokens: summaryTokens * 2};
        const responseValue = {id: responseId, object: 'response', created_at: now, status: 'completed',
          model: String(input?.model || ''), output: [item], usage};
        outcome = 'success';
        everForwarded = true;
        stopHeartbeat();
        stats.nativeCompactionLocalFallbacks++;
        requestLog('native-compaction-local-fallback', {source: source,
          slot: isCompactionEndpoint ? 'compact-endpoint' : 'compaction-prompt',
          reason: 'upstream-compaction-unavailable', turns: summary.turns, excerpts: summary.excerpts,
          omitted: summary.omitted, partial: summary.partial, mode: summary.mode,
          streaming: requestedStream && !isCompactionEndpoint});
        try { clearCompactionFailure(); } catch {}
        if (isCompactionEndpoint) {
          res.writeHead(200, {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'});
          res.end(JSON.stringify({id: responseId, object: 'response', created_at: now,
            status: 'completed', output: [item], usage}));
          return true;
        }
        if (requestedStream) {
          if (!alreadyStreaming) {
            res.writeHead(200, {'content-type': 'text/event-stream; charset=utf-8',
              'cache-control': 'no-cache', 'connection': 'keep-alive'});
          }
          res.end(
            (alreadyStreaming ? '' : localSse('response.created', {type: 'response.created', response: {...responseValue, status: 'in_progress', output: []}})
              + localSse('response.in_progress', {type: 'response.in_progress', response: {...responseValue, status: 'in_progress', output: []}}))
            + localSse('response.output_item.added', {type: 'response.output_item.added', output_index: 0,
              item: {...item, status: 'in_progress', content: []}})
            + localSse('response.content_part.added', {type: 'response.content_part.added', item_id: itemId,
              output_index: 0, content_index: 0, part: {type: 'output_text', text: '', annotations: []}})
            + localSse('response.output_text.delta', {type: 'response.output_text.delta', item_id: itemId,
              output_index: 0, content_index: 0, delta: summary.text})
            + localSse('response.output_text.done', {type: 'response.output_text.done', item_id: itemId,
              output_index: 0, content_index: 0, text: summary.text})
            + localSse('response.content_part.done', {type: 'response.content_part.done', item_id: itemId,
              output_index: 0, content_index: 0, part: {type: 'output_text', text: summary.text, annotations: []}})
            + localSse('response.output_item.done', {type: 'response.output_item.done', output_index: 0, item})
            + localSse('response.completed', {type: 'response.completed', response: responseValue}));
          return true;
        }
        res.writeHead(200, {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'});
        res.end(JSON.stringify(responseValue));
        return true;
      };
      const finishError = (response, errorBody, compactVeto = false) => {
        if (bodyRetryDispatched) {
          response = {statusCode:response.statusCode,headers:{...response.headers,'x-cpa-body-retried':'1','x-should-retry':'false'}};
        }
        if (imageRetryDispatched && response.headers?.['x-cpa-image-retried'] !== '1') {
          response = {statusCode:response.statusCode,headers:{...response.headers,'x-cpa-image-retried':'1'}};
        }
        if (!compactVeto && tryLocalCompactionFallback(response, errorBody, 'upstream-error')) return;
        // A second filter must not restart an already spent allowance or lose
        // a terminal decision hidden by an HTTP/SSE envelope conversion.
        if (isResponses && (retries>0 || compactVeto || everForwarded || vetoRetry(upstreamResponse))) {
          response={statusCode:response.statusCode,headers:{...response.headers,[upstreamBuild.replay.veto]:'false'}};
        }
        outcome = 'failed';
        stopHeartbeat();
        if (res.headersSent) {
          let error;
          try { error = JSON.parse(decodeBody(errorBody, response.headers['content-encoding'], ERROR_LIMIT)); }
          catch { error = {error: {type: 'upstream_error', message: 'Upstream returned HTTP ' + response.statusCode}}; }
          const detail = error?.error ?? error?.response?.error ?? error;
          endStreamError(detail, 'Upstream returned HTTP ' + response.statusCode, response.headers);
        } else {
          res.writeHead(response.statusCode, cleanHeaders(response.headers));
          res.end(errorBody);
        }
      };
      // Lazy history: keep reasoning continuity until the upstream itself reports
      // the cross-resource error; only then retry with the v10 stripped body.
      let degraded = false;
      const maybeDegrade = () => {
        // A directly routed Responses request may also contain historical
        // reasoning tied to a different resource. Never change the first
        // attempt, compact state, references, or a delivered response.
        if (everForwarded || !isResponses || isCompactionEndpoint) return false;
        if (degraded || historyMode !== 'lazy') return shouldFilter;
        let result;
        try {
          result = filterResponsesRequest(input, 'strip', {allowStableCompaction: shouldFilter && allowStableCompaction,
            allowStoreDegradation: true});
        } catch (error) {
          if (!(error instanceof FilterError)) throw error;
          requestLog('history-preserved', {code: error.code});
          return false;
        }
        if (!shouldFilter || (preserveOnly && preserveReason === 'store')) {
          if (!result.removed && !result.removedItemIds && !result.removedEncrypted) return false;
          // Keep the client's storage choice, include, effort, tool pair IDs
          // and output budget. Only hidden/unportable history is removed.
          result.body = {...input, input: result.body.input};
        }
        input = result.body;
        degraded = true;
        body = Buffer.from(JSON.stringify(input));
        headers['content-length'] = String(body.length);
        stats.removedReasoningItems += result.removed;
        stats.removedItemIds += result.removedItemIds;
        stats.removedEncryptedParts = (stats.removedEncryptedParts || 0) + (result.removedEncrypted || 0);
        requestLog('history-degraded', {removed: result.removed, removedItemIds: result.removedItemIds,
          removedEncrypted: result.removedEncrypted || 0, filterRoute,
          sentItems: Array.isArray(input.input) ? input.input.length : null});
        if (repairKey) rememberHistoryRepair(repairKey);
        return true;
      };
      let waitedMs = 0;
      // An inner filter may have committed HTTP 200 with a heartbeat. In that case
      // its terminal error is the only channel left for the upstream retry policy.
      const relayFloors = new WeakMap();
      const applyRelayHints = (value, response, encoded) => {
        if (!isResponses || !value || typeof value !== 'object') return;
        const queue = [value];
        let veto = terminalRejectionEvidence(value,false), floor = 0;
        for (let i=0; i<queue.length; i++) {
          if (queue.length>64) { veto=true;break; }
          const item=queue[i];
          if (!item || typeof item!=='object') continue;
          if (Array.isArray(item)) {
            if (item.length>64) { veto=true;break; }
            queue.push(...item);continue;
          }
          // Only the response envelope can contain an undelivered client proposal.
          // A nested action, payment status or completed work remains terminal at every relay.
          if (item.retryable===false || item.required_action!=null || item.incomplete_details!=null
              || item.status==='requires_action' || /(?:_call|_call_output|_tool_result)$/.test(item.type)
              || [item.status,item.status_code,item.http_status,item.code].some(n=>n===402 || n==='402')
              || (item!==value && item!==value.response && hasGeneratedContent(item))) veto=true;
          if (Number.isSafeInteger(item.retry_after_ms) && item.retry_after_ms>0) floor=Math.max(floor,item.retry_after_ms);
          for (const key of ['response','error','errors','cause','detail','details','inner_error','codex_error_info','upstream_message','upstream_error_detail']) {
            if (item[key] && typeof item[key]==='object') queue.push(item[key]);
          }
        }
        if (encoded && /retryable|retry_after_ms/.test(encoded) && !imageRecovery.uniqueJsonMembers(encoded)) veto=true;
        if (veto) response.headers[upstreamBuild.replay.veto]='false';
        if (floor>0 && !veto) {
          const wait=Math.max(floor,Math.ceil(serverWaitMs(response.headers)));
          relayFloors.set(response,wait);
          response.headers['retry-after-ms']=String(wait);
        }
      };
      const vetoRetry = response => String(response?.headers?.[upstreamBuild.replay.veto] ?? '').trim().toLowerCase()==='false';
      const imageReplayOccurred = response => imageRetryDispatched || response?.headers?.['x-cpa-image-retried'] === '1';
      const replayBlocked = (response, scheduled=false) => vetoRetry(response) || (!scheduled && relayFloors.has(response)) || imageReplayOccurred(response) || bodyRetryDispatched || response?.headers?.['x-cpa-body-retried'] === '1';
      const safeIngressError = (value, response, unsafe = false) => {
        if (unsafe || everForwarded || boundRequest() || vetoRetry(response) || vetoRetry(upstreamResponse)
            || ![200,400,404,500,502,503,504].includes(response.statusCode)
            || nonRetryableBusiness(value) || hasGeneratedContent(value)) return null;
        return requestBodyCapacityError(value);
      };
      const schedule = (kind, response, errorCode = errorLabel(kind)) => {
        if (replayBlocked(response,true) || replayBlocked(upstreamResponse,true)) return false;
        if (!kind || everForwarded || stopped || res.destroyed) return false;
        // A deterministic rejection of stale reasoning may be repaired before
        // generation. Other bound requests have uncertain delivery state.
        if (boundRequest() && (kind !== 'resource' || input?.previous_response_id || input?.conversation || input?.background)) return false;
        if (kind === 'resource' && !maybeDegrade()) return false;
        const kindRetries = retriesByKind[kind], maxKindRetries = RETRY_LIMITS[kind];
        const limitReached = retries >= MAX_RETRIES || kindRetries >= maxKindRetries;
        const waitRoom = requestedStream && streamWaitBudgetMs > 0 ? Math.max(0, streamWaitBudgetMs - waitedMs) : Infinity;
        const minimumMs = limitReached ? 0 : retryDelay === retryDelayMs
          ? retryDelayMs(kind, kindRetries, response.headers, Date.now(), Math.random, waitRoom)
          : Math.max(relayFloors.get(response) || 0, retryDelay(kind, kindRetries, response.headers));
        if (!Number.isFinite(minimumMs)) {
          requestLog('retry-policy-unavailable', {kind});
          return false;
        }
        const delayMs = kind === 'transport' ? outageDelay(minimumMs, resetStreak, deadlineAt - Date.now(), waitRoom) : minimumMs;
        const extraWaitMs = delayMs - minimumMs;
        // Count actual backoff only. A successful peer can shorten an outage
        // wait, but never the provider's Retry-After or the verified floor.
        const overWaitBudget = requestedStream && streamWaitBudgetMs > 0 && waitedMs + delayMs > streamWaitBudgetMs;
        if (limitReached || overWaitBudget || !Number.isFinite(delayMs) || delayMs < 0 || Date.now() + delayMs >= deadlineAt) {
          stats[kind + 'RetryExhausted']++;
          requestLog('retry-exhausted', {kind, errorCode, retries, maxRetries: MAX_RETRIES,
            kindRetries, maxKindRetries, deadline: !limitReached && !overWaitBudget,
            ...(overWaitBudget ? {serverFloorMs: serverWaitMs(response.headers || {}),
              plannedWaitMs: delayMs, outageExtraMs: extraWaitMs,
              remainingWaitMs: Math.max(0, streamWaitBudgetMs - waitedMs)} : {}),
            ...(overWaitBudget ? {waitedMs,streamWaitBudgetMs,waitBudgetExceeded:true} : {})});
          return false;
        }
        retries++;
        retriesByKind[kind]++;
        phase = 'backoff';
        retryKinds.add(kind);
        requestLog('retry-scheduled', {kind, errorCode, retry: retries, maxRetries: MAX_RETRIES,
          kindRetry: retriesByKind[kind], maxKindRetries, delayMs,
          ...(extraWaitMs > 0 ? {extraWaitMs, resetStreak} : {}),
          ...(requestedStream && streamWaitBudgetMs > 0 ? {serverFloorMs:serverWaitMs(response.headers || {}),
            remainingWaitMs:waitRoom,streamWaitBudgetMs} : {})});
        startHeartbeat();
        const waitStarted = performance.now();
        const resume = () => {
          waitedMs += Math.max(0,Math.round(performance.now()-waitStarted));
          unregisterWait?.();
          if (stopped || res.destroyed) return;
          stats[kind + 'Retries']++;
          phase = 'upstream';
          requestLog('retry-dispatched', {kind, errorCode, retry: retries, maxRetries: MAX_RETRIES,
            kindRetry: retriesByKind[kind], maxKindRetries});
          dispatch();
        };
        retryTimer = setTimeout(resume, delayMs);
        if (extraWaitMs > 0) {
          const earliest = Date.now() + minimumMs;
          const group = waitingForOrigin.get(upstream.origin) || new Set();
          const wake = () => {
            if (!group.has(wake)) return;
            unregisterWait();
            if (stopped || res.destroyed) return;
            resetStreak = 0;
            const remainingMs = Math.max(0, earliest - Date.now());
            clearTimeout(retryTimer);
            requestLog('transport-recovered', {minimumMs, remainingMs});
            retryTimer = setTimeout(resume, remainingMs);
          };
          group.add(wake);
          waitingForOrigin.set(upstream.origin, group);
          unregisterWait = () => {
            group.delete(wake);
            if (!group.size) waitingForOrigin.delete(upstream.origin);
            unregisterWait = null;
          };
        }
        return true;
      };
      const accepted = (response, confirmed = true) => {
        // Only a completed peer can advance a single queued retry. Preserve
        // its server minimum and original maximum wait, even on concurrent success.
        if (confirmed) waitingForOrigin.get(upstream.origin)?.values().next().value?.();
        outcome = 'success';
        stopHeartbeat();
        if (activeAuthProfile) {
          stats.authFallbackAccepted++;
          const key = upstream.protocol + '//' + upstream.host + '|' + String(input?.model || '');
          authProfileCache.set(key, activeAuthProfile);
          if (authProfileCache.size > 64) authProfileCache.delete(authProfileCache.keys().next().value);
          try { if (typeof onAuthProfileAccepted === 'function') onAuthProfileAccepted(activeAuthProfile); } catch {}
          requestLog('header-fallback-accepted', {profile: activeAuthProfile.name});
        }
        for (const kind of retryKinds) stats[kind + 'RetryAccepted']++;
        if (retries) {
          requestLog('retry-accepted', {retries, status: response.statusCode});
        }
      };
      const failed = error => {
        if (stopped || res.destroyed) return;
        stats.upstreamErrors++;
        outcome = 'failed';
        const deadline = error.message === 'upstream_timeout';
        const unreachable = ['ECONNREFUSED','ENOTFOUND','EHOSTUNREACH','ENETUNREACH'].includes(error.code);
        const code = deadline ? 'request_deadline' : unreachable ? 'upstream_unavailable' : everForwarded ? 'upstream_aborted' : 'upstream_unavailable';
        const stage = everForwarded ? 'after-output' : upstreamResponse ? 'before-output' : 'before-headers';
        requestLog('upstream-error', {code, stage});
        const message = deadline ? 'Request deadline reached while waiting for the configured upstream.'
          : 'Cannot reach the configured upstream.';
        if (everForwarded) res.destroy();
        else if (heartbeatTimer && res.headersSent) {
          endStreamError({type:'upstream_error',code,message});
        } else finishError({statusCode: deadline ? 504 : 502, headers: {'content-type':'application/json'}},
          Buffer.from(JSON.stringify({error: {type:'upstream_error',code,message}})));
        cancel();
      };
      // One deadline includes CC Switch's own attempts and all local retry waits.
      deadlineTimer = setTimeout(() => {
        requestLog('retry-exhausted', {kind: 'transport', errorCode: 'request_deadline', retries,
          maxRetries: MAX_RETRIES, deadline: true});
        stats.transportRetryExhausted++;
        disposeAttempt();
        failed(new Error('upstream_timeout'));
      }, deadlineMs);
      const dispatch = () => {
        if (stopped || res.destroyed) return;
        let discarded = false, settled = false, headerGrace;
        const attemptAt = Date.now();
        const discard = () => {
          if (discarded) return;
          discarded = true;
          clearTimeout(headerGrace);
          upstreamRequest?.setTimeout(0);
          // An abandoned SSE attempt owns its spill until the retry starts.
          // Release it here, before the next accumulator replaces the pointer.
          if (responseAccumulator) {
            try { responseAccumulator.cleanup(); } catch {}
            responseAccumulator = null;
          }
          // Keep the guarded error listeners while destroying sockets: a request
          // without response headers can still emit ECONNRESET after destruction.
          upstreamRequest?.destroy(); upstreamResponse?.destroy(); responseStream?.destroy();
        };
        disposeAttempt = discard;
        // Use the same origin and request parameters. The worker receives only
        // inline images and an upstream error, never the conversation or auth.
        let imageReplayUnsafe = false, serverAction = false;
        const connection = {https:upstream.protocol === 'https:', socket:false, tcp:false, tls:false, sent:false};
        const tryImageRecovery = (rejection, original, raw, detach) => {
          if (replayBlocked(upstreamResponse) || imageReplayUnsafe) return false;
          if (imageWorker || everForwarded || stopped || res.destroyed || !isResponses || isCompactionEndpoint
              || retries >= MAX_RETRIES || boundRequest()
              || serverAction || nonRetryableBusiness(rejection) || hasGeneratedContent(rejection)
              || Date.now() >= deadlineAt) return false;
          const plan = imageRecovery.candidates(input, rejection, upstreamBuild);
          if (!plan) return false;
          imageWorker = new AbortController();
          settled = true;
          detach?.();
          discard();
          phase = 'image-check';
          const fallback = () => {
            if (!stopped && !res.destroyed && !imageWorker.signal.aborted) finishError(original, raw);
          };
          imageRecovery.shrinkRejected(plan, imageWorker.signal, deadlineAt - Date.now()).then(result => {
            if (stopped || res.destroyed || imageWorker.signal.aborted) return;
            if (!result || Date.now() >= deadlineAt) return fallback();
            result.apply();
            body = Buffer.from(JSON.stringify(input));
            headers['content-length'] = String(body.length);
            delete headers['content-encoding'];
            phase = 'upstream';
            imageRetryDispatched = true;
            retries++;
            requestLog('image-limit-retry',{limitBytes:result.cap,changed:result.count,retry:retries});
            dispatch();
          }).catch(fallback);
          return true;
        };
        const attemptFailed = (error, allowRetry = true) => {
          if (discarded || settled || stopped || res.destroyed) return;
          settled = true;
          const stage = upstreamResponse ? 'before-output' : 'before-headers';
          const code = error.code || error.message || 'stream_closed';
          const reusedSocket = upstreamRequest?.reusedSocket === true;
          const connectionPhase = connectionPhaseOf(connection);
          const permanent = permanentTransportError(code);
          const unsafeWrite = upstreamBuild.replay.checkSent && connection.sent &&
            (code === 'upstream_idle_timeout' || /^ERR_(?:SSL|TLS)_/.test(code));
          const retryable = allowRetry && !permanent && !unsafeWrite && !serverAction && !everForwarded && isResponses && !boundRequest() && !replayBlocked(upstreamResponse);
          const loss = stage === 'before-headers' && CONNECTION_LOSS.has(code);
          resetStreak = loss && !reusedSocket ? resetStreak + 1 : 0;
          // A reset during TLS was seen on fresh sockets too. Bypass the shared
          // connection and session cache on the next already-budgeted attempt.
          freshSocket = loss && (reusedSocket || connectionPhase === 'tls');
          discard();
          if (stage === 'before-headers' && code === 'upstream_idle_timeout') headerTimeouts++;
          requestLog('transport-error', {kind: 'transport', code, stage, connectionPhase, reusedSocket,
            attemptMs: Math.max(0, Date.now() - attemptAt), resetStreak, freshConnectionPlanned: retryable && freshSocket,
            errorCode: permanent ? 'upstream_tls_configuration' : 'stream_incomplete', retryable, unsafeWrite,
            ...(!retryable ? {retryBlockedBy: !allowRetry ? 'policy' : permanent ? 'tls' : unsafeWrite ? 'sent' :
              serverAction ? 'action-or-unknown' : everForwarded ? 'forwarded' : !isResponses ? 'protocol' :
              boundRequest() ? 'bound' : imageReplayOccurred(upstreamResponse) ? 'image-already-retried' : 'upstream-veto'} : {})});
          if (retryable && schedule('transport', {headers: upstreamResponse?.headers || {}})) return;
          const timedOut = code === 'upstream_idle_timeout';
          const unreachable = stage === 'before-headers' && ['ECONNREFUSED','ENOTFOUND','EHOSTUNREACH','ENETUNREACH'].includes(code);
          finishError({statusCode: timedOut ? 504 : 502, headers: ingressHeaders(upstreamResponse, false)}, Buffer.from(JSON.stringify({error: {
            code: permanent ? 'upstream_tls_configuration' : timedOut ? (stage === 'before-headers' ? 'upstream_headers_timeout' : 'upstream_idle_timeout')
              : unreachable ? 'upstream_unavailable' : 'stream_incomplete',
            message: permanent ? 'Check upstream TLS protocol and certificate configuration.' : timedOut ? (stage === 'before-headers' ? 'Timed out waiting for upstream response headers.' : 'Upstream response stopped before completion.')
              : unreachable ? 'Cannot reach the configured upstream.' : 'Upstream stream disconnected before completion or timed out.'}})), serverAction || unsafeWrite || permanent);
        };
        upstreamResponse = responseStream = null;
        const transport = upstream.protocol === 'https:' ? https : http;
        const upstreamPort = upstream.port || (upstream.protocol === 'https:' ? 443 : 80);
        upstreamRequest = transport.request({hostname: upstream.hostname.replace(/^\[|\]$/g, ''), port: upstreamPort,
          path: req.url, method: req.method, headers,
          agent: freshSocket ? false : upstream.protocol === 'https:' ? HTTPS_AGENT : HTTP_AGENT}, response => {
          if (discarded || settled || stopped || res.destroyed) { response.destroy(); return; }
          freshSocket = false;
          resetStreak = 0;
          connection.received = true;
          clearTimeout(headerGrace);
          upstreamResponse = response;
          if (isResponses && response.statusCode===402) response.headers[upstreamBuild.replay.veto]='false';
          {
            const clientRequestId = response.headers['x-client-request-id'];
            if (typeof clientRequestId === 'string') {
              const value = clientRequestId.trim();
              if (value && value.length <= 256 && /^[\x21-\x7e]+$/.test(value)) upstreamClientRequestIds.add(value);
            }
          }
          if (response.headers['x-cpa-image-retried'] === '1') stats.upstreamImageRetries++;
          if (isResponses) {
            const accountFingerprint = extractAccountFingerprint(response.headers);
            // A remembered route is only a prediction. Use the actual response
            // channel (or the window default if absent) for usage signalling.
            // Reuse the original counts/key without reserving another turn.
            if (contextGuardDecision?.enabled && !modelChanged) {
              const prior = contextGuardDecision;
              const actual = evaluateContextGuard(null, route, guardOptions, {originalDecision: prior,
                sessionStable: stableSession, priorRequests: prior.turns, accountFingerprint, tenantId});
              applyCompactPause(compactThreadKey,actual);
              actual.signalAttempted = prior.signalAttempted;
              if (prior.continuitySignal && !actual.compactionPaused) {
                // Preserve a fold-triggered signal that the fresh evaluation
                // cannot derive from turn/item counts alone.
                actual.continuitySignal = true;
                actual.shouldSignal = true;
                if (!Array.isArray(actual.reasons)) actual.reasons = [];
                if (!actual.reasons.includes('continuity_fold')) actual.reasons.push('continuity_fold');
              }
              contextGuardDecision = actual;
              requestLog('context-guard-response-policy', {channelObserved: Boolean(accountFingerprint),
                turnLimit: actual.turnLimit, inputItemLimit: actual.inputItemLimit, hardContextTokens:actual.hardContextTokens});
            }
            if (accountFingerprint) stats.observedChannelResponses++;
            else stats.unboundResponses++;
            if (contextGuardAttempts) {
              // The window was reserved under contextGuardDecision.model
              // (the original model before an optional overflow rewrite), so
              // noteAccount must use that same model or it updates a different
              // window key.
              const changed = contextWindowStore.noteAccount(input,
                String(contextGuardDecision?.model || input?.model || ''), accountFingerprint, headers, contextGuardAttempts, tenantId);
              if (accountFingerprint) requestLog('context-guard-account-observed', {accountFingerprint});
              else if (changed) requestLog('context-guard-account-missing');
            }
          }
          if (isResponses) {
            stats.lastUpstreamStatus = response.statusCode;
            if (response.statusCode >= 400) {
              stats.upstreamHttpErrors++;
              requestLog('upstream-http-error', {status: response.statusCode});
            }
          }
          if (stopped || res.destroyed) { response.destroy(); return; }
          // Auth-only fallback: never rewrite config, never touch the request
          // body, and only retry once when the upstream explicitly rejects the
          // client identity. Other 401/403 causes remain normal errors.
          if (isResponses && !everForwarded && !replayBlocked(response)
              && (response.statusCode === 401 || response.statusCode === 403)) {
            const chunks = [];
            let size = 0, decided = false;
            const decide = () => {
              if (decided) return;
              decided = true;
              const text = Buffer.concat(chunks).toString('utf8');
              if (!/unauthorized[ _-]?client|invalid[ _-]?client/i.test(text) ||
                  terminalRejectionEvidence(text.replace(/(?:unauthorized|invalid)[ _-]?client/gi,''), true)) {
                finishError(response, Buffer.concat(chunks));
                return;
              }
              const cacheKey = upstream.protocol + '//' + upstream.host + '|' + String(input?.model || '');
              const cached = authProfileCache.get(cacheKey);
              const candidates = [];
              if (cached) candidates.push(cached);
              for (const profile of headerProfiles) {
                if (!attemptedAuthProfiles.has(profile.name)) candidates.push(profile);
              }
              const profile = candidates.find(p => p && !attemptedAuthProfiles.has(p.name));
              if (!profile || authProfileAttempts >= MAX_AUTH_FALLBACKS) {
                requestLog('header-fallback-exhausted', {status: response.statusCode,
                  attempts: authProfileAttempts, profiles: [...attemptedAuthProfiles]});
                finishError(response, Buffer.concat(chunks));
                return;
              }
              attemptedAuthProfiles.add(profile.name);
              authProfileAttempts++;
              activeAuthProfile = profile;
              headers['user-agent'] = profile.userAgent;
              headers.originator = profile.originator;
              stats.authFallbacks++;
              requestLog('header-fallback', {status: response.statusCode, profile: profile.name,
                attempt: authProfileAttempts});
              discard();
              dispatch();
            };
            response.on('data', chunk => {
              if (size >= ERROR_LIMIT) return;
              const part = chunk.subarray(0, ERROR_LIMIT - size);
              chunks.push(part); size += part.length;
            });
            response.on('end', decide);
            response.on('error', () => decide());
            return;
          }
          const forward = prefix => {
            if (stopped || res.destroyed) return;
            settled = true;
            everForwarded = true;
            response.removeListener('error', attemptFailed);
            response.removeAllListeners('aborted');
            response.on('error', failed);
            response.on('aborted', () => failed(new Error('upstream_aborted')));
            upstreamRequest.setTimeout(0);
            if (response.statusCode >= 400) outcome = 'failed';
            else outcome = 'success';
            stopHeartbeat();
            observe('forwarded', {requestId, ttfbMs: Date.now() - startedAt,
              status: response.statusCode, streaming: false});
            if (!res.headersSent) {
              res.writeHead(response.statusCode, cleanHeaders(response.headers));
              res.flushHeaders();
            }
            if (prefix) res.write(prefix);
            response.pipe(res);
          };
          response.on('error', attemptFailed);
          response.on('aborted', () => attemptFailed(new Error('upstream_aborted')));
          const isSse = /^text\/event-stream\b/i.test(String(response.headers['content-type'] || ''));
          if (isResponses && response.statusCode === 200 && isSse) {
            // After SSE headers the overall request deadline is the only
            // timer. Quiet reasoning intervals must not tear down the stream.
            upstreamRequest.setTimeout(0);
            let stream;
            try {
              const decoder = responseDecoder(response.headers['content-encoding']);
              stream = decoder ? response.pipe(decoder) : response;
              if (decoder) {
                delete response.headers['content-encoding'];
                delete response.headers['content-length'];
                decoder.on('error', attemptFailed);
              }
              responseStream = stream;
            } catch (error) { attemptFailed(error); return; }
            const decoder = new StringDecoder('utf8');
            const accumulator = createResponseAccumulator(responseSpoolThreshold);
            responseAccumulator = accumulator;
            let bypassFrame = false;
            let size = 0, pending = '', forwarded = false, completedSeen = false;
            // Keep evidence local to one dispatch, including across the switch to streaming.
            const opening = {};
            const evidence = {frames:0, reasoning:false, text:false, toolOutput:false, item:false};
            // Protocol-only diagnostics for a rejected stream. Never include
            // payload values: event names are enough to tell a real action or
            // output frame from relay heartbeat metadata.
            const frameEvents = new Set();
            const frameShapes = new Set();
            let malformedFrames = 0;
            const audioContext = requestsAudio(input);
            let audioOutputSeen = false;
            const pingEventName = name => /^(?:response[._:-])?(?:ping|heartbeat|keepalive)$/i
              .test(String(name || '').trim());
            const benignPingPayload = value => {
              if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
              return Object.entries(value).every(([key, entry]) =>
                ['type', 'timestamp', 'time', 'sequence_number', 'created_at', 'id'].includes(key)
                && (entry == null || typeof entry !== 'object'));
            };
            const benignAudioDonePayload = value => {
              if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
              return Object.entries(value).every(([key, entry]) =>
                ['type', 'sequence_number', 'item_id', 'output_index', 'content_index',
                  'response_id', 'status', 'timestamp', 'time', 'created_at', 'id'].includes(key)
                && (entry == null || typeof entry !== 'object'));
            };
            const ignorableFrame = frame => {
              const lines = frame.split(/\r\n|\r|\n/).map(line => line.trim()).filter(Boolean);
              if (!lines.length || lines.every(line => line.startsWith(':'))) return true;
              const dataLines = lines.filter(line => /^data:/.test(line)).map(line => line.slice(5).trim());
              if (dataLines.length && dataLines.every(line => line === '[DONE]')
                  && lines.every(line => /^(?::|data:)/.test(line))) return true;
              const eventLines = lines.filter(line => /^event:/.test(line)).map(line => line.slice(6).trim());
              return eventLines.length === 1 && eventLines.every(pingEventName)
                && lines.length === 1;
            };
            // Proof for one buffered client proposal only. Never applies to EOF or image retries.
            let proposal = null, proposalBlocked = false;
            const observeProposal = (event, v) => {
              if (proposalBlocked) return;
              if ([v,v.response].some(x=>x && (x.choices?.length || x.tool_calls?.length || x.output?.length ||
                  x.output_text || x.part || x.refusal || x.result || x.function_call || x.tool_call ||
                  x.opaque || x.operation)) || v.response?.item || v.response?.delta) return proposalBlocked = true;
              if (event === 'response.output_item.added') {
                const i = v.item;
                const type = i?.type === 'function_call' ? 'function' : i?.type === 'custom_tool_call' ? 'custom' : null;
                if (proposal || !type || v.output_index !== 0 || v.delta || ![i.id,i.call_id,i.name].every(x=>typeof x==='string' && x.trim()) ||
                    !Array.isArray(input?.tools) || !input.tools.some(t=>t?.type===type && t.name===i.name)) return proposalBlocked = true;
                proposal = {id:i.id,call:i.call_id,name:i.name,type:i.type,prefix:type==='function'?'response.function_call_arguments':'response.custom_tool_call_input'};
                return;
              }
              if (['response.created','response.in_progress','ping','error','response.failed'].includes(event) && !v.item && !v.delta) return;
              if (!proposal || proposal.closed || v.output_index!==0) return proposalBlocked = true;
              if (event==='response.output_item.done' && v.item?.id===proposal.id && v.item.type===proposal.type &&
                  v.item.call_id===proposal.call && v.item.name===proposal.name) { proposal.closed=true; return; }
              if (v.item || v.item_id!==proposal.id || proposal.done) return proposalBlocked = true;
              if (event===proposal.prefix+'.done') proposal.done=true;
              else if (event!==proposal.prefix+'.delta' || typeof v.delta!=='string') proposalBlocked=true;
            };
            const failureEvidence = () => {
              const items = Array.isArray(input?.input) ? input.input : [];
              return {...evidence, forwarded, compressionMode, serverAction, clientBound:boundRequest(),
                retryVeto:vetoRetry(response), localProposal:Boolean(proposal && !proposalBlocked),
                nativeCompaction:isCompactionEndpoint || Boolean(contextGuardDecision?.compactionRequest),
                tools:Boolean(input?.tools?.length || items.some(i=>/^(function|custom_tool)_call(_output)?$/.test(i?.type))),
                image:items.some(i=>i?.type==='input_image' || (Array.isArray(i?.content) && i.content.some(c=>c?.type==='input_image'))),
                encrypted:items.some(i=>Boolean(i?.encrypted_content))};
            };
            const parseFrame = frame => {
              const lines = frame.split(/\r\n|\r|\n/);
              const data = lines.filter(line => /^data:/.test(line))
                .map(line => line.slice(5).replace(/^ /, '')).join('\n');
              if (!data || data.trim() === '[DONE]') return null;
              let value;
              try { value = JSON.parse(data); } catch { return null; }
              if (!value || typeof value !== 'object') return null;
              let event = lines.find(line => line.startsWith('event:'))?.slice(6).trim()
                || (typeof value.type === 'string' ? value.type : '');
              const declared = lines.filter(line=>line.startsWith('event:')).map(line=>line.slice(6).trim());
              // Keep ambiguous wire bytes for the client. They cannot prove
              // completion or justify replaying a request with side effects.
              const completionNames = ['response.completed','response.done'];
              if ((completionNames.includes(event) || completionNames.includes(value.type) ||
                  value.status === 'completed' || value.response?.status === 'completed') &&
                  (declared.length > 1 || !imageRecovery.uniqueJsonMembers(data) ||
                   (completionNames.includes(event) && value.type && !completionNames.includes(value.type)))) {
                proposalBlocked = serverAction = imageReplayUnsafe = evidence.unsafeItem = true;
                return null;
              }
              const pingNames = [...declared, typeof value.type === 'string' ? value.type : ''].filter(Boolean);
              const rawEventName = declared[0] || (typeof value.type === 'string' ? value.type : '');
              // Some compatible relays include sequence metadata on a ping or
              // call the same no-op `response.heartbeat`. It carries no model
              // output or action; conflating it with a server-side operation
              // blocks otherwise-safe buffered recovery from stale encrypted
              // history. Require every alias and every payload field to be
              // protocol-only before normalizing it to the existing ping frame.
              const pingFrame = pingNames.length > 0 && pingNames.every(pingEventName)
                && benignPingPayload(value);
              // Empty audio.done markers appear on some text relays. Ignore
              // only a metadata-only marker on a non-audio request with no
              // prior audio output; real audio requests/deltas stay unsafe.
              const audioDoneNoise = rawEventName === 'response.audio.done'
                && !audioContext && !audioOutputSeen && benignAudioDonePayload(value);
              const protocolNoise = pingFrame || audioDoneNoise;
              if (protocolNoise) {
                event = 'ping';
              } else {
              // A flat SSE error carries an error category in type, not another event.
              const category = event === 'error' && typeof value.type === 'string' && /^[a-z][a-z0-9_]*_error$/i.test(value.type);
              if (declared.some(name=>name!==event) || (!category && value.type && value.type!==event &&
                  ![event,value.type].every(v=>['response.completed','response.done'].includes(v)))) {
                proposalBlocked = serverAction = imageReplayUnsafe = true;
              }
              if (['heartbeat','keepalive'].includes(event) && Object.keys(value).every(key=>key==='type')) event='ping';
              }
              if (!protocolNoise) {
                const audioNames = [...declared, typeof value.type === 'string' ? value.type : ''];
                if (audioNames.some(name => /^response\.audio\./i.test(String(name || '').trim()))) {
                  audioOutputSeen = true;
                }
              }
              const unexpectedPing = event === 'ping' && !protocolNoise && Object.keys(value).some(key=>
                !['type','timestamp','time','sequence_number','created_at','id'].includes(key) ||
                (value[key] != null && typeof value[key] === 'object'));
              const operation = [value,value.response,value.error,value.response?.error].some(v=>v &&
                (v.tool_call || v.function_call || v.refusal || v.result || v.tool_calls?.length ||
                 (v.part && !/^response[.](?:content_part|reasoning(?:_summary)?_part)[.]/.test(event))));
              if (unexpectedPing || operation) proposalBlocked = serverAction = imageReplayUnsafe = true;
              observeProposal(event,value);
              const terminal = responseTerminal(event,value);
              if (!terminal && completionNames.includes(event)) {
                // A malformed envelope must not fall through to the raw event
                // name. Keep the bytes and wait for an actual terminal frame.
                proposalBlocked = serverAction = imageReplayUnsafe = evidence.unsafeItem = true;
                return null;
              }
              if (terminal === 'failed') proposalBlocked = serverAction = imageReplayUnsafe = true;
              if (terminal) event = 'response.' + terminal;
              // Lifecycle events may announce an empty response, but carrying
              // an item/output there is neither standard nor safe to discard:
              // it can hide an already-started provider action.
              if (['response.created','response.in_progress','response.queued'].includes(event)
                  && [value,value.response].some(v => v && (v.item || v.output?.length || v.output_text ||
                    v.delta || v.tool_calls?.length || v.choices?.length))) {
                proposalBlocked = serverAction = imageReplayUnsafe = true;
              }
              if (event === 'response.created' || event === 'response.in_progress' || event === 'response.queued') {
                const meta = value.response || value;
                if (Number.isSafeInteger(meta.max_output_tokens) && meta.max_output_tokens > 0) opening.budget = meta.max_output_tokens;
                if (typeof meta.model === 'string' && typeof input?.model === 'string') opening.modelMatches = meta.model === input.model;
              }
              evidence.frames++;
              const observedEvent = (declared[0] || (typeof value.type === 'string' ? value.type : '')).replace(/[^A-Za-z0-9_.:-]/g, '').slice(0, 80);
              if (observedEvent) {
                frameEvents.add(observedEvent);
                frameShapes.add(observedEvent + ':' + Object.keys(value).filter(key => typeof key === 'string')
                  .map(key => key.replace(/[^A-Za-z0-9_.:-]/g, '').slice(0, 40)).sort().slice(0, 16).join(','));
              }
              // Only known text and reasoning frames are disposable on an internal failure.
              const hosted = /(?:web_search|file_search|computer_call|mcp_|code_interpreter|image_generation|shell_call)/;
              // Client-executed function/custom tool arguments are only a
              // proposal until they reach Codex. In buffered mode nothing has
              // been delivered, so they remain safely discardable. Hosted tool
              // actions, refusals and unknown frames still block replay.
              serverAction ||= /^response\.refusal\./.test(event) || hosted.test(event) || [value,value.response].some(v => v &&
                (hosted.test(v.item?.type) || (Array.isArray(v.output) && v.output.some(i => hosted.test(i?.type)))));
              const clientOnly = /^(?:message|reasoning|function_call|custom_tool_call)$/;
              serverAction ||= !/^(?:ping|error|response\.(?:created|in_progress|queued|failed|incomplete|completed|output_item\.(?:added|done)|output_text\.(?:delta|done)|content_part\.(?:added|done)|reasoning(?:_summary)?_(?:text|part)\.(?:added|delta|done)|function_call_arguments\.(?:delta|done)|custom_tool_call_input\.(?:delta|done)))$/.test(event)
                || [value,value.response].some(v=>v && ((v.item && !clientOnly.test(v.item.type)) ||
                  (Array.isArray(v.output) && v.output.some(i=>!clientOnly.test(i?.type)))));
              evidence.unsafeItem ||= serverAction || !/^(?:ping|error|response\.(?:created|in_progress|queued|failed|output_item\.(?:added|done)|output_text\.(?:delta|done)|content_part\.(?:added|done)|reasoning(?:_summary)?_(?:text|part)\.(?:added|delta|done)))$/.test(event)
                || [value,value.response].some(v => v && (v.output?.length || v.tool_calls?.length || v.choices?.length ||
                  (v.item && !['message','reasoning'].includes(v.item.type)) || (v.delta && typeof v.delta !== 'string')));
              evidence.reasoning ||= event.startsWith('response.reasoning');
              evidence.text ||= Boolean((event==='response.output_text.delta' && value.delta) || value.output_text || value.response?.output_text);
              evidence.toolOutput ||= /^(response\.(function_call_arguments|custom_tool_call_input)\.)/.test(event)
                || ['function_call','custom_tool_call'].includes(value.item?.type);
              evidence.item ||= Boolean(value.item || value.response?.output?.length);
              if (['response.created','response.in_progress','response.queued'].includes(event) && [value,value.response].some(v=>v &&
                  (v.required_action!=null || v.status==='requires_action' || v.usage?.output_tokens>0 || v.usage?.completion_tokens>0))) {
                proposalBlocked = serverAction = imageReplayUnsafe = evidence.unsafeItem = true;
              }
              if (event === 'error' || event === 'response.failed') applyRelayHints(value, response, data);
              return {event, value};
            };
            const markCompleted = value => {
              if (completedSeen) return;
              completedSeen = true;
              accepted(response);
              if (value.response?.usage) observe('response-usage', {requestId, usage: value.response.usage});
              recordCompactionCompleted(value.response?.usage || value.usage);
            };
            const detach = () => {
              stream.removeListener('data', inspect);
              stream.removeListener('end', ended);
            };
            const failBufferedResponse = (error, force = false) => {
              if ((!force && (settled || discarded)) || stopped || res.destroyed) return;
              settled = true;
              detach();
              discard();
              const code = error?.code === 'response_spool_closed'
                ? 'response_buffer_closed' : 'response_buffer_spool_failed';
              requestLog('response-buffer-error', {errorCode: code});
              try { accumulator.cleanup(); } catch {}
              responseAccumulator = null;
              finishError({statusCode: 502, headers: {}}, Buffer.from(JSON.stringify({error: {
                type: 'upstream_error', code,
                message: 'Local filter could not safely buffer the upstream response.'
              }})));
            };
            const finish = (success = true, failure = 'failed') => {
              if (settled || discarded || stopped || res.destroyed) return;
              let output;
              try { output = accumulator.toBuffer(); }
              catch (error) { failBufferedResponse(error, true); return; }
              settled = true;
              detach();
              if (!success) { outcome = failure; stopHeartbeat(); }
              everForwarded = true;
              observe('forwarded', {requestId, ttfbMs: Date.now() - startedAt,
                status: response.statusCode, streaming: true});
              if (!res.headersSent) {
                res.writeHead(200, cleanHeaders(response.headers)); res.flushHeaders();
              }
              if ((success && contextGuardDecision?.shouldSignal) || output.includes('response.done') || output.includes('response.completed')) {
                output = rewriteSseBody(output, contextGuardDecision, onGuardSignal);
              }
              res.end(output);
              if (accumulator.spilled) {
                stats.responseBufferSpills++;
                stats.responseBufferSpillBytes += size;
              }
              accumulator.cleanup();
              responseAccumulator = null;
              discard();
              return true;
            };
            // After the first content event nothing may be retried without
            // duplicating delivered output, so from here on the stream is passed
            // through untouched and only tapped passively for usage metrics.
            const forwardStream = () => {
              if (stopped || res.destroyed) return;
              let prefix;
              try { prefix = accumulator.toBuffer(); }
              catch (error) { failBufferedResponse(error, true); return; }
              forwarded = true;
              settled = true;
              everForwarded = true;
              // Inspect the remainder of this chunk, then continue the same
              // decoder and frame buffer across every upstream chunk.
              tap();
              detach();
              response.removeListener('error', attemptFailed);
              response.removeAllListeners('aborted');
              const afterForward = code => {
                if (stopped || res.destroyed) return;
                if (completedSeen) { if (!res.writableEnded) res.end(); return; }
                completedSeen = true;
                outcome = 'failed';
                requestLog('transport-error', {kind: 'transport', stage: 'after-output', code, errorCode: 'stream_incomplete', retryable: false});
                res.destroy();
              };
              response.on('error', () => afterForward('upstream_error_after_forward'));
              response.on('aborted', () => afterForward('upstream_aborted_after_forward'));
              stream.on('error', () => afterForward('upstream_error_after_forward'));
              stream.on('data', tap);
              stream.on('end', endedAfterForward);
              upstreamRequest.setTimeout(0);
              phase = 'streaming';
              stopHeartbeat();
              observe('forwarded', {requestId, ttfbMs: Date.now() - startedAt,
                status: response.statusCode, streaming: true});
              if (!res.headersSent) {
                res.writeHead(response.statusCode, cleanHeaders(response.headers));
                res.flushHeaders();
              }
              // Normalize a confirmed terminal alias even on a streamed response.
              // The transform forwards each complete frame without waiting for EOF.
              responseTransform = createSseUsageTransform(contextGuardDecision, onGuardSignal, frameLimit);
              responseTransform.on('error', () => afterForward('context_guard_transform_error'));
              responseTransform.pipe(res);
              if (prefix.length) responseTransform.write(prefix);
              if (accumulator.spilled) {
                stats.responseBufferSpills++;
                stats.responseBufferSpillBytes += size;
              }
              accumulator.cleanup();
              responseAccumulator = null;
              stream.pipe(responseTransform);
            };
            let awaitingImageEnd = null;
            const inspect = (chunk, atEnd = false) => {
              if (discarded || settled || stopped) return;
               try {
                 accumulator.append(chunk); size = accumulator.size;
                 if (size > limit) {
                   settled = true; detach(); discard();
                   requestLog('response-buffer-exceeded', {limit, code: 'response_too_large'});
                   finishError({statusCode: 502, headers: {}}, Buffer.from(JSON.stringify({error: {
                     code: 'response_too_large', message: 'Buffered response exceeds filter size limit.'}})));
                   return;
                 }
                 if (!atEnd) pending += decoder.write(chunk);
               } catch (error) {
                 failBufferedResponse(error);
                 return;
               }
               if (awaitingImageEnd) {
                 if (size > ERROR_LIMIT) awaitingImageEnd(false);
                 return;
               }
               let boundary, trigger = false;
               while ((boundary = sseBoundary(pending))) {
                 const frame = pending.slice(0, boundary.index);
                 pending = pending.slice(boundary.index + boundary.length);
                 const parsed = parseFrame(frame);
                 if (!parsed) {
                   if (/^event: *(ping|heartbeat|keepalive) *$/.test(frame)) continue;
                   if (ignorableFrame(frame)) continue;
                   if (frame.split(/\r?\n/).some(line => line && !line.startsWith(':'))) {
                     malformedFrames++;
                     proposalBlocked = serverAction = imageReplayUnsafe = evidence.unsafeItem = true;
                   }
                   continue;
                  }
                 const {event, value} = parsed;
                // Even undelivered buffered tool calls or deltas disqualify image replay.
                if (!['error','response.failed'].includes(event) && (
                    !['response.created','response.in_progress','response.queued','ping'].includes(event) ||
                    [value,value.response].some(v=>v && (v.item || v.output?.length || v.output_text || v.delta || v.tool_calls?.length || v.choices?.length))))
                  imageReplayUnsafe = true;
                if (event === 'error' || event === 'response.failed') {
                  // In buffered mode nothing semantic has reached the client.
                  // A provider-side action can still have side effects, but
                  // undelivered client text, reasoning or tool proposals can be
                  // discarded and regenerated safely on a retryable failure.
                  const bufferedUndelivered = requestBufferMode === 'buffer'
                    && !everForwarded && !forwarded && !boundRequest() && !serverAction
                    && !isCompactionEndpoint && !contextGuardDecision?.compactionRequest;
                  const bufferedContentReplayable = bufferedUndelivered
                    && (!evidence.toolOutput || Boolean(proposal && !proposalBlocked));
                  let kind = nonRetryableBusiness(value) ? null : retryErrorClass({...value, type: event});
                  // A rejected, still-buffered client function proposal has not executed.
                  // Retain that rate-limit path only, never a hosted or mixed result.
                  if (kind && hasGeneratedContent(value) && !bufferedContentReplayable) {
                    const output = value.response?.output;
                    const onlyProposals = kind === 'rateLimit' && !serverAction && !everForwarded && !boundRequest()
                      && Array.isArray(output) && output.length > 0 && output.every(i=>['function_call','custom_tool_call'].includes(i?.type))
                      && !hasGeneratedContent({...value,response:{...value.response,output:[]}});
                    if (!onlyProposals) kind = null;
                  }
                  const detail = value.error || value.response?.error || value;
                  const diagnostic = errorDiagnostic(value);
                  const code = String(detail.code || detail.type || 'other').replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 80);
                  // Only uncommitted local text/reasoning may be discarded. A
                  // provider-side action or a bound response can have side effects.
                  const internal = code === 'internal_server_error';
                  const localOnly = internal && proposal && !proposalBlocked && !boundRequest() && input?.store===false;
                  if (internal) {
                    const safe = !everForwarded && !isCompactionEndpoint && !contextGuardDecision?.compactionRequest
                      && !input?.previous_response_id && !input?.conversation && input?.store !== true
                      && (bufferedContentReplayable
                        || ((localOnly || (!evidence.toolOutput && !evidence.unsafeItem)) && !hasGeneratedContent(value)))
                      && !nonRetryableBusiness(value) && !retriedInternal;
                    kind = safe ? 'transport' : null;
                    if (safe) retriedInternal = true;
                  }
                  if (requestBodyCapacityError(value)) {
                    kind = safeIngressError(value, response, serverAction || imageReplayUnsafe) ? 'availability' : null;
                  }
                  const missingDetails = kind === 'transport' && event === 'response.failed'
                    && !(value.error || value.response?.error)?.code && !(value.error || value.response?.error)?.message;
                  requestLog('stream-error', {kind: kind || diagnostic.kind || 'other',
                    errorCode: authUnavailable(value) ? 'auth_unavailable' : internal ? code : missingDetails ? 'upstream_failed_without_details' : kind ? errorLabel(kind) : diagnostic.code || code,
                    diagnosticCode: diagnostic.code || null,
                    errorDetailsPresent: !!(value.error || value.response?.error), evidence:failureEvidence(), bufferedBytes: size,
                    frameEvents:[...frameEvents].slice(0, 16), frameShapes:[...frameShapes].slice(0, 16), malformedFrames});
                  if (!atEnd && !imageReplayUnsafe && !serverAction && !everForwarded && !imageWorker && size<=ERROR_LIMIT &&
                      !boundRequest() && !replayBlocked(response) && !nonRetryableBusiness(value) && imageRecovery.candidates(input,value,upstreamBuild)) {
                    const original = {statusCode:502,headers:{'content-type':'application/json'}};
                    const raw = Buffer.from(JSON.stringify({error:detail}));
                    // An error may precede output in a later chunk. Never replay an open or truncated stream.
                    const timer = setTimeout(()=>awaitingImageEnd?.(false), Math.min(150,Math.max(0,deadlineAt-Date.now())));
                    awaitingImageEnd = complete => {
                      clearTimeout(timer);
                      awaitingImageEnd = null;
                      if (discarded || settled || stopped || res.destroyed) return;
                      let diagnostic;
                      try { if (complete) diagnostic = imageRecovery.imageDiagnostic(accumulator.toBuffer().toString('utf8'),'text/event-stream'); }
                      catch (error) { failBufferedResponse(error); return; }
                      if (diagnostic) serverAction = false;
                      if (diagnostic && tryImageRecovery(diagnostic,original,raw,detach)) return;
                      settled=true; detach(); discard(); finishError(original,raw);
                    };
                    serverAction = true;
                    return;
                  }
                  if (!kind) recordCompactionFailure(diagnostic.code || code || 'stream_failed', value);
                  // A 200 SSE response.failed can carry the same deterministic
                  // 105-turn / 1000-item limits as an HTTP 4xx. No model or tool
                  // content has been delivered yet here, so apply the same
                  // learn or perform the bounded item trim, then retry only the
                  // safe recovery path already accepted by the HTTP branch.
                  const recovered = prepareContextLimitRecovery(diagnostic, value, response.headers,
                    imageReplayUnsafe, bufferedContentReplayable);
                  if (recovered) {
                    settled = true;
                    detach();
                    try { responseAccumulator?.cleanup(); } catch {}
                    responseAccumulator = null;
                    discard();
                    dispatch();
                    return;
                  }
                  // SSE response.failed can report an explicit account capability
                  // rejection (text-only account or missing source model). Treat
                  // it like the equivalent HTTP 400: retry only while nothing was
                  // delivered and the request is not bound, with a two-replay cap.
                  const capabilityReason = !serverAction && !everForwarded && !boundRequest()
                    && !isCompactionEndpoint && !contextGuardDecision?.compactionRequest
                    ? accountCapabilityReason(diagnostic, value) : null;
                  if (capabilityReason && capabilityHttp400Retries < 2
                      && schedule('transport', response, diagnostic.code || 'capability_rejected')) {
                    capabilityHttp400Retries++;
                    stats.streamRetryErrors++;
                    requestLog('capability-http400-retry', {status: 200, source: 'sse-response-failed',
                      attempt: capabilityHttp400Retries, maxAttempts: 2, reason: capabilityReason});
                    settled = true;
                    detach();
                    try { responseAccumulator?.cleanup(); } catch {}
                    responseAccumulator = null;
                    discard();
                    return;
                  }
                  if (capabilityReason && capabilityHttp400Retries > 0) {
                    requestLog('capability-http400-exhausted', {status: 200, source: 'sse-response-failed',
                      attempts: capabilityHttp400Retries + 1, reason: capabilityReason});
                  }
                  const streamLimitReason = diagnostic.kind === 'streamLimit' && !serverAction
                    && !everForwarded && !imageReplayUnsafe && !boundRequest()
                    && !isCompactionEndpoint && !contextGuardDecision?.compactionRequest
                    && !hasGeneratedContent(value) && streamLimitRetries < 1;
                  if (streamLimitReason && schedule('availability', response,
                      diagnostic.code || 'upstream_stream_duration_exceeded')) {
                    streamLimitRetries++;
                    stats.streamRetryErrors++;
                    requestLog('stream-limit-retry', {status: 200, source: 'sse-response-failed',
                      attempt: streamLimitRetries, errorCode: diagnostic.code || 'upstream_stream_duration_exceeded'});
                    settled = true;
                    detach();
                    try { responseAccumulator?.cleanup(); } catch {}
                    responseAccumulator = null;
                    discard();
                    return;
                  }
                  // No model/tool output has been delivered to the client. Discard
                  // the whole rejected response instead of repeating client tools.
                  if ((!serverAction || localOnly) && kind && schedule(kind, response, internal ? code : undefined)) {
                    rotateCapacitySession(value, response, imageReplayUnsafe, bufferedContentReplayable, diagnostic);
                    settled = true; detach();
                    stats.streamRetryErrors++;
                    discard();
                    return;
                  }
                  settled = true; detach(); discard();
                  // Failed output must not be delivered as executable client tools.
                  // A legacy Sub2API request-body overload can carry code
                  // model_not_found; normalize it to the corrected retryable
                  // overload shape so Codex does not claim the model is gone.
                  const capacityError = safeIngressError(value, response, serverAction || imageReplayUnsafe);
                  const finalError = capacityError
                    ? {...capacityError, type: 'service_unavailable_error', code: 'server_is_overloaded'}
                    : missingDetails ? {type: 'upstream_error', code: 'upstream_failed_without_details',
                      message: 'Upstream returned response.failed without error details; the filter retry limit or deadline was reached.'}
                    : value.error || value.response?.error || value;
                  finishError(capacityError
                    ? {statusCode: 503, headers: ingressHeaders(response, true)}
                    : {statusCode: 502, headers: ingressHeaders(response, false)}, Buffer.from(JSON.stringify({error: finalError})),
                    serverAction || imageReplayUnsafe || compactionEvidenceBlocked(value));
                  return;
                }
                 if (event === 'response.completed') {
                   if (finish()) markCompleted(value);
                  return;
                }
                if (event === 'response.unconfirmed') {
                  requestLog('terminal-unconfirmed', {source:'sse-buffered'});
                  finish(false);
                  return;
                }
                if (event === 'response.canceled') {
                  finish(false,'canceled');
                  return;
                }
                if (event === 'response.incomplete') {
                  logIncompleteResponse(value, 'sse-buffered', opening);
                  finish(false);
                  return;
                }
                if (!atEnd && requestBufferMode === 'stream' && !forwarded && event.endsWith('.delta')) { trigger = true; break; }
              }
              if (!atEnd && pending.length > frameLimit) {
                serverAction = imageReplayUnsafe = true;
                trigger = true;
              }
              if (trigger) forwardStream();
            };
            const ended = () => {
              if (settled || discarded || stopped || res.destroyed) return;
              if (awaitingImageEnd) { awaitingImageEnd(true); return; }
              // Some compatible relays omit the final blank line. Only a complete,
              // parseable terminal event counts. An incomplete JSON tail is unsafe.
              pending += decoder.end();
              if (pending.trim()) {
                pending += '\n\n';
                inspect(Buffer.from('\n\n'),true);
                if (settled || discarded || stopped || res.destroyed) return;
              }
              detach();
              attemptFailed(new Error('stream_closed_before_completed'));
            };
            const tap = chunk => {
              if (completedSeen || stopped || !forwarded) return;
              if (chunk) pending += decoder.write(chunk);
               let boundary;
               while ((boundary = sseBoundary(pending))) {
                const frame = pending.slice(0, boundary.index);
                 pending = pending.slice(boundary.index + boundary.length);
                if (bypassFrame) { bypassFrame = false; continue; }
                const parsed = parseFrame(frame);
                if (!parsed) continue;
                const {event, value} = parsed;
                if (event === 'response.unconfirmed') { outcome='failed'; completedSeen=true; requestLog('terminal-unconfirmed', {source:'sse-streamed'}); return; }
                if (event === 'response.completed') { markCompleted(value); return; }
                if (event === 'response.canceled') {
                  outcome = 'canceled'; completedSeen = true; return;
                }
                if (event === 'response.incomplete') {
                  outcome = 'failed';
                  completedSeen = true;
                  logIncompleteResponse(value, 'sse-streamed', opening);
                  return;
                }
                if (event === 'error' || event === 'response.failed') {
                  outcome = 'failed';
                  completedSeen = true;
                  const kind = nonRetryableBusiness(value) ? null : retryErrorClass({...value, type: event});
                  const diagnostic = errorDiagnostic(value);
                  const specificCode = diagnostic.code && diagnostic.code !== 'other'
                    ? diagnostic.code + '_after_content' : 'error_after_content';
                  requestLog('stream-error', {kind: kind || diagnostic.kind || 'other',
                    errorCode: specificCode, evidence:failureEvidence(), errorDetailsPresent: !!(value.error || value.response?.error),
                    retryable: false});
                  if (!kind) recordCompactionFailure(diagnostic.code || 'error_after_content', value);
                  // The client has seen content. Record the next-turn policy,
                  // never trim or replay this response after delivery.
                  if (diagnostic.kind === 'contextLimit') learnObservedLimit(value, response.headers);
                  if (kind) learnBufferedModel({kind, errorCode: specificCode});
                }
              }
              if (bypassFrame || pending.length > frameLimit) {
                if (!bypassFrame) requestLog('sse-frame-passthrough',{source:'streamed'});
                bypassFrame = true;
                pending = pending.match(/[\r\n]{1,3}$/)?.[0] || '';
              }
            };
            const endedAfterForward = () => {
              if (!forwarded || completedSeen || stopped) return;
              pending += decoder.end();
              if (pending.trim()) {
                pending += '\n\n'; tap();
                if (completedSeen) {
                  const sink = responseTransform || res;
                  if (!sink.writableEnded && !sink.destroyed) sink.write('\n\n');
                  return;
                }
              }
              outcome = 'failed';
              requestLog('transport-error', {kind: 'transport', stage: 'after-output', code: 'stream_closed_after_forward',
                errorCode: 'stream_incomplete', retryable: false});
            };
            stream.on('data', inspect);
            stream.once('end', ended);
            return;
          }
          if (isResponses && response.statusCode >= 200 && response.statusCode < 300 && !isSse) {
            const chunks = [];
            let size = 0;
            const forwardBuffered = (buffer, decodedBody = false, finalOutcome = 'success', jsonValue = null) => {
              if (stopped || res.destroyed) return;
              settled = true;
              everForwarded = true;
              response.removeListener('error', attemptFailed);
              response.removeAllListeners('aborted');
              upstreamRequest.setTimeout(0);
              outcome = finalOutcome;
              stopHeartbeat();
              observe('forwarded', {requestId, ttfbMs: Date.now() - startedAt,
                status: response.statusCode, streaming: false});
              if (res.headersSent) {
                // A heartbeat committed the client to SSE even if the provider
                // replied in JSON. Keep its actual terminal status and output.
                const payload = jsonValue?.response ?? jsonValue;
                const terminal = finalOutcome === 'canceled'
                  ? (payload?.status === 'cancelled' || jsonValue?.type === 'response.cancelled' ? 'response.cancelled' : 'response.canceled')
                  : responseTerminal(jsonValue?.type,jsonValue)==='unconfirmed' ? 'response.done' : finalOutcome === 'failed' ? 'response.incomplete' : 'response.completed';
                if (!payload || typeof payload !== 'object' || Array.isArray(payload)
                    || (terminal === 'response.completed' && (finalOutcome === 'unconfirmed'
                        || responseTerminal(jsonValue?.type,jsonValue) !== 'completed'))
                    || (terminal === 'response.completed' && payload.status !== 'completed'
                        && jsonValue?.type !== 'response.completed')) {
                  outcome = 'failed';
                  endStreamError({code:'invalid_upstream_response',message:'Expected a terminal Responses event.'});
                } else {
                  res.end('event: ' + terminal + '\ndata: ' + JSON.stringify({type: terminal, response: payload}) + '\n\n');
                }
                response.destroy();
                return;
              }
              const headersOut = cleanHeaders(response.headers);
              if (decodedBody) delete headersOut['content-encoding'];
              headersOut['content-length'] = String(buffer.length);
              res.writeHead(response.statusCode, headersOut);
              res.end(buffer);
              response.destroy();
            };
            response.on('data', chunk => {
              size += chunk.length;
              if (size > limit) {
                response.destroy(new Error('response_too_large'));
                return;
              }
              chunks.push(chunk);
            });
            response.once('end', () => {
              if (stopped || res.destroyed) return;
              const bodyBuffer = Buffer.concat(chunks);
              let value = null, decodedText = '';
              try {
                decodedText = decodeBody(bodyBuffer, response.headers['content-encoding'], limit).toString('utf8');
                value = JSON.parse(decodedText);
              } catch {}
              const detail = value?.error || value?.response?.error;
              if (!value && /^\s*(?:<!doctype\s+html\b|<html\b)/i.test(decodedText)) {
                const code = 'upstream_html_response';
                requestLog('http-error', {status: response.statusCode, kind: 'transport', errorCode: code});
                settled = true;
                if (!retries && !input?.previous_response_id && !input?.conversation && input?.store !== true
                    && !isCompactionEndpoint && schedule('transport', response, code)) { discard(); return; }
                finishError({statusCode:502,headers:{'content-type':'application/json'}},
                  Buffer.from(JSON.stringify({error:{code,message:'Expected a Responses payload, received HTML.'}})));
                return;
              }
              const textualTemporary = !value && /currently\s+experiencing\s+high\s+demand\b/i.test(decodedText);
              if (value && !imageRecovery.uniqueJsonMembers(decodedText)) {
                requestLog('terminal-unconfirmed', {source:'json', reason:'duplicate-members'});
                forwardBuffered(bodyBuffer,false,'unconfirmed');return;
              }
              const terminalState = responseTerminal(value?.type,value);
              if (terminalState === 'unconfirmed') {
                requestLog('terminal-unconfirmed', {source:'json'});
                forwardBuffered(bodyBuffer,false,'failed',value);return;
              }
              if (terminalState === 'canceled') {
                forwardBuffered(bodyBuffer,false,'canceled',value);
                return;
              }
              const incomplete = terminalState === 'incomplete' || value?.status === 'incomplete' || value?.response?.status === 'incomplete'
                || value?.type === 'response.incomplete';
              if (incomplete) {
                logIncompleteResponse(value, 'json');
                forwardBuffered(bodyBuffer, false, 'failed', value);
                return;
              }
              if (terminalState === 'failed') {
                settled = true;
                requestLog('http-error',{status:response.statusCode,kind:'other',errorCode:'terminal_status_conflict'});
                finishError(response,bodyBuffer);
                return;
              }
              const envelopeError = Boolean(detail) || value?.status === 'failed' || value?.response?.status === 'failed'
                || value?.type === 'response.failed' || value?.type === 'error' || textualTemporary;
              if (envelopeError) {
                applyRelayHints(value, response, decodedText);
                const kind = requestBodyCapacityError(value)
                  ? (safeIngressError(value, response, serverAction || imageReplayUnsafe) ? 'availability' : null)
                  : (nonRetryableBusiness(value) || hasGeneratedContent(value)) ? null : (retryErrorClass(value) || (!detail && (textualTemporary
                  || value?.status === 'failed' || value?.response?.status === 'failed') ? 'transport' : null));
                const diagnostic = errorDiagnostic(value);
                const code = String(detail?.code || detail?.type || value?.type || 'other')
                  .replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 80);
                requestLog('http-error', {status: response.statusCode, kind: kind || diagnostic.kind || 'other',
                  errorCode: kind ? errorLabel(kind) : diagnostic.code || code,
                  diagnosticCode: diagnostic.code || null});
                const imageDiagnostic = imageRecovery.imageDiagnostic(decodedText, response.headers['content-type'] || '');
                if (imageDiagnostic && tryImageRecovery(imageDiagnostic, response, bodyBuffer)) return;
                if (!kind) recordCompactionFailure(diagnostic.code || code || 'http_error', value);
                const recovered = prepareContextLimitRecovery(diagnostic, value, response.headers, imageReplayUnsafe);
                if (recovered) {
                  settled = true;
                  discard();
                  dispatch();
                  return;
                }
                if (kind && schedule(kind, response, kind ? errorLabel(kind) : code)) {
                  settled = true; discard(); return;
                }
                settled = true;
                const capacityError = safeIngressError(value, response, serverAction || imageReplayUnsafe);
                if (capacityError) {
                  finishError({statusCode:503, headers:ingressHeaders(response,true)},
                    Buffer.from(JSON.stringify({error:{...capacityError,type:'service_unavailable_error',code:'server_is_overloaded'}})));
                } else finishError(response, bodyBuffer);
                return;
              }
              if (!value || typeof value !== 'object' || Array.isArray(value)) {
                settled = true;
                const code = 'invalid_upstream_response';
                requestLog('http-error',{status:response.statusCode,kind:'other',errorCode:code});
                finishError({statusCode:502,headers:{'content-type':'application/json'}},
                  Buffer.from(JSON.stringify({error:{code,message:'Expected a valid Responses object.'}})));
                return;
              }
              const completed = responseTerminal(value.type || (value.status==='completed' || value.response?.status==='completed'
                ? 'response.completed' : ''),value) === 'completed';
              if (value?.usage || value?.response?.usage) {
                observe('response-usage', {requestId, usage: value.usage || value.response.usage});
              }
              if (completed) recordCompactionCompleted(value?.usage || value?.response?.usage);
              let forwardedBody = bodyBuffer, decodedBody = false;
              if (completed && (contextGuardDecision?.shouldSignal || contextGuardDecision?.hardContextTokens) && value) {
                const result = patchCompletedUsage(value, contextGuardDecision);
                onGuardSignal(result);
                if (result.changed) {
                  forwardedBody = Buffer.from(JSON.stringify(value));
                  decodedBody = String(response.headers['content-encoding'] || 'identity').toLowerCase() !== 'identity';
                }
              }
              if (completed) accepted(response);
              const pending = input?.background === true && ['queued','in_progress'].includes(value.status);
              const compactOutput = isCompactionEndpoint && Array.isArray(value.output) && !value.status;
              if (!completed && !pending && !compactOutput) requestLog('terminal-unconfirmed',{source:'json'});
              forwardBuffered(forwardedBody, decodedBody, completed || pending || compactOutput ? 'success' : 'unconfirmed', value);
            });
            return;
          }
          if (!isResponses || response.statusCode < 400) {
            forward();
            return;
          }
          const chunks = [];
          let size = 0;
          const collect = chunk => {
            chunks.push(chunk);
            size += chunk.length;
            if (size <= ERROR_LIMIT) return;
            response.removeListener('data', collect);
            response.removeListener('end', completed);
            forward(Buffer.concat(chunks));
          };
          const completed = () => {
            if (stopped || res.destroyed) return;
            const errorBody = Buffer.concat(chunks);
            let value, decoded;
            try { decoded = decodeBody(errorBody, response.headers['content-encoding'], ERROR_LIMIT).toString('utf8'); } catch {}
            try { value = JSON.parse(decoded); } catch {}
            // Some gateways wrap deterministic business errors in plain 5xx
            // text. Never scan success payloads or HTML pages for limits.
            if (!value && decoded && !/^\s*</.test(decoded) && (errorDiagnostic(decoded).kind === 'contextLimit' || nonRetryableBusiness(decoded))) {
              value = {error: {message: decoded}};
            }
            applyRelayHints(value, response, decoded);
            // Only the known ALB HTML page is retried among 400s; generic HTTP
            // 400 and explicit auth/quota/parameter errors keep their behavior.
            const albBadRequest = response.statusCode === 400 && isAlbBadRequestPage(
              value ? value.error?.code === 'cc_switch_upstream_error' ? value.error.message : '' : decoded);
            const detected = retryErrorClass(value, response.statusCode) || (/currently\s+experiencing\s+high\s+demand\b/i.test(decoded) ? 'transport' : null);
            let kind = albBadRequest ? 'transport' : ((detected === 'resource' && [400, 502].includes(response.statusCode))
              || (detected === 'rateLimit' && [400, 429].includes(response.statusCode))
              || detected === 'transport'
              || (detected === 'availability' && response.statusCode === 503) ? detected : null);
            // Legacy relays map an ingress memory rejection to 400/404 or a
            // generic 5xx. Only a confirmed, safe rejection uses availability.
            if (requestBodyCapacityError(value)) {
              kind = safeIngressError(value, response, serverAction || imageReplayUnsafe) ? 'availability' : null;
            }
            // A gateway can return just a throttle status and a retry interval.
            if (!kind && upstreamBuild.replay.overloads.includes(response.statusCode) && errorBody.length === 0
                && serverWaitMs(response.headers) > 0) kind = 'rateLimit';
            // Generic relay/gateway 5xx bodies were the top source of avoidable
            // client-visible failures in production; treat them as transport.
            if (!kind && response.statusCode >= 500 && !albBadRequest && !nonRetryableBusiness(value)) {
              kind = 'transport';
            }
            if ([401, 402, 403].includes(response.statusCode) || nonRetryableBusiness(value) || hasGeneratedContent(value)
                || (requestBodyCapacityError(value) && !safeIngressError(value, response, serverAction || imageReplayUnsafe))) kind = null;
            if (response.statusCode === 429 && !requestBodyCapacityError(value) &&
                requestBodyCapacityError({message:value?.error?.message || value?.response?.error?.message || ''})) kind = null;
            const requestRefusal=imageRecovery.requestRejection(decoded,response.statusCode,response.headers['content-type'] || '');
            // Configuration failures remain terminal. A cutover lock rejected
            // this request before dispatch, so use the verified availability
            // budget and Retry-After without rotating sessions or credentials.
            if (requestRefusal) {
              kind=!requestRefusal.limitBytes && !serverAction && !imageReplayUnsafe && !preserveOnly && !boundRequest() &&
                !everForwarded && !hasGeneratedContent(value) && !replayBlocked(response) ? 'availability' : null;
            }
            const diagnostic = errorDiagnostic(value);
              const code = String(value?.error?.code || value?.error?.type || 'other').replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 80);
            const specificCodes = new Set(['session_turn_limit_exceeded', 'input_item_limit_exceeded',
                'source_model_unavailable', 'model_not_found', 'unsupported_input_modality',
                'upstream_stream_duration_exceeded', 'upstream_http2_stream_error',
                'upstream_response_stream_interrupted', 'upstream_overloaded',
                'request_body_buffering_capacity']);
              const errorCode = requestRefusal ? requestRefusal.code : authUnavailable(value || decoded) ? 'auth_unavailable' : response.statusCode === 400 && !kind && diagnostic.code === 'upstream_error' ? 'upstream_error'
                : albBadRequest ? 'alb_bad_request'
                : specificCodes.has(diagnostic.code) ? diagnostic.code : kind ? errorLabel(kind) : diagnostic.code || code;
            requestLog('http-error', {status: response.statusCode, kind: kind || diagnostic.kind || 'other', errorCode,
              diagnosticCode: requestRefusal?.code || diagnostic.code || null,
              ...(requestRefusal?.limitBytes ? {limitBytes:requestRefusal.limitBytes,limitFloor:requestRefusal.limitFloor===true,requestBytes:body.length} : {})});
            if (requestRefusal?.limitBytes) {
              const limitBytes=requestRefusal.limitBytes;
              const signed=['content-digest','content-md5','digest','signature','signature-input','x-amz-content-sha256'].some(name=>headers[name]!=null);
              const allowed=!signed && !serverAction && !imageReplayUnsafe && !everForwarded && !stopped && !res.destroyed &&
                !preserveOnly && !boundRequest() && !replayBlocked(response) && !imageWorker && !isCompactionEndpoint &&
                !contextGuardDecision?.compactionRequest && !nonRetryableBusiness(value) && !hasGeneratedContent(value) &&
                retries<MAX_RETRIES && Date.now()<deadlineAt;
              const smaller=allowed && imageRecovery.compactRejectedRequest(body,limitBytes);
              if (smaller && Date.now()<deadlineAt && !res.destroyed && !stopped) {
                const previousBytes=body.length;
                settled=true;
                discard();
                body=smaller;
                requestBytes=body.length;
                headers['content-length']=String(requestBytes);
                bodyRetryDispatched=true;
                retries++;
                requestLog('request-body-limit-retry',{limitBytes,limitFloor:requestRefusal.limitFloor===true,previousBytes,requestBytes,retry:retries});
                dispatch();
                return;
              }
              settled=true;
              finishError(response,errorBody);
              return;
            }
            // Native compaction is a replay-safe, no-output request.  Some upstream
            // accounts reject it with a generic HTTP 400 "upstream_error" while
            // other accounts handle it correctly.  A fresh request can be routed to
            // another account by Sub2API (weighted round-robin), so try a small
            // number of account-level replays before learning a window-scoped
            // compaction failure.  Never apply this to normal generation requests.
            const genericRejection = !replayBlocked(response) && !kind && !serverAction && !imageReplayUnsafe && maskedRejection(value,response);
            if (genericRejection && contextGuardDecision?.compactionRequest && !everForwarded
                && response.statusCode === 400 && errorCode === 'upstream_error'
                && compactionHttp400Retries < 2) {
              if (schedule('transport', response, errorCode)) {
                compactionHttp400Retries++;
                requestLog('compaction-http400-retry', {status: response.statusCode,
                  attempt: compactionHttp400Retries, maxAttempts: 2});
                settled = true;
                discard();
                return;
              }
            }
            if ([400,413,422].includes(response.statusCode) && decoded) {
              const diagnosticImage = imageRecovery.imageDiagnostic(decoded,response.headers['content-type'] || '');
              if (diagnosticImage && tryImageRecovery(diagnosticImage,response,errorBody)) return;
            }
            // Some accounts accept only text (observed 2026-12-29 on
            // provider-b.example.com: "本站只收文本"). Sub2API wraps that deterministic
            // 400 as generic upstream_error and does not fail over. For an
            // uncommitted request that contains an image/file/audio, replay the
            // same body a few times so another account can serve it. Explicit
            // image-limit errors were already handled above; text-only requests
            // and bound/stateful requests retain the original behavior.
            const explicitCapability = !replayBlocked(response) && !serverAction && !imageReplayUnsafe
              && !everForwarded && !boundRequest() && !isCompactionEndpoint && !contextGuardDecision?.compactionRequest
              && response.statusCode === 400 ? accountCapabilityReason(diagnostic, value) : null;
            // The observer can show that some accounts lack the requested
            // model. A masked generic 400 may be that account-specific failure,
            // so allow the same bounded fresh replay used for explicit evidence.
            const observedMasked = genericRejection && !explicitCapability && observedUnavailableModel()
              ? 'observed-model-unavailable' : null;
            if (((genericRejection && requestHasNonText && errorCode === 'upstream_error') || explicitCapability || observedMasked)
                && capabilityHttp400Retries < 2) {
              if (schedule('transport', response, errorCode)) {
                capabilityHttp400Retries++;
                requestLog('capability-http400-retry', {status: response.statusCode, attempt: capabilityHttp400Retries,
                  maxAttempts: 2, reason: explicitCapability || observedMasked || 'nontext-input'});
                settled = true;
                discard();
                return;
              }
            }
            if (!kind) {
              if (capabilityHttp400Retries > 0 && (explicitCapability || observedMasked
                  || (requestHasNonText && response.statusCode === 400 && errorCode === 'upstream_error'))) {
                requestLog('capability-http400-exhausted', {status: response.statusCode,
                  attempts: capabilityHttp400Retries + 1,
                  reason: explicitCapability || observedMasked || 'nontext-input'});
              }
              if (!nonRetryableBusiness(value) && !hasGeneratedContent(value) && !boundRequest())
                recordCompactionFailure(errorCode, value, genericRejection ? response.statusCode : null);
            }
            // A stream-duration limit is safe to retry once before any output
            // was delivered; after delivery the normal path still refuses replay.
            const preOutputStreamLimit = diagnostic.kind === 'streamLimit' && !hasGeneratedContent(value)
              && !everForwarded && !boundRequest() && !imageReplayUnsafe && !serverAction
              && !isCompactionEndpoint && !contextGuardDecision?.compactionRequest && streamLimitRetries < 1;
            if (preOutputStreamLimit && schedule('availability', response, errorCode)) {
              streamLimitRetries++;
              requestLog('stream-limit-retry', {status: response.statusCode, attempt: streamLimitRetries,
                errorCode: diagnostic.code || errorCode});
              settled = true;
              discard();
              return;
            }
            // Sub2API masks many upstream 400 details behind the exact generic
            // "Upstream request failed" wrapper. If local guard evidence shows
            // the input already crossed its configured/learned turn or item
            // threshold, fold safely once and retry instead of dead-ending.
            let recoveryDiagnostic = diagnostic;
            if (genericRejection && contextGuardDecision?.enabled && !isCompactionEndpoint
                && !contextGuardDecision.compactionRequest) {
              if (Number.isSafeInteger(contextGuardDecision.inputItemLimit) && contextGuardDecision.inputItemLimit > 0
                  && Number.isSafeInteger(contextGuardDecision.inputItems)
                  && contextGuardDecision.inputItems >= contextGuardDecision.inputItemLimit) {
                recoveryDiagnostic = {code: 'input_item_limit_exceeded',
                  hardInputItemLimit: contextGuardDecision.inputItemLimit, inferredFromLocalThreshold: true};
              } else if (Number.isSafeInteger(contextGuardDecision.turnLimit) && contextGuardDecision.turnLimit > 0
                  && contextGuardDecision.turns >= contextGuardDecision.turnLimit) {
                recoveryDiagnostic = {code: 'session_turn_limit_exceeded',
                  hardTurnLimit: contextGuardDecision.turnLimit, inferredFromLocalThreshold: true};
              }
            }
            const recovered = prepareContextLimitRecovery(recoveryDiagnostic, value, response.headers, imageReplayUnsafe);
            if (recovered) {
              settled = true;
              discard();
              dispatch();
              return;
            }
            if (schedule(kind, response, errorCode)) {
              rotateCapacitySession(value, response, imageReplayUnsafe, false, diagnostic);
              settled = true; discard(); return;
            }
            settled = true;
            const capacityError = safeIngressError(value, response, serverAction || imageReplayUnsafe);
            if (capacityError) {
              finishError({statusCode: 503, headers: ingressHeaders(response, true)},
                Buffer.from(JSON.stringify({error: {...capacityError, type: 'service_unavailable_error', code: 'server_is_overloaded'}})));
            } else finishError(response, errorBody);
          };
          response.on('data', collect);
          response.once('end', completed);
        });
        upstreamRequest.once('socket', socket => {
          connection.socket = true;
          connection.tcp = !socket.connecting;
          connection.tls = connection.https && connection.tcp && socket.secureConnecting === false;
          if (socket.connecting) {
            connection.lookup = !require('node:net').isIP(upstream.hostname.replace(/^\[|\]$/g,''));
            socket.once('lookup', error=>{ if (!error) connection.lookup = false; });
            socket.once('connect', ()=>{ connection.lookup=false; connection.tcp=true; });
          }
          if (connection.https && !connection.tls) socket.once('secureConnect',()=>{connection.tls=true;});
        });
        upstreamRequest.once('finish',()=>{ connection.sent = true; });
        upstreamRequest.on('error', attemptFailed);
        if (isResponses) {
          // Repeated first-byte waits can reflect a slow model. Give the next
          // attempt more time within the original deadline. Never time out a
          // quiet stream here after its SSE headers have arrived.
          const waitMs = idleTimeoutMs * (2 ** headerTimeouts);
          // The total deadline has its own timer. Capping the socket timeout at
          // that deadline makes the two timers race and can misreport a timeout.
          if (waitMs > 0 && waitMs < deadlineAt - Date.now()) {
            upstreamRequest.setTimeout(waitMs, () => {
              if (settled || discarded || stopped) return;
              // A slow acknowledgement after a complete write may already be
              // billed. Allow one grace interval on the SAME socket, never POST twice.
              if (!connection.received && connection.sent && !headerTimeouts && waitMs < deadlineAt - Date.now()) {
                headerTimeouts++;
                requestLog('response-headers-pending',{waitMs,stage:'awaiting-headers'});
                // A ClientRequest may emit timeout only once. A second socket
                // timeout listener alone leaves the request hanging until deadline.
                headerGrace = setTimeout(()=>{
                  if (!connection.received) attemptFailed(new Error('upstream_idle_timeout'));
                }, waitMs);
                headerGrace.unref();
                return;
              }
              attemptFailed(new Error('upstream_idle_timeout'));
            });
          }
        }
        if (body) upstreamRequest.end(body);
        else req.pipe(upstreamRequest);
      };
      startHeartbeat();
      dispatch();
    } catch (error) {
      stats.blockedRequests++;
    log('blocked', {code: error.code || 'filter_error'});
      sendError(res, error instanceof FilterError ? error : new FilterError('local_filter_error', 'Local filter failed to handle request.', 500));
    }
  });
  server.on('upgrade', (req, socket) => {
    const body = 'Use Responses over HTTP/SSE; WebSocket filtering is not supported.';
    socket.end('HTTP/1.1 426 Upgrade Required\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: '
      + Buffer.byteLength(body) + '\r\n\r\n' + body);
  });
  server.endDashboardStreams = () => {
    const dashboardCount = dashboardStreams.size;
    for (const stream of dashboardStreams) if (!stream.destroyed && !stream.writableEnded) stream.end();
    return {dashboardStreams:dashboardCount, activeRequests:stats.activeRequests};
  };
  server.requestTimeout = 120000;
  return server;
}

module.exports = {SERVICE, ADMIN, FILTER_VERSION, requireOnlinePolicy, FilterError, filterResponsesRequest, statePreserveReason, localOrigin, upstreamOrigin, isProxyLoopTarget, makeProxy,
  decodeBody, retryDelayMs, outageDelay, nonRetryableBusiness, connectionPhaseOf, permanentTransportError};
