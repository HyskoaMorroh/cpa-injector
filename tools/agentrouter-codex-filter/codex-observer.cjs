'use strict';

// Local evidence learner for the Codex filter.
//
// Sources (all read-only):
//   1. Codex session JSONL: what the local client actually reported as a turn error.
//   2. CC Switch log: provider/session sync activity (not an upstream error source).
//   3. Filter log: failed native-compaction requests.
//   4. Sub2API read-only ops errors: account/model attribution for upstream failures.
//   5. Optional Codex SQLite retry counters. Never use them for attribution or routing.
//
// Only normalized classifications, limits, channel hosts, model names, timestamps
// and error ids are persisted. Request bodies, prompts, images, credentials, full
// upstream error bodies and user identifiers are never written to observer state.

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const {observedImageBytes} = require('./image-recovery.cjs');
const {errorDiagnostic} = require('./context-guard.cjs');
const {build: upstreamBuild} = require('./online-policy.cjs');

const VERSION = 1;
const DEFAULT_LOOKBACK_HOURS = 24;
const MAX_LOOKBACK_HOURS = 168;
const SESSION_TAIL_BYTES = 6 * 1024 * 1024;
const MAX_FILES_PER_RUN = 40;
const MAX_SESSION_BYTES_PER_RUN = 128 * 1024 * 1024;
const MAX_SESSION_FILE_READ_BYTES = 16 * 1024 * 1024;
const FILTER_TAIL_BYTES = 8 * 1024 * 1024;
const CC_SWITCH_TAIL_BYTES = 512 * 1024;
const MAX_EVIDENCE = 120;
const MAX_CODEX_ERRORS = 60;
const MAX_LINKS = 60;
const MAX_SEEN = 2000;
const CORRELATION_WINDOW_MS = 20000;
const NATIVE_COMPACTION_WINDOW_MS = 4000;
const LOCK_STALE_MS = 120000;
const ADMIN_PAGE_SIZE = 500;
const ADMIN_MAX_PAGES = 6;
const ADMIN_TIMEOUT_MS = 12000;
const ADMIN_DETAIL_TIMEOUT_MS = 6000;
const ADMIN_DETAIL_MAX = 200;
const ADMIN_DETAIL_CONCURRENCY = 8;

const KIND_LABELS = Object.freeze({
  session_turn_limit: '回合上限',
  input_item_limit: '输入项上限',
  text_only: '仅接受文本',
  image_limit: '图片字节上限',
  native_compaction_rejected: '原生压缩被账号拒绝',
  compaction_unsupported: '账号不支持上下文压缩',
  source_model_unavailable: '账号缺少该模型',
  overloaded: '上游过载',
  request_body_buffering_capacity: '请求体缓冲容量耗尽',
  max_output_tokens: '单次输出未完成',
  auth_unavailable: '认证不可用',
  http2_stream_error: 'HTTP/2 流错误',
  stream_interrupted: '响应流中断',
  stream_timeout: '响应流超时',
  stream_disconnected: '完成前断连',
  thinking_signature_invalid: '加密历史签名失效',
  invalid_encrypted_content: '加密历史内容无效',
  gateway_timeout_524: '网关 524 超时',
  context_limit: '上下文容量上限',
  compaction_interrupted: '压缩中断',
  generic_upstream_400: '上游通用 400',
  upstream_error_502: '上游 502',
  service_unavailable: '服务暂不可用',
  upstream_400: '上游 400',
  upstream_error: '上游错误',
  rate_limit: '上游限流',
  other: '其他'
});

const SEED_KIND_MAP = Object.freeze({
  input_item_limit_exceeded: 'input_item_limit',
  session_turn_limit_exceeded: 'session_turn_limit',
  upstream_response_stream_interrupted: 'stream_interrupted',
  service_temporarily_unavailable: 'overloaded',
  upstream_overloaded: 'overloaded',
  upstream_http2_stream_error: 'http2_stream_error',
  thinking_signature_invalid: 'thinking_signature_invalid',
  upstream_request_failed: 'upstream_error'
});

const positiveInt = value => Number.isSafeInteger(value) && value > 0 ? value : null;
const isObject = value => value && typeof value === 'object' && !Array.isArray(value);
const iso = value => new Date(value).toISOString();
const laterIso = (previous, candidate) => !previous || (candidate && candidate > previous)
  ? (candidate || previous || null) : previous;

function cleanModel(value) {
  const text = String(value == null ? '' : value).trim();
  return text.length <= 100 && /^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$/.test(text) ? text : '';
}

function cleanHost(value) {
  const text = String(value == null ? '' : value).trim().toLowerCase().replace(/:\d+$/, '');
  return text.length <= 253 && /^[a-z0-9][a-z0-9.-]*$/.test(text) ? text : '';
}

function parseAccountHost(accountName) {
  const text = String(accountName == null ? '' : accountName).trim();
  const match = /^[A-Za-z]+-(.+)-[0-9a-fA-F]{8}$/.exec(text);
  return match ? cleanHost(match[1]) : '';
}

function safeErrorCode(error, fallback = 'read-error') {
  const raw = String(error && (error.code || error.name) || fallback).toLowerCase();
  return /^[a-z0-9_-]{1,40}$/.test(raw) ? raw : fallback;
}

function readJson(file) {
  try {
    const value = JSON.parse(fs.readFileSync(file, 'utf8'));
    return isObject(value) ? value : null;
  } catch { return null; }
}

function writeJsonAtomic(file, value) {
  fs.mkdirSync(path.dirname(file), {recursive: true});
  const temp = file + '.tmp-' + process.pid;
  fs.writeFileSync(temp, JSON.stringify(value, null, 2) + '\n', 'utf8');
  fs.renameSync(temp, file);
}

function readTail(file, maxBytes) {
  const stat = fs.statSync(file);
  const start = Math.max(0, stat.size - maxBytes);
  const length = stat.size - start;
  const buffer = Buffer.alloc(length);
  const fd = fs.openSync(file, 'r');
  try {
    let read = 0;
    while (read < length) {
      const count = fs.readSync(fd, buffer, read, length - read, start + read);
      if (!count) break;
      read += count;
    }
    return {buffer: buffer.subarray(0, read), start, size: stat.size};
  } finally {
    fs.closeSync(fd);
  }
}

function finishText(buffer, start) {
  if (start === 0) return buffer.toString('utf8');
  // The first line may start in the middle of a JSON object.
  const newline = buffer.indexOf(0x0a);
  return newline >= 0 ? buffer.subarray(newline + 1).toString('utf8') : '';
}

function normalizeKind(kind) {
  const code = String(kind == null ? '' : kind).trim().toLowerCase();
  return SEED_KIND_MAP[code] || code || 'other';
}

function labelForKind(kind) {
  return KIND_LABELS[kind] || KIND_LABELS.other;
}

function detailForKind(kind, values = {}) {
  const label = labelForKind(kind);
  if (kind === 'session_turn_limit') {
    return values.hardTurnLimit ? `会话模型已回复 ${values.hardTurnLimit} 轮，达到上游上限` : '上游拒绝：会话回复轮次达到上限';
  }
  if (kind === 'input_item_limit') {
    return values.hardInputItemLimit ? `输入项达到 ${values.hardInputItemLimit} 项上限` : '上游拒绝：输入项达到上限';
  }
  if (kind === 'text_only') return '该账号仅接受文本，拒绝图片/音频/文件等非文本内容';
  if (kind === 'image_limit') {
    return values.hardImageBytes ? `单张图片上限 ${values.hardImageBytes} 字节` : '上游拒绝：图片超过字节上限';
  }
  if (kind === 'native_compaction_rejected') return '原生压缩请求被该账号以通用 HTTP 400 拒绝';
  if (kind === 'compaction_unsupported') return '该账号不支持上下文压缩（上游能力限制）';
  if (kind === 'source_model_unavailable') return '该账号没有请求的源模型';
  if (kind === 'context_limit') return '上下文容量达到上游上限';
  if (kind === 'http2_stream_error') return '上游 HTTP/2 响应流中断';
  if (kind === 'stream_interrupted') return '上游响应流被中断';
  if (kind === 'stream_timeout') return '上游响应超过最大流持续时间';
  if (kind === 'stream_disconnected') return '上游在 response.completed 前断开';
  if (kind === 'gateway_timeout_524') return '网关在等待上游响应时返回 524';
  if (kind === 'overloaded') return '上游服务过载 / 暂不可用';
  if (kind === 'request_body_buffering_capacity') return '上游暂时无法缓冲请求体，检查并发量及等待时间';
  if (kind === 'max_output_tokens') return '核对同一请求的输出预算和用量，不能据此推断会话窗口';
  if (kind === 'auth_unavailable') return '上游账号认证不可用';
  if (kind === 'compaction_interrupted') return 'Codex 报告压缩中断';
  if (kind === 'generic_upstream_400') return '上游通用 400（错误正文未提供具体原因）';
  return label;
}

function classifyMessage(message, status = null, type = '') {
  let raw = '';
  if (typeof message === 'string') raw = message;
  else if (message != null) {
    try { raw = JSON.stringify(message); } catch { raw = ''; }
  }
  const truncated = raw.length > 8192;
  if (raw.length > 8192) raw = raw.slice(0, 8192);
  const code = String(type == null ? '' : type).toLowerCase();
  const both = (raw + '\n' + code).toLowerCase();
  const httpStatus = Number.isFinite(Number(status)) ? Number(status) : null;

  // Use exactly the proxy's scope and quota checks before learning any numeric ceiling.
  const diagnostic = errorDiagnostic({error:{code, message:raw}, status:httpStatus});
  const usable = !truncated && diagnostic.kind === 'contextLimit' && ![401,403,429].includes(httpStatus);
  if (!truncated && ![401,403,429].includes(httpStatus)) {
    const kind = diagnostic.code === 'request_body_buffering_capacity' ? diagnostic.code
      : code === 'max_output_tokens' ? code : diagnostic.code === 'upstream_overloaded' && diagnostic.kind === 'availability' ? 'overloaded' : null;
    if (kind) return {kind, hardTurnLimit:null, hardInputItemLimit:null, hardContextTokens:null,
      hardImageBytes:null, detail:detailForKind(kind)};
  }
  let match = diagnostic.code;
  if (usable && match === 'session_turn_limit_exceeded') {
    const hardTurnLimit = positiveInt(diagnostic.hardTurnLimit) || null;
    return {kind: 'session_turn_limit', hardTurnLimit,
      hardInputItemLimit: null, hardContextTokens: null, hardImageBytes: null,
      detail: detailForKind('session_turn_limit', {hardTurnLimit})};
  }

  if (usable && match === 'input_item_limit_exceeded') {
    const hardInputItemLimit = positiveInt(diagnostic.hardInputItemLimit) || null;
    return {kind: 'input_item_limit', hardTurnLimit: null,
      hardInputItemLimit, hardContextTokens: null, hardImageBytes: null,
      detail: detailForKind('input_item_limit', {hardInputItemLimit})};
  }

  if (/本站只收文本|只收文本|只接受文本|仅接受文本|仅支持文本|非文本内容|text[- ]only|only\s+(?:accepts?\s+)?text/i.test(raw)) {
    return {kind: 'text_only', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('text_only')};
  }

  if (/不支持.{0,8}(?:上下文)?压缩|not\s+support.{0,24}compact|compaction.{0,24}not\s+supported/i.test(raw)) {
    return {kind: 'compaction_unsupported', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('compaction_unsupported')};
  }

  let hardImageBytes = !truncated && [400,413,422].includes(httpStatus) && /image|图片|图像|附件/i.test(raw)
    ? observedImageBytes(raw, code) : null;
  if (hardImageBytes != null) {
    return {kind: 'image_limit', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes,
      detail: detailForKind('image_limit', {hardImageBytes})};
  }

  if (usable && match === 'context_length_exceeded') {
    const hardContextTokens = positiveInt(diagnostic.hardContextTokens) || null;
    return {kind: 'context_limit', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens, hardImageBytes: null,
      detail: detailForKind('context_limit', {hardContextTokens})};
  }

  if (both.includes('source_model_unavailable')) {
    return {kind: 'source_model_unavailable', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('source_model_unavailable')};
  }
  if (both.includes('thinking_signature_invalid') || /encrypted function output content could not be decrypted/i.test(raw)) {
    return {kind: 'thinking_signature_invalid', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: '加密推理内容无法被当前账号解码'};
  }
  if (/compaction interrupted/i.test(raw)) {
    return {kind: 'compaction_interrupted', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('compaction_interrupted')};
  }
  if (code === upstreamBuild.streamCodes?.HTTP2StreamError || both.includes('upstream_http2_stream_error') || /http\/2 stream (?:failed|error)/i.test(raw)) {
    return {kind: 'http2_stream_error', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('http2_stream_error')};
  }
  if (code === upstreamBuild.streamCodes?.StreamTruncated || /response stream ended before completion|stream disconnected before completion|stream closed before response\.completed/i.test(raw)) {
    return {kind: 'stream_disconnected', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('stream_disconnected')};
  }
  if (code === upstreamBuild.streamCodes?.StreamReadError || /response stream was interrupted|upstream response stream was interrupted/i.test(raw)) {
    return {kind: 'stream_interrupted', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('stream_interrupted')};
  }
  if (both.includes('stream_timeout') || /maximum stream duration/i.test(raw)) {
    return {kind: 'stream_timeout', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('stream_timeout')};
  }
  if (both.includes('auth_unavailable') || /no auth available/i.test(raw)) {
    return {kind: 'auth_unavailable', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('auth_unavailable')};
  }
  if (/currently overloaded|service temporarily unavailable|service unavailable|overloaded/i.test(raw)) {
    return {kind: 'overloaded', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('overloaded')};
  }
  if (/upstream request failed/i.test(raw)) {
    const kind = httpStatus === 400 ? 'generic_upstream_400' : httpStatus === 502 ? 'upstream_error_502' : 'upstream_error';
    return {kind, hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind(kind)};
  }
  if (httpStatus === 429 || both.includes('rate_limit') || both.includes('too_many_requests')) {
    return {kind: 'rate_limit', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('rate_limit')};
  }
  if (httpStatus === 400) {
    return {kind: 'upstream_400', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('upstream_400')};
  }
  if (httpStatus === 503) {
    return {kind: 'service_unavailable', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('service_unavailable')};
  }
  if (httpStatus === 524 || httpStatus === 504) {
    return {kind: 'gateway_timeout_524', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('gateway_timeout_524')};
  }
  if (httpStatus === 502) {
    return {kind: 'upstream_error_502', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('upstream_error_502')};
  }
  if (code.includes('upstream_error') || /upstream/i.test(raw)) {
    return {kind: 'upstream_error', hardTurnLimit: null, hardInputItemLimit: null,
      hardContextTokens: null, hardImageBytes: null, detail: detailForKind('upstream_error')};
  }
  return {kind: 'other', hardTurnLimit: null, hardInputItemLimit: null,
    hardContextTokens: null, hardImageBytes: null, detail: detailForKind('other')};
}

function errorTextFromEvent(event) {
  if (typeof event === 'string') return event;
  if (!isObject(event)) return '';
  const candidate = event.error || event.response?.error || event;
  if (typeof candidate === 'string') return candidate;
  const message = candidate.message || candidate.detail || event.message || '';
  return typeof message === 'string' ? message : '';
}

function parseCodexError(error) {
  let message = '';
  let type = '';
  let code = '';
  if (typeof error === 'string') message = error;
  else if (isObject(error)) {
    message = typeof error.message === 'string' ? error.message : '';
    type = typeof error.type === 'string' ? error.type : '';
    code = typeof error.code === 'string' ? error.code : '';
  }
  let parsed = null;
  for (let depth = 0; depth < 2; depth++) {
    if (!message || !/^\s*[{\[]/.test(message)) break;
    try {
      parsed = JSON.parse(message);
      const inner = parsed?.error || parsed?.response?.error || parsed;
      const nextMessage = inner?.message || parsed?.message || '';
      if (typeof nextMessage === 'string' && nextMessage && nextMessage !== message) {
        message = nextMessage;
      }
      type = type || inner?.type || parsed?.type || '';
      code = code || inner?.code || parsed?.code || '';
    } catch { break; }
  }
  return {message, type, code};
}

function listRecentSessionFiles(directory, sinceMs, limit = MAX_FILES_PER_RUN) {
  const found = [];
  if (!directory || !fs.existsSync(directory)) return found;
  const stack = [directory];
  while (stack.length) {
    const current = stack.pop();
    let entries;
    try { entries = fs.readdirSync(current, {withFileTypes: true}); } catch { continue; }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === '.git' || entry.name === 'node_modules') continue;
        stack.push(full);
      } else if (entry.isFile() && entry.name.endsWith('.jsonl')) {
        try {
          const stat = fs.statSync(full);
          if (stat.mtimeMs >= sinceMs) found.push({file: full, mtimeMs: stat.mtimeMs, size: stat.size});
        } catch {}
      }
    }
  }
  found.sort((a, b) => b.mtimeMs - a.mtimeMs);
  return found.slice(0, limit);
}

function sessionIdFromFile(file) {
  const match = /([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.jsonl$/i.exec(path.basename(file));
  return match ? match[1] : '';
}

function readSessionDelta(file, cursor, sinceMs, nowMs) {
  const stat = fs.statSync(file);
  let start;
  if (cursor && Number.isSafeInteger(cursor.offset) && cursor.offset >= 0 && cursor.offset <= stat.size) {
    start = cursor.offset;
  } else {
    start = Math.max(0, stat.size - SESSION_TAIL_BYTES);
  }
  if (start >= stat.size) return {nextOffset: start, lines: [], bytes: 0, size: stat.size, reset: false};
  const maximum = Math.min(stat.size - start, MAX_SESSION_FILE_READ_BYTES);
  const buffer = Buffer.alloc(maximum);
  const fd = fs.openSync(file, 'r');
  let read = 0;
  try {
    while (read < maximum) {
      const count = fs.readSync(fd, buffer, read, maximum - read, start + read);
      if (!count) break;
      read += count;
    }
  } finally {
    fs.closeSync(fd);
  }
  let chunk = buffer.subarray(0, read);
  let baseOffset = start;
  if (start > 0 && (!cursor || cursor.offset !== start)) {
    const firstNewline = chunk.indexOf(0x0a);
    if (firstNewline < 0) return {nextOffset: start + read, lines: [], bytes: read, size: stat.size, reset: true};
    chunk = chunk.subarray(firstNewline + 1);
    baseOffset = start + firstNewline + 1;
  }
  const lastNewline = chunk.lastIndexOf(0x0a);
  if (lastNewline < 0) {
    return {nextOffset: baseOffset, lines: [], bytes: read, size: stat.size, reset: false};
  }
  const complete = chunk.subarray(0, lastNewline + 1).toString('utf8');
  const nextOffset = baseOffset + lastNewline + 1;
  const lines = [];
  for (const line of complete.split('\n')) {
    if (!line.trim()) continue;
    let record;
    try { record = JSON.parse(line); } catch { continue; }
    if (!isObject(record)) continue;
    lines.push(record);
  }
  return {nextOffset, lines, bytes: read, size: stat.size, reset: false};
}

function maybeTimestamp(value) {
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function extractSessionErrors(lines, context) {
  const errors = [];
  let model = context.model || '';
  let compactions = 0;
  for (const record of lines) {
    const type = String(record.type || '');
    const payload = isObject(record.payload) ? record.payload : {};
    if (type === 'turn_context') {
      model = cleanModel(payload.model) || model;
      continue;
    }
    if (type === 'compacted') {
      compactions++;
      continue;
    }
    if (type !== 'event_msg') continue;
    const eventType = String(payload.type || '');
    let rawError = null;
    if (eventType === 'task_complete' && payload.error) rawError = payload.error;
    else if (eventType === 'error' && (payload.error || payload.message)) rawError = payload.error || payload.message;
    if (!rawError) continue;
    const atMs = maybeTimestamp(record.timestamp) ?? maybeTimestamp(payload.timestamp) ?? null;
    if (atMs == null || atMs < context.sinceMs || atMs > context.nowMs + 5 * 60 * 1000) continue;
    const decoded = parseCodexError(rawError);
    if (!decoded.message && !decoded.type) continue;
    const info = classifyMessage(decoded.message, null, decoded.type || decoded.code || '');
    errors.push({at: new Date(atMs).toISOString(), atMs,
      session: context.session || '', model: model || null,
      kind: info.kind, errorType: (decoded.type || decoded.code || '').replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 40) || null,
      hardTurnLimit: info.hardTurnLimit, hardInputItemLimit: info.hardInputItemLimit,
      hardContextTokens: info.hardContextTokens, hardImageBytes: info.hardImageBytes});
  }
  return {errors, model, compactions};
}

function inspectCcSwitchLog(file) {
  if (!file || !fs.existsSync(file)) return {available: false, lastSyncAt: null, errorLines: 0};
  try {
    const {buffer} = readTail(file, CC_SWITCH_TAIL_BYTES);
    const text = buffer.toString('utf8');
    let lastSyncAt = null;
    let imported = null;
    let scannedFiles = null;
    let errorLines = 0;
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim()) continue;
      if (/\[ERROR\]/.test(line)) errorLines++;
      const match = /^\[(\d{4}-\d{2}-\d{2})\]\[(\d{2}:\d{2}:\d{2})\].*\[CODEX-SYNC\].*导入\s*(\d+)\s*条.*扫描\s*(\d+)\s*个文件/.exec(line);
      if (match) {
        const stamp = maybeTimestamp(match[1] + 'T' + match[2]);
        if (stamp != null) lastSyncAt = new Date(stamp).toISOString();
        imported = Number(match[3]);
        scannedFiles = Number(match[4]);
      }
    }
    return {available: true, lastSyncAt, imported, scannedFiles, errorLines};
  } catch {
    return {available: false, lastSyncAt: null, errorLines: 0};
  }
}

function scanNativeCompactionFailures(file, sinceMs) {
  if (!file || !fs.existsSync(file)) return {available: false, failures: [], requests: 0, completed: 0};
  try {
    const {buffer, start} = readTail(file, FILTER_TAIL_BYTES);
    const text = finishText(buffer, start);
    const native = new Map();
    const failures = [];
    let requests = 0, completed = 0;
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim()) continue;
      let row;
      try { row = JSON.parse(line); } catch { continue; }
      if (!isObject(row)) continue;
      const atMs = maybeTimestamp(row.time);
      if (atMs == null || atMs < sinceMs) continue;
      const event = String(row.event || '');
      if (event === 'listening' || event === 'stopped') { native.clear(); continue; }
      if (!Number.isSafeInteger(row.requestId)) continue;
      if (event === 'native-compaction-request') {
        if (native.has(row.requestId)) continue;
        requests++;
        native.set(row.requestId, {model: cleanModel(row.model) || '', at: row.time});
      } else if (event === 'native-compaction-completed') {
        if (native.has(row.requestId) && (row.status === 'completed' || row.status === 'success')) { completed++; native.delete(row.requestId); }
      } else if (event === 'request-finished' && native.has(row.requestId)) {
        const request = native.get(row.requestId);
        if (row.outcome === 'failed') {
          failures.push({at: row.time, atMs, model: request.model || '', requestId: row.requestId});
        }
        native.delete(row.requestId);
      }
    }
    return {available: true, failures, requests, completed};
  } catch {
    return {available: false, failures: [], requests: 0, completed: 0};
  }
}

function extractHostsFromConfig(file) {
  try {
    const text = fs.readFileSync(file, 'utf8');
    const hosts = new Set();
    const pattern = /^\s*base-url:\s*["']?https?:\/\/([^/"'\s]+)/gm;
    for (const match of text.matchAll(pattern)) {
      const host = cleanHost(match[1]);
      if (host) hosts.add(host);
    }
    return {hosts, mtimeMs: fs.statSync(file).mtimeMs};
  } catch { return {hosts: new Set(), mtimeMs: 0}; }
}

function extractHostsFromAccounts(file) {
  try {
    const text = fs.readFileSync(file, 'utf8');
    const hosts = new Set();
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const url = trimmed.split(',', 1)[0].trim();
      try {
        const host = cleanHost(new URL(url).hostname);
        if (host) hosts.add(host);
      } catch {}
    }
    return {hosts, mtimeMs: fs.statSync(file).mtimeMs};
  } catch { return {hosts: new Set(), mtimeMs: 0}; }
}

function localConfigDrift(configFile, accountsFile, channels) {
  const config = extractHostsFromConfig(configFile);
  const accounts = extractHostsFromAccounts(accountsFile);
  const local = new Set([...config.hosts, ...accounts.hosts]);
  const observed = Object.keys(channels || {}).map(cleanHost).filter(Boolean);
  const missing = [...new Set(observed.filter(host => !local.has(host)))].sort();
  return {
    configHosts: config.hosts.size,
    accountHosts: accounts.hosts.size,
    observedHostsNotInLocal: missing,
    configModifiedAt: config.mtimeMs ? new Date(config.mtimeMs).toISOString() : null,
    accountsModifiedAt: accounts.mtimeMs ? new Date(accounts.mtimeMs).toISOString() : null
  };
}

function clampLookback(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return DEFAULT_LOOKBACK_HOURS;
  return Math.min(MAX_LOOKBACK_HOURS, Math.max(1, Math.floor(number)));
}

function emptyCodexRetries() {
  return {available: false, truncated: false, events: 0, turns: 0, sampling: 0,
    localCompaction: 0, other: 0, highestRetry: 0, atLimit: 0, lastAt: null};
}

function scanCodexRetries(file, sinceMs, nowMs, limits = {}) {
  const result = emptyCodexRetries();
  if (!file || !fs.existsSync(file)) return result;
  const rows = Math.min(32768, Math.max(1, Math.floor(Number(limits.rows) || 32768)));
  const events = Math.min(1024, Math.max(1, Math.floor(Number(limits.events) || 1024)));
  const since = Math.ceil(sinceMs / 1000), until = Math.floor(nowMs / 1000);
  const turns = new Set();
  let db;
  try {
    const {DatabaseSync} = require('node:sqlite');
    db = new DatabaseSync(file, {readOnly: true, timeout: 0, allowExtension: false});
    db.exec('PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN');
    // Refuse an unindexed scan on an unfamiliar schema. Apply the row bound
    // before filtering by target, even when there are no matching retries.
    const index = db.prepare("SELECT name FROM pragma_index_list('logs') AS idx "
      + "WHERE partial=0 AND EXISTS (SELECT 1 FROM pragma_index_info(idx.name) AS col "
      + "WHERE col.seqno=0 AND col.name='ts') LIMIT 1").get();
    if (!index || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(index.name)) return result;
    const window = ' FROM logs INDEXED BY "' + index.name + '" WHERE ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT ?';
    result.truncated = !!db.prepare('SELECT 1' + window + ' OFFSET ?').get(since, until, 1, rows);
    const records = db.prepare('SELECT ts, tail, thread FROM (SELECT ts, ' +
      "CASE WHEN target='codex_core::responses_retry' THEN substr(coalesce(feedback_log_body,''),-384) END AS tail, " +
      "CASE WHEN target='codex_core::responses_retry' THEN substr(thread_id,1,64) END AS thread" + window +
      ') WHERE tail IS NOT NULL ORDER BY ts DESC LIMIT ?').all(since, until, rows, events + 1);
    result.available = true;
    if (records.length > events) result.truncated = true;
    for (const row of records.slice(0, events)) {
      result.events++;
      if (!result.lastAt) result.lastAt = new Date(row.ts * 1000).toISOString();
      // Only accept the structured suffix. Earlier text can contain quoted
      // diagnostics from another request. Never export raw fields or IDs.
      const match = /(?:^|\s)turn_id=([a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12})\s+request=([\w().-]+)\s+retries=(\d{1,6})\s+max_retries=(\d{1,6})\s+delay=[\d.]+(?:ns|us|µs|ms|s)\s+error_kind="[^"\s]+"\s*$/i.exec(row.tail);
      if (!match || +match[3] < 1 || +match[3] > +match[4]) { result.other++; continue; }
      turns.add((row.thread || '') + '/' + match[1]);
      if (match[2] === 'Sampling') result.sampling++;
      else if (/^LocalCompaction(?:\(\w+\))?$/.test(match[2])) result.localCompaction++;
      else result.other++;
      result.highestRetry = Math.max(result.highestRetry, Number(match[3]));
      if (+match[3] === +match[4]) result.atLimit++;
    }
    result.turns = turns.size;
    return result;
  } catch { return emptyCodexRetries(); }
  finally { try { db?.close(); } catch {} }
}

function emptyPublicState() {
  return {
    version: VERSION,
    generatedAt: null,
    updatedAt: null,
    status: 'not-started',
    lookbackHours: DEFAULT_LOOKBACK_HOURS,
    sources: {
      codexRetries: emptyCodexRetries(),
      codexSessions: {available: false, filesScanned: 0, linesScanned: 0, errorsThisScan: 0, recentErrors: 0, compactionsThisScan: 0},
      ccSwitch: {available: false, lastSyncAt: null, imported: null, scannedFiles: null, errorLines: 0},
      filterLog: {available: false, nativeCompactionRequests: 0, nativeCompactionFailures: 0, nativeCompactionCompleted: 0},
      sub2apiOps: {configured: false, reachable: false, message: null, recordsFetched: 0, detailFetched: 0,
        errorsThisScan: 0, lastSuccessAt: null, detailPending: 0}
    },
    models: {},
    channels: {},
    codexErrors: [],
    recentEvidence: [],
    links: [],
    localConfig: {configHosts: 0, accountHosts: 0, observedHostsNotInLocal: [], configModifiedAt: null, accountsModifiedAt: null},
    counts: {codexErrors: 0, adminErrors: 0, adminRecords: 0, adminDetails: 0, evidence: 0, channels: 0, links: 0}
  };
}

function normalizePublicState(value) {
  const base = emptyPublicState();
  if (!isObject(value) || value.version !== VERSION) return base;
  const state = {...base, ...value};
  for (const key of ['sources', 'models', 'channels', 'localConfig', 'counts']) {
    state[key] = {...base[key], ...(isObject(value[key]) ? value[key] : {})};
  }
  for (const key of ['codexErrors', 'recentEvidence', 'links']) {
    state[key] = Array.isArray(value[key]) ? value[key].filter(isObject) : [];
  }
  return state;
}

function hydrateModelsFromLearned(state, learned) {
  if (!isObject(learned) || !isObject(learned.models)) return;
  for (const [rawModel, rawRule] of Object.entries(learned.models)) {
    const model = cleanModel(rawModel);
    if (!model || !isObject(rawRule) || rawRule.scope === 'window') continue;
    const hardTurnLimit = positiveInt(rawRule.hardTurnLimit);
    const turnLimit = positiveInt(rawRule.turnLimit);
    const hardInputItemLimit = positiveInt(rawRule.hardInputItemLimit);
    const inputItemLimit = positiveInt(rawRule.inputItemLimit);
    const hardContextTokens = positiveInt(rawRule.hardContextTokens);
    if (!hardTurnLimit && !turnLimit && !hardInputItemLimit && !inputItemLimit && !hardContextTokens) continue;
    const rule = state.models[model] || {model};
    if (hardTurnLimit && (!rule.hardTurnLimit || hardTurnLimit < rule.hardTurnLimit)) rule.hardTurnLimit = hardTurnLimit;
    if (rule.hardTurnLimit && (!rule.turnLimit || turnLimit && turnLimit < rule.turnLimit)) {
      rule.turnLimit = turnLimit || Math.max(1, Math.floor(rule.hardTurnLimit * 0.85));
    } else if (turnLimit && (!rule.turnLimit || turnLimit < rule.turnLimit)) rule.turnLimit = turnLimit;
    if (hardInputItemLimit && (!rule.hardInputItemLimit || hardInputItemLimit < rule.hardInputItemLimit)) rule.hardInputItemLimit = hardInputItemLimit;
    if (rule.hardInputItemLimit && (!rule.inputItemLimit || inputItemLimit && inputItemLimit < rule.inputItemLimit)) {
      rule.inputItemLimit = inputItemLimit || Math.max(1, Math.floor(rule.hardInputItemLimit * 0.8));
    } else if (inputItemLimit && (!rule.inputItemLimit || inputItemLimit < rule.inputItemLimit)) rule.inputItemLimit = inputItemLimit;
    if (hardContextTokens && (!rule.hardContextTokens || hardContextTokens < rule.hardContextTokens)) rule.hardContextTokens = hardContextTokens;
    rule.observedAt = rawRule.observedAt || rule.observedAt || null;
    rule.source = String(rawRule.source || 'context-guard-learned').slice(0, 160);
    rule.channels = Array.isArray(rule.channels) ? rule.channels : [];
    state.models[model] = rule;
  }
}

function updateModelFromEvidence(state, ev) {
  const model = cleanModel(ev.model);
  if (!model) return;
  const rule = state.models[model] || {model};
  let changed = false;
  if (positiveInt(ev.hardTurnLimit)) {
    if (!rule.hardTurnLimit || ev.hardTurnLimit < rule.hardTurnLimit) {
      rule.hardTurnLimit = ev.hardTurnLimit;
      rule.turnLimit = Math.max(1, Math.floor(ev.hardTurnLimit * 0.85));
      changed = true;
    } else if (!rule.turnLimit) {
      rule.turnLimit = Math.max(1, Math.floor(rule.hardTurnLimit * 0.85));
      changed = true;
    }
  }
  if (positiveInt(ev.hardInputItemLimit)) {
    if (!rule.hardInputItemLimit || ev.hardInputItemLimit < rule.hardInputItemLimit) {
      rule.hardInputItemLimit = ev.hardInputItemLimit;
      rule.inputItemLimit = Math.max(1, Math.floor(ev.hardInputItemLimit * 0.8));
      changed = true;
    } else if (!rule.inputItemLimit) {
      rule.inputItemLimit = Math.max(1, Math.floor(rule.hardInputItemLimit * 0.8));
      changed = true;
    }
  }
  if (positiveInt(ev.hardContextTokens) && (!rule.hardContextTokens || ev.hardContextTokens < rule.hardContextTokens)) {
    rule.hardContextTokens = ev.hardContextTokens;
    changed = true;
  }
  if (changed) {
    rule.source = ev.source || 'codex-observer';
    rule.observedAt = ev.at || new Date().toISOString();
  }
  if (ev.channel || ev.host) {
    const channels = new Set(Array.isArray(rule.channels) ? rule.channels : []);
    if (ev.host) channels.add(ev.host);
    rule.channels = [...channels].slice(0, 24);
  }
  state.models[model] = rule;
}

function updateChannelFromEvidence(state, ev) {
  const host = cleanHost(ev.host);
  if (!host) return;
  const channel = state.channels[host] || {
    host, firstSeenAt: ev.at || null, lastSeenAt: ev.at || null, models: [], counts: {},
    textOnly: null, nativeCompactionUnsupported: null, imageLimitBytes: null,
    newSessionRequired: null, hardTurnLimit: null, hardInputItemLimit: null, unavailableModels: []
  };
  const models = new Set(Array.isArray(channel.models) ? channel.models : []);
  if (cleanModel(ev.model)) models.add(cleanModel(ev.model));
  channel.models = [...models].slice(0, 32);
  channel.counts = isObject(channel.counts) ? channel.counts : {};
  channel.counts[ev.kind] = (channel.counts[ev.kind] || 0) + 1;
  if (!channel.lastSeenAt || (ev.at && ev.at > channel.lastSeenAt)) channel.lastSeenAt = ev.at || channel.lastSeenAt;
  if (!channel.firstSeenAt || (ev.at && ev.at < channel.firstSeenAt)) channel.firstSeenAt = ev.at || channel.firstSeenAt;
  if (ev.kind === 'text_only') {
    const textModels = new Set(Array.isArray(channel.textOnly?.models) ? channel.textOnly.models : []);
    if (cleanModel(ev.model)) textModels.add(cleanModel(ev.model));
    channel.textOnly = {observedAt: laterIso(channel.textOnly?.observedAt, ev.at), models: [...textModels].slice(0, 16)};
  } else if (ev.kind === 'native_compaction_rejected') {
    const compactModels = new Set(Array.isArray(channel.nativeCompactionUnsupported?.models)
      ? channel.nativeCompactionUnsupported.models : []);
    if (cleanModel(ev.model)) compactModels.add(cleanModel(ev.model));
    channel.nativeCompactionUnsupported = {observedAt: laterIso(channel.nativeCompactionUnsupported?.observedAt, ev.at),
      models: [...compactModels].slice(0, 16)};
  } else if (ev.kind === 'compaction_unsupported') {
    const compactModels = new Set(Array.isArray(channel.nativeCompactionUnsupported?.models)
      ? channel.nativeCompactionUnsupported.models : []);
    if (cleanModel(ev.model)) compactModels.add(cleanModel(ev.model));
    channel.nativeCompactionUnsupported = {observedAt: laterIso(channel.nativeCompactionUnsupported?.observedAt, ev.at),
      models: [...compactModels].slice(0, 16)};
    const newSessionModels = new Set(Array.isArray(channel.newSessionRequired?.models)
      ? channel.newSessionRequired.models : []);
    if (cleanModel(ev.model)) newSessionModels.add(cleanModel(ev.model));
    channel.newSessionRequired = {observedAt: laterIso(channel.newSessionRequired?.observedAt, ev.at),
      models: [...newSessionModels].slice(0, 16)};
  } else if (ev.kind === 'image_limit' && positiveInt(ev.hardImageBytes)) {
    channel.imageLimitBytes = channel.imageLimitBytes ? Math.min(channel.imageLimitBytes, ev.hardImageBytes) : ev.hardImageBytes;
  } else if (ev.kind === 'session_turn_limit' && positiveInt(ev.hardTurnLimit)) {
    channel.hardTurnLimit = channel.hardTurnLimit ? Math.min(channel.hardTurnLimit, ev.hardTurnLimit) : ev.hardTurnLimit;
  } else if (ev.kind === 'input_item_limit' && positiveInt(ev.hardInputItemLimit)) {
    channel.hardInputItemLimit = channel.hardInputItemLimit
      ? Math.min(channel.hardInputItemLimit, ev.hardInputItemLimit) : ev.hardInputItemLimit;
  } else if (ev.kind === 'source_model_unavailable' && cleanModel(ev.model)) {
    const unavailable = new Set(Array.isArray(channel.unavailableModels) ? channel.unavailableModels : []);
    unavailable.add(cleanModel(ev.model));
    channel.unavailableModels = [...unavailable].slice(0, 16);
  }
  state.channels[host] = channel;
  state.counts.channels = Object.keys(state.channels).length;
}

function evidenceKey(ev) {
  return ev.key || `${ev.source || 'evidence'}:${ev.evidenceId ?? ''}:${ev.at || ''}:${ev.host || ''}:${ev.model || ''}:${ev.kind || ''}`;
}

function applyEvidence(state, ev, {countAdmin = false} = {}) {
  const key = evidenceKey(ev);
  ev.key = key;
  if (state.recentEvidence.some(item => item.key === key)) return false;
  updateModelFromEvidence(state, ev);
  updateChannelFromEvidence(state, ev);
  state.recentEvidence.push(ev);
  state.recentEvidence.sort((a, b) => (Date.parse(b.at) || 0) - (Date.parse(a.at) || 0));
  if (state.recentEvidence.length > MAX_EVIDENCE) state.recentEvidence.length = MAX_EVIDENCE;
  state.counts.evidence = (state.counts.evidence || 0) + 1;
  if (countAdmin) state.counts.adminErrors = (state.counts.adminErrors || 0) + 1;
  return true;
}

function seedPublicState(learnedFile, now) {
  const state = emptyPublicState();
  const learned = readJson(learnedFile);
  if (!learned) return state;
  hydrateModelsFromLearned(state, learned);
  const fallbackAt = maybeTimestamp(learned.seededAt);
  const evidence = Array.isArray(learned.evidence) ? learned.evidence : [];
  for (const raw of evidence) {
    if (!isObject(raw)) continue;
    const model = cleanModel(raw.model);
    const host = cleanHost(raw.upstreamHost) || parseAccountHost(raw.accountName);
    const kind = normalizeKind(raw.kind);
    if (!kind || kind === 'other') continue;
    const hard = positiveInt(raw.hardLimit);
    const atMs = maybeTimestamp(raw.observedAt) ?? maybeTimestamp(raw.at)
      ?? maybeTimestamp(learned.models?.[model]?.observedAt) ?? fallbackAt ?? now.getTime();
    const fields = {
      hardTurnLimit: kind === 'session_turn_limit' ? hard : null,
      hardInputItemLimit: kind === 'input_item_limit' ? hard : null,
      hardContextTokens: kind === 'context_limit' ? hard : null,
      hardImageBytes: kind === 'image_limit' ? hard : null
    };
    applyEvidence(state, {
      key: `seed:${raw.errorId ?? ''}:${model}:${kind}:${host}`,
      source: 'screenshot-seed',
      evidenceId: raw.errorId ?? null,
      at: new Date(atMs).toISOString(),
      host: host || null,
      model: model || null,
      kind,
      detail: detailForKind(kind, fields),
      statusCode: null,
      ...fields
    });
  }
  state.counts.seedEvidence = state.recentEvidence.length;
  return state;
}

function recordCodexError(state, ev) {
  state.codexErrors.push(ev);
  state.codexErrors.sort((a, b) => (Date.parse(b.at) || 0) - (Date.parse(a.at) || 0));
  if (state.codexErrors.length > MAX_CODEX_ERRORS) state.codexErrors.length = MAX_CODEX_ERRORS;
  state.counts.codexErrors = (state.counts.codexErrors || 0) + 1;
  if (ev.hardTurnLimit || ev.hardInputItemLimit || ev.hardContextTokens) {
    updateModelFromEvidence(state, {...ev, source: 'codex-session', host: null, channel: null});
  }
}

function linkCodexErrors(codexErrors, evidence) {
  const links = [];
  const used = new Set();
  for (const error of codexErrors) {
    const errorAt = Date.parse(error.at);
    if (!Number.isFinite(errorAt)) continue;
    let best = null;
    let bestDelta = Infinity;
    for (const item of evidence) {
      if (!item || item.source === 'codex-session') continue;
      if (used.has(evidenceKey(item))) continue;
      const evidenceAt = Date.parse(item.at);
      if (!Number.isFinite(evidenceAt)) continue;
      const delta = Math.abs(evidenceAt - errorAt);
      if (delta > CORRELATION_WINDOW_MS || delta >= bestDelta) continue;
      if (error.model && item.model && error.model !== item.model) continue;
      best = item;
      bestDelta = delta;
    }
    if (!best) continue;
    used.add(evidenceKey(best));
    links.push({
      at: error.at, atMs: errorAt, session: error.session || '',
      model: error.model || best.model || null, host: best.host || null,
      evidenceId: best.evidenceId ?? null, kind: best.kind, detail: best.detail,
      deltaMs: bestDelta, source: best.source
    });
  }
  links.sort((a, b) => b.atMs - a.atMs);
  return links.slice(0, MAX_LINKS);
}

function nativeCompactionEvidence(record, info, nativeFailures) {
  if (info.kind !== 'generic_upstream_400' || Number(record.status_code) !== 400) return null;
  const atMs = maybeTimestamp(record.created_at);
  if (atMs == null || !Array.isArray(nativeFailures)) return null;
  const model = cleanModel(record.model || record.requested_model);
  const match = nativeFailures.find(failure => {
    if (!failure || Math.abs(failure.atMs - atMs) > NATIVE_COMPACTION_WINDOW_MS) return false;
    return !model || !failure.model || failure.model === model;
  });
  return match ? {kind: 'native_compaction_rejected', requestId: match.requestId ?? null} : null;
}

function evidenceFromAdminRecord(record, nativeFailures) {
  if (!isObject(record)) return null;
  if (record.phase && !['upstream', 'account_auth'].includes(String(record.phase))) return null;
  const status = positiveInt(Number(record.status_code)) || null;
  const model = cleanModel(record.model || record.requested_model);
  const accountHost = parseAccountHost(record.account_name);
  // The list endpoint returns error_message ("Upstream request failed") while
  // the upstream cause lives in upstream_error_message on the detail endpoint.
  const message = record.upstream_error_message || record.message || record.upstream_message || record.error_message || '';
  const info = classifyMessage(message, status, record.type || '');
  const native = nativeCompactionEvidence(record, info, nativeFailures);
  if (native) {
    info.kind = native.kind;
    info.detail = detailForKind(info.kind);
  }
  const atMs = maybeTimestamp(record.created_at);
  const at = atMs != null ? new Date(atMs).toISOString() : new Date().toISOString();
  const id = Number.isSafeInteger(Number(record.id)) ? Number(record.id) : null;
  const keyPart = id != null ? String(id) : crypto.createHash('sha256').update(
    [record.created_at, record.account_name, model, status, record.type, message].join('|')).digest('hex').slice(0, 20);
  const fields = {
    hardTurnLimit: info.hardTurnLimit || null,
    hardInputItemLimit: info.hardInputItemLimit || null,
    hardContextTokens: info.hardContextTokens || null,
    hardImageBytes: info.hardImageBytes || null
  };
  return {
    key: 'admin:' + keyPart,
    source: 'sub2api-ops',
    evidenceId: id,
    at,
    host: accountHost || null,
    accountId: Number.isSafeInteger(Number(record.account_id)) ? Number(record.account_id) : null,
    model: model || null,
    kind: info.kind,
    detail: info.detail || detailForKind(info.kind),
    statusCode: status,
    upstreamType: String(record.type || '').replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 40) || null,
    ...(native ? {nativeCompactionRequestId: native.requestId} : {}),
    ...fields
  };
}

function readAdminSettings(settingsPath) {
  if (!settingsPath || !fs.existsSync(settingsPath)) {
    return {configured: false, reason: 'settings-missing'};
  }
  try {
    const settings = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
    const adminKey = String(settings?.sub2api_admin_key || '').trim();
    const baseUrl = String(settings?.sub2api_base_url || '').trim().replace(/\/+$/, '');
    if (!adminKey || !baseUrl) return {configured: false, reason: 'admin-key-missing'};
    const parsed = new URL(baseUrl);
    if (!['https:', 'http:'].includes(parsed.protocol)) return {configured: false, reason: 'base-url-invalid'};
    return {configured: true, baseUrl, adminKey};
  } catch {
    return {configured: false, reason: 'settings-unreadable'};
  }
}

async function fetchAdminOps(settings, start, end, fetchImpl = fetch) {
  const records = [];
  let total = null;
  for (let page = 1; page <= ADMIN_MAX_PAGES; page++) {
    const query = new URLSearchParams({
      start_time: start.toISOString(), end_time: end.toISOString(),
      page: String(page), page_size: String(ADMIN_PAGE_SIZE)
    });
    let response;
    try {
      response = await fetchImpl(settings.baseUrl + '/api/v1/admin/ops/errors?' + query.toString(), {
        method: 'GET',
        headers: {'x-api-key': settings.adminKey, 'accept': 'application/json'},
        redirect: 'error',
        signal: AbortSignal.timeout(ADMIN_TIMEOUT_MS)
      });
    } catch (error) {
      const name = String(error?.name || '').toLowerCase();
      const code = name === 'timeouterror' || name === 'aborterror' ? 'timeout' : 'network-error';
      throw Object.assign(new Error('Sub2API admin ops request failed.'), {code});
    }
    if (!response.ok) {
      throw Object.assign(new Error('Sub2API admin ops request rejected.'), {code: 'http-' + response.status});
    }
    let payload;
    try { payload = await response.json(); } catch {
      throw Object.assign(new Error('Sub2API admin ops returned invalid JSON.'), {code: 'invalid-json'});
    }
    const items = Array.isArray(payload?.data?.items) ? payload.data.items : [];
    total = Number.isFinite(Number(payload?.data?.total)) ? Number(payload.data.total) : total;
    records.push(...items);
    if (!items.length || items.length < ADMIN_PAGE_SIZE || (total != null && records.length >= total)) break;
  }
  return {records, total};
}

function needsAdminDetail(record) {
  if (!isObject(record) || !Number.isSafeInteger(Number(record.id))) return false;
  if (record.upstream_error_message || record.upstream_error_detail) return false;
  const status = Number(record.status_code);
  const message = String(record.message || record.error_message || '').trim();
  if (!message) return false;
  if (/^upstream request failed$/i.test(message)) return true;
  const info = classifyMessage(message, status, record.type || '');
  return [400, 413, 422, 502].includes(status)
    && ['generic_upstream_400', 'upstream_error_502', 'upstream_error'].includes(info.kind);
}

async function fetchAdminErrorDetail(settings, id, fetchImpl = fetch) {
  const url = settings.baseUrl + '/api/v1/admin/ops/errors/' + encodeURIComponent(String(id));
  let response;
  try {
    response = await fetchImpl(url, {
      method: 'GET',
      headers: {'x-api-key': settings.adminKey, 'accept': 'application/json'},
      redirect: 'error',
      signal: AbortSignal.timeout(ADMIN_DETAIL_TIMEOUT_MS)
    });
  } catch (error) {
    const name = String(error?.name || '').toLowerCase();
    throw Object.assign(new Error('Sub2API admin error detail failed.'), {
      code: name === 'timeouterror' || name === 'aborterror' ? 'timeout' : 'network-error'
    });
  }
  if (!response.ok) {
    throw Object.assign(new Error('Sub2API admin error detail rejected.'), {code: 'http-' + response.status});
  }
  let payload;
  try { payload = await response.json(); } catch {
    throw Object.assign(new Error('Sub2API admin error detail returned invalid JSON.'), {code: 'invalid-json'});
  }
  if (!isObject(payload?.data)) {
    throw Object.assign(new Error('Sub2API admin error detail was empty.'), {code: 'empty-detail'});
  }
  return payload.data;
}

async function mapLimit(items, limit, worker) {
  const results = new Array(items.length);
  let next = 0;
  const runners = Array.from({length: Math.min(limit, items.length)}, async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await worker(items[index], index);
    }
  });
  await Promise.all(runners);
  return results;
}

function minimalAdminRecord(record) {
  const keys = ['id', 'created_at', 'phase', 'type', 'status_code', 'model', 'requested_model',
    'account_id', 'account_name', 'message', 'upstream_error_message'];
  const minimal = {};
  for (const key of keys) {
    if (record[key] != null) minimal[key] = record[key];
  }
  return minimal;
}

function sessionCursorMap(internal) {
  if (!isObject(internal.sessions)) internal.sessions = {};
  return internal.sessions;
}

function pruneSeen(list, max = MAX_SEEN) {
  if (!Array.isArray(list)) return [];
  if (list.length > max) list.splice(0, list.length - max);
  return list;
}

function resolvePaths(options = {}) {
  const home = os.homedir();
  const projectRoot = path.resolve(__dirname, '..', '..');
  const codexHome = options.codexHome || process.env.CODEX_HOME || path.join(home, '.codex');
  const runtime = options.runtime || process.env.CPA_FILTER_RUNTIME || path.join(__dirname, '.runtime');
  return {
    home, projectRoot, runtime,
    codexHome,
    sessionsDir: options.sessionsDir || path.join(codexHome, 'sessions'),
    codexLogDb: options.codexLogDb === undefined
      ? (options.sessionsDir ? null : path.join(codexHome, 'logs_2.sqlite')) : options.codexLogDb,
    ccSwitchLog: options.ccSwitchLog || process.env.CC_SWITCH_LOG || path.join(home, '.cc-switch', 'logs', 'cc-switch.log'),
    filterLog: options.filterLog || path.join(runtime, 'filter.log'),
    learnedFile: options.learnedFile || path.join(runtime, 'context-guard-learned.json'),
    publicFile: options.publicFile || path.join(runtime, 'codex-observer.json'),
    stateFile: options.stateFile || path.join(runtime, 'codex-observer-state.json'),
    lockFile: options.lockFile || path.join(runtime, 'codex-observer.lock'),
    settingsPath: options.settingsPath || process.env.CPA_OBSERVER_SETTINGS
      || path.resolve(projectRoot, '..', 'fsdownload', 'cpa2sub2api', 'settings.json'),
    configFile: options.configFile || path.join(projectRoot, 'config.yaml'),
    accountsFile: options.accountsFile || path.join(projectRoot, 'accounts.txt')
  };
}

function acquireLock(file, nowMs = Date.now()) {
  try {
    const fd = fs.openSync(file, 'wx');
    fs.writeFileSync(fd, String(process.pid));
    fs.closeSync(fd);
    return true;
  } catch (error) {
    if (error.code !== 'EEXIST') return false;
    try {
      const stat = fs.statSync(file);
      if (nowMs - stat.mtimeMs > LOCK_STALE_MS) {
        fs.unlinkSync(file);
        return acquireLock(file, nowMs);
      }
    } catch {}
    return false;
  }
}

function releaseLock(file) {
  try { fs.unlinkSync(file); } catch {}
}

async function scanObserver(options = {}) {
  const paths = resolvePaths(options);
  const now = options.now ? new Date(options.now) : new Date();
  const nowMs = now.getTime();
  const lookbackHours = clampLookback(options.lookbackHours);
  const sinceMs = nowMs - lookbackHours * 60 * 60 * 1000;
  fs.mkdirSync(paths.runtime, {recursive: true});
  if (!acquireLock(paths.lockFile, nowMs)) {
    return {ok: false, locked: true, state: readPublicObserverState(paths.runtime)};
  }
  try {
    const internal = readJson(paths.stateFile) || {};
    if (!isObject(internal.sessions)) internal.sessions = {};
    if (!isObject(internal.admin)) internal.admin = {};
    if (!Array.isArray(internal.admin.seenIds)) internal.admin.seenIds = [];
    if (!Array.isArray(internal.admin.backlog)) internal.admin.backlog = [];
    if (!Array.isArray(internal.seenCodex)) internal.seenCodex = [];
    if (!Number.isFinite(Number(internal.admin.lastEnd))) internal.admin.lastEnd = null;

    const previous = readJson(paths.publicFile);
    const state = previous && previous.version === VERSION
      ? normalizePublicState(previous) : seedPublicState(paths.learnedFile, now);
    state.lookbackHours = lookbackHours;

    // 1. Local Codex sessions: identify what the user actually saw as an error.
    const sessionFiles = listRecentSessionFiles(paths.sessionsDir, sinceMs);
    let linesScanned = 0, sessionBytes = 0, filesScanned = 0, filesDeferred = 0;
    let codexErrorsThisScan = 0, compactionsThisScan = 0;
    const newCodexErrors = [];
    const seenCodex = new Set(internal.seenCodex);
    for (const entry of sessionFiles) {
      if (sessionBytes >= MAX_SESSION_BYTES_PER_RUN) { filesDeferred++; continue; }
      const file = entry.file;
      const cursor = internal.sessions[file];
      let delta;
      try {
        delta = readSessionDelta(file, cursor, sinceMs, nowMs);
      } catch { continue; }
      sessionBytes += delta.bytes;
      filesScanned++;
      const session = (cursor && cursor.session) || sessionIdFromFile(file);
      const model = (cursor && cursor.model) || '';
      const extracted = extractSessionErrors(delta.lines, {sinceMs, nowMs, model, session});
      linesScanned += delta.lines.length;
      compactionsThisScan += extracted.compactions;
      for (const event of extracted.errors) {
        const key = `codex:${event.session}:${event.at}:${event.kind}:${event.errorType || ''}`;
        if (seenCodex.has(key)) continue;
        seenCodex.add(key);
        internal.seenCodex.push(key);
        newCodexErrors.push({...event, key});
        codexErrorsThisScan++;
      }
      internal.sessions[file] = {offset: delta.nextOffset, size: delta.size, updatedAt: now.toISOString(),
        session, model: extracted.model || model};
    }
    pruneSeen(internal.seenCodex);
    // Keep the cursor map bounded; recent live files are always re-added on the next run.
    const cursorKeys = Object.keys(internal.sessions);
    if (cursorKeys.length > 300) {
      cursorKeys.sort((a, b) => String(internal.sessions[b]?.updatedAt || '').localeCompare(String(internal.sessions[a]?.updatedAt || '')));
      for (const key of cursorKeys.slice(300)) delete internal.sessions[key];
    }
    for (const event of newCodexErrors) recordCodexError(state, event);
    // Preserve bounded history and learned limits when the operator changes the window.
    const inWindow = event => {
      const at = Date.parse(event.at);
      return Number.isFinite(at) && at >= sinceMs && at <= nowMs;
    };
    const windowErrors = state.codexErrors.filter(inWindow);
    state.sources.codexSessions = {
      available: fs.existsSync(paths.sessionsDir), filesScanned, filesDeferred,
      linesScanned, errorsThisScan: codexErrorsThisScan, recentErrors: windowErrors.length,
      retainedErrors: state.codexErrors.length,
      compactionsThisScan
    };

    state.sources.codexRetries = scanCodexRetries(paths.codexLogDb, sinceMs, nowMs);

    // 2. CC Switch log: confirms the local control plane is syncing sessions.
    state.sources.ccSwitch = inspectCcSwitchLog(paths.ccSwitchLog);

    // 3. Filter log: attribute generic HTTP 400s on failed native compaction to the account.
    const native = scanNativeCompactionFailures(paths.filterLog, sinceMs);
    state.sources.filterLog = {
      available: native.available,
      nativeCompactionRequests: native.requests,
      nativeCompactionFailures: native.failures.length,
      nativeCompactionCompleted: native.completed
    };

    // 4. Sub2API read-only ops API: account/model attribution for the upstream failure.
    const settings = options.localOnly ? {configured:false, reason:'local-only'} : options.adminSettings || readAdminSettings(paths.settingsPath);
    const adminSource = {configured: settings.configured === true, reachable: false, message: settings.configured ? null : settings.reason || null,
      recordsFetched: 0, detailFetched: 0, errorsThisScan: 0,
      lastSuccessAt: state.sources.sub2apiOps?.lastSuccessAt || null, detailPending: 0};
    if (settings.configured) {
      const startMs = Number.isFinite(Number(internal.admin.lastEnd))
        ? Math.max(sinceMs, Number(internal.admin.lastEnd) - 5 * 60 * 1000) : sinceMs;
      const start = new Date(startMs);
      const end = now;
      try {
        const result = options.adminFetcher
          ? await options.adminFetcher({settings, start, end, records: null})
          : await fetchAdminOps(settings, start, end, options.fetchImpl);
        const records = Array.isArray(result) ? result : (result?.records || []);
        const seenAdmin = new Set(internal.admin.seenIds.map(String));
        const backlog = Array.isArray(internal.admin.backlog) ? internal.admin.backlog.filter(isObject) : [];
        let newErrors = 0;
        // Prefer the detail endpoint for generic 400/502 wrappers. The list API
        // intentionally returns only error_message ("Upstream request failed"),
        // while upstream_error_message carries the actionable limit/capability.
        const pendingById = new Map();
        const pendingWithoutId = [];
        for (const record of [...backlog, ...records]) {
          if (!isObject(record)) continue;
          const id = Number.isSafeInteger(Number(record.id)) ? String(Number(record.id)) : null;
          if (id) {
            if (!seenAdmin.has(id) && !pendingById.has(id)) pendingById.set(id, record);
          } else {
            pendingWithoutId.push(record);
          }
        }
        const unseen = [...pendingById.values(), ...pendingWithoutId];
        const detailTargets = unseen.filter(needsAdminDetail).slice(0, ADMIN_DETAIL_MAX);
        const detailMap = new Map();
        if (detailTargets.length) {
          const results = await mapLimit(detailTargets, ADMIN_DETAIL_CONCURRENCY, async record => {
            const id = String(record.id);
            try {
              const detail = options.detailFetcher
                ? await options.detailFetcher({id: Number(record.id), record, settings})
                : await fetchAdminErrorDetail(settings, Number(record.id), options.fetchImpl);
              return {id, detail: isObject(detail) ? detail : null};
            } catch { return {id, detail: null}; }
          });
          for (const result of results) {
            if (result.detail) detailMap.set(result.id, result.detail);
          }
        }
        const nextBacklog = [];
        for (const record of unseen) {
          const id = isObject(record) && Number.isSafeInteger(Number(record.id)) ? String(Number(record.id)) : null;
          let resolved = record;
          if (needsAdminDetail(record)) {
            const detail = id ? detailMap.get(id) : null;
            if (!detail) {
              nextBacklog.push(minimalAdminRecord(record));
              continue;
            }
            resolved = {...record, ...detail};
          }
          const evidence = evidenceFromAdminRecord(resolved, native.failures);
          const key = id || (evidence && evidence.key);
          if (key && seenAdmin.has(key)) continue;
          if (key) { seenAdmin.add(key); internal.admin.seenIds.push(key); }
          if (evidence && applyEvidence(state, evidence, {countAdmin: true})) newErrors++;
        }
        const backlogById = new Map();
        for (const record of nextBacklog) {
          const key = Number.isSafeInteger(Number(record.id)) ? String(Number(record.id)) : JSON.stringify(record);
          if (!backlogById.has(key)) backlogById.set(key, record);
        }
        internal.admin.backlog = [...backlogById.values()].slice(-500);
        pruneSeen(internal.admin.seenIds);
        internal.admin.lastEnd = end.getTime();
        internal.admin.detailTotal = (Number(internal.admin.detailTotal) || 0) + detailMap.size;
        state.counts.adminRecords = internal.admin.seenIds.length;
        state.counts.adminDetails = internal.admin.detailTotal;
        adminSource.reachable = true;
        adminSource.recordsFetched = records.length;
        adminSource.detailFetched = detailMap.size;
        adminSource.detailPending = internal.admin.backlog.length;
        adminSource.errorsThisScan = newErrors;
        adminSource.lastSuccessAt = end.toISOString();
      } catch (error) {
        adminSource.reachable = false;
        adminSource.message = safeErrorCode(error, 'admin-read-error');
      }
    }
    state.sources.sub2apiOps = adminSource;

    // 5. Link local Codex failure events to upstream account evidence.
    state.links = linkCodexErrors(windowErrors, state.recentEvidence.filter(inWindow));
    state.counts.links = state.links.length;

    // 6. Surface channel/config drift without touching configuration or credentials.
    state.localConfig = localConfigDrift(paths.configFile, paths.accountsFile, state.channels);

    const localAvailable = state.sources.codexSessions.available || state.sources.ccSwitch.available
      || state.sources.filterLog.available || state.sources.codexRetries.available;
    state.updatedAt = now.toISOString();
    state.generatedAt = now.toISOString();
    state.status = !localAvailable && !adminSource.reachable ? 'error'
      : !adminSource.reachable && adminSource.configured === true ? 'degraded'
        : adminSource.configured === false && state.counts.evidence === 0 ? 'degraded' : 'ready';

    writeJsonAtomic(paths.stateFile, internal);
    writeJsonAtomic(paths.publicFile, state);
    return {ok: true, state, locked: false};
  } finally {
    releaseLock(paths.lockFile);
  }
}

const publicCache = new Map();

function observerFile(target) {
  const value = String(target || '');
  if (!value) return '';
  return value.endsWith('.json') ? value : path.join(value, 'codex-observer.json');
}

function readPublicObserverState(target) {
  const file = observerFile(target || resolvePaths().runtime);
  if (!file) return null;
  try {
    const stat = fs.statSync(file);
    const cached = publicCache.get(file);
    if (cached && cached.mtimeMs === stat.mtimeMs && cached.size === stat.size) return cached.value;
    const value = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!isObject(value)) return null;
    publicCache.set(file, {mtimeMs: stat.mtimeMs, size: stat.size, value});
    return value;
  } catch { return null; }
}

function readObserverModelPolicies(target) {
  const state = readPublicObserverState(target || resolvePaths().runtime);
  const policies = {};
  if (!state || !isObject(state.models)) return policies;
  for (const [rawModel, rawRule] of Object.entries(state.models)) {
    const model = cleanModel(rawModel);
    if (!model || !isObject(rawRule)) continue;
    const rule = {model};
    for (const key of ['hardTurnLimit', 'turnLimit', 'hardInputItemLimit', 'inputItemLimit', 'hardContextTokens']) {
      const value = positiveInt(rawRule[key]);
      if (value) rule[key] = value;
    }
    if (Object.keys(rule).length > 1) policies[model] = rule;
  }
  return policies;
}

function formatObserverStatus(state) {
  if (!isObject(state)) return '尚未运行实时学习。请在 CPA 工具箱选择 29。';
  const lines = [];
  lines.push(`实时学习状态：${state.status || 'unknown'} · 更新 ${state.generatedAt || '-'}`);
  const codex = state.sources?.codexSessions || {};
  const cc = state.sources?.ccSwitch || {};
  const admin = state.sources?.sub2apiOps || {};
  const filterLog = state.sources?.filterLog || {};
  const retries = state.sources?.codexRetries;
  if (retries) lines.push(retries.available
    ? '客户端重试（近 ' + state.lookbackHours + ' 小时留存' + (retries.truncated ? '，已截断' : '') + '）'
      + retries.events + ' 条，识别 ' + retries.turns + ' 轮，生成 ' + retries.sampling + '，本地压缩 ' + retries.localCompaction
      + '，其他 ' + retries.other + '，最高序号 ' + retries.highestRetry + '，达到上限 ' + retries.atLimit
      + ' 条，最近 ' + (retries.lastAt || '-') + '。仅统计重试，无法判断最终结果。'
    : '客户端重试记录未采集或暂不可读。');
  lines.push(`Codex 会话：${codex.available ? '可用' : '不可用'}，扫描文件 ${codex.filesScanned || 0}，本次错误 ${codex.errorsThisScan || 0}，近 ${state.lookbackHours || DEFAULT_LOOKBACK_HOURS} 小时窗口内留存 ${codex.recentErrors || 0}，历史留存 ${state.codexErrors?.length || 0}，累计 ${state.counts?.codexErrors || 0}`);
  lines.push(`CC Switch：${cc.available ? '可用' : '不可用'}，最近同步 ${cc.lastSyncAt || '-'}，错误行 ${cc.errorLines || 0}`);
  lines.push(`过滤器原生压缩请求 ${filterLog.nativeCompactionRequests ?? "未知"}，失败：${filterLog.nativeCompactionFailures || 0}，完成 ${filterLog.nativeCompactionCompleted || 0}`);
  lines.push(`Sub2API 运维记录：${admin.reachable ? '累计读取 ' + (state.counts?.adminRecords || 0) + ' 条，累计补详情 ' + (state.counts?.adminDetails || 0) + ' 条；本次读取 ' + (admin.recordsFetched || 0) + ' 条、新增 ' + (admin.errorsThisScan || 0) + ' 条' + (admin.detailPending ? '，待补 ' + admin.detailPending + ' 条' : '') : '未读取' + (admin.message ? '（' + admin.message + '）' : '')}`);
  const channels = Object.values(state.channels || {});
  if (channels.length) {
    lines.push(`渠道能力（${channels.length} 个渠道）：`);
    for (const channel of channels.slice(0, 16)) {
      const caps = [];
      if (channel.textOnly) caps.push('仅文本');
      if (channel.nativeCompactionUnsupported) caps.push('原生压缩不支持');
  if (channel.newSessionRequired) caps.push('上游不支持原生压缩');
      if (channel.imageLimitBytes) caps.push('单图上限 ' + channel.imageLimitBytes + 'B');
      if (channel.hardTurnLimit) caps.push('回合上限 ' + channel.hardTurnLimit);
      if (channel.hardInputItemLimit) caps.push('输入项上限 ' + channel.hardInputItemLimit);
      if (channel.unavailableModels?.length) caps.push('缺少模型 ' + channel.unavailableModels.join('/'));
      lines.push(`  ${channel.host}：${caps.length ? caps.join('；') : '仅错误计数'}（${channel.models?.join(', ') || '模型未知'}；错误 ${Object.values(channel.counts || {}).reduce((a, b) => a + b, 0)}）`);
    }
  }
  const models = Object.values(state.models || {});
  if (models.length) {
    lines.push('模型级保守限额：');
    for (const rule of models.slice(0, 12)) {
      const parts = [];
      if (rule.hardTurnLimit) parts.push(`回合 ${rule.hardTurnLimit}/预警 ${rule.turnLimit ?? '-'}`);
      if (rule.hardInputItemLimit) parts.push(`输入项 ${rule.hardInputItemLimit}/预警 ${rule.inputItemLimit ?? '-'}`);
      if (rule.hardContextTokens) parts.push(`窗口 ${rule.hardContextTokens}`);
      if (parts.length) lines.push(`  ${rule.model}：${parts.join('；')}`);
    }
  }
  if (state.links?.length) {
    lines.push('本机 Codex 报错与上游账号关联：');
    for (const link of state.links.slice(0, 8)) {
      lines.push(`  ${link.at} ${link.model || '?'} → ${link.host || '账号未知'} #${link.evidenceId ?? '-'} ${labelForKind(link.kind)}`);
    }
  }
  const missing = state.localConfig?.observedHostsNotInLocal;
  if (Array.isArray(missing) && missing.length) {
    lines.push('本地 config.yaml/accounts.txt 未包含已观测渠道：' + missing.join(', '));
  }
  return lines.join('\n');
}

function parseCli(argv) {
  const options = {command: 'scan', quiet: false};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--quiet' || arg === '-q') options.quiet = true;
    else if (arg === '--help' || arg === '-h') options.command = 'help';
    else if (arg === '--local-only') options.localOnly = true;
    else if (arg === '--lookback-hours') options.lookbackHours = Number(argv[++i]);
    else if (arg === 'scan' || arg === 'status' || arg === 'help') options.command = arg;
  }
  return options;
}

async function main(argv = process.argv.slice(2)) {
  const options = parseCli(argv);
  if (options.command === 'help') {
    process.stdout.write('Usage: node codex-observer.cjs scan [--local-only] [--quiet] [--lookback-hours N]\n'
      + '       node codex-observer.cjs status\n');
    return 0;
  }
  if (options.command === 'status') {
    const state = readPublicObserverState(resolvePaths().runtime);
    process.stdout.write(formatObserverStatus(state) + '\n');
    return 0;
  }
  const result = await scanObserver({lookbackHours: options.lookbackHours, localOnly:options.localOnly});
  if (result.locked) {
    if (!options.quiet) process.stdout.write('另一个实时学习扫描正在运行，本次跳过。\n');
    return 0;
  }
  if (!options.quiet) process.stdout.write(formatObserverStatus(result.state) + '\n');
  return 0;
}

if (require.main === module) {
  main().then(code => { process.exitCode = code; }).catch(error => {
    process.stderr.write('codex-observer: ' + safeErrorCode(error, 'observer-error') + '\n');
    process.exitCode = 1;
  });
}

module.exports = {
  VERSION, KIND_LABELS, DEFAULT_LOOKBACK_HOURS,
  classifyMessage, parseCodexError, parseAccountHost, normalizeKind, labelForKind,
  evidenceFromAdminRecord, scanNativeCompactionFailures, extractSessionErrors,
  readSessionDelta, sessionIdFromFile, listRecentSessionFiles,
  inspectCcSwitchLog, localConfigDrift, fetchAdminOps, readAdminSettings,
  scanCodexRetries,
  fetchAdminErrorDetail, needsAdminDetail,
  scanObserver, readPublicObserverState, readObserverModelPolicies,
  formatObserverStatus, resolvePaths, emptyPublicState, seedPublicState,
  applyEvidence, updateModelFromEvidence, updateChannelFromEvidence, linkCodexErrors
};
