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
const {observedImageBytes, uniqueJsonMembers, observedRequestBytes} = require('./image-recovery.cjs');
const {errorDiagnostic,limitEvidenceConflict} = require('./context-guard.cjs');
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
// Older verified manifests did not report the server's pagination bound.
const ADMIN_PAGE_SIZE = Math.min(500,upstreamBuild.opsPageSize || 500);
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
  request_body_limit: '整份请求体上限',
  official_cpa_runtime_update_in_progress: '运行时正在更新',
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
  gateway_timeout_504: '网关 504 超时',
  business_limit: '账户或业务额度限制',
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
// Numeric ids and zero-padded decimal API strings refer to the same row.
// Never let null, empty text, booleans, signs or exponent notation alias it.
const adminId = value => typeof value === 'string' && /^\d+$/.test(value)
  ? positiveInt(Number(value)) : positiveInt(value);
const adminKey = value => adminId(value) == null ? null : String(adminId(value));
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

// The cursor and the public aggregate must advance together. Stage only the
// public bytes, bind them to the private cursor by digest, then publish them.
// If the last rename fails, finish it before the next scan consumes more rows.
function recoverObserverSnapshot(paths, internal) {
  const staged = paths.publicFile + '.pending';
  if (!internal.publicDigest || !fs.existsSync(staged)) return;
  const digest = crypto.createHash('sha256').update(fs.readFileSync(staged)).digest('hex');
  if (digest !== internal.publicDigest) return; // cursor write did not commit
  fs.renameSync(staged,paths.publicFile);
  publicCache.delete(paths.publicFile);
}

function writeObserverSnapshot(paths, internal, state) {
  const staged = paths.publicFile + '.pending';
  writeJsonAtomic(staged, state);
  internal.publicDigest = crypto.createHash('sha256').update(fs.readFileSync(staged)).digest('hex');
  writeJsonAtomic(paths.stateFile, internal);
  fs.renameSync(staged,paths.publicFile);
  publicCache.delete(paths.publicFile);
}

function startsAtLine(fd, start) {
  if (!start) return true;
  const previous = Buffer.alloc(1);
  return fs.readSync(fd,previous,0,1,start-1) === 1 && previous[0] === 0x0a;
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
    return {buffer: buffer.subarray(0, read), start, size: stat.size, aligned:startsAtLine(fd,start)};
  } finally {
    fs.closeSync(fd);
  }
}

function finishText(buffer, start, aligned = false) {
  if (start === 0 || aligned) return buffer.toString('utf8');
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
  if (kind === 'request_body_limit') return values.hardBodyBytes ? (values.bodyLimitFloor ? '整份请求体上限下界 ' : '整份请求体上限 ') + values.hardBodyBytes + ' 字节' : '整份请求体超过上游限制';
  if (kind === 'official_cpa_runtime_update_in_progress') return '运行时正在更新，检查切换窗口和 Retry-After';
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
  if (kind === 'gateway_timeout_504') return '网关在等待上游响应时返回 504';
  if (kind === 'gateway_timeout_524') return '网关在等待上游响应时返回 524';
  if (kind === 'overloaded') return '上游服务过载 / 暂不可用';
  if (kind === 'request_body_buffering_capacity') return '上游暂时无法缓冲请求体，检查并发量及等待时间';
  if (kind === 'max_output_tokens') return '核对同一请求的输出预算和用量，不能据此推断会话窗口';
  if (kind === 'auth_unavailable') return '上游账号认证不可用';
  if (kind === 'compaction_interrupted') return 'Codex 报告压缩中断';
  if (kind === 'generic_upstream_400') return '上游通用 400（错误正文未提供具体原因）';
  return label;
}

// Structured terminal errors override numbers and capability text in the
// same rejection. Never interpret a billing refusal as a model parameter.
function rejectionKind(statuses, codes, businessLimited = false) {
  const fields = codes.filter(v=>typeof v === 'string' && v.length <= 100).map(v=>v.toLowerCase());
  if (statuses.some(v=>v===401 || v===403) || fields.some(v=>upstreamBuild.opsRejections?.auth.includes(v)) || fields.some(v=>/^(?:authentication_error|invalid_api_key|permission_denied|permission_error|insufficient_permissions|unauthorized|forbidden|forbidden_error|auth_unavailable)$/.test(v))) return 'auth_unavailable';
  if (statuses.includes(402) || fields.some(v=>upstreamBuild.opsRejections?.business.includes(v)) || fields.some(v=>/^(?:payment_required|payment_failed|insufficient_(?:quota|balance|funds|credits)|billing_limit|billing_error|quota_exceeded|usage_limit_reached|usage_limit_exceeded|subscription_error|subscription_not_found|subscription_invalid|api_key_quota_exhausted)$/.test(v))) return 'business_limit';
  if (statuses.includes(429) || fields.some(v=>/^(?:rate_limit(?:_error|_exceeded)?|too_many_requests|too_many_requests_error)$/.test(v))) return 'rate_limit';
  return businessLimited ? 'business_limit' : '';
}
function noLimitEvidence(kind) {
  return {kind,hardTurnLimit:null,hardInputItemLimit:null,hardContextTokens:null,hardImageBytes:null,detail:detailForKind(kind)};
}
function errorStatus(value) {
  if (typeof value !== 'number' && typeof value !== 'string') return null;
  return /^[45][0-9]{2}$/.test(String(value)) ? Number(value) : null;
}

function classifyMessage(message, status = null, type = '', selectedBuild = upstreamBuild) {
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

  const denied = rejectionKind([httpStatus],[code]);
  if (denied) return noLimitEvidence(denied);
  if (!truncated && ['', 'other', 'task_complete', 'error', 'response.incomplete', 'upstream_error'].includes(code) &&
      /^Incomplete response returned,\s*reason:\s*max_output_tokens$/i.test(raw.trim())) return noLimitEvidence('max_output_tokens');
  if (!truncated && httpStatus===413) {
    const details={};
    const hardBodyBytes=observedRequestBytes(raw,selectedBuild,details);
    const bodyLimitFloor=details.limitFloor===true;
    if (hardBodyBytes) return {...noLimitEvidence('request_body_limit'),hardBodyBytes,bodyLimitFloor,
      detail:detailForKind('request_body_limit',{hardBodyBytes,bodyLimitFloor})};
  }
  const updateCode='official_cpa_runtime_update_in_progress';
  if (httpStatus===503 && (raw.trim()===updateCode || (!raw.trim() && code===updateCode))) return noLimitEvidence(updateCode);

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
  if (httpStatus === 504) {
    return {kind:'gateway_timeout_504',hardTurnLimit:null,hardInputItemLimit:null,
      hardContextTokens:null,hardImageBytes:null,detail:detailForKind('gateway_timeout_504')};
  }
  if (httpStatus === 524) {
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

function parseCodexError(error, metadata = {}) {
  let message = '';
  let type = '';
  let code = '';
  const statuses = [], codes = [];
  let businessLimited = false;
  const field = v => typeof v === 'string' && /^[a-zA-Z0-9_.-]{1,100}$/.test(v) ? v : '';
  const collect = obj => {
    if (!isObject(obj)) return;
    for (const v of [obj.status, obj.status_code, obj.http_status, obj.http_status_code, obj.upstream_status_code, obj.code]) {
      const status = errorStatus(v);
      if (status) statuses.push(status);
    }
    businessLimited ||= obj.is_business_limited === true;
    for (const v of [obj.code, obj.type, obj.codex_error_info, obj.incomplete_details?.reason]) {
      if (field(v)) codes.push(v);
    }
  };
  // Only traverse error-envelope members. Never look for a limit or a
  // denial in input, tools, request echoes, usage or generated output.
  const visited = new Set();
  const diagnostics = root => {
    const pending=[root];
    const text = value => {
      if (typeof value !== 'string') return;
      if (value.length>65536) { metadata.ambiguous=true;return; }
      if (/^\s*[\[{]/.test(value)) return; // structured messages are decoded below
      if (/^Incomplete response returned,\s*reason:\s*max_output_tokens$/i.test(value.trim())) codes.push('max_output_tokens');
      if (/\bpayment[ _-]+(?:required|failed)\b|\binsufficient[ _-]+(?:balance|funds|credits|quota)\b|(?:需要|要求|请先)(?:付款|付费|支付|充值)|余额不足/i.test(value)) businessLimited=true;
      if (/\b(?:too[ _-]many[ _-]requests|rate[ _-]limit(?:ed|[ _-]exceeded)?)\b|请求过于频繁/i.test(value)) statuses.push(429);
      if (/\b(?:unauthorized|invalid[ _-]api[ _-]key|authentication[ _-]failed|permission[ _-]denied)\b|鉴权失败/i.test(value)) statuses.push(401);
    };
    for (let i=0;i<pending.length;i++) {
      const obj=pending[i];
      if (typeof obj==='string') {text(obj);continue;}
      if (!obj || typeof obj!=='object' || visited.has(obj)) continue;
      if (visited.size>=64 || pending.length>64) {metadata.ambiguous=true;return;}
      visited.add(obj);
      if (Array.isArray(obj)) {
        if (obj.length+pending.length>64) {metadata.ambiguous=true;return;}
        pending.push(...obj);continue;
      }
      if (obj!==metadata.envelope) collect(obj);
      for (const key of ['upstream_error_code','reason','code','type']) {
        const v=obj[key];
        if (key==='upstream_error_code' && errorStatus(v)) statuses.push(errorStatus(v));
        if (field(v) && (key==='upstream_error_code' || key==='reason')) codes.push(v);
        text(v);
      }
      for (const key of ['message','upstream_error_message','error_message']) text(obj[key]);
      for (const key of ['error','errors','cause','detail','details','response','inner_error','incomplete_details','codex_error_info']) {
        const child=obj[key];
        if (child && (typeof child==='object'||typeof child==='string')) pending.push(child);
      }
    }
  };
  if (metadata.envelope) collect({...metadata.envelope,type:undefined});
  diagnostics(metadata.envelope);
  collect(metadata.envelope?.codex_error_info);
  collect(metadata.envelope?.response);
  collect(metadata.envelope?.response?.error);
  let parsed = error;
  for (let depth = 0; depth <= 2; depth++) {
    diagnostics(parsed);
    const inner = parsed?.error || parsed?.response?.error || parsed;
    for (const obj of [parsed, parsed?.response, parsed?.response?.error, inner, parsed?.codex_error_info, inner?.codex_error_info]) collect(obj);
    type = type || field(inner?.type) || field(parsed?.type);
    code = code || field(inner?.code) || field(parsed?.code);
    const nextMessage = errorTextFromEvent(parsed);
    if (!nextMessage || nextMessage === message) break;
    message = nextMessage;
    if (!/^\s*[{\[]/.test(message)) break;
    // Unknown wrappers may echo inputs. Only inspect named error fields.
    if (depth === 2 || message.length > 65536) { metadata.ambiguous=true;message = ''; break; }
    try {
      parsed = JSON.parse(message);
      if (!uniqueJsonMembers(message)) {metadata.ambiguous=true;message='';break;}
    } catch { metadata.ambiguous=true;message = ''; break; }
    message = '';
  }
  metadata.status = statuses[0] || null;
  metadata.denied = rejectionKind(statuses,codes,businessLimited) || (metadata.ambiguous ? 'upstream_error' : '');
  metadata.hint = codes.some(code=>code.toLowerCase()==='max_output_tokens') ? 'max_output_tokens' : code || type || codes.find(v=>!['other','task_complete','error','response.incomplete'].includes(v)) || '';
  return {message, type, code};
}

function listRecentSessionFiles(directory, sinceMs, limit = MAX_FILES_PER_RUN, stats = {readErrors:0}) {
  const found = [];
  if (!directory || !fs.existsSync(directory)) return found;
  const stack = [directory];
  while (stack.length) {
    const current = stack.pop();
    let entries;
    try { entries = fs.readdirSync(current, {withFileTypes: true}); } catch { stats.readErrors++;continue; }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === '.git' || entry.name === 'node_modules') continue;
        stack.push(full);
      } else if (entry.isFile() && entry.name.endsWith('.jsonl')) {
        try {
          const stat = fs.statSync(full);
          if (stat.mtimeMs >= sinceMs) found.push({file: full, mtimeMs: stat.mtimeMs, size: stat.size});
        } catch {stats.readErrors++;}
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

const sessionRowOffset = Symbol('sessionRowOffset');
const sessionEventIdentity = Symbol('sessionEventIdentity');
function sessionEventSuffix(payload, record) {
  // Do not copy client identifiers into either state file or the dashboard.
  for (const tag of ['turn_id','request_id']) {
    const value=payload[tag] ?? record[tag] ?? payload.error?.[tag];
    if ((typeof value==='string' && /^[A-Za-z0-9_.:-]{1,192}$/.test(value)) || Number.isSafeInteger(value)) {
      return ':'+crypto.createHash('sha256').update(tag+'='+value).digest('hex').slice(0,24);
    }
  }
  return '';
}

function readSessionDelta(file, cursor, sinceMs, nowMs, byteBudget = MAX_SESSION_FILE_READ_BYTES) {
  const stat = fs.statSync(file);
  const fileIdentity = [stat.dev,stat.ino,stat.birthtimeMs].join('/');
  const reset = !!cursor && (!Number.isSafeInteger(cursor.offset) || cursor.offset < 0 || cursor.offset > stat.size
    || (Number.isSafeInteger(cursor.size) && stat.size < cursor.size)
    || (!!cursor.fileIdentity && cursor.fileIdentity !== fileIdentity));
  let start;
  if (cursor && !reset && Number.isSafeInteger(cursor.offset) && cursor.offset >= 0 && cursor.offset <= stat.size) {
    start = cursor.offset;
  } else {
    start = Math.max(0, stat.size - SESSION_TAIL_BYTES);
  }
  // Tail seeding and a previous overlong record both start in the middle
  // of an untrusted line. Never treat its suffix as an independent event.
  let discardUntilNewline = (!reset && !!cursor?.discardUntilNewline) || (start > 0 && (!cursor || reset));
  const seedStart = (!cursor || reset) ? start : 0;
  const initial = {nextOffset:start, lines:[], bytes:0, size:stat.size, fileIdentity, reset, discardUntilNewline, seedStart};
  if (start >= stat.size) return initial;
  const maximum = Math.min(stat.size - start, MAX_SESSION_FILE_READ_BYTES, byteBudget);
  const buffer = Buffer.alloc(maximum);
  const fd = fs.openSync(file, 'r');
  let read = 0;
  try {
    if (start > 0 && (!cursor || reset) && startsAtLine(fd,start)) {
      discardUntilNewline = initial.discardUntilNewline = false;
    }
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
  if (discardUntilNewline) {
    const firstNewline = chunk.indexOf(0x0a);
    if (firstNewline < 0) return {...initial, nextOffset:start + read, bytes:read};
    chunk = chunk.subarray(firstNewline + 1);
    baseOffset = start + firstNewline + 1;
  }
  const lastNewline = chunk.lastIndexOf(0x0a);
  if (lastNewline < 0) {
    // Wait for a short partial line (including split UTF-8). A full block
    // with no delimiter cannot fit in a later read, so continue discarding.
    const oversized = chunk.length === MAX_SESSION_FILE_READ_BYTES;
    return {...initial, nextOffset:oversized ? start + read : baseOffset, bytes:read,
      discardUntilNewline:oversized, oversized};
  }
  const complete = chunk.subarray(0, lastNewline + 1).toString('utf8');
  const nextOffset = baseOffset + lastNewline + 1;
  const lines = [];
  let byteIndex = 0;
  for (const line of complete.split('\n')) {
    const lineStart = baseOffset + byteIndex;
    byteIndex = chunk.indexOf(0x0a,byteIndex)+1;
    if (!line.trim()) continue;
    let record;
    try { record = JSON.parse(line); } catch { continue; }
    if (!isObject(record)) continue;
    if (record.type==='event_msg') Object.defineProperty(record,sessionRowOffset,{value:lineStart});
    lines.push(record);
  }
  return {nextOffset, lines, bytes: read, size: stat.size, reset, fileIdentity, discardUntilNewline:false,
    seedStart:seedStart ? baseOffset : 0};
}

function maybeTimestamp(value) {
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

// Only numeric counters and opaque turn fingerprints may cross the read boundary.
// A fork can re-emit an old completion at a new line timestamp. Prefer the
// original second, preserving the original sub-second time when available.
const RESPONSE_ACCOUNTING_WINDOW_MS = 4000;
const sessionCompletionIdentity = Symbol('sessionCompletionIdentity');
function completionTime(payload, timestamp) {
  const seconds=positiveInt(payload.completed_at);
  if (!seconds || !Number.isSafeInteger(seconds*1000) || seconds>8640000000000 ||
      (positiveInt(payload.started_at) && payload.started_at>seconds)) return null;
  return Number.isFinite(timestamp) && timestamp>=seconds*1000 && timestamp-seconds*1000<1000 ? timestamp : seconds*1000;
}
function turnFingerprint(value) {
  return typeof value==='string' && /^[A-Za-z0-9_.:-]{1,192}$/.test(value)
    ? crypto.createHash('sha256').update('turn_id='+value).digest('hex').slice(0,24) : '';
}
function responseCounters(row, cumulative=false) {
  if (!isObject(row)) return null;
  const {input_tokens:input,output_tokens:output,total_tokens:total,cached_input_tokens:cached,
    reasoning_output_tokens:reasoning}=row;
  if (![input,output,total].every(v=>Number.isSafeInteger(v)&&v>=0) ||
      (!cumulative && input+output!==total)) return null;
  for (const [value,limit] of [[cached,input],[reasoning,output]]) {
    if (value!==undefined && !(Number.isSafeInteger(value)&&value>=0&&value<=limit)) return null;
  }
  return {input,output,total,...(cached===undefined?{}:{cached}),...(reasoning===undefined?{}:{reasoning})};
}
function observeUsageRecord(tracker, record, payload) {
  const counts=responseCounters(payload.usage);
  const calls=tracker.openCalls;
  tracker.openCalls=null;
  const turn=turnFingerprint(payload.turn_id),root=turnFingerprint(payload.root_turn_id);
  const at=maybeTimestamp(record.timestamp);
  const after=responseCounters(payload.thread_token_usage,true),before=tracker.cumulative;
  // A malformed entry breaks adjacency, including when split across scans.
  tracker.cumulative=after;
  tracker.pending=null;
  if (!turn || !counts || !Number.isFinite(at) || (payload.root_turn_id!=null && !root)) return;
  const verifiedDelta=Boolean(before && after && Object.keys(counts).every(k=>after[k]-before[k]===counts[k]));
  const response=turnFingerprint(payload.response_id);
  if (payload.response_id!=null && !response) return;
  tracker.pending={turn,root,at,model:cleanModel(payload.model),counts,verifiedDelta,response};
  if (response && verifiedDelta && Array.isArray(calls) && calls.length && calls.every(call=>call.at<=at && at-call.at<=RESPONSE_ACCOUNTING_WINDOW_MS
      && (!call.turn || call.turn===turn) && (!call.root || call.root===root))) tracker.pending.calls=calls;
}
function completionUsage(pending,payload,time) {
  if (!pending || pending.turn!==turnFingerprint(payload.turn_id) ||
      (pending.root && pending.root!==turnFingerprint(payload.root_turn_id))) return null;
  // The final response's top-level accounting immediately precedes the terminal
  // event. A previous tool's last_token_usage is not evidence of this response.
  if (time==null || time<pending.at || time-pending.at>RESPONSE_ACCOUNTING_WINDOW_MS) return null;
  if (pending.needConfirmation || (pending.lastOutputAt!=null && (time<pending.lastOutputAt || time<pending.confirmedAt))) return null;
  for (const id of [payload.response_id,payload.response?.id,payload.response?.response_id]) {
    if (id!=null && (!pending.response || turnFingerprint(id)!==pending.response)) return null;
  }
  for (const usage of [payload.usage,payload.response?.usage]) {
    if (usage==null) continue;
    const explicit=responseCounters(usage);
    if (!explicit || Object.keys(explicit).some(key=>pending.counts[key]!==explicit[key])) return null;
    for (const [amount,key] of [[usage.input_tokens_details?.cached_tokens,'cached'],[usage.output_tokens_details?.reasoning_tokens,'reasoning']]) {
      if (amount!==undefined && amount!==pending.counts[key]) return null;
    }
  }
  return {...pending.counts,verifiedDelta:pending.verifiedDelta===true};
}

function extractSessionErrors(lines, context) {
  const tracker=context.sessionTokens || {};

  const errors = [];
  let model = context.model || '';
  let compactions = 0;
  for (const record of lines) {
    const type = String(record.type || '');
    const payload = isObject(record.payload) ? record.payload : {};
    if (type === 'token_usage_record') {
      observeUsageRecord(tracker,record,payload);
      continue;
    }
    if (type === 'turn_context') {
      tracker.pending=null;tracker.openCalls=null;
      model = cleanModel(payload.model) || model;
      continue;
    }
    if (type === 'compacted') {
      tracker.pending=null;tracker.cumulative=null;tracker.openCalls=null;
      compactions++;
      continue;
    }
    if (type === 'response_item' && /(?:_call(?:_output)?|tool_result|mcp_approval_response)$/.test(payload.type)) {
      // Local tools may finish between the response ledger and token_count. Only
      // accept the same call, then require a matching cumulative confirmation.
      const at=maybeTimestamp(record.timestamp), id=turnFingerprint(payload.call_id);
      const turn=turnFingerprint(payload.turn_id), root=turnFingerprint(payload.root_turn_id);
      const valid=id && at!=null && (payload.turn_id==null || turn) && (payload.root_turn_id==null || root);
      if (/^(?:function|custom_tool|tool)_call$/.test(payload.type)) {
        tracker.pending=null;
        const calls=tracker.openCalls ?? [];
        if (!valid || !Array.isArray(calls) || calls.length>=64 || calls.some(call=>call.id===id)) tracker.openCalls=false;
        else tracker.openCalls=[...calls,{id,at,turn,root,type:payload.type}];
      } else {
        const entry=tracker.pending;
        const index=valid && entry?.calls?.findIndex(call=>call.id===id && call.type+'_output'===payload.type);
        if (!valid || !Number.isInteger(index) || index<0 || at<(entry.lastOutputAt??entry.at) || at-entry.at>RESPONSE_ACCOUNTING_WINDOW_MS
            || (turn && turn!==entry.turn) || (root && root!==entry.root)) tracker.pending=null;
        else {
          entry.calls.splice(index,1);
          entry.lastOutputAt=at;
          entry.needConfirmation=true;
        }
        tracker.openCalls=null;
      }
    }
    if (type !== 'event_msg') continue;
    const eventType = String(payload.type || '');
    if (eventType==='token_count') {
      const total=responseCounters(payload.info?.total_token_usage,true);
      if (tracker.pending && (!total || !tracker.cumulative ||
          ['input','output','total','cached','reasoning'].some(k=>total[k]!==tracker.cumulative[k]))) tracker.pending=null;
      if (tracker.pending?.needConfirmation) {
        const at=maybeTimestamp(record.timestamp);
        if (at==null || at<tracker.pending.lastOutputAt || at-tracker.pending.at>RESPONSE_ACCOUNTING_WINDOW_MS) tracker.pending=null;
        else { tracker.pending.needConfirmation=false;tracker.pending.confirmedAt=at; }
      }
      tracker.openCalls=null;
      tracker.cumulative=total;
    }
    const pending=tracker.pending;
    if (['task_complete','task_started','turn_aborted','context_compacted'].includes(eventType)) {
      tracker.pending=null;tracker.openCalls=null;
    }
    if (eventType==='context_compacted') tracker.cumulative=null;
    let rawError = null;
    if (eventType === 'task_complete' && payload.error) rawError = payload.error;
    else if (eventType === 'task_complete' && payload.status!=='completed' && payload.response?.status!=='completed'
        && (payload.incomplete_details?.reason || payload.response?.incomplete_details?.reason
          || payload.codex_error_info==='max_output_tokens' || payload.response?.error)) {
      // Never treat the last assistant message or an echoed request as an error.
      rawError = payload.response?.error || {incomplete_details:payload.incomplete_details || payload.response?.incomplete_details,
        codex_error_info:payload.codex_error_info};
    }
    else if (eventType === 'error' && (payload.error || payload.message || payload.code || payload.codex_error_info || payload.incomplete_details || payload.response?.error || payload.response?.incomplete_details)) {
      rawError = payload.error || payload.message || {...payload,type:undefined};
    }
    if (!rawError) continue;
    const loggedAt = maybeTimestamp(record.timestamp) ?? maybeTimestamp(payload.timestamp) ?? null;
    const completed=eventType==='task_complete'?completionTime(payload,loggedAt):null;
    const atMs = completed ?? loggedAt;
    if (atMs == null || atMs < context.sinceMs || atMs > context.nowMs + 5 * 60 * 1000) continue;
    const metadata = {envelope:payload};
    const decoded = parseCodexError(rawError,metadata);
    if (!decoded.message && !metadata.hint && !metadata.status && !metadata.denied) continue;
    const info = metadata.denied ? noLimitEvidence(metadata.denied) : classifyMessage(decoded.message, metadata.status, metadata.hint);
    if (!metadata.denied && limitEvidenceConflict(payload,info)) Object.assign(info,noLimitEvidence('upstream_error'),{hardBodyBytes:null});
    const turn=turnFingerprint(payload.turn_id);
    const responseUsage=info.kind==='max_output_tokens' && eventType==='task_complete'
      ? completionUsage(pending,payload,atMs) : null;
    if (info.kind==='max_output_tokens') metadata.hint=info.kind;
    errors.push({at: new Date(atMs).toISOString(), atMs,
      session: context.session || '', model: (responseUsage && pending.model) || model || null,
      ...(responseUsage ? {responseUsage} : {}),
      kind: info.kind, errorType: (decoded.type || decoded.code || metadata.hint || '').replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 40) || null,
      hardTurnLimit: info.hardTurnLimit, hardInputItemLimit: info.hardInputItemLimit,
      hardContextTokens: info.hardContextTokens, hardImageBytes: info.hardImageBytes,
      ...(info.hardBodyBytes ? {hardBodyBytes:info.hardBodyBytes,bodyLimitFloor:info.bodyLimitFloor===true} : {})});
    Object.defineProperties(errors.at(-1),{
      [sessionRowOffset]:{value:record[sessionRowOffset]},
      [sessionEventIdentity]:{value:sessionEventSuffix(payload,record)},
      [sessionCompletionIdentity]:{value:completed!=null && turn ? 'completed:'+turn+':'+payload.completed_at+':'+info.kind : ''}
    });
  }
  return {errors, model, compactions};
}

function inspectCcSwitchLog(file) {
  if (!file || !fs.existsSync(file)) return {available: false, lastSyncAt: null, errorLines: 0};
  try {
    const {buffer,start,aligned} = readTail(file, CC_SWITCH_TAIL_BYTES);
    const text = finishText(buffer,start,aligned);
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
    const {buffer, start, aligned} = readTail(file, FILTER_TAIL_BYTES);
    const text = finishText(buffer, start, aligned);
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
      // Old logs have only local counters. Never merge a known instance into that namespace.
      if (row.logInstance != null && (typeof row.logInstance !== 'string' || !/^[a-f0-9]{24}$/.test(row.logInstance))) continue;
      const namespace = (row.logInstance || 'legacy') + '/';
      if (event === 'listening' || event === 'stopped' || event === 'remote-filter-started' || event === 'remote-filter-stopped') {
        for (const key of native.keys()) if (key.startsWith(namespace)) native.delete(key);
        continue;
      }
      if (!Number.isSafeInteger(row.requestId)) continue;
      const key = namespace + row.requestId;
      if (event === 'native-compaction-request') {
        if (native.has(key)) continue;
        requests++;
        native.set(key, {model: cleanModel(row.model) || '', at: row.time});
      } else if (event === 'native-compaction-completed') {
        if (native.has(key) && (row.status === 'completed' || row.status === 'success')) { completed++; native.delete(key); }
      } else if (native.has(key) && event !== 'request-finished') {
        // A retry is a separate attempt. The final attempt alone may be
        // attributed to an ops row. Older logs have no per-attempt clues.
        const request=native.get(key);
        if (event==='retry-dispatched') {
          request.conflict=false;
          request.awaitingAttempt=true;
        } else if (['upstream-http-error','http-error'].includes(event)) {
          request.awaitingAttempt=false;
          const generic = code=>!code || ['upstream_error','other','generic_upstream_400','bad_request','invalid_request_error'].includes(code);
          if (Number(row.status)!==400 || !generic(row.diagnosticCode) || !generic(row.errorCode) ||
              (row.kind && !['other','upstream_error'].includes(row.kind))) request.conflict=true;
        } else if (['stream-error','transport-error','upstream-error','response-incomplete','response-buffer-error',
            'retry-accepted','native-compaction-local-fallback'].includes(event) ||
            (event==='retry-exhausted' && row.errorCode!=='upstream_error')) request.conflict=true;
      } else if (event === 'request-finished' && native.has(key)) {
        const request = native.get(key);
        if (row.outcome === 'failed') {
          const fingerprint=crypto.createHash('sha256').update([key,request.at,row.time,request.model].join('|')).digest('hex');
          const conflict=request.conflict || request.awaitingAttempt || (errorStatus(row.status) && Number(row.status)!==400);
          failures.push({at: row.time, atMs, model: request.model || '', requestId: row.requestId, fingerprint,
            ...(conflict ? {conflict:true} : {})});
        }
        native.delete(key);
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
    localCompaction: 0, connectionFailed: 0, maxConnectionDelayMs: 0, other: 0, highestRetry: 0, atLimit: 0, lastAt: null};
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
      if (!match) {
        // Connection backoff reports a duration but no attempt number. Keep it out of retry limits.
        const connection = /(?:^|\s)stream connection failed; waiting to retry turn_id=([a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12})\s+error=Connection failed: error sending request\s+retry_delay=(\d{1,9}(?:\.\d{1,9})?)(ns|us|µs|ms|s)\s*$/i.exec(row.tail);
        if (connection) {
          const factor = {ns:1e-6,us:1e-3,'µs':1e-3,ms:1,s:1000}[connection[3].toLowerCase()];
          result.connectionFailed++;
          result.maxConnectionDelayMs = Math.max(result.maxConnectionDelayMs, Math.round(Number(connection[2]) * factor));
          turns.add((row.thread || '') + '/' + connection[1]);
          continue;
        }
      }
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
  } else if (ev.kind === 'request_body_limit' && positiveInt(ev.hardBodyBytes)) {
    // Display only. Never use a whole-request ceiling as a per-image or token limit.
    if (!channel.bodyLimitAt || ev.at>=channel.bodyLimitAt) {
      channel.bodyLimitAt=ev.at;
      channel.bodyLimitBytes=ev.hardBodyBytes;
      channel.bodyLimitFloor=ev.bodyLimitFloor===true;
    }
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
  const general = kind=>!kind || ['other','upstream_400','upstream_error','upstream_error_502','generic_upstream_400'].includes(kind);
  // Reserve a precise diagnosis for the closest specific error, even if a
  // wrapper happens to occur first in the local log. Never reorder the log.
  const priority = error => {
    let nearest = Infinity;
    for (const item of evidence) {
      if (!item || item.source==='codex-session' || item.kind!==error.kind ||
          (error.model && item.model && item.model!==error.model)) continue;
      const delta=Math.abs(Date.parse(item.at)-Date.parse(error.at));
      if (delta <= CORRELATION_WINDOW_MS) nearest=Math.min(nearest,delta);
    }
    return {error,group:general(error.kind)?2:Number(nearest===Infinity),nearest};
  };
  const ordered=codexErrors.map(priority).sort((a,b)=>a.group-b.group || a.nearest-b.nearest);
  const explicit = kind=>['auth_unavailable','business_limit','rate_limit','max_output_tokens','gateway_timeout_504',
    'gateway_timeout_524','stream_disconnected','stream_interrupted','stream_timeout','http2_stream_error',
    'request_body_buffering_capacity','request_body_limit','official_cpa_runtime_update_in_progress','overloaded','service_unavailable'].includes(kind);
  for (const {error,group} of ordered) {
    const errorAt = Date.parse(error.at);
    if (!Number.isFinite(errorAt)) continue;
    let best = null;
    let bestDelta = Infinity;
    const generic = general;
    let ambiguous = false;
    let bestRank = Infinity;
    for (const item of evidence) {
      if (!item || item.source === 'codex-session') continue;
      if (used.has(evidenceKey(item))) continue;
      const evidenceAt = Date.parse(item.at);
      if (!Number.isFinite(evidenceAt)) continue;
      const delta = Math.abs(evidenceAt - errorAt);
      if (delta > CORRELATION_WINDOW_MS) continue;
      if (error.model && item.model && error.model !== item.model) continue;
      // Match specific diagnostics first. Generic wrappers may still be
      // associated by time, but unrelated precise failures cannot explain one another.
      if (!generic(error.kind) && !generic(item.kind) && error.kind !== item.kind) continue;
      if (explicit(error.kind) && generic(item.kind)) continue;
      const rank = generic(error.kind) || error.kind === item.kind ? 0 : 1;
      if (rank === bestRank && delta === bestDelta && best) {
        if ((item.accountId ?? null)!==(best.accountId ?? null) || (item.host || '')!==(best.host || '') ||
            (item.model || '')!==(best.model || '')) ambiguous=true;
        continue;
      }
      if (rank > bestRank || (rank === bestRank && delta >= bestDelta)) continue;
      ambiguous=false;
      bestRank = rank;
      best = item;
      bestDelta = delta;
    }
    if (!best || ambiguous) continue;
    // A tie between distinct local sessions is as ambiguous as a tie between
    // different accounts. Reserve this evidence so a wrapper cannot inherit it.
    used.add(evidenceKey(best));
    if (ordered.some(peer=>peer.group===group && peer.error!==error && peer.error.session!==error.session &&
        (!best.model || !peer.error.model || peer.error.model===best.model) &&
        (generic(peer.error.kind) || peer.error.kind===best.kind || (generic(best.kind) && !explicit(peer.error.kind))) &&
        Math.abs(Date.parse(peer.error.at)-Date.parse(best.at))===bestDelta &&
        (peer.nearest===Infinity || peer.nearest>=bestDelta))) continue;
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
  const candidates = nativeFailures.filter(failure => {
    if (!failure || Math.abs(failure.atMs - atMs) > NATIVE_COMPACTION_WINDOW_MS) return false;
    return !model || !failure.model || failure.model === model;
  });
  candidates.sort((x,y)=>Math.abs(x.atMs-atMs)-Math.abs(y.atMs-atMs));
  const match = candidates[0];
  if (match && candidates[1] && Math.abs(match.atMs-atMs)===Math.abs(candidates[1].atMs-atMs)) return null;
  return match && !match.conflict ? {kind: 'native_compaction_rejected', requestId: match.requestId ?? null, match} : null;
}

// Generic HTTP 400s do not establish identity by themselves. Choose a unique
// nearest record in both directions. A tie, outstanding detail or page edge
// may hide another account, so leave the cause generic in that case.
// A source may publish a nearer account in a later poll. Keep the minimal
// attribution privately, so corrections move one incident instead of counting
// another failure or replacing an unrelated, explicit capability rejection.
function retractNativeEvidence(state, previous, active) {
  const row=state.recentEvidence.find(item=>evidenceKey(item)===previous.key);
  if (row && row.kind==='native_compaction_rejected') {
    row.kind='generic_upstream_400';
    row.detail=detailForKind(row.kind);
    delete row.nativeCompactionRequestId;
  }
  const channel=state.channels[previous.host];
  if (!channel?.counts?.native_compaction_rejected) return;
  channel.counts.native_compaction_rejected--;
  channel.counts.generic_upstream_400=(channel.counts.generic_upstream_400||0)+1;
  const remaining=channel.counts.native_compaction_rejected+(channel.counts.compaction_unsupported||0);
  if (!remaining) {
    channel.nativeCompactionUnsupported=null;
    return;
  }
  const observed=new Map();
  for (const evidence of state.recentEvidence) {
    if (evidence.host===previous.host && ['native_compaction_rejected','compaction_unsupported'].includes(evidence.kind)) {
      observed.set(evidenceKey(evidence),evidence);
    }
  }
  for (const evidence of active.values()) if (evidence.host===previous.host) observed.set(evidence.key,evidence);
  // The public list is bounded. Preserve any prior support evidence beyond
  // it, and remove only the model uniquely contributed by the retracted row.
  const retain=observed.size<remaining;
  const models=new Set(retain ? channel.nativeCompactionUnsupported?.models || [] : []);
  if (retain && !previous.alreadyObserved) models.delete(previous.model);
  let observedAt=retain ? previous.priorAt : null;
  for (const evidence of observed.values()) {
    if (cleanModel(evidence.model)) models.add(cleanModel(evidence.model));
    observedAt=laterIso(observedAt,evidence.at);
  }
  channel.nativeCompactionUnsupported={observedAt,models:[...models].slice(0,16)};
}

function allocateNativeFailures(rows, pending, failures, admin, partialPage, state, limit) {
  const assigned=new Map(), contenders=new Map();
  const held=new Map();
  const known=new Set(failures.map(failure=>failure.fingerprint));
  const claimed=new Set((Array.isArray(admin.nativeClaims)?admin.nativeClaims:[]).filter(key=>known.has(key)));
  const active=new Map((Array.isArray(admin.nativeMatches)?admin.nativeMatches:[])
    .filter(entry=>entry && claimed.has(entry.fingerprint) && Number.isFinite(entry.delta))
    .map(entry=>[entry.fingerprint,entry]));
  for (const {resolved,evidence} of rows) {
    if (!evidence || evidence.kind!=='generic_upstream_400') continue;
    const native=nativeCompactionEvidence(resolved,evidence,failures);
    if (!native) continue;
    const prior=active.get(native.match.fingerprint);
    if (claimed.has(native.match.fingerprint) && (!prior || Math.abs(native.match.atMs-maybeTimestamp(resolved.created_at))>=prior.delta)) continue;
    const list=contenders.get(native.match) || [];
    list.push({resolved,evidence,delta:Math.abs(native.match.atMs-maybeTimestamp(resolved.created_at))});
    contenders.set(native.match,list);
  }
  for (const [failure,list] of contenders) {
    list.sort((x,y)=>x.delta-y.delta);
    // Consume ambiguous observations as well, so an overlapping query cannot
    // turn one of them into a positive account attribution by omission.
    if (partialPage || pending.some(record=>nativeCompactionEvidence(record,{kind:'generic_upstream_400'},[failure]))) {
      // A closer match or a tie can still arrive. Store only the closest two
      // already-redacted contenders, never the ops payload or raw error text.
      for (const item of list.slice(0,2)) held.set(evidenceKey(item.evidence),item.evidence);
      continue;
    }
    const previous=active.get(failure.fingerprint);
    if (previous) {
      active.delete(failure.fingerprint);
      retractNativeEvidence(state,previous,active);
    }
    claimed.add(failure.fingerprint);
    if (list[0].delta===list[1]?.delta) continue;
    const winner=list[0].evidence;
    const host=cleanHost(winner.host), model=cleanModel(winner.model);
    const before=state.channels[host]?.nativeCompactionUnsupported;
    active.set(failure.fingerprint,{fingerprint:failure.fingerprint,key:evidenceKey(winner),delta:list[0].delta,
      at:winner.at,host,model,priorAt:before?.observedAt||null,alreadyObserved:before?.models?.includes(model)===true});
    assigned.set(list[0].resolved,failure);
  }
  admin.nativePending=[...held.values()];
  admin.nativeClaims=[...claimed];
  admin.nativeMatches=[...active.values()].sort((x,y)=>Date.parse(y.at)-Date.parse(x.at)).slice(0,limit);
  return assigned;
}

function reconcileNativeEvidence(rows, pending, failures, admin, partialPage, state, endMs, limit) {
  const prior=new Map();
  const recent=new Map();
  const fresh=new Set(rows.map(row=>row.evidence && evidenceKey(row.evidence)));
  // Overlapping pages frequently return the same ops id. Its original
  // classification still constrains a new match, even if it was already seen.
  for (const collection of [admin.nativeRecent,admin.nativePending,state.recentEvidence]) {
    if (!Array.isArray(collection)) continue;
    for (const evidence of collection) {
      if (!evidence || evidence.source!=='sub2api-ops') continue;
      const key=evidenceKey(evidence);
      if (fresh.has(key) || evidence.kind!=='generic_upstream_400' || evidence.statusCode!==400) {
        prior.delete(key);continue;
      }
      prior.set(key,{evidence,resolved:{created_at:evidence.at,model:evidence.model,status_code:400}});
    }
  }
  const all=[...prior.values(),...rows];
  const assignments=allocateNativeFailures(all,pending,failures,admin,partialPage,state,limit);
  for (const {resolved,evidence} of all) {
    if (evidence?.kind!=='generic_upstream_400' || evidence.statusCode!==400) continue;
    const key=evidenceKey(evidence);
    const failure=assignments.get(resolved);
    if (!failure && Date.parse(evidence.at)>=endMs-5*60000-NATIVE_COMPACTION_WINDOW_MS) recent.set(key,evidence);
    if (!failure || !prior.has(key)) continue;
    // Reclassify the prior observation in place. It is one incident, so
    // neither the total error count nor the admin record count changes.
    evidence.kind='native_compaction_rejected';
    evidence.detail=detailForKind(evidence.kind);
    evidence.nativeCompactionRequestId=failure.requestId;
    const channel=state.channels[cleanHost(evidence.host)];
    if (channel?.counts?.generic_upstream_400>0) channel.counts.generic_upstream_400--;
    updateChannelFromEvidence(state,evidence);
  }
  admin.nativeRecent=[...recent.values()].sort((x,y)=>Date.parse(y.at)-Date.parse(x.at)).slice(0,limit);
  return assignments;
}

function adminRejection(record) {
  if (record.phase === 'account_auth') return 'auth_unavailable';
  return rejectionKind([errorStatus(record.status_code),errorStatus(record.upstream_status_code),errorStatus(record.code),errorStatus(record.upstream_error_code)],
    [record.type,record.code,record.upstream_error_code],record.is_business_limited === true);
}
function adminErrorDetail(value) {
  // Raw detail may contain request bodies or response output. Accept only a
  // bounded, uniquely keyed error wrapper, never a recursive text search.
  if (typeof value === 'string') {
    if (!value.trim() || !/^\s*[\[{]/.test(value)) return null;
    if (value.length>65536) return {ambiguous:true};
    try {
      const parsed=JSON.parse(value);
      if (!uniqueJsonMembers(value)) return {ambiguous:true};
      value=parsed;
    } catch { return {ambiguous:true}; }
  }
  if (!isObject(value)) return value == null ? null : {ambiguous:true};
  if (!(isObject(value.error) || isObject(value.response?.error))) {
    // A top-level status can veto learning. Never take a numeric limit from
    // a request echo, unrecognised response or unwrapped message.
    const denied = rejectionKind([value.status,value.status_code,value.http_status,value.upstream_status_code,value.code].map(errorStatus),
      [value.code,value.type,value.upstream_error_code],value.is_business_limited === true);
    return {ambiguous:true,denied};
  }
  const metadata = {};
  const decoded = parseCodexError(value,metadata);
  return decoded.message || metadata.hint || metadata.denied ? {...decoded,...metadata} : null;
}

function evidenceFromAdminRecord(record, nativeFailures) {
  if (!isObject(record)) return null;
  if (record.phase && !['upstream', 'account_auth'].includes(String(record.phase))) return null;
  const status = positiveInt(Number(record.status_code)) || null;
  const model = cleanModel(record.model || record.requested_model);
  const accountHost = parseAccountHost(record.account_name) || (record.needsDetail === true ? cleanHost(record.accountHost) : '');
  // The list endpoint returns error_message ("Upstream request failed") while
  // the upstream cause lives in upstream_error_message on the detail endpoint.
  const detail = adminErrorDetail(record.upstream_error_detail);
  const wrapper = /^\s*upstream request failed[.!]?\s*$/i.test(record.upstream_error_message || '');
  const message = (wrapper && detail?.message) || record.upstream_error_message || detail?.message || record.message || record.upstream_message || record.error_message || '';
  const metadata = {envelope:record};
  const decoded = parseCodexError(message, metadata);
  const denied = adminRejection(record) || detail?.denied || metadata.denied;
  const info = denied ? noLimitEvidence(denied) : classifyMessage(decoded.message,
    errorStatus(record.upstream_status_code) || detail?.status || metadata.status || status,
    detail?.hint === 'max_output_tokens' ? detail.hint : metadata.hint || detail?.hint || record.upstream_error_code || record.type || '');
  if (!denied && (info.hardTurnLimit || info.hardInputItemLimit || info.hardContextTokens || info.hardImageBytes || info.hardBodyBytes)) {
    const other = detail?.message && detail.message!==message && classifyMessage(detail.message,
      detail.status || errorStatus(record.upstream_status_code) || metadata.status || status,detail.hint);
    if (detail?.ambiguous || limitEvidenceConflict(record,info) || (other && ['hardTurnLimit','hardInputItemLimit','hardContextTokens','hardImageBytes','hardBodyBytes']
        .some(field=>other[field] && other[field]!==info[field]))) Object.assign(info,noLimitEvidence('upstream_error'));
  }
  const native = nativeCompactionEvidence(record, info, nativeFailures);
  if (native) {
    info.kind = native.kind;
    info.detail = detailForKind(info.kind);
  }
  const atMs = maybeTimestamp(record.created_at);
  const at = atMs != null ? new Date(atMs).toISOString() : new Date().toISOString();
  const id = adminId(record.id);
  const keyPart = id != null ? String(id) : crypto.createHash('sha256').update(
    [record.created_at, record.account_name, adminId(record.account_id), model, status, record.type, message].join('|')).digest('hex').slice(0, 20);
  const fields = {
    hardTurnLimit: info.hardTurnLimit || null,
    hardInputItemLimit: info.hardInputItemLimit || null,
    hardContextTokens: info.hardContextTokens || null,
    hardImageBytes: info.hardImageBytes || null,
    ...(info.kind==='request_body_limit' && info.hardBodyBytes ? {hardBodyBytes:info.hardBodyBytes,bodyLimitFloor:info.bodyLimitFloor===true} : {})
  };
  return {
    key: 'admin:' + keyPart,
    source: 'sub2api-ops',
    evidenceId: id,
    at,
    host: accountHost || null,
    accountId: adminId(record.account_id),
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

async function fetchAdminOps(settings, start, end, fetchImpl = fetch, cursor = {}) {
  const records = [];
  let total = null;
  const firstPage = positiveInt(cursor.page) || 1;
  const consumed = positiveInt(cursor.consumed) || 0;
  let nextPage = null;
  for (let page = firstPage; page < firstPage + ADMIN_MAX_PAGES; page++) {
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
    if (!Array.isArray(payload?.data?.items)) {
      throw Object.assign(new Error('Sub2API admin ops returned invalid items.'), {code:'invalid-items'});
    }
    const items = payload.data.items;
    if (payload.data.total != null && Number.isSafeInteger(Number(payload.data.total)) && Number(payload.data.total)>=0) total=Number(payload.data.total);
    records.push(...items);
    const more = total != null ? consumed + records.length < total : items.length >= ADMIN_PAGE_SIZE;
    nextPage = more ? (items.length ? page + 1 : page) : null;
    if (!more || !items.length) break;
  }
  return {records, total, nextPage};
}

function needsAdminDetail(record) {
  if (!isObject(record) || !adminId(record.id)) return false;
  if (record.phase && !['upstream','account_auth'].includes(record.phase)) return false;
  const detail = adminErrorDetail(record.upstream_error_detail);
  if (record.upstream_error_message || detail?.denied || (detail && !detail.ambiguous)) return false;
  if (record.needsDetail === true) return true;
  const status = Number(record.status_code);
  const message = String(record.message || record.error_message || record.upstream_error_message || '').trim();
  if (!message) return false;
  if (/^upstream request failed$/i.test(message)) return true;
  const info = classifyMessage(message, status, record.type || '');
  return [400, 413, 422, 502].includes(status)
    && ['generic_upstream_400', 'upstream_error_502', 'upstream_error'].includes(info.kind);
}

async function fetchAdminErrorDetail(settings, id, fetchImpl = fetch) {
  id = adminId(id);
  if (!id) return null;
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
  // A pending lookup needs an id and normalized attribution, never a name,
  // free-form diagnostic or any part of the provider's request/response body.
  const minimal = {id:adminId(record.id),needsDetail:true};
  const atMs = maybeTimestamp(record.created_at);
  if (atMs!=null) minimal.created_at = new Date(atMs).toISOString();
  if (['upstream','account_auth'].includes(record.phase)) minimal.phase = record.phase;
  if (['upstream_error','invalid_request_error','server_error'].includes(record.type)) minimal.type = record.type;
  const model = cleanModel(record.model);
  const requested = cleanModel(record.requested_model);
  if (requested) minimal.requested_model=requested;
  const host = parseAccountHost(record.account_name) || (record.needsDetail === true ? cleanHost(record.accountHost) : '');
  if (model) minimal.model=model;
  if (host) minimal.accountHost=host;
  if (adminId(record.account_id)) minimal.account_id=adminId(record.account_id);
  minimal.status_code=errorStatus(record.status_code);
  minimal.upstream_status_code=errorStatus(record.upstream_status_code);
  minimal.is_business_limited=record.is_business_limited === true;
  const veto = adminRejection(record);
  if (veto) minimal.code={auth_unavailable:'unauthorized',business_limit:'payment_required',rate_limit:'rate_limit_exceeded'}[veto];
  return minimal;
}

function sameAdminIdentity(record, detail) {
  if (!isObject(detail) || !isObject(record)) return false;
  for (const key of ['id','account_id']) {
    if (detail[key] != null && (!adminId(detail[key]) || (record[key] != null && adminId(record[key])!==adminId(detail[key])))) return false;
  }
  for (const key of ['phase','model','requested_model']) {
    if (String(record[key] ?? '').trim() && String(detail[key] ?? '').trim() && String(record[key]) !== String(detail[key])) return false;
  }
  const originalHost = parseAccountHost(record.account_name) || (record.needsDetail === true ? cleanHost(record.accountHost) : '');
  const detailHost = parseAccountHost(detail.account_name);
  if (originalHost && detailHost && originalHost !== detailHost) return false;
  return !detail.phase || ['upstream','account_auth'].includes(detail.phase);
}
function usableAdminDetail(detail) {
  if (!isObject(detail)) return false;
  if (adminRejection(detail)) return true;
  const cause = adminErrorDetail(detail.upstream_error_detail);
  // An echo of the list wrapper supplies no new cause. Keep it pending
  // until definitive upstream evidence or an explicit terminal denial arrives.
  if (cause?.denied) return true;
  const useful=value=>typeof value==='string' && value.trim() &&
    !/^(?:upstream request failed[.!]?|upstream_error|server_error|invalid_request_error|other)$/i.test(value.trim());
  if (cause && !cause.ambiguous && [cause.message,cause.hint].some(useful)) return true;
  return [detail.message,detail.error_message,detail.upstream_error_message,detail.upstream_message,detail.upstream_error_code]
    .some(useful);
}
function mergeAdminEvidence(record, detail) {
  const merged={...record,...detail};
  // A detail response may improve a generic wrapper. It cannot clear a
  // previous explicit terminal rejection or change the requested identity.
  merged.id=record.id;
  for (const key of ['phase','account_id','model','requested_model','account_name','created_at','status_code','upstream_status_code']) {
    if (!String(detail[key] ?? '').trim() && record[key] != null) merged[key]=record[key];
  }
  merged.is_business_limited=record.is_business_limited===true || detail.is_business_limited===true;
  const denied=adminRejection(record);
  if (denied) {
    merged.status_code=record.status_code;
    merged.upstream_status_code=record.upstream_status_code;
    merged.code={auth_unavailable:'unauthorized',business_limit:'payment_required',rate_limit:'rate_limit_exceeded'}[denied];
  }
  return merged;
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

function ownsObserverLock(file, owner) {
  try { return !!owner && fs.readFileSync(file,'utf8') === owner; } catch { return false; }
}
function acquireLock(file, nowMs = Date.now(), retry = true) {
  const owner = process.pid + '/' + crypto.randomBytes(12).toString('hex');
  try {
    const fd = fs.openSync(file, 'wx');
    try { fs.writeFileSync(fd, owner); } finally { fs.closeSync(fd); }
    return owner;
  } catch (error) {
    if (error.code !== 'EEXIST' || !retry) return false;
    try {
      const stat = fs.statSync(file);
      if (nowMs - stat.mtimeMs > LOCK_STALE_MS) {
        const old = fs.readFileSync(file,'utf8');
        const pid = Number(/^(\d+)(?:\/[a-f0-9]{24})?$/.exec(old)?.[1]);
        // A live scan can exceed the nominal age while awaiting ops detail.
        // Retain the legacy pid-only lock. EPERM never proves a dead owner.
        if (Number.isSafeInteger(pid) && pid>0) {
          try { process.kill(pid,0); return false; } catch (probe) { if (probe.code !== 'ESRCH') return false; }
        }
        // A crash between exclusive open and write may leave no valid pid.
        // Check both the file and its owner again before reclaiming it.
        const current = fs.statSync(file);
        if (current.ino!==stat.ino || current.mtimeMs!==stat.mtimeMs || current.birthtimeMs!==stat.birthtimeMs || fs.readFileSync(file,'utf8')!==old) return false;
        fs.unlinkSync(file);
        return acquireLock(file, nowMs, false);
      }
    } catch {}
    return false;
  }
}

function releaseLock(file, owner) {
  try { if (ownsObserverLock(file,owner)) fs.unlinkSync(file); } catch {}
}

async function scanObserver(options = {}) {
  const paths = resolvePaths(options);
  const now = options.now ? new Date(options.now) : new Date();
  const nowMs = now.getTime();
  const lookbackHours = clampLookback(options.lookbackHours);
  const sinceMs = nowMs - lookbackHours * 60 * 60 * 1000;
  fs.mkdirSync(paths.runtime, {recursive: true});
  const lockOwner = acquireLock(paths.lockFile, nowMs);
  if (!lockOwner) {
    return {ok: false, locked: true, state: readPublicObserverState(paths.runtime)};
  }
  try {
    const internal = readJson(paths.stateFile) || {};
    recoverObserverSnapshot(paths,internal);
    if (!isObject(internal.sessions)) internal.sessions = {};
    if (!isObject(internal.admin)) internal.admin = {};
    if (!Array.isArray(internal.admin.seenIds)) internal.admin.seenIds = [];
    if (!Array.isArray(internal.admin.backlog)) internal.admin.backlog = [];
    internal.admin.backlog = internal.admin.backlog.filter(row=>isObject(row) && adminId(row.id)
      && (!row.phase || ['upstream','account_auth'].includes(row.phase))).map(minimalAdminRecord);
    if (!Array.isArray(internal.seenCodex)) internal.seenCodex = [];
    if (!Number.isFinite(Number(internal.admin.lastEnd))) internal.admin.lastEnd = null;

    const previous = readJson(paths.publicFile);
    const state = previous && previous.version === VERSION
      ? normalizePublicState(previous) : seedPublicState(paths.learnedFile, now);
    state.lookbackHours = lookbackHours;

    // 1. Local Codex sessions: identify what the user actually saw as an error.
    const discovery = {readErrors:0};
    const sessionFiles = listRecentSessionFiles(paths.sessionsDir, sinceMs, Infinity, discovery);
    let linesScanned = 0, sessionBytes = 0, filesScanned = 0, filesDeferred = 0;
    let codexErrorsThisScan = 0, compactionsThisScan = 0;
    const newCodexErrors = [];
    const seenCodex = new Set(internal.seenCodex);
    // Give each file one bounded read before another block of a busy file.
    // Prefer previously deferred files so continuous traffic cannot starve them.
    const priorStart = maybeTimestamp(previous?.generatedAt);
    const legacyStart = priorStart == null ? null : priorStart-clampLookback(previous.lookbackHours)*3600000;
    const needEarlier = cursor=>cursor && sinceMs < (positiveInt(cursor.coveredFrom) || legacyStart || sinceMs);
    const changed = entry => {
      const cursor=internal.sessions[entry.file];
      return !cursor || cursor.seedStart>0 || needEarlier(cursor) || cursor.offset!==entry.size || cursor.mtimeMs!==entry.mtimeMs;
    };
    const queue = [...sessionFiles].sort((x,y)=>Number(changed(y))-Number(changed(x)) ||
      String(internal.sessions[x.file]?.updatedAt || '').localeCompare(String(internal.sessions[y.file]?.updatedAt || '')));
    const scanned = new Set(), unread = new Map();
    let oversizedLines = 0, readErrors = discovery.readErrors;
    for (const entry of queue) {
      if (sessionBytes >= MAX_SESSION_BYTES_PER_RUN || (!scanned.has(entry.file) && scanned.size>=MAX_FILES_PER_RUN)) {
        if (!scanned.has(entry.file) && changed(entry)) {
          filesDeferred++;
          const saved = internal.sessions[entry.file];
          unread.set(entry.file, needEarlier(saved) || saved?.seedStart>0 ? entry.size : saved && saved.offset <= entry.size ? entry.size - saved.offset : Math.min(entry.size,SESSION_TAIL_BYTES));
        }
        continue;
      }
      const file = entry.file;
      const saved = internal.sessions[file];
      // A wider window may reach records before the original tail seed. Replay
      // bounded blocks from the beginning, preserving the running scan budget.
      // A tail seed has no knowledge of the prefix, even when timestamps
      // overlap. Keep identity and the prior size so replacement/truncation
      // cancels the old suppression interval before reading a wider window.
      const rewind = (needEarlier(saved) || positiveInt(saved?.seedStart)) && !saved?.backfillUntil;
      const cursor = rewind ? {offset:0, size:saved.size, fileIdentity:saved.fileIdentity,
        coveredFrom:Math.min(sinceMs,positiveInt(saved.coveredFrom)||sinceMs),
        backfillUntil:saved.coveredFrom || legacyStart || sinceMs,backfillEnd:saved.offset,
        backfillStart:positiveInt(saved.seedStart)||0} : saved;
      let delta;
      try {
        const budget = MAX_SESSION_BYTES_PER_RUN - sessionBytes;
        const oldBytes = cursor?.backfillUntil ? cursor.backfillEnd-cursor.offset : 0;
        delta = readSessionDelta(file, cursor, sinceMs, nowMs, oldBytes>0 && entry.size>=cursor.size ? Math.min(oldBytes,budget) : budget);
      } catch { readErrors++; continue; }
      sessionBytes += delta.bytes;
      if (!scanned.has(file)) { filesScanned++; scanned.add(file); }
      if (delta.oversized) oversizedLines++;
      const session = (!delta.reset && cursor && cursor.session) || sessionIdFromFile(file);
      const model = (!delta.reset && cursor && cursor.model) || '';
      const sessionTokens=(!delta.reset && cursor?.sessionTokens) || {};
      const extracted = extractSessionErrors(delta.lines, {sinceMs, nowMs, model, session, sessionTokens});
      linesScanned += delta.lines.length;
      compactionsThisScan += extracted.compactions;
      for (const event of extracted.errors) {
        const legacyKey = `codex:${event.session}:${event.at}:${event.kind}:${event.errorType || ''}`;
        const rowKey=legacyKey + event[sessionEventIdentity];
        const key = event[sessionCompletionIdentity] || rowKey;
        const prior=event[sessionCompletionIdentity] && (newCodexErrors.find(row=>row.key===key || row.key===rowKey) ||
          state.codexErrors.find(row=>row.key===key || row.key===rowKey));
        if (prior) {
          // Tail/backfill or fork/original may arrive in either order. Retain
          // the best matched source without counting or teaching a second error.
          if (event.responseUsage && (!prior.responseUsage || (!prior.responseUsage.verifiedDelta && event.responseUsage.verifiedDelta))) {
            Object.assign(prior,event,{key});
          }
          if (!seenCodex.has(key)) {seenCodex.add(key);internal.seenCodex.push(key);}
          continue;
        }
        if (seenCodex.has(key) || seenCodex.has(rowKey) || (key!==legacyKey && seenCodex.has(legacyKey)) ||
            (!delta.reset && cursor?.backfillUntil && delta.nextOffset<=cursor.backfillEnd &&
             event[sessionRowOffset]>=(cursor.backfillStart||0) && event.atMs>=cursor.backfillUntil)) continue;
        seenCodex.add(key);
        internal.seenCodex.push(key);
        newCodexErrors.push({...event, key});
        codexErrorsThisScan++;
      }
      internal.sessions[file] = {offset: delta.nextOffset, size: delta.size, updatedAt: now.toISOString(),
        session, sessionTokens, model: extracted.model || model, mtimeMs:entry.mtimeMs, fileIdentity:delta.fileIdentity, discardUntilNewline:delta.discardUntilNewline,
        coveredFrom:delta.reset ? sinceMs : (positiveInt(cursor?.coveredFrom) || (cursor && legacyStart) || sinceMs),
        ...(delta.seedStart>0 ? {seedStart:delta.seedStart} : {}),
        ...(!delta.reset && cursor?.backfillUntil && delta.nextOffset<cursor.backfillEnd ?
          {backfillUntil:cursor.backfillUntil,backfillEnd:cursor.backfillEnd,backfillStart:cursor.backfillStart||0} : {})};
      const remaining = delta.size - delta.nextOffset + (delta.seedStart||0);
      unread.set(file, remaining);
      if (remaining > 0 && (delta.bytes === MAX_SESSION_FILE_READ_BYTES || (cursor?.backfillUntil && delta.nextOffset===cursor.backfillEnd))
          && delta.nextOffset > (delta.reset ? 0 : cursor?.offset || 0)) {
        queue.push(entry);
      }
    }
    pruneSeen(internal.seenCodex);
    // Keep the cursor map bounded; recent live files are always re-added on the next run.
    // The allowance of 300 applies only to inactive files. Evicting a live
    // cursor creates a permanent cycle when a window spans more than 300 files.
    const currentFiles = new Set(sessionFiles.map(entry=>entry.file));
    const cursorKeys = Object.keys(internal.sessions).filter(key=>!currentFiles.has(key));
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
      pendingFiles:[...unread.values()].filter(bytes=>bytes>0).length,
      pendingBytes:[...unread.values()].reduce((sum,bytes)=>sum+bytes,0), oversizedLines, readErrors,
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
      lastSuccessAt: state.sources.sub2apiOps?.lastSuccessAt || null, detailPending: internal.admin.backlog.length,
      windowEnd: state.sources.sub2apiOps?.windowEnd || null,
      pageTruncated: !!internal.admin.window, nextPage:positiveInt(internal.admin.window?.page)};
    if (settings.configured) {
      const coveredFrom = positiveInt(internal.admin.coveredFrom) || legacyStart;
      const startMs = positiveInt(internal.admin.lastEnd) && coveredFrom && sinceMs>=coveredFrom
        ? Math.max(sinceMs, Number(internal.admin.lastEnd) - 5 * 60 * 1000) : sinceMs;
      // Keep a fixed query interval across scans. Advancing end while paging
      // would shift new records to the front and skip older records forever.
      const savedWindow = internal.admin.window;
      const cursor = isObject(savedWindow) && positiveInt(savedWindow.page) && positiveInt(savedWindow.start)
        && positiveInt(savedWindow.end) && savedWindow.end >= savedWindow.start && savedWindow.end <= nowMs
        && savedWindow.pageSize === ADMIN_PAGE_SIZE
        ? savedWindow : {start:startMs,end:nowMs,page:1,consumed:0,pageSize:ADMIN_PAGE_SIZE};
      const start = new Date(cursor.start);
      const end = new Date(cursor.end);
      try {
        const result = options.adminFetcher
          ? await options.adminFetcher({settings, start, end, records: null, page:cursor.page, pageSize:ADMIN_PAGE_SIZE, consumed:cursor.consumed})
          : await fetchAdminOps(settings, start, end, options.fetchImpl,cursor);
        const records = Array.isArray(result) ? result : (result?.records || []);
        const seenAdmin = new Set(internal.admin.seenIds.map(String));
        const previousSeen = seenAdmin.size;
        const backlog = Array.isArray(internal.admin.backlog) ? internal.admin.backlog.filter(isObject) : [];
        let newErrors = 0;
        // Prefer the detail endpoint for generic 400/502 wrappers. The list API
        // intentionally returns only error_message ("Upstream request failed"),
        // while upstream_error_message carries the actionable limit/capability.
        const pendingById = new Map();
        const pendingWithoutId = [];
        const anonymousKeys = new Set();
        for (const record of [...backlog, ...records]) {
          if (!isObject(record) || (record.phase && !['upstream','account_auth'].includes(record.phase))) continue;
          const id = adminKey(record.id);
          if (id) {
            if (!seenAdmin.has(id)) {
              const previous = pendingById.get(id);
              if (!previous || sameAdminIdentity(previous,record)) pendingById.set(id,previous ? mergeAdminEvidence(previous,record) : record);
            }
          } else {
            const key=evidenceFromAdminRecord(record,[])?.key;
            if (key && !seenAdmin.has(key) && !anonymousKeys.has(key)) {
              anonymousKeys.add(key);pendingWithoutId.push(record);
            }
          }
        }
        const unseen = [...pendingById.values(), ...pendingWithoutId];
        const detailTargets = unseen.filter(needsAdminDetail).slice(0, ADMIN_DETAIL_MAX);
        const detailMap = new Map();
        if (detailTargets.length) {
          const results = await mapLimit(detailTargets, ADMIN_DETAIL_CONCURRENCY, async record => {
            const id = adminKey(record.id);
            try {
              const detail = options.detailFetcher
                ? await options.detailFetcher({id: Number(record.id), record, settings})
                : await fetchAdminErrorDetail(settings, Number(record.id), options.fetchImpl);
              return {id, detail: sameAdminIdentity(record,detail) && usableAdminDetail(detail) ? detail : null};
            } catch { return {id, detail: null}; }
          });
          for (const result of results) {
            if (result.detail) detailMap.set(result.id, result.detail);
          }
        }
        const nextBacklog = [];
        const resolvedRows=[];
        for (const record of unseen) {
          const id = isObject(record) ? adminKey(record.id) : null;
          let resolved = record;
          if (needsAdminDetail(record)) {
            const detail = id ? detailMap.get(id) : null;
            if (!detail) {
              nextBacklog.push(minimalAdminRecord(record));
              continue;
            }
            resolved = mergeAdminEvidence(record,detail);
          }
          const evidence = evidenceFromAdminRecord(resolved, []);
          resolvedRows.push({id,resolved,evidence});
        }
        const backlogLimit = ADMIN_PAGE_SIZE * ADMIN_MAX_PAGES;
        const consumed = (positiveInt(cursor.consumed) || 0) + records.length;
        const more = result?.total != null ? Number(result.total)>consumed : records.length>=backlogLimit;
        const nextPage = positiveInt(result?.nextPage) || (more ? cursor.page + Math.ceil(records.length / ADMIN_PAGE_SIZE) : null);
        const assignments=reconcileNativeEvidence(resolvedRows,nextBacklog,native.failures,internal.admin,
          !!nextPage || nextBacklog.length>backlogLimit,state,end.getTime(),backlogLimit);
        for (const {id,resolved,evidence:base} of resolvedRows) {
          const failure=assignments.get(resolved);
          const evidence=failure ? evidenceFromAdminRecord(resolved,[failure]) : base;
          const key = id || (evidence && evidence.key);
          if (key && seenAdmin.has(key)) continue;
          if (key) { seenAdmin.add(key); internal.admin.seenIds.push(key); }
          if (evidence && applyEvidence(state, evidence, {countAdmin: true})) newErrors++;
        }
        const backlogById = new Map();
        for (const record of nextBacklog) {
          const key = adminKey(record.id) || JSON.stringify(record);
          if (!backlogById.has(key)) backlogById.set(key, record);
        }
        adminSource.pageTruncated = !!nextPage;
        adminSource.nextPage = nextPage;
        adminSource.backlogDropped = Math.max(0,backlogById.size - backlogLimit);
        // Rotate requests with no detail behind those still waiting for their
        // first turn. One broken endpoint cannot starve the remaining records.
        const attempted = new Set(detailTargets.map(row=>Number(row.id)));
        // Prior pages cannot be fetched by repeating the current page. Admit
        // prior pending ids first and only rotate within the retained subset.
        // Map insertion order is backlog followed by newly discovered ids.
        internal.admin.backlog = [...backlogById.values()].slice(0,backlogLimit)
          .sort((x,y)=>Number(attempted.has(x.id))-Number(attempted.has(y.id)));
        // Keep several complete windows of compact ids for the five-minute
        // overlap. A low retention cap must not truncate the cumulative count.
        const priorRecords = Math.max(Number(state.counts.adminRecords)||0,previousSeen);
        state.counts.adminRecords = priorRecords + seenAdmin.size - previousSeen;
        pruneSeen(internal.admin.seenIds,Math.max(MAX_SEEN,backlogLimit*16));
        if (adminSource.backlogDropped) {
          internal.admin.window = cursor; // re-read the same uncommitted page
          adminSource.nextPage = cursor.page;
        } else if (nextPage) {
          internal.admin.window = {...cursor,page:nextPage,consumed};
        } else {
          delete internal.admin.window;
          internal.admin.coveredFrom = !coveredFrom || !internal.admin.lastEnd || cursor.start>internal.admin.lastEnd
            ? cursor.start : Math.min(coveredFrom,cursor.start);
          internal.admin.lastEnd = end.getTime();
        }
        internal.admin.detailTotal = (Number(internal.admin.detailTotal) || 0) + detailMap.size;
        state.counts.adminDetails = internal.admin.detailTotal;
        adminSource.reachable = true;
        adminSource.recordsFetched = records.length;
        adminSource.detailFetched = detailMap.size;
        adminSource.detailPending = internal.admin.backlog.length;
        adminSource.errorsThisScan = newErrors;
        adminSource.lastSuccessAt = now.toISOString();
        adminSource.windowEnd = end.toISOString();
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
      : adminSource.pageTruncated || adminSource.backlogDropped || adminSource.detailPending || readErrors || filesDeferred ? 'degraded'
      : !adminSource.reachable && adminSource.configured === true ? 'degraded'
        : adminSource.configured === false && state.counts.evidence === 0 ? 'degraded' : 'ready';

    if (!ownsObserverLock(paths.lockFile,lockOwner)) {
      return {ok:false,locked:true,state:readPublicObserverState(paths.runtime)};
    }
    writeObserverSnapshot(paths,internal,state);
    return {ok: true, state, locked: false};
  } finally {
    releaseLock(paths.lockFile,lockOwner);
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

function formatObserverStatus(state, nowMs = Date.now()) {
  if (!isObject(state)) return '尚未运行实时学习。请在 CPA 工具箱选择 29。';
  const lines = [];
  lines.push(`实时学习状态：${state.status || 'unknown'} · 更新 ${state.generatedAt || '-'}`);
  const asOf = Date.parse(state.generatedAt || state.updatedAt);
  const stale = !Number.isFinite(asOf) || nowMs-asOf>3*60*1000 || asOf-nowMs>60*1000;
  if (stale) lines.push('快照过期或时间异常。以下窗口截至上次扫描，不能证明当前仍在运行。可用菜单 29 刷新。');
  const codex = state.sources?.codexSessions || {};
  if (codex.pendingFiles || codex.filesDeferred || codex.oversizedLines || codex.readErrors) {
    lines.push('待续读 ' + (codex.pendingFiles||0) + ' 文件，' + (codex.pendingBytes||0) + ' 字节，延后 ' + (codex.filesDeferred||0)
      + ' 文件，跳过超长行 ' + (codex.oversizedLines||0) + '，读取失败 ' + (codex.readErrors||0) + '。');
  }
  const windowStart=asOf-clampLookback(state.lookbackHours)*3600000;
  for (const row of (state.codexErrors||[]).filter(row=>Date.parse(row.at)>=windowStart && Date.parse(row.at)<=asOf).slice(0,20)) {
    lines.push('本机 ' + new Date(row.at).toISOString() + ' · ' + labelForKind(row.kind) + ' · ' + (cleanModel(row.model)||'模型未知'));
    const usage=row.responseUsage;
    if (row.kind==='max_output_tokens' && usage && [usage.input,usage.output,usage.total].every(Number.isSafeInteger)) {
      lines.push('本次响应输入 '+usage.input+'，输出 '+usage.output+'，总计 '+usage.total+'（'+(usage.verifiedDelta?'与累计差一致':'单条记录')+'，未推定输出预算）。');
    }
  }
  const cc = state.sources?.ccSwitch || {};
  const admin = state.sources?.sub2apiOps || {};
  if (!admin.reachable && admin.detailPending) lines.push('运维数据未刷新，仍待补 '+admin.detailPending+' 条。');
  if (Number.isFinite(Date.parse(admin.windowEnd))) lines.push('运维窗口截至 '+new Date(admin.windowEnd).toISOString()+'。');
  if (admin.nextPage) lines.push('运维记录下次从第 '+admin.nextPage+' 页续读。');
  if (admin.pageTruncated || admin.backlogDropped) lines.push('运维来源不完整，分页截断 ' + (admin.pageTruncated?'是':'否') + '，积压超过容量 ' + (admin.backlogDropped||0) + ' 条。');
  const filterLog = state.sources?.filterLog || {};
  const retries = state.sources?.codexRetries;
  if (retries) lines.push(retries.available
    ? '客户端重试（近 ' + state.lookbackHours + ' 小时留存' + (retries.truncated ? '，已截断' : '') + '）'
      + retries.events + ' 条，识别 ' + retries.turns + ' 轮，生成 ' + retries.sampling + '，本地压缩 ' + retries.localCompaction
      + '，连接发送失败 ' + (retries.connectionFailed || 0) + '，最长退避 ' + (retries.maxConnectionDelayMs || 0) + ' ms'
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
    if (channel.bodyLimitBytes) caps.push((channel.bodyLimitFloor ? '整包上限下界 ' : '整包上限 ') + channel.bodyLimitBytes + 'B（仅观察）');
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
