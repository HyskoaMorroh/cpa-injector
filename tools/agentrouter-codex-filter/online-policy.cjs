'use strict';

// A running process keeps a coherent policy. The synchronizer writes the new
// manifest by rename. No network work or unverified reference code on requests.
const fs = require('node:fs');
const path = require('node:path');
const {verifiedSnapshot} = require('./compression.cjs');

function readBuild(runtime = path.join(__dirname, '.runtime')) {
  const active = loadManifest(runtime, 'upstream-sync.json');
  const ready = manifest => manifest.modulesReady===true && manifest.delays && manifest.retryPolicy && manifest.replay &&
    manifest.rapidRefill && Number.isSafeInteger(manifest.streamWaitBudgetMs);
  if (ready(active)) return {...active,retrySource:'active'};
  const backup = loadManifest(runtime, 'upstream-sync.previous.json');
  if (ready(backup)) return {...backup,retrySource:'previous'};
  // Legacy manifests remain inspectable. No listener starts using guessed limits.
  if (active.delays && active.retryPolicy) return {...active,retrySource:'active'};
  if (backup.delays && backup.retryPolicy) return {...backup,retrySource:'previous'};
  // An existing v40/v41 manifest has delays but no timer fields. Its tables
  // remain usable during migration, without mixing data from two commits.
  if (active.delays) return {...active,retrySource:'active'};
  return backup.delays ? {...backup,retrySource:'previous'} : {...active,retrySource:'missing'};
}
function loadManifest(runtime, filename) {
  let state;
  try { state = JSON.parse(fs.readFileSync(path.join(runtime, filename), 'utf8')); }
  catch { return {}; }
  if (state?.version !== 2 || !Array.isArray(state.references) || !Array.isArray(state.results)) return {};
  const verified = row => row?.ok === true && /^[a-f0-9]{40}$/i.test(row.commit);
  const refs = state.references.filter(verified);
  const result = {verifiedSources: refs.length + state.results.filter(verified).length, verifiedAt: state.lastSuccessfulAt};
  // Bind the selected policy to its verified module revisions, even if a
  // later online sync replaces the active manifest between two reads.
  const manifest = Object.freeze({version:state.version,
    injectorCommit:state.injectorCommit || state.buildCommit || state.injector || state.commit,
    updatedAt:state.updatedAt,lastSuccessfulAt:state.lastSuccessfulAt,
    references:Object.freeze(state.references.map(row=>Object.freeze({name:row?.name,ok:row?.ok,commit:row?.commit}))),
    results:Object.freeze(state.results.map(row=>Object.freeze({
    name:row?.name, ok:row?.ok, commit:row?.commit, checkedModules:row?.checkedModules, snapshotSha256:row?.snapshotSha256
  })))});
  const selection=result.snapshotSelection=Object.freeze({file:filename,manifest});
  // A subset (including an empty array) cannot make a complete build. Use
  // the same declaration as the synchronizer, not a parallel list of versions.
  result.modulesReady = false;
  try {
    const declaration = require('./upstream-sources.json');
    const complete = (rows,required) => Array.isArray(required) && required.length>0 &&
      new Set(required.map(r=>r.name)).size===required.length && rows.length===required.length &&
      required.every(spec=>rows.filter(row=>row.name===spec.name && verified(row)).length===1);
    result.modulesReady = complete(manifest.results,declaration.sources) &&
      complete(manifest.references,declaration.references) &&
      manifest.results.every(row=>verifiedSnapshot(runtime,row.name,selection));
  } catch { /* A missing declaration must not disable status or stop. */ }
  const ingressSources = state.references.filter(row => row?.name === 'sub2api');
  const ingress = ingressSources.length===1 && verified(ingressSources[0]) && ingressSources[0].ingressCapacity;
  const bodySource=ingressSources.length===1 && verified(ingressSources[0]) && ingressSources[0];
  const bodyLimit=bodySource?.bodyLimit;
  if (bodyLimit && Array.isArray(bodySource.files) && bodySource.files.filter(file=>
      file?.path==='backend/internal/pkg/httputil/body_read_error.go' && /^[a-f0-9]{64}$/.test(file.sha256)).length===1 &&
      typeof bodyLimit.prefix==='string' && /^Request body (?:is )?too large[,;:.]? (?:limit|maximum)(?: is|:| of)? $/.test(bodyLimit.prefix) &&
      typeof bodyLimit.unit==='string' && /^[KMGT]i?B$/.test(bodyLimit.unit) &&
      Number.isSafeInteger(bodyLimit.factor) && bodyLimit.factor>1 && bodyLimit.factor<=2**40) {
    result.bodyLimit=Object.freeze({prefix:bodyLimit.prefix,unit:bodyLimit.unit,factor:bodyLimit.factor});
  }
  const pageSize = ingressSources.length===1 && verified(ingressSources[0]) && ingressSources[0].opsPageSize;
  if (Number.isSafeInteger(pageSize) && pageSize>0 && pageSize<=10000) result.opsPageSize=pageSize;
  const rejections = ingressSources.length===1 && verified(ingressSources[0]) && ingressSources[0].opsRejections;
  if (rejections && ['auth','business'].every(key=>Array.isArray(rejections[key]) && rejections[key].length>0 &&
      rejections[key].length<=256 && rejections[key].every(code=>typeof code==='string' && /^[a-z0-9_]{1,80}$/.test(code))) &&
      new Set([...rejections.auth,...rejections.business]).size===rejections.auth.length+rejections.business.length) {
    result.opsRejections = Object.freeze({auth:Object.freeze([...rejections.auth]),business:Object.freeze([...rejections.business])});
  }
  if (ingress && Number.isSafeInteger(ingress.retryAfterSeconds) && ingress.retryAfterSeconds > 0
      && ingress.retryAfterSeconds <= 86400 && Array.isArray(ingress.messages) && ingress.messages.length === 2
      && ingress.messages.every(s=>typeof s==='string' && /^request body [\w ,.;:-]{1,180}$/i.test(s)
        && /capacity|memory/i.test(s) && !/quota|billing|credit|subscription|auth|rate.limit/i.test(s))) {
    result.ingressCapacity = Object.freeze({retryAfterSeconds:ingress.retryAfterSeconds,
      messages:Object.freeze(ingress.messages.map(s=>s.toLowerCase()))});
  }
  const streamCodes = refs.find(row => row.name === 'sub2api')?.streamCodes;
  const streamKeys = ['StreamReadError','StreamTruncated','HTTP2StreamError'];
  if (streamCodes && streamKeys.every(key => typeof streamCodes[key]==='string' &&
      /^upstream_(?:http2_)?stream_[a-z0-9_]{1,64}$/.test(streamCodes[key])) &&
      new Set(streamKeys.map(key=>streamCodes[key])).size === streamKeys.length) {
    result.streamCodes = Object.freeze(Object.fromEntries(streamKeys.map(key=>[key,streamCodes[key]])));
  }
  const routeHeaders = refs.find(row => row.name === 'sub2api')?.routeHeaders;
  if (typeof routeHeaders?.defaultAllowed === 'boolean') result.routeHeaderDefault = routeHeaders.defaultAllowed;
  if (typeof routeHeaders?.imageRetryDefaultAllowed === 'boolean') result.imageRetryHeaderDefault = routeHeaders.imageRetryDefaultAllowed;
  const pool = refs.find(row => row.name === 'cli-proxy-api')?.poolCooldown;
  if (Array.isArray(pool?.types) && pool.types.length <= 32 && pool.types.every(t=>/^[a-z0-9_]{1,80}$/.test(t)))
    result.poolLimitTypes = pool.types;
  const candidates = state.references.filter(row=>row?.name==='agentrouter');
  const retry = candidates.length===1 && verified(candidates[0]) ? candidates[0] : null;
  const policy = require('./retry-contract.cjs').validateRetryPolicy(retry?.retryPolicy);
  const delays = (policy || (retry && !Object.hasOwn(retry,'retryPolicy'))) ? retry?.retryDelays : null;
  if (['RESOURCE', 'RATE', 'TRANSPORT', 'AVAILABILITY'].every(key => Array.isArray(delays?.[key]) &&
      delays[key].length && delays[key].length <= 64 && delays[key].every((v, i, a) =>
        Number.isSafeInteger(v) && v >= 1 && v <= 300000 && (!i || v >= a[i-1])))) {
    result.delays = delays;
    result.retryCommit = retry.commit;
    if (policy) result.retryPolicy = policy;
  }
  try { result.pirten = require('./pirten-adapter.cjs').loadPirten(runtime,selection); }
  catch { result.pirten = null; }
  const replay = refs.find(row=>row.name==='headroom')?.replay;
  if (replay?.checkSent === true && /^[a-z0-9-]{1,80}$/.test(replay.veto) && Array.isArray(replay.overloads)
      && replay.overloads.length && replay.overloads.every(v=>Number.isSafeInteger(v) && (v===429 || (v>=500 && v<600))))
    result.replay = replay;
  const cc = refs.find(row=>row.name==='cc-haha');
  if (Number.isSafeInteger(cc?.streamWaitBudgetMs) && cc.streamWaitBudgetMs>=0 && cc.streamWaitBudgetMs<=0x7fffffff)
    result.streamWaitBudgetMs = cc.streamWaitBudgetMs;
  const config = cc?.rapidRefill;
  if (config && [config.window, config.consecutive, config.minTurns, config.failureLimit].every(n => Number.isSafeInteger(n) && n > 0 && n <= 1000)
      && config.share > 0 && config.share <= 1) result.rapidRefill = config;
  const source = state.results.find(row => row?.name === 'magpie-save-xingchi-100');
  if (verified(source) && source.checkedModules > 0) {
    try {
      const root = verifiedSnapshot(runtime,source.name,selection)?.root;
      if (!root) { result.modulesReady=false;return result; }
      const policy = require(path.join(root, 'src', 'policy.js'));
      if (typeof policy.compacting === 'function' && typeof policy.historyReplies === 'function') result.policy = policy;
    } catch { /* The local compatibility guard stays available while a build is repaired. */ }
  }
  result.modulesReady = Boolean(result.modulesReady && result.pirten?.privacy && result.policy);
  if (result.modulesReady) {
    try {
      const compression = verifiedSnapshot(runtime,'magpie-compress-core',selection);
      const entry = require(path.join(compression.root,'compress-core.middleware.js'));
      result.modulesReady = typeof entry.onRequest === 'function';
    } catch { result.modulesReady = false; }
  }
  return result;
}

// Mirrors the validated rapid-refill rules. Only a completed native compact
// advances this counter. Never initiate a new request or alter an output budget.
class CompactMonitor {
  constructor(config, maxEntries = 512) {
    this.config = config;
    this.maxEntries = maxEntries;
    this.entries = new Map();
  }
  save(key, entry) {
    this.entries.delete(key);
    this.entries.set(key,entry);
    if (this.entries.size > this.maxEntries) this.entries.delete(this.entries.keys().next().value);
  }
  pauseReason(key, blocking = false) {
    const entry = this.entries.get(key);
    if (!this.config || !key || !entry) return null;
    if (entry.failures >= this.config.failureLimit) return 'compact-failure-limit';
    if (entry.consecutive >= this.config.consecutive) return 'rapid-refill';
    if (!blocking && entry.compacted && entry.turns < this.config.minTurns) return 'compact-min-turns';
    return null;
  }
  paused(key) { return Boolean(this.pauseReason(key)); }
  failed(key) {
    if (!this.config || !key) return false;
    const entry = this.entries.get(key) || {turns:0,consecutive:0,compacted:false};
    this.save(key,{...entry,failures:(entry.failures || 0)+1});
    return this.pauseReason(key)==='compact-failure-limit';
  }
  note(key, compact, inputTokens, threshold) {
    if (!this.config || !key) return null;
    const entry = this.entries.get(key);
    if (!compact) {
      if (entry?.compacted) {
        if (entry.after == null && Number.isSafeInteger(inputTokens) && inputTokens >= 0) {
          entry.after = inputTokens;
          // Only the first real post-compact input can confirm ineffectiveness.
          entry.failures = threshold>0 && entry.after >= threshold ? (entry.priorFailures || 0)+1 : 0;
        }
        if (++entry.turns >= Math.max(this.config.window, this.config.minTurns || 0)) {
          if (!entry.failures) this.entries.delete(key);
          else { entry.compacted=false;entry.consecutive=0; }
        }
      }
      return null;
    }
    // Missing usage is not proof of success. Repeated immediate native
    // compactions still participate in the online rapid-refill circuit breaker.
    const rapid = entry?.compacted && entry.turns < this.config.window &&
      (entry.after == null || (threshold > 0 && entry.after >= threshold * this.config.share));
    const consecutive = rapid ? entry.consecutive + 1 : 0;
    this.save(key, {compacted:true,turns:0,consecutive,priorFailures:entry?.failures || 0,failures:0});
    return consecutive >= this.config.consecutive ? {consecutive, turns: entry.turns, after: entry.after ?? null} : null;
  }
}
module.exports = {readBuild, build: readBuild(), CompactMonitor};
