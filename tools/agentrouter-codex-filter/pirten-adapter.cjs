'use strict';
// Only the text middleware is invoked. The CLI/terminal hooks can open a
// different thread, type commands or clean files. Never invoke them here.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const NAME = 'magpie-pirten-turn-guard';
const HANDOFF_ADVICE_SOURCE = String.raw`(?:请|建议|可(?:以)?)\s*(?:直接)?(?:(?:整理|生成|保存|完成|使用)?交接(?:摘要|文档|模板)?(?:后|并)?[，,、]?\s*)?(?:新开|新建|在新|到新|开启新)(?:一个)?(?:会话|对话)(?:中|里)?(?:继续|接续|续接)`;
const CALL_LIMIT_MESSAGE = new RegExp(
  String.raw`(?:累计调用(?:次数)?\s*(?:已达到?|达到)?\s*(\d+)\s*次(?:调用)?|(?:本|当前|单)会话\s*(?:助手轮数)?\s*(?:已达到?|达到)?\s*(\d+)\s*轮|当前会话已达到?\s*(\d+)\s*次(?:调用)?)\s*上限\s*[，,。.]?\s*(?:跨日不清零[，,]\s*重发也可能计次[。.]\s*)?` +
  HANDOFF_ADVICE_SOURCE
);
const NEAR_CONTEXT_MESSAGE = new RegExp(
  String.raw`(?:当前会话)?(?:输入)?上下文\s*(?:已接近|已达到或接近|已达到?|达到)\s*(\d+)\s*([KM])\s*上限\s*[，,。.]?\s*` +
  HANDOFF_ADVICE_SOURCE,
  'i'
);
function contextThresholds(text, name) {
  if (!text || !text.includes('上下文') || !text.includes('上限') || !/(?:已接近|已达到?|达到)/.test(text)) {
    throw new Error('incompatible Pirten message');
  }
  // Read threshold atoms only, including grouped alternatives such as
  // (?:(?:250|400)\s*K|1\s*M). Never compile or run the downloaded regex.
  // Only a sequence of positive decimal alternatives may precede a unit.
  // Flatten a single noncapturing numeric group, retaining the declared K/M.
  const grouped = String(text).replace(/\(\?:([1-9]\d{0,5}(?:\|[1-9]\d{0,5}){1,15})\)\\s\*([KM])/g,
    (_, values, unit) => values.split('|').map(value=>value+'\\s*'+unit).join('|'));
  if (grouped.endsWith('上限') && !/^(?:\(\?:输入\)\?)?上下文\(\?:已接近\|(?:已达到或接近\|)?已达到\?\|达到\)\\s\*\(\?:[1-9]\d{0,5}\\s\*[KM](?:\|[1-9]\d{0,5}\\s\*[KM]){0,15}\)\\s\*上限$/.test(grouped)) {
    throw new Error('incompatible Pirten context boundary');
  }
  const atom = /\(?([0-9]+(?:\|[0-9]+)*)\)?\\s\*([KM])/g;
  const literals = [];
  for (const match of grouped.matchAll(atom)) {
    for (const amount of match[1].split('|')) {
      literals.push([amount, match[2]]);
    }
  }
  if (!literals.length || literals.length > 16 ||
      /\d/.test(grouped.replace(atom, ''))) {
    throw new Error('incompatible Pirten context boundary');
  }
  const thresholds = [];
  for (const [amountText, rawUnit] of literals) {
    const amount = Number(amountText);
    const unit = rawUnit.toUpperCase();
    const nearK = unit === 'M' ? amount * 1024 : amount;
    if (!Number.isSafeInteger(amount) || amount < 1 || amount > 1000000 ||
        !Number.isSafeInteger(nearK) || nearK > 1000000) {
      throw new Error('incompatible Pirten boundary');
    }
    const label = amount + unit;
    if (thresholds.some(entry => entry.label === label)) throw new Error('ambiguous Pirten context boundary');
    thresholds.push({label, nearK});
  }
  if (!thresholds.length) throw new Error('missing Pirten signal ' + name);
  return thresholds;
}
function extractSignals(source, version = '') {
  // Strip comments without importing the source. Only complete top-level
  // declarations survive. Neither an inert template nor a partial expression
  // can stand in for a live policy when the reference changes.
  const raw = source;
  try { source = require('node:module').stripTypeScriptTypes(source,{mode:'transform'}); }
  catch { throw new Error('incompatible Pirten source syntax'); }
  const declarations = ['sessionLimit','contextLimit','contextLimitError','callLimitError','handoffAdvice'];
  for (const name of declarations) {
    const names = [...source.matchAll(new RegExp('^const '+name+' = ', 'gm'))];
    if (names.length > 1) throw new Error('ambiguous Pirten signal ' + name);
    if (!names.length) continue;
    const start = names[0].index;
    // A syntax error at the declaration distinguishes code from template text.
    let rejected = false;
    try { require('node:module').stripTypeScriptTypes(source.slice(0,start)+'const = ;'+source.slice(start),{mode:'transform'}); }
    catch { rejected = true; }
    if (!rejected) throw new Error('inert Pirten signal ' + name);
  }
  const pattern = name => {
    const matches = [...source.matchAll(new RegExp('^const '+name+' = /(.+)/i?;[ \\t]*\\r?$','gm'))];
    if (matches.length > 1) throw new Error('ambiguous Pirten signal ' + name);
    return matches.length === 1 ? matches[0][1] : null;
  };
  const numeric = text => {
    const values = new Set((String(text).match(/\d+/g) || []));
    const value = Number([...values][0]);
    if (values.size !== 1 || !Number.isSafeInteger(value) || value < 1) throw new Error('incompatible Pirten boundary');
    return value;
  };
  // Read numerical literals only. Do not execute downloaded regular expressions.
  const session = pattern('sessionLimit');
  const calls = pattern('callLimitError'), context = pattern('contextLimitError');
  const contextBase = pattern('contextLimit');
  const handoffAdvice = pattern('handoffAdvice');
  // Pirten 1.17 builds both contextLimitError and callLimitError from the
  // literal base regexes and a separate handoffAdvice regex. Accept that only
  // when the dynamic assignment references both literal sources; never run
  // the downloaded expressions here.
  const baseThresholds = contextBase ? contextThresholds(contextBase, 'contextLimitError') : null;
  const dynamicContext = !context && !!baseThresholds && handoffAdvice &&
    [...source.matchAll(/^const contextLimitError\s*=\s*new RegExp\(contextLimit\.source\s*\+\s*\/\[，,。\.\]\\s\*\/\.source\s*\+\s*handoffAdvice\.source,\s*['"]i['"]\);[ \t]*$/gm)].length === 1 &&
    /^const callLimitError = new RegExp\(sessionLimit\.source \+ (?:\/[^\/\r\n]+\/\.source \+ )?handoffAdvice\.source\);$/m.test(source);
  if (dynamicContext && (!handoffAdvice.includes('新开') || !handoffAdvice.includes('会话') || !handoffAdvice.includes('继续'))) {
    throw new Error('incompatible Pirten handoff advice');
  }
  if (session) {
    // Pirten 1.14+ builds callLimitError from sessionLimit.source instead of a
    // literal regex. Extract only bounded numeric alternations from that
    // source; never execute the downloaded expression.
    const units = {次:new Set(),轮:new Set()};
    // 1.18.1 made the call-limit group capturing ((95|100|140)) while the
    // turn-limit group stays non-capturing. Read either shape; both are
    // bounded numeric alternations immediately before the declared unit.
    const byUnit = /(?:\(\?:|\()([1-9]\d{0,5}(?:\|[1-9]\d{0,5}){1,31})\)(?:\\s\*)?([次轮])/g;
    if (/\d/.test(session.replace(byUnit,''))) throw new Error('incompatible Pirten session limit');
    for (const group of session.matchAll(byUnit)) {
      const values=group[1].split('|');
      if (new Set(values).size!==values.length) throw new Error('ambiguous Pirten session limit');
      for (const value of values) units[group[2]].add(Number(value));
    }
    if (!units.次.size || !units.轮.size) throw new Error('missing Pirten session unit');
    const limits = new Set([...units.次, ...units.轮]);
    if (limits.size < 2 || !session.includes('累计调用') || !session.includes('助手轮数') ||
        !session.includes('上限') || !session.includes('轮') || !session.includes('次')) {
      throw new Error('incompatible Pirten session limit');
    }
    if (!context && !dynamicContext) throw new Error('missing Pirten signal contextLimitError');
    const near = context ? contextThresholds(context, 'contextLimitError') : baseThresholds;
    const parsed = [...limits].sort((left, right) => left - right);
    const signal = {calls: Math.max(...parsed), limits: parsed, nearK: Math.min(...near.map(entry => entry.nearK)),
      fallback: false, syntax: 'session-limit-v2'};
    if (session.includes('次(?:调用)?')) {
      signal.callLimits=[...units.次].sort((left,right)=>left-right);
      signal.turnLimits=[...units.轮].sort((left,right)=>left-right);
      signal.calls=Math.max(...signal.callLimits);
    }
    if (near.length > 1) {
      signal.nearKs = near.map(entry => entry.nearK);
      signal.nearThresholds = near;
    }
    return signal;
  }
  if (!calls || !context) {
    // Pirten 1.10.0 removed these constants because it now hands off on any
    // upstream HTTP 400. Keep recognizing only the documented exact 100-call
    // and 250K warning messages; a changed boundary fails closed (not learned).
    const match = /^(\d+)\.(\d+)\./.exec(String(version || ''));
    const compatibleVersion = match && (Number(match[1]) > 1 || (Number(match[1]) === 1 && Number(match[2]) >= 10));
    if (calls || context || !compatibleVersion || /\b(?:callLimitError|contextLimitError|sessionLimit|contextLimit)\b/.test(raw)) {
      throw new Error('missing Pirten signal ' + (!calls ? 'callLimitError' : 'contextLimitError'));
    }
    return {calls: 100, nearK: 250, fallback: true};
  }
  if (!calls.includes('本会话累计调用已达') || !calls.includes('当前会话已达') ||
      !context.includes('上下文') || !context.includes('上限')) throw new Error('incompatible Pirten message');
  const near = contextThresholds(context, 'contextLimitError');
  const signal = {calls:numeric(calls), nearK: Math.min(...near.map(entry => entry.nearK))};
  if (near.length > 1) {
    signal.nearKs = near.map(entry => entry.nearK);
    signal.nearThresholds = near;
  }
  return signal;
}
function recognizeSignal(message, signals) {
  if (!signals || typeof message !== 'string') return null;
  if (/取消|权限不足|认证失败|账号停用|安全策略|违规|敏感|风控|content[_ -]?filter|policy[_ -]?violation|invalid[_ -]?api[_ -]?key|unauthorized|forbidden|cancelled|canceled/i.test(message)) return null;
  const call = CALL_LIMIT_MESSAGE.exec(message);
  const allowed = Array.isArray(signals.limits) && signals.limits.length
    ? signals.limits : (Number.isSafeInteger(signals.calls) ? [signals.calls] : []);
  const value = call ? Number(call[1] || call[2] || call[3]) : null;
  const unitLimits = call?.[2] ? signals.turnLimits : signals.callLimits;
  if (call && allowed.includes(value) && (!unitLimits || unitLimits.includes(value))) return {code:'session_turn_limit_exceeded',kind:'contextLimit',hardTurnLimit:value};
  const allowedNear = Array.isArray(signals.nearKs) && signals.nearKs.length
    ? signals.nearKs : (Number.isSafeInteger(signals.nearK) ? [signals.nearK] : []);
  const near = NEAR_CONTEXT_MESSAGE.exec(message);
  const nearK = near ? Number(near[1]) * (near[2].toUpperCase() === 'M' ? 1024 : 1) : null;
  // "Near" and K are not an exact token capacity. Keep the observation soft.
  if (near && allowedNear.includes(nearK) && (!Array.isArray(signals.nearThresholds) ||
    signals.nearThresholds.some(entry => entry.label === Number(near[1]) + near[2].toUpperCase()))) {
    return {code:'context_length_exceeded',kind:'contextLimit',hardContextTokens:null,nearK};
  }
  return null;
}
// Keep the UUIDv7 time component only. The downloaded middleware determines
// its own release boundaries. Never pass a real thread or cache key to it.
function privacyTime(value) {
  const match=typeof value==='string' && /^([a-f0-9]{8}-[a-f0-9]{4})-7[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.exec(value.trim());
  return match ? match[1] : undefined;
}
function compilePrivacy(root) {
  const source = fs.readFileSync(path.join(root,'privacy.middleware.mjs'),'utf8');
  const exported = [...source.matchAll(/^export function ([A-Za-z_$][\w$]*)\s*\(/gm)].map(match => match[1]);
  if (exported.filter(name => name === 'onProvider').length !== 1 || /(^|\n)\s*import\b/.test(source)) throw new Error('unexpected Pirten module');
  const plain = source.replace(/^export function /gm, 'function ');
  if (/(^|\n)\s*(?:import|export)\b/.test(plain)) throw new Error('unexpected Pirten module');
  // A new context per request receives only a string with projected text.
  // No host objects, native helpers, filesystem, network or session identifiers.
  // Keep the existing opt-in history protection when upstream defaults change.
  const program = new vm.Script('"use strict";\n' + plain +
    '\n;{const {input,parent,time}=JSON.parse(projected);const anonymous=value=>value?value+"-7000-8000-000000000000":undefined;' +
    'const data={input,prompt_cache_key:anonymous(parent)};onProvider(data,{protocol:"responses",agent:"codex",session:anonymous(time),provider:{id:"selected"},options:{providers:["selected"],protectTools:true,rewriteToolCalls:true,rewriteReplies:true,protectSubagents:true}});JSON.stringify(data.input)}',
    {filename:'privacy.middleware.mjs'});
  return (input, {parent,time} = {}) => JSON.parse(program.runInNewContext({projected:JSON.stringify({input,parent,time})},
    {timeout:1000,contextCodeGeneration:{strings:false,wasm:false},microtaskMode:'afterEvaluate'}));
}
function validatePirten(root) {
  const meta = JSON.parse(fs.readFileSync(path.join(root,'package.json'),'utf8'));
  if (meta.name !== NAME || meta.type !== 'module' || meta.magpie?.middleware !== './privacy.middleware.mjs') throw new Error('incompatible Pirten package');
  const handoff = fs.readFileSync(path.join(root,'handoff.mjs'),'utf8');
  const signals = extractSignals(handoff, meta.version);
  const limits = Array.isArray(signals.limits) && signals.limits.length ? signals.limits : [signals.calls];
  for (const limit of limits) {
    if (Boolean(recognizeSignal('本会话累计调用已达 '+limit+' 次上限，请新开会话继续',signals)) !== (signals.callLimits || limits).includes(limit) ||
        Boolean(recognizeSignal('当前会话已达 '+limit+' 轮上限，请新开会话继续',signals)) !== (signals.turnLimits || limits).includes(limit)) throw new Error('Pirten signal mismatch');
    if (signals.syntax === 'session-limit-v2' && (signals.callLimits || limits).includes(limit) &&
        !recognizeSignal('本会话累计调用已达 '+limit+' 次上限，跨日不清零，重发也可能计次。请新开会话继续',signals)) {
      throw new Error('Pirten signal mismatch');
    }
  }
  const nearThresholds = Array.isArray(signals.nearThresholds) && signals.nearThresholds.length
    ? signals.nearThresholds : [{label: signals.nearK + 'K', nearK: signals.nearK}];
  for (const threshold of nearThresholds) {
    for (const message of [
      '当前会话上下文已接近 ' + threshold.label + ' 上限，请直接新开一个会话继续',
      '当前会话输入上下文已达到 ' + threshold.label + ' 上限，建议在新会话中继续。',
    ]) {
      if (recognizeSignal(message, signals)?.nearK !== threshold.nearK) throw new Error('Pirten signal mismatch');
    }
  }
  const marker = 'fixture-only-value';
  const output = compilePrivacy(root)([{type:'function_call_output',output:'Authorization: Bearer '+marker},
    {type:'message',role:'assistant',content:'ordinary'}, {type:'message',role:'user',content:marker}]);
  if (typeof output?.[0]?.output !== 'string' || output[0].output.includes(marker) || output[1]?.content!=='ordinary' || output[2]?.content!==marker)
    throw new Error('Pirten privacy conformance failed');
  return signals;
}
function loadPirten(runtime, selection = null) {
  const snapshot = require('./compression.cjs').verifiedSnapshot(runtime,NAME,selection);
  if (!snapshot) return null;
  const signals = validatePirten(snapshot.root);
  return {signals,privacy:compilePrivacy(snapshot.root),commit:snapshot.commit,source:snapshot.source};
}
function protectHistory(body, provider, options, adapter, session) {
  // An explicit logical next-hop host is required. A model or an untrusted
  // response header cannot opt the user in to redaction of tool history.
  if (!provider || !Array.isArray(options?.providers) || !options.providers.includes(provider) ||
      !Array.isArray(body?.input)) return null;
  // Project only enabled categories. Explicit exclusions also apply to older
  // threads for which the middleware derives category defaults from tools.
  const tools=options.protectTools!==false;
  const enabled=key=>options[key]===true || (tools && options[key]!==false);
  const calls=enabled('rewriteToolCalls'), replies=enabled('rewriteReplies'), delegated=enabled('protectSubagents');
  if (!tools && !calls && !replies && !delegated) return null;
  if (!adapter?.privacy) throw new Error('privacy_module_unavailable');
  const fields = [], projected = [];
  const collect = (item, holder, field, kind) => {
    const text=holder?.[field]; if (typeof text!=='string' || !text) return;
    const key = kind==='results'?'output':kind==='calls'?field:'content';
    projected.push({type:item.type,role:item.role,[key]:text});fields.push({holder,field,kind,key,text});
  };
  // Only unwrap completed, historical host notices. Never hand a user message,
  // a session ID or the notification envelope to the upstream privacy adapter.
  const lastUser = delegated ? body.input.findLastIndex(item=>item?.role==='user') : -1;
  const notices = [];
  const collectNotice = (holder,field) => {
    const text = holder?.[field];
    if (typeof text!=='string' || !text.trimStart().startsWith('<subagent_notification>')) return;
    const match = /^\s*<subagent_notification>\s*(\{[\s\S]*\})\s*<\/subagent_notification>\s*$/.exec(text);
    if (!match) return;
    let value;
    try { value=JSON.parse(match[1]); } catch { return; }
    if (!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(value?.agent_id) || !value.status ||
        Object.keys(value.status).length!==1 || !['completed','errored'].includes(Object.keys(value.status)[0])) return;
    const status=Object.keys(value.status)[0], content=value.status[status];
    if (typeof content!=='string' || !content.trim()) return;
    const encoded=JSON.stringify(content), start=text.indexOf(encoded);
    if (start<0 || start!==text.lastIndexOf(encoded) || !new RegExp('"'+status+'"\\s*:\\s*$').test(text.slice(0,start))) return;
    const projectedNotice={type:'agent_message',content};
    collect(projectedNotice,projectedNotice,'content','delegated');
    notices.push({holder,field,text,start,encoded,projectedNotice,content});
  };
  if (lastUser>0) for (const item of body.input.slice(0,lastUser)) {
    if (item?.role!=='user' || (item.type && item.type!=='message') || item.encrypted_content) continue;
    if (Array.isArray(item.content)) {
      for (const part of item.content) if (part?.type==='input_text' || part?.type==='text') collectNotice(part,'text');
    } else collectNotice(item,'content');
  }
  for (const item of body.input) {
    if (!item || ['user','developer','system'].includes(item.role)) continue;
    if (item.type==='function_call' || item.type==='custom_tool_call') {
      if (calls) collect(item,item,item.type==='function_call'?'arguments':'input','calls');continue;
    }
    const result=['function_call_output','custom_tool_call_output'].includes(item.type);
    const agent=item.type==='agent_message';
    if (result ? !tools : agent ? !delegated : !replies || item.role!=='assistant') continue;
    const field=result?'output':'content', kind=result?'results':agent?'delegated':'replies';
    if (Array.isArray(item[field])) {
      for (const part of item[field]) if (['text','input_text','output_text'].includes(part?.type)) collect(item,part,'text',kind);
    } else collect(item,item,field,kind);
  }
  if (!fields.length) return null;
  const out=adapter.privacy(projected,{parent:privacyTime(body.prompt_cache_key),time:privacyTime(session)});
  if (!Array.isArray(out) || out.length!==fields.length || fields.some(({key},i)=>typeof out[i]?.[key]!=='string')) throw new Error('invalid_privacy_result');
  const counts={results:0,calls:0,replies:0};
  if (fields.some(({kind})=>kind==='delegated')) counts.delegated=0;
  fields.forEach(({holder,field,kind,key,text},i)=>{ if (text!==out[i][key]) {holder[field]=out[i][key];counts[kind]++;} });
  for (const {holder,field,text,start,encoded,projectedNotice,content} of notices) {
    if (projectedNotice.content!==content) holder[field]=text.slice(0,start)+JSON.stringify(projectedNotice.content)+text.slice(start+encoded.length);
  }
  if (!counts.delegated) delete counts.delegated;
  return counts.results+counts.calls+counts.replies+(counts.delegated||0) ? counts : null;
}
module.exports={NAME,extractSignals,recognizeSignal,compilePrivacy,validatePirten,loadPirten,protectHistory};
