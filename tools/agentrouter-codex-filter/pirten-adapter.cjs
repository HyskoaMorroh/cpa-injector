'use strict';
// Only the text middleware is invoked. The CLI/terminal hooks can open a
// different thread, type commands or clean files. Never invoke them here.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const NAME = 'magpie-pirten-turn-guard';
function extractSignals(source, version = '') {
  const pattern = name => {
    const matches = [...source.matchAll(new RegExp('^const '+name+' = /(.+)/i?\\s*$','gm'))];
    if (matches.length > 1) throw new Error('ambiguous Pirten signal ' + name);
    return matches.length === 1 ? matches[0][1] : null;
  };
  // Read numerical literals only. Do not execute downloaded regular expressions.
  const calls = pattern('callLimitError'), context = pattern('contextLimitError');
  if (!calls || !context) {
    // Pirten 1.10.0 removed these constants because it now hands off on any
    // upstream HTTP 400. Keep recognizing only the documented exact 100-call
    // and 250K warning messages; a changed boundary fails closed (not learned).
    const match = /^(\d+)\.(\d+)\./.exec(String(version || ''));
    const compatibleVersion = match && (Number(match[1]) > 1 || (Number(match[1]) === 1 && Number(match[2]) >= 10));
    if (calls || context || !compatibleVersion) {
      throw new Error('missing Pirten signal ' + (!calls ? 'callLimitError' : 'contextLimitError'));
    }
    return {calls: 100, nearK: 250, fallback: true};
  }
  const literal = text => {
    const values = new Set(text.match(/\d+/g));
    const value = Number([...values][0]);
    if (values.size !== 1 || !Number.isSafeInteger(value) || value < 1) throw new Error('incompatible Pirten boundary');
    return value;
  };
  if (!calls.includes('本会话累计调用已达') || !calls.includes('当前会话已达') || !context.includes('当前会话上下文已接近') ||
      !context.includes('K') || ![calls,context].every(x => x.includes('上限') && x.includes('新开'))) throw new Error('incompatible Pirten message');
  return {calls:literal(calls), nearK:literal(context)};
}
function recognizeSignal(message, signals) {
  if (!signals || typeof message !== 'string') return null;
  const call = /(?:本会话累计调用已达\s*(\d+)\s*次|当前会话已达\s*(\d+)\s*轮)上限[，,]\s*请新开会话继续/.exec(message);
  if (call && Number(call[1] || call[2]) === signals.calls) return {code:'session_turn_limit_exceeded',kind:'contextLimit',hardTurnLimit:signals.calls};
  const near = /当前会话上下文已接近\s*(\d+)\s*K\s*上限[，,]\s*请直接新开一个会话继续/i.exec(message);
  // "Near" and K are not an exact token capacity. Keep the observation soft.
  if (near && Number(near[1]) === signals.nearK) return {code:'context_length_exceeded',kind:'contextLimit',hardContextTokens:null,nearK:signals.nearK};
  return null;
}
function compilePrivacy(root) {
  const source = fs.readFileSync(path.join(root,'privacy.middleware.mjs'),'utf8');
  const signature = 'export function onProvider(';
  if (source.split(signature).length !== 2 || /(^|\n)\s*import\b/.test(source)) throw new Error('unexpected Pirten module');
  // A new context per request receives only a string with projected text.
  // No host objects, native helpers, filesystem, network or session identifiers.
  // Keep the existing opt-in history protection when upstream defaults change.
  const program = new vm.Script('"use strict";\n' + source.replace(signature,'function onProvider(') +
    '\n;{const data=JSON.parse(projected);onProvider(data,{protocol:"responses",agent:"codex",provider:{id:"selected"},options:{providers:["selected"],protectTools:true,rewriteToolCalls:true,rewriteReplies:true}});JSON.stringify(data.input)}',
    {filename:'privacy.middleware.mjs'});
  return input => JSON.parse(program.runInNewContext({projected:JSON.stringify({input})},
    {timeout:1000,contextCodeGeneration:{strings:false,wasm:false},microtaskMode:'afterEvaluate'}));
}
function validatePirten(root) {
  const meta = JSON.parse(fs.readFileSync(path.join(root,'package.json'),'utf8'));
  if (meta.name !== NAME || meta.type !== 'module' || meta.magpie?.middleware !== './privacy.middleware.mjs') throw new Error('incompatible Pirten package');
  const handoff = fs.readFileSync(path.join(root,'handoff.mjs'),'utf8');
  const signals = extractSignals(handoff, meta.version);
  if (!recognizeSignal('本会话累计调用已达 '+signals.calls+' 次上限，请新开会话继续',signals) ||
      !recognizeSignal('当前会话上下文已接近 '+signals.nearK+'K 上限，请直接新开一个会话继续',signals)) throw new Error('Pirten signal mismatch');
  const marker = 'fixture-only-value';
  const output = compilePrivacy(root)([{type:'function_call_output',output:'Authorization: Bearer '+marker},
    {type:'message',role:'assistant',content:'ordinary'}, {type:'message',role:'user',content:marker}]);
  if (typeof output?.[0]?.output !== 'string' || output[0].output.includes(marker) || output[1]?.content!=='ordinary' || output[2]?.content!==marker)
    throw new Error('Pirten privacy conformance failed');
  return signals;
}
function loadPirten(runtime) {
  const snapshot = require('./compression.cjs').verifiedSnapshot(runtime,NAME);
  if (!snapshot) return null;
  const signals = validatePirten(snapshot.root);
  return {signals,privacy:compilePrivacy(snapshot.root),commit:snapshot.commit,source:snapshot.source};
}
function protectHistory(body, provider, options, adapter) {
  // An explicit logical next-hop host is required. A model or an untrusted
  // response header cannot opt the user in to redaction of tool history.
  if (!provider || !Array.isArray(options?.providers) || !options.providers.includes(provider) ||
      options.protectTools === false || !Array.isArray(body?.input)) return null;
  if (!adapter?.privacy) throw new Error('privacy_module_unavailable');
  const fields = [], projected = [];
  const collect = (item, holder, field, kind) => {
    const text=holder?.[field]; if (typeof text!=='string' || !text) return;
    const key = kind==='results'?'output':kind==='calls'?field:'content';
    projected.push({type:item.type,role:item.role,[key]:text});fields.push({holder,field,kind,key,text});
  };
  for (const item of body.input) {
    if (!item || ['user','developer','system'].includes(item.role)) continue;
    if (item.type==='function_call' || item.type==='custom_tool_call') {
      collect(item,item,item.type==='function_call'?'arguments':'input','calls');continue;
    }
    const result=['function_call_output','custom_tool_call_output'].includes(item.type);
    if (!result && item.role!=='assistant') continue;
    const field=result?'output':'content', kind=result?'results':'replies';
    if (Array.isArray(item[field])) {
      for (const part of item[field]) if (['text','input_text','output_text'].includes(part?.type)) collect(item,part,'text',kind);
    } else collect(item,item,field,kind);
  }
  if (!fields.length) return null;
  const out=adapter.privacy(projected);
  if (!Array.isArray(out) || out.length!==fields.length || fields.some(({key},i)=>typeof out[i]?.[key]!=='string')) throw new Error('invalid_privacy_result');
  const counts={results:0,calls:0,replies:0};
  fields.forEach(({holder,field,kind,key,text},i)=>{ if (text!==out[i][key]) {holder[field]=out[i][key];counts[kind]++;} });
  return counts.results+counts.calls+counts.replies ? counts : null;
}
module.exports={NAME,extractSignals,recognizeSignal,compilePrivacy,validatePirten,loadPirten,protectHistory};
