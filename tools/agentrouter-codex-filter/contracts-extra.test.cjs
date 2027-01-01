'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {parseReference} = require('./source-contract.cjs');
const {readBuild} = require('./online-policy.cjs');
const sample = [
  ...['RESOURCE','RATE','TRANSPORT','AVAILABILITY'].map(type => 'const '+type+'_RETRY_DELAYS = [40, 90];'),
  'const MAX_RETRIES = 14;',
  'const RETRY_LIMITS = Object.freeze({resource: 4, rateLimit: 13, transport: 8, availability: 6});',
  'function makeProxy({retryDelay = retryDelayMs, heartbeatMs = 101, idleTimeoutMs = 400, deadlineMs = 701}) {'
].join('\n');
const expected = {maxRetries:14,limits:{resource:4,rateLimit:13,transport:8,availability:6},heartbeatMs:101,idleTimeoutMs:400,deadlineMs:701};
test('online policy follows literals from one revision and rejects executable, duplicate and incompatible fields', () => {
  assert.deepEqual(parseReference('agentrouter',[sample]).retryPolicy,expected);
  for (const bad of [sample.replace('= 14;', '= doNotExecute();'),sample.replace('8,','18,'),sample.replace('400,','800,'),
    sample.replace('101,','101+1,'),sample.replace('701','2147483648'),sample.replace('4, rate','4, resource:5, rate'),
    sample+'\nconst MAX_RETRIES = 1;', sample.replace('transport:', 'other:')]) {
    assert.throws(()=>parseReference('agentrouter',[bad]),/retry policy/);
  }
});
test('corrupt active retry metadata cannot mix tables with a prior deadline',t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'filter-policy-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const write=(suffix,row)=>fs.writeFileSync(path.join(root,'upstream-sync'+suffix+'.json'),JSON.stringify({version:2,results:[],
    references:[{name:'agentrouter',ok:true,commit:'a'.repeat(40),...row}]}));
  const saved=parseReference('agentrouter',[sample]);
  write('.previous',saved);
  write('',{...saved,retryDelays:{...saved.retryDelays,TRANSPORT:[80]},retryPolicy:{...expected,deadlineMs:0}});
  const selected=readBuild(root);
  assert.equal(selected.retrySource,'previous');assert.deepEqual(selected.delays.TRANSPORT,[40,90]);assert.deepEqual(selected.retryPolicy,expected);
  write('',saved);assert.equal(readBuild(root).retrySource,'active');
});

const {loadPirten,protectHistory,recognizeSignal}=require('./pirten-adapter.cjs');
const {errorDiagnostic}=require('./context-guard.cjs');
test('verified Pirten privacy projects only selected historical text and preserves attachments and tool IDs',()=>{
  const mod=loadPirten(path.join(__dirname,'.runtime'));
  assert.ok(mod?.privacy, 'build with GitHub sources first');
  const marker='test-only-placeholder';
  const body={input:[{role:'user',content:'Authorization: '+marker},{role:'developer',content:marker},
    {type:'function_call_output',call_id:'pair',output:[{type:'input_text',text:'Authorization: Bearer '+marker},
      {type:'input_image',image_url:'data:image/png;base64,AA=='}]},
    {role:'assistant',content:'Authorization: Bearer '+marker},
    {type:'function_call',call_id:'pair',arguments:JSON.stringify({command:'Authorization: Bearer '+marker,other:true})}]};
  const raw=structuredClone(body), options={providers:['relay.invalid']};
  assert.equal(protectHistory(body,'other.invalid',options,mod),null);
  assert.deepEqual(body,raw);
  const result=protectHistory(body,'relay.invalid',options,mod);
  assert.deepEqual(result,{results:1,calls:1,replies:1});
  assert.deepEqual(body.input.slice(0,2),raw.input.slice(0,2));
  assert.deepEqual(body.input[2].output[1],raw.input[2].output[1]);
  assert.equal(body.input[2].call_id,body.input[4].call_id);
  assert.equal(JSON.parse(body.input[4].arguments).other,true);
  assert.equal(JSON.stringify(body.input.slice(2)).includes(marker),false);
});
test('Pirten counts require an actual rejection, approximate context never becomes a hard limit',()=>{
  const {signals}=loadPirten(path.join(__dirname,'.runtime'));
  const text='本会话累计调用已达 '+signals.calls+' 次上限，请新开会话继续';
  assert.equal(errorDiagnostic({error:{message:text}}).hardTurnLimit,signals.calls);
  const unsupported=signals.limits
    ? {...signals,limits:signals.limits.filter(value=>value!==Number(signals.calls))}
    : {...signals,calls:signals.calls+1};
  assert.equal(recognizeSignal(text,unsupported),null);
  if(signals.limits){
    for(const limit of signals.limits){
      assert.equal(recognizeSignal('本会话累计调用已达 '+limit+' 次上限，跨日不清零，重发也可能计次。请新开会话继续',signals)?.hardTurnLimit,limit);
      assert.equal(recognizeSignal('当前会话已达 '+limit+' 轮上限，请新开会话继续。',signals)?.hardTurnLimit,limit);
      assert.equal(errorDiagnostic({error:{message:'当前会话已达 '+limit+' 轮上限，请新开会话继续。'}}).code,'session_turn_limit_exceeded');
      assert.equal(errorDiagnostic({error:{message:'本会话累计调用已达 '+limit+' 次上限，跨日不清零，重发也可能计次。请新开会话继续'}}).hardTurnLimit,limit);
    }
  }
  assert.equal(errorDiagnostic({error:{message:'quota '+text}}).hardTurnLimit,undefined);
  const near=errorDiagnostic({error:{message:'当前会话上下文已接近 '+signals.nearK+' K 上限，请直接新开一个会话继续'}});
  assert.equal(near.nearK,signals.nearK);assert.equal(near.hardContextTokens,null);
  if ((signals.nearKs || []).includes(1024)) {
    const oneM=errorDiagnostic({error:{message:'当前会话输入上下文已达到 1 M 上限，建议在新会话中继续。'}});
    assert.equal(oneM.code,'context_length_exceeded');
    assert.equal(oneM.nearK,1024);
    assert.equal(oneM.hardContextTokens,null);
  }
  assert.equal(errorDiagnostic({output_text:text}).hardTurnLimit,undefined);
});
test('Pirten signal extraction supports the 1.10 handoff without exposing local regexes',()=>{
  const {extractSignals}=require('./pirten-adapter.cjs');
  const signals=extractSignals('// 1.10 removes the call-limit regex constants\n', '1.10.0');
  assert.deepEqual({calls:signals.calls,nearK:signals.nearK,fallback:signals.fallback},
    {calls:100,nearK:250,fallback:true});
  assert.throws(()=>extractSignals('', '1.9.0'), /missing Pirten signal/);
  assert.throws(()=>extractSignals('const callLimitError = /x/\n', '1.10.0'), /missing Pirten signal/);
});
test('Pirten 1.14+ extracts session limits without evaluating the downloaded regex',()=>{
  const {extractSignals,recognizeSignal}=require('./pirten-adapter.cjs');
  const source=[
    String.raw`const sessionLimit = /(?:(?:(?:本|当前|单)会话)?累计调用(?:次数)?\s*(?:已达到?|达到)?\s*(?:95|100)\s*次|(?:本|当前|单)会话\s*(?:助手轮数)?\s*(?:已达到?|达到)?\s*(?:80|100)\s*轮|当前会话已达\s*(?:95|100)\s*次)\s*上限/`,
    String.raw`const callLimitError = new RegExp(sessionLimit.source + /[，,。.]\s*请(?:直接)?新开(?:一个)?会话继续/.source)`,
    String.raw`const contextLimitError = /当前会话上下文已接近\s*250\s*K\s*上限[，,]\s*请直接新开一个会话继续/i`
  ].join('\n');
  const signals=extractSignals(source,'1.15.0');
  assert.deepEqual({calls:signals.calls,limits:signals.limits,nearK:signals.nearK,fallback:signals.fallback,syntax:signals.syntax},
    {calls:100,limits:[80,95,100],nearK:250,fallback:false,syntax:'session-limit-v2'});
  assert.equal(recognizeSignal('本会话累计调用已达 95 次上限，逐日不清零...',signals),null);
  assert.equal(recognizeSignal('本会话累计调用已达 95 次上限，跨日不清零，重发也可能计次。请新开会话继续',signals)?.hardTurnLimit,95);
  assert.equal(recognizeSignal('当前会话已达 80 轮上限，请新开会话继续。',signals)?.hardTurnLimit,80);
  assert.equal(recognizeSignal('单会话助手轮数已达 100 轮上限，请新开会话继续',signals)?.hardTurnLimit,100);
  assert.equal(recognizeSignal('本会话累计调用已达 101 次上限，请新开会话继续',signals),null);
});
test('Pirten 1.17 dynamic context patterns accept 250K/1M and handoff variants without executing source regexes',()=>{
  const {extractSignals,recognizeSignal}=require('./pirten-adapter.cjs');
  const source=[
    String.raw`const sessionLimit = /(?:(?:(?:本|当前|单)会话)?累计调用(?:次数)?\s*(?:已达到?|达到)?\s*(?:95|100)\s*次|(?:本|当前|单)会话\s*(?:助手轮数)?\s*(?:已达到?|达到)?\s*(?:80|100)\s*轮|当前会话已达\s*(?:95|100)\s*次)\s*上限/`,
    String.raw`const handoffAdvice = /(?:请|建议|可(?:以)?)\s*(?:直接)?(?:(?:整理|生成|保存|完成|使用)?交接(?:摘要|文档|模板)?(?:后|并)?[，,、]?\s*)?(?:新开|新建|在新|到新|开启新)(?:一个)?(?:会话|对话)(?:中|里)?(?:继续|接续|续接)/`,
    String.raw`const callLimitError = new RegExp(sessionLimit.source +`,
    String.raw`  /[，,。.]\s*(?:跨日不清零[，,]\s*重发也可能计次[。.]\s*)?/.source + handoffAdvice.source)`,
    String.raw`const contextLimit = /(?:输入)?上下文(?:已接近|已达到?|达到)\s*(?:250\s*K|1\s*M)\s*上限/i`,
    String.raw`const contextLimitError = new RegExp(contextLimit.source + /[，,。.]\s*/.source + handoffAdvice.source, 'i')`
  ].join('\n');
  const signals=extractSignals(source,'1.17.0');
  assert.equal(signals.calls,100);
  assert.deepEqual(signals.limits,[80,95,100]);
  assert.equal(signals.nearK,250);
  assert.deepEqual(signals.nearKs,[250,1024]);
  assert.equal(signals.fallback,false);
  assert.equal(signals.syntax,'session-limit-v2');
  for (const [message,nearK] of [
    ['当前会话上下文已接近 250K 上限，请直接新开一个会话继续',250],
    ['当前会话输入上下文已达 1M 上限，请直接新开一个会话继续。',1024],
    ['当前会话输入上下文已达到 1 M 上限，建议在新会话中继续。',1024],
    ['Gemini 输入上下文已达到 1 M 上限，建议在新会话中继续。',1024],
  ]) assert.equal(recognizeSignal(message,signals)?.nearK,nearK);
  assert.equal(recognizeSignal('当前会话已达 100 轮上限，建议整理交接摘要后在新会话中继续。',signals)?.hardTurnLimit,100);
  assert.equal(recognizeSignal('本会话累计调用已达 95 次上限，跨日不清零，重发也可能计次。请新开会话继续。',signals)?.hardTurnLimit,95);
  assert.equal(recognizeSignal('当前会话输入上下文已达到 2M 上限，请直接新开一个会话继续。',signals),null);
});
test('the running filter uses the verified budget and timers without a request to an upstream',async t=>{
  const {makeProxy,ADMIN}=require('./proxy.cjs');
  const {listenTestServer}=require('./test-loopback.cjs');
  const app=makeProxy({getUpstream:()=>{throw Error('no forwarding');}});
  const origin=await listenTestServer(app);t.after(()=>app.close());
  const result=await (await fetch(origin+ADMIN+'/health')).json();
  const built=readBuild();assert.ok(built.retryPolicy);
  assert.deepEqual(result.retryPolicy,{...built.retryPolicy,source:built.retrySource,commit:built.retryCommit});
});

test('time buckets, rate and subscription limits cannot teach per-window turns or trim items',()=>{
  const {observedLimitPolicy}=require('./context-guard.cjs');
  for (const detail of [{code:'insufficient_quota',message:'配额用尽，已回复 8 轮'},
    {message:'Rate limit reached 15 model turns each minute'},
    {code:'subscription_sharing_usage_limit_exceeded',message:'You reached 60 model turns per hour'},
    {message:'每分钟最多支持 6 个输入项'}, {code:'input_item_limit_exceeded',message:'每小时最多支持 6 个输入项'},
    {message:'maximum of 17 items allowed in input per day'}]) {
    assert.equal(observedLimitPolicy('fixture',{error:detail}),null);
  }
  assert.equal(observedLimitPolicy('fixture',{error:{message:'session reached 37 model turns'}}).hardTurnLimit,37);
});
test('deep conflicts, issued tools and unrelated diagnostic fields never become an image plan',()=>{
  const {candidates}=require('./image-recovery.cjs');
  const request={input:[{role:'user',content:[{type:'input_image',image_url:'data:image/png;base64,AA=='}]}]};
  const error={message:'Image size limit is 16 KiB'};
  assert.ok(candidates(request,{error}));
  for (const code of ['too_many_requests',
                      'content_filter',
                      'content_policy_violation',
                      'image_not_supported',
                      'model_does_not_support_images',
                      'unsupported_mime_type',
                      'invalid_base64',
                      'invalid_file_type',
                      'image_parse_error',
                      'token_limit_exceeded',
                      'Unsupported file type',
                      'The image cannot be decoded',
                      'image_decode_error',
                      'invalid_image_format',
                      'image_too_small', 'unsupported_image', 'unsupported_image_format',
                      'auth_token_expired',
                      'invalid_token',
                      'permission_denied',
                      'unsupported_media_type',
                      'invalid_image_format',
                      'image_moderation_blocked']) {
    assert.equal(candidates(request,{error:{...error,code}}),null,code);
    assert.equal(candidates(request,{error:{...error,details:[{reason:code}]}}),null,code);
  }
  for(const conflict of [{status:'429'},{http_status:403},{details:{code:'insufficient_quota'}},
    {cause:{message:'This image is corrupted'}}, {cause:{message:'图片已损坏'}},
    {cause:{usage:{output_tokens:1}}},{type:'response.function_call_arguments.delta'},
    {cause:{type:'upstream_stream_duration_exceeded'}},{message:'Upstream HTTP/2 stream failed'},
    {errors:[{code:'model_not_found'}]},{detail:'Upstream response exceeded the maximum stream duration'}]) {
    assert.equal(candidates(request,{error,response:conflict}),null);
  }
});

// Bind the probes to the very snapshot being built. No installed desktop tree,
// prior transaction, real conversation, or external summarizer participates.
function contractSource(name) {
  const {verifiedSnapshot} = require('./compression.cjs');
  const snapshot = verifiedSnapshot(path.join(__dirname, '.runtime'), name);
  assert.equal(snapshot?.source, 'upstream-sync.json', name);
  return file => require(path.join(snapshot.root, file));
}

test('current core catalog dispatches each available synchronous engine independently', t => {
  const source = contractSource('magpie-compress-core');
  const {ENGINES, ORDER} = source('catalog.js');
  const {PIPELINE, REGISTRY} = source('engines/index.js');
  const {runPipeline} = source('pipeline.js');
  assert.ok(ENGINES.length);
  assert.equal(new Set(ORDER).size, ENGINES.length);
  assert.deepEqual(PIPELINE.map(e => e.id), ORDER.filter(id => REGISTRY.has(id)));
  const disabled = Object.fromEntries(ORDER.map(id => [id, false]));
  for (const engine of ENGINES) {
    if (engine.available === false) {
      t.diagnostic(engine.id + ' unavailable upstream');
      continue;
    }
    assert.ok(REGISTRY.has(engine.id), engine.id);
    const body = {model:'fixture',input:[{role:'user',content:'Keep this current message intact.'}]};
    const original = structuredClone(body.input);
    const ctx = {protocol:'responses', agent:'codex', model:body.model, state:{}};
    const record = runPipeline(body, ctx, {strategies:{...disabled, [engine.id]:true}});
    const enabled = record.strategies.filter(item => item.enabled);
    assert.deepEqual(enabled.map(item => item.id), [engine.id]);
    assert.notEqual(enabled[0].status, 'fail_open', engine.id);
    // Upstream may rewrite even the newest message. Check the actual adapter.
    if (JSON.stringify(body.input) !== JSON.stringify(original)) t.diagnostic(engine.id + ' rewrites current input upstream');
    t.diagnostic([engine.id, enabled[0].status, enabled[0].reason].join(' '));
  }
});

test('save host strips private counter marker and restores summarized user quotes', () => {
  const source = contractSource('magpie-save-xingchi-100');
  const {DEFAULTS, MARKER} = source('src/policy.js');
  const guard = source('src/guard.middleware.js');
  const counter = source('src/counter.hooks.js');
  assert.equal(typeof counter.reserve, 'function');
  assert.equal(typeof counter.onRequest, 'function');
  const options = {enabled:true, models:['fixture'], contextWindowTokens:10000, roundLimit:3};
  const ctx = {protocol:'responses', agent:'codex', model:'fixture', path:'/v1/responses', state:{}, options};
  const quote = DEFAULTS.summaryPreamble + ' ' + DEFAULTS.compactionPrompt;
  const body = {model:ctx.model, input:[{role:'user',content:quote}],
    client_metadata:{other:'keep',[MARKER]:JSON.stringify({requests:3})}};
  guard.onRequest(body, ctx);
  assert.deepEqual(body.client_metadata, {other:'keep'});
  assert.deepEqual(ctx.state.contextGuard, {requests:3, trigger:true});
  assert.ok(!body.input[0].content.includes(DEFAULTS.compactionPrompt));
  guard.onProvider(body, ctx);
  assert.equal(body.input[0].content, quote);
});

test('filter protects the current request against upstream ultra text rewrites', async () => {
  const {applyCompression} = require('./compression.cjs');
  const source = contractSource('magpie-compress-core');
  const strategies = Object.fromEntries(source('catalog.js').ORDER.map(id => [id, id === 'ultra']));
  const body = {model:'fixture',input:[{role:'user',content:'Keep this current message intact. '.repeat(100)}]};
  const original = structuredClone(body);
  await applyCompression(body, {model:body.model, options:{enabled:true, strategies}});
  assert.equal(JSON.stringify(body) === JSON.stringify(original), true, 'latest user message changed');
});

test('user protection covers text, multipart, tool follow-ups and a removed message', async () => {
  const {applyCompression} = require('./compression.cjs');
  for (const input of ['unchanged'.repeat(200), [
    {role:'user',content:[{type:'input_text',text:'unchanged'.repeat(200)},
      {type:'input_image',image_url:'data:image/png;base64,AAAA'}]},
    {type:'function_call_output',call_id:'local',output:'ok'}]]) {
    const body = {model:'fixture', input};
    const original = structuredClone(body);
    const result = await applyCompression(body, {options:{enabled:true}}, async () => ({
      onRequest(request) {
        if (typeof request.input === 'string') request.input = 'short';
        else request.input.shift();
      }
    }));
    assert.equal(result.reason, 'protected-user-input-changed');
    assert.deepEqual(body, original);
  }
});

test('current turn retains a consecutive user group, files and pending tool exchanges', async () => {
  const {applyCompression} = require('./compression.cjs');
  for (const index of [0, 2, 3, 4]) {
    const body = {input:[{role:'user', content:[{type:'input_file',file_id:'fixture'}]},
      {role:'user',content:'also check this'},
      {type:'function_call',call_id:'a',arguments:'{}'},
      {type:'function_call_output',call_id:'a',output:'ok'},
      {type:'custom_tool_call_output',call_id:'b',output:'x'.repeat(2000)}]};
    const original = structuredClone(body);
    const result = await applyCompression(body, {options:{enabled:true}}, async () => ({
      onRequest(request) { request.input.splice(index,1); }
    }));
    assert.equal(result.reason, 'protected-user-input-changed');
    assert.deepEqual(body, original);
  }
});

test('a completed previous turn remains eligible for useful compression', async () => {
  const {applyCompression} = require('./compression.cjs');
  const body = {input:[{role:'user',content:'old '.repeat(2000)},
    {role:'assistant',content:'done'}, {role:'user',content:'continue'}]};
  const result = await applyCompression(body, {options:{enabled:true}}, async () => ({
    onRequest(request) { request.input[0].content = 'old'; }
  }));
  assert.equal(result.changed, true);
  assert.equal(body.input.at(-1).content, 'continue');
});

test('verified save counter agrees on concurrent reservations, reload and a new window', async t => {
  const source = contractSource('magpie-save-xingchi-100');
  const {reserve} = source('src/counter.hooks.js');
  const {historyReplies} = source('src/policy.js');
  const {ContextWindowStore} = require('./context-guard.cjs');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'save-counter-'));
  t.after(() => fs.rmSync(root, {recursive:true,force:true}));
  const ctx = {model:'fixture',agent:'codex',protocol:'responses'};
  const options = {roundLimit:4};
  const body = {client_metadata:{thread_id:'fixture','x-codex-window-id':'first'},
    input:[{role:'user',content:'local dummy'}, {type:'reasoning'},
      {type:'function_call',call_id:'id'}, {type:'function_call_output',call_id:'id',output:'ok'}]};
  const own = path.join(root,'local.json');
  const upstream = path.join(root,'remote-fixture.json');
  let store = new ContextWindowStore(own);
  async function compare(n) {
    const expected = await Promise.all(Array.from({length:n}, () => reserve(body,ctx,options,upstream)));
    for (const mark of expected) {
      const local = store.reserve(body,ctx.model);
      assert.equal(local.historyReplies,historyReplies(body));
      assert.deepEqual({requests:local.requests,trigger:local.requests >= options.roundLimit}, mark);
    }
  }
  await compare(4);
  store = new ContextWindowStore(own);
  await compare(1);
  body.client_metadata['x-codex-window-id'] = 'next';
  body.input = [];
  await compare(1);
  assert.equal(store.entries.size,2);
  assert.doesNotMatch(fs.readFileSync(own,'utf8'), /local dummy|fixture/);
});

test('tool-only continuation retains results and metadata on rollback', async () => {
  const {applyCompression} = require('./compression.cjs');
  for (const input of [[{type:'function_call_output',call_id:'a',output:'x'.repeat(2048)}],
    [{type:'custom_tool_call_output',call_id:'b',output:[{type:'input_text',text:'y'.repeat(2048)}]},
      {type:'function_call_output',call_id:'c',output:'ok'}]]) {
    const body = {model:'fixture', previous_response_id:'prior', input};
    const original = structuredClone(body);
    const result = await applyCompression(body, {options:{enabled:true}}, async () => ({
      onRequest(request) { request.input[0].output = 'short'; delete request.previous_response_id; }
    }));
    assert.equal(result.reason, 'protected-user-input-changed');
    assert.deepEqual(body, original);
  }
});

test('compression cannot silently detach tool results or change response controls', async () => {
  const {applyCompression} = require('./compression.cjs');
  for (const [key,value] of Object.entries({previous_response_id:'p',conversation:{id:'c'},store:false,
      background:false,max_output_tokens:4096,model:'fixture',stream:true})) {
    const body = {[key]:value, input:[{role:'assistant',content:'old'.repeat(2000)},
      {role:'user',content:'continue'}, {type:'function_call_output',call_id:'a',output:'ok'}]};
    const original = structuredClone(body);
    const result = await applyCompression(body,{options:{enabled:true}},async()=>({
      onRequest(request) { request.input[0].content = 'short'; delete request[key]; }
    }));
    assert.equal(result.changed,false,key);assert.deepEqual(body,original,key);
  }
});

test('verified async core preserves fenced code and recovers from a failing local backend', async t => {
 const source=contractSource('magpie-compress-core');
 const {runPipelineAsync}=source('pipeline.js');
 const {ORDER}=source('catalog.js');
 const engine=source('engines/llm.js');
 const previous=engine.getLlmCompressorBackend();
 t.after(()=>engine.setLlmCompressorBackend(previous));
 const options={strategies:{...Object.fromEntries(ORDER.map(id=>[id,false])),llm:true}};
 const fence=String.fromCharCode(96).repeat(3);
 const code=fence+'js\nconst keep = true;\n'+fence;
 for (const mode of ['off','fail','short']) {
  const input=[{role:'assistant',content:'Synthetic history sentence. '.repeat(600)+'\n'+code+'\n'},{role:'user',content:'current'}];
  const body={input:structuredClone(input)};const calls=[];
  engine.setLlmCompressorBackend(mode==='off'?null:async text=>{calls.push(text);if(mode==='fail')throw Error('fixture');return 'summary';});
  const result=await runPipelineAsync(body,{protocol:'responses',agent:'codex',state:{}},options);
  assert.equal(result.strategies.find(s=>s.id==='llm').status,mode==='short'?'hit':'skipped');
  assert.equal(calls.length>0,mode!=='off');assert.ok(!calls.some(text=>text.includes('const keep')));
  assert.deepEqual(body.input.at(-1),input.at(-1));assert.ok(body.input[0].content.includes(code));
  if(mode!=='short')assert.deepEqual(body.input,input);
 }
});

test('image fallback ignores upload permissions and preserves PNG color keys', () => {
  const check = require('node:child_process').spawnSync(process.env.CPA_IMAGE_PYTHON || 'python',
    ['-I','-B','-c',String.raw`
import io, random, runpy, sys
from PIL import Image
codec = runpy.run_path(sys.argv[1])
limit = codec['_image_limit_from_error']
for text in ('Images larger than 16384 bytes are supported', 'Image exceeds 16384 bytes, but accepted',
             '支持图片大于 16384 字节', '单张图片大小超过 16384 字节，但可以上传'):
    assert limit(text.encode()) is None
assert limit(b'Image file is larger than 16384 bytes') == 16384
for reason in ('Maximum image size is 10 KB per user',
               'Maximum image size is 10 KB per organization',
               'Maximum image size is 10 KB per key',
               'Maximum image size is 10 KB for each API key',
               'Maximum image size is 10 KB per project',
               'Maximum image size is 10 KB per workspace',
               'Maximum image size is 10 KB per team',
               'Maximum image size is 10 KB per-user',
               'Maximum image size is 10 KB /user',
               'Maximum image size is 10 KB per tenant',
               'Maximum image size is 10 KB per month',
               'Maximum image size is 10 KB per minute',
               'Maximum image size is 10 KB per API key',
               'Maximum image size is 10 KB per organisation',
               'Maximum image size is 10 KB per device',
               'Maximum image size is 10 KB per IP',
               'Maximum image size is 10 KB per file batch',
               'Maximum image size is 10 KB (no longer enforced)',
               '单张图片限制为 10 KB，但限制已移除',
               '每个用户图片上限为10 KB',
               '单张图片限制为 10 KB，但已失效',
               '单张图片限制为 10 KB，已取消该限制',
               '单张图片限制为 10 KB，但仅为历史值',
               '图片最大 10 KB，模型不支持图片'):
    assert limit(reason.encode()) is None, reason
assert limit(b'Maximum image size is 10 KB per image') == 10000
assert limit('单张图片限制为 10 KB'.encode()) == 10000
for mode, key in [('L', 0), ('RGB', (0,0,0))]:
    pic = Image.frombytes(mode,(160,160),random.Random(7).randbytes(160*160*len(mode)))
    pic.paste(key,(0,0,52,52))
    raw = io.BytesIO()
    pic.save(raw,format='PNG',transparency=key)
    data, fmt = codec['_shrink'](raw.getvalue(),16384)
    assert fmt == 'PNG' and len(data) <= 16384
    assert Image.open(io.BytesIO(data)).convert('RGBA').getpixel((2,2))[3] == 0
`,path.join(__dirname,'image-recovery.py')],{windowsHide:true,encoding:'utf8',timeout:15000});
  assert.equal(check.status,0,check.stderr);
});

test('Pirten composed context rules accept verified K and M warnings without a hard capacity',()=>{
  const {extractSignals,recognizeSignal}=require('./pirten-adapter.cjs');
  const source=[
    'const sessionLimit = /累计调用(?:67|84)次|助手轮数(?:67|90)轮上限/',
    'const handoffAdvice = /请新开会话继续|建议整理交接摘要后，新建对话接续/',
    'const callLimitError = new RegExp(sessionLimit.source + handoffAdvice.source)',
    'const contextLimit = /(?:输入)?上下文(?:已接近|已达到?|达到)\\s*(?:318\\s*K|2\\s*M)\\s*上限/i',
    "const contextLimitError = new RegExp(contextLimit.source + /[，,。.]\\s*/.source + handoffAdvice.source, 'i')"
  ].join('\n');
  const signals=extractSignals(source,'1.16.1');
  assert.deepEqual(signals.limits,[67,84,90]);
  assert.equal(signals.nearK,318);
  for (const suffix of ['。请新开会话继续','. 建议新建对话接续']) {
    const message='本会话累计调用已达 84 次上限，跨日不清零，重发也可能计次'+suffix;
    assert.equal(recognizeSignal(message,signals)?.hardTurnLimit,84);
  }
  const soft=recognizeSignal('输入上下文已达到 2M 上限，建议整理交接摘要后，新建对话接续',signals);
  assert.equal(soft.hardContextTokens,null);
  assert.equal(soft.nearK,2*1024);
  assert.equal(recognizeSignal('当前会话上下文已接近 318 K 上限，请直接新开一个会话继续',signals).nearK,318);
  assert.equal(recognizeSignal('本会话累计调用已达 84 次上限，建议新建对话接续',signals).hardTurnLimit,84);
  for (const text of ['输入上下文已接近 1M 上限，请新开会话继续', '输入上下文已接近 2048K 上限，请新开会话继续',
    '输入上下文已接近 2M 上限，稍后再试','输入上下文已接近 2M 上限，取消新会话',
    '输入上下文已接近 2M 上限，请新开会话继续，权限不足', '已取消：本会话累计调用已达 84 次上限，建议新建对话接续']) {
    assert.equal(recognizeSignal(text,signals),null,text);
  }
  for (const broken of [source.replace('318','0'),source.replace('318','318+1'),source.replace('2\\s*M','2\\s*G'),
    source.replace('contextLimit.source','other.source'),source.replace('2\\s*M','318\\s*K'),source+'\n'+source]) {
    assert.throws(()=>extractSignals(broken,'1.16.1'),/Pirten/);
  }
});

test('verified ingress manifest retains matching server data and rejects ambiguous sources',t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'ingress-policy-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const {readBuild}=require('./online-policy.cjs');
  const ingressCapacity={messages:['request body memory budget exhausted','Request body buffering capacity is exhausted; retry later'],retryAfterSeconds:11};
  const row={name:'sub2api',ok:true,commit:'a'.repeat(40),ingressCapacity};
  const read=references=>{
    fs.writeFileSync(path.join(root,'upstream-sync.json'),JSON.stringify({version:2,results:[],references}));
    return readBuild(root).ingressCapacity;
  };
  assert.equal(read([row])?.retryAfterSeconds,11);
  assert.equal(read([row,row]),undefined);
  assert.equal(read([{...row,ingressCapacity:{...ingressCapacity,retryAfterSeconds:-1}}]),undefined);
});
