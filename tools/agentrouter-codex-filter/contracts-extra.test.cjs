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
      const callLimit=(signals.callLimits || signals.limits).includes(limit) ? limit : undefined;
      const turnLimit=(signals.turnLimits || signals.limits).includes(limit) ? limit : undefined;
      assert.equal(recognizeSignal('本会话累计调用已达 '+limit+' 次上限，跨日不清零，重发也可能计次。请新开会话继续',signals)?.hardTurnLimit,callLimit);
      assert.equal(recognizeSignal('当前会话已达 '+limit+' 轮上限，请新开会话继续。',signals)?.hardTurnLimit,turnLimit);
      if (turnLimit) assert.equal(errorDiagnostic({error:{message:'当前会话已达 '+limit+' 轮上限，请新开会话继续。'}}).code,'session_turn_limit_exceeded');
      if (callLimit) assert.equal(errorDiagnostic({error:{message:'本会话累计调用已达 '+limit+' 次上限，跨日不清零，重发也可能计次。请新开会话继续'}}).hardTurnLimit,limit);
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


test('only enforced single image caps qualify for learning and replay', () => {
  const {observedImageBytes} = require('./image-recovery.cjs');
  const rows = {
    "Maximum image size is 16 KiB. Payment required.": null,
    "图片最大为16 KiB，所有附件加起来": null,
    "图片限制为16 KiB，现已放开": null,
    "图片最大为16 KiB，这只是个例子": null,
    "Maximum image size is 16 KiB (payment_required)": null,
    "Image size limit is 16 KiB per 60 seconds": null,
    "Maximum image size is 16 KiB per 10 requests": null,
    "Maximum image size is 16 KiB for 4 images": null,
    "Maximum image size is 16 KiB / 3 uploads": null,
    "Maximum image size is 16 KiB every 5 mins": null,
    "单张图片限制为 16 KiB，每 10 秒": null,
    "单张图片限制为 16 KiB，当前渠道无大小限制": null,
    "单张图片限制为 16 KiB，当前渠道不设限": null,
    "单张图片限制为 16 KiB，已豁免": null,
    "图片上限为 16 KiB，每 3 张图片": null,
    "Maximum image size is 16 KiB (ignored)": null,
    "Maximum image size is 16 KiB (informational only)": null,
    "Maximum image size is 16 KiB. Enforcement is off.": null,
    "Maximum image size is 16 KiB (exempt)": null,
    "Maximum image size is 16 KiB per 50 API calls": null,
    "Maximum image size is 16 KiB for both images": null,
    "Maximum image size is 16 KiB per 5s": null,
    "Maximum image size is 16 KiB for this request": null,
    "Maximum image size is 16 KiB for the whole payload": null,
    "Image size limit is 16 KiB": 16384,
    "Maximum image size is 16 KiB / image": 16384,
    "Maximum image size is 16 KiB per image": 16384,
    "Maximum image size is 16 KiB for images": 16384,
    "图片上限为 16 KiB，每 1 张图片": 16384,
    "图片上限为 16 KiB，每一张": 16384,
    "Maximum image size is 16 KiB for multiple images": null,
    "此图片超过 20 KiB，实际限制为 16 KiB": 16384,
    "The image is 20 KiB, the actual per-image limit is 16 KiB.": 16384,
    "model rejects images larger than 16384 bytes (got 49353 bytes)": 16384
  };
  const python = require('node:child_process').spawnSync(process.env.CPA_IMAGE_PYTHON || 'python',
    ['-c', 'import json,runpy,sys; limit=runpy.run_path(sys.argv[1])["_image_limit_from_error"]; print(json.dumps([limit(t.encode()) for t in json.load(sys.stdin)]))',
      require('node:path').join(__dirname, 'image-recovery.py')],
    {encoding:'utf8', input:JSON.stringify(Object.keys(rows)), env:{...process.env,PYTHONUTF8:'1'}, timeout:15000});
  assert.equal(python.status, 0, python.stderr);
  const caps = JSON.parse(python.stdout);
  for (const [index, [text, cap]] of Object.entries(rows).entries()) {
    assert.equal(observedImageBytes(text), cap, 'observer: ' + text);
    assert.equal(caps[index], cap, 'codec: ' + text);
  }
});


test('nested provider denials override a per-image limit in planning, guard learning and codec',()=>{
  const {candidates}=require('./image-recovery.cjs');
  const {errorDiagnostic,terminalRejectionEvidence,responseTerminal}=require('./context-guard.cjs');
  const policy=require('./online-policy.cjs').build.opsRejections;
  assert.ok(policy,'current build must carry verified rejection codes');
  const input={input:[{role:'user',content:[{type:'input_image',image_url:'data:image/png;base64,QUJD'}]}]};
  const error={message:'Maximum image size is 17 KiB per image'};
  assert.ok(candidates(input,{error}));
  const causes=[{upstream_status_code:401},{upstream_status_code:'429'},{is_business_limited:true},{upstream_error_code:'payment_required'},
    {status:402},{code:'permission_error'},{upstream_error_code:'subscription_error'},
    ...[...(policy?.auth||[]),...(policy?.business||[])].map(code=>({upstream_error_code:code}))];
  const python=require('node:child_process').spawnSync(process.env.CPA_IMAGE_PYTHON || 'python',
    ['-c','import json,runpy,sys; limit=runpy.run_path(sys.argv[1])["_image_limit_from_error"]; payload=json.load(sys.stdin); print(json.dumps([limit(json.dumps(t).encode(), ops_rejections=payload["policy"]) for t in payload["cases"]]))',
      require('node:path').join(__dirname,'image-recovery.py')],{encoding:'utf8',input:JSON.stringify({policy,cases:causes.map(cause=>({error,cause}))}),timeout:15000});
  assert.equal(python.status,0,python.stderr);const caps=JSON.parse(python.stdout);
  for (const [i,cause] of causes.entries()) {
    assert.equal(candidates(input,{error,cause}),null,'plan '+i);
    assert.equal(caps[i],null,'codec '+i);
    assert.ok(terminalRejectionEvidence({error,cause},true),'guard '+i);
    assert.ok(!errorDiagnostic({error:{message:'Reached 42 model turns'},cause}).hardTurnLimit,'learn '+i);
  }
  assert.equal(candidates(input,{error,metadata:{upstream_status_code:401}}).pictures.length,1);
  for(const type of [false,0,null,['response.completed'],{}]) assert.notEqual(responseTerminal('response.completed',{type,status:'completed'}),'completed');
});

test('image worker uses the parent-selected rejection policy and fails closed when it is missing or malformed',async()=>{
  const {candidates,shrinkRejected}=require('./image-recovery.cjs');
  const input={input:[{role:'user',content:[{type:'input_image',image_url:'data:image/png;base64,QUJD'}]}]};
  const error={message:'Maximum image size is 16 KiB per image'};
  const selected={opsRejections:{auth:['selected_auth_alpha'],business:['selected_business_beta']}};
  const other={opsRejections:{auth:['other_auth_gamma'],business:['other_business_delta']}};
  const allowed=candidates(input,{error},selected);
  assert.deepEqual(allowed.opsRejections,selected.opsRejections);
  assert.equal(candidates(input,{error,cause:{code:'selected_business_beta'}},selected),null);
  assert.ok(candidates(input,{error,cause:{code:'other_business_delta'}},selected));
  assert.equal(candidates(input,{error,cause:{code:'other_business_delta'}},other),null);
  const png=require('node:child_process').execFileSync(process.env.CPA_IMAGE_PYTHON || 'python', ['-I','-B','-c',
    'import sys,random;from PIL import Image;Image.frombytes("RGB",(96,96),random.Random(8).randbytes(96*96*3)).save(sys.stdout.buffer,"PNG")']);
  const image={image_url:'data:image/png;base64,'+png.toString('base64')};
  const plan={pictures:[{holder:image,key:'image_url',data:image.image_url.split(',')[1]}],
    message:'Maximum image size is '+(png.length-1)+' bytes per image',opsRejections:selected.opsRejections};
  assert.ok(await shrinkRejected(plan));
  for(const policy of [undefined,null,{},{auth:['x']},{auth:['x','x'],business:['y']},{auth:['X'],business:['y']}]){
    assert.equal(await shrinkRejected({...plan,opsRejections:policy}),null,JSON.stringify(policy));
  }
});


test('a strict single-image cap preserves the observed number but excludes equality on replay', async () => {
  const {observedImageBytes,candidates,shrinkRejected} = require('./image-recovery.cjs');
  const {execFileSync} = require('node:child_process');
  const png=execFileSync(process.env.CPA_IMAGE_PYTHON || 'python', ['-I','-B','-c',
    'import sys,random;from PIL import Image;Image.frombytes("RGB",(96,96),random.Random(8).randbytes(96*96*3)).save(sys.stdout.buffer,"PNG")']);
  for(const cue of ['Image must be smaller than','Image must be under','Image must be below',
      '图片必须小于','Image must be less than','Image must be <']) {
    const message=cue+' '+png.length+' bytes';
    assert.equal(observedImageBytes(message),png.length, cue);
    assert.equal(observedImageBytes(message,'',true),png.length-1, cue);
    const image={type:'input_image',image_url:'data:image/png;base64,'+png.toString('base64')};
    const plan=candidates({input:[{role:'user',content:[image]}]},{error:{message}});
    const retry=await shrinkRejected(plan);
    assert.equal(retry?.cap,png.length-1,cue);
    retry.apply();
    assert.ok(Buffer.from(image.image_url.split(',')[1],'base64').length<png.length);
  }
  for(const cue of ['Image must be at most','Image must be <=','Image must be ≤','图片不得超过']) {
    assert.equal(observedImageBytes(cue+' 16 KiB','',true),16384);
  }
  assert.equal(observedImageBytes('Image must be under 1.001 MB','',true),1000999);
  assert.equal(observedImageBytes('Image must be below 16.000000000000000000000000001 KiB','',true),16384);
  assert.equal(observedImageBytes('Image must be below 1 byte','',true),null);
});


test('retry fallback selects Pirten and the reply counter from that exact manifest', t=>{
  const runtime=fs.mkdtempSync(path.join(os.tmpdir(),'cpa-manifest-pair-'));
  t.after(()=>fs.rmSync(runtime,{force:true,recursive:true}));
  const source=path.join(__dirname,'.runtime');
  const current=JSON.parse(fs.readFileSync(path.join(source,'upstream-sync.json'),'utf8'));
  const {snapshotDigest,verifiedSnapshot}=require('./compression.cjs');
  const write=(manifest,name)=>fs.writeFileSync(path.join(runtime,name),JSON.stringify(manifest));
  const xing='magpie-save-xingchi-100', pirten='magpie-pirten-turn-guard';
  function materialize(marker) {
    const state=structuredClone(current);
    for (const row of state.results) {
      const dir=path.join(runtime,'upstream-modules',row.name,marker.repeat(40),'source');
      const from=path.join(source,'upstream-modules',row.name,row.commit,'source');
      fs.cpSync(from,dir,{recursive:true});
      if(row.name===xing) fs.appendFileSync(path.join(dir,'src','policy.js'),'\nexport const marker = "'+marker+'";\n');
      row.commit=marker.repeat(40);row.snapshotSha256=snapshotDigest(dir);
    }
    return state;
  }
  const backup=materialize('a'),active=materialize('b');
  write(backup,'upstream-sync.previous.json');
  const partial=structuredClone(active);delete partial.references.find(x=>x.name==='cc-haha').rapidRefill;
  write(partial,'upstream-sync.json');
  let selected=readBuild(runtime);assert.equal(selected.retrySource,'previous');
  assert.equal(selected.pirten?.commit,'a'.repeat(40));assert.equal(selected.policy?.marker,'a');
  assert.equal(verifiedSnapshot(runtime,pirten).commit,'b'.repeat(40));
  write(active,'upstream-sync.json');selected=readBuild(runtime);assert.equal(selected.retrySource,'active');
  assert.equal(selected.pirten?.commit,'b'.repeat(40));assert.equal(selected.policy?.marker,'b');
  const broken=structuredClone(active);broken.results.find(row=>row.name===xing).snapshotSha256='0'.repeat(64);
  write(broken,'upstream-sync.json');selected=readBuild(runtime);
  assert.equal(selected.retrySource,'previous');assert.equal(selected.pirten?.commit,'a'.repeat(40));
  assert.equal(selected.policy?.marker,'a');
  assert.ok(!JSON.stringify(selected).includes('cacheDirectory'));
  const {readBuildInfo}=require('./remote-filter.cjs');
  const {requireOnlinePolicy}=require('./proxy.cjs');
  const declaration=require('./upstream-sources.json');
  const where='upstream-sync.previous.json';
  backup.injectorCommit='5'.repeat(40);backup.updatedAt='2026-12-30T12:34:56.000Z';
  write(backup,where);
  const omissions=[[],...declaration.sources.map(({name})=>active.results.filter(row=>row.name!==name)),
    [...active.results,active.results[0]], [...active.results,null],
    active.results.map((row,i)=>i===1?{...row,name:'unknown-module'}:row)];
  for(const results of omissions){
    write({...active,results},'upstream-sync.json');
    const chosen=readBuild(runtime);
    assert.equal(chosen.retrySource,'previous');assert.equal(chosen.modulesReady,true);
    const info=readBuildInfo(runtime,{},chosen.snapshotSelection);
    assert.equal(info.manifest,'.runtime/'+where);assert.equal(info.updatedAt,backup.updatedAt);
    assert.equal(info.injectorCommit,backup.injectorCommit);
    assert.equal(info.retryCommit,chosen.retryCommit);
    assert.ok(info.sources.length===declaration.sources.length && info.sources.every(x=>x.commit==='a'.repeat(40)));
    assert.ok(!JSON.stringify(chosen.snapshotSelection).includes('cacheDirectory'));
  }
  const bad=materialize('c');
  const comp=bad.results.find(x=>x.name==='magpie-compress-core');
  const compDir=path.join(runtime,'upstream-modules',comp.name,comp.commit,'source');
  fs.writeFileSync(path.join(compDir,'compress-core.middleware.js'),'export const onRequest=null;');
  comp.snapshotSha256=snapshotDigest(compDir);
  write(bad,'upstream-sync.json');assert.equal(readBuild(runtime).retrySource,'previous');
  write({...backup,results:[]},where);
  const blocked=readBuild(runtime);
  assert.equal(blocked.modulesReady,false);
  assert.ok(blocked.retryPolicy, 'legacy diagnostics still readable');
  assert.throws(()=>requireOnlinePolicy(blocked),/Missing compatible online policy/);
  assert.doesNotThrow(()=>requireOnlinePolicy());
});


test('Pirten projects anonymous thread times, masks only selected fields and respects earlier parents',()=>{
  const mod=loadPirten(path.join(__dirname,'.runtime'));
  const {normalizeContextGuardOptions}=require('./context-guard.cjs');
  const uuid=ms=>ms.toString(16).padStart(12,'0').replace(/^(.{8})(.{4})$/,'$1-$2-7abc-9abc-0123456789ab');
  const older=uuid(1),newer=uuid(Date.UTC(2099,0,1)),marker='invented-example-1234';
  const message='Authorization: Bearer '+marker;
  const inline='example auth_token='+['Ab9c','De1f','Gh7i','jK2l','mNo6p'].join('')+' in this note';
  const draft={prompt_cache_key:newer,input:[
    {type:'agent_message',content:[{type:'input_text',text:message},{type:'input_image',image_url:'fixture'},
      {type:'encrypted_content',text:message}],encrypted_content:message},
    {type:'agent_message',content:message}, {role:'assistant',content:inline},
    {type:'function_call_output',output:message,call_id:'pair'},
    {type:'function_call',arguments:JSON.stringify({command:message}),call_id:'pair'},
    ...['system','developer','user'].map(role=>({type:'agent_message',role,content:message}))]};
  const opts=extra=>normalizeContextGuardOptions({pirten:{providers:['Relay.Invalid'],...extra}}).pirten;
  const apply=(body,flags,session=newer,adapter=mod)=>protectHistory(body,'relay.invalid',opts(flags),adapter,session);
  for (const [parent,child] of [[older,newer],[newer,older],['unknown','anonymous'],[undefined,undefined]]) {
    const body=structuredClone(draft);body.prompt_cache_key=parent;
    const changed=apply(body,{},child||'');assert.equal(changed?.delegated,undefined);
    assert.deepEqual(body.input.slice(0,2),draft.input.slice(0,2));assert.equal(body.input[2].content,inline);
  }
  const body=structuredClone(draft);let captured;
  const changes=apply(body,{},newer,{privacy:(...args)=>{captured=JSON.stringify(args);return mod.privacy(...args);}});
  assert.equal(changes?.delegated,2);assert.equal(changes.replies,1);
  assert.equal(captured.includes(newer),false);assert.doesNotMatch(captured,/relay\.invalid|0123456789ab|encrypted_content|input_image/);
  assert.equal(body.prompt_cache_key,newer);assert.equal(body.input[0].encrypted_content,message);
  assert.deepEqual(body.input[0].content.slice(1),draft.input[0].content.slice(1));
  assert.deepEqual(body.input.slice(5),draft.input.slice(5));
  assert.doesNotMatch(body.input[0].content[0].text,new RegExp(marker));
  for(const [flags,counts,modified] of [
    [{protectTools:false},null,[]],
    [{rewriteToolCalls:false,rewriteReplies:false,protectSubagents:false},{calls:0,results:1,replies:0},[3]],
    [{protectTools:false,protectSubagents:true},{calls:0,results:0,replies:0,delegated:2},[0,1]],
    [{protectTools:false,rewriteReplies:true},{calls:0,results:0,replies:1},[2]],
    [{protectTools:false,rewriteToolCalls:true},{calls:1,results:0,replies:0},[4]]]) {
    const next=structuredClone(draft);assert.deepEqual(apply(next,flags),counts);
    assert.deepEqual(next.input.flatMap((item,i)=>JSON.stringify(item)===JSON.stringify(draft.input[i])?[]:[i]),modified);
  }
  const unselected=structuredClone(draft);
  assert.equal(protectHistory(unselected,'other.invalid',opts({}),mod,newer),null);
  assert.deepEqual(unselected,draft);
});


test('quality diagnostics use the bundled counter and channel config without rewriting history',()=>{
  const {qualityDiagnostics}=require('./turn-window.cjs');
  const {parseTurns}=require('./turn-window/turn-window.core.js');
  const {CHANNEL_DEFAULTS}=require('./turn-window/provider-config.mjs');
  const body={input:[{role:'user',content:'fixture'}],max_output_tokens:7};const raw=structuredClone(body);
  for (const cfg of [{},{qualityGuard:'yes'},{qualitySeedEnabled:true},{qualityGuard:true,enabled:false}])
    assert.equal(qualityDiagnostics(body,cfg),null);
  assert.equal(qualityDiagnostics({...body,previous_response_id:'kept'},{qualityGuard:true}),null);
  const failure=qualityDiagnostics(body,{qualityGuard:true});
  assert.deepEqual(failure.counts,{user:1,assistant:0});assert.equal(failure.tools,0);
  assert.deepEqual(failure.missing,['system','tools',...(CHANNEL_DEFAULTS.qualityMinUserTurns>1?['user_min']:[]),
    ...(CHANNEL_DEFAULTS.qualityMinAssistantTurns?['assistant_min']:[]),...(CHANNEL_DEFAULTS.qualityMinToolCalls?['tool_calls']:[])]);
  assert.deepEqual(body,raw);
  const complete={...body,input:[{role:'developer',content:[{type:'input_text',text:'rule'}]},
    {type:'additional_tools',tools:[{}]}, ...body.input, {role:'assistant',content:'fixture'},
    {role:'user',content:'second'}, {role:'assistant',content:'second answer'},
    ...['function_call','custom_tool_call','local_shell_call'].map(type=>({type}))]};
  const cfg={qualityGuard:true,qualityMinUserTurns:1,qualityMinAssistantTurns:1,qualityMinToolCalls:3,qualityMaxAssistantTurns:1};
  const saved=structuredClone(complete);
  const high=qualityDiagnostics(complete,cfg);
  assert.deepEqual(high.counts,{user:2,assistant:parseTurns('responses',complete,'assistant').before});
  assert.equal(high.tools,3);assert.deepEqual(high.missing,['assistant_max']);
  assert.deepEqual(qualityDiagnostics(complete,{...cfg,qualityMaxAssistantTurns:0}).missing,[]);
  assert.deepEqual(complete,saved);
});


test('the running compression snapshot supplies its own safe catalog and internal-request guard',async()=>{
 const {compressionCatalog,compressionInternals,applyCompression,compressionWasEvaluated}=require('./compression.cjs');
 const {build}=require('./online-policy.cjs');
 const source=contractSource('magpie-compress-core');
 const {ORDER,PRESET_NAMES,engineById}=source('catalog.js');
 const {strategyEnabled}=source('pipeline.js');
 const {engineModule}=source('engines/index.js');
 const opts={enabled:true,strategies:{ccr:false,llm:{enabled:true,secret:'fixture-hidden'},extra:'fixture-hidden'}};
 const catalog=compressionCatalog(opts,build.snapshotSelection);
 assert.equal(catalog.commit,build.snapshotSelection.manifest.results.find(r=>r.name==='magpie-compress-core').commit);
 assert.deepEqual(catalog.presets,PRESET_NAMES);assert.deepEqual(catalog.engines.map(e=>e.id),ORDER);
 assert.doesNotMatch(JSON.stringify(catalog),/fixture-hidden|[\\/](?:Users|home|mnt)[\\/]/);
 for(const item of catalog.engines) {
  const engine=engineModule(item.id);
  assert.equal(item.enabled,!!engine && strategyEnabled(engine,opts),item.id);
  assert.equal(item.lossy,engineById(item.id).lossy,item.id);
 }
 assert.ok(!catalog.engines.find(e=>e.id==='llm').available);
 assert.ok(compressionCatalog({...opts,enabled:false},build.snapshotSelection).engines.every(e=>!e.enabled));
 assert.equal(compressionCatalog(opts,{file:'missing',manifest:{}}),null);
 const {marker}=compressionInternals(build.snapshotSelection);assert.ok(marker);
 const strategies=Object.fromEntries(ORDER.map(id=>[id,['ccr','ultra'].includes(id)]));
 for(const role of ['developer','system']) for(const ccr of [false,true]) {
  const input=[{role,content:'prefix '+marker+' suffix'},{role:'assistant',content:'A paragraph that could be compressed. '.repeat(450)},{role:'user',content:'end'}];
  const body={input:structuredClone(input)};let opened=0;
  const loader=async()=>{opened++;throw Error('must not load any store');};
  const result=await applyCompression(body,{options:{enabled:true,strategies:{...strategies,ccr}},snapshotSelection:build.snapshotSelection},loader,loader);
  assert.equal(result.reason,'internal-compression-request');assert.equal(compressionWasEvaluated(result),false);
  assert.equal(opened,0);assert.deepEqual(body.input,input);
 }
 const user={input:[{role:'user',content:marker}]};let opened=false;
 await applyCompression(user,{options:{enabled:true,strategies:{ccr:false}}},async()=>({onRequest(){opened=true;}}));assert.ok(opened);
});

test('the production compression adapter honors an explicitly present in-process backend and current text', async t=>{
 const {applyCompression,compressionCatalog}=require('./compression.cjs');
 const source=contractSource('magpie-compress-core');const {ORDER}=source('catalog.js');const engine=source('engines/llm.js');
 const previous=engine.getLlmCompressorBackend();t.after(()=>engine.setLlmCompressorBackend(previous));
 const opts={enabled:true,strategies:{...Object.fromEntries(ORDER.map(id=>[id,false])),llm:true}};
 const code=String.fromCharCode(96).repeat(3);const protectedCode=code+'js\nconst keep = true;\n'+code;
 const original={input:[{role:'assistant',content:'Synthetic history sentence. '.repeat(600)+'\n'+protectedCode+'\n'},{role:'user',content:'current'}],max_output_tokens:17};
 const calls=[];engine.setLlmCompressorBackend(async text=>{calls.push(text);return 'summary';});
 for(const llm of [false,true]) {
  const body=structuredClone(original);const options={...opts,strategies:{...opts.strategies,llm}};
  const result=await applyCompression(body,{options});assert.equal(result.changed,llm);assert.equal(calls.length>0,llm);
  assert.deepEqual(body.input.at(-1),original.input.at(-1));assert.equal(body.max_output_tokens,17);assert.ok(body.input[0].content.includes(protectedCode));
 }
 assert.ok(compressionCatalog(opts).engines.find(e=>e.id==='llm').available);assert.ok(!calls.some(s=>s.includes('const keep')));
 engine.setLlmCompressorBackend(async()=>{throw Error('fixture');});const saved=structuredClone(original);
 await applyCompression(saved,{options:opts});assert.deepEqual(saved,original);
});

test('only recognized prior Codex notifications are projected for selected subagent privacy',()=>{
 const {loadPirten,protectHistory}=require('./pirten-adapter.cjs');
 const adapter=loadPirten(path.join(__dirname,'.runtime'));const stamp='03ff1000-0001-7123-9000-000000000000';
 const marker='fixture-only-marker';const payload='Authorization: Bearer '+marker;
 const tag='<subagent_notification>'+JSON.stringify({agent_id:stamp,status:{completed:payload}})+'</subagent_notification>';
 const input=[{role:'user',content:tag},{role:'user',content:[{type:'input_text',text:'  '+tag+'\n'},{type:'input_image',image_url:'fixture-image'}]},
  {role:'user',content:'private ordinary '+tag},{role:'user',content:'<subagent_notification>example</subagent_notification>'},
  {role:'developer',content:tag},{role:'user',content:tag}];
 const options={providers:['test.invalid'],protectSubagents:true,protectTools:false};
 const body={input:structuredClone(input),prompt_cache_key:stamp};let projected;
 const result=protectHistory(body,'test.invalid',options,{privacy:(...args)=>{projected=args;return adapter.privacy(...args);}},stamp);
 assert.equal(result?.delegated,2);assert.equal(projected[0].length,2);
 assert.doesNotMatch(JSON.stringify(projected),/private ordinary|fixture-image|03ff1000-0001-7123-9000-000000000000/);
 assert.deepEqual(body.input.slice(2),input.slice(2));assert.deepEqual(body.input[1].content[1],input[1].content[1]);
 assert.doesNotMatch(JSON.stringify(body.input.slice(0,2)),new RegExp(marker));assert.ok(body.input[1].content[0].text.startsWith('  <subagent_notification>'));
 assert.equal(JSON.parse(body.input[0].content.split('>')[1].split('<')[0]).agent_id,stamp);
 for(const [host,opts] of [['other.invalid',options],['test.invalid',{...options,protectSubagents:false}]]) {
  const next={input:structuredClone(input)};assert.equal(protectHistory(next,host,opts,adapter,stamp),null);assert.deepEqual(next.input,input);
 }
});


test('online delay declarations cannot come from comments, templates or a second declaration',()=>{
 const token='const TRANSPORT_RETRY_DELAYS = [1];';
 for(const wrapper of ['/*\n'+token+'\n*/','const note='+String.fromCharCode(96)+'\n'+token+'\n'+String.fromCharCode(96)+';','// '+token,token]) {
  const invalid=sample.replace('const TRANSPORT_RETRY_DELAYS = [40, 90];',wrapper);
  if(wrapper!==token)assert.throws(()=>parseReference('agentrouter',[invalid]));
  try {const result=parseReference('agentrouter',[wrapper+'\n'+sample]);assert.deepEqual(result.retryDelays.TRANSPORT,[40,90]);}
  catch(error){assert.ok(!error.code || error.code!=='ERR_ASSERTION',error.message);}
 }
 assert.throws(()=>parseReference('agentrouter',[sample.replace('= [40, 90];','= [40, 90].reverse();')]));
});


test('Pirten grouped context sizes and distinct turn and call units follow declarations',()=>{
 const {extractSignals,recognizeSignal}=require('./pirten-adapter.cjs');
 const source=[
  'const sessionLimit = /(?:(?:累计调用(?:次数)?|当前会话已达到?)\\s*(?:76|112|167)\\s*次(?:调用)?|(?:本|当前|单)会话\\s*(?:助手轮数)?\\s*(?:85|126|167)\\s*轮)\\s*上限/',
  'const handoffAdvice = /请新开会话继续|建议在新会话中继续/',
  'const callLimitError = new RegExp(sessionLimit.source + handoffAdvice.source)',
  'const contextLimit = /(?:输入)?上下文(?:已接近|已达到或接近|已达到?|达到)\\s*(?:(?:313|487)\\s*K|2\\s*M)\\s*上限/i',
  "const contextLimitError = new RegExp(contextLimit.source + /[，,。.]\\s*/.source + handoffAdvice.source, 'i')"
 ].join('\n');
 const signals=extractSignals(source);
 assert.deepEqual(signals.limits,[76,85,112,126,167]);
 assert.deepEqual(signals.nearKs,[313,487,2048]);
 for(const [message,value] of [['当前会话已达到 167 次调用',167],['累计调用次数已达 112 次',112],['当前会话助手轮数已达 126 轮',126]])
  assert.equal(recognizeSignal(message+'上限，建议在新会话中继续',signals)?.hardTurnLimit,value);
 for(const message of ['当前会话已达 126 次调用','累计调用已达 85 次','当前会话已达 112 轮','当前会话已达 998 次'])
  assert.equal(recognizeSignal(message+'上限，请新开会话继续',signals),null);
 for(const [label,nearK] of [['313K',313],['487 K',487],['2M',2048]]){
  const got=recognizeSignal('输入上下文已达到或接近 '+label+' 上限，请新开会话继续',signals);
  assert.equal(got?.nearK,nearK);assert.equal(got?.hardContextTokens,null);
 }
 for(const bad of ['313|0','313|4.87','313|313','313|487|','(313)|487','313|487+3','313|99999999'])
  assert.throws(()=>extractSignals(source.replace('313|487',bad)),/Pirten/);
 for(const variant of [source.replace('sessionLimit.source','other.source'),source.replace('126|167','126|167+1'),
    source.replace('contextLimit.source','other.source'), '/*\n'+source+'\n*/', 'const decoy='+String.fromCharCode(96)+'\n'+source+'\n'+String.fromCharCode(96)])
 assert.throws(()=>extractSignals(variant),/Pirten/);
});


test('Pirten 1.18.1 capturing call limits keep distinct turn and call units',()=>{
 const {extractSignals,recognizeSignal}=require('./pirten-adapter.cjs');
 const source=[
  'const sessionLimit = /(?:(?:累计调用(?:次数)?\\s*(?:已达到?|达到)?|当前会话已达到?)\\s*(95|100|140)\\s*次(?:调用)?|(?:本|当前|单)会话\\s*(?:助手轮数)?\\s*(?:已达到?|达到)?\\s*(?:80|100|130)\\s*轮)\\s*上限/',
  'const handoffAdvice = /请新开会话继续|建议在新会话中继续/',
  'const callLimitError = new RegExp(sessionLimit.source + handoffAdvice.source)',
  'const contextLimit = /(?:输入)?上下文(?:已接近|已达到或接近|已达到?|达到)\\s*(?:(?:250|400)\\s*K|1\\s*M)\\s*上限/i',
  "const contextLimitError = new RegExp(contextLimit.source + /[，,。.]\\s*/.source + handoffAdvice.source, 'i')"
 ].join('\n');
 const signals=extractSignals(source,'1.18.1');
 assert.deepEqual(signals.callLimits,[95,100,140]);
 assert.deepEqual(signals.turnLimits,[80,100,130]);
 assert.deepEqual(signals.limits,[80,95,100,130,140]);
 assert.equal(signals.calls,140);
 assert.deepEqual(signals.nearKs,[250,400,1024]);
 for(const [message,value] of [
  ['累计调用次数达到 100 次',100],['本会话累计调用已达 95 次',95],
  ['当前会话已达到 140 次调用',140],['当前会话助手轮数已达 130 轮',130],
  ['当前会话已达 100 轮',100]
 ]) assert.equal(recognizeSignal(message+'上限，请新开会话继续',signals)?.hardTurnLimit,value);
 for(const message of [
  '累计调用已达 80 次','当前会话已达 130 次调用','当前会话已达 140 轮',
  '当前会话已达 998 次调用','当前会话助手轮数已达 140 轮'
 ]) assert.equal(recognizeSignal(message+'上限，请新开会话继续',signals),null);
});


test('named secondary diagnostics veto retries and learning, never supply a missing rejection',()=>{
  const {candidates,imageDiagnostic}=require('./image-recovery.cjs');
  const {terminalRejectionEvidence,errorDiagnostic}=require('./context-guard.cjs');
  const {classifyMessage,extractSessionErrors}=require('./codex-observer.cjs');
  const input={input:[{role:'user',content:[{type:'input_image',image_url:'data:image/png;base64,QUJD'}]}]};
  const error={message:'Image exceeds 16384 bytes'};
  const failure='Incomplete response returned, reason: max_output_tokens';
  const vetoes=[{upstream_error_message:failure},{error_message:failure},{codex_error_info:{code:'max_output_tokens'}},
    {upstream_error_message:'401 Unauthorized'},{error_message:'Rate limit exceeded'},{http_status_code:'403'},
    {codex_error_info:{error_message:'payment required'}},{codex_error_info:'usage_limit_exceeded'}];
  const all=[...vetoes,{upstream_error_message:'Image limit is 8 KiB'},{error_message:'No limit per image'}];
  const caps=require('node:child_process').spawnSync(process.env.CPA_IMAGE_PYTHON || 'python',
    ['-I','-B','-X','utf8','-c','import json,runpy,sys; f=runpy.run_path(sys.argv[1])["_image_limit_from_error"];print(json.dumps([f(json.dumps(row).encode(),for_retry=True) for row in json.load(sys.stdin)]))',
      path.join(__dirname,'image-recovery.py')],{input:JSON.stringify(all.map(row=>({error,...row}))),encoding:'utf8',timeout:15000});
  assert.equal(caps.status,0,caps.stderr);assert.deepEqual(JSON.parse(caps.stdout),all.map(()=>null));
  const frame=o=>'data: '+JSON.stringify(o)+'\n\n';
  for (const extra of all) {
    assert.equal(candidates(input,{error,...extra}),null,JSON.stringify(extra));
    const failed={type:'response.failed',response:{error,...extra}};
    assert.equal(candidates(input,imageDiagnostic(frame(failed),'text/event-stream')),null);
    assert.ok(candidates(input,{error,metadata:extra,input:[extra]}));
  }
  for (const extra of vetoes) {
    assert.ok(terminalRejectionEvidence({error,...extra},true));
    const hit={error:{message:'Reached 42 model turns'},...extra};
    assert.ok(!errorDiagnostic(hit).hardTurnLimit);
    const ev={type:'event_msg',timestamp:new Date().toISOString(),payload:{type:'task_complete',error:hit}};
    assert.ok(!extractSessionErrors([ev],{sinceMs:0,nowMs:Date.now()}).errors[0]?.hardTurnLimit);
    assert.equal(imageDiagnostic(frame({type:'response.created',response:extra})+frame({type:'error',error}),'text/event-stream'),null);
  }
  assert.equal(candidates(input,{error:{message:'Image rejected'},upstream_error_message:error.message}),null);
  assert.ok(candidates(input,{error,upstream_error_message:'Image limit is 16 KiB'}));
  assert.equal(classifyMessage(failure,429).kind,'rate_limit');
});

test('compaction budgets bind to live declarations and active decisions without executing TypeScript',()=>{
 const source = [
   'export const RAPID_REFILL_TURN_WINDOW = 7;',
   'export const MAX_CONSECUTIVE_RAPID_REFILLS = 4;',
   'export const RAPID_REFILL_MIN_POST_COMPACT_SHARE = 0.57;',
   'const MIN_TURNS_BETWEEN_AUTO_COMPACT = 5;',
   'const MAX_CONSECUTIVE_AUTOCOMPACT_FAILURES = 6;',
   'export function getRapidRefillDecision(tracking,postCompactPromptTokens,autoCompactThreshold) {',
   ' const compactionLeftLittleRoom=postCompactPromptTokens===undefined || postCompactPromptTokens>=autoCompactThreshold * RAPID_REFILL_MIN_POST_COMPACT_SHARE;',
   ' const consecutiveRapidRefills=tracking?.compacted===true && tracking.turnCounter<RAPID_REFILL_TURN_WINDOW && compactionLeftLittleRoom ? (tracking.consecutiveRapidRefills ?? 0)+1:0;',
   ' return {trip: consecutiveRapidRefills >= MAX_CONSECUTIVE_RAPID_REFILLS,consecutiveRapidRefills};',
   '}',
   'function delay(tracking){return tracking?.compacted === true && tracking.turnCounter < MIN_TURNS_BETWEEN_AUTO_COMPACT;}',
   'function failure(tracking){const circuitTripped = (tracking?.consecutiveFailures ?? 0) >= MAX_CONSECUTIVE_AUTOCOMPACT_FAILURES;return circuitTripped;}',
   'throw new Error("not executable");'
 ];
 const auto=source.join('\n');
 const retry="export function getStreamTransientRetryBudgetMs(): number { const raw=parseInt(process.env.CLAUDE_STREAM_TRANSIENT_RETRY_BUDGET_MS||'',10); return Number.isFinite(raw) && raw >= 0 ? raw : 34_567; }";
 const streaming='function retry(){const budgetMs = getStreamTransientRetryBudgetMs();let waitedMs=0;const overBudget = budgetMs > 0 && waitedMs >= budgetMs; if(committedOutput || retries>=maxRetries || overBudget || budgetSpent){return;} waitedMs += delayMs;}';
 const parse=(a=auto,r=retry,s=streaming)=>parseReference('cc-haha',[a,r,s]);
 const tick=String.fromCharCode(96);
 const decoy=text=>'const note = '+tick+'outer $'+'{'+tick+'\n'+text+'\n'+tick+'}'+tick+';';
 const expected={rapidRefill:{window:7,consecutive:4,share:0.57,minTurns:5,failureLimit:6},streamWaitBudgetMs:34567};
 assert.deepEqual(parse(),expected);
 assert.deepEqual(parse('/* '+source[0]+' */\n'+decoy('ordinary text')+'\n'+auto),expected);
 for(const inert of [decoy(source[0]),'/*\n'+source[0]+'\n*/','// '+source[0],source[0]+'\n'+source[0],source[0].replace('7;', '7+1;')])
   assert.throws(()=>parse(auto.replace(source[0],()=>inert)));
 for(const changed of [auto.replace('>= MAX_CONSECUTIVE_RAPID_REFILLS','< MAX_CONSECUTIVE_RAPID_REFILLS'),
   auto.replace(source[6],'return {};\n'+source[6]),auto.replace(source[8],decoy(source[8])),
   auto.replace('return tracking?.compacted','return false && tracking?.compacted'),auto.replace('>= MAX_CONSECUTIVE_AUTOCOMPACT_FAILURES','< MAX_CONSECUTIVE_AUTOCOMPACT_FAILURES')]) assert.throws(()=>parse(changed));
 for(const bad of [decoy(retry),retry.replace('34_567','34_567 + 1'),retry.replace('const raw','return 1;const raw'),retry.replace('>= 0','< 0')]) assert.throws(()=>parse(auto,bad));
 for(const bad of [decoy(streaming),streaming.replace('>= budgetMs','< budgetMs'),streaming.replace('|| overBudget','|| !overBudget'),streaming.replace('+=','-=')]) assert.throws(()=>parse(auto,retry,bad));
 for(const bad of [streaming.replace('+= delayMs','+= delayMs*2'),streaming.replace('>= budgetMs','>= budgetMs*2'),
   streaming.replace('|| overBudget ',''),streaming.replace('getStreamTransientRetryBudgetMs();','getStreamTransientRetryBudgetMs()*2;')])
   assert.throws(()=>parse(auto,retry,bad));
 assert.throws(()=>parse(auto.replace('turnCounter < MIN_TURNS_BETWEEN_AUTO_COMPACT;', 'turnCounter < MIN_TURNS_BETWEEN_AUTO_COMPACT-1;')));
});

test('only the first live onRequest guard may authorize the internal compression marker',()=>{
 const {compressionGuardMarker}=require('./source-contract.cjs');
 const guard='if (conversationView(body,ctx?.protocol)?.segments?.some((s) => s.role === "system" && typeof s.text === "string" && s.text.includes("[contract-marker]"))) { return body; }';
 const wrap=s=>'export function onRequest(body,ctx){try{'+s+'\nreturn body;} catch(error){return;}}';
 const tick=String.fromCharCode(96);
 assert.equal(compressionGuardMarker('/* '+guard+' */\n'+wrap('/* safe */'+guard)),'[contract-marker]');
 for (const bad of [wrap('// '+guard),wrap('/* '+guard+' */'),wrap('const note='+tick+guard+tick+';'),wrap('return body;'+guard),wrap(guard.replace('if (','if (!(').replace('))) {',')))) {')),
  wrap(guard.replace('return body;','return body || {};')),wrap(guard.replace('=== "system"','!== "system"')),wrap(guard+guard),wrap('')+'\nfunction unused(body,ctx){'+guard+'}',
  'const example='+tick+'outer $'+'{'+tick+'\n'+wrap(guard)+'\n'+tick+'}'+tick+';']) assert.throws(()=>compressionGuardMarker(bad));
});

test('the local v68 filter and its package declarations identify the same build',()=>{
 const {FILTER_VERSION}=require('./proxy.cjs');
 const pkg=require('./package.json'), lock=require('./package-lock.json');
 assert.equal(FILTER_VERSION,68);
 assert.equal(pkg.version,'12.28.0');assert.equal(lock.version,pkg.version);assert.equal(lock.packages[''].version,pkg.version);
});
