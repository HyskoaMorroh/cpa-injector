'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {foldRejectedItems,turnLimitError,planLocalWindow}=require('./turn-window.cjs');
const turns=()=>[
 {type:'message',role:'system',content:'system rules'},
 {type:'message',role:'developer',content:'developer rules'},
 {type:'message',role:'user',content:'u1'},
 {type:'function_call',call_id:'call-a',name:'shell',arguments:'{}'},
 {type:'function_call_output',call_id:'call-a',output:'real result'},
 {type:'message',role:'assistant',content:'a1'},
 {type:'message',role:'user',content:'u2'},
 {type:'message',role:'assistant',content:'a2'},
 {type:'message',role:'user',content:'u3'},
 {type:'message',role:'assistant',content:'a3'},
 {type:'message',role:'user',content:'u4'},
 {type:'message',role:'assistant',content:'a4'},
];
test('explicit item rejection folds whole turns, retains system rules and latest turn',()=>{
 const input=turns();const result=foldRejectedItems({model:'m',input},9);
 assert.ok(result);assert.ok(result.input.length<=9);assert.equal(result.input[0],input[0]);assert.equal(result.input[1],input[1]);
 assert.equal(result.input.at(-2).content,'u4');assert.equal(result.input.at(-1).content,'a4');
 const serialized=JSON.stringify(result.input);assert.match(serialized,/real result|last tool result/);assert.match(serialized,/\[turn-window\] Earlier turns were compressed by magpie|\[turn-window\] Earlier messages/);
 assert.ok(!result.input.some(x=>x.call_id==='call-a'));assert.ok(!serialized.includes('fakeCallResult'));
});
test('unsafe, opaque, multimodal and stateful bodies remain unchanged',()=>{
 for(const body of [
  {input:[...turns(),{type:'input_image',image_url:'data:image/png;base64,abc'}]},
  {input:[...turns(),{type:'reasoning',encrypted_content:'opaque'}]},
  {input:[...turns(),{type:'item_reference',id:'r'}]},
  {input:[...turns()],previous_response_id:'r'},
  {input:[...turns()],store:true},
  {input:[{role:'developer',content:'keep'},{role:'user',content:'only'}]},
 ]){const before=JSON.stringify(body);assert.equal(foldRejectedItems(body,4),null);assert.equal(JSON.stringify(body),before);}
});
test('turn-limit patterns keep unrelated token limits out of the learner',()=>{
 assert.equal(turnLimitError({error:{code:'session_turn_limit_exceeded',message:'session reached 105 model turns'}}).limit,105);
 assert.equal(turnLimitError({error:{message:'conversation has reached 93 turns'}}).limit,93);
 assert.equal(turnLimitError({error:{message:'token rate limit reached 105'}}),null);
 assert.equal(turnLimitError({error:{message:'model name x-105 has 99 tokens'}}),null);
  assert.deepEqual(turnLimitError({error:{message:'This conversation has reached 1000 turns'}}),
    {limit:1000,code:'turn_limit',countBy:'assistant'});
  assert.deepEqual(turnLimitError({error:{code:'session_turn_limit_exceeded',max_turns:1000}}),
    {limit:1000,code:'turn_limit',countBy:'assistant'});
  assert.deepEqual(turnLimitError({error:{message:'本会话累计调用已达 105 次上限'}}),
    {limit:105,code:'turn_limit',countBy:'assistant'});
  assert.equal(turnLimitError({error:{message:'maximum of 105 turns per day'}}),null);
  assert.equal(turnLimitError({error:{message:'maximum of 105 model turns per day'}}),null);
});

test('rejected model-turn folding counts complete tool-heavy replies and preserves excerpt opt-out',()=>{
  const input=[{type:'message',role:'system',content:'rules'},
    {type:'message',role:'user',content:'question one'},
    {type:'message',role:'user',content:'question two'},
    {type:'message',role:'user',content:'question three'}];
  for(let i=0;i<105;i++)input.push({type:'function_call',call_id:'call-'+i,name:'tool',arguments:'{}'},
    {type:'function_call_output',call_id:'call-'+i,output:'result-'+i},
    {type:'message',role:'assistant',content:'reply-'+i});
  const body={model:'m',input};
  const byUser=planLocalWindow(body,{enabled:true,limit:53,countBy:'user',mergeOriginal:true,allowExcerpts:false,digestBudget:60000});
  assert.equal(byUser,null,'three user messages cannot meet a 53-turn model limit');
  const folded=planLocalWindow(body,{enabled:true,limit:53,countBy:'assistant',mergeOriginal:true,allowExcerpts:false,digestBudget:60000});
  assert.ok(folded);assert.equal(folded.mode,'verbatim');assert.ok(folded.input.length<input.length);
  const serialized=JSON.stringify(folded.input);
  assert.match(serialized,/call-104/);assert.match(serialized,/result-104/);assert.match(serialized,/reply-104/);
  const calls=folded.input.filter(item=>item.type==='function_call').map(item=>item.call_id);
  const outputs=folded.input.filter(item=>item.type==='function_call_output').map(item=>item.call_id);
  assert.deepEqual(calls,outputs);assert.ok(calls.length<105);
  assert.equal(JSON.stringify(input).includes('Earlier turns were compressed by magpie'),false);
});

test('quality seed mode is opt-in and preserves the original request when thresholds are met',async()=>{
 const config=await import('./turn-window/provider-config.mjs');
 const quality=await import('./turn-window/turn-window-provider.mjs');
 assert.equal(config.normalizeChannelConfig({}).qualitySeedEnabled,false);
 assert.equal(config.normalizeChannelConfig({qualitySeedEnabled:true}).qualitySeedEnabled,true);
 const originalItem={type:'message',role:'user',content:[{type:'input_text',text:'real current request'}]};
 const original={model:'provider/model',input:[originalItem],max_output_tokens:64};
 const protectedRequest=quality.applyQualityProtection('responses',original,{
  minUserTurns:2,minAssistantTurns:1,maxAssistantTurns:2,minToolCalls:1,minOutputTokens:512
 });
 assert.deepEqual(protectedRequest.added,['system','tools']);
 assert.equal(protectedRequest.budgetChanged,true);
 assert.equal(protectedRequest.body.instructions,'You are a helpful coding assistant.');
 assert.equal(protectedRequest.body.max_output_tokens,512);
 assert.equal(protectedRequest.seeded,true);
 assert.equal(protectedRequest.body.input.at(-1),originalItem);
 assert.equal(protectedRequest.after.user,2);
 assert.equal(protectedRequest.after.assistant,1);
 const call=protectedRequest.body.input.find(item=>item.type==='function_call');
 assert.ok(call);
 assert.match(call.call_id,/^quality_seed_[0-9a-f-]+_1$/);
 const alreadyComplete={model:'provider/model',instructions:'keep',tools:[{type:'function',name:'shell',parameters:{type:'object'}}],
  input:[{type:'message',role:'user',content:'u1'},{type:'message',role:'assistant',content:'a1'}],max_output_tokens:512};
 const noChange=quality.applyQualityProtection('responses',alreadyComplete,{
  minUserTurns:1,minAssistantTurns:1,maxAssistantTurns:2,minToolCalls:0,minOutputTokens:512
 });
 assert.equal(noChange.body,alreadyComplete);
 assert.equal(noChange.seeded,false);
});

test('quality seed mode emits protocol-native tool history for Chat and Anthropic requests',async()=>{
 const {applyQualityProtection}=await import('./turn-window/turn-window-provider.mjs');
 const limits={minUserTurns:2,minAssistantTurns:1,maxAssistantTurns:2,minToolCalls:1,minOutputTokens:0};
 const chat=applyQualityProtection('chat',{messages:[{role:'user',content:'actual'}]},limits).body;
 assert.ok(chat.tools[0].function.name);
 assert.ok(chat.messages.some(item=>Array.isArray(item.tool_calls)));
 assert.ok(chat.messages.some(item=>item.role==='tool'));
 const anthropic=applyQualityProtection('anthropic',{messages:[{role:'user',content:'actual'}]},limits).body;
 assert.ok(Array.isArray(anthropic.system) || typeof anthropic.system==='string');
 assert.ok(anthropic.tools[0].input_schema);
 assert.ok(anthropic.messages.some(item=>Array.isArray(item.content) && item.content.some(part=>part.type==='tool_use')));
 assert.ok(anthropic.messages.some(item=>Array.isArray(item.content) && item.content.some(part=>part.type==='tool_result')));
});

test('both folding paths reject incomplete, duplicate, mismatched and opaque transactions anywhere',()=>{
 const {planLocalWindow}=require('./turn-window.cjs');
 for(const mutate of [x=>x.splice(4,1),x=>x.splice(3,1),x=>x[4].type='custom_tool_call_output',
   x=>x.push(x[3],x[4]),x=>x.push({...x[3],call_id:'pending'}),x=>x.at(-1).content=[{type:'input_image'}],
   x=>x[0].content=[{type:'input_file'}],x=>x[4].output={nested:true},x=>x[2].content=[null]]){
   const input=turns();mutate(input);const before=JSON.stringify(input);
   assert.equal(foldRejectedItems({input},9),null);
   assert.equal(planLocalWindow({input},{enabled:true,limit:2}),null);
   assert.equal(JSON.stringify(input),before);
 }
 assert.ok(foldRejectedItems({input:turns()},9,null));
});

test('custom tools retain name, arguments and real result without invented assistant acknowledgements',()=>{
 const input=turns(); input[3]={type:'custom_tool_call',name:'customEditor',call_id:'call-a',input:'original-arguments'};
 input[4]={type:'custom_tool_call_output',call_id:'call-a',output:'real-custom-result'};
 const before=JSON.stringify(input);
 for(const result of [foldRejectedItems({input},9,{enabled:false,allowExcerpts:false}),
   require('./turn-window.cjs').planLocalWindow({input},{enabled:true,limit:3,allowExcerpts:true})]){
  assert.ok(result); const all=JSON.stringify(result.input);
  assert.match(all,/customEditor/);assert.match(all,/real-custom-result/);assert.match(all,/original-arguments/);
  assert.equal(result.mode,'verbatim');assert.doesNotMatch(all,/Understood\. I will continue/);
 }
 assert.equal(JSON.stringify(input),before);
});
test('item rejection respects disabled excerpts and counts partial excerpts when opt-in',()=>{
 const input=turns();input[4].output='result'.repeat(2000);
 for (const opts of [{},{enabled:false},{allowExcerpts:0},{allowExcerpts:false}]) {
   assert.equal(foldRejectedItems({input},9,{digestBudget:700,...opts}),null);
 }
 const result=foldRejectedItems({input},9,{digestBudget:700,allowExcerpts:true});
 assert.equal(result.mode,'excerpts');assert.ok(result.partial>0);assert.match(JSON.stringify(result.input),/excerpt/i);
});

async function isolatedProvider(t,respond,settings={},catalog=()=>Response.json({data:[{id:'test/m'}]})){
 const fs=require('node:fs'),path=require('node:path');
 const home=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'cpa-window-'));
 t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
 const baseURL='http://127.0.0.1:3425/v1';
 fs.writeFileSync(path.join(home,'config.json'),JSON.stringify({gatewayURL:baseURL,defaults:{mergeOriginal:true,summaryOn:false,limit:3,...settings}}));
 const posts=[];
 const {createTurnWindowPlugin}=await import('./turn-window/turn-window-provider.mjs');
 const plugin=await createTurnWindowPlugin({home,env:{TURN_WINDOW_GATEWAY_URL:baseURL},disableService:true,fetch:async(url,init)=>{
   if(init?.method!=='POST')return catalog();
   posts.push({url:String(url),signal:init.signal,body:JSON.parse(init.body)});
   return respond(posts.length,posts.at(-1));
 }})();
 const api=await plugin.auth.loader(async()=>({type:'api',baseURL}));
 return {posts,send:(body,path='/responses',signal)=>api.fetch(baseURL+path,{method:'POST',body:JSON.stringify({model:'test/m',...body}),signal})};
}
function failureFrame(data){return new Response('event: response.failed\ndata: '+JSON.stringify({type:'response.failed',...data})+'\n\n',{headers:{'content-type':'text/event-stream'}});}
test('large session ceilings do not absorb quota, authentication or interval limits',()=>{
 const hint='This conversation has reached 1000 turns';
 for(const code of ['invalid_api_key','authentication_error','insufficient_quota','billing_hard_limit_reached','rate_limit_exceeded','permission_denied']) {
   assert.equal(turnLimitError({error:{code,message:hint}}),null,code);
 }
 for(const prefix of ['daily quota','every 24 hours','per day','每 24 小时','每天','每分钟','余额不足','认证失败','每日用量']) {
   assert.equal(turnLimitError({error:{message:prefix+' '+hint}}),null,prefix);
 }
 assert.equal(turnLimitError({error:{code:'max_turns_exceeded',max_turns:100001}}),null);
 assert.equal(turnLimitError({error:{code:'max_turns_exceeded',max_turns:1000}}).limit,1000);
});
test('standalone turn retry leaves terminal HTTP and SSE failures intact, including Retry-After',async t=>{
 const input=Array.from({length:10},(_,i)=>[{role:'user',content:'u'+i},{role:'assistant',content:'a'+i}]).flat();
 const settings={limit:40,retryOnLimit:true,maxRetries:2};
 for (const stream of [false,true]) {
   for (const [code,message,delay] of [['invalid_api_key','This conversation has reached 5 turns'],['rate_limit_exceeded','maximum of 5 turns'],
       ['max_turns_exceeded','maximum of 5 turns','10'],['max_turns_exceeded','每 24 小时最多 5 轮'],['session_turn_limit_exceeded','maximum of 5 turns']]) {
     const {send,posts}=await isolatedProvider(t,()=>{
       const error={code,message};
       const r=stream?failureFrame({error}):Response.json({error},{status:400});
       if(delay)r.headers.set('retry-after',delay);
       return r;
     },settings);
     const res=await send({input,stream});
     assert.equal(posts.length,1,code+' / '+stream);
     assert.equal(res.status,stream?200:400);
     assert.ok((await res.text()).includes(message));
   }
   const {send,posts}=await isolatedProvider(t,n=>{
     if(n>1)return Response.json({ok:true});
     const error={code:'max_turns_exceeded',max_turns:5};
     return stream?failureFrame({error}):Response.json({error},{status:400});
   },settings);
   const res=await send({input,stream});
   assert.equal(posts.length,2);
   assert.ok(posts[1].body.input.length<input.length);
   assert.deepEqual(posts[1].body.input.slice(-2),input.slice(-2));
   assert.equal((await res.json()).ok,true);
 }
});
test('standalone provider preserves referenced, incomplete, encrypted and multimodal histories and implements verbatim',async t=>{
 const {send,posts}=await isolatedProvider(t,()=>Response.json({ok:true}));
 const items=Array.from({length:8},(_,i)=>[{role:'user',content:'u'+i},{role:'assistant',content:'a'+i}]).flat();
 for(const extra of [{type:'item_reference',id:'r'},{type:'function_call',call_id:'x',name:'x'},{type:'reasoning',encrypted_content:'opaque'},
    {role:'user',content:[{type:'input_image',image_url:'test'}]}]){
   const input=[items[0],extra,...items.slice(1)];await send({input});assert.deepEqual(posts.at(-1).body.input,input);
 }
 await send({input:items});const folded=posts.at(-1).body.input;
 assert.ok(folded.length<items.length);assert.match(JSON.stringify(folded),/verbatim/);assert.deepEqual(folded.slice(-2),items.slice(-2));
});
test('standalone compact never falls through to ordinary POST or discards a terminal refusal',async t=>{
 for(const data of [{error:{code:'usage_limit_reached'}},{response:{item:{type:'web_search_call'},error:{code:'server_error'}}},
 {response:{output_text:'generated',error:{code:'server_error'}}},{error:{code:'server_error'}}]){
   const {send,posts}=await isolatedProvider(t,()=>failureFrame(data));
   const res=await send({input:[{type:'compaction_trigger'}],stream:true});
   assert.equal(posts.length,1);assert.match(await res.text(),/response.failed/);
 }
 const fail=new Error('offline');const {send,posts}=await isolatedProvider(t,()=>{throw fail;});
 await assert.rejects(send({input:[{type:'compaction_trigger'}]}),err=>err===fail);assert.equal(posts.length,1);
});
test('explicit compact respects state, quotas, authentication, aborts and prompt boundaries',async t=>{
 const settings={summaryModel:'test/alternative',compactionPromptEnabled:true,compactionPrompt:'custom-summary'};
 const marker='You are a context summarization agent.';
 const input=[{role:'user',content:marker},{type:'function_call',name:'f',call_id:'x',arguments:marker},{type:'function_call_output',call_id:'x',output:marker},{type:'compaction_trigger'}];
 for(const status of [401,403,429,503]){
   const {send,posts}=await isolatedProvider(t,()=>Response.json({error:{code:'subscription_sharing_usage_limit_exceeded'}},{status}),settings);
   const res=await send({input},'/responses/compact');assert.equal(res.status,status);assert.equal(posts.length,1);
   assert.deepEqual(posts[0].body.input.slice(0,3),input.slice(0,3));assert.match(JSON.stringify(posts[0].body.input.at(-1)),/custom-summary/);
 }
 const {send,posts}=await isolatedProvider(t,()=>failureFrame({error:{code:'server_error'}}),settings);
 await send({store:true,input});assert.equal(posts.length,1);assert.deepEqual(posts[0].body.input,input);
 await assert.rejects(send({input},'/responses',AbortSignal.abort()));assert.equal(posts.length,1);
});
test('configured compact fallback uses one deadline and returns last true failure',async t=>{
 const {send,posts}=await isolatedProvider(t,n=>failureFrame({error:{code:'server_error',message:'failure-'+n}}),{summaryModel:'test/alternative'});
 const res=await send({input:[{type:'compaction_trigger'}]});
 assert.equal(posts.length,2);assert.equal(posts[1].body.model,'test/alternative');assert.equal(posts[0].signal,posts[1].signal);assert.match(await res.text(),/failure-2/);
});

test('cold compact fallback waits for catalog and skips incompatible provider endpoints',async t=>{
 const {promise:catalog,resolve:openCatalog}=Promise.withResolvers();
 const {promise:original,resolve:firstPosted}=Promise.withResolvers();
 t.after(()=>openCatalog(Response.json({data:[]})));
 const {send,posts}=await isolatedProvider(t,n=>{
   if(n===1)firstPosted();
   return failureFrame({error:{code:'server_error',message:'failure-'+n}});
 },{summaryModel:'test/chat-only',summaryFallbackModels:['test/responses']},()=>catalog);
 const response=send({input:[{type:'compaction_trigger'}]});
 await original; await new Promise(resolve=>setImmediate(resolve));
 assert.deepEqual(posts.map(p=>p.body.model),['test/m']);
 openCatalog(Response.json({data:[{id:'test/chat-only',native_endpoints:['/v1/chat/completions']},
   {id:'test/responses',native_endpoints:['/v1/responses']}]}));
 const res=await response;
 assert.deepEqual(posts.map(p=>p.body.model),['test/m','test/responses']);
 assert.equal(posts[0].signal,posts[1].signal);assert.match(await res.text(),/failure-2/);
});

test('compact catalog outage keeps the original error and does not try an unverified fallback',async t=>{
 const {send,posts}=await isolatedProvider(t,()=>Response.json({error:{code:'server_error',message:'original-failure'}},{status:503}),
   {summaryModel:'test/alternative'},()=>new Response(null,{status:502}));
 const res=await send({input:[{type:'compaction_trigger'}]});
 assert.equal(posts.length,1);assert.equal(res.status,503);assert.match(await res.text(),/original-failure/);
});

test('canceling a compact while catalog is in flight does not dispatch a fallback',async t=>{
 const {promise:catalog,resolve:openCatalog}=Promise.withResolvers();
 const {promise:original,resolve:firstPosted}=Promise.withResolvers();
 t.after(()=>openCatalog(Response.json({data:[]})));
 const ctrl=new AbortController();
 const {send,posts}=await isolatedProvider(t,()=>{firstPosted();return failureFrame({error:{code:'server_error'}});},
   {summaryModel:'test/alternative'},()=>catalog);
 const response=send({input:[{type:'compaction_trigger'}]},'/responses',ctrl.signal);
 await original;await new Promise(resolve=>setImmediate(resolve));ctrl.abort();
 await assert.rejects(response,{name:'AbortError'});assert.equal(posts.length,1);
});

test('lossless emergency transcript preserves visible messages and tool records without metadata',()=>{
 const input=[
  {type:'message',role:'system',content:'system rule'},
  {type:'message',role:'developer',content:'developer rule'},
 ];
 for(let i=0;i<5;i++){
  input.push({type:'message',role:'user',id:`u${i}`,status:'completed',
    content:[{type:'input_text',text:`VISIBLE-USER-${i}`,annotations:[]}]});
  input.push({type:'message',role:'assistant',id:`a${i}`,status:'completed',
    content:[{type:'output_text',text:`VISIBLE-ASSISTANT-${i}`,annotations:[{type:'x'}]}]});
  input.push({type:'function_call',id:`fc${i}`,call_id:`call-${i}`,name:'shell',
    arguments:`{"cmd":"echo ${i}"}`,status:'completed'});
  input.push({type:'function_call_output',id:`fco${i}`,call_id:`call-${i}`,
    output:`VISIBLE-TOOL-${i}`,status:'completed'});
 }
 input.push({type:'message',role:'user',id:'ulast',content:'LATEST-USER'});
 input.push({type:'message',role:'assistant',id:'alast',content:'LATEST-ASSISTANT'});
 const before=JSON.stringify(input);
 const result=foldRejectedItems({model:'m',input},10,{allowExcerpts:true,losslessTranscript:true});
 assert.ok(result);
 assert.equal(result.mode,'verbatim');
 assert.equal(result.omitted,0);
 assert.equal(result.partial,0);
 assert.ok(result.input.length<=10);
 assert.deepEqual(result.input[0],input[0]);
 assert.deepEqual(result.input[1],input[1]);
 assert.equal(result.input.at(-2).content,'LATEST-USER');
 assert.equal(result.input.at(-1).content,'LATEST-ASSISTANT');
 const all=JSON.stringify(result.input);
 for(let i=0;i<5;i++){
  assert.match(all,new RegExp(`VISIBLE-USER-${i}`));
  assert.match(all,new RegExp(`VISIBLE-ASSISTANT-${i}`));
  assert.match(all,new RegExp(`VISIBLE-TOOL-${i}`));
  assert.match(all,new RegExp(`call-${i}`));
  assert.match(all,new RegExp(`echo ${i}`));
 }
 assert.match(all,/Earlier turns are supplied as quoted history/);
 assert.doesNotMatch(all,/excerpts only, details may be missing/);
 assert.equal(JSON.stringify(input),before,'the folding helper must not mutate the source request');
});


test('quality controls accept explicit booleans and only inherit validated defaults',async()=>{
 const {normalizeChannelConfig}=await import('./turn-window/provider-config.mjs');
 const enabled=normalizeChannelConfig({qualityGuard:true,qualitySeedEnabled:true,summaryOn:true,summaryBackground:true,compactionPromptEnabled:true});
 for(const key of ['qualityGuard','qualitySeedEnabled','summaryOn','summaryBackground','compactionPromptEnabled']) {
  assert.equal(normalizeChannelConfig({},enabled)[key],true);
  for(const value of ['false','true','0',0,1,[],{},null,false]) {
   assert.equal(normalizeChannelConfig({[key]:value},enabled)[key],false,key+' '+String(value));
   assert.equal(normalizeChannelConfig({},{...enabled,[key]:value})[key],false,key+' inherited '+String(value));
  }
 }
});

test('quality diagnostics count a string input once without collecting the text or changing budgets',async()=>{
 const {qualityDiagnostics}=require('./turn-window.cjs');
 const {applyQualityProtection}=await import('./turn-window/turn-window-provider.mjs');
 const body=Object.freeze({model:'test/m',input:'  real string input  ',max_output_tokens:7});
 const diagnostics=qualityDiagnostics(body,{qualityGuard:true,qualityMinUserTurns:1});
 assert.deepEqual(diagnostics.counts,{user:1,assistant:0});assert.ok(!diagnostics.missing.includes('user_min'));
 assert.doesNotMatch(JSON.stringify(diagnostics),/real string input/);
 assert.equal(qualityDiagnostics({...body,input:'  '},{qualityGuard:true}).counts.user,0);
 assert.equal(qualityDiagnostics({...body,previous_response_id:'x'},{qualityGuard:true}),null);
 const result=applyQualityProtection('responses',body,{minUserTurns:1,minAssistantTurns:0,minToolCalls:0,minOutputTokens:0});
 assert.equal(result.before.user,1);assert.equal(result.seeded,false);assert.equal(result.body.input,body.input);
 assert.equal(body.max_output_tokens,7);
});

test('standalone quality protection preserves bound, opaque and incomplete tool requests',async t=>{
 const {applyQualityProtection}=await import('./turn-window/turn-window-provider.mjs');
 const safe=[{role:'user',content:'actual'}];
 const opts={qualitySeedEnabled:true,qualityGuard:true,qualityMinOutputTokens:512};
 for(const patch of [{store:true},{background:true},{previous_response_id:'p'},{conversation:'c'},
    {input:[{type:'item_reference',id:'ref'}]},{input:[{type:'reasoning',encrypted_content:'fixture'}]},
    {input:[{type:'function_call',call_id:'c',name:'f',arguments:'{}'}]},
    {input:[{type:'message',role:'user',content:[{type:'input_image',image_url:'data:image/png;base64,QQ=='}]}]}]) {
  const body={input:safe,max_output_tokens:7,...patch};
  const result=applyQualityProtection('responses',body,{minOutputTokens:512});
  assert.equal(result.body,body);assert.equal(result.budgetChanged,false);assert.equal(result.seeded,false);
  assert.deepEqual(result.added,[]);
  const {send,posts}=await isolatedProvider(t,()=>Response.json({ok:true}),opts);
  await (await send(body)).text();assert.equal(posts.length,1);assert.equal(posts[0].body.max_output_tokens,7);
  assert.equal(posts[0].body.tools,undefined);assert.deepEqual(posts[0].body.input,body.input);
 }
 for(const [protocol,body] of [['chat',{messages:[{role:'assistant',tool_calls:[{id:'pending'}]}]}],
    ['anthropic',{messages:[{role:'assistant',content:[{type:'tool_use',id:'pending'}]}]}]]) {
  assert.equal(applyQualityProtection(protocol,body,{minOutputTokens:512}).body,body);
 }
});


test('turn panel roundtrips hidden and inherited settings and retains custom presets',async()=>{
 const vm=require('node:vm');const fs=require('node:fs');
 const source=fs.readFileSync(require.resolve('./turn-window/page/ui.js'),'utf8');
 const config=await import('./turn-window/provider-config.mjs');
 const saved=config.normalizeConfig({proxyAll:true,enabledChannels:['inherited','one'],defaults:{limit:42,summaryBackground:false,contextTokens:22222},
  channels:{one:{enabled:true,contextTokens:9000,summaryBackground:false,summaryOn:true,summaryTimeoutMs:8888,summaryMinTurns:9,
   pinFirst:false,mergeOriginal:true,digestChars:222,digestBudget:3456,toolHead:66,summaryFallbackModels:['fallback'],compactionPresets:['custom','concise']},
   off:{enabled:false}}});
 const box=vm.createContext({window:{},document:{getElementById:()=>({value:''}),addEventListener(){}},cfg:config.publicConfigOf(saved)});
 vm.runInContext(source.slice(0,source.indexOf('\nbindTabs();'))+'\ncurrentConfig=cfg;hydrateAdded();',box);
 const collect=()=>JSON.parse(vm.runInContext('JSON.stringify(collectPayload())',box));
 const before=collect();assert.equal(before.proxyAll,true);assert.deepEqual(before.enabledChannels,saved.enabledChannels);
 assert.deepEqual(before.channels,saved.channels);assert.equal(vm.runInContext("addedChannels.get('inherited').limit",box),42);
 vm.runInContext("addedChannels.get('one').maxRetries=6",box);
 const edited=collect();assert.deepEqual(edited.channels.one,{...saved.channels.one,maxRetries:6});
 assert.ok(!('inherited' in edited.channels));assert.ok(!('gatewayKey' in edited));
 vm.runInContext("addedChannels.get('inherited').limit=28;addedChannels.delete('off');addedChannels.get('one').enabled=false",box);
 const changed=collect();assert.deepEqual(changed.enabledChannels,['inherited']);assert.ok(!('off' in changed.channels));
 assert.equal(changed.channels.inherited.contextTokens,22222);assert.equal(changed.channels.inherited.limit,28);
 assert.equal(changed.channels.one.summaryBackground,false);assert.deepEqual(changed.channels.one.compactionPresets,['custom','concise']);
});


test('turn panel only clears saved authentication on an explicit request and never exposes its value',async t=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
 const home=fs.mkdtempSync(path.join(os.tmpdir(),'turn-config-synthetic-'));
 t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
 const {createConfigStore,publicConfigOf}=await import('./turn-window/provider-config.mjs');
 const store=createConfigStore(home);store.save({gatewayKey:'fixture-one'});
 assert.equal(publicConfigOf(store.load()).gatewayKey,'');
 assert.equal(store.save({clearGatewayKey:'false'}).gatewayKey,'fixture-one');
 assert.equal(store.save({clearGatewayKey:true}).gatewayKey,'');
 assert.equal(store.save({clearGatewayKey:true,gatewayKey:'fixture-two'}).gatewayKey,'fixture-two');
 assert.equal(store.save({gatewayKey:''}).gatewayKey,'fixture-two');
});

test('turn panel describes real quality and compaction events with a fixed vocabulary',()=>{
 const vm=require('node:vm');const fs=require('node:fs');
 const source=fs.readFileSync(require.resolve('./turn-window/page/ui.js'),'utf8');
 const box=vm.createContext({window:{},document:{addEventListener(){}}});
 vm.runInContext(source.slice(0,source.indexOf('\nbindTabs();')),box);
 for(const [kind,pattern] of [['quality_check',/质量检查.*用户 1.*工具/],['quality_defaults_added',/默认项/],
     ['quality_output_budget',/输出.*77/],['quality_seeded',/模拟.*用户 1.*助手 2/],['compaction',/压缩.*失败/],['unknown',/未知/]]) {
  const detail=box.describeTurnActivity({kind,ok:false,min:77,tools:1,missing:['tools','fixture-private'],added:['system','fixture-private'],
   counts:{user:1,assistant:0},before:{user:1,assistant:1},after:{user:2,assistant:2}});
  assert.match(detail,pattern);assert.doesNotMatch(detail,/fixture-private|object Object|undefined|预防性折叠/);
 }
});


test('quality protection never assigns command arguments to an incompatible existing tool',async()=>{
 const {applyQualityProtection}=await import('./turn-window/turn-window-provider.mjs');
 const limits={minUserTurns:2,minAssistantTurns:2,maxAssistantTurns:4,minToolCalls:1,minOutputTokens:512};
 const schema={type:'object',properties:{a:{type:'number'}},required:['a'],additionalProperties:false};
 const user={role:'user',content:'actual'};
 for(const [protocol,body] of [
   ['responses',{input:[user],tools:[{type:'function',name:'sum',parameters:schema}],max_output_tokens:12}],
   ['responses',{input:'actual',tools:[{type:'web_search'}]}],
   ['chat',{messages:[user],tools:[{type:'function',function:{name:'sum',parameters:schema}}]}],
   ['anthropic',{messages:[user],tools:[{name:'sum',input_schema:schema}]}],
   ['responses',{input:'actual',tools:[{type:'function',name:'shell',parameters:{...schema,properties:{command:{type:'string'},a:{type:'number'}}}}]}],
   ['responses',{input:'actual',tools:[{type:'function',name:'shell',parameters:{type:'object',properties:{command:{type:'string',enum:['allow']}}}}]}]
 ]) {
   const before=JSON.stringify(body);
   const result=applyQualityProtection(protocol,body,limits);
   assert.equal(result.seeded,false);assert.equal(result.body,body);assert.equal(JSON.stringify(result.body),before);
   assert.equal(result.budgetChanged,false);assert.deepEqual(result.added,[]);
 }
});
