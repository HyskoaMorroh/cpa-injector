'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {summarize} = require('./diagnose.cjs');
const line = (event, requestId = 1, data = {}) => JSON.stringify({time:'2026-01-01T00:00:00Z', event, requestId, ...data});
const start = (id, maxOutputTokens) => line('request-started', id, {maxOutputTokens});
const finish = (id, outcome) => line('request-finished', id, {outcome});

test('join only within a process, separate open, repeated and canceled requests', async () => {
  const data = ['bad JSON', 'null', start(1), line('retry-dispatched'), line('listening'), finish(1,'success'),
    start(1), start(1), line('retry-dispatched'), line('retry-accepted'), finish(1,'canceled'),
    start(2), line('retry-dispatched',2), line('retry-dispatched',2), finish(2,'success'), start(3)];
  const all = await summarize(data);
  assert.deepEqual([all.started,all.unmatched,all.unfinished,all.canceled,all.retried,all.recovered], [5,1,3,1,3,1]);
  const last = await summarize(data,0,true);
  assert.deepEqual([last.started,last.retried,last.unfinished,last.success,last.failed],[4,2,2,1,0]);
  assert.equal((await summarize(data,Date.parse('2026-01-02'))).started,0);
});

test('incomplete matches the actual request budget without storing payloads or assuming a default', async () => {
  const data = [start(1,17),start(2,null),start(3),line('retry-dispatched'),
    line('response-incomplete',2,{reason:'max_output_tokens',reportedBudget:12,usage:{output_tokens:12}}),
    line('response-incomplete',1,{reason:'max_output_tokens',usage:{output_tokens:17},modelMatches:false}),
    line('response-incomplete',1,{reason:'max_output_tokens'}),
    line('response-incomplete',3,{reason:'max_output_tokens',text:'do-not-retain'}),
    finish(1,'failed'),finish(2,'failed'),finish(3,'failed')];
  const r=await summarize(data);
  assert.deepEqual([r.incomplete,r.maxOutput,r.explicit,r.absent,r.unknown,r.equalOutput,r.differentModel,r.recovered],[3,3,1,1,1,2,1,0]);
  assert.ok(!JSON.stringify(r).includes('do-not-retain'));
});

test('transport failure stages are counted per event and exhaustion per request',async()=>{
  const r=await summarize([start(1),line('transport-error',1,{code:'ECONNRESET',stage:'before-headers'}),
    line('transport-error',1,{stage:'before-output'}),line('transport-error',1,{code:'stream_closed_after_forward',stage:'after-output'}),
    line('retry-exhausted'),line('retry-exhausted',1,{errorCode:'request_deadline'}),finish(1,'failed')]);
  assert.deepEqual([r.beforeHeaders,r.afterHeaders,r.afterOutput,r.resets,r.exhausted,r.deadlines],[1,1,1,1,1,1]);
});

test('one pass matches separate summaries across restarts and separates observed budgets', async () => {
  const events = [start(9), line('listening'), start(1), line('listening')];
  for (const [id, requested, reportedBudget, output_tokens] of [
    [1, 40, 20, 20], [2, 30, 50, 32], [3, null, 14, 16], [4, 0, -1, 0], [5, 12, null, 12]
  ]) events.push(start(id, requested), line('response-incomplete', id,
    {reason:'max_output_tokens', reportedBudget, usage:{output_tokens}}),finish(id,'failed'));
  const {metrics, current} = await summarize(events, 0, false, true);
  assert.deepEqual(metrics, await summarize(events));
  assert.deepEqual(current, await summarize(events, 0, true));
  assert.deepEqual([current.reported, current.reduced, current.increased, current.reportedOnly,
    current.noBudget, current.belowBudget, current.equalOutput, current.aboveBudget], [3,1,1,1,1,1,2,1]);
});

test('transport events are distinct from impacted requests and cross-run reuse',async()=>{
 const reset=()=>line('transport-error',1,{code:'ECONNRESET',stage:'before-headers',connectionPhase:'tls'});
 const events=[start(1),reset(),reset(),line('retry-dispatched'),line('retry-accepted'),finish(1,'success'),line('listening'),
   start(1),reset(),line('retry-exhausted'),line('retry-exhausted'),finish(1,'failed'),start(1),reset(),finish(1,'canceled')];
 const {metrics:m,current:c}=await summarize(events,0,false,true);
 assert.deepEqual([m.transportEvents,m.transportRequests,m.transportRecovered,m.transportExhausted,m.transportCanceled,m.transportFailed],[4,3,1,1,1,1]);
 assert.deepEqual([c.transportEvents,c.transportRequests,c.transportRecovered,c.tlsFailures],[2,2,0,2]);
});

test('attribute planned, reactive and token refusals to registered requests only',async()=>{
 const data=[start(1),line('compression-applied',1,{savedBytes:500,ccrReplacements:3}),
  line('context-guard-input-trimmed',1,{planned:true,partial:true,omitted:1}),
  line('context-guard-input-trimmed',1,{retry:1,partial:3,omitted:2}),line('context-guard-token-rejected'),finish(1,'failed'),
  line('context-guard-token-rejected'),start(2),line('compression-skipped',2),finish(2,'success')];
 const m=await summarize(data);
 assert.deepEqual([m.compressed,m.compressionSkipped,m.savedBytes,m.ccrReplacements,m.plannedTrims,m.reactiveTrims,m.itemTrims,m.partialTrims,m.partialCount,m.omitted,m.tokenCaps],[1,1,500,3,1,1,2,2,3,3,1]);
});

test('524 and retry stops count dispatches rather than plans across runs without echoing payloads', async () => {
  const wait = {waitBudgetExceeded:true, retries:0, plannedWaitMs:121000, serverFloorMs:120000,
    remainingWaitMs:120000, outageExtraMs:0, debug:'private-detail'};
  const logs = [start(1),line('upstream-http-error',1,{status:524}),line('http-error',1,{status:524}),
    line('retry-exhausted',1,wait),line('retry-exhausted',1,wait),finish(1,'failed'),line('listening'),
    start(1),line('http-error',1,{status:524}),line('retry-scheduled'),line('retry-dispatched'),finish(1,'success'),
    start(2),line('retry-exhausted',2,{deadline:true,retries:0}),finish(2,'failed'),
    start(3),line('retry-exhausted',3,{retries:2,maxRetries:20,kindRetries:2,maxKindRetries:2}),finish(3,'failed'),
    start(4),line('retry-exhausted',4),finish(4,'failed'),
    start(5),line('retry-exhausted',5,{...wait,serverFloorMs:120001}),finish(5,'failed'),
    start(6),line('retry-exhausted',6,{waitBudgetExceeded:true,retries:0}),finish(6,'failed')];
  const {metrics:m,current:c}=await summarize(logs,0,false,true);
  assert.deepEqual([m.http524,m.http524Recovered,m.exhausted,m.waitBudgetStops,m.deadlineStops,m.retryLimitStops,m.unknownStops], [2,1,6,3,1,1,1]);
  assert.deepEqual([m.noRetryStops,m.serverWaitStops,m.localWaitStops,m.unknownWaitStops], [4,1,1,1]);
  assert.deepEqual([c.http524,c.http524Recovered,c.waitBudgetStops,c.noRetryStops], [1,1,2,3]);
  assert.equal(JSON.stringify(m).includes('private-detail'),false);
});

test('524 separates native compact, ordinary and historical unknown requests',async()=>{
 const rows=[];
 for (const [id,mode] of [[1,true],[2,false],[3,undefined],[4,true]]) {
  rows.push(line('request-started',id,{nativeCompaction:mode}),line('upstream-http-error',id,{status:524}),line('http-error',id,{status:524}));
  if (id===4) rows.push(line('retry-dispatched',id));
  rows.push(finish(id,id===4?'success':'failed'));
 }
 const s=await summarize(rows);
 assert.deepEqual([s.http524,s.compact524,s.ordinary524,s.unknown524,s.compact524Failed,s.compact524Recovered,s.http524Recovered],[4,2,1,1,1,1,1]);
});

test('transport blocks count requests, reset by process and suppress arbitrary labels', async () => {
  const block = (retryBlockedBy, retryable = false) => line('transport-error', 1, {retryable, retryBlockedBy});
  const rows = [start(1), block('bound'), block('bound'), finish(1,'failed'), line('listening'),
    start(1), block('tls',true), block('__proto__'), finish(1,'failed'),
    start(1), block(), finish(1,'failed'), start(1), block('action-or-unknown')];
  const full = await summarize(rows);
  const both = await summarize(rows,0,false,true);
  assert.deepEqual(both.metrics.transportBlocks, full.transportBlocks);
  assert.deepEqual(both.current.transportBlocks, {unknown:2, 'action-or-unknown':1});
  assert.deepEqual(full.transportBlocks, {bound:1, unknown:2, 'action-or-unknown':1});
  assert.deepEqual((await summarize(rows,0,true)).transportBlocks, {unknown:2, 'action-or-unknown':1});
});

test('internal failures separate local proposals, legacy tool evidence and actual recoveries', async () => {
  const failure = (id,evidence) => line('stream-error',id,{errorCode:'internal_server_error',evidence});
  const legacy = {frames:6,toolOutput:true,unsafeItem:true,forwarded:false};
  const rows = [start(1),failure(1,legacy),failure(1,legacy),finish(1,'failed'),
    start(2),failure(2,{...legacy,localProposal:true}),line('retry-dispatched',2),finish(2,'success'),
    start(3),failure(3,{...legacy,localProposal:false}),finish(3,'failed'),
    start(4),failure(4),line('retry-dispatched',4),line('response-incomplete',4),finish(4,'success')];
  const s = await summarize(rows);
  assert.deepEqual([s.internalFailures,s.internalLegacyTools,s.internalLocal,s.internalRecovered,s.internalFailed],[4,1,1,1,2]);
});


test('history refusals are counted once per request and recover only after dispatch and completion', async () => {
  const signature = id => line('stream-error',id,{errorCode:'different_azure',diagnosticCode:'thinking_signature_invalid'});
  const encrypted = id => line('http-error',id,{errorCode:'invalid_encrypted_content'});
  const data = [start(1),signature(1),signature(1),line('retry-dispatched',1),finish(1,'success'),
    start(2),line('retry-dispatched',2),signature(2),finish(2,'failed'),
    start(3),encrypted(3),line('retry-dispatched',3),line('response-incomplete',3),finish(3,'success'),
    start(4),signature(4),line('listening'),start(4),encrypted(4),line('retry-dispatched',4),finish(4,'success'),
    start(5),encrypted(5),finish(5,'canceled'), start(6),line('transport-error',6,{diagnosticCode:'thinking_signature_invalid'}),finish(6,'failed'),
    start(7),signature(7),finish(7,'success')];
  const {metrics,current}=await summarize(data,0,false,true);
  assert.deepEqual([metrics.signatureRejected,metrics.signatureRecovered,metrics.signatureFailed],[4,1,1]);
  assert.deepEqual([metrics.encryptedRejected,metrics.encryptedRecovered,metrics.encryptedFailed],[3,1,0]);
  assert.deepEqual([current.signatureRejected,current.signatureRecovered,current.encryptedRejected,current.encryptedRecovered],[1,0,2,1]);
});


test('process-local request numbers cannot cross-match instance, legacy or invalid identities', async () => {
  const a='a'.repeat(24), b='b'.repeat(24);
  const log=(logInstance,event,data={})=>line(event,1,{logInstance,...data});
  const initial=[log(a,'request-started',{maxOutputTokens:35}), log(a,'transport-error',{code:'ECONNRESET'}),log(a,'retry-dispatched')];
  const leaked=await summarize([...initial,log(b,'request-finished',{outcome:'success'}),finish(1,'success'),log('bad','request-finished',{outcome:'success'})]);
  assert.deepEqual([leaked.success,leaked.recovered,leaked.unfinished,leaked.unmatched],[0,0,1,2]);
  const interleaved=[...initial,log(b,'listening'),log(b,'request-started',{maxOutputTokens:18}),
    log(a,'response-incomplete',{reason:'max_output_tokens',usage:{output_tokens:35}}),log(b,'request-finished',{outcome:'success'}),
    log(a,'request-finished',{outcome:'failed'})];
  const {metrics,current}=await summarize(interleaved,0,false,true);
  assert.deepEqual([metrics.started,metrics.failed,metrics.success,metrics.unfinished,metrics.unmatched,metrics.equalOutput,metrics.recovered],[2,1,1,0,0,1,0]);
  assert.deepEqual(current,await summarize(interleaved,0,true));
  assert.deepEqual([current.success,current.failed,current.unmatched,current.incomplete],[1,0,0,0]);
});


test('a stop ends only its own pending work, including legacy request numbers',async()=>{
  for(const name of ['stopped','remote-filter-stopped']) {
    const data=[line('listening'),start(1),line('retry-dispatched'),line(name),finish(1,'success')];
    const summary=await summarize(data,0,false,true);
    for(const metrics of [summary.metrics,summary.current,await summarize(data,0,true)]) {
      assert.deepEqual([metrics.recovered,metrics.unfinished,metrics.unmatched],[0,1,1]);
    }
  }
});


test('local compact delivery cannot count as 524 or transport recovery and image retry stops are explicit',async()=>{
  const rows=[line('request-started',1,{nativeCompaction:true}),line('upstream-http-error',1,{status:524}),
    line('transport-error',1,{retryable:false,retryBlockedBy:'image-already-retried'}),line('retry-dispatched'),
    line('native-compaction-local-fallback'),line('native-compaction-local-fallback'),finish(1,'success'),
    start(2),line('native-compaction-local-fallback',2),finish(2,'canceled')];
  const both=await summarize(rows,0,false,true);
  for(const s of [both.metrics,both.current]){
    assert.deepEqual([s.success,s.canceled,s.retried,s.recovered,s.http524Recovered,s.compact524Recovered,s.transportRecovered,s.compactionLocalDelivered],[1,1,1,0,0,0,0,1]);
    assert.deepEqual(s.transportBlocks,{'image-already-retried':1});
  }
});


test('new recovery, quality, privacy and compaction signals count once per instance and verify final delivery',async()=>{
 const events=[];
 for(const logInstance of ['a'.repeat(24),'b'.repeat(24)]) {
  const emit=(event,fields={})=>events.push(line(event,1,{logInstance,...fields}));
  emit('listening');emit('request-started');
  for(let i=0;i<2;i++) {
   emit('http-error',{errorCode:'request_body_limit',status:413,limitBytes:344,limitFloor:true});
   emit('request-body-limit-retry');emit('turn-window-quality',{missing:['tools','tools','fixture-not-public','__proto__'],counts:{user:1,assistant:0},tools:0});
   emit('history-privacy-applied',{delegated:4,results:1,calls:-1,replies:'2'});
   emit('context-guard-rapid-refill');emit('context-guard-compact-pause');
  }
  if(logInstance.startsWith('b'))emit('response-incomplete',{reason:'max_output_tokens'});
  emit('request-finished',{outcome:'success'});
 }
 events.push(start(8),line('http-error',8,{errorCode:'official_cpa_runtime_update_in_progress',status:503}),line('retry-dispatched',8),finish(8,'success'));
 events.push(start(9),line('image-limit-retry',9),finish(9,'failed'));
 const {metrics:m,current:c}=await summarize(events,0,false,true);
 assert.deepEqual(m,await summarize(events));assert.deepEqual(c,await summarize(events,0,true));
 assert.deepEqual([m.bodyRejected,m.bodyRetried,m.bodyRecovered,m.bodyFloor,m.busy,m.busyRecovered,m.imageRetried,m.imageRecovered],[2,2,1,2,1,1,1,0]);
 assert.deepEqual([m.qualityChecks,m.privacyChanges,m.privacyRequests,m.compactPauses,m.rapidRefills,m.retried,m.recovered],[2,10,2,2,2,4,2]);
 assert.deepEqual([c.bodyRetried,c.bodyRecovered,c.privacyChanges,c.qualityChecks],[1,0,5,1]);assert.deepEqual(c.qualityMissing,{tools:1});
 assert.doesNotMatch(JSON.stringify(m),/fixture-not-public|__proto__/);
});


test('explicit retries are attributed after rejection and require genuine upstream completion',async()=>{
 const events=[start(1),line('retry-dispatched',1),line('http-error',1,{status:503,diagnosticCode:'official_cpa_runtime_update_in_progress'}),finish(1,'success'),
  start(2),line('http-error',2,{status:502,errorCode:'official_cpa_runtime_update_in_progress'}),line('retry-dispatched',2),finish(2,'success'),
  start(3),line('image-limit-retry',3),line('retry-dispatched',3),finish(3,'success'),
  start(4),line('image-limit-retry',4),line('native-compaction-local-fallback',4),finish(4,'success'),
  start(5),line('http-error',5,{status:413,diagnosticCode:'request_body_limit'}),line('request-body-limit-retry',5),line('retry-dispatched',5),finish(5,'canceled'),
  start(6),line('request-body-limit-retry',6,{limitFloor:true})];
 const m=await summarize(events);
 assert.deepEqual([m.busy,m.busyRecovered,m.imageRetried,m.imageRecovered,m.bodyRejected,m.bodyRetried,m.bodyRecovered,m.retried,m.recovered,m.unfinished],[1,0,2,1,1,2,0,6,3,1]);
});
