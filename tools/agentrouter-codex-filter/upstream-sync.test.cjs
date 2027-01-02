'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {randomBytes} = require('node:crypto');
const {syncSource, normalizeGithubUrl, successfulSyncAt} = require('./upstream-sync.cjs');

test('sync help exits before reading config or attempting a build', () => {
  const {spawnSync} = require('node:child_process');
  for (const flag of ['--help', '-h']) {
    const result = spawnSync(process.execPath, [path.join(__dirname, 'upstream-sync.cjs'), '--build', flag],
      {encoding: 'utf8', timeout: 5000});
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: node upstream-sync\.cjs .*--if-due HOURS/);
  }
});

const source = {name: 'fixture-upstream', url: 'https://github.com/example/fixture-upstream'};

function createRuntimeRoot(t) {
  const root = path.join(__dirname, '.runtime', 'upstream-sync-test-' + process.pid + '-' + randomBytes(5).toString('hex'));
  fs.mkdirSync(root, {recursive: true});
  t.after(() => fs.rmSync(root, {recursive: true, force: true}));
  return root;
}

test('retry data uses prior validated manifest when active is corrupt', t=>{
 const root=createRuntimeRoot(t), {readBuild}=require('./online-policy.cjs');
 const delays={RATE:[83],TRANSPORT:[20,21],RESOURCE:[35],AVAILABILITY:[73]};
 const write=(suffix,ok)=>fs.writeFileSync(path.join(root,'upstream-sync'+suffix+'.json'),JSON.stringify({version:2,results:[],references:[{name:'agentrouter',ok,commit:'a'.repeat(40),retryDelays:delays}]}));
 assert.equal(readBuild(root).retrySource,'missing');write('.previous',false);assert.equal(readBuild(root).retrySource,'missing');
 write('.previous',true);fs.writeFileSync(path.join(root,'upstream-sync.json'),'{');
 assert.equal(readBuild(root).retrySource,'previous');assert.deepEqual(readBuild(root).delays,delays);
 write('',true);assert.equal(readBuild(root).retrySource,'active');
});
function fakeGit({failStagedValidation = false} = {}) {
  return args => {
    if (args[0] === 'clone') {
      const staging = args.at(-1);
      fs.mkdirSync(path.join(staging, '.git'), {recursive: true});
      fs.writeFileSync(path.join(staging, '.git', 'config'), 'synthetic clone');
      fs.writeFileSync(path.join(staging, 'marker.txt'), 'staged version');
      return '';
    }
    if (args[0] === '-C' && args[2] === 'remote' && args[3] === 'get-url') {
      return 'https://github.com/example/fixture-upstream.git';
    }
    if (args[0] === '-C' && args[2] === 'rev-parse' && args[3] === 'HEAD') {
      if (args[1].includes('.transactions') && failStagedValidation) throw new Error('synthetic staged validation failure');
      return args[1].includes('.transactions') ? 'b'.repeat(40) : 'a'.repeat(40);
    }
    throw new Error('unexpected git command in test');
  };
}


test('GitHub transport resets, GnuTLS/TLS drops and any HTTP 5xx retry bounded reads while terminal errors do not', () => {
  const {retryGitRead} = require('./upstream-sync.cjs');
  const transient = [
    'schannel: failed to receive handshake, SSL/TLS connection failed',
    'fatal: unable to access \'https://github.com/example/headroom.git/\': gnutls_handshake() failed: The TLS connection was non-properly terminated.',
    'gnutls_handshake() failed: Error in the pull function.',
    'error: RPC failed; curl 56 GnuTLS recv error (-9): A TLS packet with unexpected length was received.',
    'error: RPC failed; curl 92 HTTP/2 stream 1 was not closed cleanly: CANCEL (err 8)',
    'fatal: the remote end hung up unexpectedly',
    'Recv failure: Connection was reset',
    'HTTP 500', 'HTTP 502', 'HTTP 503', 'HTTP 520', 'The requested URL returned error: 522',
    'early EOF', 'ETIMEDOUT', 'SSL_connect: SSL_ERROR_SYSCALL', 'Operation timed out'
  ];
  for (const failure of transient) {
    let attempts = 0;
    const waits = [];
    assert.equal(retryGitRead(() => {
      if (++attempts < 4) throw new Error(failure);
      return 'ok';
    }, ms => waits.push(ms)), 'ok', failure);
    assert.equal(attempts, 4, failure);
    assert.deepEqual(waits, [1000, 2000, 3000], failure);
  }
  // Exhaustion returns the last transient error after the bounded attempt count.
  const exhausted = new Error('gnutls_handshake() failed: The TLS connection was non-properly terminated.');
  let calls = 0, exhaustionWaits = 0;
  assert.throws(() => retryGitRead(() => { calls++; throw exhausted; }, () => { exhaustionWaits++; }), /gnutls_handshake/);
  assert.equal(calls, 4);
  assert.equal(exhaustionWaits, 3);
  // Node-style error codes are part of the classified cause as well.
  let codeAttempts = 0;
  assert.equal(retryGitRead(() => {
    if (++codeAttempts < 2) throw Object.assign(new Error('socket failure'), {code: 'ECONNRESET'});
    return 'ok';
  }, () => {}), 'ok');
  assert.equal(codeAttempts, 2);

  // Authentication, certificate, permission, 4xx and validation errors never retry,
  // even when the message also mentions a transport phrase.
  const terminal = [
    'certificate verify failed', 'unable to get local issuer certificate',
    'SSL certificate problem: self-signed certificate', 'gnutls_handshake() failed: certificate verify failed',
    'Authentication failed', 'fatal: could not read Username for https://github.com: terminal prompts disabled',
    'repository not found', 'fatal: repository not found', 'fatal: not a git repository',
    'untrusted root', 'permission denied (publickey)', 'incompatible source contract',
    'staged clone failed repository or commit validation', 'unresolved GitHub HEAD',
    'HTTP 400', 'HTTP 403', 'HTTP 404', 'HTTP 422', 'The requested URL returned error: 403',
    'Connection was reset while returning HTTP 401'
  ];
  for (const failure of terminal) {
    let attempts = 0;
    assert.throws(() => retryGitRead(() => { attempts++; throw new Error(failure); }, () => {}), undefined, failure);
    assert.equal(attempts, 1, failure);
  }
});

test('GitHub raw reads retry every HTTP 5xx once and reject 4xx immediately', async t => {
  const {readGithubFile} = require('./source-contract.cjs');
  const responses = [
    {status: 520, body: 'bad gateway'},
    {status: 200, body: 'source text'},
    {status: 403, body: 'forbidden'}
  ];
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    const next = responses[calls++];
    return new Response(next.body, {status: next.status});
  });
  const url = 'https://raw.githubusercontent.com/example/repo/' + 'a'.repeat(40) + '/file.cjs';
  assert.equal(await readGithubFile(url), 'source text');
  assert.equal(calls, 2);
  await assert.rejects(readGithubFile(url), /GitHub source HTTP 403/);
  assert.equal(calls, 3);
});

test('dynamic source URLs accept only credential-free HTTPS GitHub repositories', () => {
  assert.equal(normalizeGithubUrl('https://github.com/example/repo'), 'https://github.com/example/repo.git');
  assert.equal(normalizeGithubUrl('https://github.com/example/repo.git/'), 'https://github.com/example/repo.git');
  for (const value of [
    'file:///C:/private/source', 'https://user:secret@github.com/example/repo',
    'http://github.com/example/repo', 'https://github.com/example/repo/tree/main',
    'https://github.com/example/repo?token=secret'
  ]) assert.throws(() => normalizeGithubUrl(value));
});

test('failed staged updates keep the last good cache and remove the incomplete stage', t => {
  const runtime = createRuntimeRoot(t);
  const cacheRoot = path.join(runtime, 'upstreams');
  const first = syncSource(source, cacheRoot, fakeGit(), () => 1);
  assert.equal(first.ok, true);
  assert.equal(first.commit, 'b'.repeat(40));
  const target = path.join(cacheRoot, source.name);
  assert.equal(fs.readFileSync(path.join(target, 'marker.txt'), 'utf8'), 'staged version');

  const second = syncSource(source, cacheRoot, fakeGit({failStagedValidation: true}));
  assert.equal(second.ok, false);
  assert.equal(second.cached, true);
  assert.equal(second.cachedCommit, 'a'.repeat(40));
  assert.equal(fs.readFileSync(path.join(target, 'marker.txt'), 'utf8'), 'staged version');
  const leftovers = fs.readdirSync(path.join(cacheRoot, '.transactions')).filter(name => name.endsWith('.staging'));
  assert.deepEqual(leftovers, []);
});

test('invalid source names and non-GitHub URLs cannot write outside the runtime cache', t => {
  const runtime = createRuntimeRoot(t);
  const cacheRoot = path.join(runtime, 'upstreams');
  let gitCalls = 0;
  const gitRunner = () => { gitCalls++; throw new Error('git must not run for invalid sources'); };
  const badName = syncSource({name: '../escaped', url: source.url}, cacheRoot, gitRunner);
  const badUrl = syncSource({name: source.name, url: 'file:///C:/private/source'}, cacheRoot, gitRunner);
  assert.equal(badName.ok, false);
  assert.equal(badUrl.ok, false);
  assert.equal(gitCalls, 0);
  assert.equal(fs.existsSync(cacheRoot), false);
});

test('last successful sync time does not advance after a partial failure', () => {
  assert.equal(successfulSyncAt({lastSuccessfulAt: '2026-12-19T00:00:00.000Z'}), '2026-12-19T00:00:00.000Z');
  assert.equal(successfulSyncAt({updatedAt: '2026-12-19T00:00:00.000Z', results: [{ok: true}]}),
    '2026-12-19T00:00:00.000Z');
  assert.equal(successfulSyncAt({updatedAt: '2026-12-20T00:00:00.000Z', results: [{ok: false, cached: true}]}), null);
});


test('module contract failure cannot replace the active cache', t => {
  const cacheRoot = createRuntimeRoot(t);
  const good = syncSource(source, cacheRoot, fakeGit(), () => 2);
  assert.equal(good.ok, true);
  const marker = path.join(cacheRoot, source.name, 'marker.txt');
  fs.writeFileSync(marker, 'still in use');
  const candidate = syncSource(source, cacheRoot, fakeGit(), () => { throw new Error('export missing'); });
  assert.equal(candidate.ok, false);
  assert.match(candidate.error, /export missing/);
  assert.equal(fs.readFileSync(marker, 'utf8'), 'still in use');
  assert.equal(candidate.cached, true);
});



test('the live manifest and both clones stay coherent on validation or publication failure', t => {
  const {syncBatch} = require('./upstream-sync.cjs');
  const root = createRuntimeRoot(t);
  const directory = path.join(root, 'upstreams');
  const sources = [source, {...source, name: 'fixture-pair'}];
  const state = path.join(root, 'upstream-sync.json');
  fs.writeFileSync(state, 'original manifest');
  for (const item of sources) {
    fs.mkdirSync(path.join(directory, item.name, '.git'), {recursive: true});
    fs.writeFileSync(path.join(directory, item.name, 'marker.txt'), 'original');
  }
  const content = () => sources.map(item => fs.readFileSync(path.join(directory, item.name, 'marker.txt'), 'utf8'));
  const unchanged = () => {
    assert.deepEqual(content(), ['original', 'original']);
    assert.equal(fs.readFileSync(state, 'utf8'), 'original manifest');
  };
  const runner = fakeGit();
  const check = name => {
    unchanged();
    if (name === 'fixture-pair') throw new Error('incompatible second candidate');
    return 1;
  };
  assert.throws(() => syncBatch(sources, directory, root, [], runner, check), /incompatible second candidate/);
  unchanged();
  let checked = false;
  assert.throws(() => syncBatch(sources, directory, root, [], runner, () => 1, (candidate, pending) => {
    unchanged();
    checked = true;
    assert.equal(candidate.results.length, 2);
    for (const row of candidate.results) assert.match(row.snapshotSha256, /^[a-f0-9]{64}$/);
    for (const item of pending) assert.equal(fs.readFileSync(path.join(item.staging, 'marker.txt'), 'utf8'), 'staged version');
    throw new Error('candidate regression');
  }), /candidate regression/);
  assert.ok(checked);
  unchanged();
  const move = fs.renameSync;
  let failed = false;
  const hook = t.mock.method(fs, 'renameSync', (from, to) => {
    if (!failed && to === state) { failed = true; throw new Error('manifest locked'); }
    return move(from, to);
  });
  assert.throws(() => syncBatch(sources, directory, root, [], runner, () => 1, unchanged), /manifest locked/);
  hook.mock.restore();
  assert.equal(failed, true);
  unchanged();
  const result = syncBatch(sources, directory, root, [{name:'data'}], runner, () => 1, unchanged);
  assert.deepEqual(content(), ['staged version', 'staged version']);
  assert.equal(result.results.length, 2);
  assert.equal(result.lastSuccessfulAt, result.updatedAt);
  assert.deepEqual(result, JSON.parse(fs.readFileSync(state, 'utf8')));
  for (const item of sources) assert.equal(fs.readFileSync(path.join(root, 'upstream-modules', item.name,
    'b'.repeat(40), 'source', 'marker.txt'), 'utf8'), 'staged version');
  assert.throws(() => syncBatch([source, source], directory, root, [], runner, () => 1), /duplicate/);
});

test('checks policy syntax, exports and behavior independently of local user files', t => {
  const {validateCandidate} = require('./source-contract.cjs');
  const root = createRuntimeRoot(t), name = 'magpie-save-xingchi-100';
  fs.mkdirSync(path.join(root, 'src'));
  fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({type:'module', name}));
  const file = path.join(root, 'src', 'policy.js');
  const good = 'export const MARKER="x-fixture-counter", DEFAULTS={summaryPreamble:"x", compactionPrompt:"y"}, historyReplies=()=>1, compacting=(_,c)=>c.path.endsWith("/compact"), windowIdentity=()=>"w", compactionSignalTokens=()=>12;';
  for (const bad of ['export const = {}', 'export const x = 1', good.replace('()=>1,', '()=>99,'),
    good.replace('x-fixture-counter','unrelated'), good.replace('MARKER','NO_MARKER'),
    'import "node:child_process";'+good]) {
    fs.writeFileSync(file,bad);assert.throws(()=>validateCandidate(name,root),/incompatible source contract/);
  }
  fs.writeFileSync(file,good);assert.equal(validateCandidate(name,root),1);
});

test('GitHub data policies are resolved from the current commit, validated, and never evaluated', async () => {
  const {parseReference, checkReference} = require('./source-contract.cjs');
  const {verifyReferences, readConfig} = require('./upstream-sync.cjs');
  const source = {name:'agentrouter', files:[{path:'proxy.cjs', contains:['RESOURCE_RETRY_DELAYS']}]};
  const body = ['RESOURCE','RATE','TRANSPORT','AVAILABILITY'].map(type => 'const '+type+'_RETRY_DELAYS = [50, 140];').concat([
    'const MAX_RETRIES = 9;', 'const RETRY_LIMITS = Object.freeze({resource:1, rateLimit:8, transport:5, availability:4});',
    'function makeProxy({heartbeatMs = 25, idleTimeoutMs = 75, deadlineMs = 350}) {'
  ]).join('\n');
  const result = await checkReference(source,'https://github.com/example/repo.git',()=> 'a'.repeat(40)+'\tHEAD',async url=>{
    assert.equal(url,'https://raw.githubusercontent.com/example/repo/'+'a'.repeat(40)+'/proxy.cjs');return body;
  });
  assert.deepEqual(result.retryDelays.RATE,[50,140]);
  assert.throws(()=>parseReference('agentrouter',[body.replace('50, 140','60, 2')]),/invalid/);
  assert.throws(()=>parseReference('cc-haha',['export const RAPID_REFILL_TURN_WINDOW = doSomething()']),/compaction/);
  const fixture = readConfig(); fixture.sources = [];
  await assert.rejects(verifyReferences(fixture),/missing or duplicate/);
  await assert.rejects(verifyReferences(readConfig(),async()=>{throw new Error('offline')}),/offline/);
});

test('Sub2API route evidence follows the upstream response allowlist, including configuration defaults', ()=>{
  const {parseReference} = require('./source-contract.cjs');
  const config = 'viper.SetDefault("security.response_headers.enabled", true)\n'+
    'viper.SetDefault("security.response_headers.additional_allowed", []string{})\n'+
    'viper.SetDefault("security.response_headers.force_remove", []string{})';
  const allowlist = 'var defaultAllowed = map[string]struct{}{\n"content-type": {}, // "x-cpa-route-id": {},\n}\n';
  const parse = (headers, defaults) => parseReference('sub2api', ['gate',headers,defaults]).routeHeaders;
  const pageSize = (...handlers) => parseReference('sub2api', [allowlist,config,...handlers]).opsPageSize;
  const handler = (limit, set = limit) => 'func (h *OpsHandler) GetErrorLogs(c *gin.Context) {\n'+
    '// if pageSize > 17 { pageSize = 17 }\nif pageSize > '+limit+' { pageSize = '+set+' }\n}\n'+
    'func anotherList() { if pageSize > 10 { pageSize = 10 } }';
  assert.equal(pageSize(handler(200)),200);
  assert.equal(pageSize(handler(375)),375);
  assert.equal(pageSize(handler(85).replace('(h *OpsHandler)','(ops *OpsHandler)')),85);
  assert.throws(()=>pageSize(handler(10)+'\n'+handler(11)),/ops page size/);
  const auth='opsCodeOne = "NEW_AUTH"\nopsCodeTwo = "LIMIT_A"\n'+
    'func isOpsClientAuthError(code string, msg string) bool {\nswitch strings.TrimSpace(code) {\ncase opsCodeOne:\nreturn true\n}\n}\n'+
    'func isOpsLocalBusinessLimitError(code string, msg string) bool {\nswitch strings.TrimSpace(code) {\ncase opsCodeTwo:\nreturn true\n}\n}';
  const rules=src=>parseReference('sub2api',[allowlist,config,src]).opsRejections;
  assert.deepEqual(rules(auth),{auth:['new_auth'],business:['limit_a']});
  assert.deepEqual(rules(auth.replace('NEW_AUTH','REPLACEMENT')).auth,['replacement']);
  assert.throws(()=>rules(auth.replace('LIMIT_A','NEW_AUTH')),/ops rejection/);
  assert.throws(()=>rules(auth.replace('case opsCodeTwo','case unknown()')),/ops rejection/);
  assert.throws(()=>rules(auth.replace('return true','return false')),/ops rejection/);
  assert.equal(pageSize(),undefined);
  assert.throws(()=>pageSize(handler(200,100)),/ops page size/);
  assert.throws(()=>pageSize(handler(200),handler(400)),/ops page size/);
  assert.throws(()=>pageSize(handler('dynamicLimit')),/ops page size/);
  assert.throws(()=>pageSize(handler(0)),/ops page size/);
  assert.throws(()=>pageSize(handler(200).replace('> 200','>= 200')),/ops page size/);
  const declarations = ['StreamReadError','StreamTruncated','HTTP2StreamError']
    .map((key,index)=>'OpenAIUpstream'+key+'Code = "upstream_stream_case_'+index+'"').join('\n');
  const streams = source=>parseReference('sub2api',[source,allowlist,config]).streamCodes;
  assert.equal(streams(declarations).StreamTruncated,'upstream_stream_case_1');
  assert.throws(()=>streams(declarations.replace('_case_1','_case_0')),/ambiguous/);
  assert.throws(()=>streams(declarations.replace('_case_1','_case_1" + other + "')),/stream code/);
  assert.throws(()=>streams(declarations.replace('upstream_stream_case_0','insufficient_quota')),/stream code/);
  assert.equal(parse(allowlist,config).defaultAllowed,false);
  assert.equal(parse(allowlist,config).imageRetryDefaultAllowed,false);
  const imageOnly=config.replace('additional_allowed", []string{}','additional_allowed", []string{"X-CPA-Image-Retried"}');
  assert.equal(parse(allowlist,imageOnly).imageRetryDefaultAllowed,true);
  assert.equal(parse(allowlist,imageOnly).defaultAllowed,false);
  assert.equal(parse(allowlist,imageOnly.replace('force_remove", []string{}','force_remove", []string{"x-cpa-image-retried"}')).imageRetryDefaultAllowed,false);
  assert.equal(parse(allowlist.replace('// ',''),config).defaultAllowed,true);
  assert.equal(parse(allowlist,config.replace('additional_allowed", []string{}','additional_allowed", []string{"X-Cpa-Route-Id"}')).defaultAllowed,true);
  assert.equal(parse(allowlist.replace('// ',''),config.replace('force_remove", []string{}','force_remove", []string{"X-Cpa-Route-Id"}')).defaultAllowed,false);
  assert.throws(()=>parse('var defaultAllowed = unknown()',config),/response header/);
  assert.throws(()=>parse(allowlist,config.replace('true','env()')),/response header/);
});

test('rapid refill tracks only consecutive compact cycles in the same thread and checks actual input', () => {
  const {CompactMonitor} = require('./online-policy.cjs');
  const tracker = new CompactMonitor({window:2,consecutive:2,share:0.7},10);
  assert.equal(tracker.note('A',true,0,500),null);
  tracker.note('A',false,360,500);
  assert.equal(tracker.note('A',true,0,500),null);
  assert.equal(tracker.note('B',true,0,500),null);
  tracker.note('A',false,450,500);
  assert.deepEqual(tracker.note('A',true,0,500),{consecutive:2,turns:1,after:450});
  tracker.note('A',false,25,500);
  assert.equal(tracker.note('A',true,0,500),null);
  tracker.note('A',false,450,500);tracker.note('A',false,495,500);
  assert.equal(tracker.note('A',true,0,500),null);
});


test('rapid refill uses the first real input count and pauses only repeated guard signals',()=>{
 const {CompactMonitor}=require('./online-policy.cjs');
 const m=new CompactMonitor({window:4,consecutive:2,share:0.7});
 for (let i=0;i<4;i++) {
  assert.equal(m.note('a',true,undefined,500),null);
  m.note('a',false,undefined,500);m.note('a',false,50,500);
 }
 assert.equal(m.note('a',true,undefined,500),null);
 m.note('a',false,450,500);m.note('a',true,undefined,500);
 m.note('a',false,480,500);assert.equal(m.note('a',true,undefined,500).consecutive,2);
 assert.equal(m.paused('a'),true);assert.equal(m.paused('other'),false);
 for(let i=0;i<4;i++)m.note('a',false,undefined,500);
 assert.equal(m.paused('a'),false);
});

test('compact pause isolates failures, allows urgent window protection and recovers after useful compact',()=>{
 const {CompactMonitor}=require('./online-policy.cjs');
 const m=new CompactMonitor({window:4,consecutive:2,share:0.7,minTurns:2,failureLimit:2});
 assert.equal(m.failed('a'),false);assert.equal(m.failed('a'),true);
 assert.equal(m.pauseReason('a',true),'compact-failure-limit');assert.equal(m.paused('b'),false);
 m.note('a',true,undefined,500);m.note('a',false,30,500);
 assert.equal(m.pauseReason('a'),'compact-min-turns');assert.equal(m.pauseReason('a',true),null);
 m.note('a',false,80,500);assert.equal(m.paused('a'),false);
 for(let i=0;i<3;i++)m.note('b',true,undefined,500);
 assert.equal(m.pauseReason('b',true),'rapid-refill');
 for(let i=0;i<4;i++)m.note('b',false,undefined,500);
 assert.equal(m.paused('b'),false);
});

test('ingress contract takes matching strict upstream literals and rejects drift',()=>{
  const {parseIngressCapacity} = require('./source-contract.cjs');
  const make = (name,sec,first)=>'func '+name+'(c *gin.Context, err error) bool {\n'+
    ' if !errors.Is(err, pkghttputil.ErrRequestBodyMemoryBudget) { return false }\n'+
    ' c.Header("Retry-After", "'+sec+'")\n'+
    ' reply(c, http.StatusServiceUnavailable, '+(first?'"service_unavailable", ':'')+
    '"Request body buffer capacity unavailable", streamStarted)\n return true\n}\n';
  const input=['var ErrRequestBodyMemoryBudget = errors.New("request body memory budget depleted")',
    make('handleForwardRequestBodyMemoryOverload',8,true),make('RejectRequestBodyMemoryOverload',8,false)];
  assert.deepEqual(parseIngressCapacity(input),{retryAfterSeconds:8,
    messages:['request body memory budget depleted','Request body buffer capacity unavailable']});
  for (const changed of [input.slice(1),input.concat(input[1]),
    [input[0],input[1],input[2].replace('"8"','"17"')],
    [input[0],input[1],input[2].replace('"8"','dynamic')],
    [input[0].replace('memory','billing'),...input.slice(1)],
    [input[0],input[1],input[2].replace('StatusServiceUnavailable','StatusBadRequest')]]) {
    assert.throws(()=>parseIngressCapacity(changed),/ingress/);
  }
});


test('source-bound body formatter follows quotient and exact-byte branches, never a per-image ceiling',()=>{
  const {parseBodyLimit}=require('./source-contract.cjs');
  const {observedRequestBytes,requestRejection}=require('./image-recovery.cjs');
  const src='func BodyTooLargeMessage(limit int64) string {\n const mb = 1024 * 1024\n if limit >= mb {\n'+
    ' return fmt.Sprintf("Request body too large, limit is %dMB", limit/mb)\n }\n'+
    ' return fmt.Sprintf("Request body too large, limit is %dB", limit)\n}';
  const bodyLimit=parseBodyLimit([src]);
  assert.deepEqual(bodyLimit,{prefix:'Request body too large, limit is ',unit:'MB',factor:1048576});
  const built={bodyLimit};
  const check=(message,build=built)=>requestRejection(JSON.stringify({error:{type:'invalid_request_error',message}}),413,'application/json',build);
  const prefix=bodyLimit.prefix;
  assert.deepEqual(check(prefix+'30MB'),{code:'request_body_limit',limitBytes:31457280,limitFloor:true});
  assert.deepEqual(check(prefix+'909B'),{code:'request_body_limit',limitBytes:909});
  assert.equal(check(prefix+'30MB',{}).limitBytes,30000000);
  assert.equal(check('Maximum request size 30 MB').limitBytes,30000000);
  assert.equal(check('Maximum request size 1024B').limitBytes,1024);
  assert.equal(check(prefix+'2MB',{bodyLimit:parseBodyLimit([src.replace('1024 * 1024','1000 * 1000')])}).limitBytes,2000000);
  assert.equal(observedRequestBytes('Image size limit is 30MB',built),null);
  for(const s of [prefix+'0MB',prefix+'9999999999999999MB',prefix+'100B, maximum image size 10B','Request payload is too large']) assert.equal(check(s),null,s);
  for(const bad of [src+src,src.replace('limit/mb','limit*mb'),src.replace('>=','>'),src.replace('1024 * 1024','mb()'),
    src.replaceAll('Request body','Image'),src.replace('%dB','%dKB'),src.replace('limit/mb','limit/1000'),src.replace('1024 * 1024','0')]) {
    assert.throws(()=>parseBodyLimit([bad]),/body limit/);
  }
});
