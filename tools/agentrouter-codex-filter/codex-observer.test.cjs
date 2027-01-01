'use strict';

const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const observer = require('./codex-observer.cjs');

test('local retry evidence counts retained events, never infers recovery or a channel rule', async t => {
  const {DatabaseSync} = require('node:sqlite');
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), 'observer-retries-'));
  t.after(() => fs.rmSync(runtime, {recursive: true, force: true}));
  const dbFile = path.join(runtime, 'logs_2.sqlite');
  const db = new DatabaseSync(dbFile);
  const now = new Date('2027-01-01T01:00:00Z');
  const ts = now.getTime() / 1000;
  const target = 'codex_core::responses_retry';
  const turn = '01234567-89ab-cdef-0123-456789abcdef';
  const suffix = (request, n) => 'private-input turn_id=' + turn + ' request=' + request
    + ' retries=' + n + ' max_retries=5 delay=202ms error_kind="stream"';
  try {
    db.exec('CREATE TABLE logs(ts INTEGER, target TEXT, feedback_log_body TEXT, thread_id TEXT); CREATE INDEX time_idx ON logs(ts DESC)');
    const insert = db.prepare('INSERT INTO logs VALUES(?, ?, ?, ?)');
    insert.run(ts - 3601, target, suffix('Sampling', 5), 'old');
    insert.run(ts - 3600, target, suffix('Sampling', 1), 'thread-one');
    insert.run(ts - 9, target, suffix('Sampling', 2), 'thread-one');
    insert.run(ts - 8, target, suffix('LocalCompaction(MidTurn)', 3), 'thread-two');
    insert.run(ts - 7, target, 'private-input retries=999 max_retries=999', null);
    insert.run(ts - 6, 'unrelated', suffix('Sampling', 5), 'other');
    insert.run(ts, target, suffix('Sampling', 5), 'thread-one');
    insert.run(ts + 1, target, suffix('Sampling', 1), 'future');
  } finally { db.close(); }
  const before = fs.readFileSync(dbFile);
  const options = {runtime, codexHome:runtime, now, lookbackHours:1, configFile:dbFile+'.missing',
    accountsFile:dbFile+'.missing', ccSwitchLog:dbFile+'.missing', localOnly:true};
  assert.equal(observer.resolvePaths({sessionsDir:runtime}).codexLogDb, null);
  const {state} = await observer.scanObserver(options);
  const source = state.sources.codexRetries;
  assert.equal(source.available, true);
  assert.equal(source.truncated, false);
  assert.equal(source.events, 5);
  assert.equal(source.turns, 2);
  assert.equal(source.sampling, 3);
  assert.equal(source.localCompaction, 1);
  assert.equal(source.other, 1);
  assert.equal(source.highestRetry, 5);
  assert.equal(source.atLimit, 1);
  assert.equal(source.lastAt, now.toISOString());
  assert.deepEqual(state.channels, {});
  assert.equal(state.counts.evidence, 0);
  assert.equal(state.counts.codexErrors, 0);
  assert.match(observer.formatObserverStatus(state), /客户端重试.*5 条.*2 轮.*生成 3.*本地压缩 1/);
  const next = await observer.scanObserver(options);
  assert.deepEqual(next.state.sources.codexRetries, source);
  assert.deepEqual(fs.readFileSync(dbFile), before);
  for (const name of ['codex-observer.json', 'codex-observer-state.json']) {
    assert.doesNotMatch(fs.readFileSync(path.join(runtime,name),'utf8'), /thread-one|thread-two|private-input|01234567|error_kind/);
  }
  const recent = observer.scanCodexRetries(dbFile, (ts-3600)*1000, ts*1000, {rows:3});
  assert.equal(recent.truncated, true);
  assert.equal(recent.events, 2);
  const bounded = observer.scanCodexRetries(dbFile, (ts-3600)*1000, ts*1000, {events:2});
  assert.equal(bounded.events, 2);
  assert.equal(bounded.truncated, true);
  assert.equal(bounded.lastAt, now.toISOString());
  const disabled = await observer.scanObserver({...options, codexLogDb:false});
  assert.equal(disabled.state.sources.codexRetries.available, false);
  assert.equal(disabled.state.sources.codexRetries.events, 0);
});

test('optional retry source fails closed without creating databases or exposing SQLite errors', t => {
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), 'observer-unavailable-'));
  t.after(() => fs.rmSync(runtime,{recursive:true,force:true}));
  const name = path.join(runtime,'private-test.sqlite');
  const scan = () => observer.scanCodexRetries(name, 0, Date.now());
  assert.equal(scan().available, false);
  assert.equal(fs.existsSync(name), false);
  fs.writeFileSync(name, 'private-test corrupt database');
  assert.equal(scan().available, false);
  assert.doesNotMatch(JSON.stringify(scan()), /private-test|sqlite|database/i);
});

test('observer separates active single-image byte caps from other failures and unqualified numbers', () => {
  for (const [message, expected] of [
    ['Maximum image size is 10 KB', 10000], ['Maximum image size is 10 KiB', 10240],
    ['Maximum image size is 1.001 MB', 1001000],
    ['Maximum image size is 1.003 KB', 1003],
    ['Maximum image size is 1.003 KiB', 1027],
    ['Maximum image size is 10 KB/image', 10000],
    ['Maximum image size is 1.5 MB', 1500000], ['Image exceeds max size of 2 MiB', 2097152],
    ['图片最大允许大小为 16KiB', 16384], ['图片最大为 1,024 字节', 1024],
    ['Maximum image size is 10 KB per user', null], ['No image limit 10 KB', null],
    ['Maximum image size is 10 KB; total per request', null], ['单张图片限制为 10 KB，但限制已移除', null],
    ['Image size 10 KB', null], ['File limit 10 KB. Image size invalid', null],
    ['Maximum image size is 10 KB, or 20 KB', null], ['Image size exceeds 10 megapixels, got 3 MB', null],
    ['model rejects images larger than 1048576 bytes (got 2745238 bytes)', 1048576]
  ]) assert.equal(observer.classifyMessage(message, 400, 'invalid_request_error').hardImageBytes, expected, message);
  for (const code of ['too_many_requests','content_filter','unsupported_image_format','invalid_token']) {
    assert.equal(observer.classifyMessage('Maximum image size is 10 KB', 400, code).hardImageBytes, null);
  }
});

test('observer learns only an enforced single image cap and preserves competing causes', () => {
  for (const message of ['Old image limit is 10 KB',
      'Former image limit is 10 KB',
      'Maximum image size is 10 KB for all the images together',
      'Maximum image size is 10 KB for both images',
      '单张图片限制为 10 KB（已过期）',
      '单张图片限制为 10 KB，实际上没有上限',
      '单张图片限制为 10 KB，仅作示例',
      'Maximum image size is 10 KB (now inactive)',
      'Maximum image size is 10 KB (example only)',
      'Maximum image size is 10 MB/s',
      'Maximum image size is 10 KB/min',
      'Image limit is 10 KiB per sec',
      '单张图片限制为 10 KB/秒',
      '每秒单张图片限制为 10 KB',
      'Image limit is 10 KB. This image is corrupted',
      'Image limit is 10 KB. 图片已损坏',
      'Image limit is 10 KB per token',
      '已废弃单张图片限制为 10 KB',
      '单张图片限制为 10 KB，原先上限',
      'Maximum image size is 10 KB (obsolete)',
      'Image limit is 10 KB per 1000 tokens',
      '单张图片限制为10 KB，按量计费',
      'Maximum image size is 10 KB for all uploads',
      'Maximum image size is 10 KB (suggested)',
      '单张图片限制为 10 KB（仅供参考）',
      'Maximum image size is 10 KB across both images',
      'Maximum image size is 10 KB (including all files)',
      '单张图片限制为 10 KB，实际无上限',
      '单张图片限制为 10 KB（未生效）',
      'Image limit is 10 KB (soft limit)',
      'Image limit is 10 KB but can be exceeded',
      'Maximum image size of 10 KB has been lifted',
      '单张图片限制为 10 KB，但不生效',
      '单张图片限制为10 KB，现不限大小',
      'Images limit is 10 KB across the batch',
      'Images limit is 10 KB across all input',
      '图片大小不超过 10 KB，限整批',
      'Image limit is 10 KB but permitted to exceed',
      'Maximum image size is 10 KB; waived']) {
    const record = observer.classifyMessage(message,400,'invalid_request_error');
    assert.equal(record.hardImageBytes,null,message);
    assert.notEqual(record.kind,'image_limit',message);
  }
  for (const message of ['图片大小不超过 10 KB',
      '图片不能大于 10 KB',
      'Image size must be <= 10 KB',
      'Image size must be ≤ 10 KB',
      'Each image must be less than 10 KB',
      'Image must be no more than 10 KB',
      'Image must be smaller than 10 KB']) {
    const record = observer.classifyMessage(message,400,'unsupported_image_size');
    assert.equal(record.hardImageBytes,10000,message);
    assert.equal(record.kind,'image_limit',message);
  }
  assert.equal(observer.classifyMessage('Maximum image size is 10 KB',400,'too_many_requests').kind,'rate_limit');
  assert.equal(observer.classifyMessage('Maximum image size is 10 KB',400,'image_too_small').hardImageBytes,null);
});

test('observer never learns a model window from generation, account, time or unrelated counts', () => {
  for (const [message, status, type] of [
    ['Rate limit reached 15 model turns each minute',429,'rate_limit_exceeded'],
    ['已回复 8 轮，配额不足',400,'insufficient_quota'],
    ['最多支持 12 个输入项，每小时刷新',400,'input_item_limit_exceeded'],
    ['最多允许 5 个文件',400,'invalid_request_error'],
    ['This context window received 88125 tokens',400,'context_length_exceeded'],
    ['maximum context length is 44 tokens',400,'max_output_tokens'],
    ['maximum context length is 1000 tokens or maximum context length is 2048 tokens',400,'context_length_exceeded']
  ]) {
    const row=observer.classifyMessage(message,status,type);
    assert.deepEqual([row.hardTurnLimit,row.hardInputItemLimit,row.hardContextTokens],[null,null,null],message);
  }
  assert.equal(observer.classifyMessage('maximum context length is 128,000 tokens',400).hardContextTokens,128000);
  assert.equal(observer.classifyMessage('本会话最多支持 63 轮',400).hardTurnLimit,63);
  assert.equal(observer.classifyMessage('最多支持 1000 个输入项',400).hardInputItemLimit,1000);
  assert.equal(observer.classifyMessage('Upstream response stream ended before completion',502,'upstream_stream_truncated').kind,'stream_disconnected');
});

function jsonl(rows) {
  return rows.map(row => JSON.stringify(row)).join('\n') + '\n';
}

test('observer classifies local and upstream evidence without persisting credentials or content', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-observer-'));
  t.after(() => fs.rmSync(root, {recursive: true, force: true}));
  const runtime = path.join(root, 'runtime');
  fs.mkdirSync(runtime, {recursive: true});
  const sessionsDir = path.join(root, 'sessions');
  const sessionDir = path.join(sessionsDir, '2026', '12', '29');
  fs.mkdirSync(sessionDir, {recursive: true});
  const sessionId = '11111111-1111-4111-8111-111111111111';
  const sessionFile = path.join(sessionDir, `rollout-2026-12-29T10-20-00-${sessionId}.jsonl`);
  const errorLine = timestamp => ({
    timestamp, type: 'event_msg',
    payload: {type: 'task_complete', error: {message: JSON.stringify({
      error: {message: 'Upstream request failed', type: 'upstream_error'}}), codex_error_info: 'other'}}
  });
  fs.writeFileSync(sessionFile, jsonl([
    {timestamp: '2026-12-29T02:20:00.000Z', type: 'session_meta',
      payload: {id: sessionId, model_provider: 'custom', originator: 'Codex Desktop'}},
    {timestamp: '2026-12-29T02:20:00.000Z', type: 'turn_context', payload: {model: 'gpt-6.3-astra'}},
    errorLine('2026-12-29T02:28:08.531Z')
  ]), 'utf8');

  const ccLog = path.join(root, 'cc-switch.log');
  fs.writeFileSync(ccLog, [
    '[2026-12-29][10:41:19][INFO][cc_switch_lib::services::session_usage_codex] [CODEX-SYNC] 同步完成: 导入 29 条, 跳过 0 条, deferred 133 个, 扫描 876 个文件',
    '[2026-12-29][10:42:00][ERROR][fixture] harmless fixture error'
  ].join('\n') + '\n', 'utf8');

  const filterLog = path.join(runtime, 'filter.log');
  fs.writeFileSync(filterLog, [
    {time: '2026-12-29T02:14:34.677Z', event: 'native-compaction-request', requestId: 52,
      model: 'gpt-6.3-astra', historyTurns: 87, inputItems: 345},
    {time: '2026-12-29T02:14:47.912Z', event: 'request-finished', requestId: 52, outcome: 'failed', durationMs: 13239},
    {time: '2026-12-29T02:19:35.053Z', event: 'native-compaction-completed', requestId: 44, status: 'completed'}
  ].map(row => JSON.stringify(row)).join('\n') + '\n', 'utf8');

  const settingsPath = path.join(root, 'settings.json');
  fs.writeFileSync(settingsPath, JSON.stringify({
    sub2api_base_url: 'https://example.invalid', sub2api_admin_key: 'SUPER-SECRET-ADMIN-KEY'
  }), 'utf8');
  const learnedFile = path.join(runtime, 'context-guard-learned.json');
  fs.writeFileSync(learnedFile, JSON.stringify({version: 1,
    seededAt: '2026-12-19T20:24:00+08:00',
    models: {
      'gpt-6.3-astra': {model: 'gpt-6.3-astra', hardTurnLimit: 100, turnLimit: 85,
        observedAt: '2026-12-23T16:50:53.822Z', source: 'fixture'},
      'deepseek-v4.1-flash': {model: 'deepseek-v4.1-flash', hardInputItemLimit: 1000, inputItemLimit: 800,
        observedAt: '2026-12-19T20:24:00+08:00', source: 'fixture'}
    }, evidence: []}), 'utf8');
  const configFile = path.join(root, 'config.yaml');
  fs.writeFileSync(configFile, [
    'codex-api-key:',
    '  - api-key: "fixture-one"',
    '    base-url: "https://provider-a.example.com"',
    '  - api-key: "fixture-two"',
    '    base-url: "https://provider-c.example.com"',
    ''
  ].join('\n'), 'utf8');
  const accountsFile = path.join(root, 'accounts.txt');
  fs.writeFileSync(accountsFile, '# fixture\nhttps://provider-d.example.com,fixture-token-not-a-secret,codex\n', 'utf8');

  const common = {phase: 'upstream', error_owner: 'provider', error_source: 'upstream_http',
    platform: 'openai', stream: true, user_email: 'PRIVATE-USER@example.invalid', client_ip: '203.0.113.9'};
  const adminRecords = [
    {...common, id: 61204, created_at: '2026-12-29T02:14:47.900Z', status_code: 400,
      type: 'upstream_error', model: 'gpt-6.3-astra', account_id: 4342,
      account_name: 'CODEX-provider-b.example.com-c60e0aaf', message: 'Upstream request failed',
      upstream_error_message: 'Upstream request failed'},
    {...common, id: 61218, created_at: '2026-12-29T02:28:08.000Z', status_code: 400,
      type: 'upstream_error', model: 'gpt-6.3-astra', account_id: 4342,
      account_name: 'CODEX-provider-b.example.com-c60e0aaf', message: 'Upstream request failed',
      upstream_error_message: '本站只收文本，请去掉图片、音频、文件等非文本内容'},
    {...common, id: 61239, created_at: '2026-12-29T02:57:05.000Z', status_code: 400,
      type: 'upstream_error', model: 'gpt-6.3-astra', account_id: 4342,
      account_name: 'CODEX-provider-b.example.com-c60e0aaf', message: 'Upstream request failed',
      upstream_error_message: '本站不支持上下文压缩，请直接新开一个会话继续（此前已完成的轮次会自动保留计入通过率）'},
    {...common, id: 61225, created_at: '2026-12-29T02:32:02.000Z', status_code: 502,
      type: 'upstream_error', model: 'gpt-6.3-astra', account_id: 4158,
      account_name: 'CODEX-provider-a.example.com-68112d3b', message: 'Upstream HTTP/2 stream failed'},
    {...common, id: 61220, created_at: '2026-12-29T02:20:00.000Z', status_code: 400,
      type: 'upstream_error', model: 'gpt-6.2-sol', account_id: 4271,
      account_name: 'CODEX-provider-d.example.com-99954723', message: 'Upstream request failed',
      upstream_error_message: '当前会话模型已回复 105 轮，达到上限。 This conversation has reached 105 model turns.'},
    {...common, id: 61221, created_at: '2026-12-29T02:10:00.000Z', status_code: 400,
      type: 'upstream_error', model: 'deepseek-v4.1-flash', account_id: 4015,
      account_name: 'CODEX-provider-c.example.com-b65d77bc', message: 'Upstream request failed',
      upstream_error_message: 'The parameter `input` specified in the request are not valid: Invalid input: Maximum of 1000 items allowed in input.'},
    {...common, id: 61226, created_at: '2026-12-29T02:05:00.000Z', status_code: 400,
      type: 'upstream_error', model: 'gpt-6.3-astra', account_id: 4158,
      account_name: 'CODEX-provider-a.example.com-68112d3b', message: 'Upstream request failed',
      upstream_error_message: "model 'gpt-6.3-astra' rejects images larger than 1048576 bytes (got 2745238 bytes)"}
  ];
  const options = {
    runtime, sessionsDir, ccSwitchLog: ccLog, filterLog, learnedFile, settingsPath,
    configFile, accountsFile, lookbackHours: 24,
    now: new Date('2026-12-29T03:10:00Z'),
    adminFetcher: async () => ({records: adminRecords, total: adminRecords.length})
  };

  const first = await observer.scanObserver(options);
  assert.equal(first.ok, true);
  const state = first.state;
  assert.equal(state.sources.codexSessions.available, true);
  assert.equal(state.sources.codexSessions.errorsThisScan, 1);
  assert.equal(state.sources.ccSwitch.available, true);
  assert.equal(state.sources.ccSwitch.errorLines, 1);
  assert.equal(state.sources.filterLog.nativeCompactionFailures, 1);
  assert.equal(state.sources.sub2apiOps.recordsFetched, adminRecords.length);
  assert.equal(state.sources.sub2apiOps.reachable, true);
  assert.equal(state.codexErrors.length, 1);
  assert.equal(state.codexErrors[0].kind, 'upstream_error');
  assert.equal(state.codexErrors[0].model, 'gpt-6.3-astra');
  assert.equal(state.codexErrors[0].session, sessionId);

  // The generic 400 aligns with the failed native-compaction request; the detail
  // record carries the explicit text-only and compaction capability statements.
  const evidence = Object.fromEntries(state.recentEvidence.map(item => [item.evidenceId, item]));
  assert.equal(evidence[61204].kind, 'native_compaction_rejected');
  assert.equal(evidence[61218].kind, 'text_only');
  assert.equal(evidence[61239].kind, 'compaction_unsupported');
  assert.equal(evidence[61225].kind, 'http2_stream_error');
  assert.equal(evidence[61220].kind, 'session_turn_limit');
  assert.equal(evidence[61220].hardTurnLimit, 105);
  assert.equal(evidence[61221].kind, 'input_item_limit');
  assert.equal(evidence[61221].hardInputItemLimit, 1000);
  assert.equal(evidence[61226].kind, 'image_limit');
  assert.equal(evidence[61226].hardImageBytes, 1048576);

  assert.equal(state.models['gpt-6.3-astra'].hardTurnLimit, 100, 'a permissive later channel must not weaken 100');
  assert.equal(state.models['gpt-6.3-astra'].turnLimit, 85);
  assert.equal(state.models['gpt-6.2-sol'].hardTurnLimit, 105);
  assert.equal(state.models['gpt-6.2-sol'].turnLimit, 89);
  assert.equal(state.models['deepseek-v4.1-flash'].hardInputItemLimit, 1000);
  assert.equal(state.models['deepseek-v4.1-flash'].inputItemLimit, 800);

  assert.ok(state.channels['provider-b.example.com'].textOnly);
  assert.ok(state.channels['provider-b.example.com'].nativeCompactionUnsupported);
  assert.ok(state.channels['provider-b.example.com'].newSessionRequired);
  assert.equal(state.channels['provider-b.example.com'].counts.native_compaction_rejected, 1);
  assert.equal(state.channels['provider-b.example.com'].counts.compaction_unsupported, 1);
  assert.equal(state.channels['provider-a.example.com'].imageLimitBytes, 1048576);
  assert.equal(state.channels['provider-d.example.com'].hardTurnLimit, 105);
  assert.equal(state.channels['provider-c.example.com'].hardInputItemLimit, 1000);
  assert.deepEqual(state.localConfig.observedHostsNotInLocal, ['provider-b.example.com']);
  assert.equal(state.links.length, 1);
  assert.equal(state.links[0].evidenceId, 61218);
  assert.equal(state.links[0].kind, 'text_only');
  assert.equal(state.counts.adminErrors, adminRecords.length);

  const serialized = JSON.stringify(state);
  for (const secret of ['SUPER-SECRET-ADMIN-KEY', 'fixture-token-not-a-secret', 'PRIVATE-USER@example.invalid',
    '203.0.113.9', 'data:image', 'CONTEXT CHECKPOINT COMPACTION']) {
    assert.ok(!serialized.includes(secret), 'observer state must not persist ' + secret);
  }
  const policies = observer.readObserverModelPolicies(runtime);
  assert.equal(policies['gpt-6.3-astra'].hardTurnLimit, 100);
  assert.equal(policies['gpt-6.2-sol'].turnLimit, 89);
  assert.equal(policies['deepseek-v4.1-flash'].inputItemLimit, 800);

  // A second scan is idempotent for already-seen evidence and picks up newly
  // appended Codex errors incrementally.
  fs.appendFileSync(sessionFile, jsonl([errorLine('2026-12-29T02:57:05.370Z')]), 'utf8');
  const second = await observer.scanObserver(options);
  assert.equal(second.ok, true);
  assert.equal(second.state.codexErrors.length, 2);
  assert.equal(second.state.counts.adminErrors, adminRecords.length);
  assert.equal(second.state.recentEvidence.length, adminRecords.length);
  assert.ok(second.state.links.some(link => link.evidenceId === 61239 && link.kind === 'compaction_unsupported'));
  assert.equal(second.state.counts.codexErrors, 2);
  const publicState = observer.readPublicObserverState(runtime);
  assert.equal(publicState.codexErrors.length, 2);
  // A narrower scan must not turn retained evidence into a new incident or erase learned limits.
  const narrow = await observer.scanObserver({...options, now: '2026-12-29T03:43:05.370Z', lookbackHours: 1});
  assert.equal(narrow.state.sources.codexSessions.recentErrors, 1);
  assert.equal(narrow.state.sources.codexSessions.retainedErrors, 2);
  assert.equal(narrow.state.counts.codexErrors, 2);
  assert.equal(narrow.state.counts.links, 1);
  assert.equal(narrow.state.links[0].evidenceId, 61239);
  const expired = await observer.scanObserver({...options, now: '2026-12-30T03:57:05.370Z'});
  assert.equal(expired.state.sources.codexSessions.recentErrors, 0);
  assert.deepEqual(expired.state.links, []);
  assert.equal(expired.state.channels['provider-d.example.com'].hardTurnLimit, 105);
  assert.equal(expired.state.counts.adminErrors, adminRecords.length);
  const wider = await observer.scanObserver({...options, now: '2026-12-30T03:57:05.370Z', lookbackHours: 48});
  assert.equal(wider.state.sources.codexSessions.recentErrors, 2);
  assert.equal(wider.state.sources.codexSessions.errorsThisScan, 0);
  assert.equal(wider.state.counts.links, 2);
  assert.equal(JSON.stringify(publicState).includes('SUPER-SECRET-ADMIN-KEY'), false);
  const saved = JSON.parse(fs.readFileSync(path.join(runtime, 'codex-observer-state.json'), 'utf8'));
  assert.ok(Array.isArray(saved.admin.seenIds) && saved.admin.seenIds.length >= adminRecords.length);
  assert.equal(JSON.stringify(saved).includes('PRIVATE-USER@example.invalid'), false);
});

test('observer fetches the detailed upstream cause only for generic list wrappers', async () => {
  const generic = {id: 77, status_code: 400, type: 'upstream_error', message: 'Upstream request failed'};
  assert.equal(observer.needsAdminDetail(generic), true);
  assert.equal(observer.needsAdminDetail({...generic, upstream_error_message: '本站只收文本'}), false);
  assert.equal(observer.needsAdminDetail({id: 78, status_code: 502, type: 'upstream_error',
    message: 'Upstream HTTP/2 stream failed'}), false);
  const calls = [];
  const detail = await observer.fetchAdminErrorDetail({baseUrl: 'https://example.invalid', adminKey: 'fixture-key'},
    77, async (url, options) => {
      calls.push({url, options});
      return {ok: true, json: async () => ({data: {...generic, upstream_error_message: '本站只收文本，请去掉图片'}})};
    });
  assert.equal(detail.upstream_error_message, '本站只收文本，请去掉图片');
  assert.equal(calls.length, 1);
  assert.match(calls[0].url, /\/api\/v1\/admin\/ops\/errors\/77$/);
  assert.equal(calls[0].options.headers['x-api-key'], 'fixture-key');
  assert.equal(calls[0].options.redirect, 'error');
});

test('observer classifies the documented upstream limit and compaction messages', () => {
  assert.equal(observer.classifyMessage('本站只收文本，请去掉图片、音频、文件等非文本内容', 400, 'invalid_request_error').kind, 'text_only');
  assert.equal(observer.classifyMessage('本站不支持上下文压缩，请直接新开一个会话继续', 400, 'invalid_request_error').kind, 'compaction_unsupported');
  const turns = observer.classifyMessage('This conversation has reached 105 model turns.', 400, 'invalid_request_error');
  assert.equal(turns.kind, 'session_turn_limit');
  assert.equal(turns.hardTurnLimit, 105);
  const items = observer.classifyMessage('Maximum of 1000 items allowed in input.', 400, 'invalid_request_error');
  assert.equal(items.kind, 'input_item_limit');
  assert.equal(items.hardInputItemLimit, 1000);
  const image = observer.classifyMessage('model rejects images larger than 1048576 bytes (got 2745238 bytes)', 400, 'invalid_request_error');
  assert.equal(image.kind, 'image_limit');
  assert.equal(image.hardImageBytes, 1048576);
  assert.equal(observer.classifyMessage('Upstream response exceeded the maximum stream duration', 502, 'stream_timeout').kind, 'stream_timeout');
  assert.equal(observer.classifyMessage('stream error: stream disconnected before completion: stream closed before response.completed', 502, 'server_error').kind, 'stream_disconnected');
});

test('observer scopes compact pairs to one listener and local-only never invokes ops',async t=>{
 const runtime=fs.mkdtempSync(path.join(os.tmpdir(),'observer-pairs-'));
 t.after(()=>fs.rmSync(runtime,{recursive:true,force:true}));
 const file=path.join(runtime,'filter.log');
 const time=new Date().toISOString();
 fs.writeFileSync(file,jsonl(['native-compaction-request','listening','request-finished','native-compaction-request','native-compaction-completed','native-compaction-completed','request-finished','native-compaction-request','request-finished'].map((event,i)=>({time,event,requestId:i<3?1:i<7?2:3,outcome:'failed',status:'completed'}))));
 const r=observer.scanNativeCompactionFailures(file,0);
 assert.equal(r.requests,3);assert.equal(r.completed,1);assert.deepEqual(r.failures.map(x=>x.requestId),[3]);
 let calls=0;
 const result=await observer.scanObserver({runtime,sessionsDir:runtime,configFile:path.join(runtime,'empty'),accountsFile:path.join(runtime,'empty'),ccSwitchLog:path.join(runtime,'empty'),localOnly:true,adminSettings:{configured:true},adminFetcher:async()=>{calls++;return {records:[]}}});
 assert.equal(calls,0);assert.equal(result.state.sources.filterLog.nativeCompactionRequests,3);
});

test('ingress capacity and output budget observations never teach session or image limits',()=>{
  for (const [message,code,kind] of [
    ['Request body buffering capacity is exhausted; retry later','model_not_found','request_body_buffering_capacity'],
    ['request body memory budget exhausted','server_is_overloaded','request_body_buffering_capacity'],
    ['','max_output_tokens','max_output_tokens'],
    ['','server_is_overloaded','overloaded']]) {
    const info=observer.classifyMessage(message,null,code);
    assert.equal(info.kind,kind);
    assert.notEqual(observer.labelForKind(info.kind),'其他');
    for (const key of ['hardTurnLimit','hardInputItemLimit','hardContextTokens','hardImageBytes']) assert.equal(info[key],null);
  }
  assert.notEqual(observer.classifyMessage('request body memory budget exhausted',429,'rate_limit_exceeded').kind,'request_body_buffering_capacity');
  assert.notEqual(observer.classifyMessage('Parameter max_output_tokens must be an integer',400,'invalid_request_error').kind,'max_output_tokens');
});
