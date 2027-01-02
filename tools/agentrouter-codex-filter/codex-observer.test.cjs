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


test('connection failures have separate backoff and never imply a retry limit or successful replay', t => {
  const {DatabaseSync} = require('node:sqlite');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'observer-connect-'));
  t.after(() => fs.rmSync(directory, {recursive:true, force:true}));
  const file = path.join(directory, 'log.sqlite');
  const db = new DatabaseSync(file);
  const turn = '01234567-89ab-cdef-0123-456789abcdef';
  const retry = 'stream connection failed; waiting to retry turn_id=' + turn
    + ' error=Connection failed: error sending request retry_delay=';
  try {
    db.exec('CREATE TABLE logs(ts INTEGER, target TEXT, feedback_log_body TEXT, thread_id TEXT); CREATE INDEX by_time ON logs(ts)');
    const add = db.prepare('INSERT INTO logs VALUES(1, ?, ?, ?)');
    for (const [thread, text] of [['one',retry+'5s'],['two',retry+'60s'],['one',retry+'100ms'],
      ['three',retry+'60s private-input'],['four','private-input turn_id='+turn+' retry_delay=60s'],
      ['one','turn_id='+turn+' request=Sampling retries=1 max_retries=5 delay=5s error_kind="stream"']]) {
      add.run('codex_core::responses_retry',text,thread);
    }
  } finally { db.close(); }
  const data = observer.scanCodexRetries(file,0,2000);
  assert.equal(data.events,6);
  assert.equal(data.connectionFailed,3);
  assert.equal(data.maxConnectionDelayMs,60000);
  assert.equal(data.other,2);
  assert.equal(data.turns,2);
  assert.equal(data.sampling,1);
  assert.equal(data.highestRetry,1);
  assert.equal(data.atLimit,0);
  assert.doesNotMatch(JSON.stringify(data), /private-input|01234567|thread_id/);
  assert.match(observer.formatObserverStatus({...observer.emptyPublicState(), sources:{codexRetries:data}}), /连接发送失败 3.*60000 ms/);
});

test('native diagnostics never link recycled numbers across service instances without a lifecycle line', t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'observer-instance-'));
  t.after(() => fs.rmSync(directory, {recursive:true, force:true}));
  const file = path.join(directory, 'filter.log');
  const one = 'a'.repeat(24), two = 'b'.repeat(24);
  const rows = [[one,'native-compaction-request','model-first'],[two,'request-finished'],
    [two,'native-compaction-request','model-second'],[one,'native-compaction-completed'],
    [two,'request-finished'],[undefined,'request-finished']];
  fs.writeFileSync(file, rows.map(([logInstance,event,model]) => JSON.stringify({logInstance,event,model,
    requestId:1,time:'2027-01-01T10:00:00Z',outcome:'failed',status:'success'})).join('\n')+'\n');
  const result = observer.scanNativeCompactionFailures(file,0);
  assert.equal(result.requests,2);
  assert.equal(result.completed,1);
  assert.equal(result.failures.length,1);
  assert.equal(result.failures[0].model,'model-second');
  assert.equal(result.failures[0].requestId,1);
  assert.doesNotMatch(JSON.stringify(result), /aaaaaaaaaaaa|bbbbbbbbbbbb/);
});


test('conflicting limits cannot train the proxy, local session or operations observer',()=>{
  const {observedLimitPolicy,errorDiagnostic}=require('./context-guard.cjs');
  const ts='2027-01-01T12:00:00Z';
  const admin=(a,b)=>observer.evidenceFromAdminRecord({id:61,status_code:400,phase:'upstream',model:'fixture',
    upstream_error_message:a,error_message:b,created_at:ts},[]);
  const local=(a,b)=>observer.extractSessionErrors([{timestamp:ts,type:'event_msg',payload:{type:'task_complete',
    error:{message:a,status:400},response:{error:{message:b}}}}],{sinceMs:0,nowMs:Date.parse(ts),session:'fixture'}).errors[0];
  for (const [a,b,field] of [
    ['Reached 7 model turns','Reached 11 model turns','hardTurnLimit'],
    ['Reached 7 model turns','No session turn limit','hardTurnLimit'],
    ['Reached 7 model turns','每分钟最多允许 7 次请求','hardTurnLimit'],
    ['Maximum context length is 5000 tokens','Maximum context length is 9000 tokens','hardContextTokens'],
    ['Maximum of 75 items allowed in input','Maximum of 79 items allowed in input','hardInputItemLimit'],
    ['Reached 7 model turns','Maximum of 75 items allowed in input','hardTurnLimit'],
    ['Image size limit is 16 KiB','Image size limit is 8 KiB','hardImageBytes'],
    ['Image size limit is 16 KiB','No size limit on images','hardImageBytes'],
    ['Image size limit is 16 KiB','Maximum context length is 5000 tokens','hardImageBytes']
  ]) {
    for (const route of [local,admin]) {
      assert.ok(route(a,a)[field],field+' repeat');
      assert.ok(route(a,'Upstream request failed')[field],field+' generic wrapper');
      assert.equal(route(a,b)[field],null,route.name+' '+a+' / '+b);
    }
    if(field!=='hardImageBytes') {
      for(const extra of [{error_message:b},{response:{error:{message:b}}},{errors:[{detail:b}]},{cause:{message:b}}]){
        const envelope={error:{message:a},...extra};
        assert.equal(observedLimitPolicy('fixture',envelope),null,b);
        assert.notEqual(errorDiagnostic(envelope).kind,'contextLimit');
      }
      assert.ok(observedLimitPolicy('fixture',{error:{message:a},metadata:{error:b},input:[{message:b}],output:[{message:b}]}));
    }
  }
  for(const message of ['Reached 7 model turns; reached 11 model turns','Session turn limit: 7, session turn limit: 9',
    'Reached 7 model turns. Maximum of 75 items allowed in input', '已回复 7 轮，但当前会话最多支持 17 轮'])
    assert.equal(observedLimitPolicy('fixture',{error:{message}}),null,message);
  assert.equal(observedLimitPolicy('fixture',{error:{message:'Reached 7 model turns',turn_limit:8}}),null);
  assert.equal(observedLimitPolicy('fixture',{error:{message:'Reached 7 model turns'},error_message:'{"error":{"message":"Reached 8 model turns"}}'}),null);
});

test('session metadata preserves terminal rejections, typed output reasons and numeric codes without guessing caps',()=>{
  const ts='2027-01-01T12:00:00Z';
  const classify=(error, extra={})=>observer.extractSessionErrors([{timestamp:ts,type:'event_msg',payload:{type:'task_complete',error,...extra}}],
    {sinceMs:0,nowMs:Date.parse(ts),session:'fixture'}).errors[0];
  for(const [error,kind] of [
    [{type:'invalid_request_error',status:429,code:'rate_limit_exceeded',message:'Reached 7 model turns'},'rate_limit'],
    [{type:'upstream_error',code:'unauthorized',message:'session_turn_limit: 4'},'auth_unavailable'],
    [{code:'max_output_tokens'},'max_output_tokens'],
    [{code:'subscription_error', message:'Reached 6 model turns'},'business_limit'],
    [{code:'permission_error', message:'Reached 6 model turns'},'auth_unavailable'],
    [{codex_error_info:'usage_limit_exceeded',message:'Reached 6 model turns'},'business_limit'],
    [{type:'upstream_error',code:'max_output_tokens',message:'Reached 7 model turns'},'max_output_tokens'],
    [{response:{incomplete_details:{reason:'max_output_tokens'}}},'max_output_tokens'],
    [{message:JSON.stringify({error:{message:'session_turn_limit: 12',type:4,code:402}})},'business_limit'],
    [{status_code:401,message:JSON.stringify({error:{code:'max_output_tokens'}})},'auth_unavailable'],
    [{message:JSON.stringify({error:{type:9,code:400,message:'example'}})},'upstream_400'],
    [{message:'request body memory budget exhausted',codex_error_info:'model_not_found'},'request_body_buffering_capacity'],
    [{message:'session_turn_limit: 9',codex_error_info:{http_status_code:403}},'auth_unavailable'],
  ]) {
    const event=classify(error);assert.equal(event?.kind,kind,JSON.stringify(error));assert.equal(event.hardTurnLimit,null);
    assert.equal(event.hardInputItemLimit,null);assert.equal(event.hardContextTokens,null);
  }
  assert.equal(classify('Reached 7 model turns',{status_code:429}).kind,'rate_limit');
  assert.equal(classify('stream disconnected before completion').errorType,null);
  assert.equal(classify({type:'upstream_error',code:'session_turn_limit_exceeded',message:'Reached 7 model turns'}).hardTurnLimit,7);
});

test('incremental reader skips oversized records, preserves partial UTF-8 lines and resets stale cursors',t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'observer-cursor-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const file=path.join(dir,'stream.jsonl'), cap=16*1024*1024;
  fs.writeFileSync(file,Buffer.alloc(cap,97));
  const first=observer.readSessionDelta(file,{offset:0});
  assert.equal(first.nextOffset,cap);assert.equal(first.discardUntilNewline,true);
  fs.appendFileSync(file,'{"poison":true}\r\n{"good":1}\n{"partial":"');
  const second=observer.readSessionDelta(file,{offset:first.nextOffset,discardUntilNewline:true});
  assert.deepEqual(second.lines,[{good:1}]);assert.ok(!second.discardUntilNewline);
  const cursor={offset:second.nextOffset,fileIdentity:second.fileIdentity,size:second.size};
  fs.appendFileSync(file,Buffer.from('图').subarray(0,1));assert.equal(observer.readSessionDelta(file,cursor).nextOffset,cursor.offset);
  fs.appendFileSync(file,Buffer.from('图').subarray(1));fs.appendFileSync(file,'"}\n');
  assert.deepEqual(observer.readSessionDelta(file,cursor).lines,[{partial:'图'}]);
  fs.writeFileSync(file,'{"replacement":true}\n');
  const replacement=observer.readSessionDelta(file,cursor);assert.ok(replacement.reset);assert.deepEqual(replacement.lines,[{replacement:true}]);
  assert.ok(observer.readSessionDelta(file,{offset:2,fileIdentity:'old'}).reset);
});

test('observer catches up across large rows, reports partial tails, and clears model attribution on truncation',async t=>{
  const runtime=fs.mkdtempSync(path.join(os.tmpdir(),'observer-oversize-'));
  t.after(()=>fs.rmSync(runtime,{recursive:true,force:true}));
  const sessionsDir=path.join(runtime,'sessions');fs.mkdirSync(sessionsDir);
  const file=path.join(sessionsDir,'fixture-11111111-1111-4111-8111-111111111111.jsonl');
  const now=new Date(),options={runtime,codexHome:runtime,sessionsDir,now,localOnly:true,ccSwitchLog:path.join(runtime,'cc-switch.log'),configFile:path.join(runtime,'config.yaml'),accountsFile:path.join(runtime,'accounts.txt'),settingsPath:path.join(runtime,'missing')};
  const error=code=>jsonl([{timestamp:now.toISOString(),type:'event_msg',payload:{type:'task_complete',error:{code}}}]);
  fs.writeFileSync(file,jsonl([{type:'turn_context',payload:{model:'old-model'}}]));await observer.scanObserver(options);
  fs.appendFileSync(file,Buffer.alloc(16*1024*1024,120));fs.appendFileSync(file,error('source_model_unavailable')+error('max_output_tokens')+'{"tmp"');
  const {state}=await observer.scanObserver(options);const stats=state.sources.codexSessions;
  assert.equal(stats.errorsThisScan,1);assert.equal(stats.filesScanned,1);assert.equal(stats.pendingFiles,1);assert.equal(stats.pendingBytes,6);
  assert.equal(stats.oversizedLines,1);assert.equal(state.codexErrors[0].model,'old-model');assert.equal(state.codexErrors[0].kind,'max_output_tokens');
  assert.match(observer.formatObserverStatus(state),/待续读.*1.*6/);
  fs.writeFileSync(file,error('source_model_unavailable'));
  const second=(await observer.scanObserver(options)).state;assert.equal(second.sources.codexSessions.pendingFiles,0);
  assert.equal(second.codexErrors.find(row=>row.kind==='source_model_unavailable').model,null);
  assert.equal((await observer.scanObserver(options)).state.sources.codexSessions.errorsThisScan,0);
});

test('admin status, detail and matching respect stronger terminal evidence',()=>{
  const base={id:11,status_code:400,phase:'upstream',type:'upstream_error',model:'demo',message:'Upstream request failed',created_at:'2027-01-01T11:00:00.000Z'};
  for(const [extra,kind] of [[{upstream_status_code:429},'rate_limit'],[{is_business_limited:true},'business_limit'],[{upstream_status_code:403},'auth_unavailable'],[{status_code:402,upstream_status_code:400},'business_limit']]){
    const record={...base,...extra,upstream_error_message:'session_turn_limit: 7'};
    const result=observer.evidenceFromAdminRecord(record,[]);assert.equal(result.kind,kind);assert.equal(result.hardTurnLimit,null);
  }
  const evidence=detail=>observer.evidenceFromAdminRecord({...base,upstream_error_detail:detail},[]);
  assert.equal(evidence('{"error":{"message":"session_turn_limit: 7"}}').hardTurnLimit,7);
  assert.equal(evidence('{"request":{"message":"session_turn_limit: 7"}}').hardTurnLimit,null);
  assert.equal(evidence('{"error":{"message":"session_turn_limit: 7","status":429,"status":400}}').hardTurnLimit,null);
  assert.equal(observer.classifyMessage('',504).kind,'gateway_timeout_504');
  assert.equal(observer.classifyMessage('',524).kind,'gateway_timeout_524');
  const error={at:base.created_at,model:base.model,kind:'max_output_tokens'};
  const rows=['text_only','max_output_tokens'].map((kind,k)=>({...error,kind,at:new Date(Date.parse(error.at)+k+1).toISOString(),source:'sub2api-ops',evidenceId:k+1}));
  assert.equal(observer.linkCodexErrors([error],rows)[0].evidenceId,2);
  assert.deepEqual(observer.linkCodexErrors([error],rows.slice(0,1)),[]);
  assert.equal(observer.linkCodexErrors([{...error,kind:'upstream_error'}],rows)[0].evidenceId,1);
});

test('backlog is redacted, preserves detail eligibility and cannot erase denial evidence',async t=>{
  const runtime=fs.mkdtempSync(path.join(os.tmpdir(),'observer-queue-'));t.after(()=>fs.rmSync(runtime,{recursive:true,force:true}));
  const now=new Date(),marker='PRIVATE-ERROR-MARKER';
  const records=[{id:31,message:'Upstream request failed '+marker,upstream_status_code:429},{id:32,error_message:'Upstream request failed'},
    {id:33,message:'Upstream request failed',is_business_limited:true}].map(r=>({...r,created_at:now.toISOString(),account_name:marker,model:'sample',phase:'upstream',type:'upstream_error',status_code:400}));
  const settingsPath=path.join(runtime,'settings.json');fs.writeFileSync(settingsPath,JSON.stringify({sub2api_base_url:'https://example.invalid',sub2api_admin_key:'fixture'}));
  const options={runtime,codexHome:runtime,ccSwitchLog:path.join(runtime,'cc-switch.log'),configFile:path.join(runtime,'config.yaml'),accountsFile:path.join(runtime,'accounts.txt'),settingsPath,now,adminFetcher:async()=>records,detailFetcher:async()=>null};
  const first=await observer.scanObserver(options);assert.equal(first.state.sources.sub2apiOps.detailPending,3);
  const stored=fs.readFileSync(path.join(runtime,'codex-observer-state.json'),'utf8');assert.ok(!stored.includes(marker));
  const calls=[];const second=await observer.scanObserver({...options,adminFetcher:async()=>[{...records[0],upstream_status_code:400,upstream_error_message:'Reached 6 model turns'}],
    detailFetcher:async({id})=>{calls.push(id);return {id,upstream_status_code:400,is_business_limited:false,upstream_error_message:id===32?'本站只收文本':'Reached 6 model turns'};}});
  assert.deepEqual(calls.sort(),[32,33]);assert.equal(second.state.sources.sub2apiOps.detailPending,0);
  assert.deepEqual(second.state.recentEvidence.map(x=>x.kind).sort(),['business_limit','rate_limit','text_only']);
  assert.ok(!second.state.models.sample?.hardTurnLimit);
});


test('reason-only failure, unauthorized phase and conflicting ops identities cannot teach channel limits',async t=>{
  const now=new Date();const ts=now.toISOString();
  const local=observer.extractSessionErrors([{type:'event_msg',timestamp:ts,payload:{type:'error',code:'max_output_tokens'}}],{sinceMs:0,nowMs:now.getTime()});
  assert.equal(local.errors[0]?.kind,'max_output_tokens');
  const record={id:9,created_at:ts,status_code:400,phase:'upstream',account_id:7,model:'base',message:'Upstream request failed'};
  assert.ok(!observer.evidenceFromAdminRecord({...record,phase:'account_auth',upstream_error_message:'Reached 6 model turns'},[]).hardTurnLimit);
  assert.equal(observer.needsAdminDetail({...record,phase:'request'}),false);
  const runtime=fs.mkdtempSync(path.join(os.tmpdir(),'observer-scope-'));t.after(()=>fs.rmSync(runtime,{recursive:true,force:true}));
  const calls=[];const options={runtime,codexHome:runtime,now,adminSettings:{configured:true},
    ccSwitchLog:path.join(runtime,'missing'),configFile:path.join(runtime,'missing'),accountsFile:path.join(runtime,'missing'),
    adminFetcher:async()=>[{...record,phase:'request',id:12},record,{...record,id:10},{...record,id:11}],
    detailFetcher:async({id})=>{calls.push(id);return {id,upstream_error_message:'Reached 6 model turns',...[{account_id:38},{model:'not-base'},{phase:'request'}][id-9]};}};
  const result=(await observer.scanObserver(options)).state;assert.deepEqual(calls.sort((a,b)=>a-b),[9,10,11]);
  assert.equal(result.sources.sub2apiOps.detailPending,3);assert.equal(result.recentEvidence.length,0);
});

test('observer holds a live scan across the lock age and releases only its own lock',async t=>{
  const runtime=fs.mkdtempSync(path.join(os.tmpdir(),'observer-lock-'));t.after(()=>fs.rmSync(runtime,{recursive:true,force:true}));
  const lock=path.join(runtime,'codex-observer.lock'),now=new Date();let resolve;
  const options={runtime,codexHome:runtime,now,adminSettings:{configured:true},ccSwitchLog:path.join(runtime,'missing'),
    configFile:path.join(runtime,'missing'),accountsFile:path.join(runtime,'missing')};
  const running=observer.scanObserver({...options,adminFetcher:()=>new Promise(done=>{resolve=done;})});
  const other=await observer.scanObserver({...options,now:new Date(now.getTime()+240000),adminFetcher:async()=>[]});
  resolve([]);await running;assert.equal(other.locked,true);assert.ok(!fs.existsSync(lock));
  const race=observer.scanObserver({...options,adminFetcher:()=>new Promise(done=>{resolve=done;})});
  fs.writeFileSync(lock,'changed-owner');resolve([]);const outcome=await race;
  assert.equal(outcome.locked,true);assert.equal(fs.readFileSync(lock,'utf8'),'changed-owner');
});

test('truncated admin pages and pending detail batches do not present an empty current window',async t=>{
  const runtime=fs.mkdtempSync(path.join(os.tmpdir(),'observer-page-'));t.after(()=>fs.rmSync(runtime,{recursive:true,force:true}));
  const now=new Date();const options={runtime,codexHome:runtime,now,adminSettings:{configured:true},ccSwitchLog:path.join(runtime,'missing'),
    configFile:path.join(runtime,'missing'),accountsFile:path.join(runtime,'missing')};
  const records=Array.from({length:1000},(_,k)=>({id:k+1,created_at:now.toISOString(),phase:'upstream',message:'Upstream request failed',status_code:400}));
  let result=await observer.scanObserver({...options,adminFetcher:async()=>({records,total:1200}),detailFetcher:async({id})=>({id,upstream_error_message:'Upstream HTTP/2 stream failed'})});
  assert.equal(result.state.status,'degraded');assert.equal(result.state.sources.sub2apiOps.pageTruncated,true);
  assert.equal(result.state.sources.sub2apiOps.detailPending,800);
  for(let k=1;k<5;k++)result=await observer.scanObserver({...options,now:new Date(now.getTime()+k*600000),adminFetcher:async()=>[],detailFetcher:async({id})=>({id,upstream_error_message:'Upstream HTTP/2 stream failed'})});
  assert.equal(result.state.sources.sub2apiOps.detailPending,0);assert.equal(result.state.counts.adminRecords,1000);
});

test('CLI shows dated stale snapshots, remaining work and local-only summaries without raw details',()=>{
  const state={...observer.emptyPublicState(),status:'ready',generatedAt:'2026-12-25T00:00:00Z',lookbackHours:24,
    codexErrors:[{at:'2026-12-24T23:59:58Z',kind:'max_output_tokens',model:'demo',session:'private-id',message:'private-body'},
      {at:'2026-12-23T23:00:00Z',kind:'text_only',model:'outside'}]};
  const status=observer.formatObserverStatus(state,Date.parse('2026-12-26T00:00:00Z'));
  assert.match(status,/快照过期/);assert.match(status,/2026-12-25/);assert.match(status,/单次输出未完成.*demo/);
  assert.doesNotMatch(status,/outside|private-id|private-body/);
  assert.doesNotMatch(observer.formatObserverStatus(state,Date.parse(state.generatedAt)+60000),/快照过期/);
});


function observerReplayFixture(t) {
  const runtime=fs.mkdtempSync(path.join(os.tmpdir(),'observer-replay-'));
  t.after(()=>fs.rmSync(runtime,{recursive:true,force:true}));
  const missing=path.join(runtime,'missing');
  const options={runtime,now:new Date(),codexHome:runtime,ccSwitchLog:missing,configFile:missing,accountsFile:missing,
    adminSettings:{configured:true,baseUrl:'https://example.invalid',adminKey:'fixture'}};
  const record={id:19,created_at:options.now.toISOString(),phase:'upstream',account_id:7,model:'prod',requested_model:'aliasA',
    status_code:400,upstream_error_message:'Reached 42 model turns'};
  return {options,record,readInternal:()=>JSON.parse(fs.readFileSync(path.join(runtime,'codex-observer-state.json'),'utf8'))};
}

test('observer replay recovers a failed public rename even after the list entry expires',async t=>{
  const {options,record}=observerReplayFixture(t);
  const original=fs.renameSync, file=path.join(options.runtime,'codex-observer.json');
  let first=true;
  try {
    fs.renameSync=function(from,to){
      if(to===file && first){first=false;throw Object.assign(new Error('public write failed'),{code:'EPERM'});}
      return original.call(fs,from,to);
    };
    await assert.rejects(observer.scanObserver({...options,adminFetcher:async()=>[record]}),/public write failed/);
  } finally {fs.renameSync=original;}
  const retry=(await observer.scanObserver({...options,adminFetcher:async()=>[]})).state;
  assert.equal(retry.counts.adminErrors,1);assert.equal(retry.models.prod?.hardTurnLimit,42);
  const again=(await observer.scanObserver({...options,adminFetcher:async()=>[record]})).state;
  assert.equal(again.counts.adminErrors,1);assert.ok(!fs.readFileSync(file,'utf8').includes('seenIds'));
});

test('observer replay resumes a frozen time range after the sixth page and deduplicates the overlap',async t=>{
  const {options,record,readInternal}=observerReplayFixture(t);const calls=[];
  const scan=async step=>(await observer.scanObserver({...options,now:new Date(+options.now+step*15000),fetchImpl:async url=>{
    const q=new URL(url).searchParams,page=Number(q.get('page')),size=Number(q.get('page_size'));
    const total=size*6+Math.min(100,size),start=(page-1)*size;
    calls.push({page,start:q.get('start_time'),end:q.get('end_time')});
    const items=Array.from({length:Math.min(size,Math.max(0,total-start))},(_,i)=>({...record,id:start+i+1,
      upstream_error_message:page>6?'Reached 42 model turns':'Reached 570 model turns'}));
    return {ok:true,json:async()=>({data:{total,items}})};
  }})).state;
  const a=await scan(0);assert.equal(a.status,'degraded');assert.equal(a.models.prod.hardTurnLimit,570);
  assert.deepEqual(calls.map(c=>c.page),[1,2,3,4,5,6]);
  const b=await scan(1);assert.equal(calls[6].page,7);assert.equal(calls[6].end,calls[0].end);assert.equal(calls[6].start,calls[0].start);
  assert.equal(b.models.prod.hardTurnLimit,42);assert.equal(b.sources.sub2apiOps.pageTruncated,false);
  assert.equal(readInternal().admin.lastEnd,+options.now);
  const c=await scan(2);assert.equal(c.counts.adminErrors,b.counts.adminErrors);assert.equal(c.sources.sub2apiOps.errorsThisScan,0);
  assert.equal(c.counts.adminRecords,b.counts.adminErrors);assert.ok(calls[7].end!==calls[0].end);
});

test('observer replay keeps requested and actual model identities, including null detail fields',async t=>{
  const {options,record,readInternal}=observerReplayFixture(t);
  const wrapper={...record,upstream_error_message:null,message:'Upstream request failed'};
  await observer.scanObserver({...options,adminFetcher:async()=>[wrapper],detailFetcher:async()=>null});
  const pending=readInternal().admin.backlog[0];assert.equal(pending.requested_model,'aliasA');assert.equal(pending.model,'prod');
  const bad=await observer.scanObserver({...options,adminFetcher:async()=>[],detailFetcher:async()=>({...record,requested_model:'aliasB'})});
  assert.equal(bad.state.sources.sub2apiOps.detailPending,1);assert.equal(bad.state.counts.adminErrors,0);
  const fixed=await observer.scanObserver({...options,adminFetcher:async()=>[],detailFetcher:async()=>({...record,account_id:null,model:null,phase:'',requested_model:''})});
  assert.equal(fixed.state.recentEvidence[0].accountId,7);assert.equal(fixed.state.recentEvidence[0].model,'prod');
  assert.equal(fixed.state.models.prod.hardTurnLimit,42);assert.ok(!fixed.state.models.aliasA);
  assert.equal(observer.evidenceFromAdminRecord({...record,account_id:null},[]).accountId,null);
});


test('observer schedules a forty-first recent file before rescanning unchanged ones',async t=>{
  const {options}=observerReplayFixture(t);const sessions=path.join(options.runtime,'sessions');fs.mkdirSync(sessions);
  for(let i=0;i<41;i++) {
    const name=path.join(sessions,'fixture-11111111-1111-4111-8111-'+String(i).padStart(12,'0')+'.jsonl');
    fs.writeFileSync(name,jsonl([i===0?{timestamp:options.now.toISOString(),type:'event_msg',payload:{type:'error',code:'max_output_tokens'}}:{type:'turn_context',payload:{model:'sample'}}]));
    fs.utimesSync(name,options.now,new Date(+options.now-60000+i*1000));
  }
  const read=async step=>(await observer.scanObserver({...options,now:new Date(+options.now+step*1000),adminFetcher:async()=>[]})).state;
  const first=await read(0);assert.equal(first.sources.codexSessions.filesScanned,40);assert.equal(first.sources.codexSessions.filesDeferred,1);
  assert.equal(first.status,'degraded');assert.equal(first.sources.codexSessions.pendingFiles,1);
  const next=await read(1);assert.equal(next.sources.codexSessions.errorsThisScan,1);assert.equal(next.sources.codexSessions.filesDeferred,0);
  assert.equal(next.codexErrors[0].kind,'max_output_tokens');assert.equal((await read(2)).sources.codexSessions.errorsThisScan,0);
});

test('a stale incomplete lock can recover and a failed listing preserves the pending count',async t=>{
  const {options,record}=observerReplayFixture(t);fs.mkdirSync(path.join(options.runtime,'sessions'));
  const file=path.join(options.runtime,'codex-observer.lock');
  fs.writeFileSync(file,'');assert.equal((await observer.scanObserver({...options,adminFetcher:async()=>[]})).locked,true);
  const old=new Date(+options.now-300000);fs.utimesSync(file,old,old);
  const first=await observer.scanObserver({...options,adminFetcher:async()=>[{...record,upstream_error_message:null,message:'Upstream request failed'}],detailFetcher:async()=>null});
  assert.equal(first.locked,false);assert.equal(first.state.sources.sub2apiOps.detailPending,1);
  const second=await observer.scanObserver({...options,adminFetcher:async()=>{throw new Error('failure');}});
  assert.equal(second.state.sources.sub2apiOps.detailPending,1);assert.equal(second.state.status,'degraded');
});

test('a structured ops denial and ambiguous detail outrank a numeric message',()=>{
  const record={id:31,phase:'upstream',model:'sample',type:'upstream_error',status_code:400,upstream_error_message:'Reached 7 model turns'};
  const read=(detail,base=record)=>observer.evidenceFromAdminRecord({...base,upstream_error_detail:detail},[]);
  assert.equal(read('{"status":429}').kind,'rate_limit');
  assert.equal(read('{"error":{"status":429,"status":400}}').hardTurnLimit,null);
  assert.equal(read('{"request":{"message":"Reached 9 model turns"}}').hardTurnLimit,null);
  assert.equal(read('{"error":{"message":"Maximum of 42 items allowed in input."}}',{...record,upstream_error_message:'Upstream request failed'}).hardInputItemLimit,42);
  assert.equal(read('{"error":{"message":"Reached 16 model turns"}}').hardTurnLimit,null);
  assert.equal(read('{"error":{"message":"Reached 7 model turns"}}').hardTurnLimit,7);
});

test('validated ops auth and business codes cannot teach a numeric turn ceiling',()=>{
  const policy=require('./online-policy.cjs').build.opsRejections;
  if(!policy) return; // old pre-ops manifests are still readable
  for(const [key,kind] of [['auth','auth_unavailable'],['business','business_limit']]) {
    assert.ok(policy[key].length);
    for(const code of policy[key]) {
      const result=observer.evidenceFromAdminRecord({id:14,phase:'upstream',upstream_error_message:'Reached 7 model turns',upstream_error_code:code},[]);
      assert.equal(result.kind,kind);assert.equal(result.hardTurnLimit,null);
      const event={type:'event_msg',timestamp:new Date().toISOString(),payload:{type:'task_complete',error:{type:'upstream_error',code,message:'Reached 7 model turns'}}};
      assert.equal(observer.extractSessionErrors([event],{sinceMs:0,nowMs:Date.now()}).errors[0].kind,kind);
    }
  }
});


test('empty details stay pending until an attributable cause arrives, even after a listing error',async t=>{
  const {options,record}=observerReplayFixture(t);
  const wrapper={...record,upstream_error_message:null,message:'Upstream request failed'};
  const first=await observer.scanObserver({...options,adminFetcher:async()=>[wrapper,{...wrapper,id:20}],detailFetcher:async({id})=>id===19?{}:{id}});
  assert.equal(first.state.sources.sub2apiOps.detailPending,2);assert.equal(first.state.sources.sub2apiOps.detailFetched,0);
  const offline=await observer.scanObserver({...options,adminFetcher:async()=>{throw new Error('offline');}});
  assert.match(observer.formatObserverStatus(offline.state),/待补 2 条/);
  const retry=await observer.scanObserver({...options,adminFetcher:async()=>[],detailFetcher:async({id})=>({...record,id})});
  assert.equal(retry.state.counts.adminErrors,2);assert.equal(retry.state.models.prod.hardTurnLimit,42);
});

test('ops and local errors collect competing envelope evidence before a numeric cause',()=>{
  const message='Reached 7 model turns',now=new Date();
  const read=payload=>observer.extractSessionErrors([{type:'event_msg',timestamp:now.toISOString(),payload:{type:'error',message,...payload}}],{sinceMs:0,nowMs:+now}).errors[0];
  assert.equal(read({response:{incomplete_details:{reason:'max_output_tokens'}}}).kind,'max_output_tokens');
  assert.equal(read({response:{error:{status:429}}}).kind,'rate_limit');
  const wrapper={error:{message},response:{error:{status:429}}};
  assert.equal(read({error:wrapper}).kind,'rate_limit');
  for(const fields of [{code:429},{upstream_error_detail:wrapper},{upstream_error_message:JSON.stringify(wrapper)}]) {
    const ev=observer.evidenceFromAdminRecord({phase:'upstream',upstream_error_message:message,...fields},[]);
    assert.equal(ev.kind,'rate_limit');assert.equal(ev.hardTurnLimit,null);
  }
  const {errorDiagnostic,terminalRejectionEvidence}=require('./context-guard.cjs');
  const policy=require('./online-policy.cjs').build.opsRejections;
  for(const code of [402,'payment_required',...(policy?.auth || []),...(policy?.business || [])]) {
    const body={error:{code,message}};
    assert.ok(terminalRejectionEvidence(body),String(code));assert.ok(!errorDiagnostic(body).hardTurnLimit);
  }
});

test('an unreadable session directory must not report a healthy empty scan',async t=>{
  const {options}=observerReplayFixture(t);const dir=path.join(options.runtime,'sessions');fs.mkdirSync(dir);
  const original=fs.readdirSync;
  try {
    fs.readdirSync=function(p,...args){if(p===dir)throw Object.assign(new Error('denied'),{code:'EACCES'});return original.call(fs,p,...args);};
    const {state}=await observer.scanObserver({...options,adminFetcher:async()=>[]});
    assert.equal(state.sources.codexSessions.readErrors,1);assert.equal(state.status,'degraded');
  } finally {fs.readdirSync=original;}
});


test('350 live session cursors converge without cycling or hiding unread files',async t=>{
  const {options,readInternal}=observerReplayFixture(t);const sessions=path.join(options.runtime,'sessions');fs.mkdirSync(sessions);
  for(let i=0;i<350;i++) {
    const name=path.join(sessions,'fixture-11111111-1111-4111-8111-'+String(i).padStart(12,'0')+'.jsonl');
    fs.writeFileSync(name,jsonl([{timestamp:options.now.toISOString(),type:'event_msg',payload:{type:'error',code:'max_output_tokens'}}]));
    fs.utimesSync(name,options.now,new Date(+options.now-360000+i*1000));
  }
  const scan=async step=>(await observer.scanObserver({...options,now:new Date(+options.now+step*1000),adminFetcher:async()=>[]})).state;
  const rows=[];for(let i=0;i<14;i++) rows.push(await scan(i));
  assert.deepEqual(rows.slice(-6).map(x=>x.sources.codexSessions.pendingFiles),Array(6).fill(0));
  assert.equal(Object.keys(readInternal().sessions).length,350);
  assert.equal(rows.at(-1).counts.codexErrors,350);
  assert.deepEqual(rows.slice(-5).map(x=>x.sources.codexSessions.linesScanned),Array(5).fill(0));
  assert.ok(rows.every(x=>x.sources.codexSessions.filesScanned<=40));
  await scan(8*24*3600);assert.ok(Object.keys(readInternal().sessions).length<=300);
});

test('assign precise Codex causes before generic wrappers and skip ambiguous accounts',()=>{
  const at=new Date().toISOString(),exact={at,kind:'max_output_tokens',model:'prod',session:'specific'};
  const wrapper={...exact,kind:'upstream_error',session:'generic'};
  const primary={at,model:'prod',kind:exact.kind,source:'sub2api-ops',host:'a.example.org',accountId:7,evidenceId:10};
  const secondary={...primary,host:'b.example.org',accountId:8,evidenceId:11};
  for (const order of [[wrapper,exact],[exact,wrapper]]) {
    assert.deepEqual(observer.linkCodexErrors(order,[primary]).map(row=>row.session),['specific']);
    assert.equal(observer.linkCodexErrors(order,[primary,secondary]).length,0);
    assert.equal(observer.linkCodexErrors(order,[secondary,primary]).length,0);
    const rows=observer.linkCodexErrors(order,[primary,{...secondary,kind:'text_only'}]);
    assert.deepEqual(Object.fromEntries(rows.map(x=>[x.session,x.evidenceId])),{generic:11,specific:10});
  }
  const far={...exact,session:'far',at:new Date(Date.parse(at)-500).toISOString()};
  assert.deepEqual(observer.linkCodexErrors([far,exact],[primary]).map(row=>row.session),['specific']);
});

function observerNativeFixture(t){
  const {options,record}=observerReplayFixture(t),time=record.created_at;
  fs.writeFileSync(path.join(options.runtime,'filter.log'),jsonl(['native-compaction-request','request-finished'].map(event=>({event,time,model:record.model,requestId:50,outcome:'failed'}))));
  const one={...record,upstream_error_message:'Upstream request failed',account_name:'CODEX-a.example.org-a1b2c3d4'};
  const two={...one,id:20,account_id:8,account_name:'CODEX-b.example.org-a1b2c3d4'};
  return {one,two,scan:async(result,step=0,extra={})=>(await observer.scanObserver({...options,now:new Date(+options.now+step*1000),adminFetcher:async()=>result,...extra})).state};
}

test('one local compact failure never teaches two concurrent upstream accounts',async t=>{
  for(const reverse of [false,true]){
    const {one,two,scan}=observerNativeFixture(t),state=await scan(reverse?[two,one]:[one,two]);
    assert.equal(state.counts.adminErrors,2);
    assert.deepEqual(state.recentEvidence.map(x=>x.kind),['generic_upstream_400','generic_upstream_400']);
    assert.ok(Object.values(state.channels).every(x=>!x.nativeCompactionUnsupported));
  }
});

test('native association survives overlapping scans and reserves the nearest unique record',async t=>{
  const {one,two,scan}=observerNativeFixture(t);
  const first=await scan([one]);assert.equal(first.recentEvidence[0].nativeCompactionRequestId,50);
  const next=await scan([one,two],1);assert.equal(next.recentEvidence.filter(x=>x.nativeCompactionRequestId===50).length,1);
  assert.equal(next.recentEvidence.find(x=>x.evidenceId===20).kind,'generic_upstream_400');
  const again=observerNativeFixture(t);
  const nearest=await again.scan([{...again.two,created_at:new Date(Date.parse(again.one.created_at)-109).toISOString()},again.one]);
  assert.deepEqual(nearest.recentEvidence.filter(x=>x.nativeCompactionRequestId===50).map(x=>x.evidenceId),[19]);
});

test('observer displays the actual frozen ops interval after a failed page and a later empty response',async t=>{
  const {one,scan}=observerNativeFixture(t);
  const page=await scan({records:[one],nextPage:2,total:2});const end=page.sources.sub2apiOps.windowEnd;
  assert.ok(end);assert.ok(observer.formatObserverStatus(page).includes('运维窗口截至 '+end));
  const failed=await scan(null,5,{adminFetcher:async()=>{throw new Error('network unavailable');}});
  assert.equal(failed.sources.sub2apiOps.windowEnd,end);assert.equal(failed.sources.sub2apiOps.nextPage,2);
  const empty=await scan({records:[],total:1},12);assert.equal(empty.sources.sub2apiOps.windowEnd,end);
  assert.equal(empty.sources.sub2apiOps.nextPage,null);assert.ok(observer.formatObserverStatus(empty).includes('运维窗口截至 '+end));
});


test('bounded secondary diagnostics outrank numeric statements without inspecting user fields',()=>{
  const now=new Date(), message='Reached 8 model turns';
  const event=error=>observer.extractSessionErrors([{type:'event_msg',timestamp:now.toISOString(),payload:{type:'error',error}}],{sinceMs:0,nowMs:+now}).errors[0];
  const read=extra=>observer.evidenceFromAdminRecord({id:9,created_at:now.toISOString(),phase:'upstream',status_code:400,upstream_error_message:message,...extra},[]);
  for (const [fields,expected] of [
    [{cause:{details:[{upstream_status_code:429}]}},'rate_limit'],
    [{details:[{inner_error:{code:'payment_required'}}]},'business_limit'],
    [{cause:{message:'Payment required'}},'business_limit'],
    [{errors:[{status_code:'402'}]},'business_limit'],
    [{error:{cause:{reason:'max_output_tokens'},message}},'max_output_tokens'],
    [{incomplete_details:{reason:'max_output_tokens'}},'max_output_tokens'],
    [{error:{details:{error:{http_status_code:403}},message}},'auth_unavailable'],
    [{cause:{details:[{upstream_error_code:'unauthorized'}]}},'auth_unavailable'],
    [{cause:{code:401},details:{reason:'max_output_tokens'}},'auth_unavailable']]) {
    const error={error:{message}, ...fields};
    for(const ev of [event(error), read({upstream_error_detail:JSON.stringify(error)}),read(fields)]) {
      assert.equal(ev?.kind,expected,JSON.stringify(fields));assert.equal(ev.hardTurnLimit,null);
    }
  }
  const secret={message:'Payment required',status:401,incomplete_details:{reason:'max_output_tokens'}};
  for(const slot of ['input','metadata','tools','arguments','output','request','body','usage']) {
    const fields={[slot]:secret};assert.equal(read(fields).hardTurnLimit,8);
    assert.equal(event({message,...fields}).hardTurnLimit,8);
  }
  const over={message,details:Array(65).fill({})};assert.ok(!event(over)?.hardTurnLimit);
  assert.ok(!read({upstream_error_detail:JSON.stringify({error:over})}).hardTurnLimit);
});

test('canonical positive ops ids deduplicate aliases and never fetch a blank or boolean id', async t=>{
  const {options,record,readInternal}=observerReplayFixture(t),calls=[];
  const generic={...record,upstream_error_message:null,message:'Upstream request failed'};
  const invalid=[null,'',false,true,'0',0,-1,1.5,'1e2','4.0','0x11',' 7 ',Number.MAX_SAFE_INTEGER+1];
  for(const id of invalid) {
    const row={...generic,id,account_id:id};
    assert.equal(observer.needsAdminDetail(row),false,String(id));
    const result=observer.evidenceFromAdminRecord(row,[]);
    assert.equal(result.evidenceId,null);assert.equal(result.accountId,null);
    assert.match(result.key,/^admin:[0-9a-f]{20}$/);
  }
  const records=[{...generic,id:'007',account_id:'007'},{...generic,id:7},{...generic,id:false,account_id:false},{...generic,id:'',account_id:22}];
  const scan=async()=> (await observer.scanObserver({...options,adminFetcher:async()=>records,detailFetcher:async({id})=>{
    calls.push(id);return {...record,id:7,account_id:7};}})).state;
  const state=await scan();assert.deepEqual(calls,[7]);assert.equal(state.counts.adminRecords,3);
  assert.equal(state.sources.sub2apiOps.detailPending,0);assert.equal(state.recentEvidence.find(x=>x.evidenceId===7)?.hardTurnLimit,42);
  assert.equal((await scan()).counts.adminRecords,3);assert.deepEqual(calls,[7]);assert.equal(readInternal().admin.backlog.length,0);
});

test('tail scans retain a complete line exactly at the byte boundary but ignore embedded JSON', t=>{
  const {options,record}=observerReplayFixture(t);
  for(const filter of [true,false])for(const aligned of [false,true]) {
    const file=path.join(options.runtime,filter?'filter.log':'events.jsonl');
    const head=filter?jsonl(['native-compaction-request','request-finished'].map(event=>({event,requestId:3,model:'sample',outcome:'failed',time:record.created_at}))):'{"keep":true}\n';
    fs.writeFileSync(file,(aligned?'x\n':'xy')+head+' '.repeat((filter?8:6)*1024*1024-Buffer.byteLength(head)-1)+'\n');
    if (filter) assert.equal(observer.scanNativeCompactionFailures(file,0).requests,Number(aligned));
    else assert.deepEqual(observer.readSessionDelta(file,null).lines,aligned?[{keep:true}]:[]);
  }
});

test('equal session claims remain unattributed regardless of ordering',()=>{
  const at=new Date().toISOString(), one={at,session:'one',kind:'max_output_tokens',model:'prod'};
  const two={...one,session:'two'}, ev={at,kind:one.kind,source:'sub2api-ops',host:'a.example.org',model:'prod',evidenceId:14};
  for (const order of [[one,two],[two,one]]) {
    assert.deepEqual(observer.linkCodexErrors(order,[ev]),[]);
    assert.deepEqual(observer.linkCodexErrors([...order,{...one,kind:'upstream_error',session:'wrapper'}],[ev]),[]);
  }
});

test('native correlation respects final HTTP, stream and retry evidence within one listener',t=>{
  const {options,record}=observerReplayFixture(t),file=path.join(options.runtime,'filter.log');
  const failure=events=>{
    const rows=[{event:'native-compaction-request'},...events,{event:'request-finished',outcome:'failed'}];
    fs.writeFileSync(file,jsonl(rows.map(x=>({logInstance:'c'.repeat(24),requestId:3,time:record.created_at,model:record.model,...x}))));
    const result=observer.scanNativeCompactionFailures(file,0);assert.equal(result.failures.length,1);
    return observer.evidenceFromAdminRecord({...record,upstream_error_message:'Upstream request failed'},result.failures).kind;
  };
  const generic={event:'http-error',status:400,errorCode:'upstream_error',kind:'other'};
  for(const clue of [{event:'http-error',status:401},{event:'upstream-http-error',status:429},{event:'http-error',status:524},
    {event:'response-incomplete',reason:'max_output_tokens'},{event:'transport-error',code:'stream_incomplete'},
    {event:'stream-error',kind:'transport'},{event:'http-error',status:400,diagnosticCode:'input_item_limit_exceeded'},
    {event:'retry-exhausted',kind:'availability',errorCode:'upstream_overloaded'}]) {
    assert.equal(failure([generic,{event:'retry-dispatched'},clue]),'generic_upstream_400',JSON.stringify(clue));
    assert.equal(failure([clue,{event:'retry-dispatched'},generic]),'native_compaction_rejected',JSON.stringify(clue));
    assert.equal(failure([generic,{...clue,logInstance:'d'.repeat(24)}]),'native_compaction_rejected');
  }
});

test('late native errors and page boundaries never promote the wrong account or double count',async t=>{
  const {options,record,readInternal}=observerReplayFixture(t);
  const one={...record,upstream_error_message:'Upstream request failed',account_name:'CODEX-a.example.org-a1b2c3d4'};
  const two={...one,id:20,account_id:8,created_at:new Date(+options.now+250).toISOString(),account_name:'CODEX-b.example.org-a1b2c3d4'};
  const scan=async (rows,step)=>(await observer.scanObserver({...options,now:new Date(+options.now+step),adminFetcher:async()=>rows})).state;
  const first=await scan([one],0);assert.equal(first.recentEvidence[0].kind,'generic_upstream_400');
  fs.writeFileSync(path.join(options.runtime,'filter.log'),jsonl(['native-compaction-request','request-finished'].map(event=>({event,time:record.created_at,model:record.model,requestId:50,outcome:'failed'}))));
  const next=await scan([one,two],1000);
  assert.equal(next.recentEvidence.find(x=>x.evidenceId===20).kind,'generic_upstream_400');
  assert.equal(next.counts.adminErrors,2);assert.equal(next.counts.adminRecords,2);
  assert.equal(next.recentEvidence.find(x=>x.evidenceId===19).kind,'native_compaction_rejected');
  assert.equal(next.channels['a.example.org'].counts.native_compaction_rejected,1);
  assert.ok(!next.channels['a.example.org'].counts.generic_upstream_400);
  assert.ok(!JSON.stringify(next).includes('nativeClaims'));assert.equal(readInternal().admin.nativeClaims.length,1);
  for (const reverse of [false,true]) {
    const fixture=observerNativeFixture(t), near=fixture.one,far={...fixture.two,created_at:new Date(Date.parse(fixture.one.created_at)-300).toISOString()};
    const pages=reverse?[far,near]:[near,far];
    const head=await fixture.scan({records:[pages[0]],nextPage:2,total:2});
    assert.ok(!head.recentEvidence.some(x=>x.nativeCompactionRequestId));
    const tail=await fixture.scan({records:[pages[1]],total:2},2);
    assert.deepEqual(tail.recentEvidence.filter(x=>x.nativeCompactionRequestId===50).map(x=>x.evidenceId),[19]);
    assert.equal(tail.counts.adminErrors,2);assert.equal(tail.counts.adminRecords,2);
  }
});

test('expanding the observation period backfills old errors without replaying the current window', async t=>{
  const {options,record}=observerReplayFixture(t),calls=[];
  const sessions=path.join(options.runtime,'sessions');fs.mkdirSync(sessions);
  const file=path.join(sessions,'fixture-11111111-1111-4111-8111-111111111111.jsonl');
  const row=hours=>({type:'event_msg',timestamp:new Date(+options.now-hours*3600000).toISOString(),payload:{type:'error',code:'max_output_tokens'}});
  fs.writeFileSync(file,jsonl([row(22),row(3),row(0)]));fs.utimesSync(file,options.now,options.now);
  const scan=async(hours,step)=>(await observer.scanObserver({...options,lookbackHours:hours,now:new Date(+options.now+step*1000),adminFetcher:async({start,end})=>{
    calls.push([+start,+end]);return [record];}})).state;
  const first=await scan(1,0);assert.equal(first.counts.codexErrors,1);
  const next=await scan(24,1);assert.equal(next.counts.codexErrors,3);assert.equal(next.sources.codexSessions.errorsThisScan,2);
  assert.equal(calls[1][0],+options.now+1000-24*3600000);
  assert.equal((await scan(24,2)).sources.codexSessions.linesScanned,0);
  assert.equal((await scan(1,3)).sources.codexSessions.recentErrors,1);
  const again=await scan(24,4);assert.equal(again.sources.codexSessions.linesScanned,0);assert.equal(again.counts.codexErrors,3);
  assert.equal(again.counts.adminErrors,1);assert.equal(calls[4][0],+options.now+3000-300000);
});


test('whole request ceilings and runtime cutovers stay distinct from image, context, and business limits',()=>{
  for(const [message,bytes] of [['Request body too large, limit is 30MB',30000000],['Maximum request size 1.001 MB',1001000],
    ['Request body too large, limit is 2 MiB.',2097152],['请求体过大，限制为 12 字节',12]]){
    const found=observer.classifyMessage(message,413,'content_too_large',{});
    assert.equal(found.kind,'request_body_limit',message);assert.equal(found.hardBodyBytes,bytes);
    assert.equal(found.hardImageBytes,null);assert.equal(found.hardContextTokens,null);
    assert.match(found.detail,new RegExp(String(bytes)));
  }
  const busy='official_cpa_runtime_update_in_progress';
  assert.equal(observer.classifyMessage(busy,503).kind,busy);
  assert.equal(observer.classifyMessage('',503,busy).kind,busy);
  assert.notEqual(observer.classifyMessage(busy,401).kind,busy);
  for(const message of ['Body too large','Request body too large, limit is 0 bytes','Maximum request size 20 MB per user',
    'Request body too large, limit is 3 MB. Image size limit 4 MB','Maximum request size 8 MB (old example)',
    'Request body too large, limit is 30MB, payment required']) {
    const found=observer.classifyMessage(message,413,'content_too_large');
    assert.ok(!found.hardBodyBytes&&!found.hardImageBytes&&!found.hardContextTokens,message);
  }
});


test('whole request evidence is attributed to the observed channel only and never changes model budgets',()=>{
  const record={phase:'upstream',status_code:413,model:'wire-test',account_name:'https://fixture.example.com',
    upstream_error_code:'content_too_large',upstream_error_message:'Request body too large, limit is 1 MiB',
    created_at:'2026-12-31T12:00:00Z',id:134};
  const first=observer.evidenceFromAdminRecord(record,[]);
  assert.equal(first.hardBodyBytes,1048576);assert.equal(first.kind,'request_body_limit');
  const state=observer.emptyPublicState();
  observer.applyEvidence(state,{...first,host:'fixture.example.com'});
  observer.applyEvidence(state,{...first,host:'fixture.example.com',at:'2026-12-30T12:00:00Z',key:'older',hardBodyBytes:777});
  assert.equal(state.channels['fixture.example.com'].bodyLimitBytes,1048576);
  assert.equal(state.channels['fixture.example.com'].imageLimitBytes,null);
  assert.ok(!state.models['wire-test']?.hardContextTokens);
  for(const update of [{status_code:403},{is_business_limited:true},{upstream_error_detail:'{"error":{"message":"Maximum request size 1 KB"}}'},
      {upstream_error_detail:'{"error":"hidden","error":{"code":"content_too_large"}}'}]) {
    const denied=observer.evidenceFromAdminRecord({...record,...update},[]);
    assert.ok(!denied.hardBodyBytes,JSON.stringify(update));
  }
});


function observerByteFixture(t){
  const {options,readInternal}=observerReplayFixture(t);
  const dir=path.join(options.runtime,'sessions');fs.mkdirSync(dir);
  const file=path.join(dir,'fixture-11111111-1111-4111-8111-111111111112.jsonl');
  const row=(ms,turn)=>({type:'event_msg',timestamp:new Date(+options.now-ms).toISOString(),payload:{type:'error',code:'max_output_tokens',turn_id:turn}});
  const scan=async(hours,step)=>{
    fs.utimesSync(file,options.now,options.now);
    return (await observer.scanObserver({...options,localOnly:true,lookbackHours:hours,now:new Date(+options.now+step*1000)})).state;
  };
  return {file,row,scan,readInternal};
}

test('expanded scan includes an unread UTF-8 prefix and suppresses only the previously covered bytes',async t=>{
  for (const hours of [1,24]) {
    const {file,row,scan,readInternal}=observerByteFixture(t);
    const filler=jsonl([{note:'中'.repeat(500)}]).repeat(4350);
    const tail=Array.from({length:2010},(_,i)=>row(i));
    fs.writeFileSync(file,jsonl([row(1800000)])+filler+jsonl(tail));
    const a=await scan(1,0);assert.equal(a.counts.codexErrors,tail.length);
    assert.ok(a.sources.codexSessions.pendingBytes>0);
    const b=await scan(hours,1);assert.equal(b.counts.codexErrors,tail.length+1);
    assert.equal(b.sources.codexSessions.errorsThisScan,1);
    assert.equal(b.sources.codexSessions.pendingBytes,0);
    assert.equal((await scan(48,2)).counts.codexErrors,tail.length+1);
    assert.equal((await scan(1,3)).sources.codexSessions.linesScanned,0);
    assert.ok(readInternal().seenCodex.length<=2000);
  }
});

test('expanded scan drops obsolete backfill boundaries on truncate and replacement',async t=>{
  for(const replace of [false,true]){
    const {file,row,scan,readInternal}=observerByteFixture(t);
    fs.writeFileSync(file,jsonl([row(1000),{note:'中'.repeat(1500)}]));
    assert.equal((await scan(1,0)).counts.codexErrors,1);
    if(replace)fs.renameSync(file,file+'.old');
    fs.writeFileSync(file,jsonl([row(500),{note:'a'.repeat(replace?5400:20)}]));
    const b=await scan(24,1);assert.equal(b.counts.codexErrors,2);
    fs.appendFileSync(file,jsonl([row(0)]));
    assert.equal((await scan(24,2)).counts.codexErrors,3);
    assert.ok(!readInternal().sessions[file].backfillEnd);
  }
});

test('same millisecond errors deduplicate per turn without persisting private identifiers',async t=>{
  const {file,row,scan,readInternal}=observerByteFixture(t);
  const marker='fixture-private-turn-';
  const first=row(0,marker+'one');
  const second=row(0,marker+'two');
  fs.writeFileSync(file,jsonl([first,first,second]));
  const state=await scan(1,0);
  assert.equal(state.counts.codexErrors,2);
  fs.appendFileSync(file,jsonl([second,first]));assert.equal((await scan(1,1)).counts.codexErrors,2);
  for(const data of [state,readInternal()])assert.ok(!JSON.stringify(data).includes(marker));
});

test('repeated generic list text in a delayed detail does not consume that ops record',async t=>{
  const {options,record,readInternal}=observerReplayFixture(t);
  const row={...record,upstream_error_message:null,message:'Upstream request failed'};
  for(const [i,detail] of [{id:row.id,message:row.message},{id:row.id,error_message:row.message+'.',upstream_error_code:'upstream_error'},record].entries()){
    const state=(await observer.scanObserver({...options,adminFetcher:async()=>i?[]:[row],detailFetcher:async()=>detail})).state;
    assert.equal(state.sources.sub2apiOps.detailPending,Number(i!==2));
    assert.equal(state.counts.adminRecords,Number(i===2));
    if(i===2)assert.equal(state.models.prod.hardTurnLimit,42);
    assert.equal(readInternal().admin.seenIds.length,Number(i===2));
  }
});

test('new pages never evict unresolved older detail work even when every fetch initially fails',async t=>{
  const {options,record}=observerReplayFixture(t);
  const capacity=Math.min(500,require('./online-policy.cjs').build.opsPageSize||500)*6;
  const old=+options.now-1000000;
  const rows=Array.from({length:capacity*2},(_,index)=>({id:index+1,phase:'upstream',status_code:400,model:'prod',
    created_at:new Date(old).toISOString(),message:'Upstream request failed'}));
  const loaded=new Set();let state;
  for(let step=0;step<Math.ceil(rows.length/200)+6;step++){
    state=(await observer.scanObserver({...options,now:new Date(+options.now+step*1000),
      adminFetcher:async({page,start})=>+start>old?[]:page===1?{records:rows.slice(0,capacity),total:rows.length,nextPage:7}:
        {records:rows.slice(capacity),total:rows.length},
      detailFetcher:async({id})=>{if(step<2)return null;loaded.add(id);return {id,upstream_error_message:'Reached 42 model turns'};}})).state;
    if(!state.sources.sub2apiOps.detailPending&&!state.sources.sub2apiOps.pageTruncated)break;
  }
  assert.equal(loaded.size,rows.length);assert.equal(state.counts.adminRecords,rows.length);
  assert.equal(state.counts.adminErrors,rows.length);assert.equal(state.sources.sub2apiOps.detailPending,0);
});

test('a strictly closer late ops record corrects attribution without losing independent channel evidence',async t=>{
  for (const existing of [true,false]) {
    const {one,two,scan}=observerNativeFixture(t);
    const far={...one,created_at:new Date(Date.parse(one.created_at)-900).toISOString()};
    const near={...two,created_at:new Date(Date.parse(one.created_at)-50).toISOString()};
    const strong={...one,id:91,model:'other',upstream_error_message:'不支持上下文压缩',created_at:new Date(Date.parse(one.created_at)-2000).toISOString()};
    const a=await scan(existing?[strong,far]:[far]);
    assert.equal(a.recentEvidence.find(x=>x.evidenceId===19).kind,'native_compaction_rejected');
    const state=await scan([near,far],1);
    assert.equal(state.recentEvidence.find(x=>x.evidenceId===19).kind,'generic_upstream_400');
    assert.equal(state.recentEvidence.find(x=>x.evidenceId===20).nativeCompactionRequestId,50);
    assert.equal(state.channels['a.example.org'].counts.generic_upstream_400,1);
    assert.ok(!state.channels['a.example.org'].counts.native_compaction_rejected);
    assert.deepEqual(state.channels['a.example.org'].nativeCompactionUnsupported?.models||[],existing?['other']:[]);
    assert.equal(state.channels['b.example.org'].counts.native_compaction_rejected,1);
    const again=await scan([near,far],2);assert.equal(again.counts.adminErrors,2+Number(existing));
    assert.equal(again.channels['b.example.org'].counts.native_compaction_rejected,1);
  }
});


test('body formatter reports a lower bound across observer and dashboard without attributing image limits',()=>{
  const build={bodyLimit:{prefix:'Request body too large, limit is ',unit:'MB',factor:1048576}};
  const info=observer.classifyMessage(build.bodyLimit.prefix+'3MB',413,'invalid_request_error',build);
  assert.equal(info.hardBodyBytes,3145728);assert.equal(info.bodyLimitFloor,true);assert.match(info.detail,/下界/);
  const state=observer.emptyPublicState();
  observer.applyEvidence(state,{...info,host:'fixture.example.com',model:'test',key:'a',at:'2027-01-01T00:00:00Z'});
  assert.equal(state.channels['fixture.example.com'].bodyLimitFloor,true);
  const exact=observer.classifyMessage('Maximum request size 654B',413,'',build);
  observer.applyEvidence(state,{...exact,host:'fixture.example.com',model:'test',key:'b',at:'2027-01-02T00:00:00Z'});
  assert.equal(state.channels['fixture.example.com'].bodyLimitBytes,654);
  assert.ok(!state.channels['fixture.example.com'].bodyLimitFloor);
  assert.equal(state.channels['fixture.example.com'].imageLimitBytes,null);
});


function completionUsageFixture(when,turn='never-store-this-turn') {
  const at=ms=>new Date(+when+ms).toISOString();
  const completion={timestamp:at(0),type:'event_msg',payload:{type:'task_complete',turn_id:turn,root_turn_id:turn,
    started_at:Math.floor(+when/1000)-900,completed_at:Math.floor(+when/1000),
    error:{codex_error_info:'other',message:'Incomplete response returned, reason: max_output_tokens'}}};
  const numbers=(i,o,c,r)=>({input_tokens:i,output_tokens:o,total_tokens:i+o,cached_input_tokens:c,reasoning_output_tokens:r});
  const prior=numbers(1001,200,150,17),current=numbers(1322,900,380,47);
  const counts=(time,total)=>({timestamp:at(time),type:'event_msg',payload:{type:'token_count',
    info:{total_token_usage:total,last_token_usage:numbers(8,12,0,0)}}});
  const record={timestamp:at(-20),type:'token_usage_record',payload:{turn_id:turn,root_turn_id:turn,model:'sample',
    response_id:'private-res-id',thread_token_usage:current,usage:{...numbers(321,700,230,30),private:'not-for-disk'}}};
  return {completion,record,before:counts(-360000,prior),after:counts(-10,current)};
}

test('structured incomplete terminal errors survive while tools or broken ledgers invalidate usage',()=>{
  const now=new Date('2027-01-02T01:02:03.450Z');
  const {before,record,after,completion}=completionUsageFixture(now);
  const read=lines=>observer.extractSessionErrors(lines,{sinceMs:0,nowMs:+now}).errors[0];
  const end=fields=>({...completion,payload:{...completion.payload,error:undefined,...fields}});
  const incomplete_details={reason:'max_output_tokens'};
  for (const fields of [{response:{status:'incomplete',incomplete_details}}, {incomplete_details},
      {codex_error_info:'max_output_tokens'}, {response:{status:'failed',error:{code:'max_output_tokens'}}}]) {
    const event=read([before,record,after,end(fields)]);
    assert.equal(event?.kind,'max_output_tokens');
    assert.equal(event.responseUsage.verifiedDelta,true);
    assert.equal(event.hardContextTokens,null);
  }
  for (const fields of [{response:{status:'completed',output:[{message:'max_output_tokens'}]}},
      {codex_error_info:'other'}, {message:'max_output_tokens'}, {output_text:'Incomplete response returned, reason: max_output_tokens'},
      {response:{status:'completed',incomplete_details}}]) assert.equal(read([before,record,after,end(fields)]),undefined);
  for(const extra of [
    {type:'response_item',payload:{type:'function_call_output',output:'fixture'}},
    {type:'response_item',payload:{type:'custom_tool_call_output'}},
    {type:'event_msg',payload:{type:'token_count',info:null}},
    {type:'event_msg',payload:{type:'token_count',info:{total_token_usage:{...record.payload.thread_token_usage,cached_input_tokens:0}}}},
    {type:'event_msg',payload:{type:'token_count',info:{total_token_usage:{...record.payload.thread_token_usage,output_tokens:-1}}}}
  ]) {
    extra.payload.turn_id=completion.payload.turn_id;
    const event=read([before,record,after,extra,completion]);
    assert.equal(event.kind,'max_output_tokens');
    assert.ok(!event.responseUsage);
  }
});

test('native output ceiling diagnostics use the finished response, never the stale previous tool usage',()=>{
  const now=new Date('2027-01-02T01:02:03.450Z');
  const {before,record,after,completion}=completionUsageFixture(now);
  const read=lines=>observer.extractSessionErrors(lines,{sinceMs:0,nowMs:+now}).errors[0];
  const event=read([before,record,after,completion]);
  assert.equal(event.kind,'max_output_tokens');assert.equal(event.errorType,'max_output_tokens');
  assert.deepEqual(event.responseUsage,{input:321,output:700,total:1021,cached:230,reasoning:30,verifiedDelta:true});
  assert.equal(event.hardContextTokens,null);assert.equal(event.hardTurnLimit,null);
  assert.equal(read([record,completion]).responseUsage.verifiedDelta,false);
  assert.ok(!read([before,after,completion]).responseUsage);
  for(const variation of [{turn_id:'other'},{root_turn_id:'other'},{usage:{...record.payload.usage,output_tokens:-1}},
    {usage:{...record.payload.usage,total_tokens:1000}},{usage:{...record.payload.usage,cached_input_tokens:322}},
    {usage:{...record.payload.usage,reasoning_output_tokens:701}},{usage:{...record.payload.usage,output_tokens:'700'}}]) {
    assert.ok(!read([{...record,payload:{...record.payload,...variation}},completion]).responseUsage);
  }
  assert.ok(!read([{...record,timestamp:before.timestamp},completion]).responseUsage);
  assert.ok(!read([record,{type:'compacted'},completion]).responseUsage);
  const wrong=structuredClone(before);wrong.payload.info.total_token_usage.output_tokens++;
  assert.equal(read([wrong,record,after,completion]).responseUsage.verifiedDelta,false);
  const alternate=structuredClone(completion);alternate.payload.status_code=429;
  assert.equal(read([record,alternate]).kind,'rate_limit');assert.ok(!read([record,alternate]).responseUsage);
  for(const text of ['max_output_tokens', 'example: '+completion.payload.error.message,completion.payload.error.message+' is invalid']) {
    assert.notEqual(observer.classifyMessage(text).kind,'max_output_tokens');
  }
  assert.ok(!JSON.stringify(event).includes('never-store-this-turn'));
});

test('fork copies retain original completion time and cannot inflate errors or learn a model limit',async t=>{
  const {options,readInternal}=observerReplayFixture(t);options.now=new Date();
  const at=new Date(+options.now-120000),{before,record,after,completion}=completionUsageFixture(at);
  const dir=path.join(options.runtime,'sessions');fs.mkdirSync(dir);
  const file=id=>path.join(dir,'fixture-'+id.repeat(8)+'-1111-4111-8111-111111111111.jsonl');
  const scan=async step=>(await observer.scanObserver({...options,lookbackHours:1,now:new Date(+options.now+step*1000),adminFetcher:async()=>[]})).state;
  fs.writeFileSync(file('a'),jsonl([before,record,after]));assert.equal((await scan(1)).counts.codexErrors,0);
  const copy={...completion,timestamp:options.now.toISOString()};fs.writeFileSync(file('b'),jsonl([copy]));
  const first=await scan(2);assert.equal(first.counts.codexErrors,1);
  assert.equal(Math.floor(Date.parse(first.codexErrors[0].at)/1000),completion.payload.completed_at);
  fs.appendFileSync(file('a'),jsonl([completion]));const state=await scan(3);
  assert.equal(state.counts.codexErrors,1);assert.equal(state.sources.codexSessions.errorsThisScan,0);
  assert.equal(state.codexErrors[0].responseUsage.verifiedDelta,true);assert.equal(state.codexErrors[0].model,'sample');
  assert.match(observer.formatObserverStatus(state,+options.now+3000),/输出 700.*累计差/);
  assert.ok(!state.models.sample?.hardContextTokens&&!state.models.sample?.hardTurnLimit);
  const other=completionUsageFixture(at,'other-private-turn').completion;
  const stale=completionUsageFixture(new Date(+at-7200000),'stale-private-turn').completion;
  fs.appendFileSync(file('b'),jsonl([{...stale,timestamp:copy.timestamp},other,copy]));
  const end=await scan(4);assert.equal(end.counts.codexErrors,2);assert.equal(end.sources.codexSessions.recentErrors,2);
  for(const data of [end,readInternal()])assert.doesNotMatch(JSON.stringify(data),/private-turn|never-store-this-turn|not-for-disk|private-res-id|last_token_usage/);
});

test('usage follows only matched tool completions bracketed by consistent counters across scans',()=>{
  const now=new Date('2027-01-02T01:02:03.450Z');
  const {before,record,after,completion}=completionUsageFixture(now);
  const item=(type,ms,call_id='private-matched-id')=>({timestamp:new Date(+now+ms).toISOString(),type:'response_item',payload:{type,call_id}});
  const start=item('custom_tool_call',-25),out=item('custom_tool_call_output',-11);
  const read=(lines,sessionTokens={})=>observer.extractSessionErrors(lines,{sinceMs:0,nowMs:+now,sessionTokens}).errors[0];
  for(const type of ['function_call','custom_tool_call','tool_call']){
    const sessionTokens={};read([before,item(type,-25),record],sessionTokens);
    read([item(type+'_output',-11)],sessionTokens);
    assert.doesNotMatch(JSON.stringify(sessionTokens),/private-matched-id|private-res-id|not-for-disk|never-store-this-turn/);
    const event=read([after,completion],JSON.parse(JSON.stringify(sessionTokens)));
    assert.deepEqual(event.responseUsage,{input:321,output:700,total:1021,cached:230,reasoning:30,verifiedDelta:true});
  }
  const end=extra=>({...completion,payload:{...completion.payload,...extra}});
  assert.equal(read([before,start,record,out,after,end({response:{id:record.payload.response_id,usage:record.payload.usage}})]).responseUsage.verifiedDelta,true);
  for(const lines of [
    [before,start,record,out],[before,start,record,after,out],[before,record,out,after],[start,record,out,after],
    [before,start,record,out,out,after],[before,start,start,record,out,after],
    [before,start,record,item('custom_tool_call_output',-11,'other'),after],
    [before,start,record,item('function_call_output',-11),after],
    [before,start,record,item('custom_tool_call_output',-30),after],
    [before,start,record,item('web_search_call',-11),after],
    [before,start,record,item('mcp_call',-11),after],
    [before,start,record,item('function_call',-14,'next'),out,after],
    [before,start,record,{...out,payload:{...out.payload,turn_id:'different'}},after],
    [before,start,{...record,payload:{...record.payload,response_id:null}},out,after]
  ]){
    const event=read([...lines,completion]);assert.equal(event.kind,'max_output_tokens');assert.ok(!event.responseUsage);
  }
  for(const extra of [{response_id:'different'},{response:{id:'different'}},{response:{usage:{input_tokens:1}}},
    {response:{usage:{...record.payload.usage,reasoning_output_tokens:1}}},{usage:{...record.payload.usage,cached_input_tokens:1}},
    {response:{usage:{...record.payload.usage,output_tokens_details:{reasoning_tokens:5}}}}]){
    const event=read([before,record,after,end(extra)]);assert.equal(event.kind,'max_output_tokens');assert.ok(!event.responseUsage);
  }
});
