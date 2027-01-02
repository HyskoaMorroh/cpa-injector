'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs/promises');
const {spawnSync} = require('node:child_process');
const {pathToFileURL} = require('node:url');
const {
  compressionSavingsDecision, createCompressionYieldGuard, compressionWasEvaluated, applyCompression,
  upstreamCommitFromState, cacheBustedImportUrl, createVersionedUpstreamSnapshot
} = require('./compression.cjs');
const {detectCodexCodeModeRetrieve, deferredNamespaceList, trustedContractTexts} =
  require('./ccr-codex-gate.cjs');

const upstreamRoot = path.join(__dirname, '.runtime', 'upstreams', 'magpie-compress-core');
const ccrOptions = {
  enabled: true,
  maxBytes: 1024 * 1024,
  minSavedBytes: 128,
  minSavedRatio: 0.001,
  strategies: {
    ccr: {enabled: true, minChars: 2000, minBlockBytes: 2048, minRepeat: 1, requireRetrieveTool: true},
    'session-dedup': false, lite: false, rtk: false, 'codex-responses': false, headroom: false,
    'leanctx-structured': false, relevance: false, caveman: false, 'read-lifecycle': false,
    aggressive: false, llmlingua: false, ultra: false, ionizer: false, llm: false, omniglyph: false
  }
};

test('upstream commit signatures bust ESM module cache only for validated synced commits', async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'cpa-upstream-signature-'));
  try {
    const statePath = path.join(directory, 'upstream-sync.json');
    const first = 'a'.repeat(40);
    const second = 'b'.repeat(40);
    const sourceRoot = path.join(directory, 'source');
    await fs.mkdir(sourceRoot, {recursive: true});
    await fs.writeFile(path.join(sourceRoot, 'package.json'), JSON.stringify({type: 'module'}));
    await fs.writeFile(path.join(sourceRoot, 'entry.mjs'), 'import { value } from \"./dependency.js\"; export { value };');
    await fs.writeFile(path.join(sourceRoot, 'dependency.js'), 'export const value = \"old\";');
    const runtimeRoot = path.join(directory, 'runtime');
    const firstRoot = createVersionedUpstreamSnapshot(sourceRoot, runtimeRoot, 'test-source', first);
    const firstModule = await import(cacheBustedImportUrl(path.join(firstRoot, 'entry.mjs'), first));
    assert.equal(firstModule.value, 'old');
    await fs.writeFile(statePath, JSON.stringify({results: [
      {name: 'magpie-compress-core', ok: true, commit: first},
      {name: 'magpie-save-xingchi-100', ok: false, cachedCommit: second}
    ]}));
    assert.equal(upstreamCommitFromState(statePath, 'magpie-compress-core'), first);
    assert.equal(upstreamCommitFromState(statePath, 'magpie-save-xingchi-100'), second);
    const entry = path.join(directory, 'module with space.mjs');
    const firstUrl = cacheBustedImportUrl(entry, first);
    const secondUrl = cacheBustedImportUrl(entry, second);
    assert.notEqual(firstUrl, secondUrl);
    assert.equal(new URL(firstUrl).searchParams.get('commit'), first);
    assert.equal(new URL(firstUrl).pathname, pathToFileURL(entry).pathname);
    await fs.writeFile(path.join(sourceRoot, 'dependency.js'), 'export const value = \"new\";');
    const secondRoot = createVersionedUpstreamSnapshot(sourceRoot, runtimeRoot, 'test-source', second);
    const secondModule = await import(cacheBustedImportUrl(path.join(secondRoot, 'entry.mjs'), second));
    assert.equal(secondModule.value, 'new');
    assert.notEqual(firstRoot, secondRoot);
    await fs.writeFile(statePath, JSON.stringify({results: [
      {name: 'magpie-compress-core', ok: false, cachedCommit: 'invalid'},
      {name: 'magpie-save-xingchi-100', ok: false}
    ]}));
    assert.equal(upstreamCommitFromState(statePath, 'magpie-compress-core'), '');
    assert.equal(upstreamCommitFromState(statePath, 'magpie-save-xingchi-100'), '');
  } finally {
    await fs.rm(directory, {recursive: true, force: true});
  }
});

test('runtime never rebuilds missing snapshots from a mutable checkout and falls back only to verified builds', async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'cpa-upstream-retry-'));
  try {
    const adapterRoot = path.join(directory, 'adapter');
    const runtimeRoot = path.join(adapterRoot, '.runtime');
    const sourceRoot = path.join(runtimeRoot, 'upstreams', 'magpie-compress-core');
    await fs.mkdir(sourceRoot, {recursive: true});
    await fs.copyFile(path.join(__dirname, 'compression.cjs'), path.join(adapterRoot, 'compression.cjs'));
    await fs.copyFile(path.join(__dirname, 'ccr-codex-gate.cjs'), path.join(adapterRoot, 'ccr-codex-gate.cjs'));
    const statePath = path.join(runtimeRoot, 'upstream-sync.json');
    const first = 'c'.repeat(40);
    const second = 'd'.repeat(40);
    const writeSource = async version => {
      await fs.mkdir(sourceRoot, {recursive: true});
      await fs.writeFile(path.join(sourceRoot, 'package.json'), JSON.stringify({type: 'module'}));
      await fs.writeFile(path.join(sourceRoot, 'compress-core.middleware.js'),
        `export const version = ${JSON.stringify(version)};`);
    };
    const {loadCompression,snapshotDigest} = require(path.join(adapterRoot, 'compression.cjs'));
    const writeState = async (commit,sha) => fs.writeFile(statePath, JSON.stringify({version:2,results: [
      {name:'magpie-compress-core',ok:true,checkedModules:1,commit,snapshotSha256:sha}
    ]}));
    await writeSource('old');
    assert.throws(()=>loadCompression(),/snapshot unavailable/);
    const oldRoot=createVersionedUpstreamSnapshot(sourceRoot,runtimeRoot,'magpie-compress-core',first);
    await writeState(first,snapshotDigest(oldRoot));
    assert.equal((await loadCompression()).version,'old');
    await fs.copyFile(statePath,path.join(runtimeRoot,'upstream-sync.previous.json'));
    await writeSource('new');
    await writeState(second,snapshotDigest(sourceRoot));
    assert.equal((await loadCompression()).version,'old');
    await assert.rejects(fs.access(path.join(runtimeRoot,'upstream-modules','magpie-compress-core',second)));
    const nextRoot=createVersionedUpstreamSnapshot(sourceRoot,runtimeRoot,'magpie-compress-core',second);
    await writeState(second,'0'.repeat(64));
    assert.equal((await loadCompression()).version,'old');
    await writeState(second,snapshotDigest(nextRoot));
    assert.equal((await loadCompression()).version,'new');
    await fs.writeFile(statePath,'{');
    assert.equal((await loadCompression()).version,'old');
  } finally {
    await fs.rm(directory, {recursive: true, force: true});
  }
});

async function createCcrRuntime() {
  const [pipeline, store, harness, engine] = await Promise.all([
    import(pathToFileURL(path.join(upstreamRoot, 'pipeline.js')).href),
    import(pathToFileURL(path.join(upstreamRoot, 'ccr-store-file.js')).href),
    import(pathToFileURL(path.join(upstreamRoot, 'harness.js')).href),
    import(pathToFileURL(path.join(upstreamRoot, 'engines', 'ccr', 'index.js')).href)
  ]);
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'cpa-filter-ccr-'));
  const file = path.join(directory, 'ccr-store.json');
  return {directory, file, runtime: {runPipeline: pipeline.runPipeline,
    createPersistentCcrStore: store.createPersistentCcrStore, isNonDurableCcrEntry: store.isNonDurableCcrEntry,
    loadCcrStoreFile:store.loadCcrStoreFile, hashContent:engine.hashContent, retrieveBlock:engine.retrieveBlock,
    detectRetrieveCapability: harness.detectRetrieveCapability, file}};
}

// Exact tool declaration shape captured from codex-cli 0.180.0 with
// gpt-6.3-astra (tool_mode: code_mode_only). Deferred MCP namespaces are only
// listed in a developer message; the custom `exec` code tool is the sole call
// channel (tools.mcp__ccr_retrieve__omniroute_ccr_retrieve / ALL_TOOLS).
const CODEX_EXEC_DESCRIPTION = [
  'Run JavaScript code to orchestrate/compose tool calls',
  '- All nested tools are available on the global `tools` object, for example `await tools.exec_command(...)`.',
  '- `ALL_TOOLS`: metadata for the enabled nested tools as `{ name, description }` entries.',
  'Some deferred nested tools may be omitted from this description. They are still available on the global `tools` object and listed in `ALL_TOOLS`.'
].join('\n');

function codexCodeModeRequest({namespaces = ['mcp__ccr_retrieve'], includeExec = true,
  listingRole = 'developer'} = {}) {
  return {
    model: 'gpt-6.3-astra',
    tools: [
      ...(includeExec ? [{type: 'custom', name: 'exec', description: CODEX_EXEC_DESCRIPTION,
        format: {type: 'grammar', syntax: 'lark', definition: 'start: SOURCE\nSOURCE: /[\\s\\S]+/'}}] : []),
      {type: 'function', name: 'wait', description: 'wait', strict: false,
        parameters: {type: 'object', properties: {}}}
    ],
    input: [
      {type: 'message', role: listingRole, content: [{type: 'input_text',
        text: '<tools>\nDeferred tool namespaces:\n' + namespaces.map(name => '- ' + name).join('\n') + '\n</tools>'}]},
      {type: 'message', role: 'user', content: [{type: 'input_text', text: 'historical user block\n'.repeat(200)}]},
      {type: 'message', role: 'assistant', content: [{type: 'output_text', text: 'historical assistant block\n'.repeat(200)}]},
      {type: 'message', role: 'user', content: [{type: 'input_text', text: 'continue'}]}
    ]
  };
}

test('compression requires both a useful byte and percentage reduction', () => {
  const weak = compressionSavingsDecision(300000, 299991);
  assert.equal(weak.savedBytes, 9);
  assert.equal(weak.requiredBytes, 300);
  assert.equal(weak.useful, false);
  const useful = compressionSavingsDecision(300000, 299600);
  assert.equal(useful.requiredBytes, 300);
  assert.equal(useful.useful, true);
  assert.equal(compressionSavingsDecision(300000, 299600, {minSavedBytes: 512}).useful, false);
});

test('below-threshold compression restores the exact original request object', async () => {
  const body = {model: 'test-model', input: [{role: 'assistant', content: 'x'.repeat(2048)}]};
  const original = structuredClone(body);
  const loader = async () => ({onRequest(request) { request.input[0].content = 'x'.repeat(2039); }});
  const result = await applyCompression(body, {
    model: 'test-model', options: {enabled: true, minSavedBytes: 128, minSavedRatio: 0.001}
  }, loader);
  assert.equal(result.changed, false);
  assert.equal(result.reason, 'below-minimum-savings');
  assert.equal(result.candidateSavedBytes, 9);
  assert.deepEqual(body, original);
});

test('compression savings use original wire bytes when the incoming JSON has formatting whitespace', async () => {
  const body = {model: 'test-model', input: [{role: 'assistant', content: 'x'.repeat(2048)}]};
  const serializedBytes = Buffer.byteLength(JSON.stringify(body), 'utf8');
  const loader = async () => ({onRequest(request) { request.input[0].content = 'x'.repeat(2039); }});
  const result = await applyCompression(body, {
    model: 'test-model', originalBytes: serializedBytes + 300,
    options: {enabled: true, minSavedBytes: 128, minSavedRatio: 0.001}
  }, loader);
  assert.equal(result.changed, true);
  assert.equal(result.beforeBytes, serializedBytes + 300);
  assert.ok(result.candidateSavedBytes >= 128);
});

test('asynchronous compression middleware is awaited before the candidate is measured', async () => {
  const body = {model: 'test-model', input: [{role: 'assistant', content: 'x'.repeat(2048)}]};
  const loader = async () => ({async onRequest(request) {
    await new Promise(resolve => setImmediate(resolve));
    request.input[0].content = 'compressed';
  }});
  const result = await applyCompression(body, {
    model: 'test-model', options: {enabled: true}
  }, loader);
  assert.equal(result.changed, true);
  assert.equal(body.input[0].content, 'compressed');
});

test('compression exceptions restore mutations before failing open', async () => {
  const body = {model: 'test-model', input: [{role: 'assistant', content: 'keep'}]};
  const original = structuredClone(body);
  const loader = async () => ({onRequest(request) {
    request.input[0].content = 'partial mutation';
    request.injected = true;
    throw new Error('synthetic compression failure');
  }});
  const result = await applyCompression(body, {options: {enabled: true}}, loader);
  assert.equal(result.changed, false);
  assert.equal(result.reason, 'upstream-error');
  assert.deepEqual(body, original);
});

test('useful compression is applied and resets the model low-yield circuit', async () => {
  const body = {model: 'test-model', input: [{role: 'assistant', content: 'x'.repeat(2048)}]};
  const loader = async () => ({onRequest(request) { request.input[0].content = 'compressed'; }});
  const result = await applyCompression(body, {
    model: 'test-model', options: {enabled: true, minSavedBytes: 128, minSavedRatio: 0.001}
  }, loader);
  assert.equal(result.changed, true);
  assert.ok(result.candidateSavedBytes > result.minimumSavedBytes);
  assert.equal(body.input[0].content, 'compressed');
});

test('summary preamble and quoted compaction prompt are restored after useful compression', async () => {
  const summaryPreamble = 'Another language model started to solve this problem and produced a summary of its thinking process.';
  const compactionPrompt = 'You are performing a CONTEXT CHECKPOINT COMPACTION.';
  const quotedSummary = summaryPreamble + '\nQuoted text: ' + compactionPrompt + ' and again ' + compactionPrompt;
  const quotedPart = summaryPreamble + '\nArray quote: ' + compactionPrompt;
  const body = {model: 'test-model', input: [
    {type: 'message', role: 'user', content: quotedSummary},
    {type: 'message', role: 'user', content: [{type: 'input_text', text: quotedPart}]},
    {type: 'message', role: 'user', content: 'ordinary quote ' + compactionPrompt},
    {type: 'message', role: 'assistant', content: 'x'.repeat(2048)}
  ]};
  const result = await applyCompression(body, {model: 'test-model', summaryPreamble, compactionPrompt,
    options: {enabled: true}}, async () => ({onRequest(request) {
    assert.doesNotMatch(request.input[0].content, /CONTEXT CHECKPOINT COMPACTION/);
    assert.doesNotMatch(request.input[1].content[0].text, /CONTEXT CHECKPOINT COMPACTION/);
    assert.match(request.input[2].content, /CONTEXT CHECKPOINT COMPACTION/);
    request.input[3].content = 'compressed';
  }}));
  assert.equal(result.changed, true);
  assert.equal(body.input[0].content, quotedSummary);
  assert.equal(body.input[1].content[0].text, quotedPart);
  assert.equal(body.input[2].content, 'ordinary quote ' + compactionPrompt);
  assert.equal(body.input[3].content, 'compressed');
});

test('compression restores a protected summary prompt even if an engine rewrites it', async () => {
  const summaryPreamble = 'Another language model started to solve this problem and produced a summary of its thinking process.';
  const compactionPrompt = 'You are performing a CONTEXT CHECKPOINT COMPACTION.';
  const body = {model: 'test-model', input: [
    {type: 'message', role: 'user', content: summaryPreamble + '\nQuote: ' + compactionPrompt},
    {type: 'message', role: 'assistant', content: 'x'.repeat(2048)}
  ]};
  const original = structuredClone(body);
  const result = await applyCompression(body, {model: 'test-model', summaryPreamble, compactionPrompt,
    options: {enabled: true}}, async () => ({onRequest(request) {
    request.input[0].content = 'rewritten protected summary';
    request.input[1].content = 'compressed';
  }}));
  assert.equal(result.changed, true);
  assert.equal(body.input[0].content, original.input[0].content,
    'the original summary is restored verbatim');
  assert.equal(body.input[1].content, 'compressed');
});

test('compression fails open to the exact request if a protected summary item is removed or loses its role', async () => {
  const summaryPreamble = 'Another language model started to solve this problem and produced a summary of its thinking process.';
  const compactionPrompt = 'You are performing a CONTEXT CHECKPOINT COMPACTION.';
  const body = {model: 'test-model', input: [
    {type: 'message', role: 'user', content: summaryPreamble + '\nQuote: ' + compactionPrompt},
    {type: 'message', role: 'assistant', content: 'x'.repeat(2048)}
  ]};
  const original = structuredClone(body);
  const result = await applyCompression(body, {model: 'test-model', summaryPreamble, compactionPrompt,
    options: {enabled: true}}, async () => ({onRequest(request) {
    request.input[0].role = 'assistant';
    request.input[1].content = 'compressed';
  }}));
  assert.equal(result.changed, false);
  assert.equal(result.reason, 'protected-summary-prompt-changed');
  assert.deepEqual(body, original);
});

test('low-yield backoff is isolated by model and periodically probes for better compression', () => {
  const guard = createCompressionYieldGuard();
  const policy = {lowYieldPauseAfter: 2, lowYieldProbeEvery: 4};
  for (let i = 0; i < 2; i++) {
    const attempt = guard.shouldAttempt('model-a', policy);
    assert.equal(attempt.attempt, true);
    guard.recordOutcome('model-a', false, policy, attempt.probe);
  }
  assert.deepEqual(guard.shouldAttempt('model-a', policy),
    {attempt: false, reason: 'low-yield-backoff', skipsRemaining: 2});
  assert.equal(guard.shouldAttempt('model-b', policy).attempt, true);
  assert.equal(guard.shouldAttempt('model-a', policy).attempt, false);
  assert.equal(guard.shouldAttempt('model-a', policy).attempt, false);
  const probe = guard.shouldAttempt('model-a', policy);
  assert.equal(probe.attempt, true);
  assert.equal(probe.probe, true);
  guard.recordOutcome('model-a', false, policy, false);
  assert.deepEqual(guard.shouldAttempt('model-a', policy),
    {attempt: false, reason: 'low-yield-probe-in-flight'});
  guard.recordOutcome('model-a', true, policy, probe.probe);
  assert.deepEqual(guard.shouldAttempt('model-a', policy), {attempt: true, probe: false});
});

test('disabling low-yield backoff clears stale skip and probe state', () => {
  const guard = createCompressionYieldGuard();
  const policy = {lowYieldPauseAfter: 1, lowYieldProbeEvery: 8};
  const attempt = guard.shouldAttempt('model-a', policy);
  guard.recordOutcome('model-a', false, policy, attempt.probe);
  assert.equal(guard.shouldAttempt('model-a', policy).attempt, false);
  assert.deepEqual(guard.shouldAttempt('model-a', {lowYieldPauseAfter: 0}), {attempt: true, probe: false});
});

test('non-evaluated skips do not count as low-yield attempts', () => {
  const guard = createCompressionYieldGuard();
  const policy = {lowYieldPauseAfter: 2, lowYieldProbeEvery: 4};
  for (const result of [
    {changed: false, reason: 'body_too_large'},
    {changed: false, reason: 'upstream-error'},
    {changed: false, reason: 'ccr-store-write-failed'},
    {changed: false, reason: 'protected-summary-prompt-changed'}
  ]) {
    assert.equal(compressionWasEvaluated(result), false, result.reason);
    const attempt = guard.shouldAttempt('model-a', policy);
    assert.equal(attempt.attempt, true);
    guard.recordOutcome('model-a', false, policy, attempt.probe, compressionWasEvaluated(result));
  }
  assert.deepEqual(guard.shouldAttempt('model-a', policy), {attempt: true, probe: false},
    'preflight/local failures never trip the low-yield circuit');
  for (const result of [
    {changed: false, reason: 'unchanged'},
    {changed: false, reason: 'no-size-reduction'},
    {changed: false, reason: 'below-minimum-savings'}
  ]) assert.equal(compressionWasEvaluated(result), true, result.reason);
  assert.equal(compressionWasEvaluated({changed: true, reason: 'reduced'}), true);
});

test('CCR skips when the request does not declare the retrieve MCP tool', async () => {
  const harness = await createCcrRuntime();
  try {
    const body = {model: 'test-model', input: [
      {type: 'message', role: 'assistant', content: 'historical '.repeat(400)},
      {type: 'message', role: 'user', content: 'continue'}
    ]};
    const original = structuredClone(body);
    const result = await applyCompression(body, {model: body.model, options: ccrOptions}, undefined,
      async () => harness.runtime);
    assert.equal(result.changed, false);
    assert.equal(result.reason, 'unchanged');
    assert.equal(result.ccrRetrievalMode, 'none');
    assert.equal(result.ccrGateReason, 'no_retrieve_tool');
    assert.equal(result.ccrSkipReason, 'no_retrieve_tool');
    assert.equal(result.ccrReplacements, 0);
    assert.equal(result.ccrStoreDurable, false);
    assert.deepEqual(body, original);
    await assert.rejects(fs.stat(harness.file), {code: 'ENOENT'});
  } finally {
    await fs.rm(harness.directory, {recursive: true, force: true});
  }
});

test('CCR object config without enabled defaults on and legacy flat options.ccr is accepted', async t => {
  const harness = await createCcrRuntime();
  t.after(() => fs.rm(harness.directory, {recursive: true, force: true}));
  const objectOptions = {
    enabled: true, maxBytes: 1024 * 1024, minSavedBytes: 128, minSavedRatio: 0.001,
    strategies: {...ccrOptions.strategies, ccr: {minChars: 2000, minBlockBytes: 2048, minRepeat: 1}}
  };
  assert.equal('enabled' in objectOptions.strategies.ccr, false);
  const first = await applyCompression(codexCodeModeRequest(), {model: 'gpt-6.3-astra', options: objectOptions},
    undefined, async () => harness.runtime);
  assert.equal(first.changed, true, first.reason);
  assert.ok(first.ccrReplacements > 0);
  assert.equal(first.ccrStrategyEnabled, true);

  const flat = {enabled: true, maxBytes: 1024 * 1024, minSavedBytes: 128, minSavedRatio: 0.001,
    ccr: {minChars: 2000, minBlockBytes: 2048, minRepeat: 1}, strategies: {...ccrOptions.strategies}};
  delete flat.strategies.ccr;
  const second = await applyCompression(codexCodeModeRequest(), {model: 'gpt-6.3-astra', options: flat},
    undefined, async () => harness.runtime);
  assert.equal(second.changed, true, second.reason);
  assert.ok(second.ccrReplacements > 0);
  assert.equal(second.ccrStrategyEnabled, true);
});

test('Codex code-mode deferred retrieve requires both the exec tool and a trusted listing', () => {
  const detected = detectCodexCodeModeRetrieve(codexCodeModeRequest());
  assert.ok(detected);
  assert.equal(detected.mode, 'deferred');
  assert.equal(detected.via, 'codex-exec');
  assert.equal(detected.namespace, 'mcp__ccr_retrieve');
  assert.equal(detected.toolName, 'mcp__ccr_retrieve__omniroute_ccr_retrieve');
  assert.match(detected.callHint, /tools\.mcp__ccr_retrieve__omniroute_ccr_retrieve/);
  // Every other shape must stay gated: no code-mode executor, a listing only in
  // user text, a listing without CCR, or a removed/truncated listing.
  assert.equal(detectCodexCodeModeRetrieve(codexCodeModeRequest({includeExec: false})), null);
  assert.equal(detectCodexCodeModeRetrieve(codexCodeModeRequest({listingRole: 'user'})), null);
  assert.equal(detectCodexCodeModeRetrieve(codexCodeModeRequest({namespaces: ['mcp__filesystem']})), null);
  const text = value => trustedContractTexts({input: [{role: 'developer', content: value}]});
  assert.equal(deferredNamespaceList(text(
    '<tools>\nDeferred tool namespaces:\n- mcp__ccr_retrieve\n</tools>')).has('mcp__ccr_retrieve'), true);
  assert.equal(deferredNamespaceList(text(
    '<tools>\nAdded deferred tool namespaces:\n- mcp__ccr_retrieve\n</tools>')).has('mcp__ccr_retrieve'), true);
  assert.equal(deferredNamespaceList(text(
    '<tools>\nDeferred tool namespaces:\n- mcp__ccr_retrieve\n</tools>'
    + '<tools>\nRemoved deferred tool namespaces:\n- mcp__ccr_retrieve\n</tools>')).has('mcp__ccr_retrieve'), false);
  assert.equal(deferredNamespaceList(text(
    '<tools>\nDeferred tool namespaces:\n- mcp__ccr_retrieve\n- mcp__filesystem\n'
    + '... 2 additional namespaces omitted.\n</tools>')).has('mcp__ccr_retrieve'), false);
  assert.equal(deferredNamespaceList(text(
    '<tools>\nDeferred tool namespaces:\n- mcp__ccr_retrieve: Tools in the mcp__ccr_retrieve namespace.\n</tools>'))
    .has('mcp__ccr_retrieve'), true);
});

test('Codex code_mode_only deferred retrieve becomes durable CCR and MCP returns exact originals', async () => {
  const harness = await createCcrRuntime();
  try {
    const body = codexCodeModeRequest();
    const originalUser = body.input[1].content[0].text;
    const originalAssistant = body.input[2].content[0].text;
    const result = await applyCompression(body, {model: body.model, options: ccrOptions}, undefined,
      async () => harness.runtime);
    assert.equal(result.changed, true);
    assert.equal(result.ccrReplacements, 2);
    assert.equal(result.ccrRetrievalMode, 'deferred');
    assert.equal(result.ccrGateReason, null);
    assert.equal(result.ccrSkipReason, null);
    assert.equal(result.ccrVia, 'codex-exec-deferred');
    assert.equal(result.ccrStoreDurable, true);
    assert.ok(result.candidateSavedBytes >= 128);
    // The generic upstream "call omniroute_ccr_retrieve" instruction cannot be
    // followed in code mode; the injected instruction names the nested tool on
    // the exec `tools` object and ALL_TOOLS.
    assert.equal(typeof body.instructions, 'string');
    assert.match(body.instructions, /\[CCR protocol\]/);
    assert.match(body.instructions, /await tools\.mcp__ccr_retrieve__omniroute_ccr_retrieve\(\{ hash:/);
    assert.match(body.instructions, /ALL_TOOLS/);
    const userText = body.input[1].content[0].text;
    const assistantText = body.input[2].content[0].text;
    assert.ok(userText.startsWith(originalUser.slice(0, 200)));
    assert.ok(assistantText.startsWith(originalAssistant.slice(0, 200).trimEnd()));
    const markers = JSON.stringify(body).match(/\[CCR retrieve hash=([0-9a-f]{24}) chars=\d+\]/g) || [];
    assert.equal(markers.length, 2);
    assert.match(userText, /… \[CCR retrieve hash=[0-9a-f]{24} chars=\d+\]$/);
    assert.match(assistantText, /… \[CCR retrieve hash=[0-9a-f]{24} chars=\d+\]$/);
    // The current turn stays readable.
    assert.equal(body.input[3].content[0].text, 'continue');
    // The production retrieve MCP server reads the same store file.
    const hashes = markers.map(marker => /hash=([0-9a-f]{24})/.exec(marker)[1]);
    const serverPath = path.join(upstreamRoot, 'mcp', 'ccr-retrieve-server.mjs');
    const requests = [
      {jsonrpc: '2.0', id: 1, method: 'initialize', params: {protocolVersion: '2024-11-05',
        capabilities: {}, clientInfo: {name: 'cpa-ccr-codex-test', version: '1'}}},
      {jsonrpc: '2.0', id: 2, method: 'tools/list'},
      ...hashes.map((hash, index) => ({jsonrpc: '2.0', id: 3 + index, method: 'tools/call',
        params: {name: 'omniroute_ccr_retrieve', arguments: {hash}}}))
    ];
    const childEnv = {CCR_STORE_PATH: harness.file};
    for (const name of ['SystemRoot', 'WINDIR', 'PATH', 'PATHEXT']) {
      if (process.env[name]) childEnv[name] = process.env[name];
    }
    const processResult = spawnSync(process.execPath, [serverPath], {encoding: 'utf8', timeout: 5000,
      env: childEnv, input: requests.map(request => JSON.stringify(request)).join('\n') + '\n'});
    assert.equal(processResult.error, undefined, processResult.error?.message);
    assert.equal(processResult.status, 0, processResult.stderr);
    const replies = processResult.stdout.trim().split(/\r?\n/).map(line => JSON.parse(line));
    const listing = replies.find(reply => reply.id === 2);
    assert.ok(listing?.result?.tools.some(tool => tool.name === 'omniroute_ccr_retrieve'));
    const expected = new Map([[hashes[0], originalUser], [hashes[1], originalAssistant]]);
    for (const [index, hash] of hashes.entries()) {
      const response = replies.find(reply => reply.id === 3 + index);
      assert.ok(response?.result, `retrieve reply for ${hash}`);
      assert.equal(response.result.isError, false);
      assert.equal(response.result.content[0].text, expected.get(hash));
    }
    // A second pass is idempotent: no duplicate protocol instruction is added.
    const instructions = body.instructions;
    const second = await applyCompression(body, {model: body.model, options: ccrOptions}, undefined,
      async () => harness.runtime);
    assert.equal(body.instructions, instructions);
    assert.equal(second.ccrRetrievalMode, 'deferred');
    assert.equal((body.instructions.match(/\[CCR protocol\]/g) || []).length, 1);
  } finally {
    await fs.rm(harness.directory, {recursive: true, force: true});
  }
});

test('Codex code-mode request without a deferred CCR listing stays gated off', async () => {
  const harness = await createCcrRuntime();
  try {
    const body = codexCodeModeRequest({namespaces: ['mcp__filesystem']});
    const original = structuredClone(body);
    const result = await applyCompression(body, {model: body.model, options: ccrOptions}, undefined,
      async () => harness.runtime);
    assert.equal(result.changed, false);
    assert.equal(result.reason, 'unchanged');
    assert.equal(result.ccrReplacements, 0);
    assert.equal(result.ccrRetrievalMode, 'none');
    assert.equal(result.ccrGateReason, 'no_retrieve_tool');
    assert.equal(result.ccrVia, null);
    assert.deepEqual(body, original);
    await assert.rejects(fs.stat(harness.file), {code: 'ENOENT'});
  } finally {
    await fs.rm(harness.directory, {recursive: true, force: true});
  }
});

test('CCR marker is durable and the retrieve MCP server returns its exact original text', async () => {
  const harness = await createCcrRuntime();
  try {
    const originalText = 'historical block line\n'.repeat(240);
    const body = {model: 'test-model', tools: [{type: 'mcp', server_label: 'ccr-retrieve'}], input: [
      {type: 'message', role: 'assistant', content: originalText},
      {type: 'message', role: 'user', content: 'continue'}
    ]};
    const result = await applyCompression(body, {model: body.model, options: ccrOptions}, undefined,
      async () => harness.runtime);
    assert.equal(result.changed, true);
    assert.ok(result.ccrReplacements > 0);
    const marker = body.input[0].content.match(/\[CCR retrieve hash=([0-9a-f]{24}) chars=\d+\]/);
    assert.ok(marker, 'compressed request includes a retrievable CCR marker');
    const serverPath = path.join(upstreamRoot, 'mcp', 'ccr-retrieve-server.mjs');
    const requests = [
      {jsonrpc: '2.0', id: 1, method: 'initialize', params: {protocolVersion: '2024-11-05',
        capabilities: {}, clientInfo: {name: 'cpa-ccr-test', version: '1'}}},
      {jsonrpc: '2.0', id: 2, method: 'tools/list'},
      {jsonrpc: '2.0', id: 3, method: 'tools/call',
        params: {name: 'omniroute_ccr_retrieve', arguments: {hash: marker[1]}}}
    ];
    const childEnv = {CCR_STORE_PATH: harness.file};
    for (const name of ['SystemRoot', 'WINDIR', 'PATH', 'PATHEXT']) {
      if (process.env[name]) childEnv[name] = process.env[name];
    }
    const processResult = spawnSync(process.execPath, [serverPath], {encoding: 'utf8', timeout: 5000,
      env: childEnv, input: requests.map(request => JSON.stringify(request)).join('\n') + '\n'});
    assert.equal(processResult.error, undefined, processResult.error?.message);
    assert.equal(processResult.status, 0, processResult.stderr);
    const replies = processResult.stdout.trim().split(/\r?\n/).map(line => JSON.parse(line));
    const listing = replies.find(reply => reply.id === 2);
    assert.ok(listing?.result?.tools.some(tool => tool.name === 'omniroute_ccr_retrieve'));
    const response = replies.find(reply => reply.id === 3);
    assert.ok(response?.result);
    assert.equal(response.result.isError, false);
    assert.equal(response.result.content[0].text, originalText);
  } finally {
    await fs.rm(harness.directory, {recursive: true, force: true});
  }
});

test('CCR store write failure restores the exact original request before upstream dispatch', async () => {
  const body = {model: 'test-model', tools: [{type: 'mcp', server_label: 'ccr-retrieve'}],
    input: [{type: 'message', role: 'assistant', content: 'original history'}]};
  const original = structuredClone(body);
  const runtime = {
    runPipeline(request, ctx) {
      request.input[0].content = '[CCR retrieve hash=0123456789abcdef01234567 chars=16]';
      ctx.state.ccr = {replacedCount: 1};
    },
    createPersistentCcrStore() {
      return {ready: Promise.resolve(), get: () => ({}), persist() {}, flushNow: async () => false};
    },
    file: 'synthetic-store.json'
  };
  const result = await applyCompression(body, {model: body.model, options: ccrOptions}, undefined,
    async () => runtime);
  assert.equal(result.changed, false);
  assert.equal(result.reason, 'ccr-store-write-failed');
  assert.equal(result.ccrReplacements, 1);
  assert.deepEqual(body, original);
});

test('deferred listing cannot override a restricted tool choice',()=>{
 const allowed={type:'custom',name:'exec'},wait={type:'function',name:'wait'};
 for(const tool_choice of ['none',{type:'none'},wait,{type:'allowed_tools',tools:[wait]}])
   assert.equal(detectCodexCodeModeRetrieve({...codexCodeModeRequest(),tool_choice}),null);
 for(const tool_choice of ['auto','required',allowed,{type:'allowed_tools',tools:[wait,allowed]}])
   assert.equal(detectCodexCodeModeRetrieve({...codexCodeModeRequest(),tool_choice}).via,'codex-exec');
});

test('successful flush without individually recoverable stored originals restores the request',async t=>{
  for(const issue of ['evicted','changed','expired','unreadable','wrong-owner']) {
    const harness=await createCcrRuntime();
    t.after(()=>fs.rm(harness.directory,{recursive:true,force:true}));
    const source=harness.runtime.loadCcrStoreFile;
    harness.runtime.loadCcrStoreFile=async file=>{
      if (issue==='unreadable') throw Error('fixture unavailable');
      const copy=await source(file);
      const [key,entry]=[...copy.entries][0];
      if (issue==='evicted') copy.entries.delete(key);
      if (issue==='changed') entry.content+='bad';
      if (issue==='expired') entry.expiresAt=Date.now()-1;
      if (issue==='wrong-owner') {copy.entries.delete(key);copy.entries.set('different '+entry.hash,entry);}
      return copy;
    };
    const input=codexCodeModeRequest(), original=structuredClone(input);
    const result=await applyCompression(input,{model:input.model,options:ccrOptions},undefined,async()=>harness.runtime);
    assert.equal(result.changed,false,issue);assert.equal(result.reason,'ccr-store-readback-failed',issue);
    assert.equal(result.ccrStoreDurable,false);assert.deepEqual(input,original);
  }
});


test('CCR MCP binds the selected immutable snapshot and resolves the same persistent store',t=>{
  const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
  const {spawnSync}=require('node:child_process');
  const base=fs.mkdtempSync(path.join(os.tmpdir(),'ccr paths '));
  t.after(()=>fs.rmSync(base,{recursive:true,force:true}));
  const helper=path.join(__dirname,'ccr-retrieve.cjs');
  const store=path.join(base,'synthetic 空间.json');
  const env={...process.env,CPA_CCR_STORE_PATH:'  '+store+'  ',CCR_STORE_PATH:path.join(base,'ignored.json')};
  const invoke=(args,extra={},input='')=>spawnSync(process.execPath,[helper,...args],{
    cwd:base,env:{...env,...extra},input,encoding:'utf8',timeout:15000,windowsHide:true});
  const result=invoke(['--describe']);
  assert.equal(result.status,0,result.stderr);
  const value=JSON.parse(result.stdout);
  const {build}=require('./online-policy.cjs');
  const {verifiedSnapshot,ccrStorePath}=require('./compression.cjs');
  const picked=verifiedSnapshot(path.join(__dirname,'.runtime'),'magpie-compress-core',build.snapshotSelection);
  assert.equal(value.commit,picked.commit);assert.equal(value.source,build.snapshotSelection.file);
  assert.equal(value.server,path.join(picked.root,'mcp','ccr-retrieve-server.mjs'));
  assert.equal(value.store,ccrStorePath(env));assert.equal(value.store,store);
  assert.equal(ccrStorePath({}),path.join(__dirname,'.runtime','ccr-store.json'));
  assert.equal(fs.existsSync(store),false);
  assert.notEqual(invoke([store]).status,0,'a second path must not override CCR_STORE_PATH');
  assert.notEqual(invoke([]).status,0,'a conflicting store must not be served');
  const list=JSON.stringify({jsonrpc:'2.0',id:17,method:'tools/list'})+'\n';
  const boot=invoke([],{CCR_STORE_PATH:store},list);
  assert.equal(boot.status,0,boot.stderr);
  const reply=JSON.parse(boot.stdout);assert.equal(reply.id,17);
  assert.ok(reply.result.tools.some(tool=>tool.name==='omniroute_ccr_retrieve'));
  assert.equal(fs.existsSync(store),false);
});
