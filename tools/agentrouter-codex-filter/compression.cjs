'use strict';

// Optional adapter for the dynamically GitHub-synchronized compress-core
// runtime under .runtime/upstreams. No desktop copy is referenced. The
// upstream project is ESM; proxy.cjs is CommonJS, so load lazily with import().
// A compression failure is ALWAYS fail-open: the original request is restored.
const path = require('node:path');
const fs = require('node:fs');
const {createHash} = require('node:crypto');
const {pathToFileURL} = require('node:url');
const {detectCodexCodeModeRetrieve, injectCodexCodeModeCcrInstruction} =
  require('./ccr-codex-gate.cjs');

let modulePromise = null;
let moduleSignature = '';
let summaryPromptPromise = null;
let summaryPromptSignature = '';
let ccrRuntimePromise = null;
let ccrRuntimeSignature = '';
let ccrPersistentStorePromise = null;
let ccrPersistentStoreRuntime = null;
const DEFAULT_SUMMARY_PROMPTS = Object.freeze({
  summaryPreamble: 'Another language model started to solve this problem and produced a summary of its thinking process.',
  compactionPrompt: 'You are performing a CONTEXT CHECKPOINT COMPACTION.'
});

function upstreamCommitFromState(statePath, sourceName) {
  try {
    const state = JSON.parse(fs.readFileSync(statePath, 'utf8'));
    const result = Array.isArray(state?.results)
      ? state.results.find(item => item && item.name === sourceName) : null;
    const commit = result?.commit || result?.cachedCommit;
    return typeof commit === 'string' && /^[a-f0-9]{40,64}$/i.test(commit) ? commit : '';
  } catch {
    return '';
  }
}

function cacheBustedImportUrl(entry, commit) {
  const url = pathToFileURL(entry).href;
  return commit ? url + '?commit=' + encodeURIComponent(commit) : url;
}

function createVersionedUpstreamSnapshot(sourceRoot, runtimeRoot, sourceName, commit) {
  if (typeof sourceName !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,79}$/i.test(sourceName)
      || typeof commit !== 'string' || !/^[a-f0-9]{40,64}$/i.test(commit)) {
    throw new Error('upstream snapshot identity is invalid');
  }
  const base = path.resolve(runtimeRoot, 'upstream-modules');
  const target = path.resolve(base, sourceName, commit.toLowerCase());
  const relative = path.relative(base, target);
  if (!relative || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) {
    throw new Error('upstream snapshot target escapes runtime cache');
  }
  const moduleRoot = path.join(target, 'source');
  if (!fs.existsSync(moduleRoot)) {
    const realSource = fs.realpathSync(sourceRoot);
    fs.mkdirSync(path.dirname(target), {recursive: true});
    const staging = target + '.' + process.pid + '.staging';
    try {
      if (fs.existsSync(staging)) fs.rmSync(staging, {recursive: true, force: true});
      fs.mkdirSync(staging, {recursive: true});
      fs.cpSync(realSource, path.join(staging, 'source'), {recursive: true,
        filter: source => path.basename(source) !== '.git'});
      fs.renameSync(staging, target);
    } catch (error) {
      try { fs.rmSync(staging, {recursive: true, force: true}); } catch {}
      if (!fs.existsSync(moduleRoot)) throw error;
    }
  }
  if (!fs.statSync(moduleRoot).isDirectory()) throw new Error('upstream snapshot is not a directory');
  return moduleRoot;
}

// Compare the candidate and the installed tree before publishing a build. Do
// not follow links or use an editable checkout to reconstruct missing code.
function snapshotDigest(root) {
  const hash = createHash('sha256');
  function visit(rel) {
    const directory = path.join(root,rel);
    for (const name of fs.readdirSync(directory).sort()) {
      if (name === '.git') continue;
      const next = path.join(rel,name), full = path.join(root,next), stat = fs.lstatSync(full);
      if (stat.isDirectory()) visit(next);
      else if (stat.isFile()) {
        const file = createHash('sha256').update(fs.readFileSync(full)).digest('hex');
        hash.update(JSON.stringify([next.split(path.sep).join('/'),file]));
      } else throw new Error('unsupported snapshot entry');
    }
  }
  visit('');
  return hash.digest('hex');
}
const verifiedTrees = new Map();
function verifiedSnapshot(runtime, name, selection = null) {
  if (!/^[a-z0-9][a-z0-9_-]{0,79}$/i.test(name)) return null;
  // A caller selecting a coherent build supplies its already-read manifest.
  // Standalone loaders may still fall back to the previous verified snapshot.
  for (const file of selection ? [selection.file] : ['upstream-sync.json','upstream-sync.previous.json']) {
    try {
      const manifest = selection ? selection.manifest : JSON.parse(fs.readFileSync(path.join(runtime,file),'utf8'));
      if (manifest.version !== 2 || !Array.isArray(manifest.results)) continue;
      const rows = manifest.results.filter(r=>r?.name===name);
      const row = rows[0];
      if (rows.length !== 1 || !row || row.ok !== true || !Number.isSafeInteger(row.checkedModules) || row.checkedModules < 1 ||
          !/^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(row.commit) || !/^[a-f0-9]{64}$/.test(row.snapshotSha256)) continue;
      const root = path.resolve(runtime,'upstream-modules',name,row.commit,'source');
      if (fs.realpathSync(root) !== root || !fs.lstatSync(root).isDirectory()) continue;
      if (verifiedTrees.get(root) !== row.snapshotSha256) {
        if (snapshotDigest(root) !== row.snapshotSha256) continue;
        if (verifiedTrees.size >= 8) verifiedTrees.clear();
        verifiedTrees.set(root,row.snapshotSha256);
      }
      return {root,commit:row.commit,source:file};
    } catch { /* Incomplete transaction or missing snapshot. Try the preceding build. */ }
  }
  return null;
}
function currentUpstreamCommit(sourceName, selection) {
  return verifiedSnapshot(path.join(__dirname,'.runtime'),sourceName,selection)?.commit || '';
}

// Use the selected immutable build for both the middleware and its direct CCR path.
let compressionContractCache;
function compressionInternals(selection = null) {
  const snapshot = verifiedSnapshot(path.join(__dirname,'.runtime'),'magpie-compress-core',selection);
  if (!snapshot) throw new Error('verified compression snapshot unavailable');
  if (compressionContractCache?.root === snapshot.root) return compressionContractCache;
  const entry = fs.readFileSync(path.join(snapshot.root,'compress-core.middleware.js'),'utf8');
  const marker = require('./source-contract.cjs').compressionGuardMarker(entry);
  const load = file => require(path.join(snapshot.root,file));
  const {conversationView} = load('adapter.js');
  const pipeline = load('pipeline.js'), registry = load('engines/index.js');
  const {hasLlmCompressorBackend} = load('engines/llm.js');
  if ([conversationView,pipeline.strategyEnabled,pipeline.runPipelineAsync,registry.engineModule,hasLlmCompressorBackend].some(fn=>typeof fn!=='function'))
    throw new Error('incompatible compression runtime');
  // Reporting metadata cannot veto the verified middleware or a CCR readback.
  let catalog = null;
  try {
    catalog = load('catalog.js');
    const {ORDER,PRESET_NAMES,ENGINES} = catalog;
    const valid = values => Array.isArray(values) && values.length > 0 && values.length <= 256 &&
      new Set(values).size === values.length && values.every(value=>typeof value==='string' && /^[a-z0-9][a-z0-9_-]{0,79}$/i.test(value));
    if (!valid(ORDER) || !valid(PRESET_NAMES) || ORDER.length!==ENGINES.length ||
        !ORDER.every(id=>catalog.engineById(id)?.id===id && typeof catalog.engineById(id).lossy==='boolean') ||
        [catalog.detectPreset].some(fn=>typeof fn!=='function'))
      throw new Error('incompatible compression catalog');
  } catch { catalog = null; }
  compressionContractCache = {...snapshot,marker,conversationView,catalog,pipeline,registry,hasLlmCompressorBackend};
  return compressionContractCache;
}
function compressionCatalog(options = {}, selection = null) {
  try {
    const {commit,catalog,pipeline,registry,hasLlmCompressorBackend} = compressionInternals(selection);
    if (!catalog) return null;
    const mode = ccrStrategyConfig(options);
    const flags = Object.create(null);
    const engines = catalog.ORDER.map(id=>{
      const meta = catalog.engineById(id), engine = registry.engineModule(id);
      const active = id==='ccr' ? !!mode && mode.enabled!==false : !!engine && pipeline.strategyEnabled(engine,options || {});
      const enabled = flags[id] = options?.enabled===true && active;
      const available = !!engine && engine.available!==false && (id!=='llm' || hasLlmCompressorBackend());
      return {id, enabled, available, lossy:meta.lossy};
    });
    return {commit, presets:[...catalog.PRESET_NAMES], preset:catalog.detectPreset(flags), engines};
  } catch { return null; }
}

function loadCompression(selection = null) {
  const signature = currentUpstreamCommit('magpie-compress-core',selection);
  if (!modulePromise || signature !== moduleSignature) {
    const runtimeRoot = path.join(__dirname, '.runtime');
    if (!signature) throw new Error('verified compression snapshot unavailable');
    const moduleRoot = path.join(runtimeRoot,'upstream-modules','magpie-compress-core',signature,'source');
    const entry = path.join(moduleRoot, 'compress-core.middleware.js');
    const nextPromise = import(cacheBustedImportUrl(entry, signature)).catch(error => {
      if (modulePromise === nextPromise && moduleSignature === signature) {
        modulePromise = null;
        moduleSignature = '';
      }
      throw error;
    });
    moduleSignature = signature;
    modulePromise = nextPromise;
  }
  return modulePromise;
}

function ccrStorePath(env = process.env) {
  const override = typeof env.CPA_CCR_STORE_PATH === 'string' && env.CPA_CCR_STORE_PATH.trim();
  return override ? path.resolve(override) : path.join(__dirname, '.runtime', 'ccr-store.json');
}
function ccrBinding(selection, env = process.env) {
  const commit = currentUpstreamCommit('magpie-compress-core',selection);
  if (!commit) return null;
  const file = ccrStorePath(env);
  const storeId = require('node:crypto').createHash('sha256').update(process.platform==='win32' ? file.toLowerCase() : file).digest('hex');
  return {commit,storeId};
}
function loadCcrRuntime(selection = null) {
  const commit = currentUpstreamCommit('magpie-compress-core',selection);
  // Optional override for isolated harnesses. Production keeps the default
  // `.runtime/ccr-store.json` that menu 23 points the retrieve MCP server at.
  const storeOverride = ccrStorePath();
  const signature = commit + (storeOverride ? '|' + storeOverride : '');
  if (!ccrRuntimePromise || signature !== ccrRuntimeSignature) {
    const runtimeRoot = path.join(__dirname, '.runtime');
    if (!commit) throw new Error('verified CCR snapshot unavailable');
    const upstreamRoot = path.join(runtimeRoot,'upstream-modules','magpie-compress-core',commit,'source');
    const pipelineEntry = cacheBustedImportUrl(path.join(upstreamRoot, 'pipeline.js'), commit);
    const storeEntry = cacheBustedImportUrl(path.join(upstreamRoot, 'ccr-store-file.js'), commit);
    const harnessEntry = cacheBustedImportUrl(path.join(upstreamRoot, 'harness.js'), commit);
    const engineEntry = cacheBustedImportUrl(path.join(upstreamRoot, 'engines', 'ccr', 'index.js'), commit);
    const nextPromise = Promise.all([import(pipelineEntry), import(storeEntry), import(harnessEntry), import(engineEntry)])
      .then(([pipeline, store, harness, engine]) => ({
      loadCcrStoreFile: store.loadCcrStoreFile, hashContent: engine.hashContent, retrieveBlock: engine.retrieveBlock,
      runPipeline: pipeline.runPipeline,
      createPersistentCcrStore: store.createPersistentCcrStore,
      isNonDurableCcrEntry: store.isNonDurableCcrEntry,
      // Upstream's authoritative retrieve-capability decision, used to decide
      // whether the Codex code-mode compatibility branch is needed at all.
      detectRetrieveCapability: harness.detectRetrieveCapability,
      file: storeOverride
    })).catch(error => {
      if (ccrRuntimePromise === nextPromise && ccrRuntimeSignature === signature) {
        ccrRuntimePromise = null;
        ccrRuntimeSignature = '';
      }
      throw error;
    });
    ccrRuntimeSignature = signature;
    ccrRuntimePromise = nextPromise;
  }
  return ccrRuntimePromise;
}

// Probe a fresh copy of the persisted store through the same anonymous key
// lookup as the MCP server. No live retrieval counters or LRU order are changed.
async function ccrRoundTrip(runtime, ccr) {
  try {
    if (!Array.isArray(ccr?.replacements) || ccr.replacements.length !== ccr.replacedCount || !ccr.map) return false;
    const persisted = await runtime.loadCcrStoreFile(runtime.file);
    const checked = new Set();
    for (const replacement of ccr.replacements) {
      const hash = replacement?.hash;
      if (typeof hash !== 'string' || !Object.hasOwn(ccr.map,hash)) return false;
      if (checked.has(hash)) continue;
      const text = ccr.map[hash];
      if (typeof text !== 'string' || runtime.hashContent(text)!==hash || runtime.retrieveBlock(persisted, hash, undefined)!==text) return false;
      checked.add(hash);
    }
    return checked.size > 0;
  } catch { return false; }
}

async function persistentCcrStore(runtime) {
  if (ccrPersistentStoreRuntime !== runtime) {
    ccrPersistentStoreRuntime = runtime;
    ccrPersistentStorePromise = Promise.resolve(runtime.createPersistentCcrStore(runtime.file));
  }
  const store = await ccrPersistentStorePromise;
  await store.ready;
  return store;
}

function loadSummaryPromptDefaults(selection = null) {
  const signature = currentUpstreamCommit('magpie-save-xingchi-100',selection);
  if (!summaryPromptPromise || signature !== summaryPromptSignature) {
    const runtimeRoot = path.join(__dirname, '.runtime');
    if (!signature) return Promise.resolve(DEFAULT_SUMMARY_PROMPTS);
    const moduleRoot = path.join(runtimeRoot,'upstream-modules','magpie-save-xingchi-100',signature,'source');
    const entry = path.join(moduleRoot, 'src', 'policy.js');
    const nextPromise = import(cacheBustedImportUrl(entry, signature)).then(module => {
      const defaults = module.DEFAULTS || {};
      return {
        summaryPreamble: typeof defaults.summaryPreamble === 'string'
          ? defaults.summaryPreamble : DEFAULT_SUMMARY_PROMPTS.summaryPreamble,
        compactionPrompt: typeof defaults.compactionPrompt === 'string' && defaults.compactionPrompt
          ? defaults.compactionPrompt : DEFAULT_SUMMARY_PROMPTS.compactionPrompt
      };
    }).catch(() => {
      if (summaryPromptPromise === nextPromise && summaryPromptSignature === signature) {
        summaryPromptPromise = null;
        summaryPromptSignature = '';
      }
      return DEFAULT_SUMMARY_PROMPTS;
    });
    summaryPromptSignature = signature;
    summaryPromptPromise = nextPromise;
  }
  return summaryPromptPromise;
}

function protectSummaryPromptQuotes(body, summaryPreamble, compactionPrompt) {
  const saved = [];
  if (!summaryPreamble || !compactionPrompt || !Array.isArray(body?.input)) {
    return {count: 0, restore: () => true};
  }
  function mask(text, location) {
    if (typeof text !== 'string' || !text.startsWith(summaryPreamble) || !text.includes(compactionPrompt)) return text;
    let routed = text;
    while (routed.includes(compactionPrompt)) routed = routed.split(compactionPrompt).join('');
    if (routed !== text) saved.push({...location, original: text, routed});
    return routed;
  }
  for (let itemIndex = 0; itemIndex < body.input.length; itemIndex++) {
    const item = body.input[itemIndex];
    if (item?.role !== 'user') continue;
    if (typeof item.content === 'string') {
      item.content = mask(item.content, {item, itemIndex, kind: 'content'});
    } else if (Array.isArray(item.content)) {
      for (let partIndex = 0; partIndex < item.content.length; partIndex++) {
        const part = item.content[partIndex];
        if (typeof part?.text === 'string') {
          part.text = mask(part.text, {item, itemIndex, part, partIndex, kind: 'part'});
        }
      }
    }
  }
  return {
    count: saved.length,
    restore() {
      let complete = true;
      if (!Array.isArray(body?.input)) return false;
      for (const entry of saved) {
        const item = body.input.includes(entry.item) ? entry.item : body.input[entry.itemIndex];
        if (!item || item.role !== 'user') { complete = false; continue; }
        if (entry.kind === 'content') {
          // Restore the original summary verbatim even if an engine touched
          // it. Other engines are still allowed to compress the rest of the
          // request; silently abandoning all compression just because a
          // long summary was a candidate was a needless yield loss.
          if (typeof item.content !== 'string') { complete = false; continue; }
          item.content = entry.original;
          continue;
        }
        const parts = Array.isArray(item.content) ? item.content : [];
        const part = parts.includes(entry.part) ? entry.part : parts[entry.partIndex];
        if (!part || typeof part.text !== 'string') { complete = false; continue; }
        part.text = entry.original;
      }
      return complete;
    }
  };
}

function restoreBody(body, original) {
  const restored = JSON.parse(original);
  if (Array.isArray(body) && Array.isArray(restored)) {
    body.length = 0;
    for (const item of restored) body.push(item);
    return;
  }
  if (body && typeof body === 'object' && restored && typeof restored === 'object') {
    for (const key of Object.keys(body)) delete body[key];
    Object.assign(body, restored);
  }
}

function compressionSavingsDecision(beforeBytes, candidateAfterBytes, options = {}) {
  const minimumBytesValue = Number(options.minSavedBytes);
  const minimumRatioValue = Number(options.minSavedRatio);
  const minimumBytes = Number.isSafeInteger(minimumBytesValue) && minimumBytesValue >= 0
    ? minimumBytesValue : 128;
  const minimumRatio = Number.isFinite(minimumRatioValue) && minimumRatioValue >= 0 && minimumRatioValue <= 1
    ? minimumRatioValue : 0.001;
  const savedBytes = Math.max(0, beforeBytes - candidateAfterBytes);
  const savedRatio = beforeBytes > 0 ? savedBytes / beforeBytes : 0;
  const requiredBytes = Math.max(minimumBytes, Math.ceil(beforeBytes * minimumRatio));
  return {savedBytes, savedRatio, requiredBytes, useful: savedBytes > 0 && savedBytes >= requiredBytes};
}

function createCompressionYieldGuard() {
  const states = new Map();
  function stateFor(model) {
    const key = typeof model === 'string' && model.trim() ? model.trim() : '(unknown)';
    let state = states.get(key);
    if (!state) state = {lowYieldStreak: 0, skipRemaining: 0, probeInFlight: false};
    states.delete(key);
    states.set(key, state);
    while (states.size > 256) states.delete(states.keys().next().value);
    return state;
  }
  function limits(options = {}) {
    const pauseValue = Number(options.lowYieldPauseAfter);
    const probeValue = Number(options.lowYieldProbeEvery);
    return {
      pauseAfter: Number.isSafeInteger(pauseValue) && pauseValue >= 0 && pauseValue <= 1000 ? pauseValue : 3,
      probeEvery: Number.isSafeInteger(probeValue) && probeValue >= 1 && probeValue <= 10000 ? probeValue : 16
    };
  }
  return {
    shouldAttempt(model, options = {}) {
      const state = stateFor(model);
      const {pauseAfter} = limits(options);
      if (pauseAfter === 0) {
        state.lowYieldStreak = 0;
        state.skipRemaining = 0;
        state.probeInFlight = false;
        return {attempt: true, probe: false};
      }
      if (state.probeInFlight) return {attempt: false, reason: 'low-yield-probe-in-flight'};
      if (state.skipRemaining > 0) {
        state.skipRemaining--;
        return {attempt: false, reason: 'low-yield-backoff', skipsRemaining: state.skipRemaining};
      }
      const probe = pauseAfter > 0 && state.lowYieldStreak >= pauseAfter;
      if (probe) state.probeInFlight = true;
      return {attempt: true, probe};
    },
    recordOutcome(model, useful, options = {}, probe = false, evaluated = true) {
      const state = stateFor(model);
      const {pauseAfter, probeEvery} = limits(options);
      if (probe === true) state.probeInFlight = false;
      if (useful === true) {
        state.lowYieldStreak = 0;
        state.skipRemaining = 0;
        return;
      }
      // Preflight/gate/local failures (body_too_large, store-write failure,
      // local error, etc.) were never real low-yield compression attempts.
      // Counting them tripped the circuit and skipped later eligible requests.
      if (evaluated === false) return;
      if (pauseAfter === 0) {
        state.lowYieldStreak = 0;
        state.skipRemaining = 0;
        return;
      }
      state.lowYieldStreak++;
      if (state.lowYieldStreak >= pauseAfter) state.skipRemaining = Math.max(0, probeEvery - 1);
    }
  };
}

function compressionWasEvaluated(result) {
  return result?.changed === true
    || ['unchanged', 'no-size-reduction', 'below-minimum-savings'].includes(result?.reason);
}

function ccrStrategyConfig(options) {
  const strategies = options?.strategies;
  // Match upstream pipeline.js: an object is enabled unless explicitly
  // enabled:false; legacy flat options.ccr is accepted when the strategies map
  // does not mention ccr at all.
  const strategy = strategies && Object.prototype.hasOwnProperty.call(strategies, 'ccr')
    ? strategies.ccr : options?.ccr;
  if (strategy === true) return {enabled: true};
  if (strategy && typeof strategy === 'object' && !Array.isArray(strategy)) return strategy;
  return null;
}

// History engines may shorten even a live instruction. Keep the last user
// message intact across subsequent tool calls and protect string-form input.
function currentUserInput(body) {
  if (typeof body.input === 'string') return 'text:' + body.input;
  if (!Array.isArray(body.input)) return undefined;
  let start = body.input.findLastIndex(item => item?.role === 'user');
  if (start < 0) {
    // Responses continuations can contain only tool results.
    if (!body.input.some(item => item?.call_id || item?.type?.endsWith?.('_call_output'))) return undefined;
    start = 0;
  }
  while (start > 0 && body.input[start - 1]?.role === 'user') start--;
  // Retain the active instruction group and its tool chain as one unit.
  return JSON.stringify(body.input.slice(start).filter(item => item?.role !== 'assistant'
    || item.call_id || item.tool_calls || item.function_call));
}

async function applyCompression(body, {model = '', session = '', options = {}, originalBytes,
  summaryPreamble, compactionPrompt, snapshotSelection} = {}, compressionLoader = loadCompression, ccrRuntimeLoader = loadCcrRuntime) {
  if (!options || options.enabled !== true) return {changed: false, reason: 'disabled'};
  const original = JSON.stringify(body);
  const protectedUserInput = currentUserInput(body);
  const controlKeys = ['previous_response_id','conversation','background','store','max_output_tokens','model','stream'];
  const retainedControls = () => JSON.stringify(Object.fromEntries(controlKeys.filter(key => Object.hasOwn(body,key)).map(key => [key,body[key]])));
  const originalControls = retainedControls();
  const serializedOriginalBytes = Buffer.byteLength(original || '', 'utf8');
  const beforeBytes = Number.isSafeInteger(originalBytes) && originalBytes >= 0
    ? originalBytes : serializedOriginalBytes;
  // CCR observability: only modes/counts/reasons leave this function; original
  // block text never does. These fields let the proxy logs answer "did menu 24
  // actually take effect, or did the retrieve gate block it?".
  const ccrStrategy = ccrStrategyConfig(options);
  const ccrEnabled = Boolean(ccrStrategy && ccrStrategy.enabled !== false);
  let ccrReplacements = 0;
  let ccrRetrievalMode = ccrEnabled ? 'not-evaluated' : 'disabled';
  let ccrGateReason = null;
  let ccrSkipReason = null;
  let ccrStoreDurable = false;
  let ccrVia = null;
  const state = {};
  let ccrStoreWritten = false;
  const ccrFields = () => ({ccrReplacements, ccrRetrievalMode, ccrGateReason, ccrSkipReason,
    ccrStoreDurable, ccrStrategyEnabled: ccrEnabled, ccrVia});
  try {
    const core = compressionInternals(snapshotSelection);
    if (core.conversationView(body,'responses')?.segments?.some(segment=>segment.role==='system' && typeof segment.text==='string' && segment.text.includes(core.marker))) {
      return {changed:false,reason:'internal-compression-request',beforeBytes,afterBytes:beforeBytes,...ccrFields()};
    }
    const asyncBackend = core.hasLlmCompressorBackend() && core.pipeline.strategyEnabled(core.registry.engineModule('llm'),options);
    const promptDefaults = await loadSummaryPromptDefaults(snapshotSelection);
    const promptProtection = protectSummaryPromptQuotes(body,
      typeof summaryPreamble === 'string' ? summaryPreamble : promptDefaults.summaryPreamble,
      typeof compactionPrompt === 'string' && compactionPrompt ? compactionPrompt : promptDefaults.compactionPrompt);
    // CCR is opt-in because it stores original conversation blocks locally.
    // When enabled, use the dynamically synchronized upstream pipeline with its
    // persistent store. All other strategies keep using the upstream middleware,
    // which intentionally disables CCR when no retrieve store is attached.
    if (ccrEnabled) {
      const runtime = await (ccrRuntimeLoader===loadCcrRuntime ? ccrRuntimeLoader(snapshotSelection) : ccrRuntimeLoader());
      if (typeof runtime.runPipeline !== 'function'
          || typeof runtime.createPersistentCcrStore !== 'function') {
        throw new Error('CCR persistence runtime is unavailable');
      }
      const store = await persistentCcrStore(runtime);
      // Native Codex 0.180 `code_mode_only` declares deferred MCP tool
      // namespaces in a developer message but exposes no `tool_search` tool or
      // `additional_tools` item; the only call channel is the custom `exec`
      // code tool. Upstream's harness classifies that shape as `none`, so CCR
      // can never replace anything. Only when the authoritative upstream gate
      // says `none` do we confirm the concrete code-mode shape, bypass the
      // gate for this request, and inject the matching code-mode instruction.
      let codexCodeMode = null;
      let pipelineOptions = options;
      if (ccrStrategy.requireRetrieveTool !== false
          && typeof runtime.detectRetrieveCapability === 'function') {
        const capability = runtime.detectRetrieveCapability(body, 'codex');
        if (capability?.mode === 'none') {
          codexCodeMode = detectCodexCodeModeRetrieve(body);
          if (codexCodeMode) {
            pipelineOptions = {...options, strategies: {...(options.strategies || {}),
              ccr: {...ccrStrategy, requireRetrieveTool: false}}};
          }
        }
      }
      const run = asyncBackend && ccrRuntimeLoader===loadCcrRuntime ? core.pipeline.runPipelineAsync : runtime.runPipeline.bind(runtime);
      const record = await run(body, {protocol: 'responses', agent: 'codex', model, session, state,
        ccrStore: store.get(), persistCcrStore: store.persist,
        isNonDurableCcrEntry: runtime.isNonDurableCcrEntry}, pipelineOptions);
      ccrReplacements = Number(state.ccr?.replacedCount) || 0;
      const ccrRecord = Array.isArray(record?.strategies)
        ? record.strategies.find(entry => entry && entry.id === 'ccr') : null;
      if (codexCodeMode) {
        ccrRetrievalMode = 'deferred';
        ccrVia = 'codex-exec-deferred';
        ccrGateReason = null;
        const upstreamReason = ccrRecord && ccrRecord.status !== 'hit' ? ccrRecord.reason : null;
        ccrSkipReason = ccrReplacements > 0 ? null
          : (upstreamReason && upstreamReason !== 'nothing_to_remove'
            && upstreamReason !== 'no_retrieve_tool' ? upstreamReason : 'no_ccr_candidate');
        if (ccrReplacements > 0) injectCodexCodeModeCcrInstruction(body, codexCodeMode);
      } else {
        ccrRetrievalMode = ccrRecord?.retrieval || state.ccrRetrievalMode || 'not-evaluated';
        ccrSkipReason = ccrRecord && ccrRecord.status !== 'hit' ? (ccrRecord.reason || null) : null;
        if (ccrRetrievalMode === 'none') ccrGateReason = 'no_retrieve_tool';
      }
      if (ccrReplacements > 0) {
        ccrStoreWritten = await store.flushNow();
        if (!ccrStoreWritten || !await ccrRoundTrip(runtime,state.ccr)) {
          restoreBody(body, original);
          return {changed: false, reason: ccrStoreWritten ? 'ccr-store-readback-failed' : 'ccr-store-write-failed', beforeBytes, afterBytes: beforeBytes,
            ...ccrFields()};
        }
      }
    } else {
      const compress = await (compressionLoader===loadCompression ? compressionLoader(snapshotSelection) : compressionLoader());
      const safe = {...options, strategies: {...(options.strategies || {}), ccr: false}};
      // Middleware commonly mutates the request in place and returns undefined.
      // A missing return value is not a middleware failure.
      if (asyncBackend && compressionLoader===loadCompression) {
        await core.pipeline.runPipelineAsync(body, {protocol:'responses',agent:'codex',model,session,state}, safe);
      } else {
        await compress.onRequest(body, {protocol: 'responses', agent: 'codex', model, session,
          options: safe, state});
      }
    }
    if (!promptProtection.restore()) {
      restoreBody(body, original);
      return {changed: false, reason: 'protected-summary-prompt-changed', beforeBytes, afterBytes: beforeBytes,
        ...ccrFields()};
    }
    if (currentUserInput(body) !== protectedUserInput || retainedControls() !== originalControls) {
      restoreBody(body, original);
      return {changed: false, reason: 'protected-user-input-changed', beforeBytes, afterBytes: beforeBytes,
        ...ccrFields()};
    }
    const after = JSON.stringify(body);
    // The upstream fuzzy engine may emit references backed only by a transient
    // map. Never send an uncommitted marker, even when another engine ran too.
    const markers = text => text.match(/\[CCR retrieve hash=[a-f0-9]{24} chars=\d+\]/gi) || [];
    const existing = new Set(markers(original));
    if (markers(after).some(marker => !existing.has(marker)) && (!ccrStoreWritten || state?.sessionDedup?.fuzzyCount > 0)) {
      restoreBody(body, original);
      return {changed:false,reason:'ccr-store-write-failed',beforeBytes,afterBytes:beforeBytes,...ccrFields()};
    }
    const candidateAfterBytes = Buffer.byteLength(after || '', 'utf8');
    if (after === original) {
      restoreBody(body, original);
      return {changed: false, reason: 'unchanged', beforeBytes, afterBytes: beforeBytes,
        candidateAfterBytes, candidateSavedBytes: 0, ...ccrFields()};
    }
    // A mutation that does not reduce the serialized request is not a useful
    // compression hit. Restore the exact original object and fail open.
    if (candidateAfterBytes >= beforeBytes) {
      restoreBody(body, original);
      return {changed: false, reason: 'no-size-reduction', beforeBytes, afterBytes: beforeBytes,
        candidateAfterBytes, candidateSavedBytes: 0, ...ccrFields()};
    }
    const decision = compressionSavingsDecision(beforeBytes, candidateAfterBytes, options);
    if (!decision.useful) {
      restoreBody(body, original);
      return {changed: false, reason: 'below-minimum-savings', beforeBytes, afterBytes: beforeBytes,
        candidateAfterBytes, candidateSavedBytes: decision.savedBytes,
        minimumSavedBytes: decision.requiredBytes, candidateSavedRatio: decision.savedRatio, ...ccrFields()};
    }
    ccrStoreDurable = ccrReplacements > 0 && ccrStoreWritten;
    return {changed: true, reason: 'reduced', beforeBytes, afterBytes: candidateAfterBytes,
      candidateAfterBytes, candidateSavedBytes: decision.savedBytes, minimumSavedBytes: decision.requiredBytes,
      candidateSavedRatio: decision.savedRatio, ...ccrFields()};
  } catch (error) {
    try { restoreBody(body, original); } catch {}
    if (ccrEnabled) {
      ccrRetrievalMode = 'unknown';
      ccrSkipReason = 'upstream-error';
    }
    return {changed: false, reason: 'upstream-error', message: String(error?.message || error).slice(0, 200), beforeBytes,
      afterBytes: beforeBytes, ...ccrFields()};
  }
}

module.exports = {ccrStrategyConfig, ccrStorePath, ccrBinding, compressionCatalog, compressionInternals, loadCompression, loadSummaryPromptDefaults, upstreamCommitFromState, cacheBustedImportUrl,
  createVersionedUpstreamSnapshot, snapshotDigest, verifiedSnapshot, protectSummaryPromptQuotes,
  compressionSavingsDecision, createCompressionYieldGuard, compressionWasEvaluated, applyCompression};
