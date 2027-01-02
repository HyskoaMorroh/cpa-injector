'use strict';

// Link the candidate and its static imports without evaluating the repository.
// A missing export or a broken transitive dependency fails before the swap.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');
const {createHash} = require('node:crypto');
const {pathToFileURL, fileURLToPath} = require('node:url');

const contracts = {
  'magpie-pirten-turn-guard': {'privacy.middleware.mjs':['onProvider']},
  'magpie-compress-core': {
    'compress-core.middleware.js': ['onRequest'],
    'pipeline.js': ['runPipeline', 'runPipelineAsync', 'strategyEnabled'],
    'catalog.js': ['ORDER','PRESET_NAMES','ENGINES','detectPreset','engineById'],
    'engines/index.js': ['engineModule'],
    'engines/llm.js': ['hasLlmCompressorBackend'],
    'adapter.js': ['conversationView'],
    'ccr-store-file.js': ['createPersistentCcrStore', 'isNonDurableCcrEntry', 'loadCcrStoreFile'],
    'engines/ccr/index.js': ['hashContent', 'retrieveBlock'],
    'harness.js': ['detectRetrieveCapability']
  },
  'magpie-save-xingchi-100': {'src/policy.js': ['DEFAULTS', 'MARKER', 'historyReplies', 'compacting', 'windowIdentity', 'compactionSignalTokens']}
};
const allowedBuiltins = new Set(['node:fs/promises', 'node:path', 'node:os']);

async function checkModule(name, root) {
  const spec = contracts[name];
  if (!spec || !Object.hasOwn(contracts, name)) throw new Error('unsupported module contract');
  root = fs.realpathSync(root);
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  if (pkg.type !== 'module' || pkg.name !== name) throw new Error('package name or module format changed');
  const context = vm.createContext(Object.create(null), {codeGeneration: {strings: false, wasm: false}});
  const graph = new Map();
  const linker = (key, ref) => {
    if (allowedBuiltins.has(key)) {
      // Only expose export names to the linker. No host functions are passed into the VM.
      if (!graph.has(key)) graph.set(key, new vm.SyntheticModule([...new Set(['default', ...Object.keys(require(key))])],
        () => {}, {context, identifier: key}));
      return graph.get(key);
    }
    if (!/^\.\.?\//.test(key)) throw new Error('unapproved dependency or non-relative import');
    const file = fs.realpathSync(fileURLToPath(new URL(key, ref.identifier)));
    const local = path.relative(root, file);
    if (!local || local.startsWith('..' + path.sep) || path.isAbsolute(local) || !/\.m?js$/.test(local)) {
      throw new Error('dependency outside staged module');
    }
    if (!graph.has(file)) {
      const source = fs.readFileSync(file, 'utf8');
      graph.set(file, new vm.SourceTextModule(source, {context, identifier: pathToFileURL(file).href}));
    }
    return graph.get(file);
  };
  const imports = Object.entries(spec).map(([filename, names]) =>
    'import {' + names.join(',') + '} from ' + JSON.stringify('./' + filename) + ';');
  const validation = new vm.SourceTextModule(imports.join('\n'), {
    context, identifier: pathToFileURL(path.join(root, '__contract__.mjs')).href
  });
  await validation.link(linker);
  if (name === 'magpie-compress-core') {
    compressionGuardMarker(fs.readFileSync(path.join(root,'compress-core.middleware.js'),'utf8'));
  }
  // The sync adapter uses require(ESM) for this small, dependency-free policy.
  // A top-level await or a new dependency would break its synchronous contract.
  if (name === 'magpie-save-xingchi-100') {
    const policy = [...graph.values()][0];
    if (graph.size !== 1 || policy.hasTopLevelAwait?.()) throw new Error('policy must remain synchronous and self-contained');
    const probe = new vm.SourceTextModule(imports.join('\n') + '\n' + [
      'if (typeof MARKER!=="string" || !/^x-[a-z0-9_-]{3,100}$/.test(MARKER) || !DEFAULTS.compactionPrompt || !DEFAULTS.summaryPreamble ||',
      ' historyReplies({input: [{role:"assistant",content:"x"}]}) !== 1 ||',
      ' !compacting({}, {path:"/v1/responses/compact"}, {}) || compacting({}, {path:"/v1/responses"}, {}) ||',
      ' typeof windowIdentity({input:[]}, {}) !== "string" || !Number.isFinite(compactionSignalTokens({contextWindowTokens:100})))',
      ' throw new Error("policy behavior changed");'
    ].join('\n'), {context, identifier: validation.identifier});
    await probe.link(linker);
    await probe.evaluate({timeout: 1500});
  }
  if (name === 'magpie-pirten-turn-guard') {
    if (graph.size !== 1) throw new Error('unexpected Pirten dependency');
    require('./pirten-adapter.cjs').validatePirten(root);
  }
  return graph.size;
}

function validateCandidate(name, root) {
  if (!Object.hasOwn(contracts, name)) throw new Error('unsupported module contract');
  const check = spawnSync(process.execPath, ['--experimental-vm-modules', '--no-warnings', __filename, '--verify', name, root],
    {windowsHide: true, timeout: 15000, maxBuffer: 65536, encoding: 'utf8', env: {SystemRoot: process.env.SystemRoot || ''}});
  if (check.error || check.status !== 0) throw new Error('incompatible source contract for ' + name + ': ' +
    String(check.error?.code || check.stderr || 'validation failed').trim().slice(0, 260));
  return Number(check.stdout);
}

// Bind both HTTP and stream-aware overload responses to the same GitHub
// revision. Extract only bounded data, never executable source or expressions.
// Read data from one verified Go formatter. The quotient drops the remainder,
// so the displayed multiple is a lower bound, not an exact configured limit.
function parseBodyLimit(texts) {
  const invalid=()=>{throw new Error('incompatible Sub2API body limit formatter');};
  const clean=texts.map(s=>s.replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g,''));
  const files=clean.filter(s=>/\bfunc\s+BodyTooLargeMessage\s*\(/.test(s));
  if (files.length!==1 || files[0].match(/\bfunc\s+BodyTooLargeMessage\s*\(/g).length!==1) invalid();
  const hit=/^func\s+BodyTooLargeMessage\(limit\s+int64\)\s+string\s*\{\s*const\s+(\w+)\s*=\s*([1-9]\d{0,12}(?:\s*\*\s*[1-9]\d{0,12}){0,3})\s+if\s+limit\s*>=\s*\1\s*\{\s*return\s+fmt\.Sprintf\("(Request body (?:is )?too large[,;:.]? (?:limit|maximum)(?: is|:| of)? )%d([KMGT]i?B)",\s*limit\s*\/\s*\1\)\s*\}\s*return\s+fmt\.Sprintf\("\3%dB",\s*limit\)\s*\}/m.exec(files[0]);
  if (!hit) invalid();
  const factor=hit[2].split('*').reduce((n,s)=>n*Number(s),1);
  if (!Number.isSafeInteger(factor) || factor<=1 || factor>2**40) invalid();
  return {prefix:hit[3],unit:hit[4],factor};
}

function parseIngressCapacity(texts) {
  const select = name => {
    const files = texts.filter(t=>t.includes(name));
    if (files.length !== 1) throw new Error('ambiguous Sub2API ingress source: '+name);
    return files[0].replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g,'');
  };
  const invalid = () => { throw new Error('incompatible Sub2API ingress capacity contract'); };
  const single = (body, pattern) => {
    const rows = [...body.matchAll(pattern)];
    if (rows.length !== 1) invalid();
    return rows[0][1];
  };
  const budget = single(select('var ErrRequestBodyMemoryBudget'),
    /^\s*var\s+ErrRequestBodyMemoryBudget\s*=\s*errors\.New\("([^"\\\r\n]{12,180})"\)\s*$/gm);
  const bodies = ['handleForwardRequestBodyMemoryOverload','RejectRequestBodyMemoryOverload'].map(name=>{
    const source = select(name+'(');
    const body = single(source, new RegExp('^func [^\\n]*\\b'+name+'\\([^\\n]*\\) bool \\{([\\s\\S]*?)^\\}', 'gm'));
    if (!body.includes('ErrRequestBodyMemoryBudget')) invalid();
    const seconds = Number(single(body,/^\s*c\.Header\("Retry-After",\s*"([1-9]\d{0,5})"\)\s*$/gm));
    const message = single(body,/http\.StatusServiceUnavailable,\s*(?:"service_unavailable",\s*)?"([^"\\\r\n]{12,180})"\s*[,)]/g);
    if (seconds > 86400) invalid();
    return {seconds,message};
  });
  if (bodies[0].seconds !== bodies[1].seconds || bodies[0].message !== bodies[1].message) invalid();
  const messages = [budget,bodies[0].message];
  if (!messages.every(s=>/^request body [\w ,.;:-]+$/i.test(s) && /capacity|memory/i.test(s)
      && !/quota|billing|credit|subscription|auth|rate.limit/i.test(s))) invalid();
  return {messages, retryAfterSeconds:bodies[0].seconds};
}

// Parse as source without loading or executing a reference project. The parser
// removes comments. Templates must not be mistaken for policy declarations.
function referenceCode(source, label) {
  try {
    const {stripTypeScriptTypes}=require('node:module');
    const code=stripTypeScriptTypes(source,{mode:'transform'});
    return code;
  } catch { throw new Error('incompatible '+label+' source syntax'); }
}
// Probe syntactic position rather than tokenizing nested templates with a regexp.
// No reference code is imported. A deliberately invalid statement in quoted
// example text still parses, whereas the same insertion in live code must fail.
function livePolicyStatements(source, pattern, label) {
  const matches=[...source.matchAll(pattern)];
  if (matches.length > 1) throw new Error('ambiguous '+label);
  for (const {index} of matches) {
    let rejected = false;
    try { require('node:module').stripTypeScriptTypes(source.slice(0,index)+'const = ;'+source.slice(index),{mode:'transform'}); }
    catch { rejected = true; }
    if (!rejected) throw new Error('inert '+label);
  }
  return matches;
}
function compressionGuardMarker(entry) {
  const code=referenceCode(entry,'internal compression guard');
  const functions=livePolicyStatements(code,/^export function onRequest\(body, ctx\) \{([^]*?)^\}/gm,'internal compression guard');
  const body=functions[0]?.[1] || '';
  const checks=[...body.matchAll(/\bif\s*\(\s*conversationView\(body,\s*ctx\?\.protocol\)\?\.segments\?\.some\(\(s\)\s*=>\s*s\.role\s*===\s*["']system["']\s*&&\s*typeof s\.text\s*===\s*["']string["']\s*&&\s*s\.text\.includes\(["'](\[[a-z0-9_-]{1,96}\])["']\)\)\)\s*\{\s*return body;\s*\}/g)];
  if (checks.length!==1 || !/^\s*try\s*\{\s*$/.test(body.slice(0,checks[0].index))) throw new Error('unrecognized internal compression guard');
  return checks[0][1];
}
function singlePolicyLiteral(source, prefix, name, label) {
  const matches=livePolicyStatements(source,new RegExp('^'+prefix+name+'\\s*=\\s*([^;]+);[ \\t]*\\r?$','gm'),label+' '+name);
  if (matches.length!==1) throw new Error('missing or ambiguous '+label+' '+name);
  return matches[0][1].trim();
}
function assertRefillSemantics(source) {
  const clauses=[
    /const compactionLeftLittleRoom = postCompactPromptTokens === undefined \|\| postCompactPromptTokens >= autoCompactThreshold \* RAPID_REFILL_MIN_POST_COMPACT_SHARE;/g,
    /const consecutiveRapidRefills = tracking\?\.compacted === true && tracking\.turnCounter < RAPID_REFILL_TURN_WINDOW && compactionLeftLittleRoom \? \(tracking\.consecutiveRapidRefills \?\? 0\) \+ 1 : 0;/g,
    /trip: consecutiveRapidRefills >= MAX_CONSECUTIVE_RAPID_REFILLS,/g
  ];
  const functions=livePolicyStatements(source,/^export function getRapidRefillDecision\(tracking, postCompactPromptTokens, autoCompactThreshold\)\s*\{([^]*?)^\}/gm,'compaction decision');
  const fn=functions.length===1 ? functions[0][1].replace(/\s+/g,' ').trim() : '';
  // Require the two actual initializers and their returned decision in order.
  // Looking for isolated clauses would accept a reversed or bypassed guard.
  let remainder=fn;
  for (const [index,pattern] of clauses.entries()) {
    if (index===2) {
      if (!remainder.startsWith('return { ')) throw new Error('incompatible compaction decision semantics');
      remainder=remainder.slice('return { '.length);
    }
    const match=[...remainder.matchAll(pattern)];
    if (match.length!==1 || match[0].index!==0) throw new Error('incompatible compaction decision semantics');
    remainder=remainder.slice(match[0][0].length).trim();
  }
  if (remainder!=='consecutiveRapidRefills };' ||
      !livePolicyStatements(source,/^    return tracking\?\.compacted === true && tracking\.turnCounter < MIN_TURNS_BETWEEN_AUTO_COMPACT;$/gm,'compaction turn window').length ||
      !livePolicyStatements(source,/^    const circuitTripped = \(tracking\?\.consecutiveFailures \?\? 0\) >= MAX_CONSECUTIVE_AUTOCOMPACT_FAILURES;$/gm,'compaction failure limit').length)
    throw new Error('incompatible compaction decision semantics');
}

function parseReference(name, texts) {
  const reference = {};
  if (name === 'agentrouter') {
    const delays = {};
    // The unit fixtures and some source excerpts end at the opening brace.
    const program = texts[0].trimEnd();
    const code = referenceCode(program + (/\}\)\s*\{$/.test(program) ? '}' : ''),'retry policy');
    for (const type of ['RESOURCE', 'RATE', 'TRANSPORT', 'AVAILABILITY']) {
      const field=type+'_RETRY_DELAYS';
      const expression = new RegExp('^const ' + field + '\\s*=\\s*(\\[[0-9, \\t]+\\])\\s*;[ \\t]*\\r?$','gm');
      const declarations=[...texts[0].matchAll(expression)];
      const active=singlePolicyLiteral(code,'const ',field,'retry delays');
      const values = declarations.length===1 ? JSON.parse(declarations[0][1]) : null;
      if (!/^\[\s*\d+(?:\s*,\s*\d+)*\s*\]$/.test(active) || JSON.stringify(values)!==JSON.stringify(JSON.parse(active)))
        throw new Error('retry delays missing or invalid for '+type);
      if (!Array.isArray(values) || !values.length || values.length > 64 || values.some((v, idx) =>
        !Number.isSafeInteger(v) || v < 1 || v > 300000 || (idx > 0 && v < values[idx - 1]))) {
        throw new Error('retry delays missing or invalid for ' + type);
      }
      delays[type] = values;
    }
    for (const pattern of [/^const MAX_RETRIES = /gm,/^const RETRY_LIMITS = /gm,/^function makeProxy\(\{/gm]) {
      if (!livePolicyStatements(code,pattern,'retry policy').length) throw new Error('missing retry policy');
    }
    reference.retryDelays = delays;
    const {extractRetryPolicy}=require('./retry-contract.cjs');
    reference.retryPolicy = extractRetryPolicy(texts[0]);
    if (JSON.stringify(reference.retryPolicy)!==JSON.stringify(extractRetryPolicy(code))) throw new Error('incompatible retry policy declarations');
  } else if (name === 'cc-haha') {
    const active=texts.map(source=>referenceCode(source,'compaction'));
    const number = id => {
      const literal=singlePolicyLiteral(active[0],'export const ',id,'compaction');
      return /^\d+(?:\.\d+)?$/.test(literal) ? Number(literal) : NaN;
    };
    const window = number('RAPID_REFILL_TURN_WINDOW');
    const consecutive = number('MAX_CONSECUTIVE_RAPID_REFILLS');
    const share = number('RAPID_REFILL_MIN_POST_COMPACT_SHARE');
    if (![window, consecutive].every(n => Number.isSafeInteger(n) && n > 0 && n <= 1000) || !(share > 0 && share <= 1)) {
      throw new Error('incompatible compaction tracking contract');
    }
    const privateConstant = key => {
      const literal=singlePolicyLiteral(active[0],'const ',key,'compaction');
      return /^\d+$/.test(literal) ? Number(literal) : NaN;
    };
    const minTurns = privateConstant('MIN_TURNS_BETWEEN_AUTO_COMPACT');
    const failureLimit = privateConstant('MAX_CONSECUTIVE_AUTOCOMPACT_FAILURES');
    if (![minTurns,failureLimit].every(n=>Number.isSafeInteger(n) && n>0 && n<=1000)) throw new Error('incompatible compaction backoff');
    assertRefillSemantics(active[0]);
    reference.rapidRefill = {window, consecutive, share, minTurns, failureLimit};
    const budgets = active.flatMap(source => livePolicyStatements(source,/^export function getStreamTransientRetryBudgetMs\(\)\s*\{([^{}]+?)^\}/gm,'stream wait budget'));
    const fn = budgets.length === 1 ? budgets[0][1] : '';
    const wait = /^\s*const raw = parseInt\(process\.env\.CLAUDE_STREAM_TRANSIENT_RETRY_BUDGET_MS \|\| (?:''|""), 10\);\s+return\s+Number\.isFinite\(raw\)\s*&&\s*raw\s*>=\s*0\s*\?\s*raw\s*:\s*(\d+(?:_\d+)*)\s*;?\s*$/.exec(fn);
    const waitMs = Number(wait?.[1].replaceAll('_',''));
    if (!Number.isSafeInteger(waitMs) || waitMs < 0 || waitMs > 0x7fffffff ||
        !active.some(s=>[
          /^ +const budgetMs = getStreamTransientRetryBudgetMs\(\);$/gm,
          /^ +let waitedMs = 0;$/gm,
          /^ +const overBudget = budgetMs > 0 && waitedMs >= budgetMs;$/gm,
          /^ +if \(committedOutput \|\| retries >= maxRetries \|\| overBudget \|\| budgetSpent\) \{$/gm,
          /^ +waitedMs \+= delayMs;$/gm
        ].every(pattern=>livePolicyStatements(s,pattern,'stream wait budget').length===1)))
      throw new Error('incompatible stream wait budget');
    reference.streamWaitBudgetMs = waitMs;
  } else if (name === 'headroom') {
    const helpers = texts.find(s=>s.includes('class RequestWriteTrace:')) || '';
    const overloads = [...helpers.matchAll(/^RETRYABLE_OVERLOAD_STATUSES[^=\n]*=\s*frozenset\(\{([0-9, ]+)\}\)\s*$/gm)];
    const statuses = overloads.length === 1 ? overloads[0][1].split(',').map(Number) : [];
    const veto = /if response\.headers\.get\("([a-z0-9-]+)", ""\)\.strip\(\)\.lower\(\) == "false":\s*return True/.exec(helpers);
    if (!statuses.length || !statuses.every(v=>v===429 || (v>=500 && v<600)) || new Set(statuses).size!==statuses.length ||
        !veto || !helpers.includes('return exc.phase != PHASE_SEND') || !helpers.includes('isinstance(exc, ssl.SSLError) and not self.write_failed'))
      throw new Error('incompatible Headroom replay rules');
    reference.replay = {overloads:statuses,veto:veto[1],checkSent:true};
  } else if (name === 'cli-proxy-api') {
    const fixture = texts.find(s=>s.includes('http_stream_pre_output')) || '';
    const types = [...new Set([...fixture.matchAll(/"error"\s*:\s*\{\s*"type"\s*:\s*"([a-z0-9_]{1,80})"/g)].map(m=>m[1]))];
    const fields = [...new Set([...fixture.matchAll(/"error\.(resets_[a-z_]+)"/g)].map(m=>m[1]))];
    if (!types.length || !fields.length || !fixture.includes('http_non_stream') || !fixture.includes('Retry-After'))
      throw new Error('incompatible HTTP/SSE pool cooldown contract');
    reference.poolCooldown = {types,fields};
  } else if (name === 'sub2api') {
    // Only parse literals from the source resolved for this build. The installed
    // gateway can override them. Never infer a channel for an individual request.
    const clean = s => String(s || '').replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g,'');
    const invalid = () => { throw new Error('incompatible Sub2API response header contract'); };
    if (texts.some(s=>/\bfunc\s+BodyTooLargeMessage\s*\(/.test(s))) reference.bodyLimit=parseBodyLimit(texts);
    if (texts.some(s=>s.includes('var ErrRequestBodyMemoryBudget'))) {
      reference.ingressCapacity = parseIngressCapacity(texts);
    }
    const ops = texts.filter(text=>text.includes('GetErrorLogs')).map(clean).flatMap(text=>
      [...text.matchAll(/^\s*func\s+\(\s*[A-Za-z_]\w*\s+\*\s*OpsHandler\s*\)\s+GetErrorLogs\s*\(/gm)]
        .map(match=>text.slice(match.index + match[0].length).split(/\n\s*func\s/)[0]));
    if (ops.length) {
      const list = ops[0];
      const bounds = [...list.matchAll(/if\s+pageSize\s*>\s*(\d+)\s*\{\s*pageSize\s*=\s*(\d+)\s*\}/g)];
      if (ops.length!==1 || bounds.length!==1 || bounds[0][1]!==bounds[0][2] || Number(bounds[0][1])<1 || Number(bounds[0][1])>10000) {
        throw new Error('incompatible Sub2API ops page size');
      }
      reference.opsPageSize = Number(bounds[0][1]);
    }
    const loggers = texts.filter(text=>text.includes('isOpsClientAuthError') || text.includes('isOpsLocalBusinessLimitError'))
      .map(clean).filter(text=>/^\s*func\s+isOps(?:ClientAuth|LocalBusinessLimit)Error\s*\(/m.test(text));
    if (loggers.length) {
      const reject = () => {throw new Error('incompatible Sub2API ops rejection contract');};
      if (loggers.length!==1) reject();
      const source = loggers[0];
      const constants = new Map();
      for (const match of source.matchAll(/^\s*(opsCode\w+)\s*=\s*"([a-z0-9_]{1,80})"\s*$/gim)) {
        if (constants.has(match[1])) reject();
        constants.set(match[1],match[2].toLowerCase());
      }
      const codesFor = name => {
        const parts=source.split(new RegExp('(?:^|\\n)\\s*func\\s+'+name+'\\s*\\('));
        if (parts.length!==2) reject();
        const method=parts[1].split(/\n\s*func\s/)[0];
        const match=/switch\s+strings\.TrimSpace\(code\)\s*\{\s*case\s+([\w,\s]+):\s*return\s+true\s*\}/.exec(method);
        if (!match) reject();
        const codes=match[1].split(',').map(id=>constants.get(id.trim()));
        if (!codes.length || codes.length>256 || codes.some(v=>!v)) reject();
        return codes;
      };
      const auth=codesFor('isOpsClientAuthError'), business=codesFor('isOpsLocalBusinessLimitError');
      if (new Set([...auth,...business]).size!==auth.length+business.length) reject();
      reference.opsRejections = {auth,business};
    }
    const readErrors = texts.find(text=>text.includes('OpenAIUpstreamStreamReadErrorCode'));
    if (readErrors) {
      const constants = clean(readErrors);
      const codes = {};
      for (const key of ['StreamReadError','StreamTruncated','HTTP2StreamError']) {
        const expr = new RegExp('^\\s*OpenAIUpstream'+key+'Code\\s*=\\s*"(upstream_[a-z0-9_]{1,64})"\\s*$','gm');
        const matches = [...constants.matchAll(expr)];
        if (matches.length!==1 || !/^upstream_(?:http2_)?stream_/.test(matches[0][1]))
          throw new Error('incompatible Sub2API stream code contract');
        codes[key] = matches[0][1];
      }
      if (new Set(Object.values(codes)).size !== 3) throw new Error('ambiguous Sub2API stream code contract');
      reference.streamCodes = codes;
    }
    const src = clean(texts.find(text=>text.includes('var defaultAllowed')));
    const cfg = clean(texts.find(text=>text.includes('security.response_headers.enabled'))).replace(/\s+/g, '');
    const body = /^\s*var\s+defaultAllowed\s*=\s*map\[string\]struct\s*\{\s*\}\s*\{([\s\S]*?)^\s*\}/m.exec(src)?.[1];
    const entry = /"([\w-]+)"\s*:\s*\{\s*\}\s*,/g;
    if (!body || body.replace(entry, '').trim()) invalid();
    const defaults = [...body.matchAll(entry)].map(x=>x[1]);
    if (!defaults.length) invalid();
    const read = key => {
      const prefix = 'viper.SetDefault("security.response_headers.' + key + '",';
      const parts = cfg.split(prefix);
      if (parts.length !== 2 || !parts[1].includes(')')) invalid();
      return parts[1].split(')')[0];
    };
    const has = (key, header) => {
      const list = read(key);
      if (!/^\[\]string\{(?:"[\w-]+"(?:,|(?=\})))*\}$/.test(list)) invalid();
      return list.toLowerCase().includes('"'+header+'"');
    };
    const enabled = read('enabled');
    if (!['true','false'].includes(enabled)) invalid();
    const permitted = header => {
      const extra = has('additional_allowed',header), removed = has('force_remove',header);
      return (defaults.includes(header) || (enabled==='true' && extra)) && !(enabled==='true' && removed);
    };
    reference.routeHeaders = {enabledByDefault:enabled==='true',
      defaultAllowed:permitted('x-cpa-route-id'), imageRetryDefaultAllowed:permitted('x-cpa-image-retried')};
  }
  return reference;
}

async function readGithubFile(url) {
  for (let attempt = 0; ; attempt++) {
    try {
      const response = await fetch(url, {redirect: 'error', signal: AbortSignal.timeout(30000)});
      if (response.ok) {
        const text = await response.text();
        if (!text || Buffer.byteLength(text) > 4 * 1024 * 1024) throw new Error('invalid source file size');
        return text;
      }
      const error = new Error('GitHub source HTTP ' + response.status);
      // Every 5xx gateway/upstream response is transient. 408/429 are also
      // retried; other 4xx (auth, missing file, rate policy) are terminal.
      error.terminal = !(response.status === 408 || response.status === 429
        || (response.status >= 500 && response.status <= 599));
      throw error;
    } catch (error) {
      if (attempt >= 2 || error.terminal) throw error;
      await new Promise(resolve => setTimeout(resolve, 1000 * (attempt + 1)));
    }
  }
}

async function checkReference(source, repoUrl, git, fetchText = readGithubFile) {
  // Bind every file for a repository to one resolution of HEAD. A branch update
  // during the download must never mix implementations from different commits.
  const ref = git(['ls-remote', '--exit-code', repoUrl, 'HEAD']);
  const commit = /^([a-f0-9]{40})\s+HEAD$/im.exec(ref)?.[1];
  if (!commit) throw new Error('unresolved GitHub HEAD');
  const repo = new URL(repoUrl).pathname.replace(/\.git$/, '');
  if (!Array.isArray(source.files) || !source.files.length) throw new Error('missing reference files');
  const texts = await Promise.all(source.files.map(async file => {
    if (!/^[\w./-]+$/.test(file.path) || file.path.split('/').some(segment => !segment || segment === '.' || segment === '..')) {
      throw new Error('invalid reference path');
    }
    const body = await fetchText('https://raw.githubusercontent.com' + repo + '/' + commit + '/' + file.path);
    if (!file.contains?.length || !file.contains.every(key => body.includes(key))) throw new Error('incompatible reference ' + file.path);
    return body;
  }));
  const files = source.files.map(({path}, index) => ({path, sha256: createHash('sha256').update(texts[index]).digest('hex')}));
  const parsed = parseReference(source.name, texts);
  if (source.name==='sub2api') {
    if (files.some(row=>row.path.endsWith('/body_read_error.go')) && !parsed.bodyLimit) throw new Error('incompatible Sub2API body limit contract');
    if (files.some(row=>row.path.endsWith('/ops_handler.go')) && !parsed.opsPageSize) throw new Error('incompatible Sub2API ops page size');
    if (files.some(row=>row.path.endsWith('/ops_error_logger.go')) && !parsed.opsRejections) throw new Error('incompatible Sub2API ops rejection contract');
  }
  return {name: source.name, ok: true, commit, files, ...parsed};
}

if (require.main === module && process.argv[2] === '--verify') {
  checkModule(process.argv[3], process.argv[4]).then(size => console.log(size), error => {
    console.error(String(error.message || 'invalid module').replace(/[\r\n]/g, ' ').slice(0, 260)); process.exitCode = 1;
  });
}
module.exports = {compressionGuardMarker, validateCandidate, parseBodyLimit, parseIngressCapacity, parseReference, checkReference, readGithubFile};
