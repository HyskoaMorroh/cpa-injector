'use strict';

// Dynamic GitHub source synchronization. The desktop copies are never read:
// upstream sources are cloned under .runtime/upstreams and refreshed from
// their GitHub repositories. Updates are staged separately so a failed fetch
// or install leaves the last good clone available to the running filter.
const fs = require('node:fs');
const path = require('node:path');
const {randomBytes} = require('node:crypto');
const {spawnSync} = require('node:child_process');
const {validateCandidate, checkReference} = require('./source-contract.cjs');

const ROOT = __dirname;
const CONFIG = path.join(ROOT, 'upstream-sources.json');
const runtime = path.join(ROOT, '.runtime');
const SOURCE_NAME = /^[a-z0-9][a-z0-9_-]{0,79}$/i;
const GITHUB_PART = /^[a-z0-9][a-z0-9_.-]{0,99}$/i;

function readConfig() {
  return JSON.parse(fs.readFileSync(CONFIG, 'utf8'));
}
const GIT_READ_ATTEMPTS = 4;
const GIT_READ_TERMINAL = /certificate|issuer|untrusted|authenticat|permission denied|repository not found|not a git repository|incompatible|validation|source contract|unresolved github head|missing reference files|invalid reference|\b40[134]\b|(?:http(?:\/\S+)?|returned error:)\s*4\d\d\b/i;
// Transport failures seen on clean Linux containers and flaky CI networks.
// GnuTLS/OpenSSL drops, stalls, HTTP/2 resets and any 5xx gateway response are
// transient; certificate, auth, permission, 4xx and validation errors are
// excluded above and must surface immediately.
const GIT_READ_TRANSIENT = /failed to receive handshake|gnutls_handshake\(\)\s+failed|gnutls\s+(?:handshake|recv|send)\s+error|the tls connection was non-properly terminated|tls connection[^\n]{0,40}(?:non-properly terminated|terminated|unexpected|closed)|ssl_error_syscall|ssl_connect|unexpected eof while reading|handshake failure|connection (?:was )?(?:closed|reset|timed out|aborted)|remote end closed connection|remote end hung up unexpectedly|empty reply from server|early eof|econnreset|econnrefused|etimedout|enetunreach|ehostunreach|eai_again|could not resolve host|failed to connect|socket hang up|operation timed out|rpc failed|curl (?:18|28|52|56|92)\b|http\/2 stream[^\n]{0,80}not closed cleanly|unexpected disconnect while reading sideband packet|transfer closed with outstanding read data remaining|http(?:\/\S+)?\s+5\d\d\b|returned error:\s*5\d\d\b|service unavailable|bad gateway|gateway timeout|internal server error/i;
function isTransientGitReadError(error) {
  const cause = String(error?.code || '') + ' ' + String(error?.message || '');
  return !GIT_READ_TERMINAL.test(cause) && GIT_READ_TRANSIENT.test(cause);
}
function retryGitRead(read, wait = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)) {
  // The synchronous Git runner is confined to the build process. Certificate,
  // permission, 4xx and compatibility/validation errors must not be masked by
  // retries; only classified transient transport failures are retried.
  for (let attempt = 0; ; attempt++) {
    try { return read(); } catch (error) {
      if (attempt + 1 >= GIT_READ_ATTEMPTS || !isTransientGitReadError(error)) throw error;
      wait(1000 * (attempt + 1));
    }
  }
}
function git(args, timeout = 60000) {
  // The checkout plus the transaction suffix and Git pack name can exceed
  // MAX_PATH on Windows. Apply only to this process, never to user config.
  const gitArgs = process.platform === 'win32' ? ['-c', 'core.longpaths=true', ...args] : args;
  const result = spawnSync('git', gitArgs, {encoding: 'utf8', timeout, windowsHide: true,
    env: {...process.env, GIT_TERMINAL_PROMPT: '0'}});
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error((result.stderr || result.stdout || 'git failed').trim().slice(0, 800));
  return String(result.stdout || '').trim();
}
function isWithin(parent, child) {
  const relative = path.relative(parent, child);
  return relative !== '' && relative !== '..'
    && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative);
}
function normalizeGithubUrl(value) {
  if (typeof value !== 'string' || !value.trim()) throw new Error('source URL is missing');
  let parsed;
  try { parsed = new URL(value); } catch { throw new Error('source URL is invalid'); }
  if (parsed.protocol !== 'https:' || parsed.hostname.toLowerCase() !== 'github.com'
      || parsed.username || parsed.password || parsed.port || parsed.search || parsed.hash) {
    throw new Error('source URL must be an HTTPS GitHub repository without credentials or query parameters');
  }
  const parts = parsed.pathname.split('/').filter(Boolean);
  if (parts.length !== 2 || !GITHUB_PART.test(parts[0])) throw new Error('source URL is not a GitHub repository path');
  const repository = parts[1].replace(/\.git$/i, '');
  if (!GITHUB_PART.test(repository)) throw new Error('source URL is not a GitHub repository path');
  return 'https://github.com/' + parts[0] + '/' + repository + '.git';
}
function validateSourceName(value) {
  if (typeof value !== 'string' || !SOURCE_NAME.test(value) || value === '.' || value === '..') {
    throw new Error('source name contains unsupported path characters');
  }
  return value;
}
function safeCacheRoot(cacheRoot) {
  const runtimeRoot = path.resolve(ROOT, '.runtime');
  const resolved = path.resolve(cacheRoot);
  if (!isWithin(runtimeRoot, resolved)) throw new Error('cache directory must stay under the filter .runtime directory');
  fs.mkdirSync(runtimeRoot, {recursive: true});
  fs.mkdirSync(resolved, {recursive: true});
  const realRuntimeRoot = fs.realpathSync(runtimeRoot);
  const realCacheRoot = fs.realpathSync(resolved);
  if (!isWithin(realRuntimeRoot, realCacheRoot)) throw new Error('cache directory resolves outside the filter .runtime directory');
  return realCacheRoot;
}
function ensureTransactionRoot(cacheRoot) {
  const transactionRoot = path.join(cacheRoot, '.transactions');
  fs.mkdirSync(transactionRoot, {recursive: true});
  const stat = fs.lstatSync(transactionRoot);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('upstream transaction directory is not a regular directory');
  return transactionRoot;
}
function cacheTargetIsValid(target, expectedUrl, gitRunner) {
  try {
    const targetStat = fs.lstatSync(target);
    const gitStat = fs.lstatSync(path.join(target, '.git'));
    if (!targetStat.isDirectory() || targetStat.isSymbolicLink()
        || !gitStat.isDirectory() || gitStat.isSymbolicLink()) return false;
    const remote = normalizeGithubUrl(gitRunner(['-C', target, 'remote', 'get-url', 'origin']));
    return remote === expectedUrl;
  } catch { return false; }
}
function cacheCommit(target, expectedUrl, gitRunner) {
  if (!cacheTargetIsValid(target, expectedUrl, gitRunner)) return '';
  try {
    const commit = String(gitRunner(['-C', target, 'rev-parse', 'HEAD'])).trim();
    return /^[a-f0-9]{40,64}$/i.test(commit) ? commit : '';
  } catch { return ''; }
}
function recoverInterruptedSwap(target, transactionRoot, sourceName, expectedUrl, gitRunner) {
  if (fs.existsSync(target)) return false;
  let entries = [];
  try { entries = fs.readdirSync(transactionRoot); } catch { return false; }
  const prefix = sourceName + '.';
  const previous = entries.filter(name => name.startsWith(prefix) && name.endsWith('.previous'))
    .map(name => path.join(transactionRoot, name))
    .filter(candidate => cacheTargetIsValid(candidate, expectedUrl, gitRunner))
    .sort((left, right) => fs.statSync(right).mtimeMs - fs.statSync(left).mtimeMs);
  if (!previous.length) return false;
  fs.renameSync(previous[0], target);
  return true;
}
function safeError(error) {
  return String(error?.message || error || 'upstream synchronization failed')
    .replace(/https?:\/\/[^\s"']+/gi, '[REDACTED_URL]')
    .replace(/\bBearer\s+\S+/gi, 'Bearer [REDACTED_SECRET]')
    .slice(0, 800);
}
function syncSource(source, cacheRoot, gitRunner = git, validate = validateCandidate, pending = null) {
  const started = Date.now();
  let name = 'invalid-source';
  let url = '';
  let target = '';
  let staging = '';
  let previous = '';
  let transactionRoot = '';
  try {
    name = validateSourceName(source?.name);
    url = normalizeGithubUrl(source?.url);
    const safeRoot = safeCacheRoot(cacheRoot);
    target = path.resolve(safeRoot, name);
    if (!isWithin(safeRoot, target)) throw new Error('source target escapes the cache directory');
    transactionRoot = ensureTransactionRoot(safeRoot);
    if (!fs.existsSync(target)) recoverInterruptedSwap(target, transactionRoot, name, url, gitRunner);
    if (fs.existsSync(target) && !cacheTargetIsValid(target, url, gitRunner)) {
      throw new Error('existing cache is not a regular clone of the configured GitHub repository');
    }

    const suffix = process.pid + '-' + randomBytes(6).toString('hex');
    staging = path.join(transactionRoot, name + '.' + suffix + '.staging');
    retryGitRead(() => {
      // Never retry a clone into the partially checked out directory.
      if (fs.existsSync(staging)) throw new Error('staged clone path is already occupied');
      try { gitRunner(['clone', '--depth', '1', '--quiet', url, staging], 90000); }
      catch (error) {
        if (fs.existsSync(staging)) fs.rmSync(staging, {recursive:true, force:true});
        throw error;
      }
    });
    const commit = cacheCommit(staging, url, gitRunner);
    if (!commit) throw new Error('staged clone failed repository or commit validation');
    const checkedModules = validate(name, staging);
    if (!Number.isSafeInteger(checkedModules) || checkedModules < 1) throw new Error('source contract was not validated');

    if (pending) {
      pending.push({name, url, commit, target, staging, previous: path.join(transactionRoot, name + '.' + suffix + '.previous')});
      return {name, url, commit, checkedModules, ok: true, ms: Date.now() - started};
    }
    if (fs.existsSync(target)) {
      previous = path.join(transactionRoot, name + '.' + suffix + '.previous');
      fs.renameSync(target, previous);
    }
    try {
      fs.renameSync(staging, target);
      staging = '';
    } catch (error) {
      if (previous && fs.existsSync(previous) && !fs.existsSync(target)) fs.renameSync(previous, target);
      previous = '';
      throw error;
    }

    if (previous && fs.existsSync(previous)) {
      try { fs.rmSync(previous, {recursive: true, force: true}); }
      catch { /* Keep the prior generated cache if Windows has a temporary file lock. */ }
    }
    return {name, url, commit, checkedModules, ok: true, ms: Date.now() - started};
  } catch (error) {
    if (previous && fs.existsSync(previous) && target && !fs.existsSync(target)) {
      try { fs.renameSync(previous, target); previous = ''; } catch {}
    }
    if (staging && transactionRoot && isWithin(transactionRoot, staging) && fs.existsSync(staging)) {
      try { fs.rmSync(staging, {recursive: true, force: true}); } catch {}
    }
    const retainedCommit = target && url ? cacheCommit(target, url, gitRunner) : '';
    const result = {name, url: url || '[invalid GitHub source]', ok: false,
      error: safeError(error), cached: Boolean(retainedCommit), ms: Date.now() - started};
    if (retainedCommit) result.cachedCommit = retainedCommit;
    return result;
  }
}
// Publish only a complete build. Readers use the manifest as the commit point,
// including while the compatibility paths used by older launchers are swapped.
// Exercise the exact staged sources, manifests and project code together. Both
// menu 22 and npm run build use this gate. No live service files enter the test.
function verifyBuildCandidate(state, pending) {
  const {createVersionedUpstreamSnapshot, snapshotDigest} = require('./compression.cjs');
  const scratch = fs.mkdtempSync(path.join(runtime, '.verify-'));
  const isolated = path.join(scratch,'.runtime');
  const cacheDirectory = path.join(isolated,'upstreams');
  try {
    const files = fs.readdirSync(ROOT).filter(file=>/^[a-z0-9_.-]+\.(?:cjs|json|py)$/i.test(file));
    for (const file of files) {
      const original = path.join(ROOT,file);
      if (!fs.lstatSync(original).isFile()) throw new Error('unexpected local build input');
      fs.copyFileSync(original,path.join(scratch,file));
    }
    const turns = path.join(ROOT,'turn-window');
    const turnsDigest = snapshotDigest(turns);
    fs.cpSync(turns,path.join(scratch,'turn-window'),{recursive:true});
    for (const item of pending) {
      const target = path.join(cacheDirectory,item.name);
      fs.cpSync(item.staging,target,{recursive:true, filter:file=>path.basename(file)!=='.git'});
      const moduleRoot = createVersionedUpstreamSnapshot(target,isolated,item.name,item.commit);
      const row = state.results.find(r=>r.name===item.name);
      if (snapshotDigest(moduleRoot)!==row.snapshotSha256) throw new Error('staged content changed before validation');
    }
    fs.writeFileSync(path.join(isolated,'upstream-sync.json'),JSON.stringify({...state,cacheDirectory}),{flag:'wx'});
    const env = {HOME:scratch,USERPROFILE:scratch,CODEX_HOME:path.join(isolated,'codex'),PYTHONUTF8:'1'};
    for (const key of ['PATH','SystemRoot','SystemDrive','TEMP','TMP','TMPDIR','PATHEXT','COMSPEC','CPA_IMAGE_PYTHON']) {
      if (process.env[key]) env[key]=process.env[key];
    }
    // Use the installed Node binary, even for toolbox users without npm on PATH.
    const scripts = JSON.parse(fs.readFileSync(path.join(scratch,'package.json'),'utf8')).scripts;
    const checks = scripts.check.split(/\s*&&\s*/).map(cmd=>cmd.split(/\s+/));
    const suite = scripts.test.split(/\s+/);
    const allowed = (args, flag) => args[0]==='node' && args[1]===flag && args.length>2 && args.slice(2).every(file=>
      /^(?:[a-z0-9_-]+\/)*[a-z0-9_.-]+\.(?:cjs|mjs|js)$/i.test(file) && fs.statSync(path.join(scratch,file)).isFile());
    if (!checks.length || checks.some(args=>!allowed(args,'--check') || args.length!==3) || !allowed(suite,'--test') ||
        files.some(file=>file.endsWith('.test.cjs') && !suite.includes(file))) throw new Error('incomplete or unsupported validation scripts');
    for (const args of [...checks,suite]) {
      const child = spawnSync(process.execPath,args.slice(1),{cwd:scratch,env,windowsHide:true,
        timeout:args===suite?300000:20000,encoding:'utf8',maxBuffer:8*1024*1024});
      if (child.status!==0 || child.error) {
        const failure = String(child.stdout||'').split(/\r?\n/).filter(line=>/^(?:✖|not ok )/.test(line)).slice(0,5);
        throw new Error('candidate '+args[1]+' failed: '+(failure.join(' ') || child.error?.code || args[2]));
      }
      if (args===suite && !process.argv.includes('--quiet')) {
        const counts = child.stdout.split(/\r?\n/).filter(line=>/^[ℹ#] (?:tests|pass|fail|cancelled|skipped|todo|duration_ms) /.test(line));
        console.log('upstream-sync: isolated syntax and regression checks passed\n'+counts.join('\n'));
      }
    }
    if (files.some(file=>!fs.readFileSync(path.join(ROOT,file)).equals(fs.readFileSync(path.join(scratch,file)))) ||
        turnsDigest!==snapshotDigest(turns) || turnsDigest!==snapshotDigest(path.join(scratch,'turn-window'))) {
      throw new Error('project files changed during validation, rebuild required');
    }
  } finally {
    // Windows can briefly retain handles to a finished child process directory.
    // Cleanup is limited to this invocation's scratch space. A sharing violation
    // must not mask a failed test or invalidate an already verified result.
    try {
      if (path.dirname(fs.realpathSync(scratch))===fs.realpathSync(runtime) && path.basename(scratch).startsWith('.verify-')) {
        fs.rmSync(scratch,{recursive:true,force:true,maxRetries:5,retryDelay:300});
      }
    } catch (error) {
      process.stderr.write('upstream-sync: validation scratch retained ('+ (error.code||'busy') +'): '+path.basename(scratch)+'\n');
    }
  }
}

function syncBatch(sources, cacheRoot, runtimePath, references, gitRunner = git, validate = validateCandidate,
    verifyBuild = verifyBuildCandidate) {
  const {createVersionedUpstreamSnapshot,snapshotDigest} = require('./compression.cjs');
  const names = sources.map(item => validateSourceName(item.name).toLowerCase());
  if (!names.length || new Set(names).size !== names.length) throw new Error('empty or duplicate source names');
  const safeRoot = safeCacheRoot(cacheRoot);
  const statePath = path.join(runtimePath, 'upstream-sync.json');
  const temporary = statePath + '.' + process.pid + '-' + randomBytes(5).toString('hex') + '.tmp';
  const pending = [];
  try {
    const results = sources.map(item => {
      const result = syncSource(item, safeRoot, gitRunner, validate, pending);
      if (!result.ok) throw new Error(result.name + ': ' + result.error);
      return result;
    });
    for (const item of pending) {
      results.find(row=>row.name===item.name).snapshotSha256 = snapshotDigest(item.staging);
    }
    const state = {version:2, cacheDirectory:safeRoot, results, references};
    verifyBuild(state, pending);
    for (const item of pending) {
      const digest = results.find(row=>row.name===item.name).snapshotSha256;
      if (snapshotDigest(item.staging)!==digest) throw new Error('upstream changed during validation');
      const root = createVersionedUpstreamSnapshot(item.staging, runtimePath, item.name, item.commit);
      if (snapshotDigest(root) !== digest) throw new Error(item.name + ': existing snapshot differs from verified GitHub tree');
    }
    state.lastSuccessfulAt = state.updatedAt = new Date().toISOString();
    fs.writeFileSync(temporary, JSON.stringify(state, null, 2) + '\n', {encoding:'utf8',flag:'wx'});
    for (const item of pending) {
      if (fs.existsSync(item.target)) {
        fs.renameSync(item.target, item.previous);
        item.backedUp = true;
      }
      fs.renameSync(item.staging, item.target);
      item.installed = true;
    }
    // Publish the prior validated data policy separately, before switching generations.
    if (fs.existsSync(statePath)) {
      const prior = require('./online-policy.cjs').readBuild(runtimePath);
      if (prior.retrySource === 'active') {
        const backup = temporary + '.prior';
        fs.copyFileSync(statePath, backup, fs.constants.COPYFILE_EXCL);
        fs.renameSync(backup, path.join(runtimePath,'upstream-sync.previous.json'));
      }
    }
    fs.renameSync(temporary, statePath);
    // Only generated clone backups from this completed transaction are disposable.
    for (const item of pending) if (item.backedUp) {
      try { fs.rmSync(item.previous, {recursive:true, force:true}); } catch { /* locked by a reader */ }
    }
    return state;
  } catch (error) {
    const retained = [];
    for (const item of pending.reverse()) {
      try {
        if (item.installed) fs.renameSync(item.target, item.staging);
        if (item.backedUp) fs.renameSync(item.previous, item.target);
      } catch { retained.push(item.name); }
    }
    if (retained.length) throw new Error('could not restore compatibility path for ' + retained.join(', ') + '; old manifest retained');
    throw error;
  } finally {
    for (const item of pending) {
      try { fs.rmSync(item.staging, {recursive:true, force:true}); } catch {}
    }
    try { fs.unlinkSync(temporary); } catch {}
  }
}
function processIsAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; }
  catch (error) { return error?.code === 'EPERM'; }
}
function removeStaleLock(lockPath) {
  try {
    const stat = fs.lstatSync(lockPath);
    if (!stat.isFile() || stat.isSymbolicLink()) return false;
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    const age = Date.now() - stat.mtimeMs;
    if (Number.isSafeInteger(lock.pid) && processIsAlive(lock.pid)) return false;
    if (age < 120000) return false;
    fs.unlinkSync(lockPath);
    return true;
  } catch { return false; }
}
function acquireSyncLock(runtimePath) {
  fs.mkdirSync(runtimePath, {recursive: true});
  const lockPath = path.join(runtimePath, 'upstream-sync.lock');
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const descriptor = fs.openSync(lockPath, 'wx');
      fs.writeFileSync(descriptor, JSON.stringify({pid: process.pid, startedAt: new Date().toISOString()}) + '\n');
      return {path: lockPath, descriptor};
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      if (attempt === 0 && removeStaleLock(lockPath)) continue;
      return null;
    }
  }
  return null;
}
function releaseSyncLock(lock) {
  if (!lock) return;
  try { fs.closeSync(lock.descriptor); } catch {}
  try {
    const state = JSON.parse(fs.readFileSync(lock.path, 'utf8'));
    if (state.pid === process.pid) fs.unlinkSync(lock.path);
  } catch {}
}
function successfulSyncAt(previous) {
  if (typeof previous?.lastSuccessfulAt === 'string' && Number.isFinite(Date.parse(previous.lastSuccessfulAt))) {
    return previous.lastSuccessfulAt;
  }
  if (Array.isArray(previous?.results) && previous.results.length > 0
      && previous.results.every(result => result?.ok === true)
      && typeof previous.updatedAt === 'string' && Number.isFinite(Date.parse(previous.updatedAt))) {
    return previous.updatedAt;
  }
  return null;
}
async function verifyReferences(config, verify = checkReference) {
  const required = ['cc-haha', 'agentrouter', 'headroom', 'cli-proxy-api', 'cpamp', 'sub2api'];
  for (const [list, names] of [[config.sources, ['magpie-compress-core','magpie-save-xingchi-100','magpie-pirten-turn-guard']], [config.references, required]]) {
    if (!Array.isArray(list) || !names.every(name => list.filter(row => row?.name === name).length === 1)) {
      throw new Error('required source missing or duplicate in upstream-sources.json');
    }
  }
  return Promise.all(config.references.map(async source => {
    const name = validateSourceName(source.name);
    try {
      return await verify(source, normalizeGithubUrl(source.url), args => retryGitRead(() => git(args)));
    } catch (error) {
      throw new Error(name + ': ' + safeError(error));
    }
  }));
}

async function main() {
  if (process.argv.slice(2).some(arg => arg === '--help' || arg === '-h')) {
    console.log('Usage: node upstream-sync.cjs [--build | --if-due HOURS] [--quiet]');
    console.log('Without options, synchronize now. --build always checks GitHub.');
    return;
  }
  const config = readConfig();
  const cacheRoot = path.resolve(ROOT, config.cacheDirectory || '.runtime/upstreams');
  const argv = process.argv.slice(2);
  const dueIndex = argv.indexOf('--if-due');
  if (dueIndex >= 0 && !argv.includes('--build')) {
    const hours = Number(argv[dueIndex + 1]) || 6;
    try {
      const previous = JSON.parse(fs.readFileSync(path.join(runtime, 'upstream-sync.json'), 'utf8'));
      const lastSuccessfulAt = successfulSyncAt(previous);
      const age = Date.now() - Date.parse(lastSuccessfulAt);
      if (previous.version >= 2 && lastSuccessfulAt && Number.isFinite(age) && age >= 0 && age < hours * 3600000) {
        if (!argv.includes('--quiet')) console.log('upstream-sync: last complete sync is still fresh');
        return;
      }
    } catch {}
  }
  const lock = acquireSyncLock(runtime);
  if (!lock) {
    if (argv.includes('--quiet')) process.stderr.write('upstream-sync: another synchronization is in progress\n');
    else console.error('upstream-sync: another synchronization is in progress');
    process.exitCode = 1;
    return;
  }
  try {
    // Resolve moving branches once per build, before replacing any live module.
    // Only the validated commit IDs, file hashes and data policies are retained.
    const references = await verifyReferences(config);
    const state = syncBatch(config.sources, cacheRoot, runtime, references);
    if (!argv.includes('--quiet')) console.log(JSON.stringify(state, null, 2));
  } finally {
    releaseSyncLock(lock);
  }
}
if (require.main === module) main().catch(error => {
  console.error('upstream-sync: ' + safeError(error));
  process.exitCode = 1;
});
module.exports = {readConfig, syncSource, syncBatch, retryGitRead, normalizeGithubUrl, successfulSyncAt, verifyReferences};
