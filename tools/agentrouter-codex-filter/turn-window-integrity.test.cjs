'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {pathToFileURL} = require('node:url');
const {spawnSync} = require('node:child_process');

const moduleRoot = path.join(__dirname, 'turn-window');
const manifest = JSON.parse(fs.readFileSync(path.join(moduleRoot, 'integration-manifest.json'), 'utf8'));
const source = JSON.parse(fs.readFileSync(path.join(moduleRoot, 'source.json'), 'utf8'));
const packageInfo = JSON.parse(fs.readFileSync(path.join(moduleRoot, 'package.json'), 'utf8'));

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

test('Magpie integration inventory and project-owned copies match their source receipts', () => {
  assert.equal(manifest.package, 'magpie-turn-window');
  assert.equal(manifest.upstreamVersion, '0.7.0');
  assert.equal(packageInfo.version, manifest.upstreamVersion);
  assert.deepEqual(manifest.files.map(row => row.path), source.originalFiles.map(row => row.path));
  const originalByPath = new Map(source.originalFiles.map(row => [row.path, row.sha256]));
  for (const row of manifest.files) {
    assert.equal(row.originalSha256, originalByPath.get(row.path), row.path + ' original receipt');
    const target = path.resolve(moduleRoot, row.path);
    assert.ok(target.startsWith(moduleRoot + path.sep), row.path + ' must stay inside the module');
    assert.equal(fs.realpathSync(target), target, row.path + ' must not escape through a symlink');
    assert.equal(sha256(target), row.integratedSha256, row.path + ' integrated content');
    assert.ok(['verbatim-vendored', 'integrated-adaptation'].includes(row.status));
  }
  assert.ok(manifest.files.some(row => row.path === 'vendor/tokenx.js'));
  assert.ok(manifest.files.some(row => row.path === 'vendor/tokenx.LICENSE'));
  assert.ok(manifest.featureCoverage.length >= 7);
});

test('Magpie module imports from an isolated copy without desktop package files or installed dependencies', () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-magpie-isolated-'));
  const isolatedRoot = path.join(tempRoot, 'magpie-turn-window');
  try {
    for (const row of manifest.files) {
      const sourcePath = path.resolve(moduleRoot, row.path);
      const destination = path.join(isolatedRoot, row.path);
      fs.mkdirSync(path.dirname(destination), {recursive: true});
      fs.copyFileSync(sourcePath, destination);
    }
    const moduleUrl = pathToFileURL(path.join(isolatedRoot, 'turn-window-provider.mjs')).href;
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', 'await import(' + JSON.stringify(moduleUrl) + ')'], {
      cwd: tempRoot,
      encoding: 'utf8',
      timeout: 30000,
      env: {...process.env, HOME: tempRoot, USERPROFILE: tempRoot, APPDATA: tempRoot,
        LOCALAPPDATA: tempRoot, TEMP: tempRoot, TMP: tempRoot, TURN_WINDOW_DISABLE_AUTO_SERVICE: '1'}
    });
    assert.equal(result.error, undefined, result.error && result.error.message);
    assert.equal(result.status, 0, (result.stderr || result.stdout || '').slice(0, 1600));
    assert.deepEqual(fs.readdirSync(isolatedRoot).sort(), ['README.md', 'adaptive-limits.mjs', 'channel-config.js',
      'control-service.mjs', 'gateway-url.mjs', 'package.json', 'page', 'provider-config.mjs',
      'turn-window-provider.mjs', 'turn-window.core.js', 'vendor'].sort());
  } finally {
    fs.rmSync(tempRoot, {recursive: true, force: true});
  }
});
