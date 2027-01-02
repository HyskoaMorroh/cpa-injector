'use strict';
// A stable stdio entry point. Never use the mutable sync cache as executable code.
const fs = require('node:fs');
const path = require('node:path');
const {pathToFileURL} = require('node:url');
const {verifiedSnapshot,ccrStorePath,ccrBinding} = require('./compression.cjs');

function describe(build = require('./online-policy.cjs').build, env = process.env) {
  const selection = build?.snapshotSelection;
  if (!build?.modulesReady || !selection) throw new Error('CCR build unavailable');
  const snapshot = verifiedSnapshot(path.join(__dirname,'.runtime'),'magpie-compress-core',selection);
  if (!snapshot || snapshot.source!==selection.file) throw new Error('CCR snapshot unavailable');
  const server = path.join(snapshot.root,'mcp','ccr-retrieve-server.mjs');
  if (!fs.lstatSync(server).isFile() || fs.realpathSync(server)!==server) throw new Error('CCR server unavailable');
  const store = ccrStorePath(env);
  const binding = ccrBinding(selection,env);
  if (binding?.commit!==snapshot.commit) throw new Error('CCR build changed');
  return {server,store,source:snapshot.source,...binding};
}

async function main() {
  process.chdir(__dirname); // Same cwd as the detached filter for a relative CPA_CCR_STORE_PATH.
  const args = process.argv.slice(2);
  const info = describe();
  if (args.length===1 && args[0]==='--describe') {
    process.stdout.write(JSON.stringify(info)+'\n');
    return;
  }
  if (args.length) throw new Error('unexpected CCR arguments');
  const registered = process.env.CCR_STORE_PATH;
  if (registered && (!path.isAbsolute(registered) || (process.env.CPA_CCR_STORE_PATH?.trim() &&
      path.relative(info.store,registered)!==''))) throw new Error('CCR store mismatch');
  const file = registered || info.store;
  // Upstream uses an exact main-module test and gives argv[2] precedence.
  process.argv = [process.execPath,info.server,file];
  process.env.CCR_STORE_PATH = file;
  await import(pathToFileURL(info.server).href);
}

module.exports = {describe};
if (require.main===module) main().catch(()=>{
  process.stderr.write('CCR server, store or arguments failed verification. Check toolbox 22/23.\n');
  process.exitCode=1;
});
