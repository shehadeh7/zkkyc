import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const root = fileURLToPath(new URL('../', import.meta.url));
const build = path.join(root, 'build');
fs.mkdirSync(build, {recursive: true});
process.chdir(root);

// Groth16 parameters and the verifier are generated once for this exact circuit.
// This setup is for a local benchmark; it is not a production ceremony.
const sources = [
  'circuits/demoGalactica.circom',
  ...fs.readdirSync('vendor/zk-certificates/circuits')
    .filter(x => x.endsWith('.circom'))
    .map(x => 'vendor/zk-certificates/circuits/' + x),
  'package-lock.json',
];
const hash = createHash('sha256');
for (const source of sources.sort()) hash.update(source).update(fs.readFileSync(source));
const fingerprint = hash.digest('hex');
const metricsPath = path.join(build, 'setup_metrics.json');
const outputs = ['demoGalactica.r1cs','demoGalactica_js/demoGalactica.wasm',
  'demoGalactica.zkey','verification_key.json','Groth16Verifier.sol'];
if (fs.existsSync(metricsPath) &&
    JSON.parse(fs.readFileSync(metricsPath)).source_sha256 === fingerprint &&
    outputs.every(x => fs.existsSync(path.join(build, x)))) {
  console.log('Setup is current; reusing existing circuit keys and verifier.');
  process.exit(0);
}

function command(label, args) {
  const start = performance.now();
  const log = fs.openSync(path.join(build, label + '.log'), 'w');
  console.log(label + '...');
  const p = spawnSync(process.execPath, args, {cwd: root, stdio: ['ignore', log, log]});
  fs.closeSync(log);
  if (p.error) throw p.error;
  if (p.status !== 0) throw new Error(label + ' failed. See build/' + label + '.log');
  return performance.now() - start;
}

const timings = {};
timings.circuit_compile_ms = command('compile', [
  'node_modules/circom2/cli.js','circuits/demoGalactica.circom',
  '--r1cs','--wasm','--sym','-o','build',
]);

const ptau = path.join(build, 'powersOfTau28_hez_final_15.ptau');
const url = 'https://storage.googleapis.com/zkevm/ptau/powersOfTau28_hez_final_15.ptau';
const cli = 'node_modules/snarkjs/cli.js';
let phase1Source = fs.existsSync(metricsPath)
  ? (JSON.parse(fs.readFileSync(metricsPath)).phase1_source || 'cached parameters')
  : 'cached parameters';
if (!fs.existsSync(ptau)) {
  console.log('Downloading public phase-one parameters (power 15, about 36 MiB)...');
  const p = spawnSync('curl', ['--fail','--location','--retry','2','--silent',
    '--show-error','--output',ptau + '.download',url], {stdio: 'inherit'});
  if (!p.error && p.status === 0) {
    fs.renameSync(ptau + '.download', ptau);
    phase1Source = url;
  } else {
    fs.rmSync(ptau + '.download', {force:true});
    console.log('Public parameter download unavailable; generating LOCAL DEMO parameters.');
    phase1Source = 'locally generated power-15 demonstration parameters; not a production ceremony';
    timings.phase1_new_ms = command('phase1_new', [cli,'powersoftau','new','bn128','15','build/pot15_0.ptau']);
    timings.phase1_contribution_ms = command('phase1_contribution', [cli,'powersoftau','contribute',
      'build/pot15_0.ptau','build/pot15_1.ptau','--name=Local demo phase 1','-e='+randomBytes(64).toString('hex')]);
    timings.phase1_prepare_ms = command('phase1_prepare', [cli,'powersoftau','prepare','phase2',
      'build/pot15_1.ptau',ptau]);
    fs.rmSync('build/pot15_0.ptau',{force:true});
    fs.rmSync('build/pot15_1.ptau',{force:true});
  }
}
timings.groth16_setup_ms = command('groth16_setup', [cli,'groth16','setup',
  'build/demoGalactica.r1cs',ptau,'build/initial.zkey']);
timings.phase2_contribution_ms = command('contribution', [cli,'zkey','contribute',
  'build/initial.zkey','build/demoGalactica.zkey',
  '--name=Local benchmark contribution','-e=' + randomBytes(64).toString('hex')]);
command('verification_key', [cli,'zkey','export','verificationkey',
  'build/demoGalactica.zkey','build/verification_key.json']);
command('solidity_verifier', [cli,'zkey','export','solidityverifier',
  'build/demoGalactica.zkey','build/Groth16Verifier.sol']);
fs.writeFileSync(metricsPath, JSON.stringify({
  source_sha256: fingerprint, setup_kind: 'local demonstration phase 2',
  phase1_source: phase1Source, attempted_public_ptau_url: url, timings,
  note: 'All these times are excluded from per-presentation benchmark timings.',
}, null, 2));
fs.rmSync(path.join(build,'initial.zkey'), {force: true});
console.log('Setup complete. Run npm run demo -- --runs 3');
