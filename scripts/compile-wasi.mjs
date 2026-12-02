import fs from 'node:fs';
import { WASI } from 'node:wasi';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));

const wasi = new WASI({
  version: 'preview1',
  args: [
    'circom2', '/project/circuits/demoGalactica.circom',
    '--r1cs', '--wasm', '--sym', '-o', '/project/build',
  ],
  env: process.env,
  preopens: { '/project': root },
  returnOnExit: true,
});

const compiler = fs.readFileSync(
  new URL('../node_modules/circom2/circom.wasm', import.meta.url)
);
const module = await WebAssembly.compile(compiler);
const instance = await WebAssembly.instantiate(
  module, wasi.getImportObject()
);
process.exitCode = wasi.start(instance);