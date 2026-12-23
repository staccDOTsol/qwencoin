// Offline kernel regression, separate from the live browser and regtest tests.
// Read exactly the same layer boundaries from disk, without starting a server.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createReadStream, readFileSync} from 'node:fs';
import {Readable} from 'node:stream';
import {fileURLToPath} from 'node:url';
import {verify} from './verify.js';

const table = process.argv[2];
if (!table) throw new Error('Usage: node check.mjs PATH_TO_QWORK_BIN');
const native = JSON.parse(execFileSync('python3', [
  '-B', fileURLToPath(new URL('native.py', import.meta.url)), table,
]));
let corrupt = false;
globalThis.fetch = async path => {
  if (path === '/pow/vectors.json' || path === '/pow/qwork.wasm') {
    return new Response(readFileSync(new URL(path.slice(5), import.meta.url)));
  }
  assert.match(path, /^\/table\/(\d|1\d|2[0-3])$/);
  const length = 3 * 1024 * 3584 * 2;
  const start = 24 + length * Number(path.slice(7));
  const stream = createReadStream(table, {start, end: start + length - 1});
  if (corrupt) stream.once('data', chunk => { chunk[0] ^= 1; });
  return new Response(Readable.toWeb(stream));
};
let progress = -1;
const wasm = await verify((done, total) => {
  assert.equal(done, ++progress);
  assert.equal(total, 24);
});
assert.equal(progress, 24);
assert.deepEqual(wasm, native);
corrupt = true;
await assert.rejects(verify(), /QWork digest mismatch for \/table\/0/);
console.log(JSON.stringify({wasm, native, changedLayerRejected: true}));
