// QWork/1, pinned historical samples only. All network reads use this origin.
const manifestDigest = 'f25b330d24fdb92d1081fd503a355779357bd401e9f5c45fdcdc3db71f4d52b6';
const wasmDigest = '63ede7b14645181e8cce0c447d393c133dad45848e1215c9a9e19d577b1af508';
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const sha = async bytes => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
const sha256d = async bytes => sha(await sha(bytes));

async function checkedRead(path, expected, buffer = new Uint8Array(16384)) {
  const res = await fetch(path, {
    cache: 'no-store', mode: 'same-origin', redirect: 'error', signal: AbortSignal.timeout(30000),
  });
  if (!res.ok || !res.body) throw new Error('QWork could not read ' + path);
  const reader = res.body.getReader();
  let size = 0;
  for (;;) {
    const {done, value} = await reader.read();
    if (done) break;
    if (size + value.length > buffer.length) {
      await reader.cancel();
      throw new Error('QWork size limit exceeded for ' + path);
    }
    buffer.set(value, size);
    size += value.length;
  }
  const data = buffer.subarray(0, size);
  if (hex(await sha(data)) !== expected) throw new Error('QWork digest mismatch for ' + path);
  return data;
}

export async function verify(progress = () => {}) {
  progress(0, 24);
  const bytes = await checkedRead('/pow/vectors.json', manifestDigest);
  const {layers, samples} = JSON.parse(new TextDecoder().decode(bytes));
  const wasm = await checkedRead('/pow/qwork.wasm', wasmDigest);
  const {instance} = await WebAssembly.instantiate(wasm);
  const kernel = instance.exports;
  const buffer = new Uint8Array(kernel.memory.buffer, kernel.buffer(), 3 * 1024 * 3584 * 2);
  const seeds = [];
  const results = [];

  for (const [i, sample] of samples.entries()) {
    const {height} = sample;
    const header = Uint8Array.from(sample.header.match(/../g), b => parseInt(b, 16));
    const hash = hex((await sha256d(header)).reverse());
    if (hash !== sample.hash) throw new Error('Block ID mismatch at height ' + height);
    const view = new DataView(header.buffer);
    const bits = view.getUint32(72, true);
    const target = BigInt(bits & 0x7fffff) << BigInt(8 * ((bits >>> 24) - 3));
    const nonce = view.getUint32(76, true);
    header.fill(0, 76);
    const seed = await sha256d(header);
    seeds.push({height, hash, seed, target});
    buffer.set(seed);
    kernel.start(i, nonce);
  }

  // A single 21 MiB layer serves all three headers. Authenticate before use.
  for (const [i, digest] of layers.entries()) {
    await checkedRead('/table/' + i, digest, buffer);
    kernel.layer();
    progress(i + 1, layers.length);
  }
  for (const [i, {height, hash, seed, target}] of seeds.entries()) {
    const output = new Uint8Array(kernel.memory.buffer, kernel.finish(i), 32);
    const masked = seed.map((b, j) => b ^ output[j]);
    const work = hex((await sha(masked)).reverse());
    if (work !== samples[i].work || BigInt('0x' + work) > target) {
      throw new Error('Browser QWork mismatch at height ' + height);
    }
    results.push({height, work, hash});
  }
  return results;
}
