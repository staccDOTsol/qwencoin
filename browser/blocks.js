// Browser admission covers the bounded, coinbase-only regtest profile produced
// by regtest.py. A separate hashfund must also accept every full wire block.
export const GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
export const genesis = {height:0, hash:GENESIS, time:1296688602}
export const hex = b => Array.from(b, v => v.toString(16).padStart(2, "0")).join("")
export const sha = async b => new Uint8Array(await crypto.subtle.digest("SHA-256", b))
const double = async b => sha(await sha(b))
const byte = v => v.toString(16).padStart(2, "0")

export async function checkBlock(wire, history) {
  const height = history.length
  if (height < 1 || height > 32 || typeof wire !== "string" || !/^[0-9a-f]{288}$/.test(wire))
    throw Error("Malformed regtest block")
  const block = Uint8Array.from(wire.match(/../g), n => parseInt(n, 16))
  const word = offset => new DataView(block.buffer).getUint32(offset, true)
  if (word(0) !== 65540 || word(72) !== 0x207fffff)
    throw Error("Unexpected regtest version or target")
  if (hex(block.slice(4,36).reverse()) !== history.at(-1).hash)
    throw Error("Block does not extend this chain")
  const time = word(68)
  const recent = history.slice(-11).map(x => x.time).sort((a,b) => a-b)
  if (time <= recent[Math.floor(recent.length / 2)] || time > Date.now()/1000 + 7200)
    throw Error("Invalid block time")
  const hash = hex((await double(block.subarray(0,80))).reverse())
  if (BigInt("0x" + hash) > (0x7fffffn << 232n)) throw Error("Invalid regtest proof of work")
  if (block[80] !== 1 || hex(await double(block.subarray(81))) !== wire.slice(72,136))
    throw Error("Transaction root mismatch")
  const script = height <= 16 ? byte(0x50 + height) + "00" : "01" + byte(height)
  const expected = "0200000001" + "00".repeat(32) + "ffffffff02" + script +
    "feffffff01" + "00f2052a01000000" + "016a" + byte(height - 1) + "000000"
  if (wire.slice(162) !== expected) throw Error("Invalid regtest coinbase or reward")
  return {hash, height, time}
}

// Replay into temporary state before committing a block. A rejected body must
// never move the accepted-header cursor. The session is capped at 32 blocks.
const genesisWire = "01000000" + "00".repeat(32) +
  "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff7f2002000000"
let modulePromise
async function loadKernel(data) {
  if (!data) {
    const response = await fetch("/preview/qwen-kernels.wasm", {redirect:"error"})
    if (!response.ok) throw Error("Preview module missing")
    data = await response.arrayBuffer()
  }
  if (hex(await sha(data)) !== "18d5f6d69b550f1e8c973f3bac3198f5c96ffef19e429c5d55a35f5c22d85ae7")
    throw Error("Preview verifier digest mismatch")
  const module = await WebAssembly.compile(data)
  return globalThis.createQwenKernels({
    instantiateWasm(imports, ready) { ready(new WebAssembly.Instance(module,imports)) }
  })
}
export async function previewCheck(wires, expected, data) {
  if (wires.length > 32) throw Error("Session limit exceeded")
  const kernel = await (modulePromise ??= loadKernel(data))
  const headers = globalThis.QwenRegtestHeaders.createRegtestHeaders(kernel,genesisWire)
  const view = globalThis.QwenRegtestUtxo.createUtxo(kernel,genesisWire)
  for (const wire of wires) {
    const header = wire.slice(0,160)
    const raw = Uint8Array.from(wire.match(/../g), v=>parseInt(v,16))
    const id = headers.accept(header)
    view.apply(raw,header,headers.height,id)
  }
  if (view.tip !== expected.hash || view.height !== expected.height || view.size !== 0)
    throw Error("Preview WASM block mismatch")
}
