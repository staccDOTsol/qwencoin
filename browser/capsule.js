// The private ancillary chunk contains public regtest bytes and the exact verifier.
// Treat the module as data only, compare to the shipped module before accepting.
import {hex, sha, GENESIS} from "./blocks.js"

const utf = new TextEncoder()
const signature = "89504e470d0a1a0a"
const chunkType = "qwEn"
const u32 = x => {
  const b = new Uint8Array(4)
  new DataView(b.buffer).setUint32(0, x)
  return b
}
function crc(b) {
  let c = -1
  for (const byte of b) {
    c ^= byte
    for (let j = 0; j < 8; j++) c = (c >>> 1) ^ ((c & 1) ? 0xedb88320 : 0)
  }
  return (c ^ -1) >>> 0
}

async function moduleBytes(path) {
  const r = await fetch(path)
  if (!r.ok) throw Error("Missing QWork verifier")
  return new Uint8Array(await r.arrayBuffer())
}

export async function capsule(tip, blocks) {
  const canvas = document.createElement("canvas")
  canvas.width = 960
  canvas.height = 500
  const g = canvas.getContext("2d")
  g.fillStyle = "#101d20"
  g.fillRect(0, 0, 960, 500)
  g.fillStyle = "#a3f3c5"
  g.font = "bold 24px monospace"
  g.fillText("QWENCOIN   /   HASHFUN REGTEST", 56, 76)
  g.font = "bold 132px monospace"
  g.fillText("#" + tip.height, 49, 258)
  g.fillStyle = "#e5f1ee"
  g.font = "24px monospace"
  g.fillText(tip.hash.slice(0,32), 56, 328)
  g.fillText(tip.hash.slice(32), 56, 362)
  g.font = "20px monospace"
  g.fillText("Full blocks  +  QWork WASM   /   No wallet or funds", 56, 448)
  const pic = await new Promise(resolve => canvas.toBlob(resolve, "image/png"))
  const payload = utf.encode(JSON.stringify({
    version: 1, genesis: GENESIS, tip, blocks, wasm: hex(await moduleBytes("/pow/qwork.wasm")),
    kernel: hex(await moduleBytes("/preview/qwen-kernels.wasm"))
  }))
  const content = new Uint8Array(4 + 32 + payload.length)
  content.set(utf.encode(chunkType))
  content.set(await sha(payload), 4)
  content.set(payload, 36)
  return new Blob([pic.slice(0, -12), u32(content.length - 4), content, u32(crc(content)),
                   pic.slice(-12)], {type:"image/png"})
}

export async function unpack(file, limit) {
  if (!file || file.size > 3000000) throw Error("PNG exceeds 3 MB")
  const b = new Uint8Array(await file.arrayBuffer())
  const view = new DataView(b.buffer)
  if (hex(b.subarray(0, 8)) !== signature) throw Error("Expected a PNG capsule")
  let offset = 8, ended = false, payload, seenData = false
  while (offset + 12 <= b.length) {
    const len = view.getUint32(offset)
    const end = offset + 8 + len
    if (end + 4 > b.length || ended) throw Error("Bad PNG length")
    const kind = String.fromCharCode(...b.subarray(offset + 4, offset + 8))
    if (offset === 8 && (kind !== "IHDR" || len !== 13)) throw Error("Missing PNG header")
    if (crc(b.subarray(offset + 4, end)) !== view.getUint32(end)) throw Error("PNG checksum failed")
    if (kind === "IDAT") seenData = true
    if (kind === "IEND" && len === 0) ended = true
    if (kind === chunkType) {
      if (payload || len <= 32) throw Error("Invalid capsule")
      payload = b.subarray(offset + 40, end)
      if (hex(await sha(payload)) !== hex(b.subarray(offset + 8, offset + 40)))
        throw Error("Capsule digest failed")
    }
    offset = end + 4
  }
  if (!payload || !seenData || !ended || offset !== b.length) throw Error("Incomplete capsule")
  const c = JSON.parse(new TextDecoder("utf-8", {fatal:true}).decode(payload))
  if (c?.version !== 1 || c.genesis !== GENESIS || !Array.isArray(c.blocks) ||
      c.blocks.length < 1 || c.blocks.length > limit || c.blocks.length !== c.tip?.height)
    throw Error("Wrong network or length")
  for (const [blob,pin] of [
    [c.wasm,"63ede7b14645181e8cce0c447d393c133dad45848e1215c9a9e19d577b1af508"],
    [c.kernel,"18d5f6d69b550f1e8c973f3bac3198f5c96ffef19e429c5d55a35f5c22d85ae7"]
  ]) {
    if (typeof blob !== "string" || !/^[a-f0-9]+$/.test(blob) || blob.length % 2 ||
        hex(await sha(fromHex(blob))) !== pin) throw Error("WASM verifier mismatch")
  }
  return c
}

export function fromHex(value) {
  return Uint8Array.from(value.match(/../g), b=>parseInt(b,16))
}
