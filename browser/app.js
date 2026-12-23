import {checkBlock, genesis, previewCheck} from "./blocks.js"
import {capsule, unpack} from "./capsule.js"
import {verify} from "./pow/verify.js"

const $ = id => document.getElementById(id)
const history = [genesis], blocks = []
const tip = () => history.at(-1)
const same = (a,b) => a?.height === b?.height && a?.hash === b?.hash
let source, limit, pc, channel, session, remote, count = 0, busy = false
let requested = 0, pending = Promise.resolve(), state = "Offline"
const connected = () => channel?.readyState === "open"
const synced = () => connected() && same(tip(), remote)

async function api(path, body) {
  const response = await fetch("/" + path, {
    ...(body ? {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(body)} : {}),
    signal:AbortSignal.timeout(30000)
  })
  const data = await response.json()
  if (!response.ok) throw Error(data.error || "Local request failed")
  return data
}

function notify(error) {
  $("notice").textContent = error?.message || ""
  $("notice").hidden = !error
}

function paint() {
  const {height,hash} = tip()
  $("height").textContent = height
  $("hash").textContent = hash
  $("remote").textContent = connected() && remote ? "#" + remote.height : "Offline"
  $("transfers").textContent = count + (count === 1 ? " block" : " blocks")
  $("native").textContent = height ? "Accepted" : "Genesis"
  $("connection").textContent = synced() ? "Synced" : connected() ? "Syncing" : state
  $("connection").classList.toggle("live", synced())
  $("open").hidden = !source || connected()
  $("advance").hidden = !source || !connected() || height >= limit
  $("advance").disabled = busy || !synced()
  $("restore").hidden = source || connected() || height >= limit
  $("restore").disabled = busy
  $("save").hidden = !height
  $("save").disabled = busy
  $("save").classList.toggle("cta", height >= limit || (!source && connected()))
  $("trail").replaceChildren(...Array.from({length:limit}, (_,i) => {
    const el = document.createElement("i")
    if (height > i) el.className = "filled"
    return el
  }))
}

function send(message) {
  if (connected()) channel.send(JSON.stringify(message))
}
function advertise() {
  send({kind:"tip", height:tip().height, hash:tip().hash})
}
function requestNext() {
  if (!source && !requested && remote && remote.height > tip().height) {
    requested = tip().height + 1
    send({kind:"get", height:requested})
  }
}

async function append(block, local = false) {
  const next = await checkBlock(block, history)
  await previewCheck([...blocks,block],next)
  if (!local && !same(next, await api("accept", {block}))) throw Error("Native tip mismatch")
  blocks.push(block)
  history.push(next)
  paint()
}

async function message(raw) {
  if (typeof raw !== "string" || raw.length > 1024) throw Error("Invalid peer frame")
  const m = JSON.parse(raw)
  if (!Number.isInteger(m.height) || m.height < 0 || m.height > limit) throw Error("Invalid height")
  if (m.kind === "tip" && /^[a-f0-9]{64}$/.test(m.hash)) {
    if (m.height <= tip().height && !same(history[m.height], m)) throw Error("Divergent peer chain")
    if (source && m.height > tip().height) throw Error("Peer is ahead of source")
    remote = m
    requestNext()
  } else if (source && m.kind === "get" && m.height > 0 && m.height <= tip().height) {
    send({kind:"block", height:m.height, block:blocks[m.height-1]})
    count++
  } else if (!source && m.kind === "block" && requested && m.height === requested) {
    await append(m.block)
    count++
    requested = 0
    advertise()
    requestNext()
  } else {
    throw Error("Unexpected peer message")
  }
  paint()
}

function closePair() {
  const old = pc
  channel = pc = remote = null
  requested = 0
  old?.close()
  state = "Offline"
  paint()
}
function attach(dc) {
  if (dc.label !== "hashfun-regtest-v1") return dc.close()
  channel = dc
  dc.onopen = () => {
    if (dc !== channel) return
    advertise()
    paint()
  }
  dc.onmessage = event => {
    pending = pending.then(() => dc === channel && message(event.data)).catch(error => {
      if (dc === channel) {
        notify(error)
        closePair()
      }
    })
  }
  dc.onclose = () => { if (dc === channel) closePair() }
}

async function publishDescription(conn, desc) {
  await conn.setLocalDescription(desc)
  if (conn.iceGatheringState !== "complete") {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(Error("Local ICE timed out")), 10000)
      conn.onicegatheringstatechange = () => {
        if (conn.iceGatheringState === "complete") {
          clearTimeout(timer)
          resolve()
        }
      }
    })
  }
  if (conn === pc) await api("signal", {session, sdp:conn.localDescription.sdp})
}

async function poll() {
  try {
    const status = await api("status")
    if (status.session && status.session !== session) {
      closePair()
      session = status.session
      state = "Pairing"
      paint()
      pc = new RTCPeerConnection({iceServers:[]})
      const conn = pc
      pc.onconnectionstatechange = () => {
        if (conn === pc && ["failed","disconnected"].includes(conn.connectionState)) closePair()
      }
      if (source) {
        attach(pc.createDataChannel("hashfun-regtest-v1"))
        await publishDescription(pc, await pc.createOffer())
      } else {
        pc.ondatachannel = e => { if (conn === pc) attach(e.channel) }
      }
    }
    if (pc && status.remote && !pc.remoteDescription && (status.session === session)) {
      await pc.setRemoteDescription(status.remote)
      if (!source) await publishDescription(pc, await pc.createAnswer())
    }
    if (!source && !connected() && !status.remote && state !== "Restored") {
      state = "Waiting for source"
      paint()
    }
  } catch (error) {
    closePair()
    notify(error)
  }
  setTimeout(poll, connected() ? 1500 : 500)
}

async function parity() {
  try {
    const browser = await verify((done,total) => {
      $("progress").textContent = done + " / " + total + " layers"
      $("proof").querySelector("progress").value = done
    })
    $("progress").textContent = "Comparing native"
    const native = await api("native")
    if (native.length !== 3 || browser.length !== 3 ||
        !browser.every((r,i) => same(r,native[i]) && r.work === native[i].work))
      throw Error("QWork mismatch")
    for (const r of browser) {
      const row = document.createElement("div")
      row.className = "row"
      for (const text of ["#" + r.height, r.work.slice(0,9) + "…" + r.work.slice(-7), "Match"]) {
        const el = document.createElement("span")
        el.textContent = text
        row.append(el)
      }
      row.title = r.work
      $("proofs").append(row)
    }
    $("progress").textContent = "3 / 3 matched"
    $("progress").className = "live"
  } catch (error) {
    $("progress").textContent = "Failed"
    notify(error)
  }
}

async function act(fn) {
  if (busy) return
  busy = true
  notify()
  paint()
  try { await fn() }
  catch (error) { notify(error) }
  finally { busy = false; paint() }
}

$("advance").onclick = () => act(async () => {
  const expected = await api("advance", {})
  await append((await api("block/" + expected.height)).block, true)
  if (!same(expected, tip())) throw Error("Source tip mismatch")
  advertise()
})
$("save").onclick = () => act(async () => {
  const snapshot = tip()
  const png = await capsule(snapshot, blocks.slice())
  const link = document.createElement("a")
  link.download = "qwencoin-regtest-" + snapshot.height + ".png"
  link.href = URL.createObjectURL(png)
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 5000)
})
$("restore").onclick = () => $("file").click()
$("file").onchange = () => act(async () => {
  const file = $("file").files[0]
  $("file").value = ""
  const c = await unpack(file, limit)
  const candidate = [genesis]
  for (const block of c.blocks) candidate.push(await checkBlock(block, candidate))
  if (!same(candidate.at(-1), c.tip) || !same(candidate[tip().height], tip()))
    throw Error("Capsule conflicts with local chain")
  await previewCheck(c.blocks,c.tip)
  if (connected()) throw Error("Disconnect live peer first")
  for (const block of c.blocks.slice(tip().height)) await append(block)
  state = "Restored"
})

async function start() {
  const status = await api("status")
  limit = status.limit
  source = status.role === "source"
  $("role").textContent = (source ? "Source" : "Peer") + " · " + status.engine
  $("other").textContent = source ? "Peer" : "Source"
  document.title = "Qwencoin · " + (source ? "Source" : "Peer")
  for (let i = 1; i <= status.tip.height; i++) await append((await api("block/" + i)).block, true)
  if (!same(tip(), status.tip)) throw Error("Local chain mismatch")
  if (source) {
    $("open").href = status.peer
    $("proof").hidden = false
    if (status.table) parity()
    else $("progress").textContent = "Table unavailable"
    if (status.session) await api("renew", {})
  } else if (!status.restore) {
    await api("join", {})
  }
  paint()
  if (!status.restore) poll()
}
start().catch(notify)

// Return transport counters only. Do not expose ICE addresses or descriptions.
export async function transportStats() {
  if (!connected()) return null
  const stats = await pc.getStats()
  const data = Array.from(stats.values()).find(row => row.type === "data-channel" &&
    row.label === channel.label)
  if (!data) return null
  const {state,bytesSent,bytesReceived,messagesSent,messagesReceived} = data
  return {state,bytesSent,bytesReceived,messagesSent,messagesReceived}
}
