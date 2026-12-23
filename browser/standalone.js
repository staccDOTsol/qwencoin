// Bundled by standalone.py. No relay, network reads or signing.
const $ = id => document.getElementById(id)
const receiving = location.hash === "#peer"
const history = [genesis], local = []
let partner = receiving ? window.opener : null
let pc, data, snapshot, sent = 0
const localFile = location.protocol === "file:"
const target = localFile ? "*" : location.origin
const status = text => {
  $("state").textContent = text
  $("state").classList.toggle("live",["Verified","Synced"].includes(text))
}
const fail = e => {
  status("Stopped")
  $("notice").hidden = false
  $("notice").textContent = e.message
  if (pc) pc.close()
  $("sync").disabled = !snapshot || receiving
  $("save").hidden = receiving
}
const paint = tip => {
  $("height").textContent = tip.height
  $("hash").textContent = tip.hash
  $("valid").textContent = tip.height ? "Verified" : "Genesis"
}

async function read(file) {
  snapshot = null
  $("notice").hidden = true
  $("save").hidden = true
  $("sync").disabled = true
  status("Checking")
  paint(genesis)
  const c = await unpack(file,32)
  const rows = [genesis]
  for (const wire of c.blocks) rows.push(await checkBlock(wire,rows))
  if (rows.at(-1).hash !== c.tip.hash) throw Error("Capsule tip mismatch")
  await previewCheck(c.blocks,c.tip,fromHex(c.kernel))
  snapshot = {...c,rows}
  status("Verified")
  paint(c.tip)
  $("rtc").textContent = "Offline"
  $("sync").disabled = false
  $("save").hidden = false
}

async function signal(desc) {
  await pc.setLocalDescription(desc)
  if (pc.iceGatheringState !== "complete") {
    await new Promise((resolve,reject) => {
      const timer = setTimeout(()=>reject(Error("ICE timed out")),10000)
      pc.onicegatheringstatechange = () => {
        if (pc.iceGatheringState === "complete") {
          clearTimeout(timer)
          resolve()
        }
      }
    })
  }
  partner.postMessage({sdp:pc.localDescription.toJSON()},target)
}

async function validatePacket(payload) {
  if (typeof payload !== "string" || payload.length > 720) throw Error("Oversized packet")
  const msg = JSON.parse(payload)
  if (receiving) {
    const next = await checkBlock(msg.block,history)
    if (!Number.isInteger(msg.total) || msg.total < next.height || msg.total > 32)
      throw Error("Invalid peer height")
    await previewCheck([...local,msg.block],next,fromHex(snapshot.kernel))
    local.push(msg.block)
    history.push(next)
    paint(next)
    $("rtc").textContent = local.length+" received"
    data.send(JSON.stringify({height:next.height,hash:next.hash}))
    if (local.length === msg.total) status("Synced")
  } else {
    if (!sent || msg.height !== sent || snapshot.rows[sent].hash !== msg.hash)
      throw Error("Peer tip mismatch")
    $("rtc").textContent = sent+" confirmed"
    if (sent < snapshot.blocks.length) sendNext()
    else {
      status("Synced")
      $("sync").disabled = false
      $("save").hidden = false
    }
  }
}
function sendNext() {
  data.send(JSON.stringify({block:snapshot.blocks[sent++],total:snapshot.blocks.length}))
}
function attach(dc) {
  data = dc
  dc.onmessage = e => validatePacket(e.data).catch(fail)
  dc.onopen = () => {
    status("Syncing")
    if (!receiving) sendNext()
  }
  dc.onclose = () => {
    if (dc !== data) return
    if ($("state").textContent === "Syncing") fail(Error("Peer disconnected"))
    else if ($("state").textContent === "Synced") status("Verified")
  }
}

window.addEventListener("message",async event => {
  if (!partner || event.source !== partner || (event.origin !== location.origin && !(localFile && event.origin === "null"))) return
  try {
    if (event.data?.ready && !receiving && snapshot) {
      pc = new RTCPeerConnection({iceServers:[]})
      attach(pc.createDataChannel("qwencoin-regtest"))
      await signal(await pc.createOffer())
    } else if (event.data?.sdp) {
      if (receiving) {
        pc = new RTCPeerConnection({iceServers:[]})
        pc.ondatachannel = e => attach(e.channel)
      }
      await pc.setRemoteDescription(event.data.sdp)
      if (receiving) await signal(await pc.createAnswer())
    }
  } catch (e) { fail(e) }
})

$("sync").onclick = () => {
  sent = 0
  data = null
  pc?.close()
  $("notice").hidden = true
  $("sync").disabled = true
  $("save").hidden = true
  status("Pairing")
  partner = window.open(location.href.split("#")[0]+"#peer","_blank")
  if (!partner) fail(Error("Allow the peer window to open"))
}
$("save").onclick = () => $("file").click()
$("file").onchange = () => {
  const f = $("file").files[0]
  $("file").value = ""
  if (f) {
    partner = data = null
    pc?.close()
    read(f).catch(fail)
  }
}
const bundled = new Blob([Uint8Array.from(atob("CAPSULE_BASE64"),c=>c.charCodeAt(0))])
if (receiving) {
  $("role").textContent = "Receiving peer"
  $("sync").hidden = true
  paint(genesis)
  status("Pairing")
  try {
    if (!partner) throw Error("Open the peer from the capsule window")
    // Use only the pinned verifier from the bundle. Blocks must arrive via SCTP.
    const {kernel} = await unpack(bundled,32)
    snapshot = {kernel}
    partner.postMessage({ready:true},target)
  } catch(e) { fail(e) }
} else read(bundled).catch(fail)
