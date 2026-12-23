// Actual entry point, two independent browser origins and two native chainstates.
import {chromium} from "playwright-core"
import {spawn, execFileSync} from "node:child_process"
import {once} from "node:events"
import {createInterface} from "node:readline"
import {readFileSync, writeFileSync, mkdtempSync, rmSync} from "node:fs"
import {tmpdir} from "node:os"
import {join} from "node:path"
import {createHash} from "node:crypto"
import assert from "node:assert/strict"

if (!process.env.QWORK_TABLE) throw Error("QWORK_TABLE must point to the local pinned table")
const evidence = process.env.EVIDENCE
const work = mkdtempSync(join(tmpdir(), "qwc-test-"))
const pngPath = join(work, "capsule.png")
const browserPath = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
const sha = data => createHash("sha256").update(data).digest("hex")
const report = {network:"hashfun-regtest", transport:"WebRTC", errors:[]}
let browser, other, host, closed, site, source, peer

async function openHost(table) {
  const args = ["-B", "serve.py"]
  if (!table) args.push("--restore")
  if (process.env.HASHFUN_ARCHIVE) args.push("--archive", process.env.HASHFUN_ARCHIVE)
  host = spawn("python3", args, {stdio:["ignore","pipe","inherit"],
    env:{...process.env, QWORK_TABLE:table || ""}})
  closed = once(host,"exit")
  const lines = createInterface({input:host.stdout})
  site = await Promise.race([once(lines, "line").then(([line]) => line),
    closed.then(() => { throw Error("Regtest host unavailable") })])
  assert.match(site, /^http:\/\/127\.0\.0\.1:\d+$/)
  return table ? (await json(site, "status")).peer : site
}

async function stopHost() {
  if (!host) return
  host.kill("SIGTERM")
  const [code] = await closed
  host = null
  assert.equal(code, 0)
}

async function json(url, path, body, expected = 200) {
  const response = await fetch(url + "/" + path, body ? {
    method:"POST", headers:{Origin:url,"Content-Type":"application/json"}, body:JSON.stringify(body)
  } : {})
  assert.equal(response.status, expected)
  return response.json()
}
async function synced(height) {
  for (const page of [peer,source]) {
    await page.waitForFunction(n => document.querySelector("#connection").textContent === "Synced" &&
      Number(document.querySelector("#height").textContent) === n, height, {timeout:30000})
  }
  const tip = (await json(site,"status")).tip
  assert.equal(tip.height, height)
  assert.deepEqual((await json(new URL(peer.url()).origin, "status")).tip, tip)
  for (const page of [source,peer]) assert.equal(await page.textContent("#hash"), tip.hash)
  return tip
}
async function capture(name,page) {
  if (evidence) await page.screenshot({path:join(evidence,name+".png"),fullPage:true})
}
async function inspect(page) {
  return page.evaluate(() => Object.fromEntries(["height","connection","progress","notice","transfers"]
    .map(k => [k,document.getElementById(k)?.textContent?.slice(0,120)])))
}

try {
  const peerUrl = await openHost(process.env.QWORK_TABLE)
  report.engines = [(await json(site,"status")).engine,(await json(peerUrl,"status")).engine]
  assert.deepEqual(report.engines,["hashfund",process.env.QWENCOIN_NODE ? "qwencoind" : "hashfund"])
  const block = (await json(site, "block/1")).block
  const overpaid = execFileSync("python3",["-B","-c",
    "from test_regtest import bad_reward; import sys;print(bad_reward(sys.argv[1]))",block],{encoding:"utf8"}).trim()
  const altered = block.slice(0,-2)+"01"
  report.nativeRejected = []
  for (const [wire,error] of [[altered,"bad-txnmrklroot"],[overpaid,"bad-cb-amount"],[block+"00","trailing block data"]]) {
    const rejection = await json(peerUrl, "accept", {block:wire}, 422)
    assert.equal(rejection.error, error)
    report.nativeRejected.push(error)
  }
  assert.equal((await json(peerUrl,"status")).tip.height,0)
  assert.equal((await fetch(peerUrl + "/block/1")).status,404)
  assert.equal((await fetch(peerUrl + "/accept", {method:"POST",body:"{}"})).status,403)
  assert.equal((await fetch(peerUrl + "/table/0")).status,404)
  assert.equal((await fetch(site + "/table/24")).status,404)
  browser = await chromium.launch({executablePath:browserPath,headless:true,
    args:["--disk-cache-size=1048576","--disable-background-networking","--no-first-run"]})
  report.browser = browser.version()
  const ctx = await browser.newContext({viewport:{width:1040,height:890},acceptDownloads:true})
  const layers = new Set()
  const incoming = []
  ctx.on("page", p => {
    p.on("pageerror", e => report.errors.push(e.message))
    p.on("request", r => {
      const u = new URL(r.url())
      if (u.pathname.startsWith("/table/")) layers.add(u.pathname)
      if (u.origin === peerUrl && u.pathname === "/accept") incoming.push(r.postDataJSON().block)
    })
  })
  source = await ctx.newPage()
  await source.goto(site)
  await source.waitForSelector("#open",{timeout:10000})
  assert.equal(await source.textContent("#height"),"2")
  report.browserRejected = await source.evaluate(async wires => {
    const {checkBlock, genesis} = await import("/blocks.js")
    return Promise.all(wires.map(async wire => {
      try {await checkBlock(wire,[genesis]); return "accepted"}
      catch (e) {return e.message}
    }))
  },[altered,overpaid,block+"00"])
  assert.deepEqual(report.browserRejected,["Transaction root mismatch","Invalid regtest coinbase or reward","Malformed regtest block"])
  const opened = ctx.waitForEvent("page")
  await source.click("#open")
  peer = await opened
  await peer.waitForURL(peerUrl + "/")
  await peer.setViewportSize({width:375,height:800})
  report.caughtUp = await synced(2)
  assert.equal(await peer.textContent("#transfers"),"2 blocks")
  assert.equal(incoming[0], block)
  await source.click("#advance")
  report.live = await synced(3)
  assert.equal(incoming.length,3)
  assert.equal(await peer.textContent("#transfers"),"3 blocks")
  for (let i=1; i<=3; i++) {
    const sourceBlock = (await json(site,"block/"+i)).block
    assert.equal(incoming[i-1],sourceBlock)
    assert.equal((await json(peerUrl,"block/"+i)).block,sourceBlock)
  }
  for (const [name,page] of [["sender",source],["receiver",peer]]) {
    await page.waitForFunction(async () => {
      const stats = await (await import("/app.js")).transportStats()
      return stats?.bytesSent && stats?.bytesReceived
    })
    report[name] = await page.evaluate(async () => (await import("/app.js")).transportStats())
    assert.equal(report[name].state,"open")
  }
  assert.ok(report.receiver.bytesReceived >= 3*288)
  report.transferredFullBlocks = incoming.map(wire => sha(Buffer.from(wire,"hex")))
  await source.waitForFunction(() => ["3 / 3 matched","Failed"].includes(document.querySelector("#progress").textContent),
                               null,{timeout:90000})
  assert.equal(await source.textContent("#progress"),"3 / 3 matched")
  assert.equal(layers.size,24)
  report.verifiedLayers = layers.size
  const native = await json(site,"native")
  const wasmWork = await source.locator("#proofs .row").evaluateAll(rows => rows.map(r=>r.title))
  assert.equal(wasmWork.length, 3)
  assert.deepEqual(wasmWork, native.map(r=>r.work))
  report.native = native
  report.browserWork = wasmWork
  for (const page of [source,peer]) {
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
    assert.equal(await page.textContent("#notice"),"")
  }
  await capture("source",source)
  await capture("peer",peer)
  const download = peer.waitForEvent("download")
  await peer.click("#save")
  await (await download).saveAs(pngPath)
  const png = readFileSync(pngPath)
  assert.deepEqual(png.subarray(0,8),Buffer.from("89504e470d0a1a0a","hex"))
  report.capsuleSha256 = sha(png)
  if (evidence) writeFileSync(join(evidence,"capsule.png"),png)
  await peer.reload()
  await peer.waitForSelector("#hash:not(:empty)")
  await synced(3)
  await source.click("#advance")
  report.afterReconnect = await synced(4)
  await peer.close()
  other = await chromium.launch({executablePath:browserPath,headless:true,
    args:["--disable-background-networking","--disk-cache-size=1048576"]})
  peer = await other.newPage()
  peer.on("pageerror", e => report.errors.push(e.message))
  await peer.goto(peerUrl)
  await synced(4)
  await source.click("#advance")
  report.separateBrowser = await synced(5)
  assert.equal(await peer.textContent("#transfers"),"1 block")
  await other.close()
  await ctx.close()
  await stopHost()

  // No source page is opened. A fresh native peer must reconstruct from PNG.
  const dest = await openHost(null)
  peer = await browser.newPage({viewport:{width:375,height:800}})
  peer.on("pageerror", e => report.errors.push(e.message))
  await peer.goto(dest)
  await peer.waitForSelector("#restore")
  const damaged = Buffer.from(png)
  damaged[damaged.length-18] ^= 1
  await peer.setInputFiles("#file",{name:"bad.png",mimeType:"image/png",buffer:damaged})
  await peer.waitForSelector("#notice")
  assert.match(await peer.textContent("#notice"), /checksum failed/)
  assert.equal((await json(dest,"status")).tip.height,0)
  report.corruptCapsuleRejected = true
  const chooser = peer.waitForEvent("filechooser")
  await peer.click("#restore")
  await (await chooser).setFiles(pngPath)
  await peer.waitForFunction(() => document.querySelector("#height").textContent === "3")
  report.restored = (await json(dest,"status")).tip
  assert.deepEqual(report.restored, report.live)
  assert.equal(await peer.textContent("#transfers"),"0 blocks")
  assert.equal(await peer.textContent("#notice"),"")
  assert.deepEqual(report.errors,[])
  await capture("restored",peer)
  report.verifiedAt = new Date().toISOString()
  console.log(JSON.stringify(report,null,2))
} catch (e) {
  for (const page of [source,peer]) if (page && !page.isClosed()) console.error(await inspect(page).catch(()=>"page closed"))
  console.error(report.errors)
  throw e
} finally {
  await other?.close()
  await browser?.close()
  await stopHost()
  rmSync(work,{recursive:true,force:true})
}
