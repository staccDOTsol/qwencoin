import { chromium } from 'playwright-core'
import { createHash } from 'node:crypto'

// Only public static GETs. This runner never supplies page data or rewrites a response.
const base = 'https://staccs-qwencoin-browser.static.hf.space/'
const revision = '2ed0e3728988ce1ff30962d1c2b85adf1ee50c54'
const pins = {
  "web/public-mine.html": "6ea955b4ed70ed666d9b3b021c46024e047c1e49f039a5fdecf73461101b2831",
  "web/public-mine.css": "8cac9d276aa1a0789b9e46616c3c9d14db61263c24c8ee1b0c82d04d570a5ceb",
  "web/public-mine.js": "980ae5a10b3b7b6adadbe292cbf1e0c3ff101f1e4bf104277395dcb8921df912",
  "web/public-reorg.html": "bb22895655ed15e8923d1a5d85294e1a7aaecb33d1a9f6de03e3f3601f180c4a",
  "web/public-reorg.js": "7ae71e4878360d2250465ef2e3c7d9068cca3ef14e6a01a6de34c204628c8c29",
  "web/static-config.js": "8922c40f36088dc6540887f4f76a0a6d2e5de8230bcfe95b7aade468a3c7460a",
  "web/qwen-kernels.js": "be21aa89985b8c1f07dc6852f39f8a9aa1f245b0ce03258d95cf585d147cc14b",
  "web/qwen-kernels.wasm": "18d5f6d69b550f1e8c973f3bac3198f5c96ffef19e429c5d55a35f5c22d85ae7",
  "web/regtest-headers.js": "2d90705c6a9647a88859931dc9c59dfe00256b9aeb409a4dcc6db3a287ea4e1a",
  "web/regtest-blocks.js": "8b9e299607edac36b58da22769c657c71a13a3c216cda4350c4f47fc50b19b3d",
  "web/regtest-utxo.js": "becd56d58e5c234bf62ea144b2c53b60dd949a0908f865e49974914c76902c44",
  "web/regtest-miner.js": "c697f109c94e1d9a6968adfd74a52dee38e60bc7432b7e610415fad6d4309938",
  "web/signed-utxo.js": "1b326ac5a98a23272208742b17df06981b2b20c19c763c55a71c78d49314babb",
  "web/regtest-reorg.js": "43bb22a6b4e397b9390df4b8e572a08819c60d15d47656d59d1e56eeedc43f43",
  "web/demo/regtest-fork.json": "c0060165cbe2f2d871e98715b43da3f04e62e8ee6cdd82cf399731020acc3af3",
  "native-script/transaction-multiarch/manifest.json": "210cf47cf86ea386e036cc4d643e7b1414cc1afab3c648cd49f7fa949e44f4c6",
  "native-script/transaction-multiarch/vectors.json": "60aebbd5f4e3366aa6fcaf545dd8ec22eb65e7951e17caf156344811bd660bb9",
  "native-script/transaction-multiarch/qwen-transaction.js": "552118df321b24ebcfb4e53e83cfe3defb378ea50057fa9f6022f516d7449040",
  "native-script/transaction-multiarch/qwen-transaction.wasm.b64": "4dbd7ba112b6246e80303b99551bb8f24c33c6b40ad3c8768d275c848adf597c"
}
const genesis = '0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206'
const digest = b => createHash('sha256').update(b).digest()
const sha256 = b => digest(b).toString('hex')
const hashID = b => digest(digest(b)).reverse().toString('hex')
const check = (ok, label) => { if (!ok) throw new CheckFailed(label) }
class CheckFailed extends Error {}
const reason = e => e instanceof CheckFailed ? e.message : e?.name === 'TimeoutError'
  ? 'timeout' : (String(e?.message).match(/net::ERR_[A-Z0-9_]+/) || ['browser operation failed'])[0]

const report = { base, revision, at: new Date().toISOString(), browser: null, routes: [], ok: false }

// Intercept the real Chromium network load before each request, including redirects.
// Permit only pinned regtest code, WASM, CSS, and the bundled public signed fixture.
async function enforce(page, tag, result) {
  const cdp = await page.context().newCDPSession(page)
  const required = Object.keys(pins).filter(p => tag === 'mine'
    ? !/reorg|native-script|signed-utxo|demo/.test(p)
    : !/public-mine\.(html|js)|regtest-miner|static-config/.test(p))
  const assets = new Map(required.map(p => [base+p,p]))
  await page.context().routeWebSocket('**/*', socket => {
    result.failures.push('websocket blocked')
    return socket.close()
  })
  cdp.on('Fetch.requestPaused', async event => {
    const {requestId, request, responseStatusCode, responseErrorReason} = event
    const path = assets.get(request.url)
    try {
      // Blob loader and in-memory WASM come from the signed-demo verifier.
      if (!/^(blob:|data:)/.test(request.url)) {
        if (!path || request.method !== 'GET') {
          result.blocked++
          if (request.url !== base+'favicon.ico') result.failures.push('unexpected request blocked')
          return await cdp.send('Fetch.failRequest',{requestId,errorReason:'BlockedByClient'})
        }
        if (responseStatusCode !== undefined || responseErrorReason) {
          if (path === 'web/qwen-kernels.wasm' && responseStatusCode === 302 && request.url === base+path) {
            const location = event.responseHeaders.find(h=>h.name.toLowerCase()==='location')?.value
            const cdn = new URL(location)
            check(cdn.protocol === "https:" && /^[a-z]+\.aws\.cdn\.hf\.co$/.test(cdn.hostname), "unexpected WASM host")
            assets.set(cdn.href,path)
            return await cdp.send('Fetch.continueRequest',{requestId})
          }
          check(responseStatusCode === 200 && !responseErrorReason, path+' HTTP '+(responseStatusCode || 'failure'))
          const raw = await cdp.send('Fetch.getResponseBody',{requestId})
          const bytes = Buffer.from(raw.body, raw.base64Encoded ? 'base64' : 'utf8')
          let content = bytes
          if (path.endsWith('.html') && bytes.toString().startsWith('<script>window.huggingface=')) {
            // HF prepends its public runtime configuration and four social meta tags.
            const start = bytes.indexOf('<!doctype html>')
            check(start > 0 && start < 4096, 'unexpected host prefix')
            const prefix = bytes.subarray(0,start).toString()
            const match = /^<script>window\.huggingface=\{variables:(\{[^<>]+\})\};<\/script>(?:<meta (?:property|name)="[^"<>]+" content="[^"<>]*">){4}$/.exec(prefix)
            check(match && Object.values(JSON.parse(match[1])).every(x=>typeof x==='string'), 'unexpected host metadata')
            content = bytes.subarray(start)
            result.hostPrefixBytes = start
          }
          result.sha256[path] = sha256(content)
          check(result.sha256[path] === pins[path], path+' pin mismatch')
        }
      }
      await cdp.send('Fetch.continueRequest',{requestId})
    } catch (e) {
      result.failures.push(reason(e))
      await cdp.send('Fetch.failRequest',{requestId,errorReason:'BlockedByClient'}).catch(()=>{})
    }
  })
  await cdp.send('Network.enable')
  await cdp.send('Network.setCacheDisabled',{cacheDisabled:true})
  await cdp.send('Fetch.enable',{patterns:[
    {urlPattern:'*',requestStage:'Request'}, {urlPattern:'*',requestStage:'Response'}
  ]})
  return required
}

async function mine(page) {
  await page.waitForFunction(() => window.qwenRetailError || !document.querySelector('#mine-button').disabled)
  check(await page.evaluate(() => window.QWEN_STATIC_DEMO === true && window.qwenRetailReady.then(Boolean)), 'isolated miner unavailable')
  check(await page.locator('#mine-status').innerText() === 'Local test chain. No monetary rewards.', 'missing test disclosure')
  await page.getByRole('button',{name:'Mine',exact:true}).click()
  await page.waitForFunction(() => window.qwenRetailError || window.qwenRetailMined)
  const r = await page.evaluate(() => window.qwenRetailMined)
  check(r?.height === 1 && r.network === 'isolated-regtest' && r.pow === 'SHA256d' && r.productionQwork === false, 'invalid test chain')
  check(r.attempts > 0 && r.attempts <= 10000 && r.nonce === r.attempts - 1, 'attempt budget')
  const block = Buffer.from(r.blockHex,'hex'), h = block.subarray(0,80)
  check(h.toString('hex') === r.headerHex && hashID(h) === r.hash, 'header hash mismatch')
  check(Buffer.from(h.subarray(4,36)).reverse().toString('hex') === genesis, 'wrong parent')
  check(h.readUInt32LE(72) === 0x207fffff && BigInt('0x'+r.hash) <= (0x7fffffn<<232n), 'regtest target mismatch')
  check(block[80] === 1 && hashID(block.subarray(81)) === r.coinbaseTxid &&
    Buffer.from(h.subarray(36,68)).reverse().toString('hex') === r.coinbaseTxid, 'coinbase merkle mismatch')
  check(r.snapshot?.tip === r.hash && r.snapshot.height === 1 && r.snapshot.coins.length === 1, 'UTXO tip mismatch')
  check(await page.locator('#mined').getAttribute('title') === r.hash &&
    await page.locator('#mined').innerText() === r.hash.slice(0,8)+'…', 'UI hash mismatch')
  return {network:r.network,pow:r.pow,height:r.height,hash:r.hash,blockSha256:sha256(block),
          coinbaseTxid:r.coinbaseTxid,nonce:r.nonce,attempts:r.attempts}
}

async function reorg(page) {
  check(await page.locator('#status').innerText() === 'Bundled signed test chain. Validated on your device.', 'missing fixture disclosure')
  await page.getByRole('button',{name:'Reorg',exact:true}).click()
  await page.waitForFunction(() => window.qwenPublicReorgError || window.qwenPublicReorgResult)
  const r = await page.evaluate(() => window.qwenPublicReorgResult)
  check(r?.accepted && r.height === 103 && r.commonAncestor === 101 && r.rolledBack === 1 && r.applied === 2 &&
    r.chainwork === '206' && r.tip === '35f217801be67e594414538e9bce37ca43061334f69faf763f8d4927ffb80b7e', 'fork selection failed')
  check(await page.locator('#original.detached').isVisible() && await page.locator('#stronger.accepted').isVisible() &&
    await page.locator('#status').innerText() === 'Verified: one block replaced by two.' &&
    await page.locator('#run').innerText() === 'Replay', 'fork UI mismatch')
  return {network:'bundled-regtest',oldHeight:r.commonAncestor+r.rolledBack,
          oldFixtureTip:'657eeffeb724aeb86aae961e1a375c797b08df1f6c073f6533eb14fdb4829b76', ...r}
}

async function run(browser,tag,action) {
  const result = {route:'web/public-'+tag+'.html',sha256:{},blocked:0,failures:[],ok:false}
  report.routes.push(result)
  const ctx = await browser.newContext({serviceWorkers:'block',acceptDownloads:false})
  try {
    const page = await ctx.newPage()
    page.on('pageerror',()=>result.failures.push('page error'))
    page.setDefaultTimeout(30000)
    const required = await enforce(page,tag,result)
    result.stage = 'navigation'
    const response = await page.goto(base+result.route,{waitUntil:'load'})
    check(response?.status() === 200 && page.url() === base+result.route,'route failed')
    check(await page.locator('small').innerText() === 'REGTEST','not regtest')
    check(result.failures.length === 0, 'unverified page')
    result.stage = tag
    result.outcome = await action(page)
    for (const path of required) check(result.sha256[path] === pins[path],path+' absent')
    result.ok = result.failures.length === 0
    result.stage = 'done'
  } catch (e) { result.failures.push(reason(e)) }
  finally { await ctx.close() }
}

let browser
try {
  check(process.env.CHROME, 'CHROME required')
  browser = await chromium.launch({executablePath:process.env.CHROME,headless:true,
    args:['--disable-background-networking','--no-first-run','--disk-cache-size=1048576','--disable-extensions']})
  report.browser = browser.version()
  await run(browser,'mine',mine)
  await run(browser,'reorg',reorg)
  report.ok = report.routes.every(r=>r.ok)
} catch (e) { report.failure = reason(e) }
finally { await browser?.close().catch(()=>{}) }
console.log(JSON.stringify(report))
if (!report.ok) process.exitCode = 1
