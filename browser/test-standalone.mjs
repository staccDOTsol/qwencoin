import {chromium} from "playwright-core"
import {readFileSync} from "node:fs"
import {resolve} from "node:path"
import {pathToFileURL} from "node:url"
import assert from "node:assert/strict"

const [html,png,results] = process.argv.slice(2)
const expected = JSON.parse(readFileSync(results)).live
const browser = await chromium.launch({executablePath:process.env.CHROME,headless:true})
const ctx = await browser.newContext({viewport:{width:375,height:800}})
const errors = []
ctx.on("page",page => page.on("pageerror",e => errors.push(e.message)))
ctx.on("request",r => {if (r.url().startsWith("http")) errors.push("Unexpected network request")})
const source = await ctx.newPage()
const wait = async (page,status) => {
  await page.waitForFunction(s => document.querySelector("#state").textContent === s ||
    !document.querySelector("#notice").hidden, status,{timeout:15000})
  assert.equal(await page.textContent("#state"),status,await page.textContent("#notice"))
  assert.equal(await page.textContent("#hash"),expected.hash)
}
try {
  await source.goto(pathToFileURL(resolve(html)).href)
  await wait(source,"Verified")
  const open = ctx.waitForEvent("page")
  await source.click("#sync")
  const peer = await open
  await peer.waitForLoadState()
  await wait(peer,"Synced")
  await wait(source,"Synced")
  assert.equal(await peer.textContent("#rtc"),expected.height+" received")
  assert.equal(await source.textContent("#rtc"),expected.height+" confirmed")
  const bad = readFileSync(png)
  bad[bad.length-20] ^= 1
  await source.setInputFiles("#file",{name:"bad.png",mimeType:"image/png",buffer:bad})
  await source.waitForSelector("#notice")
  assert.match(await source.textContent("#notice"),/checksum failed/)
  await source.setInputFiles("#file",png)
  await wait(source,"Verified")
  assert.deepEqual(errors,[])
  console.log(JSON.stringify({browser:browser.version(),verified:expected,webrtc:true,corruptRejected:true,restored:true,httpRequests:0}))
} catch (e) {
  for (const p of ctx.pages()) console.error((await p.locator("main").innerText()).slice(0,320))
  console.error(errors)
  throw e
} finally {await browser.close()}
