"use strict";
// ASTRA-E2EE-1 browser client. No analytics, external imports, dynamic markup, or plaintext network fields.
const te = new TextEncoder(), td = new TextDecoder("utf-8", {fatal:true});
const $ = id => document.getElementById(id), subtle = crypto.subtle, PROTOCOL = "ASTRA-E2EE-1";
const HDR = ["room","epoch","membership","sender","mid","ephemeral","nonce"];
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
const hex = a => Array.from(new Uint8Array(a), x => x.toString(16).padStart(2,"0")).join("");
const b64 = a => btoa(String.fromCharCode(...new Uint8Array(a))).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");

function req(test, code) { if (!test) throw new Error(code); }
function unhex(x,n) {
  req(typeof x==="string" && x.length===2*n && /^[\da-f]+$/.test(x),"Invalid identifier");
  return Uint8Array.from(x.match(/../g),y=>Number.parseInt(y,16));
}
function unb64(x,lo,hi=lo) {
  req(typeof x==="string" && x.length<=2*hi && /^[\w-]+$/.test(x),"Bad encoding");
  let a=Uint8Array.from(atob(x.replaceAll("-","+").replaceAll("_","/")),y=>y.charCodeAt(0));
  req(a.length>=lo && a.length<=hi && b64(a)===x,"Bad encoding");return a;
}
function int(x,low=0,high=Number.MAX_SAFE_INTEGER){req(Number.isSafeInteger(x)&&x>=low&&x<=high,"Bad sequence");return x;}
function canonical(v){
  if(v===null||typeof v==="boolean"||Number.isSafeInteger(v))return JSON.stringify(v);
  if(typeof v==="string"){req(/^[\x20-\x7e]*$/.test(v),"Wire field is not ASCII");return JSON.stringify(v);}
  if(Array.isArray(v))return "["+v.map(canonical).join(",")+"]";
  if(v&&Object.getPrototypeOf(v)===Object.prototype)return "{"+Object.keys(v).sort().map(k=>canonical(k)+":"+canonical(v[k])).join(",")+"}";
  throw new Error("Invalid wire value");
}
function keys(o,...fs){
  req(o&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===fs.length&&fs.every(k=>Object.hasOwn(o,k)),"Unexpected fields");
}
const tag=(kind,v)=>te.encode(PROTOCOL+"/"+kind+"\x00"+canonical(v));
const digest=async x=>hex(await subtle.digest("SHA-256",te.encode(canonical(x))));
const sign=async(k,p,v)=>b64(await subtle.sign("Ed25519",k,tag(p,v)));
async function verify(k,p,v,s){
  const pub=await subtle.importKey("raw",unhex(k,32),"Ed25519",false,["verify"]);
  req(await subtle.verify("Ed25519",pub,unb64(s,64),tag(p,v)),"Invalid signature");
}
async function verifyCard(c){
  keys(c,"id","x","sig"); req(hex(unhex(c.x,32))!=="0".repeat(64),"Invalid contact key");
  await verify(c.id,"contact",{id:c.id,x:c.x},c.sig);return c;
}
async function verifyMembership(o){
  keys(o,"body","sig");const m=o.body; keys(m,"room","kind","owner","epoch","prev","members");
  unhex(m.room,16);unhex(m.owner,32);int(m.epoch,1,128); req(["dm","group"].includes(m.kind),"Invalid room kind");
  if(m.epoch===1)req(m.prev===null,"Invalid initial epoch");else unhex(m.prev,32);
  req(Array.isArray(m.members)&&m.members.length>=2&&m.members.length<=16,"Invalid roster");
  for(const c of m.members)await verifyCard(c);
  const ids=m.members.map(c=>c.id);
  req(ids.every((x,i)=>i===0||x>ids[i-1])&&new Set(m.members.map(c=>c.x)).size===ids.length&&ids.includes(m.owner),"Invalid roster");
  if(m.kind==="dm")req(ids.length===2&&m.epoch===1,"Invalid DM");
  await verify(m.owner,"membership",m,o.sig);return m;
}
async function verifyMessage(o){
  keys(o,"body","sig");const m=o.body;keys(m,...HDR,"wrap","ciphertext");
  unhex(m.room,16);int(m.epoch,1,128);unhex(m.membership,32);unhex(m.sender,32);unhex(m.mid,16);
  req(hex(unhex(m.ephemeral,32))!=="0".repeat(64),"Invalid ephemeral key");unb64(m.nonce,12);unb64(m.ciphertext,16,4112);
  req(Array.isArray(m.wrap)&&m.wrap.length>=2&&m.wrap.length<=16,"Invalid wraps");
  for(const w of m.wrap){keys(w,"id","nonce","key");unhex(w.id,32);unb64(w.nonce,12);unb64(w.key,48);}
  await verify(m.sender,"message",m,o.sig);return m;
}
async function keyFrom(privateKey,other,hd,peer){
  const pub=await subtle.importKey("raw",unhex(other,32),"X25519",false,[]);
  const shared=await subtle.deriveBits({name:"X25519",public:pub},privateKey,256);
  const km=await subtle.importKey("raw",shared,"HKDF",false,["deriveBits"]);
  return subtle.deriveBits({name:"HKDF",hash:"SHA-256",salt:unhex(hd.membership,32),
    info:tag("key-derivation",{header:hd,peer})},km,256);
}
async function cipher(method,key,iv,aad,msg) {
  const ck=await subtle.importKey("raw-secret",key,"ChaCha20-Poly1305",false,[method]);
  return subtle[method]({name:"ChaCha20-Poly1305",iv,additionalData:aad},ck,msg);
}
async function encrypt(id,s,text){
  const m=s.body, bytes=te.encode(text); req(bytes.length>0&&bytes.length<=4096,"Message must be 1–4,096 UTF-8 bytes");
  const e=await subtle.generateKey("X25519",false,["deriveBits"]), raw=rnd(32);
  const hd={room:m.room,epoch:m.epoch,membership:await digest(s),sender:id.card.id,mid:hex(rnd(16)),
    ephemeral:hex(await subtle.exportKey("raw",e.publicKey)),nonce:b64(rnd(12))};
  const wrap=[];
  for(const c of m.members){
    const wk=await keyFrom(e.privateKey,c.x,hd,c.id),n=rnd(12);
    wrap.push({id:c.id,nonce:b64(n),key:b64(await cipher("encrypt",wk,n,tag("wrap",{header:hd,peer:c.id}),raw))});
  }
  const body={...hd,wrap,ciphertext:b64(await cipher("encrypt",raw,unb64(hd.nonce,12),tag("content",hd),bytes))};
  return {body,sig:await sign(id.sign,"message",body)};
}
async function decrypt(id,m,s,statementHash){
  const ms=s.body, ids=ms.members.map(c=>c.id), p=id.card.id;
  const hd=Object.fromEntries(HDR.map(k=>[k,m[k]]));
  req(m.room===ms.room&&m.epoch===ms.epoch&&m.membership===statementHash&&ids.includes(m.sender)
    &&m.wrap.length===ids.length&&m.wrap.every((w,i)=>w.id===ids[i]),"Unverified message roster");
  const own=m.wrap[ids.indexOf(p)];req(own&&own.id===p,"No message key for this identity");
  const wk=await keyFrom(id.box,m.ephemeral,hd,p);
  const key=await cipher("decrypt",wk,unb64(own.nonce,12),tag("wrap",{header:hd,peer:p}),unb64(own.key,48));
  return td.decode(await cipher("decrypt",key,unb64(hd.nonce,12),tag("content",hd),unb64(m.ciphertext,16,4112)));
}
function openDB(){
  return new Promise((resolve,reject)=>{
    const r=indexedDB.open("astra-e2ee-web-v1",1);
    r.onupgradeneeded=()=>r.result.createObjectStore("entries");
    r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error);
  });
}
function dbOp(db,op,k,v){
  return new Promise((resolve,reject)=>{
    const tx=db.transaction("entries",op==="get"?"readonly":"readwrite"), st=tx.objectStore("entries");
    const r=(op==="get")?st.get(k):st[op](v,k);
    tx.oncomplete=()=>resolve(r.result);
    tx.onabort=()=>reject(tx.error);
  });
}
async function identity(db){
  const existing=await dbOp(db,"get","identity");if(existing)return existing;
  const a=await subtle.generateKey("Ed25519",false,["sign","verify"]),b=await subtle.generateKey("X25519",false,["deriveBits"]);
  const core={id:hex(await subtle.exportKey("raw",a.publicKey)),x:hex(await subtle.exportKey("raw",b.publicKey))};
  const value={card:{...core,sig:await sign(a.privateKey,"contact",core)},sign:a.privateKey,box:b.privateKey};
  try{await dbOp(db,"add","identity",value);return value;}
  catch(error){if(error?.name==="ConstraintError")return dbOp(db,"get","identity");throw error;}
}
async function relayInfo(){
  const r=await fetch("/v1/relay-info",{cache:"no-store",credentials:"omit",redirect:"error"});
  req(r.ok,"Relay unavailable");const a=await r.json();keys(a,"audience","protocol");unhex(a.audience,16);
  req(a.protocol===PROTOCOL,"Wrong protocol");return a.audience;
}
async function call(op,body){
  const r={actor:app.id.card.id,aud:app.aud,nonce:hex(rnd(16)),ts:Math.floor(Date.now()/1000),op,body};
  const response=await fetch("/v1/mailbox",{method:"POST",cache:"no-store",credentials:"omit",redirect:"error",
    headers:{"Content-Type":"application/json"},body:canonical({...r,sig:await sign(app.id.sign,"request",r)})});
  const content=await response.json();req(response.ok,typeof content.error==="string"?content.error:"Relay unavailable");return content;
}
const app={active:null,memory:new Map(),state:{pins:{},rooms:{}}};
const state=()=>app.state, save=()=>dbOp(app.db,"put","state",state());
function peers(){return Object.values(state().pins).filter(p=>p.id!==app.id.card.id).sort((a,b)=>a.id.localeCompare(b.id));}
const short=(id)=>id.slice(0,10), current=r=>r.chain.at(-1);
function roomName(r){return (r.kind==="dm"?"DM":"Group")+" · "+short(r.room);}
function notice(t){$("state").textContent=t;}
function roomNotice(t){$("room-status").textContent=t;}
function node(parent,tag,text){const n=document.createElement(tag);n.textContent=text;parent.append(n);return n;}
function options(form,include){
  form.replaceChildren();
  for(const p of peers()){const el=node(form,"option",short(p.id));el.value=p.id;el.selected=include.has(p.id);}
}
function membershipIds(r){return new Set(current(r)?.body.members.map(c=>c.id)??[]);}
function render(){
  const contactKey=peers().map(p=>p.id).join("/");
  if(app.peerView!==contactKey){
    const pins=$("peers");pins.replaceChildren();
    for(const p of peers())node(pins,"li",short(p.id));
    options($("invitees"),new Set([...$("invitees").selectedOptions].map(x=>x.value)));
    app.peerView=contactKey;
  }
  const list=$("rooms"),roomKey=Object.keys(state().rooms).join("/");
  if(app.roomView!==roomKey){
    list.replaceChildren();
    for(const r of Object.values(state().rooms)){
      const b=node(list,"button",roomName(r));b.type="button";b.dataset.room=r.room;
      b.onclick=()=>action(async()=>{app.active=r.room;render();await sync(r);});
    }
    app.roomView=roomKey;
  }
  for(const b of list.querySelectorAll("button")) b.setAttribute("aria-current",String(app.active===b.dataset.room));
  const r=state().rooms[app.active];
  $("title").textContent=r?roomName(r):"Select or create a chat";
  $("room-tools").hidden=!r;
  $("compose").hidden=!r;
  $("manage").hidden=!r||r.owner!==app.id.card.id||r.kind!=="group";
  $("invitation").value=r?JSON.stringify({room:r.room,owner:r.owner,kind:r.kind,genesis:r.genesis}):"";
  const rs=$("roster");
  if(r&&rs.dataset.room!==r.room) {rs.dataset.room=r.room; options(rs,membershipIds(r));}
  else if(r&&rs.options.length!==peers().length)options(rs,new Set([...rs.selectedOptions].map(o=>o.value)));
  const msg=$("messages");msg.replaceChildren();
  if(r){
    for(const m of app.memory.get(r.room)?.messages??[]){
      const li=node(msg,"li","");const who=node(li,"strong",m.sender===app.id.card.id?"You":short(m.sender));
      who.dataset.sender=m.sender;node(li,"span","  "+m.text);
    }
    $("compose").hidden=r.disabled===true||r.chain.length===0;
  }
}
async function publish(r,ids){
  req(r.owner===app.id.card.id,"Only the room owner can change membership");
  const unique=[...new Set([r.owner,...ids])].sort();
  req(unique.length>=2&&unique.length<=16,"Choose 1–15 trusted participants");
  if(r.kind==="dm")req(unique.length===2&&r.chain.length===0,"A DM has exactly one peer");
  const m={room:r.room,owner:r.owner,kind:r.kind,epoch:r.chain.length+1,prev:r.hashes.at(-1)??null,
    members:unique.map(p=>{req(Object.hasOwn(state().pins,p),"Pin each contact first");return state().pins[p];})};
  const s={body:m,sig:await sign(app.id.sign,"membership",m)};
  const h=await digest(s), ack=await call("membership",s);
  keys(ack,"room","epoch","membership");
  req(ack.room===r.room&&ack.epoch===m.epoch&&ack.membership===h,"Unverified membership receipt");
  if(!r.genesis)r.genesis=h;
  r.chain.push(s);r.hashes.push(h);await save();
}
async function sync(r){
  const mem=app.memory.get(r.room)??{cursor:0,seen:new Set(),messages:[]};
  app.memory.set(r.room,mem);
  let raw;
  try {
    for(let i=0;i<17;i++){
      raw=await call("inbox",{room:r.room,after:mem.cursor,limit:16,epoch_after:r.chain.length});
      keys(raw,"epoch","history","messages","next");
      int(raw.epoch,Math.max(1,r.chain.length),128);
      req(Array.isArray(raw.history)&&raw.history.length<=8&&Array.isArray(raw.messages)&&raw.messages.length<=16,"Invalid inbox");
      const chain=[...r.chain], hashes=[...r.hashes];
      for(const s of raw.history){
        const m=await verifyMembership(s), hash=await digest(s);
        req(m.room===r.room&&m.kind===r.kind&&m.owner===r.owner&&m.epoch===chain.length+1
          &&m.prev===(hashes.at(-1)??null)&&(chain.length>0||r.genesis===hash),"Unverified membership chain");
        req(m.members.every(c=>Object.hasOwn(state().pins,c.id)&&state().pins[c.id].x===c.x),"Pin the new members’ contact cards before syncing");
        if(r.kind==="dm")req(m.members.every(c=>c.id===app.id.card.id||c.id===r.owner),"Unverified DM peer");
        chain.push(s);hashes.push(hash);
      }
      req(chain.length<=raw.epoch&& (chain.length===raw.epoch || (chain.length>r.chain.length&&raw.messages.length===0)),"Incomplete membership");
      if(chain.length>r.chain.length){r.chain=chain;r.hashes=hashes;await save();}
      if(chain.length===raw.epoch)break;
    }
    req(r.chain.length===raw.epoch&&membershipIds(r).has(app.id.card.id),"Current membership required");
    r.disabled=false;let cursor=mem.cursor;
    let rejected=0, rows=[];
    for(const row of raw.messages){
      keys(row,"seq","message");cursor=int(row.seq,cursor+1);
      try{
        const v=await verifyMessage(row.message);int(v.epoch,1,r.chain.length);req(v.room===r.room,"Wrong room");
        if(!mem.seen.has(v.mid)){
          const text=await decrypt(app.id,v,r.chain[v.epoch-1],r.hashes[v.epoch-1]);
          rows.push({mid:v.mid,sender:v.sender,text});
        }
      }catch (_){rejected++;} // An invalid ciphertext is never displayed or allowed to jam later deliveries.
    }
    req(raw.next===cursor,"Invalid relay cursor");
    for(const row of rows){if(!mem.seen.has(row.mid))mem.messages.push(row);mem.seen.add(row.mid);}
    mem.cursor=cursor;mem.messages=mem.messages.slice(-256);
    if(app.active===r.room){
      roomNotice(rejected?rejected+" invalid envelope(s) ignored":("Verified epoch "+r.chain.length));
      render();
    }
  } catch(error) {
    r.disabled=true; // relay or contact error is fail-closed; never wrap under unverified roster.
    if(app.active===r.room){render();roomNotice(String(error.message));}
    throw error;
  }
}
let queue=Promise.resolve();
function action(f,quiet=false){
  const job=queue.then(f);
  queue=job.catch(e=>{if(!quiet)notice(e.message);});
  return queue;
}
function form(id,f){$(id).onsubmit=e=>{e.preventDefault();action(f);};}
function selected(id){return [...$(id).selectedOptions].map(o=>o.value);}
async function startup(){
  // Fail closed if this browser does not offer all native cryptographic primitives.
  await cipher("encrypt",new Uint8Array(32),new Uint8Array(12),new Uint8Array(),new Uint8Array());
  req(isSecureContext,"This chat needs a secure browser context");
  app.db=await openDB();app.aud=await relayInfo();app.id=await identity(app.db);
  app.state=await dbOp(app.db,"get","state")??{pins:{},rooms:{}};
  req(!state().audience||state().audience===app.aud,"Relay identity changed for this origin");
  state().audience=app.aud;
  state().pins[app.id.card.id]=app.id.card;await save();
  $("identity").value=JSON.stringify(app.id.card);
  form("pin-form",async()=>{
    const c=await verifyCard(JSON.parse($("contact").value));const old=state().pins[c.id];
    req(!old||old.x===c.x,"Key changed. Verify independently.");state().pins[c.id]=c;await save();
    $("contact").value="";render();notice("Contact trusted");
  });
  form("create-form",async()=>{
    const r={room:hex(rnd(16)),owner:app.id.card.id,kind:$("kind").value,genesis:null,chain:[],hashes:[]};
    await publish(r,selected("invitees"));state().rooms[r.room]=r;await save();app.active=r.room;notice("Chat created");render();await sync(r);
  });
  form("join-form",async()=>{
    const x=JSON.parse($("invite").value);keys(x,"room","owner","kind","genesis");
    unhex(x.room,16);unhex(x.owner,32);unhex(x.genesis,32);
    req(["dm","group"].includes(x.kind)&&Object.hasOwn(state().pins,x.owner)&&x.owner!==app.id.card.id,"Pin the room owner before joining");
    const old=state().rooms[x.room];
    const r=old??{...x,chain:[],hashes:[]};
    if(old)req(["owner","kind","genesis"].every(k=>r[k]===x[k]),"Invitation changed");
    app.active=r.room;state().rooms[r.room]=r;await save();render();await sync(r);$("invite").value="";notice("Chat joined");
  });
  form("manage-form",async()=>{
    const r=state().rooms[app.active];await sync(r);await publish(r,selected("roster"));
    await sync(r);notice("Group updated");
  });
  form("compose",async()=>{
    const r=state().rooms[app.active];req(r,"Select a room");const text=$("draft").value;
    await sync(r);const s=current(r);req(s,"Synchronize the current group first");
    const consent=await call("send_ready",{room:r.room,epoch:s.body.epoch,membership:r.hashes.at(-1)});
    keys(consent,"ready");req(consent.ready===true,"Room is not ready to send");
    const envelope=await encrypt(app.id,s,text);
    const ack=await call("send",envelope);keys(ack,"seq","mid");
    req(ack.mid===envelope.body.mid,"Unverified send receipt");int(ack.seq,1);
    $("draft").value="";await sync(r);notice("Encrypted message submitted");
  });
  $("copy-contact").onclick=()=>action(async()=>navigator.clipboard.writeText($("identity").value));
  $("copy-invite").onclick=()=>action(async()=>navigator.clipboard.writeText($("invitation").value));
  render();notice("Private keys stay in this browser");
  let idle=true;
  setInterval(()=>{
    const r=state().rooms[app.active];
    if(!r||!idle)return;
    idle=false;action(()=>sync(r),true).finally(()=>{idle=true;});
  },2600);
}
startup().catch(e=>notice("Chat unavailable: "+e.message));
