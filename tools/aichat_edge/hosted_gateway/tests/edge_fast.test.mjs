import {test} from 'node:test';
import assert from 'node:assert/strict';
import {openAIStream,quickChat,FAST} from '../edge_worker/src/fast-chat.js';
import worker from '../edge_worker/src/worker.js';
const stream = raw => new ReadableStream({start(c){for (const b of new TextEncoder().encode(raw)) c.enqueue(Uint8Array.of(b)); c.close()}});
const data = 'data: {"response":"<thi"}\n\ndata: {"response":"nk>hidden</think>"}\n\ndata: {"response":"🪐"}\n\ndata: [DONE]\n\n';
const req={model:'aichat/auto',fast:true,stream:true,messages:[{role:'user',content:'test'}]};
const call=(body=req,h={})=>new Request("https://aichat.fyi/v1/chat/completions",{method:"POST",headers:{"Content-Type":"application/json","X-Qwencoin-Work":"qa:1",...h},body:JSON.stringify(body)});
function setup(ok=true){
 const calls=[];
 return {calls,env:{EDGE_QUOTA:{getByName(name){assert.equal(name,'edge-v1');return {fetch:async(url,opts)=>{calls.push(JSON.parse(opts.body));return Response.json({ok},{status:ok?200:429})}}}},
 AI:{run:async(id,input)=>{calls.push({id,input});return stream(data)}}}};
}
test('limited free Auto strips hidden text and preserves split UTF-8',async()=>{
 const {calls,env}=setup();
 const res=await worker.fetch(call(),env,{});
 assert.equal(res.status,200);assert.equal(res.headers.get("X-Aichat-Resolved-Model"),FAST);
 const text=await res.text();
 assert.match(text,/🪐/);assert.match(text,/\[DONE\]/);assert.doesNotMatch(text,/hidden|think/);
 assert.equal(calls[0].proof,"qa:1");assert(calls[0].neurons>10);
 assert.equal(calls[1].input.max_tokens,512);assert.equal(calls[1].id,FAST);
 assert(!JSON.stringify(calls[1]).includes("qa:1"));
});
test('no named model substitution, community transfer, key use or payment on fast path',async()=>{
 const {env,calls}=setup();
 for(const replacement of [{model:"staccs/anything"},{community:true},{stream:false},{max_tokens:513},{tools:[{}]},{messages:[{role:"user",content:[{}]}]}])
   assert.equal((await quickChat(call(),env,{...req,...replacement})).status,400);
 for(const k of ["Authorization","X-Holosol-Session","X-Payment","Payment-Signature","X-OpenRouter-Key"])
   assert.equal((await worker.fetch(call(req,{[k]:"fixture"}),env,{})).status,400);
 assert.deepEqual(calls,[]);
});
test('quota stops dispatch and truncated SSE is not marked done',async()=>{
 const {env,calls}=setup(false);
 assert.equal((await quickChat(call(),env,req)).status,429);
 assert.equal(calls.length,1);
 await assert.rejects(new Response(openAIStream(stream('data: {"response":"short"}\n\n'))).text(),/Incomplete/);
});

test("only the first visible response increments free Auto use",async()=>{
 let seen=0;
 const count=()=>seen++;
 const read=raw=>new Response(openAIStream(stream(raw),count)).text();
 await read('data: {"response":"  "}\n\ndata: [DONE]\n\n');
 await read('data: {"response":"<think>Wait</think>"}\n\ndata: [DONE]\n\n');
 assert.equal(seen,0);
 await read('data: {"response":"yes"}\n\ndata: {"response":"!"}\n\ndata: [DONE]\n\n');
 assert.equal(seen,1);
});
test("GPU setup shows one copy action only when admission is open",async()=>{
 const lane={enabled:true,auth:"bip340_signed_self_enroll",routing:"explicit_opt_in",signed_hello_required:true,max_workers:1,verified_workers:0};
 const workers=[];
 const env={COMMUNITY_ORIGIN:{getByName:()=>({fetch:async()=>Response.json({ok:true,service:"qwencoin-hosted-gateway",worker_auth:{fail_closed:true,community_lane:lane},pool:{workers}})})}};
 const get=async(e)=>worker.fetch(new Request("https://aichat.fyi/gpu"),e,{});
 const text=await (await get(env)).text();
 assert.equal(text.split("<button").length-1,1);
 assert.match(text,/No automatic payouts/);
 workers.push({});
 assert.doesNotMatch(await (await get(env)).text(),/uvx/);
 assert.equal((await get({})).status,503);
});
