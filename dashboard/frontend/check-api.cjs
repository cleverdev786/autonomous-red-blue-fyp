const {compile, load} = require("./test-support.cjs");
const assert=require("node:assert/strict");

const loaded = {exports: compile("src/api.ts")};

const {requestJson,ApiRequestError}=loaded.exports;
const fails=(kind,promise)=>assert.rejects(promise,e=>e instanceof ApiRequestError && e.kind===kind);
(async()=>{
  global.fetch=async()=>new Response(JSON.stringify({status:"ok"}),{headers:{"content-type":"application/json"}});
  assert.deepEqual(await requestJson("/api/health"),{status:"ok"});
  global.fetch=async()=>new Response("unavailable",{status:503});
  await fails("http",requestJson("/api/red/targets"));
  global.fetch=async()=>Response.json({error:{code:"monitor_not_found"}},{status:404});
  await assert.rejects(requestJson("/api/red/targets"), {status:404,code:undefined});
  await assert.rejects(requestJson("/api/blue/sessions/example/monitoring", {readNotFoundCode:true}),
    {status:404,code:"monitor_not_found"});
  global.fetch=async()=>{throw new TypeError("offline")};
  await fails("network",requestJson("/api/red/targets"));
  global.fetch=async()=>new Response("malformed");
  await fails("schema",requestJson("/api/red/targets"));
  global.fetch=async(_,options)=>new Promise((_,reject)=>options.signal.addEventListener("abort",()=>reject(new DOMException("Aborted","AbortError"))));
  await fails("timeout",requestJson("/api/red/targets",undefined,15));
  const controller=new AbortController();
  const pending=requestJson("/api/red/targets",{signal:controller.signal});
  controller.abort(); await fails("aborted",pending);
  console.log("Request HTTP/network/JSON/timeout/cancellation behavior: PASS");
})().catch(error=>{console.error(error);process.exitCode=1;});
