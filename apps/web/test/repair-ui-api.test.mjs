import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import ts from "typescript";
const source = await readFile(new URL("../src/api.ts", import.meta.url), "utf8");
const { outputText } = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2023, module: ts.ModuleKind.ESNext } });
const { ApiClient, ApiError, ContextChangedError } = await import("data:text/javascript;base64," + Buffer.from(outputText).toString("base64"));
const original = globalThis.fetch;

test("reauth challenge emits metadata only and never replays sensitive writes", async () => {
  const client = new ApiClient(); client.setCsrf("test-only-csrf");
  const events = []; let calls = 0;
  const unsubscribe = client.subscribeSecurity(event => events.push(event));
  globalThis.fetch = async () => { calls++; return new Response(JSON.stringify({request_id:"challenge-1",error:{code:"REAUTH_REQUIRED",message:"请重新验证"}}),{status:428}); };
  try {
    await assert.rejects(client.request("/api/v1/me/grants/grant-1/revoke",{method:"POST",body:{sensitive:"must-not-be-retained"}}), e => e instanceof ApiError && e.code === "REAUTH_REQUIRED");
    assert.equal(calls,1); assert.equal(events.length,1);
    assert.deepEqual(events[0],{type:"reauth-required",requestId:"challenge-1"});
    assert.doesNotMatch(JSON.stringify(events),/sensitive|must-not-be-retained/);
    unsubscribe(); client.reset(); assert.equal(events.length,1);
  } finally { globalThis.fetch = original; }
});

test("204 revocation is server confirmation, not an invalid JSON response",async()=>{
  const client = new ApiClient(); client.setCsrf("test");
  globalThis.fetch = async()=>new Response(null,{status:204,headers:{"x-request-id":"revoke-1"}});
  try { const result=await client.request("/api/v1/me/sessions/id/revoke",{method:"POST"}); assert.equal(result.request_id,"revoke-1"); assert.equal(result.data,undefined); } finally {globalThis.fetch=original;}
});

test("identity reset aborts body reads and never opens a stale challenge",async()=>{
  const client=new ApiClient(); const events=[]; client.subscribeSecurity(e=>events.push(e));
  let finish; let signal;
  globalThis.fetch=async(_,options)=>{signal=options.signal; return {ok:false,status:428,json:()=>new Promise(resolve=>finish=resolve)};};
  try { const pending=client.request("/api/v1/me"); await Promise.resolve(); client.reset(); assert.equal(signal.aborted,true); finish({request_id:"stale",error:{code:"REAUTH_REQUIRED"}}); await assert.rejects(pending,ContextChangedError); assert.deepEqual(events,[{type:"reset"}]); } finally {globalThis.fetch=original;}
});
test("same-origin clients reject browser-normalized backslash network paths",async()=>{const client=new ApiClient();let calls=0;globalThis.fetch=async()=>{calls++;return new Response(null,{status:204});};try{await assert.rejects(client.request("/\\external.test/api"));await assert.rejects(client.blob("/\\external.test/content"));assert.equal(calls,0);}finally{globalThis.fetch=original;}});

test("download challenge emits once and stale response bodies cannot trigger it",async()=>{const client=new ApiClient();const events=[];client.subscribeSecurity(event=>events.push(event));let finish;globalThis.fetch=async()=>({ok:false,status:428,json:()=>new Promise(resolve=>finish=resolve)});try{const pending=client.blob("/api/v1/downloads/id/content");await Promise.resolve();client.reset();finish({error:{code:"REAUTH_REQUIRED"}});await assert.rejects(pending,ContextChangedError);assert.deepEqual(events,[{type:"reset"}]);}finally{globalThis.fetch=original;}});

