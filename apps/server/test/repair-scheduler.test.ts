import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { jobFailure, taskView, startJobs } from '../src/jobs.js';
import type { Context } from '../src/types.js';

test('scheduler uses classified PG capacities instead of the single shared running flag', async () => {
  const source = await fs.readFile(new URL('../src/jobs.ts', import.meta.url), 'utf8');
  assert.match(source, /ekg_claim_job_limited/);
  assert.doesNotMatch(source, /let running = false/);
});
test('blocked credentials and pause are not transient retries, unknown error text is never disclosed', () => {
  for (const code of ['STORAGE_PAUSED', 'CREDENTIAL_EXPIRED', 'STORAGE_DAILY_BUDGET_EXCEEDED']) {
    assert.equal(jobFailure({ code }, 1).state, 'blocked');
  }
  assert.equal(jobFailure(new Error('https://cloud.invalid?token=SECRET'), 1).code, 'JOB_FAILED');
  assert.equal(jobFailure({code:'ETIMEDOUT'}, 1).state, 'waiting_retry');
  assert.equal(jobFailure({code:'ETIMEDOUT'}, 3).state, 'needs_attention');
  assert.deepEqual(taskView({kind:'storage.scan',state:'blocked',payload:{secret:'hidden'}}).allowed_actions,['retry','cancel']);
  assert.equal('payload' in taskView({kind:'storage.scan',state:'queued',payload:{secret:'hidden'}}),false);
});

// This is a deterministic runner/admission race unit, not a substitute for PG.
test('stop before a pending admission resolves never dispatches its late claim',async()=>{
 let admit!:(value:any)=>void;const pending=new Promise<any>(resolve=>{admit=resolve;});
 const job={id:'fixture-job',tenant_id:'fixture-tenant',created_by:'fixture-account',kind:'content.parse',state:'running',attempts:1,lease_token:'7',run_after:new Date(0)};
 let handlers=0;const statements:string[]=[];
 const db={query:async(sql:string)=>{statements.push(sql);if(sql.startsWith('SELECT * FROM jobs'))return{rows:[job]};return{rows:[],rowCount:1};}};
 const ctx={pool:{query:async(_sql:string,params:unknown[])=>params[0]==='cpu'?pending:{rows:[]}},tx:async(_actor:unknown,fn:any)=>fn(db),app:{log:{error(){},warn(){}}},content:{runJob:async()=>{handlers++;}}} as unknown as Context;
 const stop=startJobs(ctx,{periodic:false,intervalMs:60_000});
 let finished=false;const stopping=stop().then(()=>{finished=true;});
 await new Promise<void>(resolve=>setImmediate(resolve));assert.equal(finished,false,'stop must await its outstanding PG admission');
 admit({rows:[job]});await stopping;
 assert.equal(handlers,0,'a late admission has not started work and must be returned, never dispatched after stop');
 assert.ok(statements.some(sql=>sql.includes("state='queued'")&&sql.includes('attempts=')&&sql.includes('lease_token=lease_token+1')&&sql.includes('leased_until>now()')),'late claim must be returned using a live lease-token fence');
});
