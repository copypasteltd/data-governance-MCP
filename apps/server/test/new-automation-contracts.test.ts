import test from 'node:test';
import assert from 'node:assert/strict';
import { nextOccurrence } from '../src/automation.js';
import { scheduleSpecSchema, alertRuleSchema } from '../../../packages/contracts/src/automation.js';
import { contributionToolSchemas, decodeStrictPart } from '../../../packages/contracts/src/contribution.js';

test('O06 finite IANA scheduling skips DST gaps, chooses earlier folds and does not catch up',()=>{
 const daily={frequency:'daily',timezone:'America/New_York',local_time:'02:30',start_date:'2026-03-07',end_date:'2026-03-10',max_occurrences:4} as const;
 assert.equal(nextOccurrence(daily,new Date('2026-03-07T08:00:00Z'))?.toISOString(),'2026-03-09T06:30:00.000Z');
 const fold={...daily,local_time:'01:30',start_date:'2026-11-01',end_date:'2026-11-02'};
 assert.equal(nextOccurrence(fold,new Date('2026-11-01T00:00:00Z'))?.toISOString(),'2026-11-01T05:30:00.000Z');
 assert.equal(nextOccurrence(fold,new Date('2026-11-01T05:45:00Z'))?.toISOString(),'2026-11-02T06:30:00.000Z');
 assert.equal(nextOccurrence(daily,new Date('2026-03-11T00:00:00Z')),null);
 assert.equal(scheduleSpecSchema.safeParse({...daily,timezone:'Not/AZone'}).success,false);
});
test('O07 alert rule input has bounded window, threshold and recipients, no full body selectors',()=>{
 const rule={metric:'denial',threshold:2,window_seconds:60,recipients:{roles:['operator'],group_ids:[]}};
 assert.equal(alertRuleSchema.safeParse(rule).success,true);
 for(const patch of [{window_seconds:0},{window_seconds:86401},{threshold:0},{metric:'fullbody'},{recipients:{roles:['employee'],group_ids:[]}}])assert.equal(alertRuleSchema.safeParse({...rule,...patch}).success,false);
});
test('O08 MCP write tools never accept synthetic confirm true or arbitrary fetch/path inputs',()=>{
 assert.equal(Object.hasOwn(contributionToolSchemas,'confirm_ingest'),false);
 assert.equal(decodeStrictPart('YQ==').toString(),'a');
 for(const value of ['YQ','Y Q==','YR==','data:text/plain,YQ==',Buffer.alloc(262145).toString('base64')])assert.throws(()=>decodeStrictPart(value));
 assert.equal(contributionToolSchemas.prepare_ingest.safeParse({confirm:true,url:'file:///secret'}).success,false);
});
