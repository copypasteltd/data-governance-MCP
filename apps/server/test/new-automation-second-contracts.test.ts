import test from 'node:test';
import assert from 'node:assert/strict';
import { z } from 'zod';
import { contributionToolOutputSchemas } from '../../../packages/contracts/src/contribution.js';
import { archiveConfirmationSchema } from '../../../packages/contracts/src/automation.js';

test('O08 strict write outputs reject private body and unknown keys',()=>{
 for(const schema of Object.values(contributionToolOutputSchemas)){assert.equal(z.toJSONSchema(schema).additionalProperties,false);assert.equal(schema.safeParse({body:'PRIVATE_CANDIDATE'}).success,false);}
 const value={plan_id:'00000000-0000-4000-8000-000000000001',submission_id:'00000000-0000-4000-8000-000000000002',state:'queued_review',enterprise_release:false};
 assert.equal(contributionToolOutputSchemas.submit_ingest.safeParse(value).success,true);assert.equal(contributionToolOutputSchemas.submit_ingest.safeParse({...value,body:'secret'}).success,false);
});
test('O06 Web confirmation is exact server preview, not boolean consent',()=>{
 assert.equal(archiveConfirmationSchema.safeParse({confirm:true}).success,false);
 const base={rule_hash:'a'.repeat(64),authorization_hash:'b'.repeat(64)};assert.equal(archiveConfirmationSchema.safeParse(base).success,true);assert.equal(archiveConfirmationSchema.safeParse({...base,target:'arbitrary'}).success,false);
});
