import test from 'node:test';import assert from 'node:assert/strict';import {policySchema,storageConfigSchema,searchSchema} from '../src/index.js';
test('strict contracts reject actor injection',()=>{assert.equal(searchSchema.safeParse({query:'x',tenant_id:'other'}).success,false);});
test('empty policy lists are preserved rather than default public',()=>{assert.deepEqual(policySchema.parse({allow_users:[]}),{allow_users:[]});});
test('provider credentials do not accept arbitrary endpoint',()=>{assert.equal(storageConfigSchema.safeParse({provider:'s3',bucket:'demo',mode:'source_readonly',access_key_id:'key',secret_access_key:'secretpass',endpoint:'http://localhost/'}).success,false);});
