import test from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';
import {registerContent} from '../src/content.js';
test('content exposes actual actor services without forged HTTP handlers',async()=>{const app=Fastify();const ctx:any={app,config:{},authenticate:async()=>{throw Error('No HTTP auth');},tx:async()=>{throw Error('database sentinel');}};try{await registerContent(ctx);for(const key of ['createPlan','startUpload','putUploadPart','completeUpload','commitPlan','getPlan','getUpload','prepareRollbackCandidate'])assert.equal(typeof ctx.content[key],'function',key);}finally{await app.close();}});
