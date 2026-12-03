import test from 'node:test';import assert from 'node:assert/strict';import{policyAllows}from'../src/authz.js';
const actor={id:'u',group_ids:['a','deny']};
test('default and empty allow are deny',()=>{assert.equal(policyAllows({},actor,'read').allowed,false);assert.equal(policyAllows({allow_users:[]},actor,'read').allowed,false);});
test('deny wins regardless of matching allow',()=>{for(let n=0;n<100;n++){const groups=['a',...Array.from({length:n},(_,i)=>'g'+i)];assert.equal(policyAllows({allow_groups:groups,deny_groups:['deny']},actor,'read').allowed,false);}});
test('OR within audiences and action ceilings',()=>{assert.equal(policyAllows({allow_groups:['a'],allow_users:['other']},actor,'read').allowed,true);assert.equal(policyAllows({allow_groups:['a'],actions:['write']},actor,'read').allowed,false);});
