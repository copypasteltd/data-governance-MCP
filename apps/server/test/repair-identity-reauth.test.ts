import test from 'node:test';
import assert from 'node:assert/strict';
import * as auth from '../src/auth.js';

// These are real pure guards, not a fake database/SDK. PG integration follows below.
test('DEV-REAUTH: sensitive route coverage cannot be spoofed by arbitrary headers or blanket upload locks', () => {
  const guard = (auth as Record<string, unknown>).requiresRecentAuthentication;
  assert.equal(typeof guard, 'function', 'recent authentication guard must exist');
  const requires = guard as (method:string,path:string)=>boolean;
  for (const [method,path] of [
    ['POST','/platform-api/v1/tenants'], ['PATCH','/api/v1/settings/tenant'],
    ['POST','/api/v1/groups/a/members'], ['PATCH','/api/v1/members/a'],
    ['POST','/api/v1/storage-connections/a/credential-revisions'],
    ['PATCH','/api/v1/files/a'], ['PUT','/api/v1/directories/a/policy'],
    ['POST','/api/v1/declassifications/a/decisions'], ['POST','/api/v1/personal-takeovers/a/decisions'],
  ]) assert.equal(requires(method!,path!),true,path);
  for (const [method,path] of [['GET','/platform-api/v1/tenants'],['POST','/api/v1/uploads'],['PUT','/api/v1/uploads/a/parts/1'],['POST','/api/v1/downloads'],['POST','/api/v1/search'],['POST','/auth/reauth']]) assert.equal(requires(method!,path!),false,path);
});
