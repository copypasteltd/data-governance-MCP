import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { matchedTotpCounter, encryptIdentitySecret, decryptIdentitySecret } from '../src/mfa.js';

// RFC 6238, Appendix B: Base32 for ASCII 12345678901234567890.
test('RFC6238 SHA1 vectors, strict format and bounded +/-1 window', async () => {
  const secret='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  for(const [time,code] of [[59,'94287082'],[1111111109,'07081804'],[1111111111,'14050471'],[1234567890,'89005924'],[2000000000,'69279037'],[20000000000,'65353130']] as const)
    assert.equal(await matchedTotpCounter(secret,code,time,8),Math.floor(time/30));
  assert.equal(await matchedTotpCounter(secret,'94287082',89,8),1);
  assert.equal(await matchedTotpCounter(secret,'94287082',119,8),null);
  assert.equal(await matchedTotpCounter(secret,' 94287082',59,8),null);
});
test('AES-GCM secret binds exact account and revision; corruption fails closed',()=>{
 const key=randomBytes(32),cipher=encryptIdentitySecret(key,'subject-a',7,'secret');
 assert.equal(decryptIdentitySecret(key,'subject-a',7,cipher),'secret');
 assert.throws(()=>decryptIdentitySecret(key,'subject-b',7,cipher));
 assert.throws(()=>decryptIdentitySecret(key,'subject-a',8,cipher));
 assert.throws(()=>decryptIdentitySecret(key,'subject-a',7,cipher.slice(0,-5)+'abcde'));
});
