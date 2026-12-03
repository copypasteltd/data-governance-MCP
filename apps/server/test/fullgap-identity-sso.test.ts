import test from 'node:test';import assert from 'node:assert/strict';
import {validateTrustedIdentityProvider} from '../src/enterprise-identity.js';
test('SSO rejects arbitrary URLs by exact approved HTTPS endpoints',()=>{
 const valid={issuer:'https://idp.example.invalid/issuer',authorizationEndpoint:'https://idp.example.invalid/auth',tokenEndpoint:'https://idp.example.invalid/token',jwksUri:'https://idp.example.invalid/jwks'};
 assert.doesNotThrow(()=>validateTrustedIdentityProvider(valid));
 for(const bad of ['http://evil.example/','https://user:pass@example.invalid/','https://idp.example.invalid/#fragment','https://idp.example.invalid/?redirect=evil'])assert.throws(()=>validateTrustedIdentityProvider({...valid,tokenEndpoint:bad}));
});
