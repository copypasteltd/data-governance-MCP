import type { Profile } from './types';
import { z } from 'zod';
export type Session={profileId:string;accessToken:string;expiresAt:number;refreshToken?:string;refreshDeadline?:number;actorId:string;tenantId:string};
const scopes='offline_access knowledge:search knowledge:read files:read access:request tasks:read files:write ingest:write';
export function randomNonce(){return base64url(crypto.getRandomValues(new Uint8Array(32)));}
export function base64url(bytes:Uint8Array){return btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
export async function sha256(bytes:Uint8Array){return [...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes as BufferSource))].map(x=>x.toString(16).padStart(2,'0')).join('');}
const metadataSchema=z.object({issuer:z.string(),authorization_endpoint:z.string(),token_endpoint:z.string(),revocation_endpoint:z.string().optional(),response_types_supported:z.array(z.string()),code_challenge_methods_supported:z.array(z.string()).optional()});
export type Metadata=z.infer<typeof metadataSchema>;
export function issuerEndpoint(raw:string,profile:Profile){const url=new URL(raw);if(url.origin!==profile.publicBase||url.username||url.password||url.hash||url.search||!url.pathname.startsWith('/oidc/'))throw new Error('UNTRUSTED_ISSUER_ENDPOINT');return url.href;}
export async function discover(profile:Profile,signal?:AbortSignal):Promise<Metadata>{
 const response=await fetch(profile.publicBase+'/oidc/.well-known/openid-configuration',{credentials:'omit',redirect:'error',cache:'no-store',signal:signal??AbortSignal.timeout(10000)});
 if(!response.ok)throw new Error('OIDC_DISCOVERY_FAILED');
 const metadata=metadataSchema.parse(await response.json());
 if(metadata.issuer!==profile.publicBase+'/oidc'||!metadata.response_types_supported.includes('code')||!metadata.code_challenge_methods_supported?.includes('S256'))throw new Error('OIDC_PROFILE_UNSUPPORTED');
 issuerEndpoint(metadata.authorization_endpoint,profile);issuerEndpoint(metadata.token_endpoint,profile);if(metadata.revocation_endpoint)issuerEndpoint(metadata.revocation_endpoint,profile);return metadata;
}
export function validateCallback(raw:string,redirectUri:string,state:string):string{
 const actual=new URL(raw),expected=new URL(redirectUri);
 if(actual.origin!==expected.origin||actual.pathname!==expected.pathname||actual.hash||actual.username||actual.password)throw new Error('OAUTH_CALLBACK_MISMATCH');
 if(actual.searchParams.getAll('state').length!==1||actual.searchParams.get('state')!==state||actual.searchParams.has('error')||actual.searchParams.getAll('code').length!==1)throw new Error('OAUTH_STATE_OR_CODE');
 const code=actual.searchParams.get('code');if(!code||code.length>4096)throw new Error('OAUTH_STATE_OR_CODE');return code;
}
export async function authorize(profile:Profile):Promise<{token:string;expiresAt:number;refreshToken?:string;refreshDeadline?:number;metadata:Metadata}>{
 const metadata=await discover(profile);const redirectUri=chrome.identity.getRedirectURL('oauth2');const state=randomNonce();const verifier=randomNonce();
 const challenge=base64url(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(verifier))));
 const url=new URL(metadata.authorization_endpoint);for(const [k,v]of Object.entries({response_type:'code',client_id:profile.clientId,redirect_uri:redirectUri,scope:scopes,resource:profile.publicBase+'/api',state,code_challenge:challenge,code_challenge_method:'S256',prompt:'consent'}))url.searchParams.set(k,v);
 const callback=await chrome.identity.launchWebAuthFlow({url:url.href,interactive:true});if(!callback)throw new Error('AUTHORIZATION_CANCELLED');
 const code=validateCallback(callback,redirectUri,state);
 const response=await fetch(issuerEndpoint(metadata.token_endpoint,profile),{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(15000),headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'authorization_code',client_id:profile.clientId,code,redirect_uri:redirectUri,code_verifier:verifier,resource:profile.publicBase+'/api'})});
 if(!response.ok)throw new Error('TOKEN_EXCHANGE_FAILED');
 const result=tokenDto.parse(await response.json());
 // Only the API resource was requested. The authenticated /me call validates the signature, audience and current grant on the server before exposing a usable session.
 return {token:result.access_token,expiresAt:Date.now()+Math.min(result.expires_in,300)*1000,...(result.refresh_token?{refreshToken:result.refresh_token,refreshDeadline:Date.now()+8*60*60*1000}:{}),metadata};
}
const tokenDto=z.object({access_token:z.string().min(20).max(32768),token_type:z.string().refine(x=>x.toLowerCase()==='bearer'),expires_in:z.number().int().positive().max(3600),refresh_token:z.string().min(20).max(32768).optional()});
export async function refresh(profile:Profile,current:Session):Promise<Session>{
 if(!current.refreshToken||!current.refreshDeadline||Date.now()>=current.refreshDeadline)throw new Error('REFRESH_EXPIRED');
 const metadata=await discover(profile);
 const response=await fetch(issuerEndpoint(metadata.token_endpoint,profile),{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'refresh_token',client_id:profile.clientId,refresh_token:current.refreshToken,resource:profile.publicBase+'/api'}),credentials:'omit',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(15000)});
 // A failed/lost rotation is never retried with a newly invented credential. Re-authentication is required.
 if(!response.ok)throw new Error('REFRESH_FAILED');const result=tokenDto.parse(await response.json());
 return {...current,accessToken:result.access_token,expiresAt:Date.now()+Math.min(result.expires_in,300)*1000,refreshToken:result.refresh_token,refreshDeadline:current.refreshDeadline};
}
export async function revoke(profile:Profile,token:string,tokenType:'access_token'|'refresh_token'='access_token'):Promise<boolean>{
 try{if(tokenType==='access_token'){const payload=JSON.parse(atob(token.split('.')[1]!.replace(/-/g,'+').replace(/_/g,'/'))) as {grant_id?:unknown};const grant=z.string().regex(/^[A-Za-z0-9_-]{1,200}$/).parse(payload.grant_id);const response=await fetch(profile.publicBase+'/api/v1/me/grants/'+grant+'/revoke',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json','Idempotency-Key':crypto.randomUUID()},body:'{}',credentials:'omit',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(4000)});return response.ok;}const metadata=await discover(profile,AbortSignal.timeout(4000));if(!metadata.revocation_endpoint)return false;const response=await fetch(issuerEndpoint(metadata.revocation_endpoint,profile),{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({token,token_type_hint:tokenType,client_id:profile.clientId}),credentials:'omit',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(4000)});return response.ok;}catch{return false;}
}
