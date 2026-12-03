import test from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import ts from "typescript";
let source="";try{source=await readFile(new URL("../src/pages/account-access.tsx",import.meta.url),"utf8");}catch{}
const a=source.indexOf("// ACCOUNT_LIFECYCLE_START"),b=source.indexOf("// ACCOUNT_LIFECYCLE_END");
assert.ok(a>=0&&b>a,"account lifecycle must use executable request helpers");
const {outputText}=ts.transpileModule(source.slice(a,b),{compilerOptions:{target:ts.ScriptTarget.ES2023,module:ts.ModuleKind.ESNext}});
const {accountLifecycleRequest,resetRequestNotice}=await import("data:text/javascript;base64,"+Buffer.from(outputText).toString("base64"));
test("public reset request is one generic acceptance and never claims mail delivery",()=>{assert.equal(resetRequestNotice({accepted:true}),resetRequestNotice({accepted:true,message:"secret account exists"}));assert.doesNotMatch(resetRequestNotice({accepted:true}),/已发送|邮件已发|secret/);});
test("consume tokens stay in POST body and existing login invitation uses CSRF",()=>{const invite=accountLifecycleRequest("accept-invitation",{token:"private-token",name:"Alice",password:"some-password"},true);assert.equal(invite.path,"/auth/invitations/consume");assert.equal(invite.public,false);assert.equal(invite.body.token,"private-token");assert.doesNotMatch(invite.path,/token/);const reset=accountLifecycleRequest("consume-reset",{token:"private-token",new_password:"some-password"},false);assert.equal(reset.path,"/auth/password-reset/consume");assert.equal(reset.public,true);});
test("create member invitation grants only explicitly selected tenant roles",()=>{const invite=accountLifecycleRequest("create-invitation",{email:"alice@example.test",name:"A",role:"employee"},true);assert.deepEqual(invite.body.roles,["employee"]);assert.equal(invite.path,"/api/v1/member-invitations");assert.equal(invite.public,false);});
