import test from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import ts from "typescript";
async function module(){const s=await readFile(new URL("../src/pages/organization.tsx",import.meta.url),"utf8");const a=s.indexOf("// GROUP_CHANGE_START"),b=s.indexOf("// GROUP_CHANGE_END");assert.ok(a>=0&&b>a,"member changes need shared actual proposal helper");const {outputText}=ts.transpileModule(s.slice(a,b),{compilerOptions:{target:ts.ScriptTarget.ES2023,module:ts.ModuleKind.ESNext}});return import("data:text/javascript;base64,"+Buffer.from(outputText).toString("base64"));}
test("group membership proposals use exact account ID and explicit add/remove, not direct legacy mutation",async()=>{const m=await module(),id="22222222-2222-4222-8222-222222222222";assert.deepEqual(m.groupMemberChange(id,"add"),{account_id:id,operation:"add"});assert.deepEqual(m.groupMemberChange(id,"remove"),{account_id:id,operation:"remove"});assert.equal(m.groupMemberChange("membership-row-id","remove"),null);assert.equal(m.groupMemberChange(id,"delete"),null);});
