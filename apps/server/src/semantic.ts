import { z } from 'zod';
import { canonical } from './db.js';
import { fail } from './types.js';
export function validVector(value: unknown, dimensions?: number): number[] {
  if (!Array.isArray(value) || !value.length || value.length > 4096 || dimensions !== undefined && value.length !== dimensions || value.some(v => typeof v !== 'number' || !Number.isFinite(v)) || value.every(v => v === 0)) fail(502,'INVALID_EMBEDDING','嵌入向量无效');
  return value;
}
export function cosineSimilarity(a: number[], b: number[]): number {
  validVector(a); validVector(b,a.length);
  // Scaling avoids overflow while preserving angles for finite nonzero vectors.
  const x=Math.max(...a.map(Math.abs)),y=Math.max(...b.map(Math.abs)); let dot=0,aa=0,bb=0;
  for(let i=0;i<a.length;i++){const av=a[i]!/x,bv=b[i]!/y;dot+=av*bv;aa+=av*av;bb+=bv*bv;}
  return Math.max(-1,Math.min(1,dot/Math.sqrt(aa*bb)));
}
export type GroundingSource={source_id:string;version_id:string;locator:unknown;text:string};
const claimSchema=z.object({source_id:z.string().min(1).max(100),version_id:z.string().min(1).max(100),locator:z.unknown(),quote:z.string().min(1).max(6000)}).strict();
export function validateGroundedAnswer(raw:unknown,sources:GroundingSource[]){
 const result=z.object({claims:z.array(claimSchema).max(20)}).strict().safeParse(raw);if(!result.success)fail(502,'INVALID_GROUNDED_OUTPUT','模型输出不是有效引用结构');
 for(const claim of result.data.claims){const source=sources.find(s=>s.source_id===claim.source_id&&s.version_id===claim.version_id&&canonical(s.locator)===canonical(claim.locator)&&s.text.includes(claim.quote));if(!source)fail(502,'UNKNOWN_OR_UNGROUNDED_CITATION','模型引用不在获准来源或原文中');}
 return {answer:result.data.claims.length?result.data.claims.map(c=>c.quote).join('\n\n'):'无足够依据，无法作答。',claims:result.data.claims,grounding:'exact_source_quotes' as const};
}
