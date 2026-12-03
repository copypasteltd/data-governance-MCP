import {canonical} from './db.js';
import {knowledgeSections} from './citation-target.js';
/** Read-only adapter: keep existing4000-unit vectors/ranges; disclose only text inside one canonical1200-unit section. */
export function knowledgeSearchPart(body:string,chunk:{id:string;start:number;end:number;text:string;locator:unknown},query:string){
 const index=/^chunk-(0|[1-9][0-9]*)$/.exec(chunk.id);if(!index)return null;
 const n=Number(index[1]),start=n*4000,end=Math.min(body.length,start+4000);
 if(!Number.isSafeInteger(n)||!Number.isSafeInteger(start)||start<0||start>=body.length||chunk.start!==start||chunk.end!==end||chunk.text!==body.slice(start,end)||canonical(chunk.locator)!==canonical({type:'section',section:'body:'+start+'-'+end}))return null;
 const candidates=knowledgeSections(body).map((part,n)=>{const lo=Math.max(start,n*1200),hi=Math.min(end,(n+1)*1200);return{part,text:body.slice(lo,hi),start:lo,end:hi};}).filter(value=>value.end>value.start);
 const match=candidates.find(value=>value.text.toLocaleLowerCase().includes(query.toLocaleLowerCase()))??candidates[0];
 return match?{part:match.part,text:match.text}:null;
}
