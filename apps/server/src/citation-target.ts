import {z} from 'zod';
import {fail} from './types.js';
import type {Locator} from './parser.js';
export function buildCitation(publicUrl:string,kind:'file'|'knowledge',resource:string,version:string,chunk?:{id:string;locator:Locator}){
 return{resource_type:kind==='knowledge'?'knowledge_entry':'file',resource_id:resource,version_id:version,...(chunk?{chunk_id:chunk.id,locator:chunk.locator}:{}),uri:publicUrl+'/app/'+(kind==='file'?'files/':'knowledge/')+resource+'?version='+version+(chunk?'#'+encodeURIComponent(chunk.id):'')};
}
/** Accept only the exact URI grammar emitted by this application's citation builder. No network access. */
export function citationTarget(raw:string,publicUrl:string){
 let url:URL;try{url=new URL(raw);}catch{fail(422,'INVALID_CITATION','引用格式无效');}
 const base=new URL(publicUrl),match=/^[/]app[/](files|knowledge)[/]([a-f0-9-]+)$/.exec(url.pathname);
 if(url.origin!==base.origin||url.username||url.password||!match||url.searchParams.getAll('version').length!==1||[...url.searchParams.keys()].some(k=>k!=='version'))fail(422,'INVALID_CITATION','引用不属于本平台的准确版本');
 const resource=z.string().uuid().safeParse(match[2]),version=z.string().uuid().safeParse(url.searchParams.get('version'));
 if(!resource.success||!version.success)fail(422,'INVALID_CITATION','引用版本无效');
 const kind=match[1]==='files'?'file' as const:'knowledge' as const,fragment=url.hash.slice(1);
 if(fragment&&!new RegExp(kind==='file'?'^chunk-(0|[1-9][0-9]*)$':'^section-(0|[1-9][0-9]*)$').test(fragment))fail(422,'INVALID_CITATION','引用定位格式无效');
 const canonical=publicUrl+'/app/'+match[1]+'/'+resource.data+'?version='+version.data+(fragment?'#'+fragment:'');
 if(raw!==canonical)fail(422,'INVALID_CITATION','引用不是本平台生成的准确格式');
 return{kind,resource:resource.data,version:version.data,fragment:fragment||undefined};
}
export function knowledgeSections(body:string){
 const sections:Array<{id:string;text:string;locator:{type:'section';section:string}}>=[];
 for(let at=0;at<body.length;at+=1200){const id='section-'+sections.length;sections.push({id,text:body.slice(at,at+1200),locator:{type:'section',section:id}});}
 return sections;
}
