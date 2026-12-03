export type ExactReference={resource_type?:unknown;resource_id?:unknown;version_id?:unknown;uri?:unknown};
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
export function referenceInput(raw:string,origin:string):string|null{
 if(!raw||raw.length>4096)return null;
 try{const url=new URL(raw,origin),base=new URL(origin),match=/^[/]app[/](files|knowledge)[/]([^/]+)$/.exec(url.pathname);if(url.origin!==base.origin||url.username||url.password||!match||!uuid.test(match[2]??'')||url.searchParams.getAll('version').length!==1||[...url.searchParams.keys()].some(k=>k!=='version'))return null;const version=url.searchParams.get('version')??'';if(!uuid.test(version))return null;const anchor=url.hash.slice(1);if(anchor&&!new RegExp(match[1]==='files'?'^chunk-(0|[1-9][0-9]*)$':'^section-(0|[1-9][0-9]*)$').test(anchor))return null;const relative='/app/'+match[1]+'/'+match[2]+'?version='+version+(anchor?'#'+anchor:'');if(raw!==relative&&raw!==base.origin+relative)return null;return base.origin+relative;}catch{return null;}
}
export function referenceHref(ref:ExactReference,origin:string):string|null{
 if(typeof ref.uri!=='string')return null;const canonical=referenceInput(ref.uri,origin);if(!canonical)return null;const url=new URL(canonical),file=url.pathname.includes('/files/');if(ref.resource_type!==(file?'file':'knowledge_entry')||url.pathname.split('/').at(-1)!==ref.resource_id||url.searchParams.get('version')!==ref.version_id)return null;return '/app/references?uri='+encodeURIComponent(canonical);
}
