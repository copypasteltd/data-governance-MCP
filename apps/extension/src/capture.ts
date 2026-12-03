/** Serialized into the ISOLATED world only after a side-panel user gesture. No credentials. */
export async function collectPage(injectionId:string,generation:number,mode:'selection'|'page',platformOrigins:string[]):Promise<void> {
 const url=new URL(location.href);
 if(!['https:','http:'].includes(url.protocol)||url.username||url.password||platformOrigins.includes(url.origin)||['localhost','127.0.0.1','[::1]'].includes(url.hostname))throw new Error('CAPTURE_FORBIDDEN');
 url.hash='';
 const ready=await chrome.runtime.sendMessage<{ok:boolean;data?:{nonce?:string}}>({v:1,type:'CAPTURE_READY',injection_id:injectionId,generation});
 if(!ready.ok||!ready.data?.nonce)throw new Error('CAPTURE_NOT_AUTHORIZED');
 const nonce=ready.data.nonce;const encoder=new TextEncoder();const max=2*1024*1024;const block=32*1024;let text='';let partial=false;let size=0;
 const append=(value:string)=>{if(size>=max){partial=true;return;}for(const char of value){const n=encoder.encode(char).length;if(size+n>max){partial=true;break;}text+=char;size+=n;}};
 if(mode==='selection'){
  const selection=getSelection();if(!selection||selection.rangeCount===0||selection.isCollapsed)throw new Error('NO_SELECTION');
  const element=selection.anchorNode?.parentElement;if(element?.closest('input,textarea,[contenteditable="true"]'))throw new Error('EDITABLE_SELECTION_FORBIDDEN');
  append(selection.toString());partial=true;
 }else{
  const walker=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);let current:Node|null;let seen=0;
  while((current=walker.nextNode())){
   if(++seen>50000){partial=true;break;}const element=current.parentElement;
   if(!element||element.closest('script,style,noscript,template,input,textarea,select,[contenteditable="true"],[hidden],[aria-hidden="true"]'))continue;
   const style=getComputedStyle(element);if(style.display==='none'||style.visibility==='hidden'||element.getClientRects().length===0)continue;
   const value=current.textContent?.trim();if(!value)continue;append(value+'\n');if(size>=max){partial=true;break;}
  }
  // DOM collection is not a document/file download; iframe, shadow DOM, image, hidden and virtualized content is not covered.
  if(document.querySelector('iframe,canvas,img,video,audio')||document.documentElement.scrollHeight>innerHeight)partial=true;
 }
 if(!text.trim())throw new Error('CAPTURE_EMPTY');
 let chunk='';let chunkBytes=0;let sequence=0;
 const send=async()=>{if(!chunk)return;const response=await chrome.runtime.sendMessage<{ok:boolean}>({v:1,type:'CAPTURE_CHUNK',injection_id:injectionId,generation,nonce,sequence,text:chunk});if(!response.ok)throw new Error('CAPTURE_REJECTED');sequence++;chunk='';chunkBytes=0;};
 for(const char of text){const n=encoder.encode(char).length;if(chunkBytes+n>block)await send();chunk+=char;chunkBytes+=n;}await send();
 const end=await chrome.runtime.sendMessage<{ok:boolean}>({v:1,type:'CAPTURE_END',injection_id:injectionId,generation,nonce,sequence,title:document.title.slice(0,300),source_url:url.href,partial});if(!end.ok)throw new Error('CAPTURE_REJECTED');
}
