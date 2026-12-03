/** Recovery metadata is not an execution permit: use exact pre-state for new actions and exact post-state for receipts. */
export function fileLifecycleAction(operation:string){
 const match=/^content[.]file[.](trash|restore|purge):[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.exec(operation);
 return match?.[1]?.toLowerCase() as 'trash'|'restore'|'purge'|undefined;
}
export function fileScopeStateAllowed(action:string,state:string,phase:'execute'|'receipt'){
 if(action==='trash')return state===(phase==='execute'?'active':'trashed');
 if(action==='restore')return state===(phase==='execute'?'trashed':'active');
 if(action==='purge')return state===(phase==='execute'?'trashed':'purge_pending');
 if(action==='hold')return ['active','trashed','purge_pending'].includes(state);
 return ['manage','write'].includes(action)&&state==='active';
}
