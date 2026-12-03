#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..'),repo='git@github.com:copypasteltd/data-governance-MCP.git',views=['docs','app','admin','extension','server'];
const mode=process.argv[2]||'plan';if(!['plan','prepare','push','verify'].includes(mode))throw Error('Use plan | prepare | push | verify');
const git=(args,cwd=root)=>execFileSync('git',args,{cwd,encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
if(git(['remote','get-url','origin'])!==repo)throw Error('Unexpected origin; refusing publication');
const base=git(['rev-parse','main']);const status=git(['status','--porcelain']);if(status)throw Error('Commit reviewed main changes before preparing or pushing');
const render=(text,area)=>text.replace(/(!?\[[^\]]*\]\()<?([^)>]+)>?(\))/g,(all,prefix,target,suffix)=>{if(/^(?:[a-z]+:|#)/i.test(target))return all;const[part,anchor]=target.split('#');let final;if(part==='README.md'||part==='README.en.md')final=part;else final=path.posix.normalize(path.posix.join('guides',area,part));if(final.startsWith('../'))throw Error('README link escaped repository');return prefix+'<'+final+(anchor?'#'+anchor:'')+'>'+suffix;});
if(mode==='plan'){console.log(JSON.stringify({origin:repo,main:base,views:views.map(branch=>({branch,path:path.resolve(root,'..',branch),source:'guides/'+branch+'/README.md'})),no_force_push:true},null,2));process.exit(0);}
if(mode==='prepare'){
 for(const area of views){const directory=path.resolve(root,'..',area);let exists=true;try{git(['show-ref','--verify','refs/heads/'+area]);}catch{exists=false;}
  if(!exists)git(['worktree','add','-b',area,directory,base]);
  else {const actual=git(['rev-parse','--show-toplevel'],directory);if(path.resolve(actual)!==directory)throw Error('Wrong branch worktree '+area);if(git(['status','--porcelain'],directory))throw Error('Dirty perspective worktree '+area);const ancestry=git(['merge-base','refs/heads/'+area,base]);const changed=git(['diff','--name-only',ancestry,'refs/heads/'+area,'--']).split(/\r?\n/).filter(Boolean);if(changed.some(p=>!['README.md','README.en.md','PUBLICATION_VIEW.json'].includes(p)))throw Error('Manual branch changes require review '+area);git(['merge','--no-ff','--no-commit','-X','theirs',base],directory);}
  for(const lang of['README.md','README.en.md']){const original=git(['show',base+':guides/'+area+'/'+lang]);const banner=lang==='README.md'?'此分支是完整源码的阅读视角，不是独立服务。':'This branch is a full-source reading perspective, not a separate service.';await fs.writeFile(path.join(directory,lang),'> '+banner+' [main](https://github.com/copypasteltd/data-governance-MCP/tree/main) · ['+(lang==='README.md'?'English':'中文')+'](<'+(lang==='README.md'?'README.en.md':'README.md')+'>)\n\n'+render(original,area)+'\n');}
  await fs.writeFile(path.join(directory,'PUBLICATION_VIEW.json'),JSON.stringify({schema:'data-governance-perspective/v1',branch:area,source_branch:'main',source_commit:base,full_source_tree:true,entry:'guides/'+area+'/README.md',same_deployment:true},null,2)+'\n');git(['add','--','README.md','README.en.md','PUBLICATION_VIEW.json'],directory);if(git(['diff','--cached','--name-only'],directory))git(['commit','-m','docs('+area+'): synchronize bilingual perspective with '+base.slice(0,12)],directory);const differences=git(['diff','--name-only',base,'refs/heads/'+area,'--']).split(/\r?\n/).filter(Boolean);if(differences.some(p=>!['README.md','README.en.md','PUBLICATION_VIEW.json'].includes(p)))throw Error('Perspective source drift '+area);
 }console.log(JSON.stringify({main:base,prepared:views.map(branch=>({branch,commit:git(['rev-parse',branch]),source:base}))},null,2));
}
if(mode==='push'){
 const branches=['main',...views];for(const area of views){const directory=path.resolve(root,'..',area),meta=JSON.parse(await fs.readFile(path.join(directory,'PUBLICATION_VIEW.json'),'utf8'));if(meta.source_commit!==base||git(['status','--porcelain'],directory))throw Error('Perspective not prepared for current main '+area);}
 const result=git(['push','--atomic','origin',...branches.map(b=>'refs/heads/'+b+':refs/heads/'+b)]);console.log(result);
}
if(mode==='verify'||mode==='push'){const remote=git(['ls-remote','--heads','origin']);const map=new Map(remote.split(/\r?\n/).filter(Boolean).map(line=>{const[sha,ref]=line.split(/\s+/);return[ref,sha];}));const rows=['main',...views].map(branch=>{const local=git(['rev-parse',branch]),remote=map.get('refs/heads/'+branch);if(remote!==local)throw Error('Remote readback mismatch '+branch);return{branch,commit:local};});console.log(JSON.stringify({verified:true,origin:repo,branches:rows},null,2));}
