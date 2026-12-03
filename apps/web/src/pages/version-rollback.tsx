import {useEffect,useState}from'react';
import {API,api,mutate}from'../api';
import {useOperation}from'../hooks';
import {useSession}from'../session';
import {Alert,Button,DataTable,ErrorState,Field}from'../ui';
import {record,str,type Row}from'../data';
export function VersionRollback({file,versions,onChanged}:{file:Row;versions:Row[];onChanged:()=>void}){
 const session=useSession(),op=useOperation(),[selected,setSelected]=useState(''),[reason,setReason]=useState(''),[plan,setPlan]=useState<Row|null>(null),[candidate,setCandidate]=useState<Row|null>(null),[confirmed,setConfirmed]=useState(false),[submitted,setSubmitted]=useState(false),[savedPlan,setSavedPlan]=useState('');
 useEffect(()=>{setSelected('');setPlan(null);setCandidate(null);setConfirmed(false);setSubmitted(false);setSavedPlan('');},[file.id,file.revision,session.actor?.tenant_id,session.actor?.id]);
 const old=versions.filter(v=>v.state==='released'&&str(v,'id')!==str(file,'released_version_id'));
 return <details><summary style={{minHeight:44,alignContent:'center'}}>从精确旧版创建回滚候选</summary><Alert>回滚不会重新指向旧版本。系统复制旧版固定原件、校验哈希并创建新候选；明确送审后仍需审核，当前正式版保持不变。</Alert>
 <Field label="恢复已有回滚计划 ID" hint="结果未知时始终查询原计划；只读对账不会再复制或提交字节。"><input value={savedPlan} disabled={op.pending} maxLength={36} onChange={e=>setSavedPlan(e.target.value)}/></Field>
 <Button disabled={op.pending||savedPlan.length!==36} onClick={()=>void op.run(()=>api.request<Row>(API+'/rollback-plans/'+savedPlan),r=>{setPlan(r);setCandidate(r.state==='candidate_ready'?record(r.result):null);setSubmitted(false);})}>查询原回滚计划</Button>
 <DataTable items={old} columns={[{key:'choose',label:'选择旧版',render:v=><input type="radio" name={'rollback-'+str(file,'id')} checked={selected===str(v,'id')} aria-label={'回滚来源 '+str(v,'id')} disabled={op.pending||!!candidate} onChange={()=>{setSelected(str(v,'id'));setPlan(null);setConfirmed(false);}}/>},{key:'id',label:'精确版本ID'},{key:'sha256',label:'原件SHA-256'},{key:'size_bytes',label:'原件字节数'}]} emptyTitle="没有可选的已放行旧版"/>
 <Field label="回滚原因"><input value={reason} disabled={op.pending||!!candidate} maxLength={1000} onChange={e=>{setReason(e.target.value);setPlan(null);setConfirmed(false);}}/></Field>
 <Button disabled={op.pending||!selected||reason.trim().length<3||!!candidate} onClick={()=>void op.run(()=>mutate<Row>(API+'/files/'+str(file,'id')+'/rollback-plans',{version_id:selected,reason:reason.trim()}),r=>{setPlan(r);setConfirmed(false);})}>生成旧版回滚影响清单</Button><ErrorState error={op.error}/>
 {plan&&<><p>回滚计划 ID：<code>{str(plan,'id')}</code></p><Button disabled={op.pending} onClick={()=>void op.run(()=>api.request<Row>(API+'/rollback-plans/'+str(plan,'id')),r=>{setPlan(r);setCandidate(r.state==='candidate_ready'?record(r.result):null);})}>刷新原计划状态</Button><p>计划状态：{str(plan,'state')} · 当前基础版本：<code>{str(plan,'base_version_id')}</code></p><p>确认摘要：<code>{str(plan,'snapshot_digest')}</code></p><details open><summary>逐项核对原件、基础版本、标签、目录、所有者与来源约束</summary><pre>{JSON.stringify(record(plan.manifest),null,2)}</pre></details><label style={{display:"flex",alignItems:"center",gap:8,minHeight:44}}><input type="checkbox" checked={confirmed} disabled={op.pending||!!candidate} onChange={e=>setConfirmed(e.target.checked)}/>我已核对完整清单，确认只准备此旧版候选</label>
 <Button disabled={!confirmed||op.pending||!!candidate||plan.state!=='planned'} onClick={()=>void op.run(()=>mutate<Row>(API+'/rollback-plans/'+str(plan,'id')+'/prepare',{snapshot_digest:plan.snapshot_digest}),setCandidate)}>校验固定原件并准备新候选</Button></>}
 {plan&&<Button disabled={op.pending||!['preparing','needs_attention','candidate_ready'].includes(str(plan,'state'))} onClick={()=>void op.run(()=>mutate<Row>(API+'/rollback-plans/'+str(plan,'id')+'/reconcile',{}),r=>{setPlan(r);setCandidate(r.state==='candidate_ready'?record(r.result):null);setSubmitted(false);})}>只读核对原候选与哈希（不重投）</Button>}
 {candidate&&<Alert><p>候选：<code>{str(candidate,'candidate_id')}</code> · {submitted?'已送审，尚未发布':'已准备，尚未送审'}</p><p>正式版未切换。失败或结果未知时请查询原计划，不要另建重复候选。</p><Button disabled={op.pending||submitted} onClick={()=>void op.run(()=>mutate<Row>(API+'/ingest-plans/'+str(candidate,'plan_id')+'/commit',{snapshot_revision:candidate.snapshot_revision},{revision:String(candidate.snapshot_revision)}),()=>{setSubmitted(true);onChanged();})}>{submitted?'已送审，等待审核':'明确送审此回滚候选'}</Button></Alert>}
 </details>;
}
