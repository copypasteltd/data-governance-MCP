import {useEffect,useState} from 'react';
import {API,mutate} from '../api';
import {useOperation} from '../hooks';
import {useSession} from '../session';
import {Alert,Button,DataTable,ErrorState,Field} from '../ui';
import {record,rows,str,type Row} from '../data';
/** Confirmation is bound to one exact proposal; form edits invalidate the plan. */
export function RuleImpactControl({targetType,targetId,change,onApplied,onPending}:{targetType:'tag'|'dimension'|'group'|'space';targetId:string;change:Row;onApplied?:()=>void;onPending?:(pending:boolean)=>void}){
 const session=useSession(),op=useOperation(),[reason,setReason]=useState(''),[plan,setPlan]=useState<Row|null>(null),[checked,setChecked]=useState(false),[applied,setApplied]=useState(false);
 useEffect(()=>{onPending?.(op.pending);return()=>onPending?.(false);},[op.pending,onPending]);
 const proposal=JSON.stringify(change);useEffect(()=>{setPlan(null);setChecked(false);setApplied(false);},[targetType,targetId,proposal,session.actor?.tenant_id,session.actor?.id]);
 const impact=record(plan?.impact),counts=record(impact.counts);
 return <section aria-label="规则变更影响确认"><Alert>规则改变会影响所有历史版本及其派生知识，不是只改变最新版本。服务端最多完整枚举500项，超过上限将拒绝，不会把部分范围标为完成。</Alert>
 <Field label="规则变更原因"><input value={reason} disabled={op.pending} minLength={3} maxLength={1000} onChange={e=>{setReason(e.target.value);setPlan(null);setChecked(false);}}/></Field>
 <Button disabled={op.pending||!targetId||reason.trim().length<3} onClick={()=>void op.run(()=>mutate<Row>(API+'/rules/impact-plans',{target_type:targetType,target_id:targetId,change,reason:reason.trim()}),r=>{setPlan(r);setChecked(false);})}>预览全部历史影响</Button><ErrorState error={op.error}/>
 {plan&&<><p>原规则摘要：<code>{str(plan,'before_digest')}</code></p><p>新规则摘要：<code>{str(plan,'after_digest')}</code></p><p>授权 epoch：{String(plan.authz_epoch)} · 目标修订：{String(plan.revision)} · 完整枚举：{impact.complete===true?'是':'否'}</p><p>文件 {String(counts.files??0)} · 历史版本 {String(counts.versions??0)} · 派生版本 {String(counts.derived_versions??0)} · 派生知识 {String(counts.knowledge_versions??0)}</p>
 <DataTable items={[...rows(impact.versions),...rows(impact.derived_versions),...rows(impact.knowledge_versions)]} columns={[{key:'id',label:'精确版本 / 知识 ID'},{key:'file_id',label:'所属文件'},{key:'state',label:'当前状态'},{key:'sha256',label:'固定哈希'}]} emptyTitle="没有历史内容引用"/>
 <details><summary style={{minHeight:44,alignContent:"center"}}>逐项核对完整确认清单</summary><pre>{JSON.stringify({before:plan.before,after:plan.after,impact},null,2)}</pre></details><Alert>本清单不是AI“安全”结论；仅展示真实策略和引用影响。近期再认证、当前管理权限、epoch和摘要将在保存时重新检查。</Alert>
 <label style={{display:"flex",alignItems:"center",gap:8,minHeight:44}}><input type="checkbox" checked={checked} disabled={op.pending||applied} onChange={e=>setChecked(e.target.checked)}/>我已核对所有条目与前后规则，确认只应用此变更</label>
 <Button disabled={op.pending||!checked||applied||impact.complete!==true} onClick={()=>void op.run(()=>mutate<Row>(API+'/rule-impact-plans/'+str(plan,'id')+'/apply',{snapshot_digest:plan.snapshot_digest}),()=>{setApplied(true);onApplied?.();})}>{applied?'规则变更已保存':'确认应用规则变更'}</Button></>}
 </section>;
}
