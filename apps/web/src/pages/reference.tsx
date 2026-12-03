import {useEffect,useState} from 'react';
import {Link,useSearchParams} from 'react-router-dom';
import {API,api,isAbort} from '../api';
import {record,str,type Row} from '../data';
import {referenceInput} from '../reference';
import {useSession} from '../session';
import {Alert,Button,DetailList,Empty,ErrorState,Loading,PageHead,Panel} from '../ui';
export default function Reference(){
 const [params]=useSearchParams(),session=useSession(),raw=params.getAll('uri');const uri=raw.length===1?referenceInput(raw[0]??'',window.location.origin):null;
 return <><PageHead eyebrow="WORKSPACE / EXACT REFERENCE" title="准确引用" description="固定资源、版本和片段；打开时重新核对当前权限，定位无效时不回退到最新版本。" actions={<Link className="linkButton" to="/app/search">返回检索</Link>}/>{uri?<ReferenceBody key={session.generation+':'+session.actor?.tenant_id+':'+uri} uri={uri}/>:<Alert tone="error">当前引用不可用：格式或来源不符合本平台的准确引用。</Alert>}</>;
}
function ReferenceBody({uri}:{uri:string}){
 const [result,setResult]=useState<Row|null>(null),[error,setError]=useState<unknown>(null),[loading,setLoading]=useState(true),[retry,setRetry]=useState(0);
 useEffect(()=>{const controller=new AbortController();setResult(null);setError(null);setLoading(true);void api.request<Row>(API+'/citations/resolve',{method:'POST',body:{uri,include_excerpt: true},signal:controller.signal}).then(response=>{if(controller.signal.aborted)return;const citation=record(response.data.citation);if(response.data.valid!==true||citation.uri !== uri||!record(response.data.excerpt).text)throw Error('当前引用不可用：服务端未返回该准确定位的可披露片段。');setResult(response.data);}).catch(value=>{if(!controller.signal.aborted&&!isAbort(value))setError(value);}).finally(()=>{if(!controller.signal.aborted)setLoading(false);});return()=>controller.abort();},[uri,retry]);
 const citation=record(result?.citation),excerpt=record(result?.excerpt);
 return <div className="stack"><ErrorState error={error} retry={()=>setRetry(n=>n+1)}/>{loading?<Loading/>:result?<><Panel title="准确定位"><DetailList data={citation} fields={[["resource_type","类型"],["resource_id","资源"],["version_id","版本"],["chunk_id","片段"],["locator","定位"]]}/></Panel><Panel title="当前获准片段"><pre style={{whiteSpace:'pre-wrap',overflowWrap:'anywhere'}}>{str(excerpt,'text')}</pre>{excerpt.truncated===true&&<Alert>当前输出已按片段上限截断，不表示全文已读。</Alert>}<small>引用本身不是授权，后续打开仍须重新鉴权。</small></Panel><Button onClick={()=>setRetry(n=>n+1)}>重新核对当前权限</Button></>:<Empty title="当前引用不可用" description="不会改读最新版本或猜测其他资源。"/>}</div>;
}
