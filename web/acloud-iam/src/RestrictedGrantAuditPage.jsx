import React,{useEffect,useState} from 'react';
import {Alert,Table,Tag} from '@arco-design/web-react';
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListText,IamListToolbar} from './IamList.jsx';
import {errorText} from './api.mjs';
import {readRestrictedGrantAuditPage} from './grant-audit-read.mjs';

const operations=new Map([
  ['remove_member','移除成员'],
  ['remove_account_access','移除账号成员'],
  ['revoke','撤销授权'],
]);

export function RestrictedGrantAuditPage({scope,scopeName,activeRole}){
  const [limit,setLimit]=useState(IAM_LIST_PAGE_SIZE);
  const [trail,setTrail]=useState([null]);
  const [retry,setRetry]=useState(0);
  const [reply,setReply]=useState(null);
  const request=JSON.stringify({scope,active_role:activeRole??null,limit,cursor:trail.at(-1)});
  const key=JSON.stringify([request,retry]);
  const current=reply?.key===key?reply:null;
  const items=current?.page?.items??[];
  const next=current?.page?.next_cursor;

  useEffect(()=>{
    const abort=new AbortController();
    readRestrictedGrantAuditPage(request,abort.signal)
      .then(page=>{if(!abort.signal.aborted)setReply({key,page});})
      .catch(e=>{if(!abort.signal.aborted)setReply({key,error:e.status===403?'当前角色没有查看此范围授权记录的权限。':errorText(e)});});
    return()=>abort.abort();
  },[request,key]);

  return <section className="iam-list-panel" aria-label="受限授权撤权记录">
    <IamListToolbar refresh={()=>{setTrail([null]);setRetry(n=>n+1);}} refreshLabel="刷新受限授权撤权记录">
      <IamListText value={'当前工作区：'+(scopeName||scope)+'（不含子项目）'}/>
    </IamListToolbar>
    {current?.error?<Alert type="error" content={current.error}/>:
      <Table className="iam-list-table" tableLayoutFixed size="small" border={false}
        loading={!current} data={items.map((item,index)=>({...item,rowKey:index}))}
        pagination={false} scroll={{x:1010}} rowKey="rowKey" columns={[
          {title:'时间（UTC）',dataIndex:'created_at',width:176,render:v=><span title={v}>{v?.slice(0,19).replace('T',' ')??'—'}</span>},
          {title:'变更',dataIndex:'operation',width:112,render:v=><Tag color="orange">{operations.get(v)??v}</Tag>},
          {title:'操作者 ID',dataIndex:'actor',width:155,render:v=><IamListText value={v}/>},
          {title:'授权主体 ID',dataIndex:'subject',width:184,render:(v,r)=><IamListText value={(r.subject_kind==='group'?'用户组 ':'用户 ')+v}/>},
          {title:'角色 ID',dataIndex:'role',width:155,render:v=><IamListText value={v}/>},
          {title:'影响范围',width:162,render:(_,r)=><IamListText value={r.service+' / '+r.resource_type+' · '+r.resource_count+' 项'}/>},
          {title:'版本',dataIndex:'revision',width:66},
        ]}/>}
    <IamListPager label="受限授权撤权记录分页" number={trail.length} count={items.length}
      hasPage={Boolean(current?.page)} hasNext={Boolean(next)} limit={limit}
      onLimit={value=>{setLimit(value);setTrail([null]);}}
      onPrevious={()=>setTrail(p=>p.slice(0,-1))} onNext={()=>{if(next)setTrail(p=>[...p,next]);}}/>
  </section>;
}
