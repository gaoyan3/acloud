import React,{useEffect,useState} from 'react';
import {Alert,Table,Tag} from '@arco-design/web-react';
import {EscapeSelect as Select} from '@acloud/console-shell';
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListSearch,IamListText} from './IamList.jsx';
import {errorText} from './api.mjs';
import {readGrantAuditPage} from './grant-audit-read.mjs';
import {grantAuditScopeLabel} from './grant-audit-scope.mjs';

export function GrantAuditPage({scope,scopeKind,scopeName,activeRole,toolbarActions}){
  const [operation,setOperation]=useState('');
  const [field,setField]=useState('role');
  const [draft,setDraft]=useState('');
  const [filter,setFilter]=useState(null);
  const [limit,setLimit]=useState(IAM_LIST_PAGE_SIZE);
  const [trail,setTrail]=useState([null]);
  const [reply,setReply]=useState(null);
  const [retry,setRetry]=useState(0);
  const request=JSON.stringify({scope,active_role:activeRole??null,operation:operation||null,limit,cursor:trail.at(-1),filter});
  const key=JSON.stringify([request,retry]);
  const current=reply?.key===key?reply:null;
  const items=current?.page?.items??[];
  useEffect(()=>{
    const abort=new AbortController();
    readGrantAuditPage(request,abort.signal)
      .then(page=>{if(!abort.signal.aborted)setReply({key,page});})
      .catch(e=>{if(!abort.signal.aborted)setReply({key,error:e.status===403?'当前角色没有查看此范围授权记录的权限。':errorText(e)});});
    return()=>abort.abort();
  },[request,key]);
  return <section className="iam-list-panel" aria-label="授权变更记录">
    <IamListSearch name="搜索授权变更记录" value={draft} onChange={setDraft}
      placeholder={field==='actor'?'完整登录名':'完整名称、ID 或 ARN'}
      onSearch={value=>{setFilter(value?{field,value}:null);setTrail([null]);}}
      refresh={()=>{setTrail([null]);setRetry(n=>n+1);}} refreshLabel="刷新授权变更记录" actions={toolbarActions}>
      <Select aria-label="搜索字段" value={field} options={[
        {value:'role',label:'角色'},{value:'subject',label:'授权主体'},{value:'actor',label:'操作者'},
      ]} onChange={value=>{setField(value);setDraft('');setFilter(null);setTrail([null]);}}/>
      <Select aria-label="筛选变更类型" value={operation} options={[
        {value:'',label:'全部变更'},{value:'grant',label:'新增授权'},{value:'revoke',label:'撤销授权'},
      ]} onChange={value=>{setOperation(value);setTrail([null]);}}/>
    </IamListSearch>
    {current?.error?<Alert type="error" content={current.error}/>:
      <Table className="iam-list-table" tableLayoutFixed size="small" border={false}
        loading={!current} data={items} pagination={false} scroll={{x:910}} rowKey="revision" columns={[
          {title:'时间（UTC）',dataIndex:'created_at',width:186,render:v=><span title={v}>{v?.slice(0,19).replace("T"," ")??"—"}</span>},
          {title:'变更',dataIndex:'operation',width:105,render:v=><Tag color={v==='grant'?'green':'orange'}>{v==='grant'?'新增授权':'撤销授权'}</Tag>},
          {title:'操作者',dataIndex:'actor_username',width:138,render:v=><IamListText value={v}/>},
          {title:'授权主体',dataIndex:'subject_name',render:(v,r)=><IamListText value={(r.subject_kind==='group'?'用户组 ':'用户 ')+v}/>},
          {title:'角色',dataIndex:'role_name',render:v=><IamListText value={v}/>},
          {title:'生效范围',width:218,render:(_,r)=><IamListText value={grantAuditScopeLabel(r,{id:scope,kind:scopeKind,name:scopeName})}/>},
        ]}/>}
    <IamListPager label="授权记录分页" number={trail.length} count={items.length} hasPage={Boolean(current?.page)}
      hasNext={Boolean(current?.page?.next_cursor)} limit={limit} onLimit={value=>{setLimit(value);setTrail([null]);}}
      onPrevious={()=>setTrail(p=>p.slice(0,-1))} onNext={()=>setTrail(p=>[...p,current.page.next_cursor])}/>
  </section>;
}
