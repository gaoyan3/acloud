import React,{useEffect,useState} from 'react';
import {Alert,Button,Table,Tabs,Tag} from '@arco-design/web-react';
import {EscapeSelect as Select} from '@acloud/console-shell';
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListSearch,IamListText,IamTableTextAction} from './IamList.jsx';
import {errorText} from './api.mjs';
import {RestrictedGrantAuditPage} from './RestrictedGrantAuditPage.jsx';
import {readGrantAuditPage} from './grant-audit-read.mjs';
import {grantAuditScopeLabel} from './grant-audit-scope.mjs';

const fieldNames={role:'角色',subject:'授权主体',actor:'操作者'};

export function GrantAuditPage(props){
  const [tab,setTab]=useState('ordinary');
  return <Tabs className="iam-catalogue-detail-tabs" type="line" activeTab={tab}
    onChange={setTab} lazyload destroyOnHide animation={false}>
    <Tabs.TabPane key="ordinary" title="授权记录">
      {tab==='ordinary'&&<OrdinaryGrantAuditPage {...props}/>}
    </Tabs.TabPane>
    <Tabs.TabPane key="restricted" title="受限授权撤权">
      {tab==='restricted'&&<RestrictedGrantAuditPage {...props}/>}
    </Tabs.TabPane>
  </Tabs>;
}

function OrdinaryGrantAuditPage({scope,scopeKind,scopeName,activeRole}){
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
  function apply(nextField,value,kind){
    setField(nextField);
    setDraft(value);
    setFilter(value?{field:nextField,value,...(kind?{match_kind:kind}:{})}:null);
    setTrail([null]);
  }
  function matchingCell(nextField,text,value,identity){
    if(!value)return <IamListText value={text}/>;
    const description=identity&&[identity.arn&&'资源名：'+identity.arn,identity.id&&'ID：'+identity.id].filter(Boolean).join(' · ');
    return <IamTableTextAction title={description?text+' · '+description:text}
      aria-label={'筛选'+fieldNames[nextField]+' '+text} aria-description={description||undefined}
      onClick={()=>apply(nextField,value,identity?(identity.id?'id':'arn'):undefined)}>{description?<span className="iam-list-text">{text}</span>:<IamListText value={text}/>}</IamTableTextAction>;
  }
  return <section className="iam-list-panel" aria-label="授权变更记录">
    <IamListSearch name="搜索授权变更记录" value={draft} onChange={setDraft}
      placeholder={field==='actor'?'完整登录名':'完整名称、ID 或 ARN'}
      onSearch={value=>apply(field,value)}
      refresh={()=>{setTrail([null]);setRetry(n=>n+1);}} refreshLabel="刷新授权变更记录">
      <Select aria-label="搜索字段" value={field} options={[
        ...Object.entries(fieldNames).map(([value,label])=>({value,label})),
      ]} onChange={value=>apply(value,'')}/>
      <Select aria-label="筛选变更类型" value={operation} options={[
        {value:'',label:'全部变更'},{value:'grant',label:'新增授权'},{value:'revoke',label:'撤销授权'},
      ]} onChange={value=>{setOperation(value);setTrail([null]);}}/>
    </IamListSearch>
    {filter&&<div className="iam-grant-audit-filter" role="status">
      <span>已筛选：</span><IamListText value={fieldNames[filter.field]+(filter.match_kind==='id'?' ID':filter.match_kind==='arn'?' ARN':'')+' · '+filter.value}/>
      <Button type="text" size="small" onClick={()=>apply(field,'')}>清除搜索条件</Button>
    </div>}
    {current?.error?<Alert type="error" content={current.error}/>:
      <Table className="iam-list-table" tableLayoutFixed size="small" border={false}
        loading={!current} data={items} pagination={false} scroll={{x:910}} rowKey={row=>JSON.stringify([row.revision,row.role])} columns={[
          {title:'时间（UTC）',dataIndex:'created_at',width:186,render:v=><span title={v}>{v?.slice(0,19).replace("T"," ")??"—"}</span>},
          {title:'变更',dataIndex:'operation',width:105,render:v=><Tag color={v==='grant'?'green':'orange'}>{v==='grant'?'新增授权':'撤销授权'}</Tag>},
          {title:'操作者',dataIndex:'actor_username',width:138,render:v=>matchingCell('actor',v,v)},
          {title:'授权主体',dataIndex:'subject_name',render:(v,r)=>matchingCell('subject',(r.subject_kind==='group'?'用户组 ':'用户 ')+v,r.subject||r.subject_arn,{id:r.subject,arn:r.subject_arn})},
          {title:'角色',dataIndex:'role_name',render:(v,r)=>matchingCell('role',v,r.role||r.role_arn,{id:r.role,arn:r.role_arn})},
          {title:'生效范围',width:218,render:(_,r)=><IamListText value={grantAuditScopeLabel(r,{id:scope,kind:scopeKind,name:scopeName})}/>},
        ]}/>}
    <IamListPager label="授权记录分页" number={trail.length} count={items.length} hasPage={Boolean(current?.page)}
      hasNext={Boolean(current?.page?.next_cursor)} limit={limit} onLimit={value=>{setLimit(value);setTrail([null]);}}
      onPrevious={()=>setTrail(p=>p.slice(0,-1))} onNext={()=>setTrail(p=>[...p,current.page.next_cursor])}/>
  </section>;
}
