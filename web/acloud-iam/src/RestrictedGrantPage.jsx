import React,{useEffect,useState} from 'react';
import {Alert,Button,Table,Tag} from '@arco-design/web-react';
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListText,IamListToolbar} from './IamList.jsx';
import {api,errorText} from './api.mjs';

// The server owns all visibility decisions and returns only redacted binding summaries.
export function RestrictedGrantPage({scope,scopeName,activeRole,filter,refresh,description='这里只显示已配置的绑定，不代表实际访问许可。'}){
  const [limit,setLimit]=useState(IAM_LIST_PAGE_SIZE);
  const [trail,setTrail]=useState([null]);
  const [retry,setRetry]=useState(0);
  const [reply,setReply]=useState(null);
  const request=JSON.stringify({scope,active_role:activeRole??null,filter:filter??null,
    limit,cursor:trail.at(-1)});
  const key=JSON.stringify([request,refresh,retry]);
  const current=reply?.key===key?reply:null;
  const items=current?.page?.items??[];
  const next=current?.page?.next_cursor;

  function reload(){
    setTrail([null]);
    setRetry(n=>n+1);
  }
  useEffect(()=>{
    const abort=new AbortController();
    api('/scoped/restricted-grants-page',{method:'POST',body:request,signal:abort.signal})
      .then(page=>{if(!abort.signal.aborted)setReply({key,page});})
      .catch(e=>{if(!abort.signal.aborted)setReply({key,status:e.status,error:e.status===403
        ?'当前角色没有查看此项目受限授权的权限。':e.status===409
          ?'授权数据已更新，请刷新后从第一页查看。':errorText(e)});});
    return()=>abort.abort();
  },[request,key]);

  return <section className="iam-list-panel" aria-label="受限授权绑定列表">
    <IamListToolbar refresh={reload} refreshLabel="刷新受限授权">
      <IamListText value={'当前项目：'+(scopeName||scope)}/>
    </IamListToolbar>
    <p>{description}</p>
    {current?.error?<Alert type={current.status===409?'warning':'error'} content={current.error}
      action={current.status===409?<Button size="small" onClick={reload}>返回第一页</Button>:null}/>:
      <Table className="iam-list-table" tableLayoutFixed size="small" border={false}
        loading={!current} data={items} pagination={false} scroll={{x:790}}
        rowKey={r=>JSON.stringify([r.scope,r.subject_kind,r.subject,r.role])} columns={[
          {title:'授权来源',dataIndex:'subject_kind',width:116,
            render:v=><Tag>{v==='group'?'用户组授权':'用户授权'}</Tag>},
          {title:'授权主体 ID',dataIndex:'subject',render:v=><IamListText value={v}/>},
          {title:'角色 ID',dataIndex:'role',render:v=><IamListText value={v}/>},
          {title:'资源类型',width:155,render:(_,r)=><IamListText value={r.service+' / '+r.resource_type}/>},
          {title:'数据范围',dataIndex:'resource_count',width:145,render:v=><IamListText value={'指定资源 · '+v+' 项'}/>},
        ]}/>}
    <IamListPager label="受限授权绑定分页" number={trail.length} count={items.length}
      hasPage={Boolean(current?.page)} hasNext={Boolean(next)} limit={limit}
      onLimit={value=>{setLimit(value);setTrail([null]);}}
      onPrevious={()=>setTrail(p=>p.slice(0,-1))} onNext={()=>{if(next)setTrail(p=>[...p,next]);}}/>
  </section>;
}
