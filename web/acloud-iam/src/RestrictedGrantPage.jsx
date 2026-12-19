import React,{useEffect,useState} from 'react';
import {Alert,Button,Table,Tag} from '@arco-design/web-react';
import {EscapeDrawer as Drawer} from '@acloud/console-shell';
import '@arco-design/web-react/es/Drawer/style/css.js';
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListText,IamListToolbar} from './IamList.jsx';
import {api,errorText} from './api.mjs';

function RestrictedGrantDrawer({request,scope,revision,onClose,onRefresh}){
  const [reply,setReply]=useState(null);
  useEffect(()=>{
    const abort=new AbortController();
    api('/scoped/restricted-grant-detail',{method:'POST',body:request,signal:abort.signal})
      .then(detail=>{
        if(abort.signal.aborted)return;
        if(detail?.revision!==revision||detail?.scope!==scope||!Array.isArray(detail?.items)){
          setReply({status:409,error:'授权数据已更新，请刷新列表后重新查看。'});
        }else setReply({detail});
      })
      .catch(e=>{if(!abort.signal.aborted)setReply({status:e.status,error:e.status===403
        ?'当前角色没有查看此绑定明细的权限。':e.status===409||e.status===404
          ?'授权数据已更新，请刷新列表后重新查看。':errorText(e)});});
    return()=>abort.abort();
  },[request,scope,revision]);

  const detail=reply?.detail;
  const stale=reply?.status===409||reply?.status===404;
  return <Drawer visible placement="right" width="min(560px, 100vw)" role="dialog"
    title="授权范围明细" aria-label="授权范围明细" aria-modal="true"
    maskClosable={false} focusLock autoFocus escToExit onCancel={onClose}
    footer={<Button onClick={onClose}>关闭</Button>}>
    {reply?.error?<Alert type={stale?'warning':'error'} content={reply.error}
      action={stale?<Button size="small" onClick={onRefresh}>刷新绑定列表</Button>:null}/>:
      <>
        {detail&&<p>已配置 {detail.resource_count} 个域名 · 当前可查看 {detail.items.length} 个</p>}
        {detail?.unavailable_count>0&&<Alert type="info"
          content={`另有 ${detail.unavailable_count} 个域名无法展示。`}/>}
        <Table className="iam-list-table" size="small" border={false} loading={!reply}
          pagination={false} rowKey="id" data={detail?.items??[]}
          columns={[{title:'域名',dataIndex:'name',render:v=><IamListText value={v}/>}]} />
      </>}
  </Drawer>;
}

// The list never requests DNS metadata. Detail is tied to the current page
// snapshot and selection; the backend owns all resource visibility decisions.
export function RestrictedGrantPage({scope,scopeName,activeRole,filter,refresh,overview=false,description='这里只显示已配置的绑定，不代表实际访问许可。'}){
  const [limit,setLimit]=useState(IAM_LIST_PAGE_SIZE);
  const [trail,setTrail]=useState([null]);
  const [retry,setRetry]=useState(0);
  const [reply,setReply]=useState(null);
  const [selection,setSelection]=useState(null);
  const request=JSON.stringify({scope,active_role:activeRole??null,filter:filter??null,
    limit,cursor:trail.at(-1),overview:overview||undefined});
  const key=JSON.stringify([request,refresh,retry]);
  const current=reply?.key===key?reply:null;
  const items=current?.page?.items??[];
  const next=current?.page?.next_cursor;
  const detailKey=JSON.stringify([key,current?.page?.revision]);
  const detail=selection?.key===detailKey?selection:null;

  // Forget an old selection even if the operator later returns to the
  // identical project/filter/page. The render guard above hides it immediately.
  useEffect(()=>{
    setSelection(previous=>previous?.key===detailKey?previous:null);
  },[detailKey]);

  function show(row){
    const revision=current?.page?.revision;
    if(!Number.isSafeInteger(revision))return;
    setSelection({key:detailKey,revision,request:JSON.stringify({scope,
      active_role:activeRole??null,expected_revision:revision,overview:overview||undefined,
      subject_kind:row.subject_kind,subject:row.subject,role:row.role})});
  }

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
        loading={!current} data={items} pagination={false} scroll={{x:880}}
        rowKey={r=>JSON.stringify([r.scope,r.subject_kind,r.subject,r.role])} columns={[
          {title:'授权来源',dataIndex:'subject_kind',width:116,
            render:v=><Tag>{v==='group'?'用户组授权':'用户授权'}</Tag>},
          {title:'授权主体 ID',dataIndex:'subject',render:v=><IamListText value={v}/>},
          {title:'角色 ID',dataIndex:'role',render:v=><IamListText value={v}/>},
          {title:'资源类型',width:155,render:(_,r)=><IamListText value={r.service+' / '+r.resource_type}/>},
          {title:'数据范围',dataIndex:'resource_count',width:145,render:v=><IamListText value={'指定资源 · '+v+' 项'}/>},
          {title:'操作',width:104,render:(_,row)=><Button type="text" size="mini" onClick={()=>show(row)}>查看明细</Button>},
        ]}/>}
    <IamListPager label="受限授权绑定分页" number={trail.length} count={items.length}
      hasPage={Boolean(current?.page)} hasNext={Boolean(next)} limit={limit}
      onLimit={value=>{setLimit(value);setTrail([null]);}}
      onPrevious={()=>setTrail(p=>p.slice(0,-1))} onNext={()=>{if(next)setTrail(p=>[...p,next]);}}/>
    {detail&&<RestrictedGrantDrawer key={detail.request} request={detail.request} scope={scope}
      revision={detail.revision} onClose={()=>setSelection(null)} onRefresh={()=>{setSelection(null);reload();}}/>}
  </section>;
}
