import React,{useEffect,useState} from 'react';
import {Alert,Button,Input,Table,Tabs} from '@arco-design/web-react';
import {EscapePopconfirm as Popconfirm} from '@acloud/console-shell';
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListSearch,IamListToolbar,IamListText,IamTableTextAction} from './IamList.jsx';
import {api,errorText} from './api.mjs';
import {IconRight,IconSearch} from '@arco-design/web-react/icon';
import {roleOwnerLabel} from './GrantScopeForm.jsx';
import {GroupPermissionPolicies} from './GroupPermissionPolicies.jsx';
import {RestrictedGrantPage} from './RestrictedGrantPage.jsx';

export function WorkspaceGrantPage({scopeKind,scopeName,...props}){
  const [tab,setTab]=useState('ordinary');
  if(scopeKind!=='project')return <GrantPage {...props}/>;
  return <Tabs className="iam-catalogue-detail-tabs" type="line" activeTab={tab}
    onChange={setTab} lazyload destroyOnHide={false} animation={false}>
    <Tabs.TabPane key="ordinary" title="普通授权">
      <GrantPage {...props} visible={tab==='ordinary'}/>
    </Tabs.TabPane>
    <Tabs.TabPane key="restricted" title="受限授权">
      {tab==='restricted'&&<RestrictedGrantPage scope={props.scope} scopeName={scopeName}
        activeRole={props.activeRole} refresh={props.refresh}/>}
    </Tabs.TabPane>
  </Tabs>;
}

export function GrantPage({scope,accountScope,accountName,activeRole,byScope,refresh,onRevoke,user,group,roleHref,follow,compact=false,groupPermissions=null,toolbarActions,visible=true}) {
  const [text,setText]=useState('');
  const [query,setQuery]=useState('');
  const [limit,setLimit]=useState(compact&&!groupPermissions&&!accountScope?15:IAM_LIST_PAGE_SIZE);
  const [trail,setTrail]=useState([null]);
  const [state,setState]=useState(null);
  const [failure,setFailure]=useState(null);
  const [recovery,setRecovery]=useState(null);
  const [pending,setPending]=useState(false);
  const [retry,setRetry]=useState(0);
  const [expanded,setExpanded]=useState([]);
  const cursor=trail.at(-1);
  const role=activeRole?.role, roleAccount=activeRole?.account;
  const requestKey=JSON.stringify([scope,accountScope,user,group,role,roleAccount,query,limit,cursor,refresh,retry]);
  const data=state?.key===requestKey?state.data:null;
  const error=failure?.key===requestKey?failure.message:null;
  useEffect(()=>{
    if(!visible)return;
    const abort=new AbortController();
    api('/scoped/grants-page',{method:'POST',signal:abort.signal,body:JSON.stringify({
      scope,all_projects:accountScope,query,limit,cursor,
      ...(user?{user}:{}),
      ...(group?{group}:{}),
      ...(role?{active_role:{account:roleAccount,role}}:{})
    })}).then(data=>{
      if(abort.signal.aborted)return;
      setState({key:requestKey,data});
      // A successful read requested after a lost write reply is the only
      // thing that clears verification. An older or failed read cannot.
      setRecovery(current=>current?.requestedRetry!=null&&retry>=current.requestedRetry?null:current);
    })
      .catch(e=>{if(!abort.signal.aborted)setFailure({key:requestKey,message:errorText(e)});});
    return()=>abort.abort();
  },[requestKey,visible]);
  const targetScope=r=>r.all_projects?'全部项目（*） · '+(r.scope_name??r.scope):
    r.scope===scope&&accountScope?'账号：'+(r.scope_name??accountName??byScope?.get(r.scope)?.name??r.scope):
    r.scope_kind==='project'&&accountScope?'项目：'+(r.scope_name??r.scope):
    byScope?.get(r.scope)?.name??r.scope_name??r.scope;
  const rowKey=r=>JSON.stringify([r.scope,r.kind,r.subject,r.role,Boolean(r.all_projects)]);
  useEffect(()=>{setExpanded([]);},[requestKey]);
  useEffect(()=>{
    if(!groupPermissions)return;
    const timer=setTimeout(()=>{
      const next=text.trim();
      if(next!==query){setQuery(next);setTrail([null]);}
    },250);
    return()=>clearTimeout(timer);
  },[text,query,Boolean(groupPermissions)]);
  function reload(){
    setTrail([null]);
    setFailure(null);
    if(recovery)setRecovery({...recovery,requestedRetry:retry+1});
    setRetry(retry+1);
  }
  async function revoke(row){
    if(!data||pending||recovery)return;
    setPending(true);
    setFailure(null);
    try{await onRevoke(row,data.revision);setTrail([null]);}
    catch(e){
      if(e.uncertain)setRecovery({message:errorText(e),requestedRetry:null});
      else if(e.status===409){
        setTrail([null]);setRetry(n=>n+1);
        setFailure({key:'mutation',message:'数据已更新，请重新查看后再撤销。'});
      }else setFailure({key:'mutation',message:errorText(e)});
    }finally{setPending(false);}
  }
  return <section className={'iam-list-panel'+(groupPermissions?' iam-group-list iam-group-detail-members':'')} aria-label="授权绑定列表">
    {groupPermissions?<IamListToolbar className="iam-group-toolbar" refreshLabel="刷新权限" refresh={reload}
      actions={<Button type="primary" disabled={!groupPermissions.canAdd||!data?.subject_name} onClick={()=>groupPermissions.onAdd(data.subject_name)}>添加权限</Button>}>
      <Input className="iam-group-search" prefix={<IconSearch/>} aria-label="搜索角色授权" placeholder="搜索角色或生效范围"
        value={text} onChange={setText} onPressEnter={()=>{setQuery(text.trim());setTrail([null]);}} allowClear/>
    </IamListToolbar>:<IamListSearch name="搜索授权绑定" placeholder="搜索主体、角色或生效范围" value={text}
      onChange={setText} onSearch={q=>{setQuery(q);setTrail([null]);}} refresh={reload}
      refreshLabel="刷新授权绑定" actions={toolbarActions}/>}
    {(error||failure?.key==='mutation')&&<Alert className="iam-list-error" type="error" content={error??failure.message}
      action={error&&!recovery?<Button size="small" onClick={()=>setRetry(n=>n+1)}>重试</Button>:null}/>}
    {recovery&&<Alert className="iam-list-error" type="warning" content={recovery.message}
      action={<Button size="small" onClick={reload}
        loading={recovery.requestedRetry===retry&&!data&&!error}>刷新并核对授权</Button>}/>}
    <Table className="iam-list-table" tableLayoutFixed size="small" border={false} loading={!data&&!error} data={data?.items??[]} pagination={false} scroll={compact?undefined:{x:520}}
      rowKey={rowKey} {...(groupPermissions?{
        expandedRowKeys:expanded,
        onExpandedRowsChange:setExpanded,
        expandProps:{width:116,rowExpandable:()=>true,icon:({expanded,record})=><Button type="text" size="small"
          className="iam-group-policy-toggle" aria-expanded={expanded}
          aria-label={'关联策略 '+record.role_name}>
          <IconRight aria-hidden="true"/>关联策略
        </Button>},
        expandedRowRender:r=>expanded.includes(rowKey(r))?<GroupPermissionPolicies row={r} activeRole={activeRole} refresh={refresh}/>:null,
      }:{})} columns={[
        ...(!compact?[{title:'授权主体',dataIndex:'subject_name',render:(_,r)=><IamListText value={(r.kind==='group'?'用户组 ':'用户 ')+r.subject_name}/>}]:[]),
        {title:'角色',dataIndex:'role_name',render:(v,r)=>roleHref?
          <IamTableTextAction href={roleHref(r)} onClick={follow} title={v}>{v}</IamTableTextAction>:<IamListText value={v}/> },
        ...(!compact||groupPermissions?[{title:'角色归属',dataIndex:'role_owner_kind',render:(_,r)=><IamListText value={roleOwnerLabel(r.role_owner_kind,r.role_owner_name)||'—'}/>}]:[]),
        ...(!compact||groupPermissions||accountScope?[{title:'生效范围',dataIndex:'scope',render:(_,r)=><IamListText value={targetScope(r)}/>}]:[]),
        ...(onRevoke?[{title:'操作',dataIndex:'actions',width:groupPermissions?130:80,align:groupPermissions?'left':'right',render:(_,r)=>
          <Popconfirm key={requestKey+'|'+rowKey(r)} title={compact||r.all_projects
            ?'撤销角色「'+r.role_name+'」'+(accountScope||r.all_projects?'在「'+targetScope(r)+'」的授权':'')+'？'
            :'撤销'+(r.kind==='group'?'用户组':'用户')+'「'+r.subject_name+'」在「'+targetScope(r)+'」的角色「'+r.role_name+'」授权？'}
            onOk={()=>revoke(r)} okButtonProps={{disabled:pending||Boolean(recovery)}}>
            <Button type="text" status="danger" size="mini" disabled={pending||Boolean(recovery)}
              aria-label={compact||r.all_projects?'撤销角色 '+r.role_name:'撤销 '+r.subject_name+' 的 '+r.role_name}>
              {groupPermissions?'移除权限':'撤销'}
            </Button>
          </Popconfirm>}]:[]),
      ]}/>
    <IamListPager label="授权绑定分页" number={trail.length} hasPage={Boolean(data)} hasNext={Boolean(data?.next_cursor)}
      count={data?.items.length} limit={limit} onLimit={v=>{setLimit(v);setTrail([null]);}}
      onPrevious={()=>setTrail(t=>t.slice(0,-1))} onNext={()=>setTrail(t=>[...t,data.next_cursor])}/>
  </section>;
}
