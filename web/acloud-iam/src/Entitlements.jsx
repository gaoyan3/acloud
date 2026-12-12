import {IamListToolbar} from './IamList.jsx';
import React,{useEffect,useState} from 'react';
import '@arco-design/web-react/es/Tabs/style/css.js';
import {Alert,Button,Empty,Input,Table,Tabs,Tag} from '@arco-design/web-react';
import {EscapeModal as Modal} from '@acloud/console-shell';
import {api,errorText} from './api.mjs';
import {RemoteOptions} from './GrantScopeForm.jsx';
import {ResourceName} from './ResourceName.jsx';
import './Entitlements.css';

const TABS=[['grants','授权明细'],['roles','角色与策略'],['policies','策略引用']];
const SCOPE_LABEL={system:'系统级',account:'账号级',project:'项目级'};
const PAGE_SIZE=15;

function ScopeLabel({scope,allProjects}) {
  return scope?<div className="iam-ent-scope"><Tag>{allProjects?'全部项目（*）':SCOPE_LABEL[scope.kind]??scope.kind}</Tag><span>{scope.label}</span></div>:'—';
}

function EntryLabel({entry}) {
  return <div className="iam-ent-entry">
    <strong>{entry.name}</strong>
    {entry.username&&entry.username!==entry.name&&<span className="iam-ent-muted">{entry.username}</span>}
    <ResourceName arn={entry.arn}/>
  </div>;
}

function EntryList({row,empty,onMore}) {
  if(!row.links.length)return <span className="iam-ent-muted">{empty}</span>;
  return <div>
    <ul className="iam-ent-relations">{row.links.map(item=><li key={item.id} title={item.arn??item.id}>
      <span>{item.name}</span><small>{item.scope.label}</small>
    </li>)}</ul>
    {row.more_links&&<Button type="text" size="small" onClick={onMore}>查看更多</Button>}
  </div>;
}

function useEntitlementPage(params,refresh) {
  const filter=JSON.stringify(params);
  const first=[null];
  const [pager,setPager]=useState(null);
  const trail=pager?.filter===filter&&pager.refresh===refresh?pager.trail:first;
  const cursor=trail.at(-1);
  const key=JSON.stringify([filter,refresh,cursor]);
  const [state,setState]=useState(null);
  useEffect(()=>{
    const controller=new AbortController();
    api('/scoped/entitlements-page',{method:'POST',body:JSON.stringify({...JSON.parse(filter),limit:PAGE_SIZE,cursor}),
      signal:controller.signal})
      .then(data=>{if(!controller.signal.aborted)setState({key,data});})
      .catch(error=>{if(!controller.signal.aborted)setState({key,error});});
    return()=>controller.abort();
  },[filter,cursor,key]);
  const current=state?.key===key?state:null;
  return {data:current?.data,error:current?.error,busy:!current,
    number:trail.length,previous:()=>setPager({filter,refresh,trail:trail.slice(0,-1)}),
    next:()=>setPager({filter,refresh,trail:[...trail,current.data.next_cursor]})};
}

function PageButtons({page}){
  return <div className="iam-ent-tools" aria-label="授权关系分页">
    <Button disabled={page.busy||page.number<=1} onClick={page.previous}>上一页</Button>
    <span role="status">第 {page.number} 页</span>
    <Button disabled={page.busy||!page.data?.next_cursor} onClick={page.next}>下一页</Button>
  </div>;
}

function LinkPage({scope,link,activeRole,close}){
  const page=useEntitlementPage({scope,tab:link.tab,target:link.target,link_view:link.view||undefined,
    active_role:activeRole??undefined},0);
  return <Modal title={link.name+' · '+(link.tab==='role_policies'?'关联策略':'引用角色')}
    visible footer={null} onCancel={close} unmountOnExit>
    {page.error?<Alert type="error" content={errorText(page.error)}/>:<Table
      rowKey="id" data={page.data?.items??[]} loading={page.busy} pagination={false} border={false}
      columns={[{title:'对象',render:(_,row)=><EntryLabel entry={row}/>},{title:'所属范围',render:(_,row)=><ScopeLabel scope={row.scope}/>}]}/>}
    <PageButtons page={page}/>
  </Modal>;
}

export function Entitlements({scope,scopes=[],activeRole}) {
  const [tab,setTab]=useState('grants');
  const [input,setInput]=useState('');
  const [query,setQuery]=useState('');
  const [filterScope,setFilterScope]=useState(null);
  const [refresh,setRefresh]=useState(0);
  const [link,setLink]=useState(null);
  useEffect(()=>{
    const timer=setTimeout(()=>setQuery(input.trim()),240);
    return()=>clearTimeout(timer);
  },[input]);
  const page=useEntitlementPage({scope,tab,query,filter_scope:filterScope?.id??undefined,
    active_role:activeRole??undefined},refresh);
  const busy=page.busy||input.trim()!==query;
  const rows=busy?[]:(page.data?.items??[]).map(row=>({...row,key:tab==='grants'
    ?JSON.stringify([row.scope.id,row.subject.kind,row.subject.id,row.role.id,Boolean(row.all_projects)]):row.id}));
  const byScope=new Map(scopes.map(s=>[s.id,s]));
  const openLinks=(row,kind)=>{
    const entry=tab==='grants'?row.role:row;
    setLink({tab:kind,target:entry.id,name:entry.name,view:row.link_view});
  };
  const policiesFor=row=><EntryList row={row} empty="无可见策略"
    onMore={()=>openLinks(row,'role_policies')}/>;
  const cols={
    grants:[
      {title:'授权方式',width:110,render:(_,row)=>row.subject.kind==='group'?<Tag color="arcoblue">用户组授权</Tag>:<Tag color="green">直接授权</Tag>},
      {title:'授权对象',width:195,render:(_,row)=><EntryLabel entry={row.subject}/>},
      {title:'角色',width:175,render:(_,row)=><EntryLabel entry={row.role}/>},
      {title:'关联策略',width:225,render:(_,row)=>policiesFor(row)},
      {title:'生效范围',width:185,render:(_,row)=><ScopeLabel scope={row.scope} allProjects={row.all_projects}/>},
    ],
    roles:[
      {title:'角色',width:210,render:(_,row)=><EntryLabel entry={row}/>},
      {title:'所属范围',width:200,render:(_,row)=><ScopeLabel scope={row.scope}/>},
      {title:'关联策略',width:250,render:(_,row)=>policiesFor(row)},
    ],
    policies:[
      {title:'策略',width:210,render:(_,row)=><EntryLabel entry={row}/>},
      {title:'所属范围',width:200,render:(_,row)=><ScopeLabel scope={row.scope}/>},
      {title:'引用角色',width:300,render:(_,row)=><EntryList row={row} empty="无可见引用角色"
        onMore={()=>openLinks(row,'policy_roles')}/>},
    ],
  };
  return <section className="scope-section iam-entitlements" aria-label="角色与策略授权" data-testid="iam-entitlements">
    <header className="iam-ent-header">
      <div><strong>当前查看：{page.data?.scope.label??byScope.get(scope)?.name??'授权范围'}</strong></div>
    </header>
    <Tabs className="iam-ent-tabs" type="line" activeTab={tab} lazyload destroyOnHide animation={false}
      onChange={next=>{setTab(next);setFilterScope(null);}}
      renderTabHeader={(props,Header)=><div role="tablist" aria-label="授权关系视图"><Header {...props}/></div>}>
      {TABS.map(([id,label])=><Tabs.TabPane key={id} title={label}>
        {id===tab&&<>
        <IamListToolbar className="iam-ent-list-toolbar" refreshLabel="刷新授权全览" refresh={()=>setRefresh(v=>v+1)}>
          <Input className="iam-group-search" value={input} onChange={setInput} allowClear aria-label="搜索授权关系" placeholder="按用户、角色、策略、范围或 ARN 搜索"/>
          <RemoteOptions key={tab} endpoint="/scoped/workspace-choices-page"
            params={{within:scope,include_ancestors:tab!=='grants'}} label={tab==='grants'?'筛选生效范围':'筛选所属范围'}
            placeholder={tab==='grants'?'全部生效范围':'全部所属范围'} selected={filterScope} pick={setFilterScope}
            format={item=>item.parent_name?item.parent_name+' / '+item.name:item.name}/>
        </IamListToolbar>
        {page.error&&!busy?<Alert type="error" content={errorText(page.error)}/>:<Table className="iam-list-table" size="small" tableLayoutFixed data={rows} rowKey="key"
          columns={cols[tab]} border={false} scroll={{x:tab==='grants'?890:660}} pagination={false} loading={busy}
          noDataElement={<Empty description={input.trim()||filterScope?'没有符合条件的记录':'当前范围暂无可见记录'}/>}/>}
        <PageButtons page={busy?{...page,busy:true}:page}/>
        <p className="scope-ownership-hint">这里只展示已配置的授权关系。实际请求是否允许，由 IAM Policy 按请求和策略条件判定。</p>
        </>}
      </Tabs.TabPane>)}
    </Tabs>
    {link&&<LinkPage scope={scope} link={link} activeRole={activeRole} close={()=>setLink(null)}/>}
  </section>;
}
