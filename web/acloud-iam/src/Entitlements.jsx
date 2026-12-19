import {IAM_LIST_PAGE_SIZE,IamListPager,IamListSearch,IamListText,IamTableTextAction} from './IamList.jsx';
import React,{useEffect,useState} from 'react';
import '@arco-design/web-react/es/Tabs/style/css.js';
import {Alert,Empty,Table,Tabs,Tag} from '@arco-design/web-react';
import {EscapeModal as Modal} from '@acloud/console-shell';
import {api,errorText} from './api.mjs';
import {RemoteOptions} from './GrantScopeForm.jsx';
import {RestrictedGrantPage} from './RestrictedGrantPage.jsx';
import './Entitlements.css';

const TABS=[['grants','授权明细'],['roles','角色与策略'],['policies','策略引用']];
const SCOPE_LABEL={system:'系统级',account:'账号级',project:'项目级'};
function ScopeLabel({scope,allProjects}) {
  return scope?<div className="iam-ent-scope"><Tag>{allProjects?'全部项目（*）':SCOPE_LABEL[scope.kind]??scope.kind}</Tag>
    <IamListText value={scope.label}/></div>:'—';
}

function EntryLabel({entry}) {
  const name=entry.name||entry.username||entry.id;
  return <IamListText value={entry.username&&entry.username!==name?name+' · '+entry.username:name}/>;
}

function ArnCell({arn}){
  return arn?<code className="iam-ent-arn" title={arn}>{arn}</code>:<span className="iam-list-muted">—</span>;
}

function EntryList({row,empty,onMore}) {
  if(!row.links.length)return <span className="iam-list-muted">{empty}</span>;
  const names=row.links.map(item=>item.name).join('、');
  const scopes=row.links.map(item=>item.name+' · '+item.scope.label).join('、');
  return <div className="iam-ent-relations">
    <span title={scopes}>{names}</span>
    <IamTableTextAction onClick={onMore}>{row.more_links?'查看更多':'查看关联'}</IamTableTextAction>
  </div>;
}

function useEntitlementPage(params,refresh,limit,enabled=true) {
  const filter=JSON.stringify({...params,limit});
  const first=[null];
  const [pager,setPager]=useState(null);
  const trail=pager?.filter===filter&&pager.refresh===refresh?pager.trail:first;
  const cursor=trail.at(-1);
  const key=JSON.stringify([filter,refresh,cursor]);
  const [state,setState]=useState(null);
  useEffect(()=>{
    if(!enabled)return;
    const controller=new AbortController();
    api('/scoped/entitlements-page',{method:'POST',body:JSON.stringify({...JSON.parse(filter),cursor}),
      signal:controller.signal})
      .then(data=>{if(!controller.signal.aborted)setState({key,data});})
      .catch(error=>{if(!controller.signal.aborted)setState({key,error});});
    return()=>controller.abort();
  },[enabled,filter,cursor,key]);
  const current=state?.key===key?state:null;
  return {data:current?.data,error:current?.error,busy:!current,
    number:trail.length,previous:()=>setPager({filter,refresh,trail:trail.slice(0,-1)}),
    next:()=>setPager({filter,refresh,trail:[...trail,current.data.next_cursor]})};
}

function EntitlementPager({page,limit,onLimit,label="授权关系分页"}){
  return <IamListPager label={label} number={page.number} count={page.data?.items.length}
    hasPage={!page.busy&&Boolean(page.data)} hasNext={!page.busy&&Boolean(page.data?.next_cursor)}
    onPrevious={page.previous} onNext={page.next} limit={limit} onLimit={onLimit}/>;
}

function LinkPage({scope,link,activeRole,close}){
  const page=useEntitlementPage({scope,tab:link.tab,target:link.target,link_view:link.view||undefined,
    active_role:activeRole??undefined},0,IAM_LIST_PAGE_SIZE);
  return <Modal title={link.name+' · '+(link.tab==='role_policies'?'关联策略':'引用角色')}
    visible footer={null} onCancel={close} unmountOnExit width="min(760px, calc(100vw - 24px))">
    <section className="iam-list-panel iam-ent-link-panel" aria-label="关联详情">
      {page.error?<Alert className="iam-list-error" type="error" content={errorText(page.error)}/>:<Table
        className="iam-list-table" size="small" tableLayoutFixed scroll={{x:590}}
        rowKey="id" data={page.data?.items??[]} loading={page.busy} pagination={false} border={false}
        columns={[{title:'对象',width:150,render:(_,row)=><EntryLabel entry={row}/>},
          {title:'所属范围',width:180,render:(_,row)=><ScopeLabel scope={row.scope}/>},
          {title:'资源名',render:(_,row)=><ArnCell arn={row.arn}/>} ]}/>}
      <EntitlementPager page={page} label="关联详情分页"/>
    </section>
  </Modal>;
}

export function Entitlements({scope,scopeKind,scopeName,activeRole}) {
  const [tab,setTab]=useState('grants');
  const [input,setInput]=useState('');
  const [query,setQuery]=useState('');
  const [filterScope,setFilterScope]=useState(null);
  const [limit,setLimit]=useState(IAM_LIST_PAGE_SIZE);
  const [refresh,setRefresh]=useState(0);
  const [link,setLink]=useState(null);
  useEffect(()=>{
    const timer=setTimeout(()=>setQuery(input.trim()),240);
    return()=>clearTimeout(timer);
  },[input]);
  const page=useEntitlementPage({scope,tab,query,filter_scope:filterScope?.id??undefined,
    active_role:activeRole??undefined},refresh,limit,tab!=='restricted');
  const busy=page.busy||input.trim()!==query;
  const rows=busy?[]:(page.data?.items??[]).map(row=>({...row,key:tab==='grants'
    ?JSON.stringify([row.scope.id,row.subject.kind,row.subject.id,row.role.id,Boolean(row.all_projects)]):row.id}));
  const openLinks=(row,kind)=>{
    const entry=tab==='grants'?row.role:row;
    setLink({tab:kind,target:entry.id,name:entry.name,view:row.link_view});
  };
  const policiesFor=row=><EntryList row={row} empty="无可见策略"
    onMore={()=>openLinks(row,'role_policies')}/>;
  const cols={
    grants:[
      {title:'授权方式',width:110,render:(_,row)=>row.subject.kind==='group'?<Tag color="arcoblue">用户组授权</Tag>:<Tag color="green">用户授权</Tag>},
      {title:'授权对象',width:150,render:(_,row)=><EntryLabel entry={row.subject}/>},
      {title:'主体资源名',width:170,render:(_,row)=><ArnCell arn={row.subject.arn}/>},
      {title:'角色',width:150,render:(_,row)=><EntryLabel entry={row.role}/>},
      {title:'角色资源名',width:170,render:(_,row)=><ArnCell arn={row.role.arn}/>},
      {title:'关联策略',width:200,render:(_,row)=>policiesFor(row)},
      {title:'生效范围',width:185,render:(_,row)=><ScopeLabel scope={row.scope} allProjects={row.all_projects}/>},
      {title:'数据范围',width:105,render:()=> <Tag>全量</Tag>},
    ],
    roles:[
      {title:'角色',width:175,render:(_,row)=><EntryLabel entry={row}/>},
      {title:'资源名',width:220,render:(_,row)=><ArnCell arn={row.arn}/>},
      {title:'所属范围',width:200,render:(_,row)=><ScopeLabel scope={row.scope}/>},
      {title:'关联策略',width:250,render:(_,row)=>policiesFor(row)},
    ],
    policies:[
      {title:'策略',width:175,render:(_,row)=><EntryLabel entry={row}/>},
      {title:'资源名',width:220,render:(_,row)=><ArnCell arn={row.arn}/>},
      {title:'所属范围',width:200,render:(_,row)=><ScopeLabel scope={row.scope}/>},
      {title:'引用角色',width:300,render:(_,row)=><EntryList row={row} empty="无可见引用角色"
        onMore={()=>openLinks(row,'policy_roles')}/>},
    ],
  };
  return <section className="iam-entitlements" aria-label="角色与策略授权" data-testid="iam-entitlements">
    <Tabs className="iam-ent-tabs" type="line" activeTab={tab} lazyload destroyOnHide animation={false}
      onChange={next=>{setTab(next);setFilterScope(null);setLink(null);}}
      renderTabHeader={(props,Header)=><div role="tablist" aria-label="授权关系视图"><Header {...props}/></div>}>
      {TABS.map(([id,label])=><Tabs.TabPane key={id} title={label}>
        {id===tab&&<>
        <div className="iam-list-panel iam-ent-list-panel">
        <IamListSearch name="搜索授权关系" value={input} onChange={setInput} onSearch={setQuery}
          placeholder="搜索用户、角色、策略、范围或 ARN" refreshLabel="刷新授权全览" refresh={()=>setRefresh(v=>v+1)}>
          <RemoteOptions loadOnOpen key={tab} endpoint="/scoped/workspace-choices-page"
            params={{within:scope,include_ancestors:tab!=='grants'}} label={tab==='grants'?'筛选生效范围':'筛选所属范围'}
            placeholder={tab==='grants'?'全部生效范围':'全部所属范围'} selected={filterScope} pick={setFilterScope}
            format={item=>item.parent_name?item.parent_name+' / '+item.name:item.name}/>
        </IamListSearch>
        {page.error&&!busy?<Alert className="iam-list-error" type="error" content={errorText(page.error)}/>:<Table className="iam-list-table" size="small" tableLayoutFixed data={rows} rowKey="key"
          columns={cols[tab]} border={false} scroll={{x:tab==='grants'?1240:880}} pagination={false} loading={busy}
          noDataElement={<Empty description={input.trim()||filterScope?'没有符合条件的记录':'当前范围暂无可见记录'}/>}/>}
        <EntitlementPager page={busy?{...page,busy:true}:page} limit={limit} onLimit={setLimit}/>
        </div>
        </>}
      </Tabs.TabPane>)}
      {scopeKind==='project'&&<Tabs.TabPane key="restricted" title="受限授权">
        {tab==='restricted'&&<RestrictedGrantPage scope={scope} scopeName={scopeName}
          activeRole={activeRole} refresh={refresh} overview/>}
      </Tabs.TabPane>}
    </Tabs>
    {link&&<LinkPage scope={scope} link={link} activeRole={activeRole} close={()=>setLink(null)}/>}
  </section>;
}
