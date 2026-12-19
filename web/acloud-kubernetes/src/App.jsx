import React, { lazy, Suspense, useEffect, useMemo, useState } from 'react';
import { ConsoleHeader, RemoteWorkspaceSelect, consoleHomeHref, consoleLoginHref, deployedConsoleLinks } from '@acloud/console-shell';
import {syncWorkspaceLocation} from '@acloud/console-shell/workspace-url';
import {Alert,Button,ConfigProvider,Input,Spin,Table,Tag} from '@arco-design/web-react';
import {EscapeModal as Modal,EscapePopconfirm as Popconfirm,EscapeSelect as Select} from '@acloud/console-shell';
import zhCN from '@arco-design/web-react/es/locale/zh-CN';
import { clusterHref, getJson, loginHref, mutateCluster, registerCluster } from './api.mjs';
import { parseWorkspace, resolveWorkspace, validOrigin, workspaceHref } from './workspace.mjs';
import { KubeMark, StatusTag, nodeCount, value } from './presentation.jsx';
import { InventoryBoard } from './InventoryBoard.jsx';
import {PageFooter,useServerPages} from './serverPages.jsx';

const ClusterDetail = lazy(() => import('./ClusterDetail.jsx'));

const icons = {
  clusters: 'M5 4h14v5H5z M5 10.5h14v5H5z M5 17h14v3H5z M8 6.5h.01 M8 13h.01',
  nodes: 'M4 5h16v10H4z M8 19h8 M12 15v4 M7 8h2m-2 3h2',
  pods: 'M12 3l8 4.5v9L12 21l-8-4.5v-9z M4 7.5l8 4.5 8-4.5 M12 12v9',
  account: 'M4 20V5h16v15 M8 8h8 M8 12h8 M8 16h3 M3 20h18',
  grid: 'M3.5 4h6v6h-6z M14.5 4h6v6h-6z M3.5 14h6v6h-6z M14.5 14h6v6h-6z',
  filter: 'M3.5 6h17 M6.5 12h11 M10 18h4',
  refresh: 'M20 11a8 8 0 1 0-2.4 6 M20 4v7h-7',
  arrow: 'M5 12h14 M13 6l6 6-6 6',
  check: 'm5 12 4 4 10-10',
  eye: 'M2 12s4-6 10-6 10 6 10 6-4 6-10 6-10-6-10-6z M12 9a3 3 0 1 1 0 6 3 3 0 0 1 0-6z',
};

function Icon({ name, size = 18 }) {
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
    strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={icons[name]} /></svg>;
}

const SECTIONS=[
  {id:'clusters',label:'全部集群',path:''},
  {id:'nodes',label:'节点',path:'nodes'},
  {id:'pods',label:'Pod',path:'pods'},
];

function sectionFromLocation(){
  const pathname=location.pathname.replace(/^\/kubernetes(?=\/|$)/,'').replace(/^\/+|\/+$/g,'');
  return SECTIONS.find(section=>section.path===pathname)?.id??'clusters';
}

function sectionHref(section,context){
  const url=new URL(location.href);
  const prefix=/^\/kubernetes(?:\/|$)/.test(url.pathname)?'/kubernetes':'';
  url.pathname=prefix+'/'+section.path;
  url.search='';url.hash='';
  return workspaceHref(url.href,context);
}

function loginUrl() { return deployedConsoleLinks()?consoleLoginHref('kubernetes'):(location.pathname.startsWith('/kubernetes/')?consoleHomeHref():loginHref(location.href)); }

function useSession(attempt,workspace,compact) {
  const [session,setSession]=useState(null);
  const key=JSON.stringify([attempt,compact,compact?workspace.scope:null,compact?workspace.role:null,workspace.error??null]);
  useEffect(()=>{
    if(workspace.error)return;
    const controller=new AbortController();
    const request=compact?getJson('/api/scoped/workspace-context',{
      method:'POST',signal:controller.signal,headers:{'Content-Type':'application/json'},
      body:JSON.stringify({product:'kubernetes',scope:workspace.scope,role:workspace.role})
    }):getJson('/api/session',{signal:controller.signal});
    request.then(data=>{
      if(controller.signal.aborted)return;
      if(compact&&data.session_view!=='workspace-v1')throw new Error('Kubernetes 会话版本无效');
      setSession({key,pending:false,data,error:null});
    }).catch(error=>{
      if(controller.signal.aborted)return;
      setSession({key,pending:false,data:error.status===401?{authenticated:false}:null,error:error.status===401?null:error});
    });
    return()=>controller.abort();
  },[key]);
  return session?.key===key?session:{pending:true,data:null,error:null};
}

function Landing({ pending, error, retry }) {
  return <div className="kw-landing">
    <section className="kw-landing-card">
      <KubeMark size={48}/>
      <div className="kw-eyebrow">ACLOUD CONSOLE</div>
      <h1>Kubernetes</h1>
      <p>在工作区中查看你有权限访问的集群。</p>
      {pending ? <Spin tip="正在加载会话…" /> : error ?
        <><Alert type="error" content="会话服务暂不可用，请重试。" /><Button onClick={retry}>重新加载</Button></> :
        <a className="kw-login" href={loginUrl()}>使用 ACloud 账号登录 <Icon name="arrow" size={16}/></a>}
    </section>
  </div>;
}

function EmptyCard({ icon = 'clusters', title, description, children }) {
  return <div className="kw-empty" role="status">
    <div className="kw-empty-icon"><Icon name={icon} size={25}/></div>
    <strong>{title}</strong>
    {description && <p>{description}</p>}
    {children}
  </div>;
}

const fixtureLabel = <><Icon name="eye" size={13}/> 仅演示数据 · 不连接真实集群</>;

function ClusterBoard({ selected, requested, scopeNames, registrationScopes, registrationAccount }) {
  const [search, setSearch] = useState('');
  const [keyword,setKeyword]=useState('');
  const [reload,setReload]=useState(0);
  const {scope,role}=requested;
  const criteria=JSON.stringify([scope,role,keyword,reload]);
  const clusters=useServerPages(criteria,after=>scope?clusterHref(scope,role,{q:keyword,after}):null);
  const refresh=()=>setReload(value=>value+1);
  function applySearch(text){
    setOpened(null);
    setKeyword(String(text??'').trim());
  }
  const [opened, setOpened] = useState(null);
  const [editing,setEditing]=useState(null);
  const [registration,setRegistration]=useState(null);
  const [notice,setNotice]=useState('');
  const [mutationError,setMutationError]=useState('');
  const [busy,setBusy]=useState(false);
  async function change(item,method,fields){
    if(busy)return;
    setBusy(true);setMutationError('');setNotice('');
    try{
      await mutateCluster(requested.scope,requested.role,item,method,fields);
      setEditing(null);
      if(method==='DELETE')setOpened(null);
      setNotice(method==='DELETE'?'已从集群目录移除':'已保存集群信息');
      refresh();
    }catch(error){setMutationError(error.message);}
    finally{setBusy(false);}
  }
  async function addCluster(){
    if(busy||!registration?.scope||!registration.name.trim())return;
    setBusy(true);setMutationError('');setNotice('');
    try{
      const added=await registerCluster(registration.scope,requested.role,{name:registration.name,description:registration.description});
      setRegistration(null);
      setKeyword('');setSearch('');
      setNotice('已添加到集群目录。资源 ARN：'+added.arn+'。列表仍按 IAM 查看权限筛选。');
      refresh();
    }catch(error){setMutationError(error.message);}
    finally{setBusy(false);}
  }
  const entries = Array.isArray(clusters.data?.items) ? clusters.data.items : [];
  const picked = entries.find(item => item.id === opened);
  const columns = [
    { title: '集群名称', dataIndex: 'name', width: 230, render: (_, item) =>
      <Button type="text" className="kw-cluster-link" onClick={() => setOpened(item.id)}>
        <span className="kw-cluster-icon"><KubeMark size={23} /></span>
        <span><strong>{value(item.name)}</strong><small>{value(item.id)}</small></span>
      </Button> },
    { title: '状态', dataIndex: 'status', width: 100, render: status => <StatusTag status={status} /> },
    { title: '提供商 / 地域', dataIndex: 'region', width: 165, render: (_, item) =>
      <div className="kw-provider"><span>{value(item.provider)}</span><small>{value(item.region)}</small></div> },
    { title: 'Kubernetes 版本', dataIndex: 'version', width: 145, render: version => <code>{value(version)}</code> },
    { title: '节点', dataIndex: 'nodes', width: 85, align: 'right', render: nodeCount },
    ...(clusters.data?.source==='directory'?[{title:'操作',width:112,render:(_,item)=><div className="kw-tools">
      <Button size="small" type="text" aria-label={'修改 '+item.name}
        onClick={()=>{setMutationError('');setEditing({item,name:item.name,description:item.description??''});}}>修改</Button>
      <Popconfirm title="从目录移除此集群？不会删除真实 Kubernetes 集群。" onOk={()=>change(item,'DELETE')}>
        <Button size="small" type="text" status="danger" aria-label={'移除 '+item.name} disabled={busy}>移除</Button>
      </Popconfirm>
    </div>}]:[]),
  ];

  return <>
    <section className="kw-page-heading">
      <div>
        <div className="kw-eyebrow"><KubeMark size={18}/> Kubernetes</div>
        <h1>全部集群</h1>
        <p>查看当前账号或项目中有权访问的 Kubernetes 集群。</p>
      </div>
      <div className="kw-tools">
        <Button type="secondary" icon={<Icon name="refresh" size={15}/>} onClick={refresh} disabled={!requested.scope || clusters.pending}>刷新</Button>
        {clusters.data?.source!=='fixture'&&registrationScopes.length>0&&<Button type="primary" onClick={()=>{
          setMutationError('');setNotice('');
          setRegistration({scope:(registrationScopes.find(s=>s.is_default)??registrationScopes[0]).id,name:'',description:''});
        }}>添加集群</Button>}
      </div>
    </section>
    {clusters.data?.source === 'fixture' && <div className="kw-fixture" data-testid="fixture-label">{fixtureLabel}</div>}
    {clusters.data?.source === 'directory' && <div className="kw-fixture" data-testid="directory-label">仅管理目录记录，不操作真实集群。</div>}
    {notice&&<Alert type="success" content={notice}/>}
    {mutationError&&!editing&&!registration&&<Alert type="error" content={mutationError}/>}
    {registration&&<Modal title="添加集群" visible okText="添加" confirmLoading={busy}
      cancelButtonProps={{disabled:busy}} closable={!busy} maskClosable={false} escToExit={!busy}
      okButtonProps={{disabled:!registration.scope||!registration.name.trim()}} onCancel={()=>{if(!busy)setRegistration(null);}} onOk={addCluster}>
      <p>只登记集群信息，不会连接真实 Kubernetes 集群。集群 ID 自动生成。</p>
      {mutationError&&<Alert type="error" content={mutationError}/>}
      <label>归属范围{registrationAccount?<RemoteWorkspaceSelect kind="project" account={registrationAccount.id}
        scope={requested.scope} value={registration.scope===registrationAccount.id?'':registration.scope}
        displayName={registrationScopes.find(s=>s.id===registration.scope)?.name}
        ui={{aria:'归属范围',defaultLabel:'账号级 · '+registrationAccount.name,testId:'register-workspace'}}
        load={loadWorkspaceProjects} onChange={scope=>setRegistration(d=>({...d,scope:scope||registrationAccount.id}))}/>:
        <Select aria-label="归属范围" value={registration.scope}
        options={registrationScopes.map(s=>({value:s.id,label:s.kind==='account'?'账号级 · '+s.name:s.kind==='project'?s.slug+' · '+s.name:s.name}))}
        onChange={scope=>setRegistration(d=>({...d,scope}))}/>}</label>
      <label>集群名称<Input aria-label="集群名称" value={registration.name} maxLength={128}
        onChange={name=>setRegistration(d=>({...d,name}))}/></label>
      <label>说明<Input aria-label="说明" value={registration.description} maxLength={500}
        onChange={description=>setRegistration(d=>({...d,description}))}/></label>
    </Modal>}
    {editing&&<Modal title={'修改集群 · '+editing.item.name} visible okText="保存" confirmLoading={busy}
      okButtonProps={{disabled:!editing.name.trim()}} onCancel={()=>setEditing(null)} onOk={()=>change(editing.item,'PATCH',{name:editing.name,description:editing.description})}>
      {mutationError&&<Alert type="error" content={mutationError}/>}
      <label>集群名称<Input aria-label="集群名称" value={editing.name} maxLength={128}
        onChange={name=>setEditing(d=>({...d,name}))}/></label>
      <label>说明<Input aria-label="说明" value={editing.description} maxLength={500}
        onChange={description=>setEditing(d=>({...d,description}))}/></label>
    </Modal>}
    {!requested.scope ? <EmptyCard icon="account"
      title="还没有选定工作区" description="请从账号和项目筛选器选择范围。" /> :
      clusters.error ? <EmptyCard
        title={clusters.error.status === 403 ? '没有查看集群的权限' :
          clusters.error.status === 401 ? '登录已失效' : '暂时无法加载集群'}
        description={clusters.error.message}>
        {clusters.error.status === 401 ? <a className="kw-login" href={loginUrl()}>重新登录</a> :
          clusters.error.status !== 403 && <Button onClick={refresh}>重试</Button>}
      </EmptyCard> : <>
      <section className="kw-board" data-testid="cluster-board">
        <header className="kw-board-top">
          <div><h2>集群列表</h2><p>{selected?.name ?? '工作区'}</p></div>
          <div className="kw-tools">
            <Input.Search aria-label="搜索集群" value={search} onChange={setSearch} allowClear
              searchButton="搜索" placeholder="搜索集群名称、ID 或说明"
              onSearch={applySearch} onClear={()=>applySearch('')}/>
          </div>
        </header>
        {clusters.pending ? <div className="kw-busy" role="status"><Spin tip="正在加载集群…"/></div> :
          !entries.length ? <EmptyCard title={keyword?'没有匹配的集群':'此页暂无集群'}
            description={keyword?'换一个搜索词或清空筛选条件。':'可返回上一页，或切换账号、项目。'}/> :
          <Table rowKey="id" columns={columns} data={entries} border={false} size="default" scroll={{ x: clusters.data?.source==='directory'?860:760 }}
            pagination={false} />}
        {!clusters.pending&&<PageFooter page={clusters} count={entries.length} label="集群"/>}
      </section>
      {picked && <Suspense fallback={null}><ClusterDetail cluster={picked} scopeName={scopeNames.get(picked.scope)} onClose={() => setOpened(null)}/></Suspense>}
    </>}
  </>;
}

function loadWorkspaceAccounts({signal,...query}){
  return getJson('/api/scoped/workspace-accounts-page',{
    method:'POST',signal,headers:{'Content-Type':'application/json'},body:JSON.stringify(query),
  });
}

function loadWorkspaceProjects({account,query,cursor,limit,signal}){
  return getJson('/api/scoped/projects-page',{
    method:'POST',signal,headers:{'Content-Type':'application/json'},body:JSON.stringify({account,query,cursor,limit,omit_account_label:true}),
  });
}
function loadWorkspaceRoles({account,scope,query,cursor,limit,selectedRole,signal}){
  return getJson('/api/scoped/workspace-roles-page',{
    method:'POST',signal,headers:{'Content-Type':'application/json'},
    body:JSON.stringify({account,scope,query,cursor,limit,selected_role:selectedRole}),
  });
}

export function App() {
  const [attempt, setAttempt] = useState(0);
  const [workspace, setWorkspace] = useState(() => parseWorkspace(location.href));
  const [page,setPage]=useState(sectionFromLocation);
  const deployed=deployedConsoleLinks();
  const embedded=location.pathname.startsWith('/kubernetes/');
  const compact=Boolean(deployed||embedded);
  const session=useSession(attempt,workspace,compact);
  const data=session.data;
  const scopes=useMemo(()=>compact?[...new Map([data?.selected,data?.account,data?.default_project]
    .filter(Boolean).map(s=>[s.id,s])).values()]:(data?.scopes??[]),[compact,data]);
  const state=compact?{
    selected:data?.selected,account:data?.account,accounts:[],projects:scopes.filter(s=>s.kind==='project'),
    roles:data?.selected_role?[data.selected_role]:[],
    requested:{scope:workspace.scope??data?.selected?.id??null,role:workspace.role},
  }:resolveWorkspace(scopes,workspace,data?.roles_by_account,data?.default_scope);
  const requested=state.requested;
  const registrationScopes=state.selected
    ? scopes.filter(s=>s.id===state.selected.id||state.selected.kind==='account'&&s.kind==='project'&&s.parent===state.selected.id)
    : [];
  const registrationAccount=compact&&state.selected?.kind==='account'&&state.selected.access?state.account:null;
  const retrySession = () => {
    setWorkspace(parseWorkspace(location.href));
    setAttempt(value => value + 1);
  };
  const scopeNames = useMemo(() => new Map(scopes.map(scope => [scope.id, scope.name])), [scopes]);

  useEffect(() => {
    const update = () => {setWorkspace(parseWorkspace(location.href));setPage(sectionFromLocation());};
    window.addEventListener('popstate', update);
    window.addEventListener('hashchange', update);
    return () => { window.removeEventListener('popstate', update); window.removeEventListener('hashchange', update); };
  }, []);

  useEffect(()=>{
    const live=parseWorkspace(location.href);
    if(!live.error&&live.scope===workspace.scope&&live.role===workspace.role&&
        data?.authenticated&&state.selected&&!data.scope_unavailable&&!data.role_unavailable&&
        (!workspace.role||state.roles.some(v=>v.id===workspace.role))){
      const next={scope:state.selected.id,role:workspace.role};
      // Compact sessions have already authorized next.scope. Only the
      // address changes; an actual navigation or retry still rechecks it.
      if(syncWorkspaceLocation(next)&&!compact&&workspace.scope!==next.scope)setWorkspace(next);
    }
  },[data,state.selected,workspace.role,workspace.scope,state.roles,compact]);

  function changeWorkspace(change) {
    const next = { ...requested, ...change };
    history.pushState({}, '', workspaceHref(location.href, next));
    setWorkspace(next);
  }

  function navigateSection(event,section){
    if(event.defaultPrevented||event.button!==0||event.metaKey||event.ctrlKey||event.shiftKey||event.altKey)return;
    event.preventDefault();
    if(section.id===page)return;
    history.pushState({},'',sectionHref(section,requested));
    setPage(section.id);
    setWorkspace(parseWorkspace(location.href));
  }

  async function logout() {
    try {
      await getJson('/api/logout', { method:'POST' });
      setAttempt(value => value + 1);
    } catch {
      setAttempt(value => value + 1);
    }
  }

  if(workspace.error)return <div className="kw-landing"><Alert type="error" content={workspace.error}/></div>;
  if (session.pending || session.error || !data?.authenticated) {
    return <ConfigProvider locale={zhCN}><Landing pending={session.pending} error={session.error} retry={retrySession}/></ConfigProvider>;
  }
  const products={...(deployed??(embedded?{iam:location.origin,kubernetes:location.origin+'/kubernetes/'}:{
    iam:validOrigin(data.products?.iam)??validOrigin(import.meta.env.VITE_IAM_ORIGIN),kubernetes:location.origin,
  })),dns:deployed?.dns??'/dns/',account:deployed?.account??'/account/'};
  return <ConfigProvider locale={zhCN}><div className="kw-app">
      <ConsoleHeader
        user={data.user} product="kubernetes"
        products={products} productContext={requested} productIcon={<KubeMark size={24}/>}
        homeHref={deployed||embedded?consoleHomeHref():null}
        account={state.account} accounts={state.accounts} loadAccounts={deployed||embedded?loadWorkspaceAccounts:null}
        projects={state.projects} loadProjects={deployed||embedded?loadWorkspaceProjects:null}
        selectedScope={state.selected?.id ?? ''} role={workspace.role} roles={state.roles}
        loadRoles={compact?loadWorkspaceRoles:null}
        pickedRole={compact&&workspace.role?(data.selected_role??{name:'当前角色不可用'}):undefined}
        onAccount={id=>changeWorkspace({scope:id,role:null})}
        onProject={id=>{if(state.account)changeWorkspace({scope:id||state.account.id});}}
        onRole={role=>changeWorkspace({role:role||null})}
        logout={logout}
      />
    <aside className="kw-rail" aria-label="Kubernetes 产品菜单">
      <div className="kw-rail-label">集群工作区</div>
      <nav>
        {SECTIONS.map(section=><a key={section.id} href={sectionHref(section,requested)}
          onClick={event=>navigateSection(event,section)} aria-current={page===section.id?'page':undefined}>
          <Icon name={section.id}/>{section.label}</a>)}
      </nav>
    </aside>
    <div className="kw-main">
      <main className="kw-content">
        {page==='clusters'?<ClusterBoard key={JSON.stringify([requested.scope, requested.role])}
          selected={state.selected} requested={requested}
          scopeNames={scopeNames} registrationScopes={registrationScopes} registrationAccount={registrationAccount}/>:
          <InventoryBoard key={JSON.stringify([page,requested.scope,requested.role])} kind={page}
            selected={state.selected} requested={requested}
            scopeNames={scopeNames} loginUrl={loginUrl()}/>}
      </main>
    </div>
  </div></ConfigProvider>;
}
