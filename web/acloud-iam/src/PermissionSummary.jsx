import React,{useEffect,useRef,useState} from 'react';
import '@arco-design/web-react/es/Tabs/style/css.js';
import {Alert,Button,Empty,Form,Input,Space,Table,Tabs,Tag} from '@arco-design/web-react';
import {EscapeModal as Modal,EscapeSelect as Select} from '@acloud/console-shell';
import {IconSearch} from '@arco-design/web-react/icon';
import {api,errorText} from './api.mjs';
import {grantScopes,permissionFilterHref,permissionTraceHref,readPermissionFilters,readPermissionView} from './permission-trace.mjs';
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListText,IamListToolbar,IamTableTextAction} from './IamList.jsx';
import {RestrictedGrantPage} from './RestrictedGrantPage.jsx';
import {ScopeCaption} from './OperationPage.jsx';
import {RemoteOptions,UserGrantDialog,groupOwnerLabel} from './GrantScopeForm.jsx';
import './PermissionSummary.css';

const firstPage=Object.freeze([null]);
const defaultFilters={source:'',grant_scope:'',q:''};
const emptyRows=Object.freeze([]);
function useDelayed(value){
  const [ready,setReady]=useState(value);
  useEffect(()=>{
    const timer=setTimeout(()=>setReady(value),230);
    return()=>clearTimeout(timer);
  },[value]);
  return ready;
}

function useDetailRequest(payload,enabled=true){
  const body=enabled?JSON.stringify(payload):null;
  const [result,setResult]=useState(null);
  const [attempt,retry]=useState(0);
  const key=JSON.stringify([body,attempt]);
  useEffect(()=>{
    if(!body)return;
    const ctl=new AbortController();
    api('/scoped/user-permissions-page',{method:'POST',body,signal:ctl.signal})
      .then(data=>{if(!ctl.signal.aborted)setResult({key,data});})
      .catch(e=>{if(!ctl.signal.aborted)setResult({key,error:errorText(e)});});
    return()=>ctl.abort();
  },[key,body]);
  const current=body&&result?.key===key?result:null;
  return {data:current?.data,error:current?.error,busy:Boolean(body&&!current),retry:()=>retry(n=>n+1)};
}

function useDetailPage(payload,enabled=true){
  const criteria=JSON.stringify(payload);
  const [history,setHistory]=useState(()=>({criteria,trail:firstPage}));
  const changed=history.criteria!==criteria;
  if(changed)setHistory({criteria,trail:firstPage});
  const trail=changed?firstPage:history.trail;
  const result=useDetailRequest({...payload,cursor:trail.at(-1)},enabled);
  const go=next=>setHistory({criteria,trail:next});
  return {...result,number:trail.length,reload:()=>{go(firstPage);result.retry();},
    previous:trail.length>1?()=>go(trail.slice(0,-1)):null,
    next:result.data?.next_cursor?()=>go([...trail,result.data.next_cursor]):null};
}

function DetailPager({page,count,label,limit,onLimit,settled}){
  const ready=Boolean(settled&&page.data);
  return <IamListPager label={label+'分页'} number={page.number} count={count}
    hasPage={ready} hasNext={ready&&Boolean(page.next)} limit={limit} onLimit={onLimit}
    onPrevious={page.previous} onNext={page.next}/>;
}

function ErrorBox({request}){
  return <div className="scope-actions"><Alert type="error" content={request.error}/><Button onClick={request.retry}>重试</Button></div>;
}

function DetailTable({columns,rows,empty,width=480,busy}){
  return <Table className="iam-list-table" tableLayoutFixed columns={columns} data={rows} rowKey="key" size="small" border={false} loading={busy}
    pagination={false} scroll={{x:width}} noDataElement={<Empty description={busy?'正在加载…':empty}/>}/>;
}

const groupOptionName=entry=>entry.code&&entry.code!==entry.name?entry.name+'（'+entry.code+'）':entry.name;
const groupOptionOwner=entry=>groupOwnerLabel({owner_kind:entry.ownership?.level,owner_name:entry.owner_name});

function AddUserGroup({context,person,scopeKind,scopeName,user,close,reload}){
  const allProjects=scopeKind==='account';
  const [selected,setSelected]=useState(null);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [attempt,setAttempt]=useState(0);
  const [recovery,setRecovery]=useState(null);
  const check=useRef(null);
  useEffect(()=>()=>check.current?.abort(),[]);
  async function verify(){
    if(!selected||busy||check.current)return;
    const ctrl=new AbortController();
    check.current=ctrl;
    setBusy(true);setError('');
    try{
      const result=await api('/scoped/user-permissions-page',{method:'POST',signal:ctrl.signal,body:JSON.stringify({
        user,scope:context.scope,active_role:context.activeRole??null,collection:'groups',
        ...(allProjects?{all_projects:true}:{}),query:selected.id,limit:1,cursor:null,
      })});
      if(ctrl.signal.aborted)return;
      if(!Array.isArray(result?.items))throw new Error('无法识别用户组名单。');
      if(result.items.some(item=>item.id===selected.id&&item.owner===selected.owner)){
        setRecovery('verified');reload();
      }else setError('当前可见的用户组中未找到这条成员关系，无法确认是否已保存。');
    }catch(e){
      if(!ctrl.signal.aborted)setError('暂时无法核对：'+errorText(e));
    }finally{
      check.current=null;
      if(!ctrl.signal.aborted)setBusy(false);
    }
  }
  function finish(){
    if(recovery==='unknown')reload();
    close();
  }
  async function add(){
    if(!selected||busy||recovery)return;
    setBusy(true);setError('');
    try{
      // Reuse the guarded bulk operation with a single user so duplicate
      // bindings are rejected by IAM rather than silently creating a write.
      await context.submit({kind:'group_members',group:selected.id,users:[user]},selected.revision,true,'已添加到用户组');
      reload();close();
    }catch(e){
      if(e.uncertain){
        setRecovery('unknown');
        setError('提交结果未知。可以核对所选用户组，不会再次提交。');
      }else if(e.status===409){
        setSelected(null);setAttempt(n=>n+1);reload();
        setError('用户组数据已更新，或该用户已在所选组中。请重新选择。');
      }else setError(errorText(e));
    }finally{setBusy(false);}
  }
  return <Modal title="添加到用户组" visible maskClosable={false} closable={!busy} escToExit={!busy}
    style={{maxWidth:'calc(100vw - 32px)'}}
    confirmLoading={busy}
    okText={recovery==='verified'?'关闭':recovery?'核对是否已加入':'确认添加'}
    cancelText={recovery?'关闭弹窗':'取消'}
    okButtonProps={{disabled:!selected}}
    cancelButtonProps={{disabled:busy,style:recovery==='verified'?{display:'none'}:undefined}}
    onOk={recovery==='verified'?finish:recovery?verify:add} onCancel={finish}>
    <Form layout="vertical">
      <Form.Item label="用户"><strong>{person?.name||user}</strong></Form.Item>
      <Form.Item label="浏览范围">{allProjects?scopeName+' · 全部项目':scopeName}</Form.Item>
      <Form.Item label="用户组" required>
        <RemoteOptions loadOnOpen key={attempt} endpoint="/scoped/groups-page"
          params={{scope:context.scope,active_role:context.activeRole,...(allProjects?{all_projects:true}:{project_only:true})}}
          label="选择用户组" testId="user-detail-group-picker" placeholder="搜索当前范围的用户组"
          selected={selected} pick={setSelected} disabled={busy||Boolean(recovery)}
          include={allProjects?undefined:entry=>entry.owner===context.scope}
          format={groupOptionName}
          renderOption={entry=><span className="iam-group-option">
            <span>{groupOptionName(entry)}</span>
            {groupOptionOwner(entry)&&<span className="iam-group-option-owner">{groupOptionOwner(entry)}</span>}
          </span>}/>
        {selected&&groupOptionOwner(selected)&&<span className="iam-group-selection-owner">
          归属范围：{groupOptionOwner(selected)}
        </span>}
      </Form.Item>
      {recovery==='verified'&&<Alert type="success" content="已核对：该用户在所选用户组中。"/>}
      {error&&<Alert type={recovery?'warning':'error'} content={error}/>}
    </Form>
  </Modal>;
}

function RemoveUserRelation({relation,user,person,submit,reload,close}){
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [stale,setStale]=useState(false);
  const [uncertain,setUncertain]=useState(false);
  const isRole=relation.kind==='role';
  const title=isRole?'撤销授权':'移出用户组';
  async function remove(){
    if(busy||stale||uncertain)return;
    setBusy(true);setError('');
    try{
      await submit(relation.change,relation.revision,true,isRole?'已撤销授权':'已移出用户组');
      reload();close();
    }catch(e){
      if(e.uncertain){
        setUncertain(true);
        setError('提交结果未知。请刷新列表核对，不会再次提交这次操作。');
      }else if(e.status===409){
        reload();setStale(true);setError('列表已更新。请关闭弹窗，核对后再试。');
      }else setError(errorText(e));
    }finally{setBusy(false);}
  }
  function finish(){
    if(uncertain)reload();
    close();
  }
  return <Modal title={title} visible maskClosable={false} closable={!busy} escToExit={!busy}
    confirmLoading={busy} okText={uncertain?'关闭并刷新列表':isRole?'确认撤销':'确认移除'} cancelText="取消"
    okButtonProps={{status:uncertain?'default':'danger',disabled:stale}}
    cancelButtonProps={{disabled:busy,style:uncertain?{display:'none'}:undefined}}
    onOk={uncertain?finish:remove} onCancel={finish}>
    <p>{isRole
      ?<>撤销「{person?.name||user}」在「{relation.scope}」的「{relation.name}」直接授权？来自其他绑定的权限不受影响。</>
      :<>将「{person?.name||user}」从「{relation.scope}」的「{relation.name}」移除？只取消该用户的成员关系，不会删除用户组或用户。</>}</p>
    {error&&<Alert type={uncertain?'warning':'error'} content={error}/>}
  </Modal>;
}

export function PermissionSummary({user,scope,scopeName,scopeKind,role,account,backHref,follow,grantContext,userHint,refresh}){
  const restrictedHere=scopeKind==='project';
  const validView=value=>value==='restricted'&&!restrictedHere?'permissions':value;
  const [view,setActiveView]=useState(()=>validView(readPermissionView()));
  const activeView=validView(view);
  const [restrictedSource,setRestrictedSource]=useState('user');
  const [filters,setFilters]=useState(readPermissionFilters);
  const [groupDraft,setGroupDraft]=useState('');
  const [grantOpen,setGrantOpen]=useState(false);
  const [groupOpen,setGroupOpen]=useState(false);
  const [removal,setRemoval]=useState(null);
  const [roleLimit,setRoleLimit]=useState(IAM_LIST_PAGE_SIZE);
  const [groupLimit,setGroupLimit]=useState(IAM_LIST_PAGE_SIZE);
  const grantQuery=useDelayed(filters.q);
  const groupQuery=useDelayed(groupDraft);
  const base={user,scope,...(role?{active_role:{account,role}}:{})};
  const context=JSON.stringify(base);
  const allProjects=scopeKind==='account';
  const [identity,setIdentity]=useState(null);
  const groupsTab=activeView==='groups';
  const settled=groupsTab?groupDraft===groupQuery:filters.q===grantQuery;
  const roles=useDetailPage({...base,collection:'roles',...(allProjects?{all_projects:true}:{}),query:grantQuery,limit:roleLimit,
      ...(filters.source?{source:filters.source}:{}),...(filters.grant_scope?{grant_scope:filters.grant_scope}:{})},
    Boolean(scope&&activeView==='permissions'));
  const groups=useDetailPage({...base,collection:'groups',...(allProjects?{all_projects:true}:{}),query:groupQuery,limit:groupLimit},Boolean(scope&&groupsTab));
  const page=activeView==='restricted'?null:groupsTab?groups:roles;
  useEffect(()=>{
    if(page?.data?.user)setIdentity({context,user:page.data.user});
    else if(page?.error)setIdentity(null);
  },[context,page?.data?.user,page?.error]);
  const person=page?.data?.user??(identity?.context===context?identity.user:null)??userHint;

  function openView(view){
    if(view===activeView)return;
    setActiveView(view);
    history.pushState(history.state,'',permissionFilterHref(scope,user,role,filters,new URL(location.href),view));
  }
  function updateFilters(next){
    setFilters(next);
    history.replaceState(history.state,'',permissionFilterHref(scope,user,role,next,new URL(location.href),activeView));
  }
  useEffect(()=>{
    function restore(){setFilters(readPermissionFilters());setActiveView(validView(readPermissionView()));}
    window.addEventListener('popstate',restore);
    return()=>window.removeEventListener('popstate',restore);
  },[restrictedHere]);
  function trace(tab,id,name,resourceView){
    return id?<IamTableTextAction onClick={follow}
      href={permissionTraceHref({scope,user,role,tab,id,filters,view:activeView,resourceView})}>{name}</IamTableTextAction>:name;
  }

  const grants=settled&&!groupsTab?roles.data?.items??emptyRows:emptyRows;
  const groupRows=settled&&groupsTab?groups.data?.items??emptyRows:emptyRows;
  const scopeLabel=(kind,name)=>kind==='account'?'账号：'+name:kind==='project'?'项目：'+name:name;
  const choices=new Map((roles.data?.scope_choices??[]).map(choice=>[choice.value,
    {...choice,label:scopeLabel(choice.kind,choice.label)}]));
  for(const choice of grantScopes(grants))if(!choices.has(choice.value)){
    choices.set(choice.value,{...choice,label:scopeLabel(grants.find(row=>row.scope===choice.value)?.scope_kind,choice.label)});
  }
  if(filters.grant_scope&&!choices.has(filters.grant_scope))
    choices.set(filters.grant_scope,{value:filters.grant_scope,label:'当前选择的范围'});
  const manageHere=Boolean(grantContext&&['account','project'].includes(scopeKind));
  const bindingLabel=r=>r.all_projects?'全部项目（*） · '+r.scope_name:scopeLabel(r.scope_kind,r.scope_name);
  const permissionColumns=[
    {title:'角色',render:(_,r)=>trace('roles',r.role,r.role_name,allProjects&&r.scope_kind==='project'?r.scope:null)},
    {title:'授权来源',render:(_,r)=><div className="permission-source"><Tag color={r.source==='group'?'arcoblue':'gray'}>{r.source==='group'?'用户组授权':'用户授权'}</Tag>{r.source==='group'&&<IamListText value={r.source_name}/>}</div>},
    {title:'生效范围',render:(_,r)=><span title={r.scope}>{bindingLabel(r)}</span>},
    ...(manageHere?[{title:'操作',width:110,render:(_,r)=>r.revocable_here===true?<Button type="text" status="danger" size="mini" aria-label={'撤销授权 '+r.role_name}
      onClick={()=>setRemoval({kind:'role',name:r.role_name,scope:bindingLabel(r),
        revision:roles.data.revision,change:{kind:r.all_projects?'revoke_all_projects':'revoke',...(r.all_projects?{account:r.grant.scope}:{scope:r.grant.scope}),subject_kind:'user',subject:r.grant.source_id,role:r.grant.role}})}>撤销授权</Button>:null}]:[]),
  ];
  return <section className="iam-user-detail" data-testid="permission-summary">
    <nav className="iam-user-detail-back" aria-label="用户详情导航">
      <a href={backHref} onClick={follow}><span aria-hidden="true">←</span> 返回用户列表</a>
    </nav>
    <header className="iam-user-detail-heading identity-detail-header">
      <div className="identity-detail-person">
        <span className="identity-detail-avatar" aria-hidden="true">{Array.from(person?.name||'用')[0]}</span>
        <div><div className="identity-detail-kicker">{person?'IAM 用户':'用户详情'}</div>
          <h1>{person?.name||'用户权限'}</h1>
          <ScopeCaption kind={scopeKind} name={scopeName||'未选择工作区'}>{role?' · 使用所选角色':''}</ScopeCaption>
        </div>
      </div>
    </header>
    {person?.suspended&&<Alert type="warning" content="此用户在该账号的访问已禁用。以下保留的角色和用户组绑定，在禁用期间不授予该账号或其项目的访问权限。"/>}
    {!scope?<Empty description="请先选择账号或项目"/>:
    <div className="iam-user-detail-panel">
      <Tabs activeTab={activeView} onChange={openView}>
        <Tabs.TabPane key="permissions" title="角色">
          <div className="iam-user-detail-tab iam-user-detail-list">
            <h2>关联角色</h2>
            <p>{allProjects?'查看当前账号及可查看项目中的直接授权和用户组授权。':'查看当前范围内直接获得和通过用户组继承的角色。'}实际权限由 IAM Policy 判定。</p>
            <IamListToolbar className="iam-group-toolbar" refresh={roles.reload} refreshLabel="刷新关联角色"
              actions={grantContext&&<Button type="primary" onClick={()=>setGrantOpen(true)}>授予角色</Button>}>
              <Input className="iam-group-search" prefix={<IconSearch/>} value={filters.q} allowClear placeholder="搜索角色、用户组或策略" aria-label="搜索角色授权" maxLength={128}
                onChange={q=>updateFilters({...filters,q})}/>
              <Select value={filters.source} aria-label="授权来源筛选"
                options={[{value:'',label:'全部来源'},{value:'user',label:'用户授权'},{value:'group',label:'用户组授权'}]}
                onChange={source=>updateFilters({...filters,source})}/>
              <Select value={filters.grant_scope} aria-label="生效范围筛选"
                options={[{value:'',label:'全部生效范围'},...choices.values()]}
                onChange={grant_scope=>updateFilters({...filters,grant_scope})}/>
              {Object.values(filters).some(Boolean)&&<Button onClick={()=>updateFilters(defaultFilters)}>清空筛选</Button>}
            </IamListToolbar>
            {roles.error?<ErrorBox request={roles}/>:<>
              <DetailTable width={manageHere?725:615} columns={permissionColumns}
                rows={grants.map(g=>({...g,key:JSON.stringify(g.grant)}))}
                busy={roles.busy||!settled} empty="当前范围没有匹配的角色授权"/>
              <DetailPager page={roles} count={grants.length} label="关联角色" limit={roleLimit} onLimit={setRoleLimit} settled={settled}/>
            </>}
          </div>
        </Tabs.TabPane>
        <Tabs.TabPane key="groups" title="用户组">
          <div className="iam-user-detail-tab iam-user-detail-list">
            <h2>所属用户组</h2>
            <p>{allProjects?'显示该账号及你有权查看的项目中的用户组。':'显示当前范围内可见的用户组。'}点击组名可打开详情。</p>
            <IamListToolbar className="iam-group-toolbar" refresh={groups.reload} refreshLabel="刷新所属用户组"
              actions={manageHere&&<Button type="primary" disabled={!groups.data?.user?.id} onClick={()=>setGroupOpen(true)}>添加到用户组</Button>}>
              <Input className="iam-group-search" prefix={<IconSearch/>} value={groupDraft} allowClear onChange={setGroupDraft} placeholder="搜索用户组或范围" aria-label="搜索所属用户组" maxLength={128}/>
            </IamListToolbar>
            {groups.error?<ErrorBox request={groups}/>:<>
              <DetailTable columns={[
                {title:'用户组',render:(_,g)=>trace('groups',g.id,g.name,allProjects&&g.owner_kind==='project'?g.owner:null)},
                {title:'归属范围',render:(_,g)=><IamListText value={scopeLabel(g.owner_kind,g.owner_name||g.owner)}/>},
                ...(manageHere?[{title:'操作',width:120,render:(_,g)=>(g.owner===scope||(allProjects&&g.owner_kind==='project'&&g.owner?.startsWith(scope+'/')))?
                  <Button type="text" status="danger" size="mini" aria-label={'移出用户组 '+g.name}
                    onClick={()=>setRemoval({kind:'group',name:g.name,scope:scopeLabel(g.owner_kind,g.owner_name||g.owner),revision:groups.data.revision,
                      change:{kind:'remove_group_members',group:g.id,users:[groups.data.user.id]}})}>移出用户组</Button>:null}]:[]),
              ]} rows={groupRows.map(g=>({...g,key:g.id}))} busy={groups.busy||!settled}
                empty="当前范围没有匹配的用户组"/>
              <DetailPager page={groups} count={groupRows.length} label="所属用户组" limit={groupLimit} onLimit={setGroupLimit} settled={settled}/>
            </>}
          </div>
        </Tabs.TabPane>
        {restrictedHere&&<Tabs.TabPane key="restricted" title="受限授权">
          {activeView==='restricted'&&<>
            <IamListToolbar>
              <Space role="group" aria-label="受限授权来源">
                {[['user','直接授权'],['inherited_user','用户组继承']].map(([source,label])=>
                  <Button key={source} type={restrictedSource===source?'primary':'outline'}
                    aria-pressed={restrictedSource===source} onClick={()=>setRestrictedSource(source)}>{label}</Button>)}
              </Space>
            </IamListToolbar>
            <RestrictedGrantPage key={restrictedSource} scope={scope} scopeName={scopeName}
              activeRole={base.active_role} filter={{kind:restrictedSource,id:user}} refresh={refresh}
              description={restrictedSource==='user'
                ?'只显示授予此用户的直接绑定，不包含从用户组继承的受限授权。'
                :'只显示此用户当前所属用户组在该项目的受限绑定，不代表实际访问许可。'}/>
          </>}
        </Tabs.TabPane>}
      </Tabs>
    </div>}
    {groupOpen&&manageHere&&person?.id&&<AddUserGroup context={grantContext} person={person} scopeKind={scopeKind}
      scopeName={scopeLabel(scopeKind,scopeName||scope)} user={person.id} reload={groups.reload} close={()=>setGroupOpen(false)}/>}
    {removal&&manageHere&&<RemoveUserRelation relation={removal} person={person} user={user}
      submit={grantContext.submit} reload={removal.kind==='role'?roles.reload:groups.reload} close={()=>setRemoval(null)}/>}
    {grantOpen&&grantContext&&<UserGrantDialog {...grantContext} user={{id:user,name:person?.name}}
      close={(message,verify)=>{setGrantOpen(false);if(message||verify)roles.reload();}}/>}
  </section>;
}
