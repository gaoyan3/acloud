import '@arco-design/web-react/es/_util/react-19-adapter';
import '@arco-design/web-react/es/Alert/style/css.js';
import '@arco-design/web-react/es/Card/style/css.js';
import '@arco-design/web-react/es/Form/style/css.js';
import '@arco-design/web-react/es/Input/style/css.js';
import '@arco-design/web-react/es/Modal/style/css.js';
import '@arco-design/web-react/es/Message/style/css.js';
import '@arco-design/web-react/es/Popconfirm/style/css.js';
import '@arco-design/web-react/es/Select/style/css.js';
import '@arco-design/web-react/es/Table/style/css.js';
import '@arco-design/web-react/es/Tag/style/css.js';
import {Alert,Button,Card,Checkbox,ConfigProvider,Empty,Form,Input,Message,Table as ArcoTable,Tag} from '@arco-design/web-react';
import {EscapeSelect as Select} from '@acloud/console-shell';
import zhCN from '@arco-design/web-react/es/locale/zh-CN';
import React,{useEffect,useRef,useState} from 'react';
import {ConsoleHeader,consoleHomeHref,deployedConsoleLinks} from '@acloud/console-shell';
import '@acloud/console-shell/style.css';
import {api,errorText} from './api.mjs';
import {entryKey,loadEntry,pinWorkspace} from './entry-context.mjs';
import './scoped.css';
import '@acloud/console-shell/workspace-surface.css';
import './ConsoleVisual.css';
import {editingAction,operationHref,projectDetailHref,projectEditHref,projectFormHref,readWorkspace,userPermissionHref,workspaceHref as href,workspaceSelectionHref} from './workspace.mjs';
import {PermissionSummary} from './PermissionSummary.jsx';
import {permissionTraceBack} from './permission-trace.mjs';
import {OperationPage} from './OperationPage.jsx';
import {GroupMembersPage} from './GroupMembersPage.jsx';
import {GroupDirectory} from './GroupDirectory.jsx';
import {GroupMemberDrawer} from './GroupMemberDrawer.jsx';
import {GroupPermissionPicker} from './GroupPermissionPicker.jsx';
import {ResourceName} from './ResourceName.jsx';
import {Entitlements} from './Entitlements.jsx';
import {GrantScopeForm,RemoteOptions,RoleSubjectGrantDialog} from './GrantScopeForm.jsx';
import {GrantPage} from './GrantPage.jsx';
import {GrantAuditPage} from './GrantAuditPage.jsx';
import {ProjectDetails} from './ProjectDetails.jsx';
import {ProjectEditor,ProjectManagement,ProjectEditTarget} from './ProjectManagement.jsx';
import {WorkspaceMemberTable} from './WorkspaceMemberTable.jsx';
import {IamListHeading,IamTableTextAction} from './IamList.jsx';
import {CatalogueMetadataEditor,IamCatalogue,PagedPolicyDetail} from './IamCatalogue.jsx';
import {RolePolicyEditor,RolePolicySelect,RoleQuickAction,RolePolicyDetachAction,RoleSubjectRevokeAction} from './RolePolicyEditor.jsx';
import {ResourceDeleteAction} from './ResourceDeleteAction.jsx';

const sections=[['members','用户'],['groups','用户组'],['roles','角色'],['policies','策略'],['grants','授权绑定'],['entitlements','授权全览'],['checks','鉴权验证'],['projects','项目管理']];
const menuGroups=[['身份',['members','groups','roles']],['访问控制',['policies','grants','entitlements','checks']],['工作区',['projects']]];
const pageDescriptions={
  members:'查看当前范围内的用户，以及他们直接或通过用户组获得的角色。',
  groups:'用用户组管理共同的角色授权。',
  roles:'查看角色的归属、关联策略和可引用范围。',
  policies:'按归属查看授权规则。',
  grants:'查看谁获授了什么角色，以及授权在哪个范围生效。',
  entitlements:'按生效范围查看用户、用户组、角色和策略之间的授权关系。',
  checks:'填写服务端已有的资源 ARN，按当前角色验证。写策略时不需要预先登记资源。'
};
const glyphs={
  accounts:'M3 4h18v16H3zm4 4h3m-3 4h10m-10 4h10',
  projects:'M3 7h8l2 2h8v10H3z',
  members:'M16 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2m20-2v-2a4 4 0 0 0-3-4M10 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8Zm8-8a4 4 0 0 1 0 8',
  groups:'M4 7h16v13H4zm5 0V4h6v3m-5 6h4m-2-2v4',
  roles:'M14 7a5 5 0 1 0-3 4.6L21 22h2v-4l-2-2h-3v-3l-3-3m-6-3h.01',
  policies:'M6 3h8l5 5v13H6zm8 0v6h5m-9 3h5m-5 4h5',
  grants:'M12 22s8-3 8-11V5l-8-3-8 3v6c0 8 8 11 8 11Zm-3-10 2 2 4-4',
  resources:'m3 7 9-4 9 4-9 4-9-4Zm0 0v10l9 4 9-4V7m-9 4v10',
  checks:'m2 12 4 0 3-7 4 14 3-7h6',
  plus:'M12 5v14M5 12h14',
  arrow:'M5 12h14m-5-5 5 5-5 5',
  check:'m5 12 4 4L19 6',
  refuse:'M7 7l10 10M17 7 7 17',
};
function Glyph({name,size=18}){
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={glyphs[name]}/></svg>;
}
const label={system:'系统级',account:'账号级',project:'项目级'};
const checkDecisions={
  allow:{label:'允许',color:'green',note:'此操作对该资源通过鉴权。'},
  implicit_deny:{label:'隐式拒绝',color:'red',note:'未得到允许判定。不区分资源不可见与不存在。'},
  explicit_deny:{label:'明确拒绝',color:'red',note:'命中拒绝规则；拒绝优先于允许。'},
  indeterminate:{label:'无法判定',color:'orange',note:'验证未得到确定结果，请重试。'},
};
function checkDecision(value){
  return Object.hasOwn(checkDecisions,value)?checkDecisions[value]:checkDecisions.indeterminate;
}
const policyExample='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"docs:Get","Resource":"*"}]}';
function productOrigin(raw) {
  try {
    const url=new URL(raw);
    if (!['http:','https:'].includes(url.protocol)||url.username||url.password||url.pathname!=='/'||url.search||url.hash) return;
    return url.origin;
  } catch { return undefined; }
}
function Table({titles,rows}) {
  const columns=titles.map((title,i)=>({title,dataIndex:'col'+i}));
  const data=rows.map((row,key)=>({key,...Object.fromEntries(row.map((cell,i)=>['col'+i,cell??'—']))}));
  return <div className="scope-table"><ArcoTable columns={columns} data={data} rowKey="key"
    pagination={false} border={false} size="small" noDataElement={<Empty description="暂无记录"/>}/></div>;
}
const rule=(message='请填写此项')=>[{required:true,message}];
function FieldInput({label,name,type='text',placeholder,optional=false}) {
  return <Form.Item label={label} field={name} rules={optional?[]:rule()}>
    {type==='password'?<Input.Password name={name} autoComplete="new-password"/>:<Input name={name} placeholder={placeholder}/>}
  </Form.Item>;
}
function FieldSelect({label,name,items,multiple=false,optional=false}) {
  return <Form.Item label={label} field={name} rules={optional?[]:rule('请至少选择一项')}>
    <Select aria-label={label} data-testid={'field-select-'+name} mode={multiple?'multiple':undefined}
      options={items.map(r=>({value:r.id,label:r.name+' · '+r.id}))} placeholder="请选择"/>
  </Form.Item>;
}
const ownedKinds=new Set(['policy','role','group']);
function ownerText(scope,byId){
  if(!scope)return '';
  if(scope.kind==='project')return [byId.get(scope.parent)?.name??scope.parent,scope.name].join(' / ');
  return scope.name;
}
function OwnershipCell({entry,byId,groupDirectory=false}){
  const info=entry.ownership;
  const owner=byId.get(info?.scope_id??entry.owner);
  const level=info?.level??owner?.kind;
  let text=ownerText(owner,byId)||(entry.owner==='system'?'系统':entry.owner);
  if(groupDirectory&&level&&level!=='system'){
    const ownerName=entry.owner_name||owner?.name||entry.owner?.split('/').at(-1);
    const accountId=info?.account_id??owner?.parent;
    const accountName=byId.get(accountId)?.name||accountId?.split('/').at(-1);
    text=level==='project'?[accountName,ownerName].filter(Boolean).join(' / '):ownerName;
  }
  return <span className="scope-owner-cell" title={groupDirectory?[label[level],text].filter(Boolean).join(' · '):info?.scope_id??entry.owner}>
    {level&&<Tag>{label[level]}</Tag>}
    <span>{text}</span>
  </span>;
}
function FormBox({kind,scope,account,data,scopes,submit,close,activeRole,recover}) {
  const [error,setError]=useState('');
  const [busy,setBusy]=useState(false);
  const [groupMode,setGroupMode]=useState(false);
  const [arcoForm]=Form.useForm();
  const [ownerRow,setOwnerRow]=useState(()=>scopes.find(s=>s.id===scope)??{id:scope,name:scope});
  const owner=ownerRow?.id;
  const [policies,setPolicies]=useState([]);
  const [policyReload,setPolicyReload]=useState(0);
  const owned=ownedKinds.has(kind);
  // In an account/project workspace, search and pagination must both stay
  // within that account. The explicit system workspace keeps its own picker.
  const ownerChoices=scope==='system'?{}:account?.id?{within:account.id}:null;
  const byId=new Map(scopes.map(s=>[s.id,s]));
  const scopeText=s=>[label[s.kind],s.parent_name?s.parent_name+' / '+s.name:ownerText(s,byId)].filter(Boolean).join(' · ');
  function changeOwner(next){
    if(next?.id===owner)return;
    setOwnerRow(next);setPolicies([]);
  }

  const names=['group','policy','role'].includes(kind);
  const initialValues={...(kind==='policy'?{document_json:policyExample}:
    kind==='grant'?{subject_kind:'user'}: {})};
  async function save(fields){
    if(busy)return;
    if(owned&&(!owner||!ownerChoices)){setError('请选择归属范围');return;}
    const p={kind,...fields};
    const revision=kind==='role'?policies[0]?.revision:undefined;
    if(kind==='role'){
      if(revision&&policies.some(policy=>policy.revision!==revision)){
        setPolicies([]);setPolicyReload(n=>n+1);setError('策略选项已更新，请重新选择。');return;
      }
      p.policies=policies.map(policy=>policy.id);
    }
    switch(kind){
      case 'add_member':p.username=fields.username.trim();p.scope=scope;break;
      case 'group_member':break;
      case 'group':p.code=fields.code.trim();p.scope=owner;break;
      default:p.scope=owned?owner:scope;
    }
    // Validate without re-encoding the policy document (keeps numeric precision).
    if(kind==='policy'){
      try{JSON.parse(p.document_json);}catch{setError('请检查策略 JSON');return;}
    }
    setBusy(true);setError('');
    try{
      await submit(p,revision);
      // Ownership affects the saved resource, not the surrounding console filter.
      close(owned?'已创建'+({group:'用户组',policy:'策略',role:'角色'}[kind])+' · 归属：'+scopeText(ownerRow)
        :kind==='add_member'?'用户已添加':'已保存');
    }catch(e){
      if(e.status===409&&recover){
        setPolicies([]);setPolicyReload(n=>n+1);
        try{await recover();setError('权限或策略版本已更新，请重新确认并保存。');}
        catch(refreshError){setError(errorText(refreshError));}
      }else setError(errorText(e));
    }finally{setBusy(false);}
  }
  return <Card className="scope-form" data-testid={'form-'+kind}>
    <Form form={arcoForm} layout="vertical" initialValues={initialValues} onSubmit={save}>
      <div className="scope-fields">
        {owned&&<Form.Item label="归属范围" className="scope-wide" required>
          <RemoteOptions endpoint="/scoped/workspace-choices-page" params={ownerChoices} label="归属范围"
            testId="owner-scope" selected={ownerRow} pick={changeOwner} format={scopeText} disabled={busy}/>
        </Form.Item>}
        {names&&<>
          {kind==='group'&&<FieldInput label="英文组名" name="code" placeholder="例如 operators，创建后用于 ARN"/>}
          <FieldInput label={kind==='group'?'显示名称':'名称'} name="name"/>
          {kind==='policy'&&<p className="scope-ownership-hint">保存后自动生成策略 ID 和资源名。</p>}
          {(kind==='group'||kind==='role'||kind==='policy')&&<FieldInput label="说明（可选）" name="description" optional/>}
        </>}
        {kind==='add_member'&&<>
          <FieldInput label="已有用户的登录名" name="username" placeholder="输入完整登录名"/>
          <p className="scope-wide scope-ownership-hint">添加后立即加入当前账号或项目，无需对方确认。不会自动授予任何角色；如需访问资源，请另行授权。</p>
        </>}
        {kind==='group_member'&&<><FieldSelect label="用户组" name="group" items={data.groups}/><FieldInput label="现有用户名" name="user"/></>}
        {kind==='policy'&&<Form.Item className="scope-wide" label="IAM 策略 JSON" field="document_json" rules={rule()}>
          {/* Fixed rows do not append an Arco measurement textarea to document.body. */}
          <Input.TextArea name="document_json" rows={8}/>
        </Form.Item>}
        {kind==='role'&&owner&&<Form.Item label="关联策略（可选）" className="scope-wide">
          <RolePolicySelect key={owner+':'+policyReload} scope={owner} activeRole={activeRole} selected={policies}
            pick={setPolicies} busy={busy} label="关联策略（可选）" testId="field-select-policies"/>
        </Form.Item>}
        {(kind==='policy'||kind==='role')&&<Form.Item field="reusable" triggerPropName="checked"><Checkbox>允许下级作用域引用</Checkbox></Form.Item>}
        {kind==='grant'&&<>
          <Form.Item label="授权主体类型" field="subject_kind">
            <Select aria-label="授权主体类型" options={[{value:'user',label:'用户'},{value:'group',label:'用户组'}]} onChange={v=>setGroupMode(v==='group')}/>
          </Form.Item>
          {groupMode?<FieldSelect key="group" label="用户组" name="subject" items={[...data.groups,...(data.inherited_grant_groups??[])]}/>:<FieldInput key="user" label="现有用户名" name="subject"/>}
          <FieldSelect label="角色" name="role" items={data.roles}/>
        </>}
      </div>
      {error&&<Alert type="error" content={error}/>}
      <div className="scope-actions"><Button htmlType="submit" type="primary" loading={busy}>保存</Button><Button htmlType="button" onClick={()=>close()}>取消</Button></div>
    </Form>
  </Card>;
}

function revokeChange(r,subjectKind=r.kind,subject=r.subject){
  return {kind:r.all_projects?'revoke_all_projects':'revoke',
    ...(r.all_projects?{account:r.scope}:{scope:r.scope}),subject_kind:subjectKind,subject,role:r.role};
}

function GroupProfileForm({group,save,close}){
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  async function update({name,description,code}){
    if(busy)return;
    setBusy(true);setError('');
    try{
      await save({kind:'edit_group',group:group.id,name,description:description??'',
        ...(code?.trim()&&!group.code?{code:code.trim()}:{})});close('已保存');
    }catch(e){setError(errorText(e));}finally{setBusy(false);}
  }
  return <Card className="scope-form" data-testid="form-group-profile">
    <Form layout="vertical" onSubmit={update} initialValues={{name:group.name,description:group.description}}>
      <div className="scope-fields">
        {group.code?<Form.Item label="固定英文组名"><code>{group.code}</code></Form.Item>
          :<FieldInput label="英文组名（可选，仅可设置一次）" name="code" placeholder="例如 operators；旧 ARN 仍有效" optional/>}
        <FieldInput label="显示名称" name="name"/>
        <FieldInput label="说明（可选）" name="description" optional/>
      </div>
      {error&&<Alert type="error" content={error}/>}
      <div className="scope-actions"><Button htmlType="submit" type="primary" loading={busy}>保存</Button>
        <Button type="text" disabled={busy} onClick={()=>close()}>取消</Button></div>
    </Form>
  </Card>;
}

function GroupProfileEditor({scope,id,activeRole,save,close}){
  const [result,setResult]=useState(null),[attempt,retry]=useState(0);
  const account=activeRole?.account,role=activeRole?.role;
  useEffect(()=>{
    const controller=new AbortController();
    api('/scoped/group-item',{method:'POST',signal:controller.signal,body:JSON.stringify({
      scope,group:id,...(role?{active_role:{account,role}}:{})
    })}).then(value=>{if(!controller.signal.aborted)setResult({value});})
      .catch(e=>{if(!controller.signal.aborted)setResult({error:e.status===403?'当前权限无法查看这个用户组。':errorText(e)});});
    return()=>controller.abort();
  },[scope,id,account,role,attempt]);
  if(!result)return <p role="status">正在加载用户组…</p>;
  if(result.error)return <><Alert type="error" content={result.error}/>
    <Button onClick={()=>{setResult(null);retry(n=>n+1);}}>重试</Button></>;
  return <GroupProfileForm group={result.value.group} save={change=>save(change,result.value.revision)} close={close}/>;
}

const loadWorkspaceAccounts=({signal,...query})=>api('/scoped/workspace-accounts-page',{
  method:'POST',signal,body:JSON.stringify(query),
});
const loadWorkspaceProjects=({account,query,cursor,limit,signal})=>api('/scoped/projects-page',{
  method:'POST',signal,body:JSON.stringify({account,query,cursor,limit}),
});
const loadWorkspaceRoles=({account,scope,query,cursor,limit,selectedRole,signal})=>api('/scoped/workspace-roles-page',{
  method:'POST',signal,body:JSON.stringify({account,scope,query,cursor,limit,selected_role:selectedRole}),
});

export function ScopedConsole({session,logout}) {
  const [identity,setIdentity]=useState(session);
  const [loc,setLoc]=useState(readWorkspace);
  const [entryError,setEntryError]=useState(null);
  const [entryRetry,setEntryRetry]=useState(0);
  const [data,setData]=useState(null);
  const [error,setError]=useState('');
  const [result,setResult]=useState(null);
  const [checking,setChecking]=useState(false);
  const checkRequest=useRef(null);
  const [refresh,setRefresh]=useState(0);
  const locKey=entryKey(loc);
  const entryReady=identity.entryKey===locKey;
  const scopes=[...new Map([identity.selected,identity.account].filter(Boolean).map(s=>[s.id,s])).values()];
  const byScope=new Map(scopes.map(s=>[s.id,s]));
  const showOwner=(entry,groupDirectory=false)=><OwnershipCell entry={entry} byId={byScope} groupDirectory={groupDirectory}/>;
  const deployed=deployedConsoleLinks();
  const products={...(deployed??{iam:location.origin,kubernetes:productOrigin(identity.products?.kubernetes??import.meta.env.VITE_KUBE_ORIGIN)??new URL('/kubernetes/',location.origin).href}),
    dns:deployed?.dns??'/dns/',account:deployed?.account??'/account/'};
  const selected=entryReady?identity.selected:null;
  const scope=loc.scope??selected?.id;
  const account=entryReady?identity.account:null;
  const projects=scopes.filter(s=>s.kind==='project'&&s.parent===account?.id);
  const role=loc.role;
  const pickedRole=entryReady&&role?identity.selected_role??{id:role,name:'当前角色不可用'}:null;
  const activeRole=role?{account:identity.role_account??'',role}:null;
  const contextKey=JSON.stringify([scope,account?.id,role]);
  const catalogKey=JSON.stringify([contextKey,editingAction(loc.operation)?loc.operation:null]);
  const catalog=data?.key===catalogKey&&data?.refresh===refresh?data.value:null;
  const currentTab=sections.some(([k])=>k===loc.tab)?loc.tab:'members';
  const projectPage=currentTab==='projects';
  const projectDetail=loc.projectDetail;
  const memberPage=currentTab==='members';
  const isPolicyCatalogue=currentTab==='roles'||currentTab==='policies';
  const catalogueKind=currentTab==='roles'?'role':'policy';
  const catalogueWorkspace={scope,all_projects:selected?.kind==='account',active_role:activeRole};
  const grantPage=currentTab==='grants';
  const {permissionUser,operation}=loc;
  const userHint=history.state?.iamUser;
  const currentUserHint=userHint?.scope===scope&&userHint?.role===role?userHint:null;
  const groupDirectory=currentTab==='groups'&&!operation;
  const editing=editingAction(operation);
  const needsLegacyGroupOptions=currentTab==='groups'&&operation?.kind==='group_member';
  const entitlementPage=currentTab==='entitlements';
  const needsLegacyGrantForm=grantPage&&operation?.kind==='grant'&&!account;
  const groupDetail=currentTab==='groups'&&operation?.kind==='members';
  const editingGroupScope=currentTab==='groups'&&operation?.view?operation.view:scope;
  const validGroupScope=editingGroupScope===scope||Boolean(account&&(
    (scope===account.id&&editingGroupScope?.startsWith(account.id+'/')&&/^[a-z0-9_-]{1,48}$/.test(editingGroupScope.slice(account.id.length+1)))||
    (operation?.kind==='edit_group'&&selected?.kind==='project'&&selected.parent===account.id&&editingGroupScope===account.id)
  ));
  const traceBack=permissionTraceBack(scope,role,currentTab,operation);
  const detailQuery=new URLSearchParams(location.search);
  const groupListScope=detailQuery.get('from_account')===account?.id&&scope?.startsWith(account.id+'/')?account.id:scope;
  const fromProject=detailQuery.get('from_project')==='1'&&selected?.kind==='project'&&['groups','roles','policies'].includes(currentTab);
  const fromGroup=currentTab==='roles'&&operation?.kind==='detail'?detailQuery.get('from_group'):null;
  const fromRole=currentTab==='policies'&&operation?.kind==='detail'?detailQuery.get('from_role'):null;
  const rolePolicyPage=useRef(null);
  const showGrantAudit=grantPage&&detailQuery.get('view')==='audit';
  detailQuery.sort();
  const detailPath=location.pathname+'?'+detailQuery;
  const roleSourceKeys=['from_group','from_group_account','from_group_project','from_group_view','from_project',
    'from_user','source','grant_scope','q','view'];
  const roleSource=Object.fromEntries(roleSourceKeys.map(key=>[key,detailQuery.get(key)]));
  const [quickGroup,setQuickGroup]=useState(null);
  const [quickRole,setQuickRole]=useState(null);
  const [roleSubjectGrant,setRoleSubjectGrant]=useState(null);
  const openQuickRole=(kind,entry,revision,backHref,policy)=>setQuickRole({kind,role:entry,revision,backHref,policy,context:deletionContext()});
  const [deleting,setDeleting]=useState(null);
  function deletionContext(){
    const url=new URL(location.href);
    url.searchParams.delete('detail_tab');
    url.searchParams.sort();
    return url.pathname+'?'+url.searchParams;
  }
  function openDelete(kind,entry,revision,{backHref,group,after}={}){
    const change=kind==='members'?{kind:'remove_group_members',group,users:entry.users.map(u=>u.id)}:
      kind==='member'?{kind:'remove_group_member',group,user:entry.id}:
      {kind:'delete_'+kind,[kind]:entry.id};
    setDeleting({kind,entry,revision,change,backHref,after,context:deletionContext()});
  }
  function withDetailParams(path,params){
    const url=new URL(path,location.href);
    for(const [name,value] of Object.entries(params))if(value)url.searchParams.set(name,value);
    return url.pathname+url.search;
  }
  function roleDetailHref(id,view,params={}){
    return withDetailParams(operationHref(scope,'roles','detail',id,role),{resource_view:view,...params});
  }
  function policyDetailHref(id,view,params={}){
    return withDetailParams(operationHref(scope,'policies','detail',id,role),{resource_view:view,...params});
  }
  const roleBack=fromRole?roleDetailHref(fromRole,detailQuery.get('from_role_view'),roleSource):null;
  function groupDetailHref(group){
    const target=group.owner??scope;
    return withDetailParams(operationHref(target,'groups','members',group.id,role),
      {from_account:target!==scope&&scope===account?.id?scope:null});
  }
  function groupRolesHref(group){
    const owner=group.owner??scope;
    if(scope!==account?.id&&owner!==scope) return withDetailParams(groupDetailHref(group),{detail_tab:'roles'});
    return withDetailParams(operationHref(scope,'groups','members',group.id,role),
      {detail_tab:'roles',resource_view:owner!==scope?owner:null});
  }
  const groupBack=fromGroup?withDetailParams(operationHref(scope,'groups','members',fromGroup,role),
    {detail_tab:'roles',resource_view:detailQuery.get('from_group_view'),from_account:detailQuery.get('from_group_account'),
      from_project:detailQuery.get('from_group_project')}):null;
  const projectBack=fromProject?projectDetailHref(scope,currentTab,role):null;
  function updateLocation(){
    checkRequest.current?.abort();
    checkRequest.current=null;
    setChecking(false);
    setLoc(readWorkspace());setError('');setResult(null);setQuickRole(null);setQuickGroup(null);setDeleting(null);
  }
  function navigate(path,{replace=false,state=null}={}){
    if(path!==location.pathname+location.search+location.hash){
      if(replace)history.replaceState(state,'',path);
      else history.pushState(state,'',path);
      updateLocation();
    }
  }
  function follow(event,options){
    if(event.defaultPrevented||event.button!==0||event.metaKey||event.ctrlKey||event.altKey||event.shiftKey)return;
    event.preventDefault();
    navigate(event.currentTarget.getAttribute('href'),options);
  }
  function userHistory(u){return {state:{iamUser:{id:u.id,name:u.name||u.username,scope,role}}};}
  function viewUser(u,event){
    if(event)follow(event,userHistory(u));
    else navigate(userPermissionHref(scope,u.id,role),userHistory(u));
  }
  useEffect(()=>{
    window.addEventListener('popstate',updateLocation);
    return()=>{
      window.removeEventListener('popstate',updateLocation);
      checkRequest.current?.abort();
    };
  },[]);
  useEffect(()=>{
    if(entryReady)return;
    const ctrl=new AbortController();
    loadEntry(loc,ctrl.signal)
      .then(value=>{if(!ctrl.signal.aborted){setIdentity(pinWorkspace(value,loc));setLoc(readWorkspace());}})
      .catch(e=>{if(!ctrl.signal.aborted)setEntryError({key:locKey,retry:entryRetry,message:errorText(e)});});
    return()=>ctrl.abort();
  },[locKey,entryRetry,entryReady]);
  useEffect(()=>{
    const ctrl=new AbortController();
    const params=new URLSearchParams(activeRole?{role_account:activeRole.account,role:activeRole.role}:{});
    if(selected?.kind==='account')params.set('projects','all');
    params.set('memberships','omit');
    if(entryReady&&selected&&scope&&validGroupScope&&!projectPage&&!permissionUser&&!memberPage&&!groupDetail&&!entitlementPage&&(currentTab!=='groups'||needsLegacyGroupOptions)&&(!grantPage||needsLegacyGrantForm)&&!isPolicyCatalogue)api('/scoped/catalog/'+scope+(params.size?'?'+params:''),{signal:ctrl.signal})
      .then(value=>{if(!ctrl.signal.aborted)setData({key:catalogKey,refresh,value});})
      .catch(e=>{if(!ctrl.signal.aborted){setData(d=>d?.key===catalogKey?null:d);setError(errorText(e));}});
    return()=>ctrl.abort();
  },[catalogKey,entryReady,refresh,projectPage,Boolean(permissionUser),memberPage,groupDetail,entitlementPage,currentTab,needsLegacyGroupOptions,grantPage,needsLegacyGrantForm,isPolicyCatalogue,scope,validGroupScope]);
  async function refreshProjects(){
    const request=readWorkspace();
    const profile=await loadEntry(request);
    if(profile.entryKey===entryKey(readWorkspace()))setIdentity(profile);
    setRefresh(n=>n+1);
  }
  async function changeProject(change,revision=identity.revision){
    const response=await api('/scoped/changes',{method:'POST',body:JSON.stringify({expected_revision:revision,change,...(activeRole?{active_role:activeRole}:{})})});
    setIdentity(profile=>({...profile,revision:response.revision}));
  }
  async function submit(change,revision=catalog?.revision??identity.revision,announce=true,successMessage){
    const startingContext=locKey;
    const response=await api('/scoped/changes',{method:'POST',body:JSON.stringify({expected_revision:revision,change,...(activeRole?{active_role:activeRole}:{})})});
    setIdentity(profile=>profile.entryKey===startingContext&&profile.revision<response.revision
      ?{...profile,revision:response.revision}:profile);
    if(announce&&entryKey(readWorkspace())===startingContext)Message.success(successMessage??(change.kind==='group_members'?'已添加 '+change.users.length+' 名用户':change.kind==='add_member'?'用户已添加'
      :change.kind==='grant_targets'&&change.target.kind==='projects'?'已授权 '+change.target.ids.length+' 个项目'
      :'已保存'));
    // The write was confirmed. A failed follow-up read must not turn it
    // into a save error or prompt the user to repeat the mutation.
    try{await refreshProjects();}catch{setRefresh(n=>n+1);}
  }
  const submitForm=(change,revision)=>submit(change,revision,false);
  async function submitDelete(change,revision){
    const startingContext=deletionContext();
    const response=await api('/scoped/changes',{method:'POST',body:JSON.stringify({
      expected_revision:revision,change,...(activeRole?{active_role:activeRole}:{})
    })});
    setIdentity(profile=>profile.entryKey===locKey?{...profile,revision:response.revision}:profile);
    try{await refreshProjects();}
    catch{
      // The write already committed. Refetch tables; never report a failed deletion
      // because reloading the workspace profile failed.
      setRefresh(n=>n+1);
    }
    if(startingContext===deletionContext())Message.success(change.kind==='delete_role'?'角色已删除':
      change.kind==='delete_policy'?'策略已删除':change.kind==='delete_group'?'用户组已删除':'组员已移除');
  }
  async function check(f){
    checkRequest.current?.abort();
    const request=new AbortController();
    checkRequest.current=request;
    setChecking(true);setError('');setResult(null);
    const body={action:f.action,resources:f.resources.split(/\r?\n/).map(s=>s.trim()).filter(Boolean)};
    if(f.user)body.user=f.user;
    if(activeRole)body.active_role=activeRole;
    const requestContext={
      action:body.action,
      subject:body.user||identity.user.username||identity.user.id,
      role:activeRole?(pickedRole?.name??activeRole.role):'全部角色',
      narrowed:Boolean(activeRole),
      browsingAccount:account?.name||account?.id||'未选择',
      browsingProject:selected?.kind==='project'?(selected.name||selected.id):selected?.kind==='account'?'全部项目':'未选择',
    };
    try{
      const outcome=await api('/scoped/check',{method:'POST',body:JSON.stringify(body),signal:request.signal});
      if(!request.signal.aborted)setResult({checks:outcome.checks,context:requestContext});
    }catch(e){
      if(!request.signal.aborted)setError(errorText(e));
    }finally{
      if(!request.signal.aborted){checkRequest.current=null;setChecking(false);}
    }
  }
  const title=sections.find(([k])=>k===currentTab)?.[1];
  function openAction(kind,id=null,view=null,tab=currentTab){
    const target=new URL(operationHref(scope,tab,kind,id,role),location.href);
    if(view)target.searchParams.set('resource_view',view);
    navigate(target.pathname+target.search);
  }
  const listHref=href(scope,currentTab,role);
  const groupDetailBack=traceBack??projectBack??href(groupListScope,'groups',role);
  const catalogueBack=roleBack??traceBack??groupBack??projectBack??listHref;
  const editGroup=entry=>openAction('edit_group',entry.id,entry.owner===scope?null:entry.owner,'groups');
  const deleteGroup=(entry,revision)=>openDelete('group',entry,revision);
  const deletePolicy=(entry,revision)=>openDelete('policy',entry,revision);
  function finishAction(message){
    if(entryKey(readWorkspace())!==locKey)return;
    navigate(listHref,{replace:!!message});
    if(message)Message.success(message);
  }
  const action=(kind,text,type='primary')=><Button type={type} icon={<Glyph name="plus" size={16}/>} data-testid={'open-'+kind}
    onClick={()=>openAction(kind)}>{text}</Button>;
  const hint=pageDescriptions[currentTab];
  const operationTitles={add_member:'添加用户',group:'新建用户组',group_member:'添加组员',edit_group:'编辑用户组',
    policy:'新建策略',role:'新建角色',grant:'新增授权',manage_policies:'管理关联策略',edit_policy:'编辑策略',edit_role:'编辑角色'};
  const needsOptions=needsLegacyGroupOptions||needsLegacyGrantForm;
  const projectEditorProps={account,save:changeProject,follow,backHref:listHref,
    onSaved:message=>{if(entryKey(readWorkspace())===locKey&&readWorkspace().projectTarget===loc.projectTarget){
      navigate(listHref,{replace:true});Message.success(message);
    }}};
  // Keep the console chrome mounted across authorization transitions. Only
  // display the last confirmed selection in the header until IAM replies.
  // Protected content is replaced immediately, never reused in a new scope.
  const problem=!entryReady&&entryError?.key===locKey&&entryError?.retry===entryRetry?entryError.message:null;
  const switching=!entryReady&&!problem;
  const shellScope=entryReady?scope:identity.selected?.id;
  const shellRole=entryReady?role:JSON.parse(identity.entryKey)[1];
  const shellRoleItem=entryReady?pickedRole:identity.selected_role;
  const shellAccount=identity.account;
  const shellProjects=entryReady?projects:[identity.selected].filter(s=>s?.kind==='project'&&s.parent===shellAccount?.id);
  const canSelect=!switching;
  return <ConfigProvider locale={zhCN} size="default" getPopupContainer={node=>(node.closest('.ac-console-header')??node.closest('.scope-app'))??document.body}><div className="scope-app">
    <ConsoleHeader user={identity.user} account={shellAccount} loadAccounts={loadWorkspaceAccounts}
        projects={shellProjects} loadProjects={loadWorkspaceProjects} selectedScope={shellScope}
        role={shellRole} roles={shellRoleItem?[shellRoleItem]:[]} loadRoles={loadWorkspaceRoles} pickedRole={shellRoleItem} product="iam"
        products={products} productContext={{scope:shellScope,role:shellRole}} productIcon={<Glyph name="grants" size={21}/>}
        workspacePending={switching}
        onAccount={id=>{if(canSelect)navigate(href(id,projectPage?'projects':'members'));}}
        onProject={v=>{if(canSelect&&shellAccount)navigate(workspaceSelectionHref(v||shellAccount.id,shellRole));}}
        onRole={next=>{if(canSelect&&shellAccount&&shellScope)navigate(workspaceSelectionHref(shellScope,next));}}
        logout={logout}/>
    <aside className="scope-sidebar" inert={!entryReady}>
      <nav className="scope-nav" aria-label="管理工作区">
        <span className="scope-nav-title">管理工作区</span>
        {menuGroups.map(([group,items])=><div key={group} className="scope-nav-group">
          <span className="scope-side-caption">{group}</span>
          {items.map(key=><a href={href(scope,key,role)} onClick={follow} key={key} className={currentTab===key?'active':''} aria-current={currentTab===key?'page':undefined}><Glyph name={key}/>{sections.find(([k])=>k===key)[1]}</a>)}
        </div>)}
      </nav>
    </aside>
    <main className="scope-main" aria-busy={switching||undefined}>
      <div className="scope-content">
      {
        !entryReady?<div className="scope-switch-state" data-testid="workspace-switch-state">
          <IamListHeading title={title} description={hint}/>
          {problem?<div role="alert"><Alert type="error" content={problem}/>
            <Button onClick={()=>setEntryRetry(n=>n+1)}>重试</Button></div>
            :<div role="status">正在切换工作区…</div>}
        </div>:identity.scope_unavailable||role&&(!identity.role_account||identity.role_unavailable)?<Alert type="error" content="当前工作区或角色不可用，请选择有权访问的范围。"/>:projectPage?(projectDetail?
        selected?.kind==='project'?<ProjectDetails key={contextKey} project={selected} account={account}
          tab={projectDetail} onTab={tab=>navigate(projectDetailHref(scope,tab,role))}
          backHref={href(account?.id??selected.parent,'projects',role)} follow={follow} workspace={catalogueWorkspace}
          refresh={refresh} showOwner={showOwner}
          groupHref={entry=>withDetailParams(groupDetailHref(entry),{from_project:'1'})}
          roleHref={entry=>roleDetailHref(entry.id,entry.view,{from_project:'1'})}
          policyHref={entry=>policyDetailHref(entry.id,entry.view,{from_project:'1'})} onRoleAction={openQuickRole}
          onGroupEdit={editGroup} onGroupDelete={deleteGroup} onPolicyDelete={deletePolicy}
          onMetadata={(tab,entry)=>openAction(tab==='roles'?'edit_role':'edit_policy',entry.id,entry.view,tab)}/>:<Alert type="warning" content="请从项目列表选择一个项目。"/>:
        loc.projectMode?
        (loc.projectMode==='edit'&&loc.projectTarget!==undefined?
          <ProjectEditTarget key={JSON.stringify([contextKey,loc.projectTarget])} target={loc.projectTarget}
            role={role} {...projectEditorProps}/>:
          <ProjectEditor key={contextKey+':'+loc.projectMode} mode={loc.projectMode} selected={selected}
            revision={identity.revision} {...projectEditorProps}/>):
        <ProjectManagement key={contextKey} scopes={scopes} activeAccount={account?.id} activeRole={activeRole}
          removeProject={changeProject} refresh={refreshProjects}
          openForm={id=>navigate(id?projectEditHref(scope,id,role):projectFormHref(scope,'create',role))}
          detailHref={id=>projectDetailHref(id,'groups',role)} follow={follow}/>):editing&&scope?
        <OperationPage key={JSON.stringify([contextKey,operation])} title={operationTitles[operation.kind]}
          scopeKind={selected?.kind} scopeName={ownerText(selected,byScope)} backHref={listHref} backLabel={'返回'+title+'列表'} follow={follow}>
          {!validGroupScope?<Alert type="warning" content="请选择当前账号下的用户组。"/>:
            needsOptions&&!catalog?(error?<Alert type="error" content={error}/>:<p role="status">正在加载选项…</p>):
            operation.kind==='edit_group'?
              <GroupProfileEditor scope={editingGroupScope} id={operation.id} activeRole={activeRole}
                save={submitForm} close={finishAction}/>:
            operation.kind==='edit_policy'||operation.kind==='edit_role'?
              <CatalogueMetadataEditor workspace={catalogueWorkspace} kind={catalogueKind} id={operation.id} view={operation.view}
                save={submitForm} close={finishAction}/>:
            operation.kind==='manage_policies'?
              <RolePolicyEditor workspace={catalogueWorkspace} selection={operation} showOwner={showOwner} refresh={refresh}
                onChange={submit}/>:
            operation.kind==='grant'&&account?
              <GrantScopeForm account={account} scope={scope} scopes={scopes} activeRole={activeRole} submit={submitForm} close={finishAction}/>:
            operation.kind==='add_member'&&!account?<Alert type="warning" content="请先选择账号或项目。"/>:
              <FormBox kind={operation.kind} scope={scope} account={account} data={catalog??{}} scopes={scopes}
                activeRole={activeRole} submit={submitForm} close={finishAction} recover={refreshProjects}/>}
        </OperationPage>:permissionUser?
        <PermissionSummary key={JSON.stringify([contextKey,permissionUser])} user={permissionUser}
          scope={scope} scopeKind={selected?.kind} scopeName={ownerText(selected,byScope)||scope} role={role} account={account?.id}
          grantContext={account?{account,scope,scopes,activeRole,submit}:null}
          backHref={href(scope,'members',role)} follow={follow} userHint={currentUserHint?.id===permissionUser?currentUserHint:null}/>
        :entitlementPage&&scope?<><IamListHeading title={title} description={hint}/>
          <Entitlements key={contextKey} scope={scope} scopes={scopes} activeRole={activeRole}/>
        </>:grantPage&&scope?<><IamListHeading title={showGrantAudit?'授权变更记录':title} description={showGrantAudit?'只显示当前账号或项目内的新授权与撤销，不合并下级项目或上线前的记录。':hint}/>
        {error&&<p role="alert" className="scope-error">{error}</p>}
        {showGrantAudit?<GrantAuditPage key={contextKey} scope={scope} scopeKind={selected?.kind} scopeName={ownerText(selected,byScope)} activeRole={activeRole}
          toolbarActions={<Button onClick={()=>navigate(href(scope,'grants',role))}>返回授权绑定</Button>}/>:
          <GrantPage key={contextKey} scope={scope} accountScope={selected?.kind==='account'} activeRole={activeRole}
            byScope={byScope} refresh={refresh} toolbarActions={<>
              <Button onClick={()=>navigate(withDetailParams(href(scope,'grants',role),{view:'audit'}))}>查看变更记录</Button>
              {action('grant','新增授权')}
            </>} onRevoke={(g,revision)=>submit(revokeChange(g),revision)}/>}
        </>
        :memberPage&&scope?<><IamListHeading title={title} description={hint}>
          {scope==='system'&&<Button onClick={()=>navigate(userPermissionHref(scope,identity.user.id,role))}>我的权限</Button>}
        </IamListHeading>
        {error&&<p role="alert" className="scope-error">{error}</p>}
        {scope==='system'?<p>个人用户请到<a href={products.account??'/'}>账号管理</a>维护。切换到账号或项目后可以添加已有用户。</p>:
          <WorkspaceMemberTable key={contextKey} scope={scope} scopeKind={selected?.kind}
            role={role} activeRole={activeRole} refresh={refresh}
            toolbarActions={<><Button onClick={()=>navigate(userPermissionHref(scope,identity.user.id,role))}>我的权限</Button>
              {action('add_member','添加用户')}</>}
            onView={viewUser} onMutate={submit}/>}
        </>
        :groupDetail?(!validGroupScope?<Alert type="warning" content="请选择当前账号下的用户组。"/>:<GroupMembersPage key={JSON.stringify([contextKey,editingGroupScope,operation.id])}
          scope={editingGroupScope} group={operation.id} activeRole={activeRole}
          scopeName={ownerText(selected,byScope)} backLabel={traceBack?'返回用户权限':projectBack?'返回项目详情':'返回用户组列表'}
          backHref={groupDetailBack} follow={follow} refresh={refresh}
          onEdit={editGroup}
          onDelete={(entry,revision)=>openDelete('group',entry,revision,{backHref:groupDetailBack})}
          byScope={byScope}
          onAddPermission={g=>setQuickGroup({type:'permissionPicker',group:g,scope:g.owner??scope,context:deletionContext()})}
          onRevokePermission={(r,revision)=>submit(revokeChange(r,'group'),revision)}
          userHref={entry=>userPermissionHref(scope,entry.id,role)}
          onAddMember={g=>setQuickGroup({type:'member',group:g,scope:g.owner??scope,context:deletionContext()})}
          onRemoveMembers={(users,revision,after)=>openDelete('members',{users},revision,{group:operation.id,after})}
          onRemoveMember={(entry,revision,after)=>openDelete('member',entry,revision,{group:operation.id,after})}
          roleHref={row=>roleDetailHref(row.role,validGroupScope&&editingGroupScope!==scope?editingGroupScope:null,{from_group:operation.id,from_group_view:operation.view,from_group_account:detailQuery.get('from_account'),from_group_project:projectBack?'1':null})}/>)
        :groupDirectory&&scope?<><IamListHeading title={title} description="用户添加到用户组后，将继承该用户组在相应范围内通过角色授予的权限。可将权限相同的用户归入同一组，统一管理。"/>
          {error&&<p className="scope-error" role="alert">{error}</p>}
          <GroupDirectory key={JSON.stringify([contextKey,refresh])} scope={scope} allProjects={selected?.kind==='account'}
            activeRole={activeRole} refresh={refresh} showOwner={showOwner} createAction={action('group','新建用户组')}
            nameLink={g=><IamTableTextAction href={groupDetailHref(g)} onClick={follow} title={g.code??g.name}>{g.code??g.name}</IamTableTextAction>}
            onAddMember={(g,revision)=>setQuickGroup({type:'member',group:g,revision,scope:g.owner??scope,context:deletionContext()})}
            onGrant={g=>setQuickGroup({type:'permissionPicker',group:g,
              scope:selected?.kind==='account'&&g.owner?.startsWith(scope+'/')?g.owner:scope,context:deletionContext()})}
            onRoleEdit={g=>navigate(groupRolesHref(g))}
            onEdit={editGroup} onDelete={deleteGroup}/>
        </>:isPolicyCatalogue&&scope?(operation?<OperationPage key={JSON.stringify([contextKey,operation.id])}
          title={catalogueKind==='role'?'角色详情':'策略详情'} scopeKind={selected?.kind} scopeName={catalogueKind==='role'?null:ownerText(selected,byScope)}
          backLabel={roleBack?'返回角色详情':traceBack?'返回用户权限':groupBack?'返回用户组':projectBack?'返回项目详情':catalogueKind==='role'?'返回角色列表':'返回策略列表'}
          backHref={catalogueBack} follow={follow}>
          <PagedPolicyDetail workspace={catalogueWorkspace} kind={catalogueKind} id={operation.id}
            view={operation.view??null} showOwner={showOwner} refresh={refresh} showName
            onRoleAction={(kind,entry,revision)=>openQuickRole(kind,entry,revision,catalogueBack)}
            onPolicyDetach={(entry,policy,revision)=>openQuickRole('detach',entry,revision,null,policy)}
            onSubjectRevoke={(subjectKind,entry,subject,revision)=>setQuickRole({kind:'revoke',role:entry,subject,subjectKind,revision,
              change:revokeChange({...subject,role:entry.id},subjectKind,subject.id),context:deletionContext()})}
            onSubjectGrant={account?(kind,entry)=>setRoleSubjectGrant({kind,role:entry,context:deletionContext()}):undefined}
            onMetadata={entry=>openAction('edit_'+catalogueKind,entry.id,entry.view)}
            onDelete={(entry,revision)=>openDelete('policy',entry,revision,{backHref:catalogueBack})}
            policyHref={entry=>policyDetailHref(entry.id,entry.view,{from_role:operation.id,from_role_view:operation.view,...roleSource})}
            onPolicyClick={(event,page)=>{
              rolePolicyPage.current={path:detailPath,page};
              follow(event);
            }}
            initialPage={rolePolicyPage.current?.path===detailPath?rolePolicyPage.current.page:null}
            historyOpen={catalogueKind==='role'&&detailQuery.get('detail_tab')==='policy_history'}
            onHistoryOpen={open=>{
              const url=new URL(location.href);
              if(open)url.searchParams.set('detail_tab','policy_history');
              else url.searchParams.delete('detail_tab');
              navigate(url.pathname+url.search+url.hash,{state:history.state});
            }}/>
        </OperationPage>:<>
          <IamListHeading title={title} description={hint}/>
          {error&&<p className="scope-error" role="alert">{error}</p>}
          <IamCatalogue key={contextKey+':'+catalogueKind+':'+refresh} workspace={catalogueWorkspace} kind={catalogueKind}
            toolbarActions={action(catalogueKind,currentTab==='roles'?'新建角色':'新建策略')}
            showOwner={showOwner} roleHref={entry=>roleDetailHref(entry.id,entry.view)}
            policyHref={entry=>policyDetailHref(entry.id,entry.view)} follow={follow}
            onRoleAction={openQuickRole} onEdit={entry=>openAction('manage_policies',entry.id,entry.view)}
            onMetadata={entry=>openAction('edit_'+catalogueKind,entry.id,entry.view)} onDelete={deletePolicy} refresh={refresh}/>
        </>)
        :!catalog? <div className="scope-empty" role="status">{error||(!scope?'请选择账号或项目':'正在加载…')}</div>:<>
        <div className="scope-page">
          <div>
            <div className="scope-context-meta"><span className="scope-level">{label[catalog.scope.kind]}</span>
              <span>{role?'仅使用所选角色':'使用全部角色'}</span></div>
            <h1>{title}</h1><p>{hint}</p>
          </div>
          <div className="scope-page-tools">
          </div>
        </div>
        {error&&<p className="scope-error" role="alert">{error}</p>}
        {currentTab==='checks'&&<>
          <Card className="scope-form scope-check-form" title="检查参数" extra={<Tag>逐资源判定</Tag>}>
            <Form layout="vertical" initialValues={{action:'docs:Get'}} onSubmit={check}>
              <div className="scope-fields">
                <FieldInput name="action" label="操作"/>
                <FieldInput name="user" label="以用户验证（可选）" placeholder={identity.user.username??identity.user.id} optional/>
                <Form.Item className="scope-wide" label="资源 ARN，每行一个" field="resources" rules={rule()}>
                  {/* Arco autoSize appends a persistent measurement textarea to document.body. */}
                  <Input.TextArea name="resources" rows={3} placeholder="arn:jaco:docs:::bucket/example"/>
                </Form.Item>
              </div>
              <div className="scope-form-footer"><Button type="primary" htmlType="submit" loading={checking} icon={<Glyph name="checks" size={16}/>}>运行鉴权验证</Button></div>
            </Form>
          </Card>
          {result&&<section className="scope-section scope-check-results" data-testid="check-results">
            <div className="scope-panel-title"><h2>鉴权结果</h2><span className="scope-count">{result.checks.length} 条结果</span></div>
            <dl className="scope-check-context" aria-label="本次验证参数">
              <div><dt>操作</dt><dd><code>{result.context.action}</code></dd></div>
              <div><dt>验证用户</dt><dd>{result.context.subject}</dd></div>
              <div><dt>角色</dt><dd>{result.context.role}</dd></div>
              <div><dt>浏览账号</dt><dd>{result.context.browsingAccount}</dd></div>
              <div><dt>浏览项目</dt><dd>{result.context.browsingProject}</dd></div>
            </dl>
            <p className="scope-check-boundary">
              <span>浏览项目不限制鉴权范围；每条结果按资源的实际归属判定。</span>
              {result.context.narrowed&&<> <span>所选角色只能缩小权限，不能覆盖拒绝。</span></>}
            </p>
            <Table titles={['资源','实际归属','结论']} rows={result.checks.map(c=>{
              const verdict=checkDecision(c.decision);
              return [
                <code>{c.resource}</code>,c.scope?<code>{c.scope}</code>:null,
                <Tag className={'scope-result '+c.decision} color={verdict.color}
                  icon={<Glyph name={verdict.color==='green'?'check':'refuse'} size={14}/>}>{verdict.label}</Tag>
              ];
            })}/>
            <dl className="scope-check-notes" aria-label="判定说明">
              {[...new Set(result.checks.map(c=>checkDecision(c.decision)))].map(verdict=>
                <div key={verdict.label}><dt>{verdict.label}：</dt><dd>{verdict.note}</dd></div>
              )}
            </dl>
          </section>}
        </>}
      </>}
      </div>
    </main>
    {entryReady&&quickGroup?.context===deletionContext()&&(quickGroup.type==='member'?
      <GroupMemberDrawer group={quickGroup.group} scope={quickGroup.scope} activeRole={activeRole}
        scopeName={ownerText(byScope.get(quickGroup.scope),byScope)||quickGroup.scope}
        submit={submit} close={()=>setQuickGroup(null)}/>:
      <GroupPermissionPicker group={quickGroup.group} scope={quickGroup.scope}
        scopeName={ownerText(byScope.get(quickGroup.scope),byScope)||quickGroup.scope}
        account={account} activeRole={activeRole} submit={submit} close={verify=>{setQuickGroup(null);if(verify)setRefresh(n=>n+1);}}/>)}
    {entryReady&&account&&roleSubjectGrant?.context===deletionContext()&&
      <RoleSubjectGrantDialog {...roleSubjectGrant} account={account} scope={scope} scopes={scopes} activeRole={activeRole}
        submit={submit} close={verify=>{setRoleSubjectGrant(null);if(verify)setRefresh(n=>n+1);}}/>}
    {entryReady&&quickRole?.context===deletionContext()&&(quickRole.kind==='revoke'?
      <RoleSubjectRevokeAction {...quickRole} submit={submit}
        close={verify=>{setQuickRole(null);if(verify)setRefresh(n=>n+1);}}/>:quickRole.kind==='detach'?
      <RolePolicyDetachAction {...quickRole} activeRole={activeRole} submit={submit}
        close={verify=>{setQuickRole(null);if(verify)setRefresh(n=>n+1);}}/>:
      <RoleQuickAction {...quickRole} activeRole={activeRole}
      submit={quickRole.kind==='delete'?submitDelete:submit} close={verify=>{
        setQuickRole(null);
        if(!verify||quickRole.context!==deletionContext())return;
        setRefresh(n=>n+1);
        if(quickRole.kind==='delete'&&quickRole.backHref)navigate(quickRole.backHref,{replace:true});
      }} deleted={()=>{
        if(quickRole.context===deletionContext()&&quickRole.backHref){
          navigate(quickRole.backHref,{replace:true});
        }
      }}/>)}
    {entryReady&&deleting?.context===deletionContext()&&<ResourceDeleteAction {...deleting}
      submit={submitDelete} close={()=>setDeleting(null)} completed={()=>{
        if(deleting.context!==deletionContext())return;
        deleting.after?.();
        if(deleting.backHref){
          navigate(deleting.backHref,{replace:true});
        }
      }}/>}
  </div></ConfigProvider>;
}
