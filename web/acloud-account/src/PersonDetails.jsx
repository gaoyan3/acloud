import React,{useEffect,useState} from 'react';
import {Alert,Button,Empty,Input,Table,Tabs,Tag} from '@arco-design/web-react';
import {EscapeModal as Modal} from '@acloud/console-shell';
import '@arco-design/web-react/es/Tabs/style/css.js';
import '@arco-design/web-react/es/Tag/style/css.js';
import {ServerPager,useServerPage} from './ServerPage.jsx';
import {api,errorText} from './api.mjs';
import {ResourceName} from './ResourceName.jsx';
import './AccountDetails.css';

const tabs={accounts:'关联账号',roles:'角色',groups:'用户组',restricted_roles:'受限角色'};
const own=tab=>Object.hasOwn(tabs,tab);
const status={
  account:['账号级','arcoblue'],projects:['仅项目','green'],
  suspended:['已停用','red'],restricted:['未确认可访问','gray'],
};
export function personDetailsHref(base,id,tab='accounts'){
  return base+'/detail/'+(own(tab)?tab:'accounts')+'?'+new URLSearchParams({user:id});
}
export function readPersonDetail(url,base){
  const prefix=base+'/detail/';
  if(!url.pathname.startsWith(prefix))return null;
  const tab=url.pathname.replace(/\/$/,'').slice(prefix.length);
  if(!own(tab))return null;
  const ids=url.searchParams.getAll('user');
  return {tab,id:ids.length===1&&/^[a-z0-9_-]{1,48}$/.test(ids[0])?ids[0]:null};
}

function text(value){
  return <span className="account-user-ellipsis" title={value||undefined}>{value||'—'}</span>;
}
function columns(tab){
  if(tab==='accounts')return [
    {title:'账号名称',dataIndex:'name',render:text},
    {title:'账号 ID',render:(_,row)=><code>{row.public_id??row.id}</code>,width:180},
    {title:'访问范围',dataIndex:'status',width:135,render:value=>{
      const [label,color]=status[value]??status.restricted;
      return <Tag color={color}>{label}</Tag>;
    }},
  ];
  const role=tab==='roles'||tab==='restricted_roles';
  return [
    {title:(role?'角色':tabs[tab])+'名称',dataIndex:'name',render:text,width:175},
    ...(role?[{title:'授权来源',render:(_,row)=>text(row.source==='group'?'用户组：'+row.source_name:tab==='restricted_roles'?'用户授权':'直接授予'),width:168}]:[]),
    {title:role?'授权范围':'归属范围',dataIndex:'scope_name',render:(name,row)=>
      text((row.all_projects?'全部项目（*）':({project:'项目',account:'账号',system:'系统级'})[row.scope_kind])+' · '+name),width:180},
    ...(tab==='restricted_roles'?[{title:'数据范围',width:195,render:(_,row)=>text(row.data_scope?.mode==='include'
      ?'指定资源 · '+row.data_scope.resource_count+' 项（'+row.data_scope.service+' / '+row.data_scope.resource_type+'）':'—')}]:[]),
    {title:'状态',dataIndex:'suspended',render:value=>value?<Tag color="red">账号已停用</Tag>:'—',width:105},
    {title:'资源名',dataIndex:'arn',render:arn=><ResourceName arn={arn}/>,width:196},
  ];
}

function changeSystemRole(kind,revision,userId,roleId){
  return api('/account/changes',{method:'POST',headers:{
    'Content-Type':'application/json','X-ACloud-Intent':'account-admin',
  },body:JSON.stringify({expected_revision:revision,change:{
    kind,subject_kind:'user',subject:userId,role:roleId,scope:'system',
  }})});
}

function SystemRolePicker({userId,username,onChanged,onClose}){
  const page=useServerPage('/account/system-role-options-page',{userId,initialLimit:15});
  const [selected,setSelected]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState('');
  const rows=page.data?.items??[],selectedRole=rows.find(row=>row.id===selected);
  async function submit(){
    if(!selectedRole||!page.data)return;
    setBusy(true);setError('');
    try{
      await changeSystemRole('grant',page.data.revision,userId,selectedRole.id);
      onChanged();onClose();
    }catch(e){setError(errorText(e));if(e.status===409)page.refresh();}
    finally{setBusy(false);}
  }
  return <Modal visible focusLock maskClosable={false} title="授予系统角色" onCancel={busy?undefined:onClose} onOk={submit}
    okText="授予" okButtonProps={{disabled:!selectedRole}} confirmLoading={busy} style={{width:640}}>
    <p>授权对象：{username}。系统角色不限制在当前账号或项目。</p>
    <Input aria-label="搜索系统角色" placeholder="搜索系统角色" allowClear value={page.query}
      onChange={value=>{setSelected(null);page.changeQuery(value);}}/>
    {(error||page.error)&&<Alert type="error" content={error||page.error}/>}
    <Table size="small" rowKey="id" data={rows} loading={page.loading} pagination={false}
      rowSelection={{type:'radio',selectedRowKeys:selected?[selected]:[],onChange:keys=>setSelected(keys[0]??null)}}
      columns={[{title:'角色名称',dataIndex:'name',render:text},{title:'资源名',dataIndex:'arn',render:arn=><ResourceName arn={arn}/>}]} />
    <ServerPager state={page} label="系统角色分页" count={rows.length} sizePicker={false}/>
  </Modal>;
}

function PersonTab({id,tab,onUser}){
  const accounts=tab==='accounts';
  const page=useServerPage(accounts?'/account/user-accounts-page':'/account/user-relations-page',
    {userId:id,tab:accounts?undefined:tab,initialLimit:30});
  const [picker,setPicker]=useState(false),[writeError,setWriteError]=useState('');
  const user=page.data?.user;
  useEffect(()=>{if(user||page.error)onUser(user??null);},[user,page.error,onUser]);
  const rows=(accounts?page.data?.accounts:page.data?.items)??[],label=tabs[tab];
  const [revocation,setRevocation]=useState(null);
  const [revoking,setRevoking]=useState(false);
  function confirmRevoke(row){
    if(!page.data||revocation||revoking)return;
    setWriteError('');
    setRevocation({role:row,revision:page.data.revision});
  }
  async function revoke(){
    if(revoking||!revocation)return;
    setRevoking(true);setWriteError('');
    try{
      await changeSystemRole('revoke',revocation.revision,id,revocation.role.id);
      setRevocation(null);page.refresh();
    }catch(e){setRevocation(null);setWriteError(errorText(e));if(e.status===409)page.refresh();}
    finally{setRevoking(false);}
  }
  const fields=columns(tab);
  if(tab==='roles')fields.push({title:'操作',width:85,render:(_,row)=>row.scope_kind==='system'&&row.source==='user'&&!row.all_projects?
    <Button type="text" size="mini" status="danger" disabled={revoking} onClick={()=>confirmRevoke(row)}>撤销</Button>:'—'});
  return <section className="account-user-directory" aria-label={label+'列表'}>
    <div className="account-user-toolbar">
      <Input aria-label={accounts?'搜索可访问账号':'搜索'+label} placeholder={accounts?'搜索账号名称或 ID':'搜索'+label+'名称或范围'}
        allowClear value={page.query} onChange={page.changeQuery}/>
      <Button onClick={page.refresh}>刷新</Button>
      {tab==='roles'&&user&&<Button type="primary" onClick={()=>setPicker(true)}>授予系统角色</Button>}
    </div>
    {writeError&&<Alert role="alert" type="error" content={writeError}/>}
    {revocation&&<Modal title="撤销系统角色" okText="撤销" visible focusLock maskClosable={false} confirmLoading={revoking}
      onCancel={()=>{if(!revoking)setRevocation(null);}} onOk={revoke}>
      撤销 {user?.username??id} 的「{revocation.role.name}」系统角色？账号和项目的独立授权不受影响。
    </Modal>}
    {picker&&user&&<SystemRolePicker userId={id} username={user.username} onChanged={page.refresh} onClose={()=>setPicker(false)}/>}
    {page.error?<div className="ac-account-detail-error"><Alert type="error" content={page.error}/></div>:
      <Table columns={fields} data={rows} rowKey={row=>JSON.stringify([row.id,row.scope,row.source,row.source_id,Boolean(row.all_projects),row.data_scope?.service,row.data_scope?.resource_type])}
        border={false} size="small" scroll={{x:accounts?535:tab==='roles'?909:tab==='restricted_roles'?1019:656}} pagination={false}
        loading={page.loading} noDataElement={<Empty description={'没有可查看的'+label+'记录'}/>}/>}
    <ServerPager state={page} label={label+'分页'} count={rows.length} testId={accounts?'personal-user-accounts-pagination':undefined}/>
  </section>;
}

export function PersonDetails({person,userPath,navigate}){
  const [user,setUser]=useState(null);
  const {tab,id}=person;
  return <div className="ac-account-detail" data-testid="personal-user-details">
    <a className="ac-account-detail-back" href={userPath}>← 返回个人用户列表</a>
    <div className="scope-page"><div><h1>{user?.name??'个人用户详情'}</h1>
      {user&&<p>登录名：{user.username}</p>}
    </div></div>
    <p>仅显示你有权查看的关联。角色和用户组记录不代表某个操作一定允许。</p>
    {!id?<Alert type="error" content="用户链接无效，请返回列表选择用户。"/>:
      <Tabs className="ac-account-detail-tabs" activeTab={tab} onChange={next=>navigate(personDetailsHref(userPath,id,next))} lazyload destroyOnHide>
        {Object.entries(tabs).map(([key,name])=><Tabs.TabPane key={key} title={name}>
          {tab===key&&<PersonTab key={id} id={id} tab={key} onUser={setUser}/>}
        </Tabs.TabPane>)}
      </Tabs>}
  </div>;
}
