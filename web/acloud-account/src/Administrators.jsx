import React,{useState} from 'react';
import {Alert,Button,Empty,Input,Table,Tag} from '@arco-design/web-react';
import {EscapeModal as Modal} from '@acloud/console-shell';
import '@arco-design/web-react/es/Modal/style/css.js';
import '@arco-design/web-react/es/Tag/style/css.js';
import {useServerPage,ServerPager} from './ServerPage.jsx';
import {personDetailsHref} from './PersonDetails.jsx';
import {errorText} from './api.mjs';

const memberPath='/account/system-role-members-page';
const directoryPath='/account/system-role-directory-page';
const binding=role=>({role:role.id,scope:'system',subject_kind:'user'});

function PersonPicker({role,operation,update,refresh,close}){
  const page=useServerPage(memberPath,{roleId:role.id,available:true,initialLimit:15});
  const [chosen,setChosen]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState('');
  const prior=operation.person;
  async function submit(){
    if(busy||!chosen||!page.data)return;
    const change=prior?{kind:'replace_system_role_member',role:role.id,previous:prior.id,next:chosen.id}
      :{kind:'grant',...binding(role),subject:chosen.id};
    setBusy(true);setError('');
    try{await update(change,page.data.revision);refresh();close();}
    catch(e){setError(errorText(e));if(e.status===409)page.refresh();}
    finally{setBusy(false);}
  }
  return <Modal visible focusLock maskClosable={false} title={prior?'更换角色成员':'添加角色成员'}
    onCancel={busy?undefined:close} onOk={submit} confirmLoading={busy}
    okButtonProps={{disabled:!chosen||!page.data}} okText={prior?'确认更换':'确认授权'} cancelText="取消">
    <p>{prior?'将撤销 '+prior.username+' 的「'+role.name+'」授权，并授予选中的用户。两项变更同时生效。'
      :'授予「'+role.name+'」，授权范围为系统级。'}</p>
    <Input aria-label="搜索可添加用户" placeholder="搜索登录名或姓名" allowClear value={page.query}
      onChange={value=>{page.changeQuery(value);setChosen(null);}}/>
    {(error||page.error)&&<Alert type="error" content={error||page.error}/>}
    <Table rowKey="id" size="small" border={false} pagination={false} loading={page.loading}
      data={page.data?.items??[]} columns={[
        {title:'登录名',dataIndex:'username'},
        {title:'姓名',dataIndex:'name'},
        {title:'选择',width:86,render:(_,p)=><Button size="mini" type={chosen?.id===p.id?'primary':'secondary'}
          aria-label={'选择 '+p.username} onClick={()=>setChosen(p)}>{chosen?.id===p.id?'已选择':'选择'}</Button>},
      ]}/>
    <ServerPager state={page} count={page.data?.items.length??0} label="可添加用户分页" sizePicker={false}/>
    {chosen&&<p>已选：{chosen.username}</p>}
  </Modal>;
}

function RoleMembers({role,update,userPath,back}){
  const page=useServerPage(memberPath,{roleId:role.id,initialLimit:30});
  const [operation,setOperation]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState('');
  const rows=page.data?.items??[];
  const canGrant=page.data?.can_grant===true,canRevoke=page.data?.can_revoke===true;
  const roleName=page.data?.role?.name??role.name;
  const close=()=>{if(!busy)setOperation(null);};
  async function revoke(){
    if(busy||!page.data||!canRevoke)return;
    setBusy(true);setError('');
    try{
      await update({kind:'revoke',...binding(role),subject:operation.person.id},page.data.revision);
      setOperation(null);page.refresh();
    }catch(e){setError(errorText(e));if(e.status===409)page.refresh();}
    finally{setBusy(false);}
  }
  return <section className="account-user-directory" aria-label="系统角色成员" data-testid="system-role-members">
    <div className="scope-page"><div><h1>{roleName}</h1><p>系统级直接授权 · {role.arn??role.id}</p></div>
      <Button type="text" onClick={back} disabled={Boolean(operation)||busy}>返回系统角色</Button></div>
    <div className="account-user-toolbar">
      <Input aria-label="搜索角色成员" placeholder="搜索登录名或姓名" value={page.query} onChange={page.changeQuery} allowClear/>
      <Button onClick={page.refresh}>刷新</Button>
      {canGrant&&<Button type="primary" onClick={()=>setOperation({kind:'add'})}>添加角色成员</Button>}
    </div>
    {page.error?<Alert type="error" content={page.error}/>:<>
      <Table rowKey="id" data={rows} size="small" border={false} pagination={false} loading={page.loading}
        noDataElement={<Empty description="没有匹配的角色成员"/>} columns={[
          {title:'登录名',dataIndex:'username',render:(name,p)=><a className="ac-account-detail-name"
            href={personDetailsHref(userPath,p.id,'roles')}>{name}</a>},
          {title:'姓名',dataIndex:'name'},
          {title:'角色',render:()=>roleName},
          {title:'授权范围',width:120,render:()=><Tag>系统级</Tag>},
          ...(canRevoke?[{title:'操作',width:144,render:(_,person)=><>
            {canGrant&&<Button type="text" size="mini" aria-label={'更换 '+person.username}
              onClick={()=>setOperation({kind:'replace',person})}>更换</Button>}
            <Button type="text" status="danger" size="mini" aria-label={'移除 '+person.username}
              onClick={()=>{setError('');setOperation({kind:'revoke',person});}}>移除</Button>
          </>}]:[]),
        ]}/>
      <ServerPager state={page} label="角色成员分页" count={rows.length}/>
    </>}
    {operation?.kind==='revoke'?<Modal visible focusLock maskClosable={false} title="移除角色成员"
      onCancel={close} onOk={revoke} confirmLoading={busy} okText="确认移除" cancelText="取消"
      okButtonProps={{status:'danger',disabled:!page.data}}>
      <p>撤销 {operation.person.username} 的「{roleName}」系统级授权，不删除用户或角色。</p>
      {error&&<Alert type="error" content={error}/>}
    </Modal>:operation?<PersonPicker role={role} operation={operation} update={update} refresh={page.refresh} close={close}/>:null}
  </section>;
}

export function SystemRoleAssignments({update,userPath}){
  const [role,setRole]=useState(null);
  const directory=useServerPage(directoryPath,{initialLimit:30});
  return role?<RoleMembers key={role.id} role={role} userPath={userPath} update={update} back={()=>setRole(null)}/>:
    <RoleDirectory page={directory} select={setRole}/>;
}

function RoleDirectory({page,select}){
  return <section className="account-user-directory" aria-label="系统角色授权" data-testid="system-role-directory">
    <div className="scope-page"><div><h1>系统角色授权</h1><p>选择要查看或管理的系统角色。</p></div></div>
    <div className="account-user-toolbar">
      <Input aria-label="搜索系统角色" placeholder="搜索角色名称或 ID" value={page.query}
        onChange={page.changeQuery} allowClear/>
      <Button onClick={page.refresh}>刷新</Button>
    </div>
    {page.error?<Alert type="error" content={page.error}/>:<>
      <Table rowKey="id" size="small" border={false} pagination={false} loading={page.loading}
        data={page.data?.items??[]} noDataElement={<Empty description="没有可查看的系统角色"/>} columns={[
          {title:'角色',dataIndex:'name',render:(name,entry)=><Button type="text" size="mini"
            aria-label={'查看系统角色 '+name} onClick={()=>select(entry)}>{name}</Button>},
          {title:'资源名',render:(_,entry)=>entry.arn??entry.id},
        ]}/>
      <ServerPager state={page} label="系统角色分页" count={page.data?.items.length??0}/>
    </>}
  </section>;
}
