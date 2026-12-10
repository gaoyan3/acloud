import React,{useState} from 'react';
import {Alert,Button,Empty,Input,Table,Tag} from '@arco-design/web-react';
import {EscapeModal as Modal} from '@acloud/console-shell';
import '@arco-design/web-react/es/Modal/style/css.js';
import '@arco-design/web-react/es/Tag/style/css.js';
import {useServerPage,ServerPager} from './ServerPage.jsx';
import {personDetailsHref} from './PersonDetails.jsx';
import {errorText} from './api.mjs';

const role='system/platform-admin';
const path='/account/system-role-members-page';
const base={role,scope:'system',subject_kind:'user'};

function PersonPicker({operation,update,refresh,close}){
  const page=useServerPage(path,{roleId:role,available:true,initialLimit:15});
  const [chosen,setChosen]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState('');
  const prior=operation.person;
  async function submit(){
    if(busy||!chosen||!page.data)return;
    const change=prior?{kind:'replace_system_role_member',role,previous:prior.id,next:chosen.id}
      :{kind:'grant',...base,subject:chosen.id};
    setBusy(true);setError('');
    try{await update(change,page.data.revision);refresh();close();}
    catch(e){setError(errorText(e));if(e.status===409)page.refresh();}
    finally{setBusy(false);}
  }
  return <Modal visible focusLock maskClosable={false} title={prior?'更换管理员':'添加管理员'}
    onCancel={busy?undefined:close} onOk={submit} confirmLoading={busy}
    okButtonProps={{disabled:!chosen||!page.data}} okText={prior?'确认更换':'确认授权'} cancelText="取消">
    <p>{prior?'将撤销 '+prior.username+' 的全局管理员角色，并授予选中的用户。两项变更同时生效。'
      :'只能选择已有的个人用户；授权范围为系统级。'}</p>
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

export function Administrators({update,userPath}){
  const page=useServerPage(path,{roleId:role,initialLimit:30});
  const [operation,setOperation]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState('');
  const rows=page.data?.items??[];
  const close=()=>{if(!busy)setOperation(null);};
  async function revoke(){
    if(busy||!page.data)return;
    setBusy(true);setError('');
    try{
      await update({kind:'revoke',...base,subject:operation.person.id},page.data.revision);
      setOperation(null);page.refresh();
    }catch(e){setError(errorText(e));if(e.status===409)page.refresh();}
    finally{setBusy(false);}
  }
  return <section className="account-user-directory" aria-label="管理员列表" data-testid="administrators">
    <div className="scope-page"><div><h1>管理员</h1><p>管理直接绑定系统级「全局管理员」角色的个人用户。</p></div></div>
    <div className="account-user-toolbar">
      <Input aria-label="搜索管理员" placeholder="搜索登录名或姓名" value={page.query} onChange={page.changeQuery} allowClear/>
      <Button onClick={page.refresh}>刷新</Button>
      <Button type="primary" disabled={!page.data} onClick={()=>setOperation({kind:'add'})}>添加管理员</Button>
    </div>
    {page.error?<Alert type="error" content={page.error}/>:<>
      <Table rowKey="id" data={rows} size="small" border={false} pagination={false} loading={page.loading}
        noDataElement={<Empty description="没有匹配的管理员"/>} columns={[
          {title:'登录名',dataIndex:'username',render:(name,p)=><a className="ac-account-detail-name"
            href={personDetailsHref(userPath,p.id,'roles')}>{name}</a>},
          {title:'姓名',dataIndex:'name'},
          {title:'角色',render:()=>page.data?.role?.name??'全局管理员'},
          {title:'授权范围',width:120,render:()=><Tag>系统级</Tag>},
          {title:'操作',width:144,render:(_,person)=><>
            <Button type="text" size="mini" aria-label={'更换 '+person.username}
              onClick={()=>setOperation({kind:'replace',person})}>更换</Button>
            <Button type="text" status="danger" size="mini" aria-label={'移除 '+person.username}
              onClick={()=>{setError('');setOperation({kind:'revoke',person});}}>移除</Button>
          </>},
        ]}/>
      <ServerPager state={page} label="管理员分页" count={rows.length}/>
    </>}
    {operation?.kind==='revoke'?<Modal visible focusLock maskClosable={false} title="移除管理员"
      onCancel={close} onOk={revoke} confirmLoading={busy} okText="确认移除" cancelText="取消"
      okButtonProps={{status:'danger',disabled:!page.data}}>
      <p>撤销 {operation.person.username} 的全局管理员角色，不删除用户。确认仍有人可以管理系统授权。</p>
      {error&&<Alert type="error" content={error}/>}
    </Modal>:operation?<PersonPicker operation={operation} update={update} refresh={page.refresh} close={close}/>:null}
  </section>;
}
