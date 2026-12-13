import React,{useEffect,useState} from 'react';
import {Alert,Button,Card,Empty,Form,Input,Table,Tag} from '@arco-design/web-react';
import {EscapeSelect as Select} from '@acloud/console-shell';
import {api,errorText} from './api.mjs';
import {personDetailsHref} from './PersonDetails.jsx';
import './UserManagement.css';

export function UserManagement({create,userPath}){
  const params=new URLSearchParams(location.search);
  const editing=params.get('edit'), creating=!editing&&params.get('new')==='1';
  const inForm=Boolean(editing||creating);
  const saved=params.get('saved');
  const createdIds=params.getAll('created');
  const createdId=saved==='new'&&createdIds.length===1&&/^[a-z0-9_-]{1,48}$/.test(createdIds[0])?createdIds[0]:null;
  const [result,setResult]=useState(null),[busy,setBusy]=useState(false);
  const [query,setQuery]=useState(''),[error,setError]=useState(''),[loadError,setLoadError]=useState(''),[notice,setNotice]=useState('');
  const savedNotice=saved==='profile'?'已保存个人资料':saved==='new'?'已创建个人用户。账号或项目访问仍需在 IAM 单独授权。':'';
  const [limit,setLimit]=useState(15),[trail,setTrail]=useState([]),[reloadKey,setReloadKey]=useState(0);
  const search=query.trim(),page=trail.length+1;
  const cursor=trail.at(-1);
  const queryKey=JSON.stringify([editing,search,limit,trail,reloadKey]);
  const data=result?.key===queryKey?result.data:null;
  const editUser=editing?data?.users?.[0]:null;
  useEffect(()=>{
    if(creating)return;
    const ctl=new AbortController();
    const timer=setTimeout(async()=>{
      setLoadError('');
      try{
        const data=await api('/account/users-page',{method:'POST',headers:{
          'Content-Type':'application/json','X-ACloud-Intent':'account-admin',
        },body:JSON.stringify(editing?{user:editing,limit}:{query:search,limit,...cursor}),signal:ctl.signal});
        if(!ctl.signal.aborted)setResult({key:queryKey,data});
      }catch(e){
        if(ctl.signal.aborted)return;
        if(e.status===409&&cursor){
          setNotice('用户列表已更新，已返回第一页。');setTrail([]);
        }else setLoadError(errorText(e));
      }
    },search?180:0);
    return()=>{clearTimeout(timer);ctl.abort();};
  },[queryKey,search,limit,cursor,editing,creating]);
  function reload(){
    setTrail([]);setLoadError('');setReloadKey(n=>n+1);
  }
  function changeQuery(next){
    setTrail([]);setLoadError('');setQuery(next);
  }
  const contact=(value)=><span className="account-user-ellipsis" title={value??undefined}>{value||'—'}</span>;
  const columns=[
    {title:'用户',width:175,render:(_,user)=><div className="account-user-identity">
      <a className="ac-account-detail-name account-user-ellipsis" href={personDetailsHref(userPath,user.id)}>{user.name}</a><small>{user.username}</small>
    </div>},
    {title:'邮箱',width:184,render:(_,user)=>contact(user.details?.email)},
    {title:'手机号',width:129,render:(_,user)=>contact(user.details?.phone)},
    {title:'描述',render:(_,user)=>contact(user.details?.description)},
    {title:'类型',width:101,dataIndex:'platform_admin',render:value=>value?<Tag color="arcoblue">平台管理员</Tag>:<Tag>个人用户</Tag>},
    {title:'操作',width:86,align:'center',fixed:'right',render:(_,user)=><div className="account-user-actions">
      <Button type="text" size="small" title="账号访问" aria-label={'查看账号访问 '+user.username} href={personDetailsHref(userPath,user.id)}>
        <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7">
          <rect x="3.5" y="4.5" width="17" height="15" rx="2"/><path d="M3.5 9h17M7 13h5m-5 3h9"/></svg>
      </Button>
      <Button type="text" size="small" title="编辑资料" aria-label={'编辑资料 '+user.username} href={userPath+'?'+new URLSearchParams({edit:user.id})}><svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7"
        strokeLinecap="round" strokeLinejoin="round"><path d="M4 16.5V20h3.5l12-12L16 4.5zM14.5 6l3.5 3.5"/></svg></Button>
    </div>},
  ];
  async function save({username,name,password,description,email,phone}){
    if(busy||(editing&&!editUser))return;
    setBusy(true);setError('');setNotice('');
    try{
      const details={description:description??'',email:email??'',phone:phone??''};
      const label=name.trim();
      const written=await create(editUser?{kind:'edit_person',user:editUser.id,name:label,details}
        :{kind:'user',username:username.trim(),name:label,password,details},data?.revision);
      const followup=new URLSearchParams({saved:editUser?'profile':'new'});
      if(!editUser&&typeof written?.id==='string'&&/^[a-z0-9_-]{1,48}$/.test(written.id))followup.set('created',written.id);
      location.assign(userPath+'?'+followup);
    }catch(e){setError(errorText(e));}finally{setBusy(false);}
  }
  if(inForm)return <section data-testid="personal-user-editor">
    <div className="scope-page"><div>
      <Button type="text" href={userPath}>← 返回用户列表</Button>
      <h1>{editing?'编辑个人资料':'新建个人用户'}</h1>
    </div></div>
    {(error||loadError)&&<div role="alert"><Alert type="error" content={error||loadError}/></div>}
    {editing&&!editUser?(loadError?null:<p role="status">正在加载个人资料…</p>):
    <Card className="scope-form">
      <Form layout="vertical" data-testid="form-person" onSubmit={save}
        initialValues={{username:editUser?.username,name:editUser?.name,...editUser?.details}}>
        <div className="scope-fields">
          <Form.Item field="username" label="英文登录名" rules={[{required:true,message:'请填写英文登录名'}]}>
            <Input name="username" disabled={!!editUser} placeholder="例如 monitor-reader"/>
          </Form.Item>
          <Form.Item field="name" label="姓名" rules={[{required:true,message:'请填写姓名'}]}>
            <Input name="name" maxLength={128}/>
          </Form.Item>
          <Form.Item field="email" label="邮箱（可选）"><Input name="email" maxLength={254}/></Form.Item>
          <Form.Item field="phone" label="手机号（可选）"><Input name="phone" maxLength={40}/></Form.Item>
          {!editUser&&<Form.Item field="password" label="个人密码" rules={[{required:true,message:'请填写个人密码'}]}>
            <Input.Password name="password" autoComplete="new-password"/>
          </Form.Item>}
          <Form.Item field="description" label="描述（可选）" className="scope-wide">
            <Input.TextArea name="description" maxLength={500}/>
          </Form.Item>
        </div>
        <div className="scope-actions">
          <Button type="primary" htmlType="submit" loading={busy}>保存</Button>
          <Button disabled={busy} href={userPath}>取消</Button>
        </div>
      </Form>
    </Card>
    }
  </section>;
  return <section data-testid="personal-users">
    <div className="scope-page"><div><h1>个人用户</h1><p>在这里创建登录身份；账号和项目的访问在 IAM 中添加用户和授权。</p></div>
      <div className="scope-page-tools">
        <Button onClick={()=>{setError('');reload();}}>刷新</Button>
        <Button type="primary" href={userPath+'?new=1'}>新建用户</Button>
      </div>
    </div>
    {error&&<div role="alert"><Alert type="error" content={error}/></div>}
    {(notice||savedNotice)&&<p className="scope-notice" role="status">{notice||savedNotice}
      {!notice&&createdId&&<> <a href={personDetailsHref(userPath,createdId,'roles')}>查看新用户的角色</a></>}
    </p>}
    <section className="account-user-directory" aria-label="用户列表">
      <div className="account-user-toolbar">
        <Input aria-label="搜索个人用户" value={query} onChange={changeQuery}
          placeholder="搜索登录名或显示名称" allowClear/>
      </div>
      {loadError?<div role="alert"><Alert type="error" content={loadError}/></div>:
        <Table rowKey="id" columns={columns} data={data?.users??[]} loading={!data}
          scroll={{x:760}} pagination={false} border={false} size="small"
          noDataElement={<Empty description={search?'没有符合条件的用户':'没有可查看的用户'}/>}/>}
      <div className="account-user-pager" role="group" aria-label="用户列表分页" data-testid="account-users-pagination">
        <span aria-live="polite">第 {page} 页{data?' · 本页 '+data.users.length+' 人':''}</span>
        <Select aria-label="每页条数" value={limit} options={[15,30,50].map(value=>({value,label:value+' 条／页'}))}
          onChange={value=>{setLimit(value);setTrail([]);setLoadError('');}}/>
        <div className="account-user-page-actions">
          <Button disabled={!data||page===1} onClick={()=>setTrail(prev=>prev.slice(0,-1))}>上一页</Button>
          <Button disabled={!data?.next_after} onClick={()=>setTrail(prev=>[...prev,{
            after:data.next_after,revision:data.revision
          }])}>下一页</Button>
        </div>
      </div>
    </section>
  </section>;
}
