import React,{useState} from 'react';
import {Alert,Button,Card,Empty,Form,Input,Table} from '@arco-design/web-react';
import {EscapePopconfirm as Popconfirm} from '@acloud/console-shell';
import '@arco-design/web-react/es/Popconfirm/style/css.js';
import {errorText} from './api.mjs';
import {ResourceName} from './ResourceName.jsx';
import {ServerPager,useServerPage} from './ServerPage.jsx';
import {OwnerSelect} from './OwnerSelect.jsx';

export function WorkspaceManagement({createOrEdit,detailHref}){
  const paging=useServerPage('/account/accounts-page');
  const [form,setForm]=useState(null);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [notice,setNotice]=useState('');
  const listed=paging.data?.accounts??[];
  function open(existing=null){setError('');setNotice('');setForm({existing,revision:existing?paging.data?.revision:undefined});}
  async function change(payload,message,close=false,revision=paging.data?.revision){
    if(busy)return false;
    setBusy(true);setError('');setNotice('');
    try{
      await createOrEdit(payload,revision);
      paging.refresh();
      setNotice(message);
      if(close)setForm(null);
      return true;
    }catch(e){setError(errorText(e));if(e.status===409)paging.refresh();return false;}
    finally{setBusy(false);}
  }
  const columns=[
    {title:'账号英文名',width:154,render:(_,s)=><a className="ac-account-detail-name account-user-ellipsis" href={detailHref(s.slug)}>{s.slug}</a>},
    {title:'显示名称',dataIndex:'name',width:168,render:v=><span className="account-user-ellipsis" title={v}>{v||'—'}</span>},
    {title:'账号 ID',dataIndex:'public_id',render:id=><code>{id||'—'}</code>},
    {title:'负责人',width:150,render:(_,s)=><span className="account-user-ellipsis" title={s.owner?.username}>{s.owner?s.owner.name+' · '+s.owner.username:'未指定'}</span>},
    {title:'说明',dataIndex:'description',render:v=><span className="account-user-ellipsis" title={v}>{v||'—'}</span>},
    {title:'资源名',dataIndex:'arn',width:210,render:arn=><ResourceName arn={arn}/>},
    {title:'操作',width:92,align:'center',fixed:'right',render:(_,s)=><div className="account-user-actions">
      <Button type="text" size="small" onClick={()=>open(s)} title="编辑" aria-label={'编辑 '+s.name}>
        <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7"
          strokeLinecap="round" strokeLinejoin="round"><path d="M4 16.5V20h3.5l12-12L16 4.5zM14.5 6l3.5 3.5"/></svg>
      </Button>
      <Popconfirm title={'删除账号「'+s.name+'」？'} content="只能删除空账号。仅有未使用的默认项目和负责人时，仍可删除整个账号。"
        onOk={()=>change({kind:'remove_workspace',id:s.id},'已删除账号')}>
        <Button type="text" size="small" status="danger" disabled={busy} title="删除" aria-label={'删除 '+s.name}>
          <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7"
            strokeLinecap="round" strokeLinejoin="round"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 10v7m4-7v7"/></svg>
        </Button>
      </Popconfirm>
    </div>},
  ];
  return <>
    <div className="scope-page"><div><h1>账号管理</h1><p>创建和维护账号。在 IAM 中，拥有相应权限的用户可以管理账号内的项目。</p></div>
      <div className="scope-page-tools">
        <Button onClick={()=>{setError('');paging.refresh();}}>刷新</Button>
        <Button type="primary" onClick={()=>open()}>新建账号</Button></div>
    </div>
    {error&&<div role="alert"><Alert type="error" content={error}/></div>}
    {notice&&<p className="scope-notice" role="status">{notice}</p>}
    {form&&<Card className="scope-form" title={form.existing?'编辑账号':'新建账号'} key={form.existing?.id??'new'}>
      <Form layout="vertical" initialValues={{id:form.existing?.slug,name:form.existing?.name,description:form.existing?.description}} onSubmit={v=>{
        const fields={name:(v.name??'').trim()||(form.existing?.slug??v.id),description:v.description??''};
        const payload=form.existing?{kind:'edit_workspace',id:form.existing.id,...fields}
          :{kind:'account',code:v.id?.trim(),owner_user:v.owner_user?.trim(),...fields};
        return change(payload,form.existing?'已更新账号':'已创建账号',true,form.existing?form.revision:paging.data?.revision);
      }}>
        <div className="scope-fields">
          <div className="scope-ownership-hint">账号 ID：{form.existing?.public_id??'保存后自动生成 12 位数字'}</div>
          <Form.Item label="账号英文名" field="id" rules={form.existing?[]:[{required:true,message:'请填写账号英文名'}]}>
            <Input name="id" disabled={!!form.existing} placeholder="例如 platform，平台内唯一"/>
          </Form.Item>
          {!form.existing&&<Form.Item label="账号负责人" field="owner_user"
            extra="负责人不会自动获得权限。创建后可在 IAM 授予所需角色。"
            rules={[{required:true,message:'请选择账号负责人'}]}>
            <OwnerSelect/>
          </Form.Item>}
          <Form.Item label="显示名称（可选）" field="name"><Input name="name" maxLength={128}/></Form.Item>
          <Form.Item label="说明" field="description" className="scope-wide"><Input.TextArea name="description" maxLength={500}/></Form.Item>
        </div>
        <div className="scope-actions"><Button type="primary" htmlType="submit" loading={busy}>保存</Button>
          <Button onClick={()=>setForm(null)} disabled={busy}>取消</Button></div>
      </Form>
    </Card>}
    <section className="account-user-directory" aria-label="账号列表">
      <div className="account-user-toolbar">
        <Input aria-label="搜索账号" placeholder="搜索账号名称或 ID" value={paging.query} onChange={paging.changeQuery} allowClear/>
      </div>
      {paging.error?<div role="alert"><Alert type="error" content={paging.error}/></div>:
        <Table columns={columns} data={listed} tableLayoutFixed size="small" rowKey="id" loading={paging.loading}
          noDataElement={<Empty description={paging.query.trim()?'没有符合条件的账号':'暂无账号'}/>}
          border={false} pagination={false} scroll={{x:950}}/>}
      <ServerPager state={paging} label="账号列表分页" count={listed.length} testId="account-list-pagination"/>
    </section>
  </>;
}
