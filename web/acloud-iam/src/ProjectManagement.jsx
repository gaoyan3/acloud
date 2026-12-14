import React,{useEffect,useMemo,useState} from 'react';
import {Alert,Button,Empty,Form,Input,Message,Table,Tag} from '@arco-design/web-react';
import {EscapePopconfirm as Popconfirm} from '@acloud/console-shell';
import {IconPlus} from '@arco-design/web-react/icon';
import '@arco-design/web-react/es/Popconfirm/style/css.js';
import {api,errorText} from './api.mjs';
import {OperationPage} from './OperationPage.jsx';
import {loadEntry} from './entry-context.mjs';

import {IamListHeading,IAM_LIST_PAGE_SIZE,IamListPager,IamListSearch,IamListText,IamTableTextAction,iamResourceColumn,useIamColumnSettings} from './IamList.jsx';

const required=message=>[{required:true,message}];
export function ProjectManagement({scopes,activeAccount,activeRole,removeProject,refresh,detailHref,follow,openForm}){
  const filter=activeAccount??'';
  const [search,setSearch]=useState('');
  const [query,setQuery]=useState('');
  const [trail,setTrail]=useState([null]);
  const [seq,setSeq]=useState(0);
  const [page,setPage]=useState(null);
  const [loadError,setLoadError]=useState(null);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const byId=useMemo(()=>new Map(scopes.map(s=>[s.id,s])),[scopes]);
  const [limit,setLimit]=useState(IAM_LIST_PAGE_SIZE);
  const cursor=trail.at(-1);
  const key=JSON.stringify([filter,query,limit,cursor,seq,activeRole?.account,activeRole?.role]);
  const current=page?.key===key?page.data:null;
  const problem=loadError?.key===key?loadError.message:null;
  const listed=current?.items??[];
  useEffect(()=>{
    const next=search.trim();
    if(next===query)return;
    const timer=setTimeout(()=>{setQuery(next);setTrail([null]);},250);
    return()=>clearTimeout(timer);
  },[search,query]);
  useEffect(()=>{
    const abort=new AbortController();
    api('/scoped/project-directory-page',{method:'POST',signal:abort.signal,body:JSON.stringify({
      account:filter||null,query,cursor,limit,active_role:activeRole,
    })}).then(data=>{if(!abort.signal.aborted)setPage({key,data});})
      .catch(e=>{if(!abort.signal.aborted)setLoadError({key,message:errorText(e)});});
    return()=>abort.abort();
  },[key]);

  async function remove(p){
    if(busy)return false;
    setBusy(true);setError('');
    try{
      await removeProject({kind:'remove_workspace',id:p.id},current?.revision);
      setTrail([null]);setSeq(n=>n+1);Message.success('已删除项目');
      return true;
    }catch(e){setError(errorText(e));return false;}
    finally{setBusy(false);}
  }
  const layout=useIamColumnSettings('项目',{name:'显示名称',public_id:'项目 ID',arn:'资源名',parent:'所属账号',description:'说明'});
  const columns=[
    {title:'项目英文名',dataIndex:'slug',width:180,render:(_,p)=><div className="iam-list-project-title">
      <IamTableTextAction title={p.slug} href={detailHref(p.id)} onClick={follow}>{p.slug}</IamTableTextAction>
      {p.is_default&&<Tag size="small" color="arcoblue">内置默认项目</Tag>}
    </div>},
    {title:'显示名称',dataIndex:'name',render:(name,p)=><IamListText value={name!==p.slug?name:null}/>},
    {title:'项目 ID',width:156,dataIndex:'public_id',render:id=><code>{id||'—'}</code>},
    iamResourceColumn(230),
    {title:'所属账号',dataIndex:'parent',render:(_,p)=><IamListText value={p.account_name??byId.get(p.parent)?.name??p.parent}/>},
    {title:'说明',dataIndex:'description',render:v=><IamListText value={v}/>},
    {title:'操作',dataIndex:'actions',align:'left',width:116,render:(_,p)=>!p.is_default?<div className="iam-list-row-actions">
      <Button size="mini" type="text" onClick={()=>openForm(p.id)} aria-label={'编辑 '+p.name}>编辑</Button>
      <Popconfirm title={'删除项目「'+p.name+'」？'} content="只能删除没有其他关联对象的空项目。"
        onOk={()=>remove(p)}>
        <Button size="mini" type="text" status="danger" disabled={busy} aria-label={'删除 '+p.name}>删除</Button>
      </Popconfirm>
    </div>:null},
  ];
  return <div className="iam-project-management" data-testid="iam-project-management">
    <IamListHeading title="项目管理" description="在当前账号下查看和管理项目，操作权限由 IAM 角色和策略决定。"/>
    {error&&<div role="alert"><Alert type="error" content={error}/></div>}
    <section className="iam-list-panel" aria-label="项目列表">
      <IamListSearch name="搜索项目" placeholder="搜索项目名称或 ID" value={search} onChange={setSearch}
        onSearch={q=>{setQuery(q);setTrail([null]);}}
        refresh={async()=>{try{await refresh();setError('');setTrail([null]);setSeq(n=>n+1);}catch(e){setError(errorText(e));}}}
        refreshLabel="刷新项目" settings={layout.settings}
        actions={<Button type="primary" icon={<IconPlus/>} onClick={()=>openForm()}>新建项目</Button>}/>
      {problem&&<Alert className="iam-list-error" type="error" content={problem}/>}
      <Table className="iam-list-table" size="small" tableLayoutFixed columns={layout.columns(columns)} data={listed} rowKey="id" noDataElement={<Empty description="暂无项目"/>}
        border={false} pagination={false} loading={!current&&!problem} scroll={{x:1020}}/>
      <IamListPager label="项目分页" number={trail.length} count={listed.length} hasPage={Boolean(current)}
        hasNext={Boolean(current?.next_cursor)} limit={limit} onLimit={v=>{setLimit(v);setTrail([null]);}}
      onPrevious={()=>setTrail(t=>t.slice(0,-1))} onNext={()=>setTrail(t=>[...t,current.next_cursor])}/>
    </section>
  </div>;
}

// Load an independently authorized project without pinning the console header.
export function ProjectEditTarget({target,role,account,backHref,follow,...editor}){
  const valid=Boolean(account&&target?.startsWith(account.id+'/')
    &&/^[a-z0-9_-]{1,48}$/.test(target.slice(account.id.length+1)));
  const [state,setState]=useState(null);
  useEffect(()=>{
    if(!valid)return;
    const cancel=new AbortController();
    loadEntry({scope:target,role},cancel.signal).then(entry=>{
      if(!cancel.signal.aborted)setState(entry.scope_unavailable||entry.role_unavailable
        ||entry.selected?.id!==target?{error:'当前账号或角色无法访问这个项目。'}:{entry});
    }).catch(err=>{if(!cancel.signal.aborted)setState({error:errorText(err)});});
    return()=>cancel.abort();
  },[target,role,valid]);
  if(state?.entry)return <ProjectEditor {...editor} mode="edit" account={account}
    selected={state.entry.selected} revision={state.entry.revision} backHref={backHref} follow={follow}/>;
  return <OperationPage title="编辑项目" backLabel="返回项目列表" backHref={backHref} follow={follow}>
    {!valid||state?.error?<Alert type="error" content={state?.error||'请选择当前账号下的项目。'}/>
      :<p role="status">正在加载项目…</p>}
  </OperationPage>;
}

export function ProjectEditor({mode,account,selected,revision,save,backHref,follow,onSaved}){
  const isEdit=mode==='edit';
  const project=isEdit&&selected?.kind==='project'?selected:null;
  const available=Boolean(account&&(!isEdit||project&&!project.is_default&&project.parent===account.id));
  const [saving,setSaving]=useState(false);
  const [error,setError]=useState('');
  async function submit(v){
    if(!available||saving)return;
    const code=isEdit?project.slug:v.id?.trim();
    const fields={name:(v.name??'').trim()||code,description:v.description??''};
    setSaving(true);setError('');
    try{
      await save(isEdit?{kind:'edit_workspace',id:project.id,...fields}
        :{kind:'project',account:account.id,code,...fields},revision);
      onSaved(isEdit?'已更新项目':'已创建项目');
    }catch(e){setError(errorText(e));}
    finally{setSaving(false);}
  }
  return <OperationPage title={isEdit?'编辑项目':'新建项目'} backLabel="返回项目列表" backHref={backHref} follow={follow}>
    {!available?<Alert type="warning" role="alert" content={!account?'请先在右上角选择账号。':'请选择可编辑的项目，内置默认项目不可修改。'}/>:
      <Form className="scope-form iam-project-editor" layout="vertical" initialValues={{id:project?.slug,name:project?.name,
        description:project?.description}} onSubmit={submit}>
        {error&&<Alert type="error" role="alert" content={error}/>}
        <div className="scope-fields">
          <Form.Item label="所属账号"><Input value={account.name} readOnly aria-label="所属账号"/></Form.Item>
          <Form.Item label="项目 ID"><Input value={project?.public_id??'保存后自动生成 16 位数字'} readOnly aria-label="项目 ID"/></Form.Item>
          <Form.Item label="项目英文名" field="id" rules={isEdit?[]:[...required('请填写项目英文名'),{validator:(value,callback)=>{
            const code=value?.trim()??'';
            callback(!code?'请填写项目英文名':code==='default'?'default 是账号内置项目，不能手动创建':undefined);
          }}]}>
            <Input name="id" disabled={isEdit} placeholder="例如 obsi，同一账号内唯一"/>
          </Form.Item>
          <Form.Item label="显示名称（可选）" field="name"><Input name="name" maxLength={128}/></Form.Item>
          <Form.Item label="说明" field="description" className="scope-wide"><Input.TextArea name="description" maxLength={500}/></Form.Item>
        </div>
        <div className="scope-actions"><Button type="primary" htmlType="submit" loading={saving}>保存</Button>
          <Button href={backHref} onClick={follow}>取消</Button></div>
      </Form>}
  </OperationPage>;
}
