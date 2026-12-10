import React,{useEffect,useState} from 'react';
import {Alert,Button,Input,Menu,Table} from '@arco-design/web-react';
import {EscapeDropdown as Dropdown} from '@acloud/console-shell';
import {IconMore,IconSearch} from '@arco-design/web-react/icon';
import {api,errorText} from './api.mjs';
import {IAM_LIST_PAGE_SIZE,IamColumnSettings,IamListToolbar,IamListPager,IamListText,IamTableTextAction,iamResourceColumn} from './IamList.jsx';

const optionalLabels={description:'备注',user_count:'用户数',policy_count:'权限策略数',created_at:'创建时间',arn:'资源名'};
const defaultColumns=['description','user_count','policy_count','created_at'];

function utcDate(value){
  if(!value)return '—';
  const date=new Date(value.replace(' ','T')+'Z');
  if(Number.isNaN(date.valueOf()))return '—';
  return new Intl.DateTimeFormat('sv-SE',{dateStyle:'short',timeStyle:'medium'}).format(date);
}

export function GroupDirectory({scope,allProjects,activeRole,refresh,showOwner,nameLink,onRoleEdit,onAddMember,onGrant,onEdit,onDelete,createAction,projectOnly=false}){
  const [text,setText]=useState(''),[query,setQuery]=useState(''),[trail,setTrail]=useState([null]);
  const [state,setState]=useState(null),[reload,setReload]=useState(0);
  const [limit,setLimit]=useState(IAM_LIST_PAGE_SIZE);
  const [visible,setVisible]=useState(defaultColumns);
  const cursor=trail.at(-1);
  const key=JSON.stringify([scope,allProjects,activeRole,query,limit,cursor,refresh,projectOnly,reload]);
  const current=state?.key===key?state:null;
  useEffect(()=>{
    const timer=setTimeout(()=>applySearch(text),250);
    return()=>clearTimeout(timer);
  },[text]);
  useEffect(()=>{
    const ctrl=new AbortController();
    api('/scoped/groups-page',{method:'POST',signal:ctrl.signal,body:JSON.stringify({
      scope,all_projects:allProjects,active_role:activeRole,query,cursor,limit,...(projectOnly?{project_only:true}:{})
    })}).then(data=>{if(!ctrl.signal.aborted)setState({key,data});})
      .catch(e=>{if(!ctrl.signal.aborted)setState({key,error:errorText(e)});});
    return()=>ctrl.abort();
  },[key]);
  function applySearch(value){
    const q=value.trim();
    if(q===query)return;
    setQuery(q);setTrail([null]);
  }
  const actions=onAddMember||onGrant||onRoleEdit||onEdit||onDelete;
  const extras=[
    {title:'备注',dataIndex:'description',width:160,render:v=><IamListText value={v}/>},
    {title:'用户数',dataIndex:'user_count',width:90,render:v=>v??'—'},
    {title:<span title="用户组在自身归属范围内，通过角色关联的去重策略数">权限策略数</span>,dataIndex:'policy_count',width:116,render:v=>v??'—'},
    {title:'创建时间',dataIndex:'created_at',width:160,render:v=><IamListText value={utcDate(v)}/>},
    iamResourceColumn(),
  ].filter(c=>visible.includes(c.dataIndex));
  const columns=[
    {title:'用户组名',dataIndex:'code',width:168,render:(_,g)=>nameLink(g)},
    {title:'显示名称',dataIndex:'name',width:146,render:v=><IamListText value={v}/>},
    {title:'归属范围',dataIndex:'owner',width:240,render:(_,g)=>showOwner(g,true)},
    ...extras,
    ...(actions?[{title:'操作',dataIndex:'actions',width:onAddMember||onGrant?232:130,render:(_,g)=>
      <div className="iam-list-row-actions iam-group-row-actions">
        {onAddMember&&<IamTableTextAction aria-label={'添加用户 '+g.name} onClick={()=>onAddMember(g,current.data.revision)}>添加用户</IamTableTextAction>}
        {onGrant&&<IamTableTextAction aria-label={'添加权限 '+g.name} onClick={()=>onGrant(g)}>添加权限</IamTableTextAction>}
        {onDelete&&<IamTableTextAction aria-label={'删除用户组 '+g.name} onClick={()=>onDelete(g,current.data.revision)}>删除</IamTableTextAction>}
        {(onEdit||onRoleEdit)&&<Dropdown trigger="click" droplist={<Menu onClickMenuItem={item=>item==='edit'?onEdit(g):onRoleEdit(g)}>
          {onEdit&&<Menu.Item key="edit">编辑用户组</Menu.Item>}
          {onRoleEdit&&<Menu.Item key="roles">管理角色</Menu.Item>}
        </Menu>}><Button type="text" size="mini" icon={<IconMore/>} aria-label={'更多操作 '+g.name}/></Dropdown>}
      </div>}]:[]),
  ];
  return <section className="iam-list-panel iam-group-list" aria-label="用户组列表">
    <IamListToolbar className="iam-group-toolbar" refreshLabel="刷新用户组" refresh={()=>setReload(n=>n+1)}
      settings={<IamColumnSettings label="用户组" options={optionalLabels} visible={visible}
        onChange={(key,checked)=>setVisible(prev=>checked?[...prev,key]:prev.filter(v=>v!==key))}/>}
      actions={createAction}>
      <Input className="iam-group-search" allowClear prefix={<IconSearch/>} aria-label="搜索用户组"
        placeholder="搜索用户组名、显示名或备注" value={text} onChange={setText} onPressEnter={()=>applySearch(text)}/>
    </IamListToolbar>
    {current?.error&&<Alert className="iam-list-error" type="error" content={current.error}/>}
    <Table className="iam-list-table" tableLayoutFixed rowKey="id" size="small" pagination={false} border={false} loading={!current}
      data={current?.data?.items??[]} scroll={{x:columns.reduce((sum,c)=>sum+c.width,0)}} columns={columns}/>
    <IamListPager label="用户组分页" number={trail.length} hasPage={Boolean(current?.data)}
      hasNext={Boolean(current?.data?.next_cursor)} count={current?.data?.items.length}
      limit={limit} onLimit={v=>{setLimit(v);setTrail([null]);}}
      onPrevious={()=>setTrail(t=>t.slice(0,-1))} onNext={()=>setTrail(t=>[...t,current.data.next_cursor])}/>
  </section>;
}
