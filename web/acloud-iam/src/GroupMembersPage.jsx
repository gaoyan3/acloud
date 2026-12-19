import React,{useEffect,useId,useState} from 'react';
import {Alert,Button,Checkbox,Input,Menu,Table,Tabs} from '@arco-design/web-react';
import {EscapeDropdown as Dropdown,EscapePopover as Popover} from '@acloud/console-shell';
import {IconEdit,IconLeft,IconMore,IconRefresh,IconSearch,IconSettings} from '@arco-design/web-react/icon';
import {api,errorText} from './api.mjs';
import {RestrictedGrantPage} from './RestrictedGrantPage.jsx';
import {GrantPage} from './GrantPage.jsx';
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListText,IamTableTextAction} from './IamList.jsx';
import './GroupMembersPage.css';

function readTab(restrictedHere){
  const params=new URLSearchParams(location.search);
  if(restrictedHere&&params.get('detail_tab')==='restricted')return 'restricted';
  return params.get('detail_tab')==='roles'||params.get('action')==='manage_roles'?'roles':'members';
}
const optional={name:'显示名称',description:'备注',added_at:'添加时间'};
const toDate=value=>{
  if(!value)return '—';
  const date=new Date(value.replace(' ','T')+'Z');
  return Number.isNaN(date.valueOf())?'—':new Intl.DateTimeFormat('sv-SE',{dateStyle:'short',timeStyle:'medium'}).format(date);
};

export function GroupMembersPage({scope,group,activeRole,scopeName,backLabel,backHref,follow,roleHref,userHref,
  refresh,onEdit,onDelete,onAddMember,onRemoveMember,onRemoveMembers,onAddPermission,onRevokePermission,byScope,scopeKind}){
  const headingId=useId();
  const restrictedHere=scopeKind==='project';
  const [input,setInput]=useState(''),[tab,setTab]=useState(()=>readTab(restrictedHere));
  const [paging,setPaging]=useState({query:'',limit:IAM_LIST_PAGE_SIZE,trail:[null]});
  const [result,setResult]=useState(null),[retry,setRetry]=useState(0);
  const [profile,setProfile]=useState(null);
  const [visible,setVisible]=useState(Object.keys(optional));
  const [selected,setSelected]=useState([]);
  const {query,limit,trail}=paging;
  const after=trail.at(-1);
  const account=activeRole?.account,role=activeRole?.role;
  const contextKey=JSON.stringify([scope,group,account,role,refresh]);
  const key=JSON.stringify([contextKey,query,limit,after,retry]);
  const current=result?.key===key?result:null;
  const page=current?.data;
  const roleProfile=profile?.key===contextKey?profile.data:null;
  const memberProfile=result?.contextKey===contextKey?result.data:null;
  const groupData=tab==='roles'?roleProfile:tab==='restricted'?(roleProfile??memberProfile):memberProfile;
  const meta=groupData?.group;
  const rows=page?.items??[];
  const picked=rows.filter(row=>selected.includes(row.id));
  const resetPage=()=>{setSelected([]);setPaging(p=>({...p,trail:[null]}));};
  useEffect(()=>setSelected([]),[key,tab]);
  useEffect(()=>{
    const restore=()=>{
      const next=readTab(restrictedHere);
      if(next!==tab){if(next!=='restricted'){setResult(null);setProfile(null);}setTab(next);}
    };
    window.addEventListener('popstate',restore);
    return()=>window.removeEventListener('popstate',restore);
  },[tab,restrictedHere]);

  useEffect(()=>{
    const timer=setTimeout(()=>{
      const query=input.trim();
      setPaging(prev=>prev.query===query?prev:{...prev,query,trail:[null]});
    },250);
    return()=>clearTimeout(timer);
  },[input]);

  useEffect(()=>{
    if(tab!=='members')return;
    const controller=new AbortController();
    api('/scoped/group-members-page',{method:'POST',signal:controller.signal,body:JSON.stringify({
      scope,group,query,limit,after,...(role?{active_role:{account,role}}:{})
    })}).then(data=>{
      if(!controller.signal.aborted)setResult({key,contextKey,data});
    }).catch(error=>{
      if(!controller.signal.aborted)setResult({key,contextKey,error:errorText(error)});
    });
    return()=>controller.abort();
  },[tab,key,contextKey,scope,group,query,limit,after,account,role]);

  // Role grants need the exact group header, not its membership directory.
  useEffect(()=>{
    if(tab!=='roles')return;
    const controller=new AbortController();
    api('/scoped/group-item',{method:'POST',signal:controller.signal,body:JSON.stringify({
      scope,group,...(role?{active_role:{account,role}}:{})
    })}).then(data=>{
      if(!controller.signal.aborted)setProfile({key:contextKey,data});
    }).catch(()=>{
      if(!controller.signal.aborted)setProfile({key:contextKey,data:null});
    });
    return()=>controller.abort();
  },[tab,contextKey,scope,group,account,role]);

  const column=(dataIndex,render)=>({title:optional[dataIndex],dataIndex,render});
  const columns=[
    {title:'用户名',dataIndex:'username',render:(name,row)=>userHref?<IamTableTextAction href={userHref(row)}
      onClick={follow} title={name}>{name}</IamTableTextAction>:<IamListText value={name}/>},
    ...[
      column('name',v=><IamListText value={v}/>),
      column('description',v=><IamListText value={v}/>),
      column('added_at',v=><IamListText value={toDate(v)}/>),
    ].filter(c=>visible.includes(c.dataIndex)),
    ...(onRemoveMember?[{title:'操作',dataIndex:'actions',width:128,
      render:(_,row)=><IamTableTextAction aria-label={'移除组员 '+row.username}
        onClick={()=>onRemoveMember(row,page.revision,resetPage)}>移出用户</IamTableTextAction>}]:[]),
  ];
  function changeTab(next){
    if(next===tab)return;
    if(next!=='restricted'){setResult(null);setProfile(null);}
    setTab(next);
    const url=new URL(location.href);
    if(next==='roles'||next==='restricted')url.searchParams.set('detail_tab',next);else url.searchParams.delete('detail_tab');
    history.replaceState(history.state,'',url);
  }
  const edit=(label)=><Button size="mini" type="text" icon={<IconEdit/>}
    aria-label={'编辑'+label} onClick={()=>onEdit(meta)}/>;
  return <section className="iam-operation iam-group-detail" data-testid="iam-operation" aria-labelledby={headingId}>
    <header className="iam-group-detail-header">
      <a href={backHref} onClick={follow} className="iam-group-detail-back" aria-label={backLabel} title={backLabel}><IconLeft/></a>
      <h1 id={headingId}>用户组详情</h1>
      {meta&&onDelete&&<Dropdown trigger="click" droplist={<Menu onClickMenuItem={()=>onDelete(meta,groupData.revision)}>
        <Menu.Item key="delete" disabled={!groupData}>删除用户组</Menu.Item>
      </Menu>}><Button type="text" icon={<IconMore/>} aria-label="更多用户组操作"/></Dropdown>}
    </header>
    {tab==='members'&&current?.error&&<Alert type="error" content={current.error}/>}
    {meta&&<section className="iam-group-detail-basic" aria-label="基本信息">
      <h2>基本信息</h2>
      <dl>
        <div><dt>用户组名</dt><dd title={scopeName}>{meta.code??meta.name}</dd></div>
        <div><dt>显示名称</dt><dd><IamListText value={meta.name}/>{onEdit&&edit('显示名称')}</dd></div>
        <div><dt>创建时间</dt><dd>{toDate(meta.created_at)}</dd></div>
        <div><dt>备注</dt><dd><IamListText value={meta.description}/>{onEdit&&edit('备注')}</dd></div>
        {meta.arn&&<div className="iam-group-detail-resource"><dt>资源名</dt><dd><code>{meta.arn}</code></dd></div>}
      </dl>
    </section>}
    <Tabs className="iam-catalogue-detail-tabs" activeTab={tab} onChange={changeTab} lazyload>
      <Tabs.TabPane key="members" title="用户">
        <section className="iam-list-panel iam-group-list iam-group-detail-members" aria-label="用户组成员">
          <div className="iam-list-toolbar iam-group-toolbar">
            <Input className="iam-group-search" aria-label="搜索组员" placeholder="搜索用户名、显示名或备注"
              prefix={<IconSearch/>} value={input} onChange={setInput}
              onPressEnter={()=>setPaging(prev=>({...prev,query:input.trim(),trail:[null]}))} maxLength={64} allowClear/>
            <div className="iam-group-tools">
              <Button type="outline" icon={<IconRefresh/>} aria-label="刷新组员" onClick={()=>{resetPage();setRetry(n=>n+1);}}/>
              <Popover trigger="click" position="br" title="显示列" content={<div className="iam-group-column-settings">
                {Object.entries(optional).map(([key,label])=><Checkbox key={key} checked={visible.includes(key)}
                  onChange={checked=>setVisible(prev=>checked?[...prev,key]:prev.filter(v=>v!==key))}>{label}</Checkbox>)}
              </div>}><Button type="outline" icon={<IconSettings/>} aria-label="设置组员表格列"/></Popover>
              {onAddMember&&<Button type="primary" disabled={!meta||Boolean(current?.error)} onClick={()=>onAddMember(meta)}>添加用户</Button>}
            </div>
          </div>
          <Table className="iam-list-table" tableLayoutFixed rowKey="id" columns={columns} data={rows}
            loading={!current} pagination={false} border={false} size="small" scroll={{x:690}}
            rowSelection={onRemoveMembers?{type:'checkbox',selectedRowKeys:picked.map(row=>row.id),onChange:setSelected}:undefined}
            noDataElement={current?'暂无匹配组员':'正在加载…'}/>
          <div className="iam-group-detail-pager">
            {onRemoveMembers&&<div className="iam-group-detail-bulk">
              <span aria-live="polite">已选 {picked.length} 条</span>
              <Button type="outline" size="small" disabled={!picked.length||!page}
                onClick={()=>onRemoveMembers(picked,page.revision,resetPage)}>移出用户</Button>
            </div>}
            <IamListPager label="组员分页" number={trail.length} hasPage={Boolean(page)}
              hasNext={Boolean(page?.next_after)} count={rows.length} limit={limit}
              onLimit={limit=>setPaging(prev=>({...prev,limit,trail:[null]}))}
              onPrevious={()=>setPaging(prev=>({...prev,trail:prev.trail.slice(0,-1)}))}
              onNext={()=>setPaging(prev=>({...prev,trail:[...prev.trail,page.next_after]}))}/>
          </div>
        </section>
      </Tabs.TabPane>
      <Tabs.TabPane key="roles" title="角色">
        {tab==='roles'&&<GrantPage scope={scope} group={group} accountScope={byScope?.get(scope)?.kind==='account'} activeRole={activeRole}
          refresh={refresh} compact roleHref={roleHref} follow={follow} byScope={byScope}
          groupPermissions={{canAdd:Boolean(onAddPermission),onAdd:name=>onAddPermission(meta??{id:group,owner:scope,name})}}
          onRevoke={onRevokePermission}/>}
      </Tabs.TabPane>
      {restrictedHere&&<Tabs.TabPane key="restricted" title="受限授权">
        {tab==='restricted'&&<RestrictedGrantPage scope={scope} scopeName={scopeName}
          activeRole={activeRole} filter={{kind:'group',id:group}} refresh={refresh}/>}
      </Tabs.TabPane>}
    </Tabs>
  </section>;
}
