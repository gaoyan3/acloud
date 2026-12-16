import '@arco-design/web-react/es/_util/react-19-adapter';
import '@arco-design/web-react/es/Alert/style/css.js';
import '@arco-design/web-react/es/Button/style/css.js';
import '@arco-design/web-react/es/Input/style/css.js';
import '@arco-design/web-react/es/InputNumber/style/css.js';
import '@arco-design/web-react/es/Modal/style/css.js';
import '@arco-design/web-react/es/Select/style/css.js';
import '@arco-design/web-react/es/Spin/style/css.js';
import '@arco-design/web-react/es/Table/style/css.js';
import '@arco-design/web-react/es/Tag/style/css.js';
import '@acloud/console-shell/style.css';
import React,{useEffect,useState} from 'react';
import {createRoot} from 'react-dom/client';
import {Alert,Button,ConfigProvider,Input,InputNumber,Spin,Table,Tag} from '@arco-design/web-react';
import {EscapeModal as Modal,EscapeSelect as Select} from '@acloud/console-shell';
import zhCN from '@arco-design/web-react/es/locale/zh-CN';
import {IconArrowLeft,IconDelete,IconEdit,IconPlus,IconRefresh} from '@arco-design/web-react/icon';
import {ConsoleHeader,consoleHomeHref,consoleLoginHref,deployedConsoleLinks} from '@acloud/console-shell';
import {readWorkspaceQuery,syncWorkspaceLocation,writeWorkspaceQuery} from '@acloud/console-shell/workspace-url';
import {api,errorText} from './api.mjs';
import {currentDnsScope,dnsDirectoryPath,dnsProjectLabel,dnsScopeLabel,hints,pagePath,pathFor,recordData,types,workspaceAccount} from './model.mjs';
import './styles.css';

const glyph=<svg viewBox="0 0 24 24" width="23" height="23" stroke="currentColor" fill="none" strokeWidth="1.7" aria-hidden="true"><circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3.5 12h17M5.5 7h13M5.5 17h13"/></svg>;
const readNav=()=>{
  const params=new URLSearchParams(location.search);
  return {...readWorkspaceQuery(params),zone:params.get('zone')??undefined};
};

function useData(path,tick,fresh=false){
  const key=path&&(fresh?JSON.stringify([path,tick]):path);
  const [state,setState]=useState({key:null,items:[],loading:true});
  useEffect(()=>{
    if(!path)return;
    const controller=new AbortController();
    setState(current=>({key,items:!fresh&&current.key===key?current.items:[],
      data:!fresh&&current.key===key?current.data:undefined,loading:true}));
    api(path,{signal:controller.signal}).then(
      data=>{if(!controller.signal.aborted)setState({key,items:data?.items??[],data,loading:false});},
      err=>{if(!controller.signal.aborted)setState({key,items:[],error:err,loading:false});},
    );
    return()=>controller.abort();
  },[path,tick,key,fresh]);
  return path&&state.key===key?state:{key,items:[],loading:!!path};
}

function Field({label,htmlFor,children,help,full=false}){
  return <div className={'dns-field'+(full?' full':'')}>
    {htmlFor?<label htmlFor={htmlFor}>{label}</label>:<span className="dns-label">{label}</span>}
    {children}{help&&<small>{help}</small>}
  </div>;
}

function ProjectPicker({current,scope,role,onChoose}){
  const [open,setOpen]=useState(false);
  const [input,setInput]=useState('');
  const [q,setQuery]=useState('');
  const [trail,setTrail]=useState([null]);
  const [tick,setTick]=useState(0);
  const waiting=input.trim()!==q;
  useEffect(()=>{
    if(!open||!waiting)return;
    const timer=setTimeout(()=>{setTrail([null]);setQuery(input.trim());},220);
    return()=>clearTimeout(timer);
  },[open,waiting,input]);
  const request=useData(open&&!waiting?dnsDirectoryPath('options',{scope,role,q,cursor:trail.at(-1),kind:'projects'}):null,tick,true);
  const busy=open&&(waiting||request.loading);
  const options=busy?[]:request.items.map(item=>({value:item.id,label:dnsProjectLabel(item)}));
  return <Select aria-label="切换项目" data-testid="project-switch" placeholder="搜索项目"
    showSearch filterOption={false} labelInValue popupVisible={open} inputValue={input} loading={busy}
    value={current?{value:current.id,label:dnsProjectLabel(current)}:undefined}
    onInputValueChange={value=>setInput(Array.from(value).slice(0,100).join(''))}
    onVisibleChange={visible=>{
      setOpen(visible);
      if(visible&&!open)setTick(previous=>previous+1);
      if(!visible){setInput('');setQuery('');setTrail([null]);}
    }}
    onChange={value=>{if(value?.value)onChoose(value.value);}}
    options={options} notFoundContent={request.error?errorText(request.error):busy?'正在加载项目…':'没有匹配的项目'}
    dropdownRender={menu=><div className="dns-scope-menu">
      {menu}
      <div className="dns-scope-pages" aria-label="项目分页" onMouseDown={event=>event.preventDefault()}>
        {request.error?<Button size="mini" onClick={()=>setTick(value=>value+1)}>重试</Button>:<>
          <Button size="mini" aria-label="项目上一页" disabled={busy||trail.length===1}
            onClick={()=>setTrail(values=>values.slice(0,-1))}>上一页</Button>
          <span aria-live="polite">第 {trail.length} 页</span>
          <Button size="mini" aria-label="项目下一页" disabled={busy||!request.data?.next_cursor}
            onClick={()=>setTrail(values=>[...values,request.data.next_cursor])}>下一页</Button>
        </>}
      </div>
    </div>}/>;
}

function Workspace({scope,zoneId,role,navigate,refreshProfile}){
  const [zoneTick,bumpZones]=useState(0);
  const [recordTick,bumpRecords]=useState(0);
  const [query,setQuery]=useState('');
  const [type,setType]=useState('');
  const [dialog,setDialog]=useState(null);
  const [notice,setNotice]=useState('');
  const [busy,setBusy]=useState(false);
  const [formError,setFormError]=useState(null);
  const [term,setTerm]=useState('');
  const [pageSize,setPageSize]=useState(12);
  const [trail,setTrail]=useState([null]);
  const endpoint=(zone=null,record=null)=>pathFor(scope.id,zone,record,role);
  const recordView=!!zoneId;
  const page=trail.length;
  const termPending=query.trim()!==term;
  const listPath=pagePath(recordView?endpoint(zoneId,''):endpoint(),{
    limit:pageSize,after:trail.at(-1),q:term,type:recordView?type:'',
  });
  const listing=useData(termPending?null:listPath,recordView?recordTick:zoneTick);
  useEffect(()=>{
    const timer=setTimeout(()=>{setTerm(query.trim());},250);
    return ()=>clearTimeout(timer);
  },[query]);
  const updateQuery=value=>{setQuery(value);setTrail([null]);};
  const updateType=value=>{setType(value);setTrail([null]);};
  const selectedZoneName=listing.data?.zone_name;
  const refresh=()=>{
    setNotice('');
    setTrail([null]);
    bumpZones(v=>v+1);
    bumpRecords(v=>v+1);
    refreshProfile();
  };
  function open(kind,row=null){
    setDialog({kind,row,draft:kind==='zone'
      ?{name:row?.name??'',description:row?.description??''}
      :kind==='record'
        ?{name:row?.name??'@',type:row?.type??'A',value:row?.value??'',ttl:row?.ttl??300,priority:row?.priority??10}
        :null});
    setFormError(null);setNotice('');
  }
  function edit(key,value){
    setDialog(current=>({...current,draft:{...current.draft,[key]:value}}));
  }
  async function save(){
    if(!dialog||busy)return;
    setFormError(null);setBusy(true);
    const {kind,row,draft}=dialog;
    try{
      if(kind==='zone'){
        const description=draft.description.trim();
        const name=draft.name.trim();
        if(!row&&!name)throw new Error('请填写域名。');
        await api(endpoint(row?.id??null),{method:row?'PATCH':'POST',
          body:row?{description,version:row.version}:{name,description}});
      }else if(kind==='delete-zone'){
        await api(endpoint(row.id),{method:'DELETE',body:{version:row.version}});
      }else if(kind==='record'){
        if(!zoneId)throw new Error('请先选择域名。');
        const fields=recordData(draft);
        await api(endpoint(zoneId,row?.id??''),{method:row?'PATCH':'POST',
          body:row?{...fields,version:row.version}:fields});
      }else if(kind==='delete-record'){
        if(!zoneId)throw new Error('请先选择域名。');
        await api(endpoint(zoneId,row.id),{method:'DELETE',body:{version:row.version}});
      }
      setTrail([null]);
      if(kind.endsWith('zone')||kind==='zone')bumpZones(v=>v+1);
      else bumpRecords(v=>v+1);
      setNotice(kind.startsWith('delete')?'已删除。':row?'已保存修改。':'已添加。');
      setDialog(null);
    }catch(err){setFormError(err);}
    finally{setBusy(false);}
  }
  const zoneColumns=[
    {title:'域名',dataIndex:'name',render:(name,zone)=>
      <button type="button" className="dns-name-button" onClick={()=>navigate(scope.id,zone.id)} aria-label={'查看记录 '+name}>
        <span className="dns-domain-icon">{glyph}</span><span>{name}</span>
      </button>},
    {title:'备注',dataIndex:'description',render:value=><span className="dns-cell-desc">{value||'—'}</span>},
    {title:'操作',width:96,className:'dns-action-column',render:(_,zone)=><div className="dns-actions">
      <Button size="small" type="text" aria-label={'编辑域名 '+zone.name} title="编辑" icon={<IconEdit/>} onClick={()=>open('zone',zone)}/>
      <Button size="small" type="text" status="danger" aria-label={'删除域名 '+zone.name} title="删除" icon={<IconDelete/>} onClick={()=>open('delete-zone',zone)}/>
    </div>},
  ];
  const recordColumns=[
    {title:'主机记录',width:125,dataIndex:'name',render:name=><code className="dns-record-name">{name}</code>},
    {title:'类型',width:75,dataIndex:'type',render:value=><Tag color="arcoblue">{value}</Tag>},
    {title:'记录值',dataIndex:'value',render:value=><code className="dns-record-value">{value}</code>},
    {title:'TTL（秒）',width:100,dataIndex:'ttl',render:value=><span className="dns-numeric">{value}</span>},
    {title:'优先级',width:80,dataIndex:'priority',render:value=>value??'—'},
    {title:'操作',width:96,className:'dns-action-column',render:(_,record)=><div className="dns-actions">
      <Button size="small" type="text" aria-label={'编辑记录 '+record.name} title="编辑" icon={<IconEdit/>} onClick={()=>open('record',record)}/>
      <Button size="small" type="text" status="danger" aria-label={'删除记录 '+record.name} title="删除" icon={<IconDelete/>} onClick={()=>open('delete-record',record)}/>
    </div>},
  ];
  const adding=recordView?'添加记录':'添加域名';
  const error=listing.error;
  const pending=termPending||listing.loading;
  return <>
    <div className="dns-scope-bar">
      <div><span>DNS 管理范围：{dnsScopeLabel(scope)}</span><p>不同账号和项目的域名独立管理。</p></div>
    </div>
    {recordView&&<div className="dns-breadcrumb">
      <Button type="text" icon={<IconArrowLeft/>} onClick={()=>navigate(scope.id)}>返回域名列表</Button>
      <span> / <strong>{selectedZoneName??zoneId}</strong></span>
    </div>}
    <section aria-label={recordView?'解析记录':'域名列表'} className="dns-table-panel">
      <div className="dns-table-header">
        <div>
          <h2>{recordView?'解析记录':'域名列表'}</h2>
          <p>{recordView?'管理此域名的主机记录、记录值及 TTL。':'按域名维护解析记录。选择域名可查看和编辑记录。'}</p>
        </div>
        <div className="dns-actions">
          <Button icon={<IconRefresh/>} onClick={refresh}>刷新</Button>
          <Button type="primary" icon={<IconPlus/>} data-testid={recordView?'dns-record-add':'dns-zone-add'}
            disabled={pending} onClick={()=>open(recordView?'record':'zone')}>{adding}</Button>
        </div>
      </div>
      {notice&&<div className="dns-inline" role="status"><Alert type="success" content={notice}/></div>}
      {error&&<div className="dns-inline" role="alert"><Alert type="error" content={errorText(error)}/></div>}
      <div className="dns-filters">
        <Input.Search aria-label={recordView?'搜索记录':'搜索域名'} placeholder={recordView?'搜索主机名或记录值':'搜索域名或备注'} allowClear maxLength={100}
          value={query} onChange={updateQuery}/>
        {recordView&&<Select aria-label="记录类型筛选" value={type}
          options={[{value:'',label:'全部类型'},...types.map(value=>({value,label:value}))]} onChange={updateType}/>}
      </div>
      {listing.items.length>0&&<p className="dns-scroll-note">横向滑动表格，查看完整记录和操作。</p>}
      <Table columns={recordView?recordColumns:zoneColumns} data={listing.items} loading={pending} rowKey={row=>String(row.id)}
          border={false} stripe scroll={{x:recordView?720:500}} pagination={false}
          noDataElement={<div className="dns-empty"><strong>{error?'无法显示数据':term||type?'没有符合条件的结果':recordView?'还没有解析记录':'还没有域名'}</strong>
            <p>{error?'请刷新后重试。':term||type?'试试清除筛选条件。':recordView?'添加第一条解析记录，保存到数据库。':'添加一个域名后，即可在其中管理解析记录。'}</p></div>}/>
      <div className="dns-pagination" aria-label="后端分页">
        <span aria-live="polite">第 {page} 页{!pending&&!error?'，本页 '+listing.items.length+' 条':''}</span>
        <Select aria-label="每页条数" value={pageSize} onChange={size=>{setPageSize(size);setTrail([null]);}}
          options={[12,30,50].map(value=>({value,label:value+' 条 / 页'}))}/>
        <Button disabled={pending||page===1} onClick={()=>setTrail(previous=>previous.slice(0,-1))}>上一页</Button>
        <Button disabled={pending||!listing.data?.next_after} onClick={()=>setTrail(previous=>[...previous,listing.data.next_after])}>下一页</Button>
      </div>
    </section>
    {dialog&&<Modal visible title={dialog.kind==='zone'?(dialog.row?'编辑域名':'添加域名')
      :dialog.kind==='record'?(dialog.row?'编辑记录':'添加记录'):dialog.kind==='delete-zone'?'删除域名':'删除记录'}
      className="dns-dialog" confirmLoading={busy} maskClosable={false} escToExit={!busy} closable={!busy}
      closeIcon={busy?null:undefined} onCancel={()=>!busy&&setDialog(null)} footer={
        <div className="dns-actions dns-dialog-footer">
          {formError?.status===409&&<Button onClick={()=>{setDialog(null);refresh();}}>取消并刷新</Button>}
          <Button disabled={busy} onClick={()=>setDialog(null)}>取消</Button>
          <Button type="primary" status={dialog.kind.startsWith('delete')?'danger':undefined} loading={busy}
            data-testid={dialog.kind==='zone'?'dns-zone-save':dialog.kind==='record'?'dns-record-save':'dns-delete-confirm'}
            onClick={save}>{dialog.kind.startsWith('delete')?'确认删除':'保存'}</Button>
        </div>
      }>
      {formError&&<div className="dns-dialog-error" role="alert"><Alert type="error" content={errorText(formError)}/></div>}
      {dialog.kind==='zone'&&<form className="dns-fields" onSubmit={event=>{event.preventDefault();save();}}>
        <Field label="域名" htmlFor="dns-zone-name" full help="例如 lab.internal。创建后不可修改域名。">
          <Input id="dns-zone-name" data-testid="dns-zone-name" disabled={!!dialog.row||busy} value={dialog.draft.name}
            placeholder="lab.internal" onChange={value=>edit('name',value)}/>
        </Field>
        <Field label="备注（选填）" htmlFor="dns-zone-description" full>
          <Input.TextArea id="dns-zone-description" data-testid="dns-zone-description" value={dialog.draft.description}
            disabled={busy} maxLength={500} placeholder="说明域名的用途" onChange={value=>edit('description',value)}/>
        </Field>
      </form>}
      {dialog.kind==='record'&&<form className="dns-fields" onSubmit={event=>{event.preventDefault();save();}}>
        <Field label="主机记录" htmlFor="dns-record-name" help={selectedZoneName?'填写相对名称，@ 代表 '+selectedZoneName+'。':'填写相对名称，@ 代表域名本身。'}>
          <Input id="dns-record-name" data-testid="dns-record-name" value={dialog.draft.name} disabled={busy}
            placeholder="例如 www 或 @" onChange={value=>edit('name',value)}/>
        </Field>
        <Field label="记录类型">
          <Select aria-label="记录类型" data-testid="dns-record-type" disabled={busy} value={dialog.draft.type}
            options={types.map(value=>({value,label:value}))} onChange={value=>edit('type',value)}/>
        </Field>
        <Field label="记录值" htmlFor="dns-record-value" full>
          <Input id="dns-record-value" data-testid="dns-record-value" value={dialog.draft.value} disabled={busy}
            placeholder={hints[dialog.draft.type]} onChange={value=>edit('value',value)}/>
        </Field>
        <Field label="TTL（秒）" htmlFor="dns-record-ttl">
          <InputNumber id="dns-record-ttl" data-testid="dns-record-ttl" min={1} max={2147483647} precision={0}
            value={dialog.draft.ttl} disabled={busy} onChange={value=>edit('ttl',value)}/>
        </Field>
        {dialog.draft.type==='MX'&&<Field label="MX 优先级" htmlFor="dns-record-priority">
          <InputNumber id="dns-record-priority" data-testid="dns-record-priority" min={0} max={65535} precision={0}
            disabled={busy} value={dialog.draft.priority} onChange={value=>edit('priority',value)}/>
        </Field>}
      </form>}
      {dialog.kind==='delete-zone'&&<p>确定删除 <strong>{dialog.row.name}</strong>？请先删除此域名下的所有解析记录。</p>}
      {dialog.kind==='delete-record'&&<p>确定删除 <strong>{dialog.row.name} · {dialog.row.type}</strong>？删除后可重新添加。</p>}
    </Modal>}
  </>;
}

function loadDnsAccounts({query,cursor,limit,signal}){
  return api(dnsDirectoryPath('options',{q:query,cursor,limit,kind:'accounts'}),{signal});
}

function loadWorkspaceRoles({account,scope,query,cursor,limit,selectedRole,signal}){
  return api('/api/scoped/workspace-roles-page',{method:'POST',signal,
    body:{product:'dns',account,scope,query,cursor,limit,selected_role:selectedRole}});
}

function App(){
  const [nav,setNav]=useState(readNav);
  const [profileTick,bumpProfile]=useState(0);
  const profileRequest=useData(nav.error?null:dnsDirectoryPath('profile',nav),profileTick);
  const profile=profileRequest.data;
  const current=currentDnsScope(profile,nav.scope,nav.zone);
  // Keep a way to reset the selected role even when it no longer allows DNS.
  const roleScope=current?.id??nav.scope;
  const accountId=workspaceAccount(roleScope);
  const account=accountId?{id:accountId,name:current?.kind==='account'?current.name:accountId.slice(2)}:null;
  const products={...(deployedConsoleLinks()??{home:'/',iam:'/iam/',kubernetes:'/kubernetes/',account:'/account/',dns:'/dns/'})};
  const domainList=writeWorkspaceQuery(new URLSearchParams(),{scope:current?.id,role:nav.role});
  useEffect(()=>{
    const listener=()=>setNav(readNav());
    window.addEventListener('popstate',listener);
    return()=>window.removeEventListener('popstate',listener);
  },[]);
  useEffect(()=>{
    const live=readNav();
    if(!nav.error&&!live.error&&live.scope===nav.scope&&live.role===nav.role&&live.zone===nav.zone&&
        !profileRequest.error&&profile?.authenticated&&current?.id&&profile.current?.id===current.id){
      // The current response already authorized this resolved scope.
      // Replacing the address must not restart the profile or zone read.
      syncWorkspaceLocation({scope:current.id,role:nav.role});
    }
  },[nav.error,nav.role,nav.scope,nav.zone,current?.id,profile,profileRequest.error]);
  function refreshProfile(){
    setNav(readNav());
    bumpProfile(value=>value+1);
  }
  function navigate(scope,zone,role=workspaceAccount(scope)===accountId?nav.role:null){
    const url=new URL(location.href);
    url.search='';
    url.hash='';
    writeWorkspaceQuery(url.searchParams,{scope,role});
    if(zone!==undefined)url.searchParams.set('zone',String(zone));
    history.pushState(null,'',url);
    setNav(readNav());
  }
  const picker=account&&<ProjectPicker key={JSON.stringify([account.id,roleScope,nav.role])}
    current={current} scope={roleScope} role={nav.role} onChoose={id=>{if(id!==roleScope)navigate(id);}}/>;
  return <ConfigProvider locale={zhCN}><div className="dns-app">
    <ConsoleHeader product="dns" productIcon={glyph} user={profile?.user} products={products} productContext={{scope:roleScope,role:nav.role}}
      account={account} loadAccounts={loadDnsAccounts} onAccount={id=>navigate(id,undefined,null)}
      projectControl={profile?.authenticated?picker:null} projectControlLabel="项目" selectedScope={roleScope} role={nav.role} loadRoles={loadWorkspaceRoles}
      pickedRole={nav.role?{name:nav.role}:undefined}
      onRole={account?role=>navigate(roleScope,nav.zone,role):undefined}
      logout={async()=>{try{await api('/api/logout',{method:'POST'});}finally{location.assign(consoleHomeHref());}}}/>
    <aside className="dns-sidebar"><nav aria-label="DNS 工作区"><span>域名服务</span>
      <a href={location.pathname+(domainList.size?'?'+domainList:'')}
        onClick={event=>{if(!event.ctrlKey&&!event.metaKey&&!event.shiftKey&&!event.altKey){event.preventDefault();navigate(current?.id);}}}
        aria-current="page">{glyph} 域名管理</a>
    </nav></aside>
    <main className="dns-main">
      <section className="dns-heading">
        <div className="dns-eyebrow">ACLOUD / DNS</div>
        <h1>DNS 域名管理</h1>
        <p>在账号或项目中新增、查询、修改和删除域名与解析记录。</p>
        <div className="dns-saved-mode"><span aria-hidden="true"/>仅数据库管理 · 不提供实际解析</div>
      </section>
      {nav.error?<Alert type="error" role="alert" content={nav.error}/>:profileRequest.loading&&!profile?<div className="dns-loading"><Spin tip="正在加载管理范围…"/></div>
        :profileRequest.error?<div className="dns-unavailable">
          <Alert type="error" title={profileRequest.error.status===401?'请先登录':profileRequest.error.status===403?'没有 DNS 管理权限':'DNS 管理暂不可用'}
            content={errorText(profileRequest.error)}/>
          {profileRequest.error.status===401?<a href={consoleLoginHref('dns')}>前往 ACloud 登录</a>
            :<Button onClick={refreshProfile}>重试</Button>}
        </div>
        :current?<Workspace key={JSON.stringify([current.id,nav.zone,nav.role])} scope={current} zoneId={nav.zone} role={nav.role}
          navigate={navigate} refreshProfile={refreshProfile}/>
        :<div className="dns-unavailable"><Alert type="warning" title="没有可选账号或项目" content="请通过头像切换账号，或在顶栏选择项目。"/>
        </div>}
    </main>
  </div></ConfigProvider>;
}

createRoot(document.getElementById('root')).render(<App/>);
