import React,{useEffect,useRef,useState} from 'react';
import {Alert,Button,Empty,Input,Table,Tabs,Tag} from '@arco-design/web-react';
import '@arco-design/web-react/es/Tabs/style/css.js';
import '@arco-design/web-react/es/Tag/style/css.js';
import {ResourceName} from './ResourceName.jsx';
import {api} from './api.mjs';
import {ServerPager,useServerPage} from './ServerPage.jsx';
import './AccountDetails.css';

const tabs={users:'用户',projects:'项目',groups:'用户组',roles:'角色',policies:'策略'};
const own=(tab)=>Object.hasOwn(tabs,tab);
export function accountDetailsHref(base,slug,tab='users'){
  return base+'accounts/detail/'+(own(tab)?tab:'users')+'?'+new URLSearchParams({account:slug});
}
export function readAccountDetail(url,base){
  const prefix=base+'accounts/detail/';
  if(!url.pathname.startsWith(prefix))return null;
  const tab=url.pathname.replace(/\/$/,'').slice(prefix.length);
  if(!own(tab))return null;
  const slugs=url.searchParams.getAll('account');
  const slug=slugs.length===1&&/^[a-z0-9_-]{1,48}$/.test(slugs[0])?slugs[0]:null;
  return {tab,slug};
}

function clipped(value){
  return <span className="account-user-ellipsis" title={value||undefined}>{value||'—'}</span>;
}
function columns(tab){
  const name={title:tabs[tab]+'名称',dataIndex:'name',width:190,render:clipped};
  const resource={title:'资源名',dataIndex:'arn',width:236,render:arn=><ResourceName arn={arn}/>};
  if(tab==='users')return [name,{title:'登录名',dataIndex:'username',width:138,render:clipped},
    {title:'成员范围',dataIndex:'scope_kind',width:110,render:kind=>kind==='account'?'账号成员':'项目成员'},
    {title:'状态',dataIndex:'disabled',width:94,render:disabled=><Tag color={disabled?'red':'green'}>{disabled?'已禁用':'正常'}</Tag>},resource];
  if(tab==='projects')return [name,{title:'项目英文名',dataIndex:'slug',width:140,render:clipped},
    {title:'项目 ID',dataIndex:'public_id',width:154,render:id=><code>{id||'—'}</code>},
    {title:'说明',dataIndex:'description',render:clipped},resource];
  return [name,{title:'归属范围',dataIndex:'scope_kind',width:112,render:kind=>kind==='account'?'账号':'项目'},
    {title:'归属名称',dataIndex:'scope_name',width:164,render:clipped},
    {title:'说明',dataIndex:'description',render:clipped},resource];
}

function DetailTab({slug,tab,onAccount}){
  const page=useServerPage('/account/details-page',{account:'a/'+slug,tab,initialLimit:30});
  const account=page.data?.account;
  const revision=page.data?.revision;
  useEffect(()=>{if(account||page.error)onAccount({slug,account:account??null,revision});},
    [account,page.error,onAccount,slug,revision]);
  const label=tabs[tab],rows=page.data?.items??[];
  return <section className="account-user-directory" aria-label={label+'列表'}>
    <div className="account-user-toolbar">
      <Input aria-label={'搜索'+label} placeholder={'搜索'+label+'名称或标识'} allowClear
        value={page.query} onChange={page.changeQuery}/>
      <Button onClick={page.refresh}>刷新</Button>
    </div>
    {page.error?<div className="ac-account-detail-error"><Alert type="error" content={page.error}/></div>:
      <Table columns={columns(tab)} data={rows} rowKey="id" border={false} size="small" scroll={{x:820}}
        pagination={false} loading={page.loading} noDataElement={<Empty description={page.query?'没有符合条件的'+label:'暂无'+label}/>}/>}
    <ServerPager state={page} label={label+'分页'} count={rows.length}/>
  </section>;
}

export function AccountDetails({accountPath,detail,navigate}){
  const [tabInfo,setTabInfo]=useState(null);
  const {tab,slug}=detail;
  const currentTab=tabInfo?.slug===slug?tabInfo:null;
  const revision=currentTab?.revision;
  const [identity,setIdentity]=useState(null);
  const pending=useRef(null);
  const saved=identity?.slug===slug?identity:null;
  const currentIdentity=saved&&(!revision||saved.revision>=revision)?saved:null;
  const owner=currentIdentity?.account?.owner;

  // A tab's first response establishes a revision floor. Don't cancel an
  // exact account read already in flight: it may satisfy that floor.
  useEffect(()=>()=>{pending.current?.abort();pending.current=null;},[slug]);
  useEffect(()=>{
    if(!slug||pending.current||saved&&(currentIdentity||(saved.attempted??0)>=(revision??0)))return;
    const controller=new AbortController();
    pending.current=controller;
    const finish=(data)=>{
      if(controller.signal.aborted)return;
      pending.current=null;
      setIdentity({slug,account:data?.account??null,revision:data?.revision,attempted:revision});
    };
    api('/account/account-identity',{method:'POST',headers:{
      'Content-Type':'application/json','X-ACloud-Intent':'account-admin',
    },body:JSON.stringify({account:'a/'+slug}),signal:controller.signal})
      .then(finish).catch(()=>finish(null));
  },[slug,revision,saved,currentIdentity]);
  const rememberTab=React.useCallback(info=>setTabInfo(previous=>({
    ...info,revision:previous?.slug===info.slug
      ?Math.max(previous.revision??0,info.revision??0)||undefined:info.revision,
  })),[]);
  const header=currentIdentity?.account??currentTab?.account;
  return <div className="ac-account-detail">
    <a className="ac-account-detail-back" href={accountPath}>← 返回账号列表</a>
    <div className="scope-page"><div><h1>{header?.name??'账号详情'}</h1>
      {header&&<p>{header.slug} · {header.public_id}</p>}
      {header?.description&&<p>{header.description}</p>}
      {owner&&<p>负责人：{owner.name} · {owner.username}</p>}
    </div></div>
    {!slug?<Alert type="error" content="账号链接无效，请返回列表选择账号。"/>:
      <Tabs className="ac-account-detail-tabs" activeTab={tab} onChange={next=>navigate(accountDetailsHref(accountPath,slug,next))} lazyload destroyOnHide>
        {Object.entries(tabs).map(([key,name])=><Tabs.TabPane key={key} title={name}>
          {tab===key&&<DetailTab slug={slug} tab={key} onAccount={rememberTab}/>}
        </Tabs.TabPane>)}
      </Tabs>}
  </div>;
}
