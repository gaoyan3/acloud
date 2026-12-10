import React,{useEffect,useMemo,useRef,useState} from 'react';
import {Select} from '@arco-design/web-react';
import {RemoteAccountMenu} from './RemoteAccountMenu.jsx';
import {RemoteWorkspaceSelect} from './RemoteWorkspaceSelect.jsx';
import {workspaceReturnTarget,writeWorkspaceQuery} from './workspace-url.mjs';

const consoleHosts={home:'acloud.example.test',iam:'iam.acloud.example.test',kubernetes:'kubernetes.acloud.example.test',account:'account.acloud.example.test',dns:'dns.acloud.example.test'};
export function deployedConsoleLinks(current=location.href) {
  const url=new URL(current);
  if (!Object.values(consoleHosts).includes(url.hostname)||!['http:','https:'].includes(url.protocol)) return null;
  return Object.fromEntries(Object.entries(consoleHosts).map(([key,hostname])=>{
    const target=new URL("/",url.origin);
    target.hostname=hostname;
    return [key,target.href];
  }));
}
export function consoleHomeHref(){return deployedConsoleLinks()?.home??'/';}

export function consoleLoginHref(product,current=location.href){
  const from=new URL(current);
  const links=deployedConsoleLinks(from.href);
  if(!links)return '/';
  const home=new URL(links.home);
  if(!Object.hasOwn(links,product)||new URL(links[product]).origin!==from.origin)return home.href;
  const target=workspaceReturnTarget(product,links[product],from.pathname+from.search);
  if(target){
    const entry=new URL(target);
    home.searchParams.set('entry_product',product);
    home.searchParams.set('entry_page',entry.pathname+entry.search);
  }
  return home.href;
}
export function consoleResumeHref(current=location.href){
  const home=new URL(current);
  const links=deployedConsoleLinks(home.href);
  const product=home.searchParams.getAll('entry_product');
  const page=home.searchParams.getAll('entry_page');
  if(!links||home.origin!==new URL(links.home).origin||product.length!==1||page.length!==1||
      !Object.hasOwn(links,product[0]))return null;
  return workspaceReturnTarget(product[0],links[product[0]],page[0]);
}

const productName={iam:'身份与访问管理',kubernetes:'Kubernetes',account:'账号管理',dns:'DNS 解析'};
const productHint={iam:'用户、角色与策略',kubernetes:'集群和工作负载',account:'账号和个人身份',dns:'域名与解析记录'};
const glyphs={
  menu:'M4 6h16M4 12h16M4 18h16', down:'m6 9 6 6 6-6',
  iam:'M12 22s8-3 8-11V5l-8-3-8 3v6c0 8 8 11 8 11Zm-3-10 2 2 4-4',
  kubernetes:'m3 7 9-4 9 4-9 4-9-4Zm0 0v10l9 4 9-4V7m-9 4v10',
  account:'M4 21v-3c0-2 2-4 5-4h6c3 0 5 2 5 4v3M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0Z',
  dns:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0ZM2 12h20M12 2c3 3 4 7 4 10s-1 7-4 10c-3-3-4-7-4-10s1-7 4-10Z',
  home:'m3 11 9-8 9 8M5 10v10h14V10M10 20v-6h4v6',
  project:'M3 19V6h6l2 2h10v11Z',
  role:'M14 6a5 5 0 1 0-5 7l-5 5v3h3l2-2v-2h2l3-3a5 5 0 0 0 0-8Zm2 3h.01',
};
function Mark({name,size=18}){
  return <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
    strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round"><path d={glyphs[name]??glyphs.home}/></svg>;
}
function linkFor(origin,context,key){
  try {
    const url=new URL(origin,location.origin);
    if(!origin||url.username||url.password||url.search||url.hash)return null;
    if(!['/','/iam/','/kubernetes/','/account/','/dns/'].includes(url.pathname))return null;
    const local=url.hostname==='127.0.0.1'||url.hostname==='127.0.0.2'||url.hostname==='localhost'||url.hostname.endsWith('.localhost');
    const consoleLink=deployedConsoleLinks()?.[key];
    const configured=consoleLink&&new URL(consoleLink).origin===url.origin;
    if(url.protocol!=='https:'&&!(url.protocol==='http:'&&(local||url.origin===location.origin||configured)))return null;
    if(configured)url.pathname='/';
    else if(key==='iam')url.pathname='/iam/';
    else if(key==='account')url.pathname='/account/';
    if(key!=='account'&&context)writeWorkspaceQuery(url.searchParams,context,{omitSystem:true});
    return url.href;
  } catch {return null;}
}
function useDisclosure(){
  const menu=useRef(null),trigger=useRef(null);
  function close(focus=false){
    if(menu.current?.open){menu.current.open=false;if(focus)trigger.current?.focus();}
  }
  useEffect(()=>{
    const outside=e=>{if(menu.current?.open&&!menu.current.contains(e.target))close();};
    const escape=e=>{if(e.key==='Escape')close(true);};
    document.addEventListener('pointerdown',outside);
    document.addEventListener('keydown',escape);
    return()=>{
      document.removeEventListener('pointerdown',outside);
      document.removeEventListener('keydown',escape);
    };
  },[]);
  return {menu,trigger,close};
}
export function ConsoleProductSwitcher({product,products,context,children}){
  const {menu,trigger,close}=useDisclosure();
  const links=Object.keys(productName).flatMap(key=>{
    const url=linkFor(products?.[key],context,key);
    return url?[{key,url}]:[];
  });
  if(!links.some(x=>x.key!==product))return children??null;
  return <details ref={menu} className="ac-disclosure ac-products">
    <summary ref={trigger} data-testid="product-menu" aria-label="切换产品" title="切换产品">
      {children??<Mark name="menu" size={21}/>}
    </summary>
    <nav className="ac-popup ac-product-popup" aria-label="ACloud 产品" data-testid="product-options">
      <div className="ac-product-menu-title">产品与服务<span>选择要进入的控制台</span></div>
      <div className="ac-product-grid">{links.map(({key,url})=>
        <a key={key} href={url} data-testid={'product-'+key} aria-current={key===product?'page':undefined}
          onClick={key===product?e=>{e.preventDefault();close(true);}:undefined}>
          <span className={'ac-menu-mark ac-menu-mark-'+key}><Mark name={key}/></span>
          <span className="ac-menu-text"><strong>{productName[key]}</strong><span>{productHint[key]}</span></span>
          {key===product&&<small>当前</small>}
        </a>)}</div>
    </nav>
  </details>;
}
const accountPageSize=10;
const accountOrder=new Intl.Collator('zh-CN',{numeric:true,sensitivity:'base'});

function AccountPicker({account,accounts,onBack,onChoose}){
  const [query,setQuery]=useState('');
  const [page,setPage]=useState(0);
  const input=useRef(null);
  useEffect(()=>{input.current?.focus();},[]);
  const ordered=useMemo(()=>accounts.map(a=>({
    ...a, searchable:[a.name,a.slug,a.public_id,a.id].filter(Boolean).map(value=>value.normalize('NFKC').toLowerCase())
  })).sort((a,b)=>Number(b.id===account?.id)-Number(a.id===account?.id)
    ||accountOrder.compare(a.name,b.name)||accountOrder.compare(a.id,b.id)),[accounts,account?.id]);
  const terms=query.normalize('NFKC').trim().toLowerCase().split(/\s+/).filter(Boolean);
  const filtered=terms.length?ordered.filter(a=>a.searchable.some(value=>terms.every(term=>value.includes(term)))):ordered;
  const pages=Math.max(1,Math.ceil(filtered.length/accountPageSize));
  const current=Math.min(page,pages-1);
  const first=current*accountPageSize;
  return <div data-testid="account-picker" aria-label="切换账号" onKeyDown={e=>{
    if(e.key==='Escape'&&!e.nativeEvent.isComposing){e.stopPropagation();onBack();}
  }}>
    <div className="ac-account-head">
      <button type="button" className="ac-account-back" aria-label="返回个人菜单" onClick={onBack}>‹</button>
      <strong>切换账号</strong>
    </div>
    <div className="ac-account-search">
      <input ref={input} type="search" aria-label="搜索账号" placeholder="搜索名称、英文名或账号 ID"
        value={query} onChange={e=>{setQuery(e.target.value);setPage(0);}}/>
    </div>
    <div className="ac-caption" role="status" aria-live="polite">{filtered.length?filtered.length+' 个账号':'没有匹配的账号'}</div>
    <ul className="ac-account-results">
      {filtered.slice(first,first+accountPageSize).map(a=><li key={a.id}><button type="button" data-testid={'account-choice-'+a.id}
        aria-current={a.id===account?.id?'true':undefined} onClick={()=>onChoose(a.id)}>
        <span><strong>{a.name}</strong>{a.slug&&a.slug!==a.name&&<span>{a.slug}</span>}</span>
        {a.id===account?.id&&<small>当前</small>}
      </button></li>)}
    </ul>
    {pages>1&&<nav className="ac-account-pages" aria-label="账号分页">
      <button type="button" disabled={current===0} onClick={()=>setPage(current-1)}>上一页</button>
      <span>{current+1} / {pages}</span>
      <button type="button" disabled={current>=pages-1} onClick={()=>setPage(current+1)}>下一页</button>
    </nav>}
  </div>;
}

function Person({user,account,accounts,loadAccounts,onAccount,logout,workspacePending}){
  const {menu,trigger,close}=useDisclosure();
  const [picking,setPicking]=useState(false);
  const returnFocus=useRef(false);
  const switchButton=useRef(null);
  const legal=user?.display_name||user?.username||user?.id||'个人账号';
  useEffect(()=>{
    if(!picking&&returnFocus.current){
      returnFocus.current=false;
      switchButton.current?.focus();
    }
  },[picking]);
  const back=()=>{returnFocus.current=true;setPicking(false);};
  const choose=id=>{setPicking(false);close(true);if(!workspacePending&&id!==account?.id)onAccount?.(id);};
  return <details className="ac-disclosure ac-person" ref={menu} onToggle={e=>{if(!e.currentTarget.open)setPicking(false);}}>
    <summary ref={trigger} data-testid="person-menu" aria-label={'个人菜单：'+legal}>
      <span aria-hidden="true" className="ac-avatar">{Array.from(legal.trim())[0]||'人'}</span>
      <span className="ac-person-label"><span className="ac-name" title={legal}>{legal}</span>
        {account&&<span className="ac-person-account" title={account.name}>{account.name}</span>}</span>
      <span className="ac-person-caret"><Mark name="down" size={14}/></span>
    </summary>
    <div className="ac-popup ac-person-popup" data-testid="person-accounts">
      {picking?(loadAccounts?<RemoteAccountMenu account={account} load={loadAccounts} onBack={back} onChoose={choose}/>
        :<AccountPicker account={account} accounts={accounts} onBack={back} onChoose={choose}/>):<>
        <div className="ac-profile"><strong>{legal}</strong><span>个人用户名 · {user?.username??user?.id}</span></div>
        {onAccount&&<>
          <div className="ac-current" data-testid="current-account"><span>当前账号</span><strong>{account?.name??'未选择账号'}</strong></div>
          {(loadAccounts||accounts.length>0)?<button ref={switchButton} type="button" data-testid="open-account-picker" disabled={workspacePending} onClick={()=>setPicking(true)}>
            切换账号<span aria-hidden="true">›</span>
          </button>:<div className="ac-caption">暂无可进入的账号</div>}
        </>}
        <div className="ac-divider"><button type="button" onClick={()=>{close();logout?.();}}>退出登录</button></div>
      </>}
    </div>
  </details>;
}
export function ConsoleHeader({user,account,accounts=[],loadAccounts,projects=[],loadProjects,selectedScope,role,roles=[],loadRoles,pickedRole,
  onAccount,onProject,onRole,projectControl,projectControlLabel='范围',logout,product,products,productIcon,productContext,workspacePending=false,homeHref=consoleHomeHref()}){
  const [resolvedRole,setResolvedRole]=useState(null);
  const roleKey=JSON.stringify([account?.id,selectedScope,role]);
  const pickedProject=projects.find(p=>p.id===selectedScope);
  const project=pickedProject||loadProjects&&selectedScope&&selectedScope!==account?.id?selectedScope:'';
  const savedRole=pickedRole?.name??roles.find(r=>r.id===role)?.name;
  const roleName=resolvedRole?.key===roleKey?resolvedRole.name:savedRole;
  const name=productName[product]??'ACloud 控制台';
  let homeLink=homeHref;
  if(homeHref&&productContext?.scope&&productContext.scope!=='system'){
    const url=new URL(homeHref,location.origin);
    writeWorkspaceQuery(url.searchParams,productContext);
    homeLink=url.href;
  }
  return <header className="ac-console-header">
    <div className="ac-leading">
      <ConsoleProductSwitcher product={product} products={products} context={productContext}/>
      <span className="ac-launcher" aria-hidden="true">{productIcon??<Mark name={product}/>}</span>
      <div className="ac-where">
        {homeHref?<a className="ac-product-title" href={homeLink} aria-label="返回 ACloud 首页" title={name}>{name}</a>:
          <span className="ac-product-title" title={name}>{name}</span>}
      </div>
    </div>
    {(projectControl||account&&(onProject||onRole))&&<div className="ac-workspace-controls" inert={workspacePending}>
      {projectControl?<div className="ac-context-control ac-project-label">
        <span className="ac-context-label"><Mark name="project" size={15}/>{projectControlLabel}</span>{projectControl}
      </div>:account&&onProject&&<div className="ac-context-control ac-project-label">
        <span className="ac-context-label"><Mark name="project" size={15}/>项目</span>
        {loadProjects?<RemoteWorkspaceSelect key={JSON.stringify([account.id,selectedScope])}
          kind="project" account={account.id} scope={selectedScope} value={project} displayName={pickedProject?.name}
          load={loadProjects} onChange={v=>onProject(v??'')}/>:
        <Select aria-label="切换项目" data-testid="project-switch" triggerProps={{zIndex:30}} value={project}
          getPopupContainer={node=>node.closest('.ac-console-header')??document.body}
          onChange={v=>onProject(v??'')}
          options={[{value:'',label:'全部项目'},...projects.map(p=>({value:p.id,label:p.name}))]}/>}
      </div>}
      {account&&onRole&&<div className="ac-context-control ac-role-control" data-testid="active-role">
        <span className="ac-context-label"><Mark name="role" size={15}/>角色</span>
        {loadRoles&&selectedScope?<RemoteWorkspaceSelect key={roleKey}
          kind="role" account={account.id} scope={selectedScope} value={role} displayName={roleName}
          ui={{triggerDefaultLabel:'全部角色'}}
          load={loadRoles} onChecked={row=>setResolvedRole({key:roleKey,name:row?.name??'当前角色不可用'})}
          onChange={(v,row)=>{
            if(row)setResolvedRole({key:JSON.stringify([account.id,selectedScope,v]),name:row.name});
            onRole(v||null);
          }}/>:
        <Select aria-label="切换角色" data-testid="role-choice" triggerProps={{zIndex:30}} value={role??''}
          getPopupContainer={node=>node.closest('.ac-console-header')??document.body}
          onChange={v=>onRole(v||null)}
          renderFormat={(option,id)=>id?(option?.children??roleName??'当前所选角色'):'全部角色'}
          options={[{value:'',label:'全部角色（默认）'},...(role&&!roles.some(r=>r.id===role)?[
            {value:role,label:'当前所选角色'}]:[]),...roles.map(r=>({value:r.id,label:r.name}))]}/>}
      </div>}
    </div>}
    {user&&<Person user={user} account={account} accounts={accounts} loadAccounts={loadAccounts}
      onAccount={onAccount} logout={logout} workspacePending={workspacePending}/>}
  </header>;
}

export {RemoteWorkspaceSelect};
