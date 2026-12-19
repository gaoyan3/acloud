import '@arco-design/web-react/es/_util/react-19-adapter';
import '@arco-design/web-react/es/Alert/style/css.js';
import '@arco-design/web-react/es/Button/style/css.js';
import '@arco-design/web-react/es/Card/style/css.js';
import '@arco-design/web-react/es/Input/style/css.js';
import { Alert, Button, Card, ConfigProvider, Input } from '@arco-design/web-react';
import zhCN from '@arco-design/web-react/es/locale/zh-CN';
import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { ConsoleHeader, consoleResumeHref, deployedConsoleLinks } from '@acloud/console-shell';
import '@acloud/console-shell/style.css';
import {readWorkspaceQuery,syncWorkspaceLocation,writeWorkspaceQuery} from '@acloud/console-shell/workspace-url';
import { api, errorText, isHomeSession, isLauncherSession } from './api.mjs';
import './home.css';

function icon(name,size=24) {
  const paths={
    shield:'M12 22s8-3 8-11V5l-8-3-8 3v6c0 8 8 11 8 11Zm-3-10 2 2 4-4',
    cubes:'m3 7 9-4 9 4-9 4-9-4Zm0 0v10l9 4 9-4V7m-9 4v10',
    arrow:'M5 12h14m-5-5 5 5-5 5',
    grid:'M3 3h7v7H3zm11 0h7v7h-7zM3 14h7v7H3zm11 0h7v7h-7z',
  };
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[name]}/></svg>;
}
function Brand(){return <div className="ah-brand"><span>{icon('shield',22)}</span><div><strong>ACloud</strong><small>云资源控制台</small></div></div>}
function Login({onLogin,error,available,refresh}){
  const [busy,setBusy]=useState(false),[local,setLocal]=useState('');
  async function submit(e){
    e.preventDefault();setBusy(true);setLocal('');
    const fields=new FormData(e.currentTarget);
    try{
      const s=await api('/login',{method:'POST',body:JSON.stringify({username:fields.get('username'),password:fields.get('password')})});
      if(!isHomeSession(s))throw Error('身份服务没有返回新版 IAM 会话');
      const resume=consoleResumeHref();
      if(resume){location.replace(resume);return;}
      onLogin(s);
    }catch(e){setLocal(errorText(e));}
    finally{setBusy(false);}
  }
  return <div className="ah-login">
    <section className="ah-intro"><Brand/><div><p className="ah-kicker">ACLOUD CONSOLE</p><h1>一处登录，<br/>管理你的云资源。</h1><p>从统一入口进入你有权使用的产品。</p></div></section>
    <section className="ah-signin"><Card className="ah-login-card" bordered={false}><span className="ah-kicker">个人身份</span><h2>登录 ACloud</h2>
      <p>使用个人用户名和密码登录。</p>
      {(error||local)&&<div role="alert"><Alert type="error" content={local||error}/></div>}
      {available?<form onSubmit={submit}>
        <label>用户名<Input data-testid="login-username" name="username" autoComplete="username" required/></label>
        <label>密码<Input.Password visibilityToggle={false} data-testid="login-password" aria-label="密码" name="password" autoComplete="current-password" required/></label>
        <Button data-testid="login-submit" type="primary" htmlType="submit" loading={busy}>{busy?'正在登录…':'登录'}</Button>
      </form>:<Button onClick={refresh}>重试</Button>}
    </Card></section>
  </div>;
}
function readLauncher(request,signal,sessionProbe=false){
  return api('/scoped/workspace-context',{method:'POST',signal,sessionProbe,
    body:JSON.stringify({product:sessionProbe?'home':'iam',scope:request.scope,role:request.role})});
}
function launcherWorkspace(entry,request){
  if(!isLauncherSession(entry))
    throw Error('身份服务没有返回新版工作区会话');
  if(entry.scope_unavailable||entry.role_unavailable)
    return {error:'链接里的账号、项目或角色不可用。'};
  const scope=entry.selected?.id;
  return {context:scope&&scope!=='system'?{scope,role:request.role}:null,account:entry.account};
}
function Home({session,initialWorkspace,logout}){
  const deployed=deployedConsoleLinks();
  const kube=deployed?.kubernetes||new URL('/kubernetes/',location.origin).href;
  const kubeLink=new URL(kube,location.origin);
  if(!['http:','https:'].includes(kubeLink.protocol)||kubeLink.username||kubeLink.password)throw Error('无效产品入口');
  const accountLink=deployed?.account??'/account/';
  const dnsLink=deployed?.dns??'/dns/';
  const iamLink=deployed?.iam??'/iam/';
  const products={iam:iamLink,kubernetes:kubeLink.href,account:accountLink,dns:dnsLink};
  const name=session.user.display_name||session.user.id;
  const [workspace,setWorkspace]=useState(()=>initialWorkspace??{pending:true});
  useEffect(()=>{
    if(initialWorkspace)return;
    const request=readWorkspaceQuery(new URLSearchParams(location.search));
    if(request.error){setWorkspace({error:request.error});return;}
    const ctl=new AbortController();
    readLauncher(request,ctl.signal).then(entry=>{
      if(!ctl.signal.aborted)setWorkspace(launcherWorkspace(entry,request));
    }).catch(e=>{if(!ctl.signal.aborted)setWorkspace({error:errorText(e)});});
    return()=>ctl.abort();
  },[session.user.id,initialWorkspace]);
  useEffect(()=>{if(workspace.context)syncWorkspaceLocation(workspace.context);},[workspace.context]);
  function productHref(link){
    const url=new URL(link,location.origin);
    if(workspace.context)writeWorkspaceQuery(url.searchParams,workspace.context);
    return url.href;
  }
  return <div className="ah-home">
    <ConsoleHeader product="home" products={workspace.pending?{}:products} productContext={workspace.context} account={workspace.account} productIcon={icon('shield',22)}
      user={session.user} logout={logout}/>
    <main className="ah-main">
      <section className="ah-hero"><div><p className="ah-kicker">ACLOUD CONSOLE</p><h1>欢迎，{name}</h1><p>选择要进入的产品。账号、项目和角色可以在产品内切换。</p></div><span className="ah-hero-icon" aria-hidden="true">{icon('grid',72)}</span></section>
      <div className="ah-section-title"><h2>产品</h2><span>{Object.keys(products).length} 个产品</span></div>
      {workspace.error&&<Alert type="warning" content={workspace.error}/>}
      {workspace.pending?<div role="status">正在选择默认工作区…</div>:<div className="ah-products">
        <a className="ah-product" href={productHref(iamLink)} data-testid="home-iam"><span className="ah-product-icon">{icon('shield')}</span><div><h3>IAM</h3><p>管理用户、角色、策略和授权关系。</p></div>{icon('arrow',19)}</a>
        <a className="ah-product" href={productHref(kubeLink.href)} data-testid="home-kubernetes"><span className="ah-product-icon kube">{icon('cubes')}</span><div><h3>Kubernetes</h3><p>查看有权限访问的集群及详情。</p></div>{icon('arrow',19)}</a>
        <a className="ah-product" href={productHref(dnsLink)} data-testid="home-dns"><span className="ah-product-icon">{icon('grid')}</span><div><h3>DNS 解析</h3><p>管理域名和解析记录，暂不对外发布。</p></div>{icon('arrow',19)}</a>
        <a className="ah-product" href={accountLink} data-testid="home-account"><span className="ah-product-icon">{icon('grid')}</span><div><h3>账号管理</h3><p>创建和维护账号。</p></div>{icon('arrow',19)}</a>
      </div>}
    </main>
  </div>;
}
function App(){
  const [session,setSession]=useState(null);
  const [initialWorkspace,setInitialWorkspace]=useState(null);
  const [available,setAvailable]=useState(false);
  const [loading,setLoading]=useState(true);
  const [error,setError]=useState('');
  const [attempt,refresh]=useState(0);
  useEffect(()=>{
    const ctl=new AbortController();
    const expired=()=>{setSession(null);setError('登录已失效，请重新登录。');};
    window.addEventListener('portal-session-expired',expired);
    setLoading(true);setError('');setAvailable(false);
    const request=readWorkspaceQuery(new URLSearchParams(location.search));
    async function load(){
      let workspaceError=request.error;
      if(!workspaceError){
        try{
          const entry=await readLauncher(request,ctl.signal,true);
          if(entry?.authenticated===false&&entry.mode==='scoped-db'&&entry.password_login===true)
            return {session:entry,workspace:null};
          return {session:entry,workspace:launcherWorkspace(entry,request)};
        }catch(e){
          if(ctl.signal.aborted)throw e;
          // Fall back to the identity-only response when context fails;
          // never pass a scope or role that did not complete authorization.
          workspaceError=errorText(e);
        }
      }
      const session=await api('/session',{signal:ctl.signal});
      return {session,workspace:{error:workspaceError}};
    }
    load().then(({session:s,workspace})=>{
      if(ctl.signal.aborted)return;
      setInitialWorkspace(workspace);
      if(isHomeSession(s)||isLauncherSession(s)){
        setSession(s);setAvailable(true);
      }else if(s?.authenticated===false&&s.password_login===true){
        setSession(null);setAvailable(true);
      }else{
        setSession(null);setError('当前入口还连接着旧的 IAM 服务。请同时更新 Web 和 IAM Server，再重新登录。');
      }
    }).catch(e=>{if(!ctl.signal.aborted){setSession(null);setError(errorText(e));}}).finally(()=>{if(!ctl.signal.aborted)setLoading(false);});
    return()=>{ctl.abort();window.removeEventListener('portal-session-expired',expired);};
  },[attempt]);
  async function logout(){
    try{await api('/logout',{method:'POST'});location.assign('/');}
    catch(e){setError(errorText(e));}
  }
  if(loading)return <div className="ah-loading" role="status">正在加载 ACloud…</div>;
  if(!session)return <Login available={available} error={error} onLogin={s=>{setInitialWorkspace(null);setSession(s);}} refresh={()=>refresh(v=>v+1)}/>;
  return <>
    {error&&<div className="ah-error ah-global-error" role="alert">{error}</div>}
    <Home session={session} initialWorkspace={initialWorkspace} logout={logout}/>
  </>;
}
createRoot(document.getElementById('root')).render(<ConfigProvider locale={zhCN}><App/></ConfigProvider>);
