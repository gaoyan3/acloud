import '@arco-design/web-react/es/_util/react-19-adapter';
import '@arco-design/web-react/es/Alert/style/css.js';
import '@arco-design/web-react/es/Button/style/css.js';
import '@arco-design/web-react/es/Card/style/css.js';
import '@arco-design/web-react/es/Form/style/css.js';
import '@arco-design/web-react/es/Input/style/css.js';
import '@arco-design/web-react/es/Select/style/css.js';
import '@arco-design/web-react/es/Table/style/css.js';
import '@acloud/console-shell/style.css';
import React,{useEffect,useState} from 'react';
import {createRoot} from 'react-dom/client';
import {ConfigProvider,Spin} from '@arco-design/web-react';
import zhCN from '@arco-design/web-react/es/locale/zh-CN';
import {ConsoleHeader,consoleHomeHref,deployedConsoleLinks} from '@acloud/console-shell';
import {PersonDetails,readPersonDetail} from './PersonDetails.jsx';
import {UserManagement} from './UserManagement.jsx';
import {AccountDetails,accountDetailsHref,readAccountDetail} from './AccountDetails.jsx';
import {WorkspaceManagement} from './WorkspaceManagement.jsx';
import {SystemRoleAssignments} from './Administrators.jsx';
import {api} from './api.mjs';
import './styles.css';
import '@acloud/console-shell/workspace-surface.css';
import './ConsoleVisual.css';

function App(){
  const [state,setState]=useState({pending:true});
  const [url,setUrl]=useState(()=>new URL(location.href));
  useEffect(()=>{
    const read=()=>setUrl(new URL(location.href));
    addEventListener('popstate',read);
    return()=>removeEventListener('popstate',read);
  },[]);
  function navigate(href){
    if(href!==location.pathname+location.search)history.pushState(null,'',href);
    setUrl(new URL(location.href));
  }
  const deployed=deployedConsoleLinks();
  const products={iam:'/iam/',kubernetes:'/kubernetes/',account:'/account/',dns:'/dns/',...deployed};
  async function refresh(signal){
    try{
      const data=await api('/account/summary',{signal});
      if(!signal?.aborted)setState({data});
    }catch(error){
      if(!signal?.aborted)setState({error});
      throw error;
    }
  }
  useEffect(()=>{
    const ctl=new AbortController();
    refresh(ctl.signal).catch(()=>{});
    return()=>ctl.abort();
  },[]);
  async function update(change,revision=state.data.revision){
    const response=await api('/account/changes',{method:'POST',headers:{
      'Content-Type':'application/json','X-ACloud-Intent':'account-admin'
    },body:JSON.stringify({expected_revision:revision,change})});
    setState(prev=>prev.data?{data:{...prev.data,revision:response.revision}}:prev);
    return response;
  }
  async function logout(){
    try{await api('/logout',{method:'POST'});}finally{location.assign(consoleHomeHref());}
  }
  const error=state.error;
  const embedded=url.pathname.startsWith('/account/');
  const accountPath=embedded?'/account/':'/';
  const userPath=accountPath+'users';
  const person=readPersonDetail(url,userPath);
  const usersPage=!!person||url.pathname.replace(/\/$/,'')===userPath;
  const detail=readAccountDetail(url,accountPath);
  const adminsPath=accountPath+'admins';
  const adminsPage=url.pathname.replace(/\/$/,'')===adminsPath;
  return <ConfigProvider locale={zhCN}><div className="scope-app account-console">
    <ConsoleHeader user={state.data?.user} product="account" products={products} logout={logout}/>
    <aside className="scope-sidebar">
      <nav className="scope-nav" aria-label="账号工作区">
        <span className="scope-nav-title">账号工作区</span>
        <div className="scope-nav-group">
          <span className="scope-side-caption">账号工作区</span>
          <a href={accountPath} className={!usersPage&&!adminsPage?'active':''} aria-current={!usersPage&&!adminsPage?'page':undefined}>
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 9h18M7 14h6"/></svg>
            账号管理
          </a>
          <a href={userPath} className={usersPage?'active':''} aria-current={usersPage?'page':undefined}>
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true"><circle cx="12" cy="8" r="3.2"/><path d="M5 20v-2a7 7 0 0114 0v2"/></svg>
            个人用户
          </a>
          <a href={adminsPath} className={adminsPage?'active':''} aria-current={adminsPage?'page':undefined}>
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true"><path d="m12 3 7 3v6c0 4-3 7-7 9-4-2-7-5-7-9V6l7-3Z"/><path d="m9 12 2 2 4-4"/></svg>
            系统角色授权
          </a>
        </div>
      </nav>
    </aside>
    <main className="scope-main">
      <div className="scope-content">
        {state.pending?<Spin tip="正在加载账号管理…"/>:error?
          <section className="scope-empty" role="alert">
            <h1>{error.status===403?'没有账号管理权限':error.status===401?'请先登录':'账号管理暂不可用'}</h1>
            <p>{error.message}</p>
            <a href={consoleHomeHref()}>{error.status===401?'前往 ACloud 登录':'返回 ACloud 首页'}</a>
          </section>:
          adminsPage?<SystemRoleAssignments update={update} userPath={userPath}/>:person?<PersonDetails key={person.id} person={person} userPath={userPath} navigate={navigate}/>:usersPage?<UserManagement create={update} userPath={userPath}/>:detail?<AccountDetails key={detail.slug} accountPath={accountPath}
            detail={detail} navigate={navigate}/>:<WorkspaceManagement createOrEdit={update} detailHref={slug=>accountDetailsHref(accountPath,slug)}/>}
      </div>
    </main>
  </div></ConfigProvider>;
}
createRoot(document.getElementById('root')).render(<App/>);
