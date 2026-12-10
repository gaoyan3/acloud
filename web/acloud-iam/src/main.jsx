import React,{Suspense,lazy,useEffect,useState} from 'react';
import { createRoot } from 'react-dom/client';
import { consoleHomeHref,consoleLoginHref } from '@acloud/console-shell';
import { api,errorText } from './api.mjs';
import './base.css';
import { workspaceEntryHref,readWorkspace } from './workspace.mjs';
import {loadEntry,pinWorkspace} from './entry-context.mjs';

const ScopedConsole=lazy(()=>import('./scoped.jsx').then(m=>({default:m.ScopedConsole})));
const entryHref=workspaceEntryHref();
if(entryHref)history.replaceState(history.state,'',entryHref);
function Entry(){
  const [session,setSession]=useState(null);
  const [error,setError]=useState('');
  useEffect(()=>{
    const openHome=()=>location.replace(consoleLoginHref('iam'));
    const ctl=new AbortController();
    window.addEventListener('portal-session-expired',openHome);
    const requested=readWorkspace();
    loadEntry(requested,ctl.signal).then(s=>{
      if(ctl.signal.aborted)return;
      setSession(pinWorkspace(s,requested));
    }).catch(e=>{if(!ctl.signal.aborted)setError(errorText(e));});
    return()=>{ctl.abort();window.removeEventListener('portal-session-expired',openHome);};
  },[]);
  async function logout(){await api('/logout',{method:'POST'});location.assign(consoleHomeHref());}
  if(error)return <div className="startup" role="alert">{error}</div>;
  if(!session)return <div className="startup">正在连接 IAM…</div>;
  return <Suspense fallback={<div className="startup">正在加载 IAM…</div>}><ScopedConsole session={session} logout={logout}/></Suspense>;
}
createRoot(document.getElementById('root')).render(<Entry/>);
