import React,{useEffect,useState} from 'react';
import {Button} from '@arco-design/web-react';
import {getJson} from './api.mjs';

const first=Object.freeze([null]);

// Only cursors are retained. Results from an old account, role, filter,
// or refresh never replace the current request or remain in the table.
export function useServerPages(criteria,urlFor){
  const [history,setHistory]=useState(()=>({criteria,trail:first}));
  const changed=history.criteria!==criteria;
  if(changed)setHistory({criteria,trail:first});
  const trail=changed?first:history.trail;
  const after=trail[trail.length-1];
  const url=urlFor(after);
  const key=JSON.stringify([criteria,url]);
  const [response,setResponse]=useState(null);
  useEffect(()=>{
    if(!url)return;
    const ctrl=new AbortController();
    getJson(url,{signal:ctrl.signal}).then(
      data=>{if(!ctrl.signal.aborted)setResponse({key,data});},
      error=>{if(!ctrl.signal.aborted)setResponse({key,error});}
    );
    return()=>ctrl.abort();
  },[key,url]);
  const result=response?.key===key?response:null;
  const go=trail=>setHistory({criteria,trail});
  return {
    data:result?.data,error:result?.error,pending:Boolean(url&&!result),number:trail.length,
    previous:trail.length>1?()=>go(trail.slice(0,-1)):null,
    next:result?.data?.next_cursor?()=>go([...trail,result.data.next_cursor]):null,
  };
}

export function PageFooter({page,count,label}){
  return <div className="kw-table-foot kw-page-foot" aria-label={label+'分页'}>
    <span>第 {page.number} 页，本页 {count} 条</span>
    <Button size="small" disabled={page.pending||!page.previous} onClick={page.previous??undefined}>上一页</Button>
    <Button size="small" disabled={page.pending||!page.next} onClick={page.next??undefined}>下一页</Button>
  </div>;
}
