import React,{useEffect,useState} from 'react';
import {Button} from '@arco-design/web-react';
import {EscapeSelect as Select} from '@acloud/console-shell';
import {api,errorText} from './api.mjs';

export function useServerPage(path,{userId,account,tab,roleId,initialLimit=15,enabled=true}={}){
  const [query,setQuery]=useState(''),[limit,setLimit]=useState(initialLimit),[trail,setTrail]=useState([]);
  const [retry,setRetry]=useState(0),[versionChanged,setVersionChanged]=useState(false),[result,setResult]=useState(null);
  const search=query.trim(),cursor=trail.at(-1);
  const key=JSON.stringify([path,userId,account,tab,roleId,search,limit,trail,retry]);
  const current=result?.key===key?result:null;
  useEffect(()=>{
    if(!enabled)return;
    const ctl=new AbortController();
    const timer=setTimeout(async()=>{
      try{
        const page={query:search,limit,...cursor};
        const data=await api(path,{method:'POST',headers:{
          'Content-Type':'application/json','X-ACloud-Intent':'account-admin',
        },body:JSON.stringify(userId?{user:userId,...(tab?{tab}:{}),page}:account?{account,tab,...page}:roleId?{role:roleId,...page}:page),signal:ctl.signal});
        if(!ctl.signal.aborted)setResult({key,data});
      }catch(e){
        if(ctl.signal.aborted)return;
        if(e.status===409&&cursor){setVersionChanged(true);setTrail([]);}
        else setResult({key,error:errorText(e)});
      }
    },search&&!cursor?180:0);
    return()=>{clearTimeout(timer);ctl.abort();};
  },[key,search,limit,cursor,path,userId,account,tab,roleId,enabled]);
  const data=current?.data;
  const nextPage=data?.next_cursor?{cursor:data.next_cursor}:data?.next_after?{after:data.next_after,revision:data.revision}:null;
  return {
    data,hasNext:Boolean(nextPage),query,limit,page:trail.length+1,error:current?.error,loading:enabled&&!current,versionChanged,
    changeQuery(next){if(next===query)return;setVersionChanged(false);setTrail([]);setQuery(next);},
    changeLimit(next){setVersionChanged(false);setTrail([]);setLimit(next);},
    refresh(){setVersionChanged(false);setTrail([]);setRetry(n=>n+1);},
    previous(){setVersionChanged(false);setTrail(prev=>prev.slice(0,-1));},
    next(){if(!nextPage)return;setVersionChanged(false);setTrail(prev=>[...prev,nextPage]);},
  };
}
export function ServerPager({state,label,count,noun='条',sizePicker=true,testId}){
  const {data,limit,page,previous,next,changeLimit}=state;
  return <div className="account-user-pager" role="group" aria-label={label} data-testid={testId}>
    <span aria-live="polite">{state.versionChanged?'数据已更新，已返回第一页。 ':''}第 {page} 页{data?' · 本页 '+count+' '+noun:''}</span>
    {sizePicker&&<Select aria-label="每页条数" value={limit} options={[15,30,50].map(value=>({value,label:value+' 条／页'}))} onChange={changeLimit}/>}
    <div className="account-user-page-actions">
      <Button disabled={!data||page===1} onClick={previous}>上一页</Button>
      <Button disabled={!state.hasNext} onClick={next}>下一页</Button>
    </div>
  </div>;
}
