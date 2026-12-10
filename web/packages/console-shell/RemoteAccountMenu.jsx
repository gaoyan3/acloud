import React,{useEffect,useRef,useState} from 'react';

export function RemoteAccountMenu({account,onBack,onChoose,load}){
  const [query,setQuery]=useState(''),[search,setSearch]=useState(''),[trail,setTrail]=useState([null]);
  const [res,setRes]=useState(null),[retry,setRetry]=useState(0);
  const input=useRef(null);
  useEffect(()=>{input.current?.focus();},[]);
  useEffect(()=>{
    if(query.trim()===search)return;
    const timer=setTimeout(()=>{setSearch(query.trim());setTrail([null]);},220);
    return()=>clearTimeout(timer);
  },[query,search]);
  const cursor=trail.at(-1),key=JSON.stringify([search,cursor,retry]);
  const state=res?.key===key?res:null;
  useEffect(()=>{
    const abort=new AbortController();
    load({query:search,cursor,limit:10,signal:abort.signal})
      .then(data=>{if(!abort.signal.aborted)setRes({key,data});})
      .catch(e=>{if(!abort.signal.aborted)setRes({key,error:e.message||'无法读取账号列表'});});
    return()=>abort.abort();
  },[key,load]);
  return <div data-testid="account-picker" aria-label="切换账号" onKeyDown={e=>{
    if(e.key==='Escape'&&!e.nativeEvent.isComposing){e.stopPropagation();onBack();}
  }}>
    <div className="ac-account-head">
      <button type="button" className="ac-account-back" aria-label="返回个人菜单" onClick={onBack}>‹</button>
      <strong>切换账号</strong>
    </div>
    <div className="ac-account-search"><input ref={input} type="search" aria-label="搜索账号" placeholder="搜索名称、英文名或账号 ID"
      value={query} onChange={e=>setQuery(e.target.value)}/></div>
    <div className="ac-caption" role="status" aria-live="polite">{state?.error||(!state?'正在加载账号…':
      state.data?.items.length?'本页 '+state.data.items.length+' 个账号':'没有匹配的账号')}</div>
    {state?.error&&<button type="button" onClick={()=>setRetry(n=>n+1)}>重试</button>}
    <ul className="ac-account-results">
      {state?.data?.items.map(a=><li key={a.id}><button type="button" data-testid={'account-choice-'+a.id}
        aria-current={a.id===account?.id?'true':undefined} onClick={()=>onChoose(a.id)}>
        <span><strong>{a.name}</strong>{a.slug&&a.slug!==a.name&&<span>{a.slug}</span>}</span>
        {a.id===account?.id&&<small>当前</small>}
      </button></li>)}
    </ul>
    <nav className="ac-account-pages" aria-label="账号分页">
      <button type="button" disabled={trail.length===1||!state?.data} onClick={()=>setTrail(t=>t.slice(0,-1))}>上一页</button>
      <span>第 {trail.length} 页</span>
      <button type="button" disabled={!state?.data?.next_cursor} onClick={()=>setTrail(t=>[...t,state.data.next_cursor])}>下一页</button>
    </nav>
  </div>;
}
