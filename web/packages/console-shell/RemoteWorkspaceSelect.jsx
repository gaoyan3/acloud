import React,{useEffect,useState} from 'react';
import {Select as ArcoSelect} from '@arco-design/web-react';
import {EscapeSelect as Select} from './escape-layers.jsx';
import {IconSearch} from '@arco-design/web-react/icon';

const details={
  project:{label:'项目',aria:'切换项目',defaultLabel:'全部项目',testId:'project-switch',placeholder:'搜索项目名称或 ID'},
  role:{label:'角色',aria:'切换角色',defaultLabel:'全部角色（默认）',testId:'role-choice',placeholder:'搜索角色…'},
};
const pageSize=10;
const virtualList={threshold:0,height:220};
const idleRows=[];
const grantScopeName={system:'系统',account:'账号',project:'项目'};
function grantScopeText(item){
  const scopes=item.grant_scope_preview??[];
  const parts=scopes.map(scope=>scope.kind==='system'?'系统':(grantScopeName[scope.kind]??'范围')+'：'+scope.name);
  const more=item.grant_scope_count-parts.length;
  if(more>0)parts.push('另 '+more+' 个范围');
  return parts.join(' · ');
}
export function RemoteWorkspaceSelect({kind,account,scope,value,displayName,onChange,load,onChecked,ui}){
  const config={...details[kind],...ui};
  const [visible,setVisible]=useState(false),[entry,setEntry]=useState(0);
  const [query,setQuery]=useState(''),[search,setSearch]=useState(''),[cursor,setCursor]=useState(null);
  const [retry,setRetry]=useState(0),[result,setResult]=useState(null);
  const queryPending=query.trim()!==search;
  useEffect(()=>{
    if(!visible||!queryPending)return;
    const timer=setTimeout(()=>{setSearch(query.trim());setCursor(null);},180);
    return()=>clearTimeout(timer);
  },[visible,query,queryPending]);
  // Project directory queries do not depend on the selected project. Arco
  // can update the value before its popup closes; that must not fetch again.
  // Role queries still depend on the selected role for its validity check.
  const selectedRole=kind==='role'?(value||null):null;
  const key=JSON.stringify([account,scope,selectedRole,entry,search]);
  const requestKey=JSON.stringify([key,cursor,retry]);
  const state=!queryPending&&result?.key===key?result:null;
  const pending=visible&&(queryPending||state?.requestKey!==requestKey);
  useEffect(()=>{
    if(!visible||queryPending)return;
    const ctl=new AbortController();
    load({account,scope,query:search,cursor,limit:pageSize,selectedRole,signal:ctl.signal}).then(data=>{
      if(ctl.signal.aborted)return;
      setResult(previous=>{
        const rows=new Map(cursor&&previous?.key===key?previous.rows.map(row=>[row.id,row]):[]);
        for(const row of data.items??[])rows.set(row.id,row);
        return {key,requestKey,rows:[...rows.values()],selected:data.selected_role??null,
          success:true,next:data.next_cursor!==cursor?data.next_cursor:null};
      });
      if(kind==='role'&&value)onChecked?.(data.selected_role??null);
    }).catch(e=>{
      if(!ctl.signal.aborted)setResult(previous=>({
        ...(previous?.key===key?previous:null),key,requestKey,error:e?.message||'暂时无法加载'+config.label,
      }));
    });
    return()=>ctl.abort();
  },[visible,queryPending,requestKey,load]);
  const rows=state?.rows??idleRows;
  const checked=kind==='role'&&value&&state?.success;
  const selected=checked?(state.selected?.name??'当前角色不可用'):(displayName??'当前所选'+config.label);
  const container=node=>node.closest('.ac-console-header')??document.body;
  function open(next){
    setVisible(next);
    if(next){setEntry(n=>n+1);setQuery('');setSearch('');setCursor(null);}
  }
  function nearEnd(element){
    if(!pending&&!state?.error&&state?.next&&element.scrollHeight-element.clientHeight-element.scrollTop<=48){
      setCursor(state.next);
    }
  }
  const showGrantScopes=kind==='role'&&scope===account;
  const options=rows.map(item=>{
    const summary=showGrantScopes?grantScopeText(item):'';
    return <ArcoSelect.Option key={item.id} value={item.id} aria-description={summary||undefined}>
      {summary?<span className="ac-role-option"><span title={item.name}>{item.name}</span>
        <span className="ac-role-option-scope" title={summary} aria-hidden="true">{summary}</span></span>:item.name}
    </ArcoSelect.Option>;
  });
  const showProjectSearch=kind==='project'&&visible;
  const menuStatus=pending?'正在加载'+config.label+'…':state?.error||
    (!rows.length?'没有匹配的'+config.label:state?.next?'继续滚动加载':null);
  return <Select aria-label={config.aria} data-testid={config.testId} triggerProps={{zIndex:30}} value={value||''}
    getPopupContainer={container} onChange={id=>onChange(id,rows.find(row=>row.id===id))} onVisibleChange={open}
    dropdownMenuStyle={showGrantScopes?{minWidth:'min(340px, 80vw)'}:undefined}
    showSearch placeholder={config.placeholder} onSearch={setQuery} filterOption={false}
    prefix={showProjectSearch?<IconSearch aria-hidden="true"/>:undefined}
    virtualListProps={virtualList} onPopupScroll={nearEnd} loading={pending&&!rows.length}
    renderFormat={(option,id)=>showProjectSearch?config.placeholder:id===''?(config.triggerDefaultLabel??config.defaultLabel):
      (checked||showGrantScopes?selected:option?.children??selected)}
    dropdownRender={menu=><>{menu}
      {menuStatus&&<div onMouseDown={e=>e.preventDefault()}>
        <p className="ac-caption" role="status">{menuStatus}</p>
        {!pending&&state?.error&&<button type="button" onClick={()=>setRetry(x=>x+1)}>重试</button>}
      </div>}
    </>}>
    <ArcoSelect.Option value="">{config.defaultLabel}</ArcoSelect.Option>
    {options}
  </Select>;
}
