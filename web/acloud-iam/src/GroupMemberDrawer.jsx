import React,{useEffect,useState} from 'react';
import {Alert,Button,Input,Table} from '@arco-design/web-react';
import {EscapeDrawer as Drawer} from '@acloud/console-shell';
import {IconClose,IconDelete,IconRefresh,IconSearch} from '@arco-design/web-react/icon';
import {api,errorText} from './api.mjs';
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListText} from './IamList.jsx';
import '@arco-design/web-react/es/Drawer/style/css.js';
import './GroupMemberDrawer.css';

const MAX_SELECTION=200;

export function GroupMemberDrawer({group,scope,scopeName,activeRole,submit,close}){
  const [text,setText]=useState(''),[query,setQuery]=useState(''),[trail,setTrail]=useState([null]);
  const [limit,setLimit]=useState(IAM_LIST_PAGE_SIZE),[reload,setReload]=useState(0),[result,setResult]=useState(null);
  const [selected,setSelected]=useState(new Map()),[revision,setRevision]=useState(null);
  const [busy,setBusy]=useState(false),[error,setError]=useState(''),[stale,setStale]=useState(false);
  const cursor=trail.at(-1);
  const key=JSON.stringify([scope,group.id,activeRole,query,limit,cursor,reload]);
  const page=result?.key===key?result:null;
  const rows=page?.data?.items??[];
  useEffect(()=>{
    const timer=setTimeout(()=>{
      if(text.trim()!==query){setQuery(text.trim());setTrail([null]);}
    },250);
    return()=>clearTimeout(timer);
  },[text,query]);
  useEffect(()=>{
    const ctrl=new AbortController();
    api('/scoped/workspace-members-page',{method:'POST',signal:ctrl.signal,body:JSON.stringify({
      scope,for_group:group.id,active_role:activeRole,query,limit,cursor,
    })}).then(data=>{if(!ctrl.signal.aborted)setResult({key,data});})
      .catch(e=>{if(!ctrl.signal.aborted)setResult({key,error:errorText(e)});});
    return()=>ctrl.abort();
  },[key]);

  const versionChanged=selected.size>0&&Boolean(page?.data)&&page.data.revision!==revision;
  function reset(){
    setSelected(new Map());setRevision(null);setError('');setStale(false);setTrail([null]);setReload(i=>i+1);
  }
  function remove(id){
    const next=new Map(selected);next.delete(id);setSelected(next);
    if(!next.size)setRevision(null);
  }
  function selectPage(keys){
    if(busy||stale||versionChanged||!page?.data)return;
    const picked=new Set(keys),next=new Map(selected);
    rows.forEach(row=>{if(!picked.has(row.id))next.delete(row.id);});
    rows.forEach(row=>{if(picked.has(row.id)&&next.size<MAX_SELECTION)next.set(row.id,row);});
    setSelected(next);
    setRevision(next.size?page.data.revision:null);
  }
  async function save(){
    if(busy||stale||versionChanged||!selected.size||revision==null)return;
    setBusy(true);setError('');
    try{await submit({kind:'group_members',group:group.id,users:[...selected.keys()]},revision);close();}
    catch(e){
      if(e.status===409){setStale(true);setError('数据已更新，请刷新用户列表后重新勾选。');}
      else setError(errorText(e));
    }finally{setBusy(false);}
  }
  const onCancel=()=>{if(!busy)close();};
  return <Drawer title="添加用户" role="dialog" aria-label="添加用户" aria-modal="true" visible placement="right" className="iam-group-member-drawer"
    width="min(920px, 100vw)" maskClosable={false} closable={!busy} escToExit={!busy} focusLock autoFocus
    onCancel={onCancel} footer={<><Button disabled={busy} onClick={onCancel}>取消</Button>
      <Button type="primary" loading={busy} disabled={stale||versionChanged||!selected.size} onClick={save}>确定</Button></>}>
    <div className="iam-group-picker-heading">
      <div><strong>选择用户</strong><p>{scopeName} / {group.name}</p></div>
      <Button type="outline" icon={<IconRefresh/>} aria-label="刷新候选用户" disabled={busy} onClick={reset}/>
    </div>
    {(error||page?.error||versionChanged)&&<Alert type="error" content={error||page?.error||'数据已更新，请刷新用户列表后重新勾选。'}/>}
    <div className="iam-group-picker-grid">
      <section aria-label="候选用户" className="iam-group-picker-candidates">
        <Input allowClear prefix={<IconSearch/>} aria-label="搜索候选用户" placeholder="搜索用户名、显示名称或备注"
          value={text} onChange={setText} onPressEnter={()=>{setQuery(text.trim());setTrail([null]);}} disabled={busy}/>
        <Table rowKey="id" size="small" border={false} tableLayoutFixed pagination={false} loading={!page}
          data={rows} rowSelection={{
            type:'checkbox',selectedRowKeys:rows.filter(row=>selected.has(row.id)).map(row=>row.id),
            onChange:selectPage,checkboxProps:row=>({disabled:busy||stale||versionChanged||(selected.size>=MAX_SELECTION&&!selected.has(row.id))}),
          }} columns={[
            {title:'用户名',dataIndex:'username',render:v=><IamListText value={v}/>},
            {title:'显示名称',dataIndex:'name',render:v=><IamListText value={v}/>},
            {title:'备注',dataIndex:'description',render:v=><IamListText value={v}/>},
          ]}/>
        <IamListPager label="候选用户分页" number={trail.length} hasPage={Boolean(page?.data)}
          count={page?.data?.items.length} hasNext={!busy&&Boolean(page?.data?.next_cursor)}
          limit={limit} onLimit={v=>{setLimit(v);setTrail([null]);}}
          onPrevious={()=>{if(!busy)setTrail(t=>t.slice(0,-1));}} onNext={()=>setTrail(t=>[...t,page.data.next_cursor])}/>
      </section>
      <aside aria-label="已选用户" className="iam-group-picker-selected">
        <div><strong aria-live="polite">已选 {selected.size} 项 / {MAX_SELECTION} 项</strong>
          <Button type="text" size="small" icon={<IconDelete/>} aria-label="清空已选用户" disabled={busy||!selected.size}
            onClick={()=>{setSelected(new Map());setRevision(null);}}/></div>
        {[...selected.values()].map(row=><div key={row.id}><IamListText value={row.username}/>
          <Button type="text" size="small" icon={<IconClose/>} aria-label={'移除 '+row.username} disabled={busy} onClick={()=>remove(row.id)}/></div>)}
      </aside>
    </div>
  </Drawer>;
}
