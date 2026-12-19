import React,{useEffect,useState} from 'react';
import {Alert,Button,Input,Table} from '@arco-design/web-react';
import {EscapeDrawer as Drawer,EscapeSelect as Select} from '@acloud/console-shell';
import {IconClose,IconRefresh,IconSearch} from '@arco-design/web-react/icon';
import '@arco-design/web-react/es/Drawer/style/css.js';
import {api,errorText} from './api.mjs';
import {groupGrantCanSubmit,groupGrantHint,MAX_GROUP_GRANT_ROLES} from './group-grant-state.mjs';
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListText} from './IamList.jsx';
import './GroupMemberDrawer.css';
import {RemoteOptions,roleOwnerLabel} from './GrantScopeForm.jsx';

export function GroupPermissionPicker({group,scope,scopeName,account,activeRole,submit,close}){
  const [text,setText]=useState(''),[query,setQuery]=useState(''),[limit,setLimit]=useState(IAM_LIST_PAGE_SIZE);
  const [trail,setTrail]=useState([null]),[attempt,retry]=useState(0),[state,setState]=useState(null);
  const [selected,setSelected]=useState(()=>new Map()),[supportsBatch,setSupportsBatch]=useState(false),[pending,setPending]=useState(false),[error,setError]=useState('');
  const [uncertain,setUncertain]=useState(false);
  const locked=pending||uncertain;
  const accountGroup=Boolean(account?.id&&scope===account.id&&group.owner===account.id);
  const [mode,setMode]=useState(null);
  const [projects,setProjects]=useState([]);
  const target=!accountGroup?{kind:'projects',ids:[scope]}
    :mode==='projects'?(projects.length?{kind:'projects',ids:projects.map(p=>p.id).sort()}:null)
    :mode?{kind:mode}:null;
  const cursor=trail.at(-1);
  const payload=JSON.stringify({account:account?.id,active_role:activeRole,target,kind:'role',
    group:group.id,for_group:true,query,limit,cursor});
  const key=JSON.stringify([payload,attempt]);
  const current=state?.key===key?state:null;
  const data=current?.data;
  const changed=selected.size>0&&data&&[...selected.values()].some(role=>role.revision!==data.revision);
  const batchUnavailable=selected.size>1&&data&&data.group_role_batch_supported!==true;
  const canSubmit=groupGrantCanSubmit({pending:locked,target,selected,data});
  useEffect(()=>{
    const timer=setTimeout(()=>search(text),250);
    return()=>clearTimeout(timer);
  },[text,query]);
  useEffect(()=>{
    if(!account?.id||!target)return;
    const ctrl=new AbortController();
    api('/scoped/grant-options-page',{method:'POST',signal:ctrl.signal,body:payload})
      .then(data=>{if(!ctrl.signal.aborted){setSupportsBatch(data.group_role_batch_supported===true);setState({key,data});}})
      .catch(e=>{if(!ctrl.signal.aborted)setState({key,error:errorText(e)});});
    return()=>ctrl.abort();
  },[key]);
  function search(value){
    const q=value.trim();
    if(q!==query){setQuery(q);setTrail([null]);}
  }
  function reset(){
    setSelected(new Map());setError('');setTrail([null]);retry(n=>n+1);
  }
  function selectPage(keys){
    setError('');
    const page=data?.items??[];
    const next=supportsBatch?new Map(selected):new Map();
    for(const role of page)next.delete(role.id);
    for(const role of page){
      if(keys.includes(role.id))next.set(role.id,{...role,revision:data.revision});
    }
    if(next.size>MAX_GROUP_GRANT_ROLES){setError('每次最多选择 20 个角色。');return;}
    setSelected(next);
  }
  function removeRole(id){
    const next=new Map(selected);next.delete(id);setSelected(next);setError('');
  }
  async function save(){
    if(!canSubmit)return;
    setPending(true);setError('');
    try{
      const roles=[...selected.keys()].sort();
      const binding={subject_kind:'group',subject:group.id,role:roles[0]};
      const change=roles.length>1?{kind:'group_role_grants',account:account.id,target,group:group.id,roles}
        :accountGroup&&mode==='projects'?{kind:'grant_targets',account:account.id,target,...binding}:{kind:'grant',scope,...binding};
      await submit(change,data.revision);
      close();
    }
    catch(e){
      if(e.uncertain){setUncertain(true);setError(errorText(e));}
      else if(e.status===409){reset();setError('授权数据已更新，请重新选择角色。');}
      else setError(errorText(e));
    }
    finally{setPending(false);}
  }
  return <Drawer role="dialog" aria-label="授予角色" aria-modal="true" title="添加权限" visible
    className="iam-group-member-drawer" placement="right" width="min(920px, 100vw)" maskClosable={false}
    closable={!pending} escToExit={!pending} focusLock autoFocus onCancel={()=>{if(!pending)close(uncertain);}}
    footer={<><Button disabled={pending} onClick={()=>close(uncertain)}>{uncertain?'关闭并核对授权':'取消'}</Button>
      <Button type="primary" loading={pending} disabled={!canSubmit} onClick={save}>确认授权</Button></>}>
    <div className="iam-group-picker-heading"><div><strong>授权给用户组</strong><p>{group.name} · {scopeName}</p></div>
      <Button type="outline" disabled={locked} icon={<IconRefresh/>} aria-label="刷新可授予角色" onClick={reset}/></div>
    {accountGroup&&<div className="scope-actions">
      <label htmlFor="group-permission-scope">生效范围</label>
      <Select data-testid="group-permission-scope" id="group-permission-scope" aria-label="生效范围" value={mode??undefined} placeholder="选择账号或项目范围" disabled={locked}
        style={{width:224}} options={[{value:'account',label:'账号：'+(account.name??account.id)},
          {value:'projects',label:'指定项目（可多选）'}]}
        onChange={value=>{setMode(value);setProjects([]);reset();}}/>
    </div>}
    {accountGroup&&mode==='projects'&&<div className="scope-actions">
      <label>项目（最多 50 个）</label>
      <div style={{width:'min(100%, 440px)'}}><RemoteOptions loadOnOpen endpoint="/scoped/grant-project-options-page"
        params={{account:account.id,...(activeRole?{active_role:activeRole}:{})}} label="选择项目" testId="group-grant-projects"
        selected={projects} pick={items=>{
          if(items.length>50){setError('一次最多选择 50 个项目，可分批授权。');return;}
          setProjects(items);reset();
        }} multiple format={item=>item.name+(item.slug?' · '+item.slug:'')} disabled={locked} placeholder="搜索并选择项目"/>
      </div>
    </div>}
    <p className="scope-ownership-hint">{groupGrantHint(accountGroup,mode,supportsBatch)}</p>
    {(error||current?.error||changed||batchUnavailable)&&<Alert type={uncertain?"warning":"error"} content={error||current?.error||(batchUnavailable?'当前服务只支持单选，请减少已选角色。':'数据已更新，请刷新后重新选择。')}/>}
    {target&&<div className="iam-group-picker-grid">
      <section className="iam-group-picker-candidates" aria-label="可授予角色">
        <Input prefix={<IconSearch/>} allowClear aria-label="搜索可授予角色" placeholder="搜索角色名称或 ID"
          value={text} onChange={setText} onPressEnter={()=>search(text)} disabled={locked}/>
        <Table size="small" tableLayoutFixed pagination={false} rowKey="id" border={false} data={data?.items??[]} loading={!current}
          noDataElement={current?.error?'无法加载角色选项，请刷新重试。':data?(query?'没有匹配的可授予角色，请换个关键词。':'没有可授予的角色。'):undefined}
          rowSelection={{type:supportsBatch?'checkbox':'radio',selectedRowKeys:(data?.items??[]).filter(r=>selected.has(r.id)).map(r=>r.id),
            checkboxProps:row=>({disabled:locked||Boolean(changed)||(selected.size>=MAX_GROUP_GRANT_ROLES&&!selected.has(row.id))}),
            onChange:selectPage}}
          columns={[{title:'角色名称',dataIndex:'name',render:v=><IamListText value={v}/>},
            {title:'角色归属',dataIndex:'owner_kind',render:(_,r)=><IamListText value={roleOwnerLabel(r.owner_kind,r.owner_name)||'—'}/>},
            {title:'角色 ID',dataIndex:'id',render:v=><IamListText value={v}/>}]} />
        <IamListPager label="可授予角色分页" number={trail.length} hasPage={Boolean(data)} count={data?.items.length}
          hasNext={Boolean(data?.next_cursor)&&!locked} limit={limit} onLimit={v=>{if(!locked){setLimit(v);setTrail([null]);}}}
          onPrevious={()=>{if(!locked)setTrail(t=>t.slice(0,-1));}} onNext={()=>setTrail(t=>[...t,data.next_cursor])}/>
      </section>
      <aside className="iam-group-picker-selected" aria-label="已选角色"><div><strong aria-live="polite">已选 {selected.size} 项</strong></div>
        {[...selected.values()].map(role=><div key={role.id}><IamListText value={role.name}/><Button type="text" size="small" icon={<IconClose/>}
          aria-label={'移除 '+role.name} disabled={locked} onClick={()=>removeRole(role.id)}/></div>)}</aside>
    </div>}
  </Drawer>;
}
