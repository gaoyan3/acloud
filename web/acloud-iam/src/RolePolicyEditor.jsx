import React,{useEffect,useState} from 'react';
import '@arco-design/web-react/es/Modal/style/css.js';
import {Alert,Button} from '@arco-design/web-react';
import {IconPlus} from '@arco-design/web-react/icon';
import {EscapeModal as Modal} from '@acloud/console-shell';
import {api,errorText} from './api.mjs';
import {RemoteOptions,groupOwnerLabel} from './GrantScopeForm.jsx';
import {useItem,usePage} from './IamCatalogue.jsx';
import {LinkedPolicyTable} from './LinkedPolicyTable.jsx';
import './RolePolicyEditor.css';
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListSearch} from './IamList.jsx';

export function RolePolicySelect({scope,activeRole,selected,pick,busy,label='关联策略',testId,placeholder='搜索可引用策略',excludeRole,clearSearchOnPick}){
  return <RemoteOptions endpoint="/scoped/catalog-page" queryParam="search" label={label}
    testId={testId} placeholder={placeholder} disabled={busy} selected={selected} pick={pick} multiple clearSearchOnPick={clearSearchOnPick}
    params={{workspace:{scope,all_projects:false,active_role:activeRole??null},kind:'policy',assignable:true,...(excludeRole?{exclude_linked_role:excludeRole}:{})}}
    format={p=>p.name+' · '+p.id}/>;
}

const previewChange=(change,revision,activeRole,signal)=>api('/scoped/role-policy-preview',{
  method:'POST',signal,body:JSON.stringify({expected_revision:revision,change,...(activeRole?{active_role:activeRole}:{})})
});
function PolicyPreviewList({items,label}){
  if(!items.length)return null;
  return <div><h4>{label}</h4><ul aria-label={label}>{items.map(item=>
    <li key={item.id} style={{overflowWrap:'anywhere'}}>
      <span>{item.name}</span><br/><small>{item.arn||item.id}</small>
    </li>)}</ul></div>;
}
export function RoleQuickAction({kind,role,revision,activeRole,submit,close,deleted}){
  const [selected,setSelected]=useState([]);
  const [review,setReview]=useState(null);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState(''),[uncertain,setUncertain]=useState(false);
  const [attempt,setAttempt]=useState(0);
  const deleting=kind==='delete';
  async function confirm(){
    if(busy||uncertain)return;
    setBusy(true);setError('');
    try{
      if(deleting){
        await submit({kind:'delete_role',role:role.id},revision);
        close();deleted?.();return;
      }
      if(review){
        await submit(review.change,review.data.revision);
        close();return;
      }
      const selectedRevision=selected[0]?.revision;
      if(!selectedRevision||selected.some(p=>p.revision!==selectedRevision)){
        setSelected([]);setAttempt(n=>n+1);setError('策略列表已变化，请重新选择。');return;
      }
      const change={kind:'role_policy_delta',role:role.id,attach:selected.map(p=>p.id),detach:[]};
      setReview({change,data:await previewChange(change,selectedRevision,activeRole)});
    }catch(e){
      if((deleting||review)&&e.uncertain){setUncertain(true);setError(errorText(e));}
      else if(!deleting&&e.status===409){
        setReview(null);setSelected([]);setAttempt(n=>n+1);
        setError('策略关联或权限版本已更新，请重新选择并确认。');
      }else setError(errorText(e));
    }finally{setBusy(false);}
  }
  return <Modal title={deleting?'删除角色':'新增授权'} visible maskClosable={false}
    style={{maxWidth:'calc(100vw - 32px)'}} onCancel={()=>{if(!busy)close(uncertain);}}
    onOk={confirm} confirmLoading={busy}
    okButtonProps={deleting?{status:'danger',disabled:uncertain||!revision}:{disabled:uncertain||!selected.length}}
    okText={deleting?'确认删除':review?'确认授权':'预览授权'} cancelText={uncertain?(deleting?'关闭并核对角色列表':'关闭并核对关联'):'取消'}>
    <p><strong>{role.name}</strong></p>
    <p className="scope-ownership-hint" style={{overflowWrap:'anywhere'}}>{role.arn}</p>
    {deleting?<p>请先撤销授予用户或用户组的角色，并解除关联的策略。删除角色不会删除策略本身。</p>:
      review?<><PolicyPreviewList label="将关联以下策略" items={review.data.attach}/>
        <p>变更会影响已获授这个角色的用户和用户组。</p>
        <Button type="text" size="mini" disabled={busy||uncertain} onClick={()=>setReview(null)}>返回修改</Button></>:
        <RolePolicySelect key={attempt} scope={role.owner} activeRole={activeRole} excludeRole={role.id}
          testId="quick-role-policies" selected={selected} pick={setSelected} busy={busy} label="选择策略"/>}
    {error&&<Alert type={uncertain?"warning":"error"} content={error}/>}
  </Modal>;
}

// Role detail can detach one exact link directly, using the same server
// preview, revision checks and uncertain-write recovery as the full editor.
export function RolePolicyDetachAction({role,policy,revision,activeRole,submit,close}){
  const [review,setReview]=useState(null);
  const [error,setError]=useState('');
  const [busy,setBusy]=useState(false);
  const [recheck,setRecheck]=useState(false);
  const [uncertain,setUncertain]=useState(false);
  const change={kind:'role_policy_delta',role:role.id,attach:[],detach:[policy.id]};
  const activeAccount=activeRole?.account,activeRoleId=activeRole?.role;
  useEffect(()=>{
    const ctrl=new AbortController();
    previewChange({kind:'role_policy_delta',role:role.id,attach:[],detach:[policy.id]},revision,
      activeRoleId?{account:activeAccount,role:activeRoleId}:null,ctrl.signal)
      .then(data=>{if(!ctrl.signal.aborted)setReview(data);})
      .catch(e=>{
        if(ctrl.signal.aborted)return;
        setRecheck(e.status===409);
        setError(e.status===409?'策略关联或权限版本已更新，请关闭后重新确认。':errorText(e));
      });
    return()=>ctrl.abort();
  },[role.id,policy.id,revision,activeAccount,activeRoleId]);
  async function detach(){
    if(!review||busy||recheck)return;
    setBusy(true);setError('');
    try{
      await submit(change,review.revision);
      close();
    }catch(e){
      setUncertain(Boolean(e.uncertain));
      setRecheck(Boolean(e.uncertain)||e.status===409);
      setError(e.status===409?'策略关联或权限版本已更新，请关闭后重新确认。':errorText(e));
    }finally{setBusy(false);}
  }
  return <Modal title="解除策略关联" visible focusLock maskClosable={false}
    style={{maxWidth:'calc(100vw - 32px)'}} onCancel={()=>{if(!busy)close(recheck);}}
    onOk={detach} confirmLoading={busy} okButtonProps={{status:'danger',disabled:!review||recheck}}
    okText="确认解除关联" cancelText={recheck?'关闭并核对关联':'取消'}>
    <p>角色：<strong>{role.name}</strong></p>
    <PolicyPreviewList label="将解除关联" items={review?.detach??[policy]}/>
    <p>仅解除此角色与该策略的关联，不删除策略本身，也不会影响其他角色的关联。</p>
    {!review&&!error&&<p role="status">正在核对关联…</p>}
    {error&&<Alert type={uncertain?'warning':'error'} content={error}/>}
  </Modal>;
}

export function RoleSubjectRevokeAction({role,subject,subjectKind,change,revision,activeRole,submit,close}){
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [recheck,setRecheck]=useState(false);
  const [uncertain,setUncertain]=useState(false);
  const scope=subject.scope_name||subject.scope;
  const [check,setCheck]=useState(null);
  const body=JSON.stringify({scope:change.scope??change.account,role:change.role,
    all_projects:change.kind==='revoke_all_projects',active_role:activeRole??null});
  const result=check?.body===body?check:null;
  useEffect(()=>{
    const abort=new AbortController();
    api('/scoped/grant-revoke-capability',{method:'POST',body,signal:abort.signal})
      .then(reply=>{if(!abort.signal.aborted)setCheck({body,allowed:reply.allowed===true,message:'没有撤销此授权的权限'});})
      .catch(e=>{if(!abort.signal.aborted)setCheck({body,allowed:false,message:errorText(e)});});
    return()=>abort.abort();
  },[body]);
  async function revoke(){
    if(busy||recheck||!revision||!result?.allowed)return;
    setBusy(true);setError('');
    try{
      await submit(change,revision,true,'已撤销授权');
      close();
    }catch(e){
      setUncertain(Boolean(e.uncertain));
      setRecheck(Boolean(e.uncertain)||e.status===409);
      setError(e.status===409?'授权列表已更新，请关闭后重新确认。':errorText(e));
    }finally{setBusy(false);}
  }
  return <Modal title="撤销角色授权" visible focusLock maskClosable={false}
    onCancel={()=>{if(!busy)close(recheck);}} onOk={revoke} confirmLoading={busy}
    okButtonProps={{status:'danger',disabled:recheck||!revision||!result?.allowed}} okText="确认撤销"
    cancelText={recheck?'关闭并核对授权':'取消'}>
    <p>{subjectKind==='group'?'用户组':'用户'}：<strong>{subject.name}</strong></p>
    <p>角色：<strong>{role.name}</strong></p>
    {subjectKind==='group'&&groupOwnerLabel(subject)&&<p>用户组归属：{groupOwnerLabel(subject)}</p>}
    <p>生效范围：{subject.all_projects?'全部项目（*） · ':''}{scope}</p>
    <p>仅撤销这条授权，其他授权关系不变。</p>
    {!result&&<p role="status">正在检查撤销权限…</p>}
    {result&&!result.allowed&&<Alert type="warning" content={result.message}/>}
    {error&&<Alert type={uncertain?'warning':'error'} content={error}/>}
  </Modal>;
}

function Editor({workspace,role,onChange,refresh,showOwner}){
  const [choosing,setChoosing]=useState(false);
  const [selected,setSelected]=useState([]);
  const [error,setError]=useState('');
  const [preview,setPreview]=useState(null);
  const [busy,setBusy]=useState(false);
  const [attempt,setAttempt]=useState(0);
  const [uncertain,setUncertain]=useState(false);
  const [verifying,setVerifying]=useState(false);
  const page=usePage(workspace,'policy',{refresh:JSON.stringify([refresh,attempt]),linkedRole:role.id,view:role.view,initialLimit:IAM_LIST_PAGE_SIZE});
  const locked=busy||uncertain||verifying;
  useEffect(()=>{
    if(verifying&&page.result?.revision)setVerifying(false);
  },[verifying,page.result?.revision]);
  function closePreview(){
    if(busy)return;
    setPreview(null);
    if(!uncertain)return;
    setUncertain(false);setVerifying(true);setError('');
    setSelected([]);setAttempt(n=>n+1);page.applySearch(page.search);
  }
  function fail(e){
    if(e.status===409){
      setSelected([]);setAttempt(n=>n+1);page.applySearch(page.search);
      setError('策略关联或权限版本已更新，请重新确认。');
    }else setError(errorText(e));
  }
  async function prepare(attach,detach,revision){
    if(locked||!revision)return;
    setBusy(true);setError('');
    const change={kind:'role_policy_delta',role:role.id,attach,detach};
    try{
      const review=await previewChange(change,revision,workspace.active_role);
      setChoosing(false);setPreview({change,review});
    }catch(e){fail(e);}finally{setBusy(false);}
  }
  async function publish(){
    if(locked||!preview)return;
    setBusy(true);setError('');
    try{
      await onChange(preview.change,preview.review.revision);
      setSelected([]);setAttempt(n=>n+1);setPreview(null);
    }catch(e){
      if(e.uncertain){setUncertain(true);setError(errorText(e));}
      else{setPreview(null);fail(e);}
    }finally{setBusy(false);}
  }
  function attach(){
    if(locked)return;
    const revision=selected[0]?.revision;
    if(!revision||selected.some(p=>p.revision!==revision)){
      setSelected([]);setAttempt(n=>n+1);setError('策略选项已更新，请重新选择。');return;
    }
    prepare(selected.map(p=>p.id),[],revision);
  }
  return <>
    <header className="iam-role-policy-summary">
      <h2>{role.name}</h2>
      <p>查看、关联或解除此角色的策略。</p>
    </header>
    {verifying&&<Alert type="warning" content="提交结果未知，读取最新关联后才能继续修改。"/>}
    <section className="iam-list-panel" aria-label="已关联策略">
      <IamListSearch name="搜索已关联策略" placeholder="搜索已关联策略名称或 ID" value={page.text}
        onChange={page.setText} onSearch={page.applySearch}
        actions={<Button type="primary" icon={<IconPlus/>} disabled={locked}
          onClick={()=>{setSelected([]);setError('');setChoosing(true);}}>关联策略</Button>}/>
      {page.failure?<Alert type="error" content={<>{page.failure} <Button size="mini" onClick={page.retry}>重新读取关联</Button></>}/>:
        <LinkedPolicyTable items={page.items} loading={!page.result} showOwner={showOwner}
          actions={p=>
            <Button type="text" status="danger" size="mini" disabled={locked||!page.result?.revision}
              aria-label={'解除关联 '+p.name} onClick={()=>prepare([],[p.id],page.result?.revision)}>解除关联</Button>}/>}
      <IamListPager label="已关联策略分页" number={page.number} count={page.items.length} hasPage={Boolean(page.result)}
        hasNext={Boolean(page.result?.next_cursor)} limit={page.limit} limitLabel="已关联策略每页条数"
        onLimit={page.size} onPrevious={page.previous} onNext={page.next}/>
    </section>
    {choosing&&<Modal title="关联策略" visible focusLock maskClosable={false}
      style={{maxWidth:'calc(100vw - 32px)'}} onCancel={()=>{if(!busy){setChoosing(false);setError('');}}}
      onOk={attach} confirmLoading={busy} okButtonProps={{disabled:locked||!selected.length}}
      okText="预览关联" cancelText="取消">
      <div className="iam-role-policy-picker">
        <p><strong>{role.name}</strong> · 可选择多条策略。</p>
        <RolePolicySelect key={attempt} scope={role.owner} activeRole={workspace.active_role}
          excludeRole={role.id} selected={selected} pick={setSelected} busy={locked}
          testId="edit-role-policies" label="选择策略" clearSearchOnPick/>
        {error&&<Alert type="error" content={error}/>}
      </div>
    </Modal>}
    {preview&&<Modal title="确认策略关联变更" style={{maxWidth:"calc(100vw - 32px)"}} visible onCancel={closePreview}
      onOk={publish} confirmLoading={busy} okButtonProps={{disabled:locked}} okText="确认变更"
      cancelText={uncertain?'关闭并核对关联':'取消'}>
      <p><strong>{preview.review.role.name}</strong></p>
      <p className="scope-ownership-hint" style={{overflowWrap:"anywhere"}}>{preview.review.role.arn||preview.review.role.scope}</p>
      <PolicyPreviewList label="新增关联" items={preview.review.attach}/>
      <PolicyPreviewList label="解除关联" items={preview.review.detach}/>
      <p>变更可能影响直接获授此角色的用户，以及通过用户组继承此角色的用户。其他策略关联不变。</p>
      {uncertain&&<Alert type="warning" content={error}/>}
    </Modal>}
    {error&&!uncertain&&!choosing&&<Alert type="error" content={error}/>}
  </>;
}

export function RolePolicyEditor({selection,workspace,refresh,onChange,showOwner}){
  const {item,error}=useItem(workspace,'role',selection.id,selection.view);
  return <div className="iam-role-policy-editor" data-testid="manage-relation-role">
    {error?<Alert type="error" content={error}/>
      :item?<Editor role={item} workspace={workspace} onChange={onChange} refresh={refresh} showOwner={showOwner}/>
      :<p role="status">正在加载角色…</p>}
  </div>;
}
