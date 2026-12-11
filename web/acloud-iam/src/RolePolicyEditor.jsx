import React,{useEffect,useState} from 'react';
import '@arco-design/web-react/es/Modal/style/css.js';
import {Alert,Button,Card} from '@arco-design/web-react';
import {EscapeModal as Modal} from '@acloud/console-shell';
import {api,errorText} from './api.mjs';
import {RemoteOptions} from './GrantScopeForm.jsx';
import {useItem,usePage} from './IamCatalogue.jsx';
import {LinkedPolicyTable} from './LinkedPolicyTable.jsx';
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListSearch} from './IamList.jsx';

export function RolePolicySelect({scope,activeRole,selected,pick,busy,label='关联策略',testId,placeholder='搜索可引用策略',excludeRole}){
  return <RemoteOptions endpoint="/scoped/catalog-page" queryParam="search" label={label}
    testId={testId} placeholder={placeholder} disabled={busy} selected={selected} pick={pick} multiple
    params={{workspace:{scope,all_projects:false,active_role:activeRole??null},kind:'policy',assignable:true,...(excludeRole?{exclude_linked_role:excludeRole}:{})}}
    format={p=>p.name+' · '+p.id}/>;
}

const previewChange=(change,revision,activeRole)=>api('/scoped/role-policy-preview',{
  method:'POST',body:JSON.stringify({expected_revision:revision,change,...(activeRole?{active_role:activeRole}:{})})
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

function Editor({workspace,role,onChange,refresh,close,showOwner}){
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
      setPreview({change,review});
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
    <p className="scope-ownership-hint">仅关联或解除明确选中的策略；其它分页和不可见策略不变。变更会影响获授此角色的身份。</p>
    {role.managed?<p>该角色的策略由系统维护，不可修改。</p>:<div className="scope-actions">
      <RolePolicySelect key={attempt} scope={role.owner} activeRole={workspace.active_role}
        selected={selected} pick={setSelected} busy={locked} testId="edit-role-policies"/>
      <Button type="primary" disabled={!selected.length||locked} onClick={attach}>关联选中策略</Button>
    </div>}
    {verifying&&<Alert type="warning" content="提交结果未知，读取最新关联后才能继续修改。"/>}
    <h3>已关联策略</h3>
    <section className="iam-list-panel">
      <IamListSearch name="搜索已关联策略" placeholder="搜索策略名称或 ID" value={page.text}
        onChange={page.setText} onSearch={page.applySearch}/>
      {page.failure?<Alert type="error" content={<>{page.failure} <Button size="mini" onClick={page.retry}>重新读取关联</Button></>}/>:
        <LinkedPolicyTable items={page.items} loading={!page.result} showOwner={showOwner}
          actions={role.managed?undefined:p=>!p.managed&&
            <Button type="text" status="danger" size="mini" disabled={locked||!page.result?.revision}
              aria-label={'解除关联 '+p.name} onClick={()=>prepare([],[p.id],page.result?.revision)}>解除关联</Button>}/>}
      <IamListPager label="已关联策略分页" number={page.number} count={page.items.length} hasPage={Boolean(page.result)}
        hasNext={Boolean(page.result?.next_cursor)} limit={page.limit} limitLabel="已关联策略每页条数"
        onLimit={page.size} onPrevious={page.previous} onNext={page.next}/>
    </section>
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
    {error&&!uncertain&&<Alert type="error" content={error}/>}
    <div className="scope-actions"><Button onClick={close} disabled={busy}>关闭</Button></div>
  </>;
}

export function RolePolicyEditor({selection,workspace,refresh,onChange,close,showOwner}){
  const {item,error}=useItem(workspace,'role',selection.id,selection.view);
  return <Card className="scope-form" title={item?.name} data-testid="manage-relation-role">
    {error?<><Alert type="error" content={error}/><Button onClick={close}>关闭</Button></>
      :item?<Editor role={item} workspace={workspace} onChange={onChange} refresh={refresh} close={close} showOwner={showOwner}/>
      :<p role="status">正在加载角色…</p>}
  </Card>;
}
