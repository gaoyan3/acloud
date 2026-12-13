import React,{useEffect,useRef,useState} from 'react';
import {Alert,Button,Card,Form,Input} from '@arco-design/web-react';
import {EscapeModal as Modal,EscapeSelect as Select} from '@acloud/console-shell';
import {api,errorText} from './api.mjs';

export function roleOwnerLabel(kind,name){
  if(kind==='system')return '系统级';
  if(kind==='account')return name?'账号：'+name:'账号级';
  if(kind==='project')return name?'项目：'+name:'项目级';
  return '';
}

export function groupOwnerLabel(group){
  const level={system:'系统级',account:'账号级',project:'项目级'}[group.owner_kind];
  return level?[level,group.owner_name].filter(Boolean).join(' · '):'';
}

export function RemoteOptions({endpoint,params,label,testId,placeholder,selected,pick,disabled,multiple=false,format,renderOption,include,emptyText,queryParam="query",clearSearchOnPick=false}){
  const [text,setText]=useState('');
  const [query,setQuery]=useState('');
  const [trail,setTrail]=useState([null]);
  const [state,setState]=useState(null);
  const [attempt,setAttempt]=useState(0);
  const payload=JSON.stringify({...params,[queryParam]:query,limit:15,cursor:trail.at(-1)});
  const key=JSON.stringify([endpoint,payload,attempt]);
  const current=state?.key===key?state:null;
  const entries=(current?.result?.items??[]).filter(entry=>!include||include(entry));
  const next=current?.result?.next_cursor;
  const revision=current?.result?.revision;
  const previouslySelected=Array.isArray(selected)?selected:selected?[selected]:[];
  // Preserve labels and per-option revisions when remote search changes or
  // moves to a different page. Do not accumulate unselected results.
  const options=new Map(entries.map(item=>[item.id,{...item,revision}]));
  for(const entry of previouslySelected)if(!options.has(entry.id))options.set(entry.id,entry);
  useEffect(()=>{
    const newQuery=text.trim();
    if(newQuery===query)return;
    const delay=setTimeout(()=>{setQuery(newQuery);setTrail([null]);},240);
    return()=>clearTimeout(delay);
  },[text,query]);
  useEffect(()=>{
    if(!params)return;
    const ctrl=new AbortController();
    api(endpoint,{method:'POST',body:payload,signal:ctrl.signal})
      .then(result=>{if(!ctrl.signal.aborted)setState({key,result});})
      .catch(error=>{if(!ctrl.signal.aborted)setState({key,error:errorText(error)});});
    return()=>ctrl.abort();
  },[endpoint,key,payload,Boolean(params)]);
  return <>
    <Select aria-label={label} data-testid={testId} mode={multiple?'multiple':undefined} showSearch filterOption={false} inputValue={text}
      disabled={disabled||!params} loading={Boolean(params)&&!current} allowClear placeholder={placeholder}
      value={multiple?previouslySelected.map(p=>p.id):previouslySelected[0]?.id}
      {...(emptyText&&current?.result?{notFoundContent:emptyText(query)}:{})}
      options={Array.from(options.values(),item=>({value:item.id,label:renderOption?renderOption(item):format?format(item):item.name}))}
      {...(renderOption?{renderFormat:(_,id)=>options.has(id)?(format?format(options.get(id)):options.get(id).name):id,
        virtualListProps:{isStaticItemHeight:false}}:{})}
      onInputValueChange={(value,reason)=>{if(!reason||reason==='manual')setText(value);}}
      onChange={value=>{
        const chosen=(Array.isArray(value)?value:value?[value]:[]).map(id=>options.get(id)).filter(Boolean);
        pick(multiple?chosen:chosen[0]??null);
        if(clearSearchOnPick)setText('');
      }}
      dropdownRender={menu=><>{menu}
        {(next||trail.length>1)&&<div className="scope-actions" style={{padding:8}}
          role="navigation" aria-label={label+'选项分页'} onMouseDown={event=>event.preventDefault()} onClick={event=>event.stopPropagation()}>
          <Button size="mini" aria-label={label+'上一页'} disabled={trail.length===1} onClick={()=>setTrail(t=>t.slice(0,-1))}>上一页</Button>
          <span aria-live="polite">第 {trail.length} 页</span>
          <Button size="mini" aria-label={label+'下一页'} disabled={!next}
            onClick={()=>{if(next)setTrail(t=>[...t,next]);}}>下一页</Button>
        </div>}
      </>}/>
    {current?.error&&<p role="alert">{current.error} <Button size="mini" onClick={()=>setAttempt(n=>n+1)}>重试</Button></p>}
  </>;
}

export function UserGrantDialog({user,account,scope,scopes,activeRole,submit,close}){
  const pending=useRef(false), needsVerification=useRef(false);
  async function commit(...args){
    pending.current=true;
    try{return await submit(...args);}
    catch(error){if(error.uncertain)needsVerification.current=true;throw error;}
    finally{pending.current=false;}
  }
  // Escape and explicit close both refresh the parent list after an unknown write.
  const finish=message=>close(message,needsVerification.current);
  return <Modal title="授予角色" visible footer={null} closable={false} maskClosable={false}
    onCancel={()=>{if(!pending.current)finish();}}
    style={{width:640,maxWidth:'calc(100vw - 32px)'}}>
    <GrantScopeForm {...{account,scope,scopes,activeRole,submit:commit,close:finish}} subjectUser={user}/>
  </Modal>;
}

export function RoleSubjectGrantDialog({role,kind,account,scope,scopes,activeRole,submit,close}){
  const pending=useRef(false), needsVerification=useRef(false);
  async function commit(...args){
    try{return await submit(...args);}
    catch(error){if(error.uncertain)needsVerification.current=true;throw error;}
  }
  const finish=()=>close(needsVerification.current);
  return <Modal title={kind==='group'?'授权用户组':'授权用户'} visible footer={null} closable={false} maskClosable={false}
    onCancel={()=>{if(!pending.current)finish();}}
    style={{width:640,maxWidth:'calc(100vw - 32px)'}}>
    <GrantScopeForm {...{account,scope,scopes,activeRole,submit:commit,close:finish}} fixedRole={role} fixedKind={kind} pendingRef={pending}/>
  </Modal>;
}

export function GrantScopeForm({account,scope,scopes,activeRole,submit,close,subjectUser=null,fixedRole=null,fixedKind=null,pendingRef=null}){
  const initialProject=scopes.find(s=>s.id===scope&&s.kind==='project'&&s.parent===account.id)??null;
  const [mode,setMode]=useState(initialProject?'projects':null);
  const [projects,setProjects]=useState(initialProject?[initialProject]:[]);
  const [kind,setKind]=useState(fixedKind??'user');
  const [username,setUsername]=useState('');
  const [pickedUser,setPickedUser]=useState(null);
  const [group,setGroup]=useState(null);
  const [role,setRole]=useState(null);
  const [error,setError]=useState('');
  const [busy,setBusy]=useState(false),[uncertain,setUncertain]=useState(false);
  const locked=busy||uncertain;
  const [attempt,setAttempt]=useState(0);
  const accountLabel='账号：'+(account.name??account.id);
  const target=mode==='account'?{kind:mode}
    :mode==='projects'&&projects.length?{kind:'projects',ids:projects.map(p=>p.id).sort()}:null;
  const optionKey=JSON.stringify([account.id,target,activeRole,kind,attempt]);
  const subject=subjectUser?.id??(kind==='group'?group?.id:fixedRole?pickedUser?.id:username.trim());
  const userCandidateScope=target?.kind==='account'?account.id:target?.ids?.[0];
  const params=target?{account:account.id,target,active_role:activeRole??null,for_group:kind==='group'}:null;
  // Single-target options can hide existing bindings using the current role.
  const exactUser=subjectUser&&target&&(target.kind!=='projects'||target.ids.length===1)
    ?{user:subjectUser.id}:{};
  function clearChoices(){setRole(null);setGroup(null);setPickedUser(null);setError('');}
  async function save(){
    if(!target||!subject||!(fixedRole||role)||locked||pendingRef?.current)return;
    if(!fixedRole&&kind==='group'&&group.revision!==role.revision){
      clearChoices();setAttempt(n=>n+1);setError('授权选项已更新，请重新选择用户组和角色。');return;
    }
    if(pendingRef)pendingRef.current=true;
    setBusy(true);setError('');
    try{
      let chosen=role;
      if(fixedRole){
        const result=await api('/scoped/grant-options-page',{method:'POST',body:JSON.stringify({
          ...params,kind:'role',query:fixedRole.id,limit:100,
        })});
        if(!result.items?.some(entry=>entry.id===fixedRole.id)){
          setError('当前角色不能在所选范围内授予。');return;
        }
        const selectedSubject=kind==='group'?group:pickedUser;
        if(selectedSubject.revision!==result.revision){
          clearChoices();setAttempt(n=>n+1);setError('授权选项已更新，请重新选择'+(kind==='group'?'用户组':'用户')+'。');return;
        }
        chosen={id:fixedRole.id,revision:result.revision};
      }
      await submit({kind:'grant_targets',account:account.id,target,subject_kind:kind,subject,role:chosen.id},chosen.revision);
      close(target.kind==='projects'?'已授权 '+target.ids.length+' 个项目':'已授权 '+accountLabel);
    }catch(e){
      if(e.uncertain){setUncertain(true);setError(errorText(e));return;}
      if(e.status===409){clearChoices();setAttempt(n=>n+1);}
      setError(e.status===409?(subjectUser?'数据已更新，请重新选择要授予的角色。':'授权关系或可选范围已变化，请重新确认后保存。'):errorText(e));
    }finally{
      if(pendingRef)pendingRef.current=false;
      setBusy(false);
    }
  }
  const fields=<Form layout="vertical" onSubmit={save}>
      <div className="scope-fields">
        <Form.Item label="所属账号"><strong>{account.name}</strong></Form.Item>
        <Form.Item label="生效范围" required>
          <Select aria-label="生效范围" data-testid="grant-target-mode" value={mode??undefined} disabled={locked}
            placeholder="选择账号或项目范围"
            options={[{label:accountLabel,value:'account'},{label:'指定项目',value:'projects'}]}
            onChange={value=>{clearChoices();setMode(value);}}/>
        </Form.Item>
        {mode==='account'&&<p className="scope-wide scope-ownership-hint">授权覆盖账号级资源及其项目，包括此账号以后新建的项目。Policy 的资源和条件仍需匹配。</p>}
        {mode==='projects'&&<Form.Item label="项目（可多选）" className="scope-wide" required>
          <RemoteOptions key={JSON.stringify([account.id,activeRole])} endpoint="/scoped/projects-page"
            params={{account:account.id,...(activeRole?{active_role:activeRole}:{})}} label="选择项目" testId="grant-target-projects"
            selected={projects} pick={items=>{clearChoices();setProjects(items);}} multiple
            format={item=>item.name+' · '+item.slug} disabled={locked} placeholder="只授权勾选的项目"/>
        </Form.Item>}
        {subjectUser?<Form.Item label="用户"><strong>{subjectUser.name||subjectUser.id}</strong></Form.Item>:<>
        {!fixedKind&&<Form.Item label="授权主体类型">
          <Select aria-label="授权主体类型" value={kind} disabled={locked}
            options={[{label:'用户',value:'user'},{label:'用户组',value:'group'}]}
            onChange={value=>{clearChoices();setKind(value);}}/>
        </Form.Item>}
        <Form.Item label={kind==='group'?'用户组':fixedRole?'用户':'现有用户名'} required>
          {kind==='group'?<RemoteOptions key={'group'+optionKey} endpoint="/scoped/grant-options-page"
            params={params&&{...params,kind:'group'}} label="用户组" testId="grant-target-group"
            selected={group} pick={setGroup} disabled={locked}
            format={fixedRole?item=>[item.name,groupOwnerLabel(item)].filter(Boolean).join(' · '):undefined}
            placeholder="选择所有目标都可用的用户组"/>
            :fixedRole?<RemoteOptions key={'user'+optionKey} endpoint="/scoped/workspace-members-page"
              params={userCandidateScope?{scope:userCandidateScope,active_role:activeRole??null}:null}
              label="选择用户" testId="grant-target-user" selected={pickedUser} pick={setPickedUser}
              include={item=>!item.disabled} format={item=>item.name===item.username?item.username:item.name+' · '+item.username}
              disabled={locked} placeholder="搜索姓名或登录名"/>
            :<Input name="subject" value={username} onChange={setUsername} disabled={locked} placeholder="填写已有用户的登录名"/>}
        </Form.Item></>}
        {fixedRole?<Form.Item label="角色"><strong>{fixedRole.name||fixedRole.id}</strong></Form.Item>:<Form.Item label="角色" required>
          <RemoteOptions key={'role'+optionKey} endpoint="/scoped/grant-options-page"
            params={params&&{...params,kind:'role',...exactUser}} label="角色" testId={subjectUser?'grant-subject-role':'grant-target-role'}
            selected={role} pick={setRole} disabled={locked} placeholder="选择所有目标范围都可引用的角色"/>
        </Form.Item>}
      </div>
      {error&&<Alert type={uncertain?"warning":"error"} content={error}/>}
      <div className="scope-actions">
        <Button htmlType="submit" type="primary" loading={busy} disabled={uncertain||!target||!subject||!(fixedRole||role)}>{subjectUser||fixedRole?'确认授权':'保存'}</Button>
        <Button htmlType="button" disabled={busy} onClick={()=>close()}>{uncertain?'关闭并核对授权':'取消'}</Button>
      </div>
    </Form>;
  return subjectUser||fixedRole?fields:<Card className="scope-form" data-testid="form-grant">{fields}</Card>;
}

export function SystemGrantForm({activeRole,submit,close}){
  const [selected,pick]=useState(null),[attempt,reload]=useState(0);
  const [error,setError]=useState(''),[busy,setBusy]=useState(false),[uncertain,setUncertain]=useState(false);
  const pending=useRef(false);
  const locked=busy||uncertain;
  async function save({username}){
    const subject=username?.trim();
    if(pending.current||locked||!selected||!subject)return;
    pending.current=true;setBusy(true);setError('');
    try{
      await submit({kind:'grant',scope:'system',subject_kind:'user',subject,role:selected.id},selected.revision);
      close('已授予系统角色');
    }catch(e){
      if(e.uncertain)setUncertain(true);
      if(e.status===409&&!e.uncertain){pick(null);reload(n=>n+1);}
      setError(e.status===409&&!e.uncertain?'数据或授权关系已更新，请重新选择角色。':errorText(e));
    }finally{pending.current=false;setBusy(false);}
  }
  return <Card className="scope-form" data-testid="form-grant">
    <Form layout="vertical" onSubmit={save}>
      <div className="scope-fields">
        <Form.Item label="生效范围"><strong>系统</strong></Form.Item>
        <Form.Item label="现有用户名" field="username" rules={[{required:true,message:'请填写用户名'}]}>
          <Input name="username" placeholder="输入完整登录名" disabled={locked}/>
        </Form.Item>
        <Form.Item label="角色" required className="scope-wide">
          <RemoteOptions key={attempt} endpoint="/scoped/system-grant-options-page" params={{active_role:activeRole}}
            label="角色" testId="field-select-role" placeholder="搜索并选择角色" selected={selected} pick={pick}
            disabled={locked} emptyText={()=>'没有可授予的角色'}/>
        </Form.Item>
      </div>
      {error&&<Alert type="error" content={error}/>}
      <div className="scope-actions">
        <Button htmlType="submit" type="primary" loading={busy} disabled={locked||!selected}>保存</Button>
        <Button htmlType="button" disabled={busy} onClick={()=>close()}>取消</Button>
      </div>
    </Form>
  </Card>;
}
