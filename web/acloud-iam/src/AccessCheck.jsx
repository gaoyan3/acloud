import {ResourceCatalog} from './ResourceCatalog.jsx';
import React,{useEffect,useRef,useState} from 'react';
import {Alert,Button,Input,Tag} from '@arco-design/web-react';
import {EscapeModal as Modal} from '@acloud/console-shell';
import {api,errorText} from './api.mjs';
import {checkRequest,reasons,verdicts} from './access-check.mjs';
import './AccessCheck.css';

function Verdict({value}){
  const color=value==='allow'?'green':value==='explicit_deny'?'red':'gray';
  return <Tag color={color}>{verdicts[value]??'无法判定'}</Tag>;
}

function Result({result}){
  const policies=new Map(result.policies?.map(p=>[p.id,p]));
  return <section className="iam-check-result" aria-live="polite">
    <div><Verdict value={result.decision}/> <strong>{result.user}</strong> · 策略版本 {result.revision}</div>
    {result.reason&&<p>{reasons[result.reason]}</p>}
    {result.scope&&<p>资源归属　<code>{result.scope}</code></p>}
    {result.sources?.length>0&&<>
      <h3>适用的授权来源</h3>
      <p>标签显示每条策略独立求值的结果。最终判定使用全部适用策略。</p>
      <ol>{result.sources.map((s,i)=><li key={i}>
        <strong>{s.role_name}</strong> <code>{s.role}</code>
        <div>{s.group?'用户组 '+(s.group_name||s.group)+' ('+s.group+')':'直接授权'} · {s.scope}{s.all_projects?' 下的全部项目':''}</div>
        {s.policies.length?s.policies.map(id=><div key={id}>
          <Verdict value={policies.get(id)?.decision}/> {policies.get(id)?.name} <code>{id}</code>
        </div>):<div>无适用策略</div>}
      </li>)}</ol>
    </>}
  </section>;
}

function Dialog({activeRole,scope,submit,close}){
  const [catalog,setCatalog]=useState(null);
  const [fields,setFields]=useState({user:'',action:'',resource:''});
  const [state,setState]=useState({});
  const current=useRef(null);
  useEffect(()=>()=>current.current?.abort(),[]);
  function field(key,label,placeholder,maxLength){
    return <label>{label}<Input placeholder={placeholder} value={fields[key]} maxLength={maxLength}
      disabled={state.busy} onChange={v=>{setFields({...fields,[key]:v});setState({});}}/></label>;
  }
  async function run(explain){
    current.current?.abort();
    const controller=new AbortController();
    current.current=controller;
    setState({busy:true});
    try{
      const [path,body]=checkRequest(fields,activeRole,explain);
      const data=await api(path,{method:'POST',body:JSON.stringify(body),signal:controller.signal});
      if(controller.signal.aborted)return;
      const result=explain?data:{...data.checks[0],user:data.user,revision:data.revision};
      setState({result});
    }catch(e){
      if(!controller.signal.aborted)setState({error:e.status===403&&explain?'查看来源需要系统级鉴权解释、模拟和目标资源读取权限。':errorText(e)});
    }
  }
  return <Modal visible focusLock title="权限检查" footer={null} onCancel={close}
    style={{width:680,maxWidth:'calc(100vw - 32px)'}}>
    {catalog?<ResourceCatalog kind={catalog} scope={scope} activeRole={activeRole} submit={submit}
      back={()=>setCatalog(null)} pick={(key,value)=>{setFields({...fields,[key]:value});setState({});setCatalog(null);}}/>:
    <form className="iam-access-check" onSubmit={e=>{e.preventDefault();run(false);}}>
      <p>对 IAM 资源目录中的单个资源进行模拟，不会执行业务操作。</p>
      <div className="iam-check-actions">
        <Button htmlType="button" disabled={state.busy} onClick={()=>setCatalog('resources')}>资源目录</Button>
        <Button htmlType="button" disabled={state.busy} onClick={()=>setCatalog('actions')}>操作目录</Button>
      </div>
      {activeRole?<Alert type="info" content="当前按所选角色检查本人权限。检查其他用户或分析来源时，请先切换到全部角色。"/>:
        field('user','用户（留空检查本人）','用户名或用户 ID',200)}
      {field('action','操作','例如 docs:Get',255)}
      {field('resource','资源 ARN','请输入资源目录中的完整 ARN',600)}
      <div className="iam-check-actions">
        <Button type="primary" htmlType="submit" loading={state.busy}>检查权限</Button>
        {!activeRole&&<Button htmlType="button" disabled={state.busy} onClick={()=>run(true)}>分析授权来源</Button>}
      </div>
      {state.error&&<Alert type="error" content={state.error}/>}
      {state.result&&<Result result={state.result}/>}
    </form>}
  </Modal>;
}
export function AccessCheck({activeRole,scope,submit}){
  const [open,setOpen]=useState(false);
  return <><Button onClick={()=>setOpen(true)}>权限检查</Button>
    {open&&<Dialog scope={scope} submit={submit} activeRole={activeRole} close={()=>setOpen(false)}/>}</>;
}
