import React,{useEffect,useState} from 'react';
import {Alert,Button,Input} from '@arco-design/web-react';
import {api,errorText} from './api.mjs';
import {RemoteOptions} from './GrantScopeForm.jsx';
import {catalogQuery,catalogWorkspace,catalogWorkspaceLabel,registration,resourceDetailQuery} from './resource-catalog.mjs';

function Register({scope,revision,submit,pick,back}){
  const [fields,setFields]=useState({id:'',name:'',resource_type:''});
  const [state,setState]=useState({});
  const [expected]=useState(revision);
  async function save(e){
    e.preventDefault();
    if(state.busy||state.uncertain)return;
    try{
      const change=registration(scope,fields);
      setState({busy:true});
      await submit(change,expected,true,'资源已登记');
      pick('resource',change.id);
    }catch(error){setState({error:errorText(error),uncertain:error.uncertain});}
  }
  return <form className="iam-access-check" onSubmit={save}>
    <p>登记到当前工作区 <code>{scope}</code>。登记不会创建业务资源，已有通配符策略可能立即适用。</p>
    {[['id','资源 ARN',600],['resource_type','资源类型',48],['name','资源名称',128]].map(([key,label,max])=>
      <label key={key}>{label}<Input value={fields[key]} maxLength={max} disabled={state.busy}
        onChange={v=>setFields({...fields,[key]:v})}/></label>)}
    {state.error&&<Alert type="error" content={state.error}/>}
    <div className="iam-check-actions">
      <Button type="primary" htmlType="submit" loading={state.busy} disabled={state.uncertain}>确认登记</Button>
      <Button htmlType="button" disabled={state.busy} onClick={back}>返回目录</Button>
    </div>
  </form>;
}

function ResourceDetail({scope,account,role,id,pick,back}){
  const [state,setState]=useState({});
  useEffect(()=>{
    const controller=new AbortController();
    const body=resourceDetailQuery(scope,role?{account,role}:null,id);
    api('/scoped/catalog-resource',{method:'POST',body:JSON.stringify(body),signal:controller.signal})
      .then(data=>{if(!controller.signal.aborted)setState({item:data.item});})
      .catch(e=>{if(!controller.signal.aborted)setState({error:errorText(e)});});
    return ()=>controller.abort();
  },[scope,account,role,id]);
  const {item,error}=state;
  return <section className="iam-access-check" aria-label="资源详情">
    <div className="iam-check-actions">
      <Button onClick={back}>返回资源目录</Button>
      {item&&<Button type="primary" onClick={()=>pick('resource',item.id)}>检查此资源权限</Button>}
    </div>
    {error?<Alert type="error" content={error}/>:!item?<p>正在加载…</p>:
      <div className="iam-check-result">
        <h3>{item.name}</h3>
        <p>资源类型　{item.resource_type}</p>
        <p>归属范围　<code>{item.scope}</code></p>
        <p>资源 ARN　<code>{item.id}</code></p>
      </div>}
  </section>;
}

export function ResourceCatalog({kind,scope:currentScope,activeRole,submit,pick,back}){
  const [selected,setSelected]=useState(null);
  const {scope,browse,register}=catalogWorkspace(kind,currentScope,activeRole,selected);
  return <CatalogPage key={JSON.stringify([scope,kind,activeRole])} {...{kind,scope,activeRole,submit,pick,back}}
    canRegister={register} scopeControl={browse?<RemoteOptions loadOnOpen clearSearchOnPick
      endpoint="/scoped/workspace-choices-page" params={{}} label="查找账号或项目"
      placeholder="当前工作区 · 搜索账号或项目" selected={selected} pick={setSelected}
      format={catalogWorkspaceLabel} include={item=>item.kind==='account'||item.kind==='project'}/>:null}/>;
}

function CatalogPage({kind,scope,activeRole,submit,pick,back,canRegister,scopeControl}){
  const resources=kind==='resources';
  const [input,setInput]=useState('');
  const [typeInput,setTypeInput]=useState('');
  const [query,setQuery]=useState({prefix:'',type:'',history:[]});
  const [state,setState]=useState({});
  const [register,setRegister]=useState(false);
  const [detailId,setDetailId]=useState(null);
  const {account,role}=activeRole??{};
  useEffect(()=>{
    const controller=new AbortController();
    const body=catalogQuery(scope,role?{account,role}:null,kind,query.prefix,query.history.at(-1),query.type);
    api('/scoped/catalog',{method:'POST',body:JSON.stringify(body),signal:controller.signal})
      .then(data=>{if(!controller.signal.aborted)setState({data});})
      .catch(e=>{if(!controller.signal.aborted)setState({error:errorText(e)});});
    return ()=>controller.abort();
  },[scope,account,role,kind,query]);
  function load(history,prefix=query.prefix,type=query.type){
    setInput(prefix);
    setTypeInput(type);
    setState({});
    setQuery({prefix,type,history});
  }
  const {data,error}=state;
  if(resources&&detailId)return <ResourceDetail key={JSON.stringify([scope,account,role,detailId])}
    scope={scope} account={account} role={role} id={detailId} pick={pick} back={()=>setDetailId(null)}/>;
  if(register)return <Register scope={scope} revision={data.revision} submit={submit} pick={pick}
    back={()=>{setRegister(false);load([]);}}/>;
  return <section className="iam-access-check">
    <div className="iam-check-actions">
      <Button onClick={back}>返回权限检查</Button>
      {canRegister&&data&&<Button type="primary" onClick={()=>setRegister(true)}>登记资源</Button>}
    </div>
    {scopeControl}
    <p>{resources?'当前工作区的已登记资源 · '+scope:'平台已注册的操作和资源模板，实际权限以检查结果为准。'}</p>
    <form className="iam-check-actions" onSubmit={e=>{e.preventDefault();load([],input.trim(),typeInput.trim());}}>
      <Input aria-label="目录前缀" placeholder={resources?'ARN 前缀，如 arn:acloud:docs:':'操作前缀，如 docs:'}
        maxLength={600} value={input} onChange={setInput} style={{flex:1}}/>
      {resources&&<Input aria-label="资源类型" placeholder="资源类型，如 object"
        maxLength={48} value={typeInput} onChange={setTypeInput} style={{flex:1}}/>}
      <Button htmlType="submit">查询</Button>
    </form>
    {error?<Alert type="error" content={error}/>:!data?<p>正在加载…</p>:<>
      <div className="iam-check-actions">
        <Button disabled={!query.history.length} onClick={()=>load(query.history.slice(0,-1))}>上一页</Button>
        <Button disabled={!data.next} onClick={()=>load([...query.history,data.next])}>下一页</Button>
        <span>第 {query.history.length+1} 页 · 版本 {data.revision}</span>
      </div>
      {!data.items.length&&<p>没有匹配项</p>}
      {data.items.map(item=><article key={item.id} className="iam-check-result">
        <div><Button size="small" onClick={()=>pick(resources?'resource':'action',item.id)}>选用</Button>{' '}
          {resources&&<><strong>{item.name} · {item.resource_type}</strong>{' '}
          <Button size="small" type="text" onClick={()=>setDetailId(item.id)}>详情</Button></>}</div>
        <code>{item.id}</code>
        {!resources&&Object.entries(item.resource_types??{}).map(([type,pattern])=>
          <div key={type}>{type}{item.required_types?.includes(type)?'（必需）':''} · <code>{String(pattern)}</code></div>)}
      </article>)}
    </>}
  </section>;
}
