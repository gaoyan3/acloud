import React,{useEffect,useState} from 'react';
import '@arco-design/web-react/es/Tabs/style/css.js';
import {Alert,Button,Card,Empty,Form,Input,Table,Tabs,Tag} from '@arco-design/web-react';
import {IconFile,IconSafe} from '@arco-design/web-react/icon';
import {api,errorText} from './api.mjs';
import {PolicyRules} from './PolicyDetails.jsx';
import {PolicyJson} from './PolicyJson.jsx';
import {formatPolicyJson} from './policy-json-tokens.mjs';
import {LinkedPolicyTable} from './LinkedPolicyTable.jsx';
import {ResourceName} from './ResourceName.jsx';
import {RolePolicyHistory} from './RolePolicyHistory.jsx';
import {groupOwnerLabel} from './GrantScopeForm.jsx';
import './CatalogueDetail.css';

import {IAM_LIST_PAGE_SIZE,IamListPager,IamListSearch,IamListText,IamTableTextAction,iamResourceColumn,useIamColumnSettings} from './IamList.jsx';

const post=(path,body,signal)=>api('/scoped/'+path,{method:'POST',body:JSON.stringify(body),signal});

export function usePage(workspace,kind,{refresh=0,linkedRole=null,view=null,initialLimit=IAM_LIST_PAGE_SIZE,target=null,relation=null,enabled=true,projectOnly=false,initialPage=null}={}){
  const [text,setText]=useState(initialPage?.text??'');
  const [search,setSearch]=useState(initialPage?.search??'');
  const [limit,setLimit]=useState(initialPage?.limit??initialLimit);
  const [trail,setTrail]=useState(initialPage?.trail??[null]);
  const [data,setData]=useState(null);
  const [error,setError]=useState(null);
  const [attempt,retry]=useState(0);
  const cursor=trail[trail.length-1];
  const endpoint=relation?'catalog-relations-page':'catalog-page';
  const payload=JSON.stringify(relation
    ?{workspace,kind,id:target,view,relation,query:search,limit,cursor}
    :{workspace,kind,search,limit,cursor,linked_role:linkedRole,view,...(projectOnly?{project_only:true}:{})});
  const requestKey=JSON.stringify([payload,refresh,attempt]);
  useEffect(()=>{
    if(!enabled)return;
    const ctrl=new AbortController();
    api('/scoped/'+endpoint,{method:'POST',body:payload,signal:ctrl.signal})
      .then(result=>{if(!ctrl.signal.aborted){setError(null);setData({key:requestKey,result});}})
      .catch(e=>{if(!ctrl.signal.aborted)setError({key:requestKey,message:errorText(e)});});
    return()=>ctrl.abort();
  },[requestKey,payload,enabled,endpoint]);
  const result=data?.key===requestKey?data.result:null;
  const failure=error?.key===requestKey?error.message:'';
  return {text,setText,search,limit,snapshot:{text,search,limit,trail},result,failure,items:result?.items??[],
    applySearch:(query)=>{setTrail([null]);setSearch(query);if(search===query)retry(n=>n+1);},
    size:(value)=>{setLimit(value);setTrail([null]);}, retry:()=>retry(n=>n+1),
    number:trail.length,previous:()=>setTrail(t=>t.slice(0,-1)),
    next:()=>{if(result?.next_cursor)setTrail(t=>[...t,result.next_cursor]);}};
}

function ErrorState({page}){
  return <Alert type="error" content={<>{page.failure} <Button size="mini" onClick={page.retry}>重试</Button></>}/>;
}

export function useItem(workspace,kind,id,view,attempt=0){
  const [data,setData]=useState(null);
  const [error,setError]=useState(null);
  const payload=JSON.stringify({workspace,kind,id,view});
  const key=JSON.stringify([payload,attempt]);
  useEffect(()=>{
    const ctrl=new AbortController();
    if(id)post('catalog-item',JSON.parse(payload),ctrl.signal)
      .then(data=>{if(!ctrl.signal.aborted)setData({key,item:data.item,revision:data.revision});})
      .catch(e=>{if(!ctrl.signal.aborted)setError({key,message:errorText(e)});});
    return()=>ctrl.abort();
  },[payload,id,key]);
  return {item:data?.key===key?data.item:null,revision:data?.key===key?data.revision:null,error:error?.key===key?error.message:''};
}

function LinkedPolicies({workspace,role,refresh,policyHref,onPolicyClick,initialPage,showOwner,actions,onPolicyDetach}){
  const page=usePage(workspace,'policy',{linkedRole:role.id,view:role.view,refresh,initialLimit:IAM_LIST_PAGE_SIZE,initialPage});
  return <section className="iam-list-panel" aria-label="关联策略列表">
      <IamListSearch name="搜索关联策略" placeholder="搜索策略名称或 ID" value={page.text}
        onChange={page.setText} onSearch={page.applySearch} actions={actions}/>
      {page.failure?<div className="iam-list-error"><ErrorState page={page}/></div>:
        <LinkedPolicyTable items={page.items} loading={!page.result} showOwner={showOwner}
          policyHref={policyHref} onPolicyClick={event=>onPolicyClick(event,page.snapshot)}
          actions={onPolicyDetach?p=>!p.managed&&<IamTableTextAction
            aria-label={'解除关联 '+p.name} style={{'--iam-action-color':'rgb(var(--danger-6))'}}
            onClick={()=>onPolicyDetach(role,p,page.result.revision)}>解除关联</IamTableTextAction>:undefined}/>}
      <IamListPager label="关联策略分页" number={page.number} count={page.items.length} hasPage={Boolean(page.result)}
        hasNext={Boolean(page.result?.next_cursor)} limit={page.limit} limitLabel="关联策略每页条数"
        onLimit={page.size} onPrevious={page.previous} onNext={page.next}/>
  </section>;
}

const relationLabels={users:'用户',groups:'用户组',roles:'角色'};

function CatalogueRelations({workspace,kind,item,relation,refresh,enabled,actions,onRevoke}){
  const page=usePage(workspace,kind,{target:item.id,view:item.view,relation,refresh,enabled});
  const label=relationLabels[relation];
  const isRole=relation==='roles';
  return <section className="iam-list-panel" aria-label={'关联'+label+'列表'}>
    <IamListSearch name={'搜索关联'+label} placeholder={'搜索'+label+'名称或 ID'} value={page.text}
      onChange={page.setText} onSearch={page.applySearch} actions={actions}/>
    {page.failure?<div className="iam-list-error"><ErrorState page={page}/></div>:
      <Table className="iam-list-table" tableLayoutFixed data={page.items} columns={[
        {title:label+'名称',dataIndex:'name',render:v=><IamListText value={v}/>},
        iamResourceColumn(265),
        ...(relation==='groups'?[{title:'归属范围',dataIndex:'owner_kind',width:170,
          render:(_,row)=><IamListText value={groupOwnerLabel(row)}/>}]:[]),
        {title:isRole?'归属范围':'生效范围',dataIndex:'scope_name',render:(value,row)=><IamListText value={row.all_projects?'全部项目（*） · '+(value||row.scope):value||row.scope}/>},
        ...(onRevoke?[{title:'操作',width:96,align:'right',render:(_,row)=>row.can_revoke===true?<IamTableTextAction
          aria-label={'撤销授权 '+row.name} style={{'--iam-action-color':'rgb(var(--danger-6))'}}
          onClick={()=>onRevoke(relation==='groups'?'group':'user',item,row,page.result.revision)}>撤销授权</IamTableTextAction>:null}]:[]),
      ]} pagination={false} rowKey={row=>JSON.stringify([row.scope,row.id,Boolean(row.all_projects)])} border={false} size="small"
        scroll={{x:relation==='groups'?740:570}} loading={!page.result} noDataElement={<Empty description={'当前没有可查看的关联'+label+'。'}/>}/>}
    <IamListPager label={'关联'+label+'分页'} number={page.number} count={page.items.length}
      hasPage={Boolean(page.result)} hasNext={Boolean(page.result?.next_cursor)} limit={page.limit}
      limitLabel={'关联'+label+'每页条数'} onLimit={page.size} onPrevious={page.previous} onNext={page.next}/>
  </section>;
}

function CatalogueDetailTabs({workspace,kind,item,showOwner,refresh,policyHref,onPolicyClick,initialPage,actions,onPolicyDetach,onSubjectRevoke,relationActions,localTab,setTab,historyOpen,onHistoryOpen}){
  const role=kind==='role';
  const main=role?'policies':'document';
  const historyTab="policy_history";
  const tab=role&&historyOpen?historyTab:localTab;
  function changeTab(next){
    if(next===historyTab){onHistoryOpen?.(true);return;}
    setTab(next);
    if(historyOpen)onHistoryOpen?.(false);
  }
  return <Tabs className="iam-catalogue-detail-tabs" activeTab={tab} onChange={changeTab} lazyload>
    <Tabs.TabPane key={main} title={role?'关联策略':'策略内容'}>
      {role?<LinkedPolicies workspace={workspace} role={item} showOwner={showOwner} refresh={refresh}
        policyHref={policyHref} onPolicyClick={onPolicyClick} initialPage={initialPage} actions={tab===main?actions:null} onPolicyDetach={tab===main?onPolicyDetach:null}/>:
        <PolicyRules document={item.document} scopedResourceLabel actions={tab===main?actions:null}/>}
    </Tabs.TabPane>
    {!role&&<Tabs.TabPane key="json" title="策略 JSON">
      {tab==='json'&&(item.document?.trim()?<PolicyJson source={formatPolicyJson(item.document)}/>:<p role="status">当前没有可查看的策略文档。</p>)}
    </Tabs.TabPane>}
    {(role?['users','groups']:['roles']).map(relation=>
      <Tabs.TabPane key={relation} title={'关联'+relationLabels[relation]}>
        <CatalogueRelations workspace={workspace} kind={kind} item={item} relation={relation}
          refresh={refresh} enabled={tab===relation} actions={tab===relation?relationActions?.(relation):null}
          onRevoke={role&&tab===relation?onSubjectRevoke:null}/>
      </Tabs.TabPane>)}
    {role&&onHistoryOpen&&<Tabs.TabPane key={historyTab} title="策略变更记录">
      {tab===historyTab&&<RolePolicyHistory scope={item.owner} role={item.id}
        activeRole={workspace.active_role} refresh={refresh}/>}
    </Tabs.TabPane>}
  </Tabs>;
}

const grantLevelLabels={
  system:['系统级','该模板用于系统级授权。'],
  account:['账号级','每条授权覆盖绑定的账号及其下项目。'],
  project:['项目级','每条授权只覆盖绑定的项目，不覆盖其所属账号或其他项目。'],
};

function DetailScope({item,kind,showOwner}){
  const level=Object.hasOwn(grantLevelLabels,item.required_grant_level)?grantLevelLabels[item.required_grant_level]:null;
  return <dl className="iam-detail-scope" aria-label="归属与授权范围">
    <div><dt>{kind==='policy'?'策略归属':'角色归属'}</dt><dd>{showOwner(item)}</dd></div>
    <div><dt>{level?'适用授权级别':'授权范围'}</dt><dd>
      {level?<><Tag color="arcoblue">{level[0]}</Tag> <span>{level[1]}</span></>:
        <span>由角色的实际授权绑定决定，与当前浏览范围无关。</span>}
    </dd></div>
    {item.arn&&<div><dt>资源名</dt><dd><code className="iam-detail-arn">{item.arn}</code></dd></div>}
    {item.description&&<div><dt>说明</dt><dd>{item.description}</dd></div>}
  </dl>;
}

export function PagedPolicyDetail({workspace,kind,id,view,showOwner,refresh,showName=false,policyHref,onPolicyClick,initialPage,onRoleAction,onPolicyDetach,onSubjectGrant,onSubjectRevoke,onMetadata,onDelete,historyOpen,onHistoryOpen}){
  const [localTab,setTab]=useState(kind==='role'?'policies':'document');
  const {item,revision,error}=useItem(workspace,kind,id,view,refresh);
  const roleActions=kind==='role'&&item&&!item.metadata_protected&&(onMetadata||onRoleAction)?<>
    {onMetadata&&<Button type="outline" onClick={()=>onMetadata(item)}>编辑</Button>}
    {onRoleAction&&<>
      <Button type="primary" onClick={()=>onRoleAction('attach',item,revision)}>关联策略</Button>
      <Button type="text" status="danger" aria-label={'删除角色 '+item.name}
        onClick={()=>onRoleAction('delete',item,revision)}>删除</Button>
    </>}
  </>:null;
  const policyActions=kind==='policy'&&item&&!item.metadata_protected&&(onMetadata||onDelete)?<>
    {onMetadata&&<Button type="outline" onClick={()=>onMetadata(item)}>编辑</Button>}
    {onDelete&&<Button type="text" status="danger" aria-label={'删除策略 '+item.name}
      onClick={()=>onDelete(item,revision)}>删除</Button>}
  </>:null;
  return <div className="scope-section policy-inspector" data-testid={kind==='role'?'role-policy-details':'policy-details'}>
    {error?<Alert type="error" content={error}/>:!item?<p role="status">正在加载详情…</p>:<>
      <section className="iam-catalogue-summary" aria-label={kind==='role'?'角色基本信息':'策略基本信息'}>
        {showName&&<h2 className="iam-catalogue-object-name">{item.name}</h2>}
        <DetailScope item={item} kind={kind} showOwner={showOwner}/>
      </section>
      <CatalogueDetailTabs key={JSON.stringify([workspace,kind,item.id,item.view])} workspace={workspace}
        kind={kind} item={item} showOwner={showOwner} refresh={refresh}
        policyHref={policyHref} onPolicyClick={onPolicyClick} initialPage={initialPage} actions={roleActions||policyActions}
        onSubjectRevoke={onSubjectRevoke}
        onPolicyDetach={kind==='role'&&!item.metadata_protected&&!item.managed?onPolicyDetach:null}
        relationActions={kind==='role'&&onSubjectGrant?relation=><Button type="primary"
          onClick={()=>onSubjectGrant(relation==='groups'?'group':'user',item)}>
          {relation==='groups'?'授权用户组':'授权用户'}
        </Button>:undefined}
        localTab={localTab} setTab={setTab} historyOpen={historyOpen} onHistoryOpen={onHistoryOpen}/>
    </>}
  </div>;
}

export function IamCatalogue({workspace,kind,showOwner,onEdit,onMetadata,roleHref,policyHref,follow,refresh,projectOnly=false,onRoleAction,onDelete,toolbarActions}){
  const label=kind==='role'?'角色':'策略';
  const page=usePage(workspace,kind,{refresh,initialLimit:IAM_LIST_PAGE_SIZE,projectOnly});
  const layout=useIamColumnSettings(label,{arn:'资源名',description:'说明',owner:'实际归属',reusable:'下级可引用'});
  const common=[
    {title:label,dataIndex:'name',render:(v,e)=><span className="iam-list-kind">
      <span className="iam-list-kind-icon" aria-hidden="true">{kind==='role'?<IconSafe/>:<IconFile/>}</span>
      {kind==='role'?<IamTableTextAction title={v} href={roleHref(e)} onClick={follow}>{v}</IamTableTextAction>
        :<IamTableTextAction title={v} aria-label={'查看策略 '+v} href={policyHref(e)} onClick={follow}>{v}</IamTableTextAction>}</span>},
    iamResourceColumn(),
    {title:'说明',dataIndex:'description',render:v=><IamListText value={v}/>},
    {title:'实际归属',dataIndex:'owner',render:(_,e)=>showOwner(e)},
    {title:'下级可引用',dataIndex:'reusable',render:(_,e)=><Tag color={e.reusable?'green':'orange'} bordered={false} className="iam-reference-state">
      <span aria-hidden="true"/>{e.reusable?'允许':'不允许'}</Tag>,width:105},
  ];
  const actions=kind==='role'?onRoleAction||onMetadata||onEdit:onMetadata||onDelete;
  const columns=!actions?common:kind==='role'?[...common,
    {title:'操作',dataIndex:'actions',width:projectOnly?188:242,align:'left',render:(_,e)=><div className="iam-list-row-actions">
      {onMetadata&&!e.metadata_protected&&<IamTableTextAction aria-label={'编辑角色 '+e.name} onClick={()=>onMetadata(e)}>编辑</IamTableTextAction>}
      {onEdit&&<IamTableTextAction aria-label={'管理策略 '+e.name} onClick={()=>onEdit(e)}>管理策略</IamTableTextAction>}
      {onRoleAction&&!e.metadata_protected&&<>
        <IamTableTextAction aria-label={'新增授权 '+e.name}
          onClick={()=>onRoleAction('attach',e,page.result?.revision)}>新增授权</IamTableTextAction>
        <IamTableTextAction style={{'--iam-action-color':'rgb(var(--danger-6,245,63,63))'}} aria-label={'删除角色 '+e.name}
          onClick={()=>onRoleAction('delete',e,page.result?.revision)}>删除</IamTableTextAction>
      </>}
    </div>},
  ]:[...common,{title:'操作',dataIndex:'actions',width:132,align:'left',render:(_,e)=><div className="iam-list-row-actions">
    {!e.metadata_protected&&onMetadata&&<IamTableTextAction aria-label={'编辑策略 '+e.name} onClick={()=>onMetadata(e)}>编辑</IamTableTextAction>}
    {!e.metadata_protected&&onDelete&&<IamTableTextAction style={{'--iam-action-color':'rgb(var(--danger-6,245,63,63))'}}
      aria-label={'删除策略 '+e.name} onClick={()=>onDelete(e,page.result?.revision)}>删除</IamTableTextAction>}
  </div>}];
  return <section className="iam-list-panel" aria-label={label+'列表'}>
    <IamListSearch name={'搜索'+label} placeholder={'搜索'+label+'名称或 ID'} value={page.text}
      onChange={page.setText} onSearch={page.applySearch} refresh={()=>page.applySearch(page.search)}
      refreshLabel={'刷新'+label} settings={layout.settings} actions={toolbarActions}/>
    {page.failure&&<div className="iam-list-error"><ErrorState page={page}/></div>}
    <Table className="iam-list-table" tableLayoutFixed data={page.items} columns={layout.columns(columns)} pagination={false} rowKey="id" border={false} size="small"
      scroll={{x:kind==='role'?(projectOnly&&!onEdit&&!onMetadata?960:1094):920}} loading={!page.result&&!page.failure} noDataElement={<Empty description="暂无记录"/>}/>
    <IamListPager label={label+'分页'} number={page.number} hasPage={Boolean(page.result)} hasNext={Boolean(page.result?.next_cursor)}
      count={page.items.length} limit={page.limit} limitLabel={label+'每页条数'} onLimit={page.size}
      onPrevious={page.previous} onNext={page.next}/>
  </section>;
}

export function CatalogueMetadataEditor({workspace,kind,id,view,save,close}){
  const [attempt,setAttempt]=useState(0);
  const [busy,setBusy]=useState(false);
  const [failure,setFailure]=useState(null);
  const {item,revision,error}=useItem(workspace,kind,id,view,attempt);
  const policy=kind==='policy';
  async function write(fields){
    if(!item||busy||!revision)return;
    const edit={kind:policy?'edit_policy':'edit_role',[kind]:item.id,
      name:fields.name,description:fields.description??''};
    if(policy)edit.document_json=fields.document_json;
    setBusy(true);setFailure(null);
    try{
      await save(edit,revision);
      close('已更新'+(policy?'策略':'角色'));
    }catch(e){
      setFailure({stale:e.status===409,text:e.status===409?'当前版本已变化，未保存。请保留草稿，重新加载最新版本后再提交。':errorText(e)});
    }finally{setBusy(false);}
  }
  return <Card className="scope-form" data-testid={'edit-'+kind+'-metadata'}>
    {error?<Alert type="error" content={error}/>:!item?<p role="status">正在加载详情…</p>:
    item.metadata_protected?<Alert type="warning" content="内置对象由系统维护，不可修改。"/>:
    <Form key={revision} layout="vertical" initialValues={{name:item.name,description:item.description,document_json:item.document}}
      onSubmit={write}>
      <p className="scope-ownership-hint">{policy?'策略正文更新后会影响已关联此策略的角色。':'修改名称和说明不会改变角色绑定或关联策略。'}</p>
      <ResourceName arn={item.arn}/>
      <div className="scope-fields">
        <Form.Item label="名称" field="name" rules={[{required:true,message:'请输入名称'}]}><Input name="name" maxLength={128}/></Form.Item>
        <Form.Item label="说明" field="description" className="scope-wide"><Input.TextArea name="description" maxLength={500}/></Form.Item>
        {policy&&<Form.Item label="IAM 策略 JSON" field="document_json" className="scope-wide" rules={[{required:true,message:'请输入策略 JSON'}]}>
          <Input.TextArea name="document_json" rows={8}/>
        </Form.Item>}
      </div>
      {failure&&<Alert type="error" content={failure.text}/>}
      <div className="scope-actions"><Button type="primary" htmlType="submit" loading={busy} disabled={failure?.stale}>保存</Button>
        {failure?.stale&&<Button onClick={()=>{setFailure(null);setAttempt(n=>n+1);}}>加载最新版本</Button>}
        <Button onClick={()=>close()}>取消</Button>
      </div>
    </Form>}
    {(error||item?.metadata_protected)&&<Button onClick={()=>close()}>返回</Button>}
  </Card>;
}
