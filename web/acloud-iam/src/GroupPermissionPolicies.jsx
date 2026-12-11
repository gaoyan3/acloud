import React,{useState} from 'react';
import {Alert,Button,Table,Tabs} from '@arco-design/web-react';
import {EscapeModal as Modal} from '@acloud/console-shell';
import {useItem,usePage} from './IamCatalogue.jsx';
import {IamListPager,IamListText} from './IamList.jsx';
import {PolicyRules} from './PolicyDetails.jsx';
import {PolicyJson} from './PolicyJson.jsx';
import {formatPolicyJson} from './policy-json-tokens.mjs';

const policyResourceName=p=>p.arn||p.id;

function PolicyPreview({workspace,policy,refresh}){
  const {item,error}=useItem(workspace,'policy',policy.id,policy.view??null,refresh);
  const [tab,setTab]=useState('json');
  const [copied,setCopied]=useState(false);
  if(error)return <Alert type="error" content={error}/>;
  if(!item)return <p role="status">正在加载策略…</p>;
  const json=item.document?formatPolicyJson(item.document):item.document;
  return <Tabs activeTab={tab} onChange={setTab} type="capsule" lazyload>
    <Tabs.TabPane key="json" title="策略 JSON">
      {json?<div className="iam-group-policy-json">
        <Button size="mini" onClick={async()=>{
          try{await navigator.clipboard.writeText(json);setCopied(true);}catch{setCopied(false);}
        }}>{copied?'已复制':'复制 JSON'}</Button>
        <PolicyJson source={json}/>
      </div>:<p>没有可查看的策略文档。</p>}
    </Tabs.TabPane>
    <Tabs.TabPane key="summary" title="权限摘要"><PolicyRules document={item.document} showRaw={false}/></Tabs.TabPane>
  </Tabs>;
}

export function GroupPermissionPolicies({row,activeRole,refresh}){
  const workspace={scope:row.scope,all_projects:false,active_role:activeRole};
  const page=usePage(workspace,'policy',{linkedRole:row.role,refresh});
  const [chosen,setChosen]=useState(null);
  const policy=page.items.find(p=>p.id===chosen);
  return <section className="iam-group-policy-preview" aria-label={'角色关联策略 '+row.role_name}>
    {page.failure?<Alert type="error" content={page.failure} action={<Button size="mini" onClick={page.retry}>重试</Button>}/>:
      !page.result?<p role="status">正在加载角色关联策略…</p>:
      !page.items.length?<p>没有可查看的关联策略。</p>:
      <Table className="iam-list-table" tableLayoutFixed size="small" border={false}
        data={page.items} pagination={false} rowKey="id" scroll={{x:620}} columns={[
          {title:'策略名称',dataIndex:'name',width:210,render:value=><IamListText value={value}/>},
          {title:'资源名',dataIndex:'arn',render:(_,p)=><code className="iam-group-policy-arn">{policyResourceName(p)}</code>},
          {title:'操作',width:110,align:'right',render:(_,p)=><Button type="text" size="small"
            aria-label={'查看策略详情 '+p.name} onClick={()=>setChosen(p.id)}>查看详情</Button>},
        ]}/>}
    {(page.number>1||page.result?.next_cursor)&&<IamListPager label="关联策略分页" number={page.number} count={page.items.length}
      hasPage={Boolean(page.result)} hasNext={Boolean(page.result?.next_cursor)} onPrevious={page.previous} onNext={page.next}/>}
    {policy&&<Modal visible focusLock title={'策略详情 · '+policy.name} onCancel={()=>setChosen(null)}
      footer={<Button onClick={()=>setChosen(null)}>关闭</Button>}>
      <p className="iam-group-policy-resource" aria-label="当前策略资源名"><code>{policyResourceName(policy)}</code></p>
      {policy.description&&<p className="scope-ownership-hint">{policy.description}</p>}
      <PolicyPreview key={policy.id} {...{workspace,policy,refresh}}/>
    </Modal>}
  </section>;
}
