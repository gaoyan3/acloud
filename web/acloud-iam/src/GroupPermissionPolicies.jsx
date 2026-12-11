import React,{useState} from 'react';
import {Alert,Button,Tabs} from '@arco-design/web-react';
import {EscapeSelect as Select} from '@acloud/console-shell';
import {useItem,usePage} from './IamCatalogue.jsx';
import {IamListPager} from './IamList.jsx';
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
  const policy=page.items.find(p=>p.id===chosen)??page.items[0];
  return <section className="iam-group-policy-preview" aria-label={'角色关联策略 '+row.role_name}>
    {page.failure?<Alert type="error" content={page.failure} action={<Button size="mini" onClick={page.retry}>重试</Button>}/>:
      !page.result?<p role="status">正在加载角色关联策略…</p>:
      !policy?<p>没有可查看的关联策略。</p>:<>
        <div className="iam-group-policy-selector">
          <label>关联策略</label>
          <Select aria-label="选择要预览的策略" value={policy.id} onChange={setChosen}
            options={page.items.map(p=>({value:p.id,label:p.name+' · '+policyResourceName(p)}))}
            dropdownMenuClassName="iam-group-policy-options" renderFormat={()=>policy.name}/>
        </div>
        <p className="iam-group-policy-resource" aria-label="当前策略资源名"><code>{policyResourceName(policy)}</code></p>
        {policy.description&&<p className="scope-ownership-hint">{policy.description}</p>}
        <PolicyPreview key={policy.id} {...{workspace,policy,refresh}}/>
      </>}
    {(page.number>1||page.result?.next_cursor)&&<IamListPager label="策略预览分页" number={page.number} count={page.items.length}
      hasPage={Boolean(page.result)} hasNext={Boolean(page.result?.next_cursor)} onPrevious={page.previous} onNext={page.next}/>}
  </section>;
}
