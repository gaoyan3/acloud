import React from 'react';
import {Table,Tag} from '@arco-design/web-react';
import {IamListToolbar} from './IamList.jsx';
import {readPolicyStatements} from './policy-statements.mjs';

function Selector({value,kind,scoped=false}){
  if(value.kind==='absent')return <span className="policy-muted">未指定</span>;
  if(value.kind==='invalid')return <span>无法解析，请查看「策略 JSON」标签页</span>;
  const isAction=kind==='动作';
  return <>
    <small>{value.kind==='exclude'?(isAction?'除以下动作外':'除以下资源外'):value.values.length===1&&value.values[0]==='*'?(scoped?'授权范围内的所有'+kind:'所有'+kind):'匹配下列'+kind}</small>
    <ul>{value.values.map((x,i)=><li key={i}><code>{x}</code></li>)}</ul>
  </>;
}
const RuleTable=React.forwardRef(function RuleTable(props,ref){
  return <table {...props} ref={ref} aria-label="策略规则"/>;
});

export function PolicyRules({document,scopedResourceLabel=false,actions}){
  const model=readPolicyStatements(document);
  const message=model.state==='invalid'?'无法解析策略规则，请查看「策略 JSON」标签页。':
    model.state==='missing'?'当前没有可查看的策略文档。':model.rules.length===0?'此策略没有规则。':null;
  const columns=[
    {title:'规则',dataIndex:'number',width:88,render:(v,r)=><><strong>#{v}</strong>{r.sid&&<code className="policy-sid">{r.sid}</code>}</>},
    {title:'效果',dataIndex:'effect',width:104,render:(v,r)=><>
      {v?<Tag color={v==='Deny'?'red':'green'}>{v==='Deny'?'拒绝':'允许'}</Tag>:<span>未知</span>}
      {r.principal&&<details><summary>{r.principal.label}</summary><code>{r.principal.text}</code></details>}
    </>},
    {title:'动作',dataIndex:'actions',render:v=><Selector value={v} kind="动作"/>},
    {title:'资源',dataIndex:'resources',render:v=><Selector value={v} kind="资源" scoped={scopedResourceLabel}/>},
    {title:'生效条件',dataIndex:'conditions',render:v=>v.length?<details><summary>{v.length} 组条件</summary>
      {v.map(g=><dl key={g.operator}><dt><code>{g.operator}</code></dt>
        {g.entries.map(([k,value])=><dd key={k}>{k&&<strong>{k}： </strong>}<code>{value}</code></dd>)}</dl>)}
    </details>:<span className="policy-muted">无条件</span>},
  ];
  return <section className="iam-list-panel" aria-label="策略内容">
    {(actions||!message)&&<IamListToolbar actions={actions}>
      {!message&&<p className="iam-policy-rule-note">{model.rules.length} 条规则 · 符合条件时，明确拒绝优先于允许。单条策略不代表用户的最终权限。</p>}
    </IamListToolbar>}
    {message?<p className="iam-policy-rule-empty" role="status">{message}</p>:
      <Table className="iam-list-table iam-policy-rules-table" components={{table:RuleTable}}
        data={model.rules} columns={columns} rowKey="number" border={false} pagination={false}
        size="small" tableLayoutFixed scroll={{x:650}}/>}
  </section>;
}
