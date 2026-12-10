import React from 'react';
import {Tag} from '@arco-design/web-react';
import {readPolicyStatements} from './policy-statements.mjs';
import {PolicyJson} from './PolicyJson.jsx';

function Selector({value,kind,scoped=false,jsonLabel}){
  if(value.kind==='absent')return <span className="policy-muted">未指定</span>;
  if(value.kind==='invalid')return <span>无法解析，请查看{jsonLabel}</span>;
  const isAction=kind==='动作';
  return <>
    <small>{value.kind==='exclude'?(isAction?'除以下动作外':'除以下资源外'):value.values.length===1&&value.values[0]==='*'?(scoped?'授权范围内的所有'+kind:'所有'+kind):'匹配下列'+kind}</small>
    <ul>{value.values.map((x,i)=><li key={i}><code>{x}</code></li>)}</ul>
  </>;
}
export function PolicyRules({document,scopedResourceLabel=false,showRaw=true}){
  const model=readPolicyStatements(document);
  const jsonLabel=showRaw?'原始 JSON':'「策略 JSON」标签页';
  return <div className="policy-rules">
    {model.state==='invalid'?<p role="status">无法解析策略规则，请查看{jsonLabel}。</p>:
     model.state==='missing'?<p role="status">当前没有可查看的策略文档。</p>:
     model.rules.length===0?<p role="status">此策略没有规则。</p>:<>
      <p className="policy-muted">{model.rules.length} 条规则 · 符合条件时，明确拒绝优先于允许。单条策略不代表用户的最终权限。</p>
      <div className="scope-table policy-rule-scroll" tabIndex={0} aria-label="策略规则">
        <table aria-label="策略规则">
          <thead><tr>{['规则','效果','动作','资源','生效条件'].map(t=><th key={t} scope="col">{t}</th>)}</tr></thead>
          <tbody>{model.rules.map(r=><tr key={r.number}>
            <td><strong>#{r.number}</strong>{r.sid&&<code className="policy-sid">{r.sid}</code>}</td>
            <td>{r.effect?<Tag color={r.effect==='Deny'?'red':'green'}>{r.effect==='Deny'?'拒绝':'允许'}</Tag>:<span>未知</span>}
              {r.principal&&<details><summary>{r.principal.label}</summary><code>{r.principal.text}</code></details>}</td>
            <td><Selector value={r.actions} kind="动作" jsonLabel={jsonLabel}/></td><td><Selector value={r.resources} kind="资源" scoped={scopedResourceLabel} jsonLabel={jsonLabel}/></td>
            <td>{r.conditions.length?<details><summary>{r.conditions.length} 组条件</summary>
              {r.conditions.map(g=><dl key={g.operator}><dt><code>{g.operator}</code></dt>
                {g.entries.map(([k,v])=><dd key={k}>{k&&<strong>{k}： </strong>}<code>{v}</code></dd>)}</dl>)}
            </details>:<span className="policy-muted">无条件</span>}</td>
          </tr>)}</tbody>
        </table>
      </div>
    </>}
    {showRaw&&typeof document==='string'&&document.trim()&&<details className="policy-raw">
      <summary>原始 JSON{model.version?' · '+model.version:''}</summary><PolicyJson source={document}/>
    </details>}
  </div>;
}
