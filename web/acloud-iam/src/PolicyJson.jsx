import React,{useMemo} from 'react';
import {policyJsonTokens} from './policy-json-tokens.mjs';
import './PolicyJson.css';

export function PolicyJson({source}){
  const tokens=useMemo(()=>policyJsonTokens(source),[source]);
  return <pre className="iam-policy-json" aria-label="策略 JSON 文档" tabIndex={0}><code>
    {tokens.map(({kind,value},i)=>kind?<span key={i} className={'iam-json-'+kind}>{value}</span>:value)}
  </code></pre>;
}
