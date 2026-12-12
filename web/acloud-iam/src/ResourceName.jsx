import React from 'react';

export function ResourceName({arn,inline=false}){
  if(inline)return arn?<code className="iam-list-arn" title={arn} data-testid="iam-resource-name">{arn}</code>:
    <span className="iam-list-muted">—</span>;
  if(!arn)return null;
  return <div className="iam-form-arn"><span>资源名</span><code data-testid="iam-resource-name">{arn}</code></div>;
}
