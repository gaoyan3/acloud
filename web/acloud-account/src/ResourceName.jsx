import React from 'react';

export function ResourceName({arn}){
  return arn?<code className="ac-account-arn" title={arn} data-testid="account-resource-name">{arn}</code>:<span>—</span>;
}
