import React,{useRef,useState} from 'react';
import {Button} from '@arco-design/web-react';

export function ResourceName({arn,initiallyOpen}){
  const [notice,setNotice]=useState('');
  const field=useRef(null);
  if(!arn)return null;
  async function copy(){
    try{
      if(!navigator.clipboard?.writeText)throw new Error('clipboard unavailable');
      await navigator.clipboard.writeText(arn);
      setNotice('已复制');
    }catch{
      field.current?.focus();
      field.current?.select();
      setNotice('已选中，请手动复制');
    }
  }
  return <details className="scope-arn" open={initiallyOpen} data-testid="iam-resource-name">
    <summary>资源名</summary>
    <textarea readOnly rows={2} aria-label="资源名 ARN" ref={field} value={arn}/>
    <Button size="small" onClick={copy}>复制 ARN</Button>
    {notice&&<span role="status">{notice}</span>}
  </details>;
}
