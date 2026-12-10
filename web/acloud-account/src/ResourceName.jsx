import React,{useRef,useState} from 'react';
import {Button} from '@arco-design/web-react';
import {EscapeModal as Modal} from '@acloud/console-shell';
import '@arco-design/web-react/es/Modal/style/css.js';

export function ResourceName({arn}){
  const [open,setOpen]=useState(false),[notice,setNotice]=useState('');
  const field=useRef(null);
  if(!arn)return <span>—</span>;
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
  return <>
    <Button type="text" size="mini" className="ac-account-arn" title={arn} aria-label="查看资源名"
      onClick={()=>{setNotice('');setOpen(true);}}><code>{arn}</code></Button>
    {open&&<Modal visible focusLock title="资源名" maskClosable={false}
      onCancel={()=>setOpen(false)} footer={<>
        <Button onClick={copy}>复制 ARN</Button><Button type="primary" onClick={()=>setOpen(false)}>关闭</Button>
      </>}>
      <div className="ac-account-arn-detail" data-testid="iam-resource-name">
        <textarea readOnly rows={3} aria-label="资源名 ARN" ref={field} value={arn}/>
        {notice&&<span role="status">{notice}</span>}
      </div>
    </Modal>}
  </>;
}
