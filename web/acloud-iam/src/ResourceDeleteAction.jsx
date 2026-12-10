import React,{useState} from 'react';
import '@arco-design/web-react/es/Modal/style/css.js';
import {Alert} from '@arco-design/web-react';
import {EscapeModal as Modal} from '@acloud/console-shell';
import {errorText} from './api.mjs';

const copy={
  policy:{title:'删除策略',hint:'请先解除关联这个策略的所有角色。删除策略不会删除角色。'},
  group:{title:'删除用户组',hint:'请先移除组员和角色授权。删除用户组不会删除个人用户。'},
  members:{title:'批量移出用户',hint:'仅移出当前用户组。用户本身、其他用户组及直接角色授权不受影响。'},
  member:{title:'移除组员',hint:'只移除此用户的组成员关系。其他用户组和直接角色授权不受影响。'},
};

export function ResourceDeleteAction({kind,entry,change,revision,submit,close,completed}){
  const [busy,setBusy]=useState(false);
  const [failure,setFailure]=useState(null);
  const removing=kind==='member'||kind==='members';
  const {title,hint}=copy[kind];
  async function confirm(){
    if(busy||revision==null||failure?.refreshRequired)return;
    setBusy(true);setFailure(null);
    try{await submit(change,revision);}
    catch(e){
      setFailure({message:errorText(e),refreshRequired:e.status===409||e.uncertain});
      return;
    }finally{setBusy(false);}
    close();
    completed?.();
  }
  return <Modal visible focusLock maskClosable={false} title={title}
    style={{maxWidth:'calc(100vw - 32px)'}}
    onCancel={()=>{if(!busy)close();}} onOk={confirm} confirmLoading={busy}
    okButtonProps={{status:'danger',disabled:revision==null||failure?.refreshRequired}}
    okText={removing?'确认移除':'确认删除'} cancelText="取消">
    {kind==='members'?<><p>将移出 {entry.users.length} 名用户：</p>
      <ul style={{maxHeight:160,overflow:'auto'}}>{entry.users.map(u=><li key={u.id}>{u.username}</li>)}</ul></>:
      <p><strong>{entry.username??entry.name}</strong></p>}
    {entry.arn&&<p className="scope-ownership-hint" style={{overflowWrap:'anywhere'}}>{entry.arn}</p>}
    <p>{hint}</p>
    {failure&&<Alert type="error" content={<>{failure.message}{failure.refreshRequired&&<p>请关闭窗口，刷新页面并确认当前状态后再操作。</p>}</>}/>}
  </Modal>;
}
