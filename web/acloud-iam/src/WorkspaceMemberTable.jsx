import React,{useEffect,useRef,useState} from 'react';
import {Alert,Avatar,Button,Empty,Menu,Table,Tag} from '@arco-design/web-react';
import {EscapeModal as Modal,EscapeDropdown as Dropdown} from '@acloud/console-shell';
import {IconMore} from '@arco-design/web-react/icon';
import './WorkspaceMemberTable.css';
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListSearch,IamListText,IamTableTextAction,iamResourceColumn,useIamColumnSettings} from './IamList.jsx';
import {api,errorText} from './api.mjs';
import {userPermissionHref,memberActionCapabilities} from './workspace.mjs';

export function WorkspaceMemberTable({scope,scopeKind,role,activeRole,refresh,onView,onMutate,toolbarActions}){
  const [text,setText]=useState('');
  const [query,setQuery]=useState('');
  const [limit,setLimit]=useState(IAM_LIST_PAGE_SIZE);
  const [trail,setTrail]=useState([null]);
  const [state,setState]=useState(null);
  const [failure,setFailure]=useState(null);
  const [busy,setBusy]=useState(false);
  const [retry,setRetry]=useState(0);
  const [dialog,setDialog]=useState(null);
  const [menu,setMenu]=useState(null);
  const menuRequest=useRef(null);
  const [compact,setCompact]=useState(()=>matchMedia('(max-width: 600px)').matches);
  useEffect(()=>{
    const media=matchMedia('(max-width: 600px)');
    const resize=()=>setCompact(media.matches);
    media.addEventListener('change',resize);
    resize();
    return()=>media.removeEventListener('change',resize);
  },[]);
  const [dialogError,setDialogError]=useState('');
  const cursor=trail.at(-1);
  const roleAccount=activeRole?.account;
  const key=JSON.stringify([scope,role,roleAccount,query,limit,cursor,refresh,retry]);
  const page=state?.key===key?state.data:null;
  const error=failure?.key===key?failure.message:null;
  useEffect(()=>{
    const abort=new AbortController();
    api('/scoped/workspace-members-page',{method:'POST',signal:abort.signal,body:JSON.stringify({
      scope,query,limit,cursor,...(role?{active_role:{account:roleAccount,role}}:{})
    })}).then(data=>{if(!abort.signal.aborted)setState({key,data});})
      .catch(e=>{if(!abort.signal.aborted)setFailure({key,message:e.status===403?'当前角色没有查看此范围用户列表的权限。':errorText(e)});});
    return()=>abort.abort();
  },[key]);
  useEffect(()=>()=>menuRequest.current?.abort(),[key]);
  function menuVisibility(u,visible){
    if(!visible){
      if(menuRequest.current?.user===u.id){menuRequest.current.abort();menuRequest.current=null;}
      setMenu(prev=>prev?.user===u.id?null:prev);
      return;
    }
    menuRequest.current?.abort();
    const abort=new AbortController();
    menuRequest.current={user:u.id,abort:()=>abort.abort()};
    setMenu({key,user:u.id,pending:true});
    api('/scoped/workspace-member-actions',{method:'POST',signal:abort.signal,body:JSON.stringify({
      scope,user:u.id,...(role?{active_role:{account:roleAccount,role}}:{})
    })}).then(data=>{if(!abort.signal.aborted)setMenu({key,user:u.id,data});})
      .catch(e=>{if(!abort.signal.aborted)setMenu({key,user:u.id,error:errorText(e)});});
  }
  async function confirm(){
    if(busy||!dialog?.change)return;
    setBusy(true);setDialogError('');
    try{await onMutate(dialog.change,dialog.revision);setDialog(null);}
    catch(e){
      if(e.status===409){setRetry(n=>n+1);setDialog(null);setFailure({key:'mutation',message:'用户数据已更新，请重新确认操作。'});}
      else setDialogError(errorText(e));
    }finally{setBusy(false);}
  }
  function moreActions(u,key){
    if(key==='manage'){onView(u);return;}
    setDialogError('');
    const revision=page?.revision;
    if(revision==null)return;
    if(key==='toggle')setDialog({
      title:u.disabled?'恢复此用户的账号访问？':'禁用此用户的账号访问？',user:u.username,revision,
      content:u.disabled?'恢复原有成员资格及角色。':'停止访问此账号及其所有项目，保留原有授权。',
      danger:!u.disabled,change:{kind:'set_account_access',account:scope,user:u.id,disabled:!u.disabled},
    });
    if(key==='account-remove')setDialog({title:'移除此用户的账号权限？',user:u.username,revision,
      content:'移除账号及其项目中的成员、组和角色关联，不删除个人用户。',
      danger:true,change:{kind:'remove_account_access',account:scope,user:u.id}});
    if(key==='project-remove')setDialog({title:'移除此用户的项目权限？',user:u.username,revision,
      content:'仅移除此项目中的成员资格及其直接关联，不删除个人用户。',
      danger:true,change:{kind:'remove_member',scope,user:u.id}});
  }
  const layout=useIamColumnSettings('用户',{username:'登录名',arn:'资源名',status:'状态'},!compact);
  const columns=[
    {title:'用户',dataIndex:'name',width:compact?undefined:168,render:(_,u)=>{
      const name=u.name||u.username;
      return <div className="iam-members-identity">
        <Avatar className="iam-members-avatar" shape="circle" aria-hidden="true" size={24}>
          {Array.from(name||'?')[0].toUpperCase()}
        </Avatar>
        <span className="iam-members-name">
          <IamTableTextAction href={userPermissionHref(scope,u.id,role)} title={compact?[name,u.username].filter(Boolean).join(' · '):name} onClick={event=>onView(u,event)}>{name}</IamTableTextAction>
        </span>
      </div>;
    }},
    ...(!compact?[{title:'登录名',dataIndex:'username',width:138,render:v=><IamListText value={v}/>},
      {...iamResourceColumn(),width:undefined}]:[]),
    {title:'状态',dataIndex:'status',width:compact?68:106,render:(_,u)=>
      <Tag size="small" bordered={false} color={u.disabled?'red':'green'}>{u.disabled?'已禁用':'正常'}</Tag>},
    {title:'操作',dataIndex:'actions',width:compact?60:116,align:'left',render:(_,u)=>{
      const current=menu?.key===key&&menu.user===u.id?menu:null;
      const {canToggle,canRemoveAccount,canRemoveProject}=memberActionCapabilities(scopeKind,current?.data??{});
      const canMutate=canToggle||canRemoveAccount||canRemoveProject;
      return <div className="iam-members-actions">
        {!compact&&<IamTableTextAction aria-label={'管理角色 '+u.username} href={userPermissionHref(scope,u.id,role)} onClick={event=>onView(u,event)}>管理角色</IamTableTextAction>}
        {(compact||scopeKind==='account'||u.direct_membership)&&<span className="iam-members-more">
          <Dropdown trigger="click" position="br" popupVisible={Boolean(current)} onVisibleChange={visible=>menuVisibility(u,visible)}
            droplist={<Menu onClickMenuItem={key=>moreActions(u,key)}>
              {compact&&<Menu.Item key="manage">管理角色</Menu.Item>}
              {current?.pending&&<Menu.Item key="loading" disabled>正在检查操作权限…</Menu.Item>}
              {current?.error&&<Menu.Item key="error" disabled>{current.error}</Menu.Item>}
              {!compact&&current?.data&&!canMutate&&<Menu.Item key="empty" disabled>没有可用操作</Menu.Item>}
              {canToggle&&<Menu.Item key="toggle">{u.disabled?'恢复访问':'禁用账号访问'}</Menu.Item>}
              {canRemoveAccount&&<Menu.Item key="account-remove" className="iam-members-danger">移除账号权限</Menu.Item>}
              {canRemoveProject&&<Menu.Item key="project-remove" className="iam-members-danger">移除项目成员</Menu.Item>}
            </Menu>}>
            <Button type="text" size="mini" icon={<IconMore/>} aria-label={'更多操作 '+u.username} disabled={busy}/>
          </Dropdown>
        </span>}
      </div>;
    }},
  ];
  const currentError=error??(failure?.key==='mutation'?failure.message:null);
  return <section className="iam-list-panel" aria-label="工作区用户列表">
    <IamListSearch name="搜索工作区用户" placeholder="搜索姓名或用户名" value={text}
      onChange={setText} onSearch={q=>{setQuery(q);setTrail([null]);}} refresh={()=>{setTrail([null]);setRetry(n=>n+1);}}
      refreshLabel="刷新用户" settings={layout.settings} actions={toolbarActions}/>
    {currentError&&<Alert className="iam-list-error" type="error" role="alert" content={currentError}
      action={<Button size="small" onClick={()=>{setFailure(null);setRetry(n=>n+1);}}>刷新</Button>}/>}
    <Table className="iam-list-table iam-members-table" size="small" tableLayoutFixed border={false} loading={!page&&!error}
      data={page?.items??[]} pagination={false} scroll={compact?undefined:{x:760}} rowKey="id" columns={layout.columns(columns)}
      noDataElement={<Empty description={query?'没有匹配的用户':'暂无用户'}/>}/>
    <IamListPager label="工作区用户分页" number={trail.length} count={page?.items.length}
      hasPage={Boolean(page)} hasNext={Boolean(page?.next_cursor)} limit={limit}
      onLimit={v=>{setLimit(v);setTrail([null]);}} onPrevious={()=>setTrail(t=>t.slice(0,-1))}
      onNext={()=>setTrail(t=>[...t,page.next_cursor])}/>
    {dialog&&<Modal visible title={dialog.title} onCancel={()=>{if(!busy)setDialog(null);}}
      closable={!busy} maskClosable={false} escToExit={!busy}
      focusLock onOk={confirm} confirmLoading={busy} cancelButtonProps={{disabled:busy}}
      okText={dialog.danger?'确认':'确定'} okButtonProps={{status:dialog.danger?'danger':'default'}}>
      <p><strong>{dialog.user}</strong></p><p>{dialog.content}</p>
      {dialogError&&<Alert type="error" role="alert" content={dialogError}/>}
    </Modal>}
  </section>;
}
