export function catalogQuery(scope,activeRole,kind,prefix,cursor,resourceType=""){
  const type=kind==='resources'?resourceType.trim():'';
  return {scope,kind,prefix:prefix.trim(),limit:20,...(type?{resource_type:type}:{}),...(cursor?{cursor}:{}),...(activeRole?{active_role:activeRole}:{})};
}

export function resourceDetailQuery(scope,activeRole,id){
  return {scope,id,...(activeRole?{active_role:activeRole}:{})};
}

export function catalogWorkspace(kind,currentScope,activeRole,selected){
  const browse=kind==='resources'&&!activeRole;
  const valid=selected?.kind==='account'||selected?.kind==='project';
  const scope=browse&&valid&&selected.id?selected.id:currentScope;
  return {scope,browse,register:kind==='resources'&&scope===currentScope};
}

export function catalogWorkspaceLabel(workspace){
  const kind=workspace.kind==='project'?'项目':'账号';
  const name=workspace.name||workspace.id;
  return [kind,workspace.parent_name?workspace.parent_name+' / '+name:name].join(' · ');
}

export function registration(scope,fields){
  const id=fields.id.trim(),name=fields.name.trim(),resource_type=fields.resource_type.trim();
  if(!/^arn:[!-~]+$/.test(id)||id.length>600||/[?*]/.test(id)||id.startsWith('arn:acloud:iam:'))
    throw new Error('请输入精确的业务资源 ARN，不能包含通配符或使用 IAM 保留前缀。');
  if(!/^[a-z0-9_-]{1,48}$/.test(resource_type))throw new Error('类型限 1 至 48 位小写字母、数字、短横线或下划线。');
  if(!name||[...name].length>128)throw new Error('请填写 1 至 128 字的资源名称。');
  return {kind:'resource',scope,id,name,resource_type};
}
