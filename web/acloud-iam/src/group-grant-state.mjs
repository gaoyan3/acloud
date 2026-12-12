export const MAX_GROUP_GRANT_ROLES=20;

// Account and system ownership do not broaden a project's binding scope.
export function groupGrantHint(accountGroup,mode,supportsBatch=false){
  const prefix=supportsBatch?'最多可选择 20 个角色，':'每次授予一个角色，';
  if(!accountGroup)return prefix+'仅在当前项目生效，具体权限由 IAM Policy 判定。';
  if(mode==='account')return prefix+'覆盖此账号的账号级资源及项目，具体权限由 IAM Policy 判定。';
  if(mode==='projects')return prefix+'只在所选项目生效。可选当前账号和系统级中允许在所选项目使用的角色；只选一个项目时，也可选该项目自己的角色。已有任一所选项目的直接绑定时，不再显示该角色。';
  return '先选择角色的生效范围。角色归属单独显示。';
}

// Selections survive search and paging, but only a current and compatible
// response may authorize submission of this exact set.
export function groupGrantCanSubmit({pending,target,selected,data}){
  return !pending&&Boolean(target&&selected?.size&&data?.revision!=null
    &&selected.size<=MAX_GROUP_GRANT_ROLES
    &&(selected.size===1||data.group_role_batch_supported===true)
    &&[...selected.values()].every(role=>role.revision===data.revision));
}
