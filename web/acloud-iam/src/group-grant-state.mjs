// Account and system ownership do not broaden a project's binding scope.
export function groupGrantHint(accountGroup,mode){
  if(!accountGroup)return '每次授予一个角色，仅在当前项目生效，具体权限由 IAM Policy 判定。';
  if(mode==='account')return '每次授予一个角色，覆盖此账号的账号级资源及项目，具体权限由 IAM Policy 判定。';
  if(mode==='projects')return '每次授予一个角色，只在所选项目生效。可选当前账号和系统级中允许在所选项目使用的角色；只选一个项目时，也可选该项目自己的角色。已有任一所选项目的直接绑定时，不再显示该角色。';
  return '先选择角色的生效范围。角色归属单独显示。';
}

// An old selection can survive searching or paging, but the current request
// must finish successfully at that revision before the dialog can submit it.
export function groupGrantCanSubmit({pending,target,selected,data}){
  return !pending&&Boolean(target&&selected&&data&&selected.revision!=null&&selected.revision===data.revision);
}
