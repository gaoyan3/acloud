export const verdicts={
  allow:'允许',explicit_deny:'显式拒绝',implicit_deny:'默认拒绝',
  indeterminate:'无法判定',stale:'版本过期',cancelled:'判定取消'
};
export const reasons={
  allowed:'存在有效的允许策略。',
  explicit_deny:'适用策略中有显式拒绝，优先于允许。',
  no_workspace_access:'该用户没有目标工作区的访问资格，请检查成员关系和账号状态。',
  no_binding:'该用户在此资源范围内没有适用的角色绑定。',
  no_policy:'适用角色没有可用的关联策略。',
  no_matching_allow:'没有策略允许该动作与资源组合，请检查动作、资源和条件。'
};

export function checkRequest({user,action,resource},activeRole,explain){
  const input={action:action.trim()};
  if(!input.action||!resource.trim())throw new Error('请填写操作和资源 ARN。');
  if(activeRole&&(user.trim()||explain))throw new Error('请先切换到全部角色。');
  if(user.trim())input.user=user.trim();
  if(explain)return ['/scoped/explain',{...input,resource:resource.trim()}];
  return ['/scoped/check',{...input,resources:[resource.trim()],...(activeRole?{active_role:activeRole}:{})}];
}
