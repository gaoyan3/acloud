// Present roles furnished by the backend for this account. A role's ability to
// operate in a particular project is decided by the backend on each request.
export function availableRoles(rolesByAccount, account, scope) {
  if(!account||!scope||(scope.id!==account.id&&scope.parent!==account.id)) return [];
  return rolesByAccount?.[account.id]??[];
}
