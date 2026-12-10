// The audit API returns exact scopes. Use visible catalog names only for the
// exact same scope, never for historical or mismatched rows from other scopes.
export function grantAuditScopeLabel(row, scope) {
  const id = row?.scope;
  if (typeof id !== 'string' || !id) return '—';
  if (id === 'system') return '系统级';
  const parts = /^a\/[^/]+(?:\/[^/]+)?$/.test(id) ? id.split('/') : [];
  const kind = parts.length === 2 ? 'account' : parts.length === 3 ? 'project' : null;
  const name = scope?.id === id && scope.kind === kind && typeof scope.name === 'string'
    ? scope.name.trim() || id : id;
  if (row.all_projects === true && kind === 'account') return '全部项目（*） · ' + name;
  if (kind === 'account') return '账号：' + name;
  if (kind === 'project') return '项目：' + name;
  return id;
}
