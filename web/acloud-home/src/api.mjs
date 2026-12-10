export const policyKinds = [
  ['identity', '身份策略'], ['resource', '资源策略'], ['trust', '信任策略'],
  ['boundary', '权限边界'], ['session', '会话策略'], ['scp', '服务控制策略'],
  ['rcp', '资源控制策略'], ['endpoint', '接口端点策略'],
  ['gateway_endpoint', '网关端点策略'], ['scope_down', '权限收缩策略'],
];
export const entityTypes = {
  policies: { noun: '策略', label: '策略管理', kind: null },
  users: { noun: '用户', label: '用户', kind: 'user' },
  groups: { noun: '用户组', label: '用户组', kind: 'group' },
  roles: { noun: '角色', label: '角色', kind: 'role' },
};
export class ApiError extends Error {
  constructor(status, message, uncertain = false) {
    super(message);
    this.status = status;
    this.uncertain = uncertain;
  }
}
export const errorText = (e) => e?.message || '请求失败，请稍后再试。';
export function isHomeSession(value) {
  return value?.authenticated === true && value.mode === 'scoped-db' &&
    typeof value.user?.id === 'string' && value.user.id.length > 0 &&
    (value.session_view === 'home-v1' || Array.isArray(value.scopes));
}
export async function api(path, { method = 'GET', body, signal } = {}) {
  const compact = path === '/login' && method === 'POST' || path === '/session' && method === 'GET';
  const publication = method === 'POST' && /^\/(?:accounts\/[a-z0-9_-]+\/)?changes$/.test(path);
  let response;
  try {
    response = await fetch('/api' + path, {
      method, body, signal, credentials: 'same-origin',
      headers: { Accept: 'application/json', ...(compact ? { 'X-ACloud-Session-View':'home-v1' } : {}),
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
    });
  } catch (e) {
    if (e.name === 'AbortError') throw e;
    throw new ApiError(0, publication
      ? '连接中断，提交结果未知。请用相同的操作编号重试。'
      : '无法连接页面后端，请检查网络后重试。', publication);
  }
  if (response.status === 204) return undefined;
  let data;
  try { data = await response.json(); }
  catch {
    const uncertain = publication && (response.ok || response.status >= 500);
    throw new ApiError(response.status, uncertain ? '提交结果未知，请用相同的操作编号重试。' : '页面后端返回了无法识别的数据。', uncertain);
  }
  if (response.status === 401 && path !== '/login' && path !== '/session')
    window.dispatchEvent(new Event('portal-session-expired'));
  if (!response.ok)
    throw new ApiError(response.status, typeof data?.error === 'string' ? data.error : '请求未成功。',
      data?.outcome_unknown === true || (publication && response.status >= 500));
  return data;
}
export function safeRevision(value) {
  if (!Number.isSafeInteger(value) || value <= 0)
    throw new Error('控制面的版本号无法在此浏览器中安全处理，已阻止操作。');
  return value;
}
export function listPath(entity, { after, limit = 30, id, summary = false } = {}) {
  const kind = entityTypes[entity].kind;
  const query = new URLSearchParams();
  if (kind) query.set('kind', kind);
  if (id !== undefined) query.set('id', id);
  else {
    query.set('limit', String(limit));
    if (summary && entity === 'users') query.set('summary','1');
    if (after !== null && after !== undefined) query.set('after', after);
  }
  return '/' + (kind ? 'identities' : 'policies') + '?' + query.toString();
}
export function operationId() {
  // crypto.randomUUID() is restricted to secure origins. getRandomValues is
  // also supported for local HTTP development and still gives 128 random bits.
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return 'portal-' + Array.from(bytes, (n) => n.toString(16).padStart(2, '0')).join('');
}
const values = (s = '') => [...new Set(s.split(/\r?\n/).filter(Boolean))];
export function draftRecord(entity, record) {
  const value = record?.value ?? {};
  const fields = { id: record?.id ?? '' };
  switch (entity) {
    case 'policies':
      if (record && typeof record.policy_json !== 'string') throw new Error('此控制面没有返回精确的策略原文，已禁止编辑以避免改变数字精度。');
      return { ...fields, kind: record?.kind ?? 'identity', scope: record?.scope ?? '', raw: record?.policy_json ?? '' };
    case 'users': return { ...fields, account: value.account ?? '', enabled: value.enabled ?? true, groups: (value.groups ?? []).join('\n'), roles: (value.roles ?? []).join('\n') };
    case 'groups': return { ...fields, roles: (value.roles ?? []).join('\n') };
    case 'roles': return { ...fields, scopes: (value.policy_scopes ?? []).join('\n') };
    default: throw new Error('未知对象类型。');
  }
}
export function encodeChange(entity, mode, fields, expectedRevision, operation, { fixedId } = {}) {
  const kind = entityTypes[entity].kind;
  const id = fixedId ?? fields.id;
  if (!id) throw new Error('请填写标识。');
  const head = JSON.stringify({ expected_revision: safeRevision(expectedRevision), operation_id: operation }).slice(0, -1);
  const collection = kind ? 'identity_changes' : 'changes';
  const change = { op: mode === 'delete' ? 'delete' : 'put', id };
  if (kind) change.kind = kind;
  if (mode === 'delete') return `${head},"${collection}":[${JSON.stringify(change)}]}`;
  if (!kind) {
    const scope = fields.scope;
    if (!scope) throw new Error('请填写作用域。');
    const raw = fields.raw.trim();
    let parsed;
    try { parsed = JSON.parse(raw); }
    catch { throw new Error('策略原文不是合法 JSON。'); }
    if (parsed === null || Array.isArray(parsed) || typeof parsed !== 'object')
      throw new Error('策略原文必须为 JSON 对象。');
    // Do not serialize parsed: the control plane supports exact decimal
    // comparisons. Re-embedding the already validated raw object preserves
    // integers and decimals that JS Number cannot represent correctly.
    const encoded = JSON.stringify({ ...change, kind: fields.kind, scope }).slice(0, -1);
    return `${head},"changes":[${encoded},"policy":${raw}}]}`;
  }
  if (entity === 'users') {
    const account = fields.account.trim();
    if (!/^\d{12}$/.test(account)) throw new Error('账号必须为 12 位数字。');
    change.value = { account, enabled: fields.enabled, groups: values(fields.groups), roles: values(fields.roles) };
  }
  if (entity === 'groups') change.value = { roles: values(fields.roles) };
  if (entity === 'roles') change.value = { policy_scopes: values(fields.scopes) };
  return `${head},"${collection}":[${JSON.stringify(change)}]}`;
}
