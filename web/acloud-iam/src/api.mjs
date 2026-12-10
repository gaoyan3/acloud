export class ApiError extends Error {
  constructor(status, message, uncertain = false) {
    super(message);
    this.status = status;
    this.uncertain = uncertain;
  }
}
export const errorText = (e) => e?.message || '请求失败，请稍后再试。';
export async function api(path, { method = 'GET', body, signal } = {}) {
  const publication = method === 'POST' && path === '/scoped/changes';
  let response;
  try {
    response = await fetch('/api' + path, {
      method, body, signal, credentials: 'same-origin',
      headers: { Accept: 'application/json', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
    });
  } catch (e) {
    if (e.name === 'AbortError') throw e;
    throw new ApiError(0, publication
      ? '连接中断，提交结果未知。请刷新后确认是否已保存。'
      : '无法连接页面后端，请检查网络后重试。', publication);
  }
  if (response.status === 204) return undefined;
  let data;
  try { data = await response.json(); }
  catch {
    const uncertain = publication && (response.ok || response.status >= 500);
    throw new ApiError(response.status, uncertain ? '提交结果未知，请刷新后确认是否已保存。' : '页面后端返回了无法识别的数据。', uncertain);
  }
  if (response.status === 401 && path !== '/login' && path !== '/session')
    window.dispatchEvent(new Event('portal-session-expired'));
  if (!response.ok)
    throw new ApiError(response.status, typeof data?.error === 'string' ? data.error : '请求未成功。',
      data?.outcome_unknown === true || (publication && response.status >= 500));
  return data;
}
