import { parseWorkspace } from './workspace.mjs';

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export async function getJson(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    credentials: 'same-origin',
    cache: 'no-store',
    headers: { Accept: 'application/json', ...(options.headers ?? {}) },
  });
  if (response.status === 204) return null;
  let data;
  try { data = await response.json(); } catch { data = null; }
  if (!response.ok) throw new ApiError(response.status, data?.error || data?.message || '服务暂不可用');
  if (!data) throw new ApiError(response.status, '服务响应格式无效');
  return data;
}

export function loginHref(href) {
  const context = parseWorkspace(href);
  // The gateway accepts one local callback path and only these two fields.
  const params = new URLSearchParams();
  for (const key of ['scope', 'role']) if (context[key] != null) params.set(key, context[key]);
  return '/auth/login?' + new URLSearchParams({ return_to: params.size ? '/?' + params : '/' });
}

function listParams(params,{after,limit,q}={}){
  if(after) params.set('after',after);
  if(limit!=null) params.set('limit',String(limit));
  if(q) params.set('q',q);
  return params;
}

export function clusterHref(scope, role, paging) {
  const params = new URLSearchParams({ scope });
  if (role) params.set('role', role);
  return '/api/kubernetes/clusters?' + listParams(params,paging);
}

export function registerCluster(scope,role,fields) {
  return getJson(clusterHref(scope,role),{method:'POST',
    headers:{'Content-Type':'application/json','X-ACloud-Intent':'cluster-mutation'},
    body:JSON.stringify(fields)});
}

export function mutateCluster(scope,role,cluster,method,fields={}) {
  const url=clusterHref(scope,role).replace('/clusters?','/clusters/'+encodeURIComponent(cluster.id)+'?');
  return getJson(url,{method,headers:{'Content-Type':'application/json','X-ACloud-Intent':'cluster-mutation'},
    body:JSON.stringify({version:cluster.directory_version,...fields})});
}

export function inventoryHref(kind,scope,role,{cluster,namespace,...paging}={}) {
  if(kind!=='nodes'&&kind!=='pods') throw new Error('未知的清单类型');
  const params=new URLSearchParams({scope});
  if(role) params.set('role',role);
  if(cluster) params.set('cluster',cluster);
  if(namespace&&kind==='pods') params.set('namespace',namespace);
  return '/api/kubernetes/'+kind+'?'+listParams(params,paging);
}

export function mutateNodeScheduling(scope,role,node,unschedulable) {
  const params=new URLSearchParams({scope});
  if(role) params.set('role',role);
  const path='/api/kubernetes/nodes/'+encodeURIComponent(node.cluster)+'/'+encodeURIComponent(node.id);
  return getJson(path+'?'+params,{method:'PATCH',
    headers:{'Content-Type':'application/json','X-ACloud-Intent':'node-scheduling'},
    body:JSON.stringify({version:node.version,unschedulable})});
}
