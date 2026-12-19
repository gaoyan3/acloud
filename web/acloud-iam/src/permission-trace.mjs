import {operationHref,userPermissionHref} from './workspace.mjs';

const sources=new Set(['user','group']);
const fields=['source','grant_scope','q'];
const views=new Set(['permissions','groups','restricted']);
export function readPermissionView(url=new URL(location.href)){
  const key=url.searchParams.get('view');
  return views.has(key)?key:'permissions';
}
function withPermissionView(path,url,view){
  const next=new URL(path,url);
  if(views.has(view)&&view!=='permissions')next.searchParams.set('view',view);
  else next.searchParams.delete('view');
  return next.pathname+next.search;
}
const normalized=value=>String(value??'').normalize('NFKC').trim().toLocaleLowerCase();

export function readPermissionFilters(url=new URL(location.href)){
  const source=url.searchParams.get('source');
  return {source:sources.has(source)?source:'',grant_scope:url.searchParams.get('grant_scope')??'',q:url.searchParams.get('q')??''};
}
function withFilters(path,url,filters){
  const next=new URL(path,url);
  for(const name of fields){
    const value=filters[name];
    if(value)next.searchParams.set(name,value);
    else next.searchParams.delete(name);
  }
  return next.pathname+next.search;
}
export function permissionFilterHref(scope,user,role,filters,url=new URL(location.href),view=readPermissionView(url)){
  return withPermissionView(withFilters(userPermissionHref(scope,user,role,url),url,filters),url,view);
}
export function permissionTraceHref({scope,user,role,tab,id,filters,view,resourceView},url=new URL(location.href)){
  const kind=tab==='groups'?'members':'detail';
  const target=new URL(operationHref(scope,tab,kind,id,role,url),url);
  target.searchParams.set('from_user',user);
  if(resourceView&&['roles','groups'].includes(tab))target.searchParams.set('resource_view',resourceView);
  return withPermissionView(withFilters(target.href,url,filters),url,view??readPermissionView(url));
}
export function permissionTraceBack(scope,role,tab,operation,url=new URL(location.href)){
  if(!(operation?.kind==='detail'&&['roles','policies'].includes(tab))&&
     !(operation?.kind==='members'&&tab==='groups'))return null;
  const user=url.searchParams.get('from_user');
  if(!user)return null;
  return permissionFilterHref(scope,user,role,readPermissionFilters(url),url);
}

export function grantScopes(grants){
  const values=new Map();
  for(const row of grants)values.set(row.scope,row.scope_name||row.scope);
  const counts=new Map();
  for(const label of values.values())counts.set(label,(counts.get(label)??0)+1);
  return [...values].map(([value,label])=>({value,label:counts.get(label)>1?label+' · '+value:label}))
    .sort((a,b)=>a.label.localeCompare(b.label,'zh'));
}

export function filterPermissionGrants(grants,filters){
  const tokens=normalized(filters.q).split(/\s+/).filter(Boolean);
  return grants.filter(row=>{
    if(filters.source&&row.source!==filters.source)return false;
    if(filters.grant_scope&&row.scope!==filters.grant_scope)return false;
    if(!tokens.length)return true;
    const label=normalized([row.role_name,row.role,row.source_name,row.scope_name,row.scope,
      ...row.policies.flatMap(policy=>[policy.name,policy.id])].filter(Boolean).join(' '));
    return tokens.every(token=>label.includes(token));
  });
}
