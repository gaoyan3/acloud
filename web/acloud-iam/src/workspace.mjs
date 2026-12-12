import {readWorkspaceQuery,writeWorkspaceQuery} from '@acloud/console-shell/workspace-url';

const paths = Object.freeze({
  projects:'/projects', members: '/users', groups: '/groups', policies: '/policies',
  roles: '/roles', grants: '/grants', entitlements: '/entitlements',
});
export const projectDetailTabs = Object.freeze(['groups','roles','policies']);
const tabs = new Map(Object.entries(paths).map(([tab, path]) => [path, tab]));

const actions = {
  members:{add_member:false},
  groups:{members:true,edit_group:true,group:false,group_member:false},
  roles:{detail:true,role:false,manage_policies:true,edit_role:true},
  policies:{detail:true,policy:false,edit_policy:true},grants:{grant:false},
};
export const editingAction=op=>Boolean(op&&!['members','detail'].includes(op.kind));
const actionTabs=new Map(Object.keys(actions).map(tab=>[paths[tab]+'/actions',tab]));

function base(url) {
  return url.pathname === '/iam' || url.pathname.startsWith('/iam/') ? '/iam' : '';
}

function legacyManageUser(slug,params){
  return slug==='/users/actions'&&params.get('action')==='manage_roles'?params.get('id'):null;
}

export function readWorkspace(url = new URL(location.href)) {
  const slug = url.pathname.slice(base(url).length).replace(/\/$/, '') || '/';
  const permissionUser = slug === '/users/permissions'?url.searchParams.get('user'):legacyManageUser(slug,url.searchParams);
  const projectMode=slug==='/projects/new'?'create':slug==='/projects/edit'?'edit':null;
  const detailTab=slug.startsWith('/projects/detail/')?slug.slice('/projects/detail/'.length):null;
  const projectDetail=projectDetailTabs.includes(detailTab)?detailTab:null;
  const actionTab=actionTabs.get(slug), rawAction=url.searchParams.get('action');
  const kind=actionTab==='groups'&&rawAction==='manage_roles'?'members':rawAction;
  const target=url.searchParams.get('id');
  const operation=actionTab&&Object.hasOwn(actions[actionTab],kind)&&(!actions[actionTab][kind]||target)
    ? {kind,id:actions[actionTab][kind]?target:null,
      ...(['detail','members','manage_policies','edit_group','edit_policy','edit_role'].includes(kind)&&url.searchParams.get('resource_view')?{view:url.searchParams.get('resource_view')}: {})} : null;
  const grantAudit=slug===paths.grants&&url.searchParams.get('view')==='audit';
  return { tab: permissionUser ? 'members' : (projectMode||projectDetail?'projects':grantAudit?'audit':actionTab) || tabs.get(slug) || 'members',
    ...(operation ? {operation} : {}),
    ...(projectMode ? {projectMode} : {}),
    ...(projectMode==='edit'&&url.searchParams.has('edit_target')?{
      projectTarget:url.searchParams.getAll('edit_target').length===1?url.searchParams.get('edit_target'):''
    }:{}),
    ...(projectDetail ? {projectDetail} : {}),
    ...(permissionUser ? {permissionUser} : {}), ...readWorkspaceQuery(url.searchParams,url.hash.startsWith('#scoped?')?
      new URLSearchParams(url.hash.slice(8)):undefined) };
}

export function workspaceHref(scope, tab = 'members', role = null, url = new URL(location.href)) {
  const params = writeWorkspaceQuery(new URLSearchParams(),{scope,role});
  // Keep the stable audit bookmark and existing product route; only the UI tab changes.
  if(tab==='audit')params.set('view','audit');
  const path = base(url) + (tab==='audit'?paths.grants:Object.hasOwn(paths, tab) ? paths[tab] : paths.members);
  return path + (params.size ? '?' + params : '');
}

// The top-bar controls change authorization context, not the current route.
export function workspaceSelectionHref(scope,role=null,url=new URL(location.href)){
  const next=new URL(url);
  if(readWorkspace(url).scope!==scope){
    for(const key of ['resource_view','from_role_view']){
      const view=next.searchParams.get(key);
      // An explicit catalogue view can only be the selected workspace or
      // one of its direct projects when the selected workspace is an account.
      if(view&&view!==scope&&!(scope?.split('/').length===2&&view.startsWith(scope+'/')))
        next.searchParams.delete(key);
    }
  }
  writeWorkspaceQuery(next.searchParams,{scope,role});
  return next.pathname+next.search+next.hash;
}

export function projectDetailHref(scope,tab='groups',role=null,url=new URL(location.href)){
  const target=new URL(workspaceHref(scope,'projects',role,url),url);
  const selected=projectDetailTabs.includes(tab)?tab:projectDetailTabs[0];
  target.pathname+='/detail/'+selected;
  return target.pathname+target.search;
}

export function projectFormHref(scope,mode,role=null,url=new URL(location.href)){
  const target=new URL(workspaceHref(scope,'projects',role,url),url);
  target.pathname+=mode==='edit'?'/edit':'/new';
  return target.pathname+target.search;
}

// Edit targets are not part of the console's authorization/switcher selection.
export function projectEditHref(scope,target,role=null,url=new URL(location.href)){
  const href=new URL(projectFormHref(scope,'edit',role,url),url);
  href.searchParams.set('edit_target',target);
  return href.pathname+href.search;
}

export function operationHref(scope, tab, kind, id=null, role=null, url=new URL(location.href)) {
  const detail=new URL(workspaceHref(scope,tab,role,url),url);
  if(!Object.hasOwn(actions,tab)||!Object.hasOwn(actions[tab],kind)||(actions[tab][kind]&&!id))
    return detail.pathname+detail.search;
  detail.pathname+='/actions';
  detail.searchParams.set('action',kind);
  if(actions[tab][kind])detail.searchParams.set('id',id);
  return detail.pathname+detail.search;
}

export function userPermissionHref(scope, user, role = null, url = new URL(location.href)) {
  const detail = new URL(workspaceHref(scope, 'members', role, url), url);
  detail.pathname += '/permissions';
  detail.searchParams.set('user', user);
  return detail.pathname + detail.search;
}

// Old bookmarks are converted once, not used for normal navigation.
export function oldWorkspaceHref(url = new URL(location.href)) {
  if (url.hash !== '#scoped' && !url.hash.startsWith('#scoped?')) return null;
  const legacy = new URLSearchParams(url.hash.split('?')[1]);
  const context=readWorkspaceQuery(url.searchParams,legacy);
  if(context.error)return null;
  return workspaceHref(context.scope,legacy.get('tab')??readWorkspace(url).tab,context.role,url);
}

// The bare IAM entry is a link to Users, not a second page. Preserve even
// malformed context so the normal parser can reject it instead of widening it.
export function workspaceEntryHref(url = new URL(location.href)) {
  const mount = base(url);
  const slug=url.pathname.slice(mount.length).replace(/\/$/,'');
  const user=legacyManageUser(slug,url.searchParams);
  if(user){
    // Preserve the original context, including malformed scope/role selectors.
    const params=new URLSearchParams(url.searchParams);
    for(const key of ['action','id','resource_view'])params.delete(key);
    params.set('user',user);
    return mount+paths.members+'/permissions?'+params+url.hash;
  }
  if(slug==='/groups/actions'&&url.searchParams.get('action')==='manage_roles'&&url.searchParams.get('id')){
    const params=new URLSearchParams(url.searchParams);
    params.set('action','members');
    params.set('detail_tab','roles');
    return mount+slug+'?'+params+url.hash;
  }
  const legacy = oldWorkspaceHref(url);
  if (legacy) return legacy;
  // Keep old simulator bookmarks on the same account, project and role.
  if (slug === '/checks' || url.pathname === mount || url.pathname === mount + '/') {
    return mount + paths.members + url.search + url.hash;
  }
  return null;
}

// The server returns a separate Policy decision for each mutation.
export function memberActionCapabilities(scopeKind,member){
  return {
    canToggle:scopeKind==='account'&&member.can_set_account_access===true,
    canRemoveAccount:scopeKind==='account'&&member.can_remove_account_member===true,
    canRemoveProject:scopeKind==='project'&&member.can_remove_project_member===true,
  };
}
