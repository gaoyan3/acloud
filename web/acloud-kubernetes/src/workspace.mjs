import {availableRoles} from '@acloud/console-shell/workspace-access';
import {readWorkspaceQuery,writeWorkspaceQuery} from '@acloud/console-shell/workspace-url';

export function parseWorkspace(href) {
  const url = new URL(href);
  // The fragment is accepted only as an entry hint for links from older
  // product routes. Kubernetes itself always rewrites changes into the query.
  const fragment = new URLSearchParams(url.hash.split('?')[1] || '');
  return readWorkspaceQuery(url.searchParams,fragment);
}

export function workspaceHref(href,context) {
  const url = new URL(href);
  url.hash = '';
  writeWorkspaceQuery(url.searchParams,context);
  return url.pathname + url.search;
}

export function resolveWorkspace(scopes, request, rolesByAccount, defaultScope) {
  const byId = new Map(scopes.map(scope => [scope.id, scope]));
  // A navigation-only parent is still a choice, not an implicit destination.
  // Explicit scope/role stays on requests for the backend's decision.
  const accounts = scopes.filter(scope => scope.kind === 'account');
  const hinted = byId.get(defaultScope);
  const selected = request.scope === null
    ? (hinted?.access === true && ['account','project'].includes(hinted.kind) ? hinted :
      accounts.find(scope => scope.access === true) ??
      scopes.find(scope => scope.kind === 'project' && scope.access === true))
    : byId.get(request.scope);
  const selectedScope = ['account','project'].includes(selected?.kind)?selected:null;
  const account = selectedScope?.kind === 'account' ? selectedScope : byId.get(selectedScope?.parent);
  const projects = scopes.filter(scope => scope.kind === 'project' && scope.parent === account?.id);
  return {
    selected:selectedScope, account, projects, accounts,
    roles:availableRoles(rolesByAccount,account,selectedScope),
    requested:{scope:request.scope??selectedScope?.id??null,role:request.role},
  };
}

export function validOrigin(value) {
  if (!value) return undefined;
  try {
    const url = new URL(value);
    if (['http:', 'https:'].includes(url.protocol) && !url.username && !url.password &&
      url.pathname === '/' && !url.search && !url.hash) return url.origin;
  } catch { /* invalid origin configuration */ }
  return undefined;
}
