import assert from 'node:assert/strict';
import {test} from 'node:test';
import {filterPermissionGrants,grantScopes,permissionFilterHref,permissionTraceBack,permissionTraceHref,readPermissionFilters,readPermissionView} from '../src/permission-trace.mjs';
import {readWorkspace} from '../src/workspace.mjs';
const rows=[
  {source:'user',source_name:'Chen',scope:'a/dev',scope_name:'开发',role:'a/dev/r1',role_name:'Reviewer',
    policies:[{id:'pol/2',name:'文档只读',document:'PrivatePolicyBody'}]},
  {source:'group',source_name:'Review Group',scope:'a/dev/docs',scope_name:'开发',role:'a/dev/r1',role_name:'Reviewer',
    policies:[{id:'pol/3',name:'文档维护'}]},
];

test('source and exact workspace combine with normalized role, group and policy text',()=>{
  assert.deepEqual(filterPermissionGrants(rows,{q:'ＲＥＶＩＥＷＥＲ 文档',source:'group'}),[rows[1]]);
  assert.deepEqual(filterPermissionGrants(rows,{q:'review group pol/3',grant_scope:'a/dev/docs'}),[rows[1]]);
  assert.deepEqual(filterPermissionGrants(rows,{q:'review group',grant_scope:'a/dev'}),[]);
  assert.deepEqual(filterPermissionGrants(rows,{q:'PrivatePolicyBody'}),[]);
  const choices=grantScopes(rows);
  assert.deepEqual(new Set(choices.map(x=>x.label)),new Set(['开发 · a/dev','开发 · a/dev/docs']));
  assert.equal(choices.length,2);
});

test('policy and role trace use fixed local routes and preserve scope, role and filters on return',()=>{
  const url=new URL('https://iam.acloud.example.test/iam/users/permissions');
  const filters={source:'group',grant_scope:'a/dev/docs',q:'维护员 #1'},scope='a/dev/docs',role='a/dev/r1',user='人/123';
  for(const [tab,id] of [['roles','a/dev/r1'],['policies','a/dev/中国'],['groups','a/dev/g1']]){
    const trace=new URL(permissionTraceHref({scope,user,role,tab,id,filters},url),url);
    const loc=readWorkspace(trace);
    assert.equal(trace.origin,url.origin);
    assert.equal(loc.scope,scope);
    assert.equal(loc.role,role);
    assert.equal(loc.operation.id,id);
    const back=permissionTraceBack(scope,role,tab,loc.operation,trace);
    assert.equal(back,permissionFilterHref(scope,user,role,filters,url));
    assert.deepEqual(readPermissionFilters(new URL(back,url)),filters);
    trace.searchParams.set('from_user','https://elsewhere.invalid/');
    const forced=new URL(permissionTraceBack(scope,role,tab,loc.operation,trace),url);
    assert.equal(forced.origin,url.origin);
    assert.equal(forced.pathname,'/iam/users/permissions');
    assert.equal(permissionTraceBack(scope,role,'grants',{kind:'grant'},trace),null);
  }
});


test('detail links and return preserve the authorized display tab without arbitrary navigation',()=>{
  const url=new URL('https://iam.acloud.example.test/users/permissions?view=groups');
  const filters={q:'alpha'};
  const detail=new URL(permissionTraceHref({scope:'a/dev',user:'person',role:'r1',tab:'policies',id:'p1',filters},url),url);
  const back=new URL(permissionTraceBack('a/dev','r1','policies',{kind:'detail'},detail),url);
  assert.equal(readPermissionView(back),'groups');
  assert.equal(readPermissionView(new URL('https://example.test?view=policies')),'permissions');
  assert.equal(back.searchParams.get('role'),'r1');
  assert.equal(back.origin,url.origin);
  assert.equal(readPermissionView(new URL('https://example.test?view=//evil.invalid')),'permissions');
});

test('direct restricted tab is a stable user-detail view, not an authorization selector',()=>{
  const location=new URL('https://example.test/iam/users/permissions?view=restricted');
  const href=new URL(permissionFilterHref('a/dev/docs','person','a/dev/r1',{},location),location);
  assert.equal(readPermissionView(href),'restricted');
  assert.equal(readWorkspace(href).scope,'a/dev/docs');
  assert.equal(readWorkspace(href).role,'a/dev/r1');
  assert.equal(href.searchParams.get('user'),'person');
});
