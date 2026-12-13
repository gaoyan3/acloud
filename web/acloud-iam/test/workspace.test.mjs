import assert from 'node:assert/strict';
import {test} from 'node:test';
import {workspaceReturnTarget} from '@acloud/console-shell/workspace-url';
import {readWorkspace, workspaceHref, oldWorkspaceHref, workspaceEntryHref, projectDetailHref, projectFormHref, operationHref, workspaceSelectionHref, userPermissionHref} from '../src/workspace.mjs';

test('tab is encoded as a path, not a scope or hash',()=>{
  const root=new URL('https://iam.acloud.example.test/');
  assert.equal(workspaceHref('system',undefined,null,root),'/users?scope=system');
  assert.equal(workspaceHref('system','members',null,root),'/users?scope=system');
  const selected=workspaceHref('a/engineering/monitoring','roles','a/engineering/reader',root);
  assert.equal(selected,'/roles?account=engineering&project=monitoring&role=a%2Fengineering%2Freader');
  assert.deepEqual(readWorkspace(new URL(selected,root)),{
    tab:'roles', scope:'a/engineering/monitoring', role:'a/engineering/reader',
  });
});
test('IP development mount and old bookmarks retain the intended context',()=>{
  const legacy=new URL('http://localhost:8090/iam/#scoped?scope=a%2Fengine&tab=policies');
  assert.equal(oldWorkspaceHref(legacy),'/iam/policies?account=engine&project=&role=');
  const root=new URL('https://iam.acloud.example.test/#scoped?scope=system&tab=overview');
  assert.equal(oldWorkspaceHref(root),'/users?scope=system');
});

test('explicit URL fields never fall back when inconsistent or malformed',()=>{
  const context=(q)=>readWorkspace(new URL('https://iam.acloud.example.test/roles?'+q));
  assert.deepEqual(context('account=engineering&project=monitoring&role=system%2Fbuiltin-project-reader'),
    {tab:'roles',scope:'a/engineering/monitoring',role:'system/builtin-project-reader'});
  assert.equal(context('account=a%2Fengineering&project=a%2Fengineering%2Fmonitoring').scope,'a/engineering/monitoring');
  for(const q of [
    'project=monitoring','account=','account=a%2Fengineering%2Fmonitoring',
    'account=engineering&project=a%2Fother%2Fmonitoring','account=engineering&account=other',
    'account=engineering&scope=a%2Fother','role=developer','role=','project=',
    'scope=a%2Fengineering&role=one&role=two','account=engineering&project=monitoring%2Fextra',
  ]){const value=context(q);assert.ok(value.error,q);assert.equal(value.scope,null,q);assert.equal(value.role,null,q);}
  assert.equal(context('scope=a%2Fengineering%2Fmonitoring&role=unknown').role,'unknown');
  assert.deepEqual(context('account=engineering&project=&role='),{tab:'roles',scope:'a/engineering',role:null});
  assert.deepEqual(context('account=engineering&project=monitoring&role='),{tab:'roles',scope:'a/engineering/monitoring',role:null});
  assert.equal(workspaceHref('a/engineering','roles','system/builtin-account-reader',new URL('https://test.invalid')),
    '/roles?account=engineering&project=&role=system%2Fbuiltin-account-reader');
  assert.ok(context('account=engineering&project=&role=&role=unknown').error);
});
test('post-login return accepts only product UI paths and keeps the exact workspace',()=>{
  const own='https://iam.acloud.example.test';
  assert.equal(workspaceReturnTarget('iam',own,'/users/permissions?scope=a%2Fplatform%2Fobsi&role=opaque&user=local'),
    own+'/users/permissions?user=local&account=platform&project=obsi&role=opaque');
  for(const path of ['//other.invalid/roles?account=platform','/api/logout?account=platform',
    '/roles?account=one&scope=a%2Ftwo','/roles?role=reader','/roles?account=platform#other']){
    assert.equal(workspaceReturnTarget('iam',own,path),null);
  }
  assert.equal(workspaceReturnTarget('account',own,'/?account=platform'),null);
});

test('grant change history has its own tab without breaking deployed audit bookmarks',()=>{
  const host='https://iam.acloud.example.test';
  const workspace='a/engineering/monitoring',role='a/engineering/reader';
  for(const mount of ['', '/iam']){
    const existing=new URL(mount+'/grants?account=engineering&project=monitoring&role=a%2Fengineering%2Freader&view=audit',host);
    const fresh=workspaceHref(workspace,'audit',role,existing);
    assert.equal(new URL(fresh,host).href,existing.href);
    assert.deepEqual(readWorkspace(existing),{tab:'audit',scope:workspace,role});
    assert.equal(workspaceEntryHref(existing),null);
    assert.equal(readWorkspace(new URL(workspaceHref(workspace,'grants',role,existing),host)).tab,'grants');
    const switched=new URL(workspaceSelectionHref('a/engineering',null,existing),host);
    assert.deepEqual(readWorkspace(switched),{tab:'audit',scope:'a/engineering',role:null});
    if(!mount){
      const resumed=new URL(workspaceReturnTarget('iam',host,fresh));
      assert.deepEqual(readWorkspace(resumed),{tab:'audit',scope:workspace,role});
    }
  }
});

test('project create and edit are independent resumable paths with exact workspace context',()=>{
  const origin='https://iam.acloud.example.test', base=new URL(origin);
  for(const [mode,scope,relative] of [
    ['create','a/engineering','/projects/new?account=engineering&project=&role='],
    ['edit','a/engineering/obsi','/projects/edit?account=engineering&project=obsi&role='],
  ]){
    assert.equal(projectFormHref(scope,mode,null,base),relative);
    assert.deepEqual(readWorkspace(new URL(relative,base)),{tab:'projects',projectMode:mode,scope,role:null});
    assert.equal(workspaceReturnTarget('iam',origin,relative),origin+relative);
  }
});

test('old group role manager links open the group detail Roles tab without changing scope',()=>{
  const origin='https://iam.acloud.example.test';
  for(const mount of ['', '/iam']){
    const old=new URL(mount+'/groups/actions?account=engineering&project=&role=admin&action=manage_roles&id=g1&resource_view=a%2Fengineering%2Fobsi',origin);
    const target=new URL(workspaceEntryHref(old),origin);
    assert.equal(target.pathname,mount+'/groups/actions');
    assert.equal(target.searchParams.get('detail_tab'),'roles');
    assert.deepEqual(readWorkspace(target),readWorkspace(old));
    assert.deepEqual(readWorkspace(target).operation,{kind:'members',id:'g1',view:'a/engineering/obsi'});
    assert.equal(readWorkspace(target).scope,'a/engineering');
    assert.equal(readWorkspace(target).role,'admin');
    assert.equal(workspaceEntryHref(target),null);
    if(!mount)assert.equal(new URL(workspaceReturnTarget('iam',origin,target.pathname+target.search)).searchParams.get('id'),'g1');
    assert.equal(readWorkspace(new URL(mount+'/groups/actions?action=manage_roles',origin)).operation,undefined);
  }
  const create=operationHref('a/engineering','members','add_member',null,null,new URL(origin));
  assert.deepEqual(readWorkspace(new URL(create,origin)).operation,{kind:'add_member',id:null});
});

test('bare IAM entries go to Users without changing account, project, or role',()=>{
  const q='?account=engineering&project=monitoring&role=a%2Fengineering%2Freader';
  for(const [path,users] of [['/','/users'],['/iam','/iam/users'],['/iam/','/iam/users']]){
    const input=new URL(path+q,'https://iam.acloud.example.test');
    const target=workspaceEntryHref(input);
    assert.equal(target,users+q);
    assert.deepEqual(readWorkspace(new URL(target,input)),{tab:'members',scope:'a/engineering/monitoring',role:'a/engineering/reader'});
  }
  assert.equal(workspaceEntryHref(new URL('https://iam.acloud.example.test/projects'+q)),null);
  const invalid=new URL('https://iam.acloud.example.test/?account=a&account=b');
  assert.ok(readWorkspace(new URL(workspaceEntryHref(invalid),invalid)).error);
});

test('project detail paths preserve the exact project and role and resume after login',()=>{
  const base=new URL('https://iam.acloud.example.test/');
  for(const tab of ['groups','roles','policies']){
    const path=projectDetailHref('a/engineering/monitoring',tab,'engineering-reader',base);
    const target=new URL(path,base);
    assert.equal(target.pathname,'/projects/detail/'+tab);
    assert.deepEqual(readWorkspace(target),{tab:'projects',projectDetail:tab,scope:'a/engineering/monitoring',role:'engineering-reader'});
    assert.equal(workspaceReturnTarget('iam',base.origin,path),target.href);
    const local=new URL('/iam/',base);
    assert.match(projectDetailHref('a/engineering/monitoring',tab,null,local),/^\/iam\/projects\/detail\//);
  }
});

test('project and role switches keep the current pathname and page-specific parameters',()=>{
  const base='https://iam.acloud.example.test';
  const role='a/default/account-admin';
  for(const [path,q] of [
    ['/iam/users/permissions','user=u_demo&view=groups&q=qa'],
    ['/users/actions','action=manage_roles&id=u_demo'],
    ['/groups/actions','action=members&id=g_demo&detail_tab=roles'],
    ['/roles/actions','action=detail&id=r_demo&from_user=u_demo'],
    ['/policies/actions','action=detail&id=p_demo&from_role=r_demo'],
    ['/projects/detail/policies',''],['/projects/edit',''],['/grants','view=audit'],
  ]){
    const current=new URL(path+'?account=default&project=first&role=&'+q,base);
    for(const [scope,selection] of [['a/default/second',role],['a/default',null]]){
      const switched=new URL(workspaceSelectionHref(scope,selection,current),base);
      assert.equal(switched.pathname,path);
      assert.equal(readWorkspace(switched).scope,scope);
      assert.equal(readWorkspace(switched).role,selection);
      for(const [key,value] of new URLSearchParams(q))assert.equal(switched.searchParams.get(key),value);
    }
  }
});

test('scope switch drops stale catalogue view hints, but role switch keeps them',()=>{
  const current=new URL('https://iam.acloud.example.test/roles/actions?account=default&project=first&role=&action=detail&id=r&resource_view=a%2Fdefault%2Ffirst');
  const roleOnly=new URL(workspaceSelectionHref('a/default/first','r_admin',current),current);
  assert.equal(readWorkspace(roleOnly).operation.view,'a/default/first');
  const sibling=new URL(workspaceSelectionHref('a/default/second',null,current),current);
  assert.deepEqual(readWorkspace(sibling).operation,{kind:'detail',id:'r'});
  const account=new URL(workspaceSelectionHref('a/default',null,current),current);
  assert.equal(readWorkspace(account).operation.view,'a/default/first');
});

test('old user role management links open the canonical user detail with the same workspace',()=>{
  for(const mount of ['', '/iam']){
    const old=new URL('https://iam.acloud.example.test'+mount+
      '/users/actions?account=engineering&project=monitoring&role=system%2Fbuiltin-project-reader&action=manage_roles&id=u_example');
    const path=userPermissionHref('a/engineering/monitoring','u_example','system/builtin-project-reader',old);
    assert.equal(workspaceEntryHref(old),path);
    assert.deepEqual(readWorkspace(old),readWorkspace(new URL(path,old)));
    assert.equal(readWorkspace(old).operation,undefined);
    old.searchParams.append('account','other');
    assert.ok(readWorkspace(new URL(workspaceEntryHref(old),old)).error);
  }
});

test('retired simulator bookmarks go to Users without changing authorization context',()=>{
  const query='?account=default&project=first&role=system%2Fbuiltin-project-reader';
  for(const mount of ['', '/iam']){
    for(const suffix of ['/checks','/checks/']){
      const src=new URL(mount+suffix+query,'https://iam.acloud.example.test');
      assert.equal(workspaceEntryHref(src),mount+'/users'+query);
      assert.equal(readWorkspace(src).tab,'members');
      assert.equal(workspaceHref('a/default','checks',null,src),mount+'/users?account=default&project=&role=');
    }
  }
  const hash=new URL('https://iam.acloud.example.test/iam/#scoped?tab=checks&scope=a%2Fdefault%2Ffirst');
  assert.equal(readWorkspace(new URL(workspaceEntryHref(hash),hash)).scope,'a/default/first');
  const invalid=new URL('https://iam.acloud.example.test/iam/checks?account=a&account=b');
  assert.ok(readWorkspace(new URL(workspaceEntryHref(invalid),invalid)).error);
});

test('obsolete free-text group member form is not routed',()=>{
  const url=new URL('https://iam.acloud.example.test/groups/actions?account=engineering&project=monitoring&role=reader&action=group_member');
  assert.deepEqual(readWorkspace(url),{tab:'groups',scope:'a/engineering/monitoring',role:'reader'});
  assert.equal(operationHref('a/engineering/monitoring','groups','group_member',null,'reader',url),
    '/groups?account=engineering&project=monitoring&role=reader');
});
