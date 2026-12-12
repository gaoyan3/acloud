import test from 'node:test';
import assert from 'node:assert/strict';
import {availableRoles} from '../../packages/console-shell/workspace-access.mjs';

const account={id:'a/acme'};
const project={id:'a/acme/dev',parent:account.id};
const one={id:'developer',scopes:[project.id]};
const two={id:'observer',scopes:['a/acme/other']};

test('the role picker displays the server account list without evaluating project permission',()=>{
  const roles={[account.id]:[one,two]};
  assert.deepEqual(availableRoles(roles,account,project),[one,two]);
  assert.deepEqual(availableRoles(roles,account,account),[one,two]);
});
test('a different account is not substituted in presentation',()=>{
  assert.deepEqual(availableRoles({[account.id]:[one]},account,{id:'a/foreign/dev',parent:'a/foreign'}),[]);
  assert.deepEqual(availableRoles({},account,project),[]);
});

test('member controls require exact server decisions, not an aggregate or scope assumption',async()=>{
  const {memberActionCapabilities:caps}=await import('../src/workspace.mjs');
  const noActions={canToggle:false,canRemoveAccount:false,canRemoveProject:false};
  const legacy={can_manage_account_access:true};
  assert.deepEqual(caps('account',legacy),noActions);
  assert.deepEqual(caps('account',{...legacy,can_set_account_access:true}),{...noActions,canToggle:true});
  assert.deepEqual(caps('account',{...legacy,can_set_account_access:false,can_remove_account_member:true}),{...noActions,canRemoveAccount:true});
  assert.deepEqual(caps('project',{...legacy,can_set_account_access:true,can_remove_account_member:true,can_remove_project_member:true}),{...noActions,canRemoveProject:true});
  assert.deepEqual(caps('account',{can_set_account_access:'true',can_remove_project_member:true}),noActions);
});
