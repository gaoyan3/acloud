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

test('member options follow actual relationship structure, not write hints',async()=>{
  const {memberActionOptions:options}=await import('../src/workspace.mjs');
  const noActions={showToggle:false,showRemoveAccount:false,showRemoveProject:false};
  assert.deepEqual(options('account',{can_set_account_access:false}),{...noActions,showToggle:true,showRemoveAccount:true});
  assert.deepEqual(options('account',{is_account_owner:true,can_remove_account_member:true}),{...noActions,showToggle:true});
  assert.deepEqual(options('project',{direct_membership:true}),{...noActions,showRemoveProject:true});
  assert.deepEqual(options('project',{inherited_from_account:true,can_remove_project_member:true}),noActions);
  assert.deepEqual(options('system',{}),noActions);
});
