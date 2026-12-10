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
