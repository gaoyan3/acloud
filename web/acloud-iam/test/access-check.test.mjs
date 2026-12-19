import test from 'node:test';
import assert from 'node:assert/strict';
import {checkRequest} from '../src/access-check.mjs';
const fields={action:' docs:Get ',resource:' arn:acloud:docs:::bucket/report ',user:' '};
test('selected role remains in a self check and cannot be silently dropped',()=>{
  const active={account:'a/team',role:'reader'};
  assert.deepEqual(checkRequest(fields,active,false),['/scoped/check',{action:'docs:Get',resources:[fields.resource.trim()],active_role:active}]);
  assert.throws(()=>checkRequest({...fields,user:'bob'},active,false));
  assert.throws(()=>checkRequest(fields,active,true));
});
test('explanation sends one resource and an optional subject',()=>{
  assert.deepEqual(checkRequest({...fields,user:' alice '},null,true),['/scoped/explain',{user:'alice',action:'docs:Get',resource:fields.resource.trim()}]);
  assert.throws(()=>checkRequest({...fields,resource:' '},null,true));
});
