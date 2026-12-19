import test from 'node:test';
import assert from 'node:assert/strict';
import {catalogQuery,registration,resourceDetailQuery,catalogWorkspace,catalogWorkspaceLabel} from '../src/resource-catalog.mjs';

test('目录沿用工作区和选定角色，首页不发送旧游标',()=>{
  const role={account:'a/x',role:'auditor'};
  assert.deepEqual(catalogQuery('a/x/p',role,'actions',' docs: ','v.20'),
    {scope:'a/x/p',active_role:role,kind:'actions',prefix:'docs:',limit:20,cursor:'v.20'});
  assert.deepEqual(catalogQuery('a/x',null,'resources',''),{scope:'a/x',kind:'resources',prefix:'',limit:20});
});
test('登记仅提交当前工作区与精确资源字段',()=>{
  const fields={scope:'other',name:' report ',id:'arn:acloud:docs:::bucket/report',resource_type:'object'};
  assert.deepEqual(registration('a/x',fields),{kind:'resource',scope:'a/x',id:fields.id,name:'report',resource_type:'object'});
  for(const id of ['arn:acloud:iam:::user/a','arn:acloud:docs:::bucket/*','arn:x?','arn:x y'])
    assert.throws(()=>registration('a/x',{...fields,id}));
  assert.throws(()=>registration('a/x',{...fields,resource_type:'@'}));
});

test('resource type is scoped to resource queries and retained with a cursor',()=>{
  assert.deepEqual(catalogQuery('a/x/p',null,'resources',' arn:acloud:docs: ','v.20',' object '),
    {scope:'a/x/p',kind:'resources',prefix:'arn:acloud:docs:',limit:20,resource_type:'object',cursor:'v.20'});
  assert.equal(catalogQuery('a/x/p',null,'actions','',null,'object').resource_type,undefined);
});

test('resource details keep the exact owner context and selected role',()=>{
  const role={account:'a/x',role:'reader'};
  assert.deepEqual(resourceDetailQuery('a/x/p',role,'arn:acloud:docs:::bucket/item'),
    {scope:'a/x/p',active_role:role,id:'arn:acloud:docs:::bucket/item'});
  assert.deepEqual(resourceDetailQuery('a/x',null,'arn:acloud:docs:::bucket/item'),
    {scope:'a/x',id:'arn:acloud:docs:::bucket/item'});
});

test('browse-only catalog scope cannot move role context or resource registration',()=>{
  const row={kind:'project',id:'a/other/prod',name:'prod',parent_name:'other'};
  assert.deepEqual(catalogWorkspace('resources','a/work',null,row),
    {scope:row.id,browse:true,register:false});
  assert.deepEqual(catalogWorkspace('resources','a/work',null,null),
    {scope:'a/work',browse:true,register:true});
  assert.deepEqual(catalogWorkspace('resources','a/work',{account:'a/work',role:'r'},row),
    {scope:'a/work',browse:false,register:true});
  assert.deepEqual(catalogWorkspace('actions','a/work',null,row),
    {scope:'a/work',browse:false,register:false});
  assert.equal(catalogWorkspaceLabel(row),'项目 · other / prod');
});
