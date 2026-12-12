import {test} from 'node:test';
import assert from 'node:assert/strict';
import {groupGrantCanSubmit,groupGrantHint} from '../src/group-grant-state.mjs';

const ready={pending:false,target:{kind:'projects',ids:['a/a/one','a/a/two']},
  selected:new Map([['system/dns-reader',{id:'system/dns-reader',revision:4}]]),data:{revision:4,items:[]}};
test('selection survives searching and paging at the same revision',()=>{
  assert.equal(groupGrantCanSubmit(ready),true);
});
test('cannot confirm during loading, after failed lookup, or on a stale revision',()=>{
  for(const change of [{data:undefined},{data:{error:'forbidden'}},{data:{revision:5}},
    {selected:null},{selected:{}},{pending:true},{target:null}]){
    assert.equal(groupGrantCanSubmit({...ready,...change}),false);
  }
});
test('scope guidance distinguishes project effects from role ownership',()=>{
  assert.match(groupGrantHint(true,'projects'),/每次授予一个角色.*只在所选项目生效.*当前账号和系统级/);
  assert.match(groupGrantHint(true,'projects'),/只选一个项目时，也可选该项目自己的角色/);
  assert.match(groupGrantHint(true,'account'),/账号级资源及项目/);
  assert.match(groupGrantHint(false,null),/仅在当前项目生效/);
});

test('multiple roles require an explicit backend capability and the same revision',()=>{
  const selected=new Map([...ready.selected,['other',{revision:4}]]);
  assert.equal(groupGrantCanSubmit({...ready,selected}),false);
  const data={...ready.data,group_role_batch_supported:true};
  assert.equal(groupGrantCanSubmit({...ready,selected,data}),true);
  selected.set('other',{revision:3});
  assert.equal(groupGrantCanSubmit({...ready,selected,data}),false);
  assert.match(groupGrantHint(true,'projects',true),/最多可选择 20 个角色/);
});
