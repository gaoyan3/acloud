import {test} from 'node:test';
import assert from 'node:assert/strict';
import {api} from '../src/api.mjs';
import {currentDnsScope,dnsDirectoryPath,dnsProjectLabel,dnsScopeLabel,pagePath,pathFor,recordData} from '../src/model.mjs';

const account={id:'a/test',name:'测试',kind:'account',can_manage:true};
const preferred={id:'a/test/default',name:'默认项目',kind:'project',parent:account.id,is_default:true,can_manage:true};
test('uses one authorized server default and never redirects an explicit deep link to it',()=>{
  assert.equal(currentDnsScope({current:preferred}).id,preferred.id);
  assert.equal(currentDnsScope({current:account},account.id),account);
  assert.equal(currentDnsScope({current:preferred},account.id),preferred);
  assert.deepEqual(currentDnsScope({current:preferred},account.id,'zone'),{id:account.id,name:account.id});
  assert.deepEqual(currentDnsScope({current:preferred},'a/test/other'),{id:'a/test/other',name:'a/test/other'});
  assert.deepEqual(currentDnsScope({current:preferred},'a/hidden'),{id:'a/hidden',name:'a/hidden'});
  assert.equal(currentDnsScope(undefined,'a/hidden'),null);
});

test('labels a project without needing the account collection, and separates search from the compact profile',()=>{
  assert.equal(dnsScopeLabel(preferred),'test / 默认项目 · 项目级');
  assert.equal(dnsDirectoryPath('profile',{scope:preferred.id,role:'system/dns-reader'}),
    '/api/dns/profile?scope=a%2Ftest%2Fdefault&role=system%2Fdns-reader&compact=true');
  assert.equal(dnsDirectoryPath('options',{q:'目标 项目',cursor:'last'}),
    '/api/dns/scopes?limit=12&q=%E7%9B%AE%E6%A0%87+%E9%A1%B9%E7%9B%AE&cursor=last');
});

test('separates the avatar account and current-account project directory queries',()=>{
  assert.equal(dnsProjectLabel(account),'不选项目（账号级）');
  assert.equal(dnsProjectLabel(preferred),'默认项目');
  assert.equal(dnsDirectoryPath('options',{kind:'accounts',q:'test'}),
    '/api/dns/scopes?limit=12&kind=accounts&q=test');
  assert.equal(dnsDirectoryPath('options',{kind:'projects',scope:preferred.id,role:'system/dns-reader'}),
    '/api/dns/scopes?scope=a%2Ftest%2Fdefault&role=system%2Fdns-reader&limit=12&kind=projects');
});

test('paths treat account/project and IDs as opaque values',()=>{
  assert.equal(pathFor('a/test'),'/api/dns/zones?scope=a%2Ftest');
  assert.equal(pathFor('a/test/default',4,''),'/api/dns/zones/4/records?scope=a%2Ftest%2Fdefault');
  assert.equal(pathFor('a/test',4,'two/record'),'/api/dns/zones/4/records/two%2Frecord?scope=a%2Ftest');
});

test('validates TTL, converts the apex and only sends priority with MX',()=>{
  assert.deepEqual(recordData({name:' ',type:'A',value:' 192.0.2.4 ',ttl:60,priority:10}),{
    name:'@',type:'A',value:'192.0.2.4',ttl:60,priority:null});
  assert.equal(recordData({name:'mail',type:'MX',value:'example.com.',ttl:300,priority:0}).priority,0);
  assert.equal(recordData({name:'txt',type:'TXT',value:'  text  ',ttl:300}).value,'  text  ');
  assert.throws(()=>recordData({name:'mail',type:'MX',value:'example.com.',ttl:300,priority:65536}),/优先级/);
  assert.throws(()=>recordData({name:'api',type:'A',value:'192.0.2.1',ttl:1.5}),/TTL/);
});

test('a read-only role remains on a mutation and its server denial is surfaced',async t=>{
  const originalFetch=globalThis.fetch;
  t.after(()=>{globalThis.fetch=originalFetch;});
  globalThis.fetch=async (url,options)=>{
    const target=new URL(url,'https://dns.acloud.example.test');
    assert.equal(target.searchParams.get('scope'),'a/test/default');
    assert.equal(target.searchParams.get('role'),'a/test/reader');
    assert.equal(options.headers['X-ACloud-Intent'],'dns-mutation');
    return Response.json({error:'服务端拒绝写入'},{status:403});
  };
  await assert.rejects(api(pathFor('a/test/default',4,'','a/test/reader'),{method:'POST',body:{name:'www'}}),
    error=>error.status===403&&error.message==='服务端拒绝写入');
});

test('server page requests preserve role and encode literal searches',()=>{
  const request=new URL(pagePath(pathFor('a/alpha/default','zone-id','', 'admin'),{
    limit:12,after:'abcdef',q:'%_ 搜索',type:'TXT',
  }), 'http://localhost');
  assert.equal(request.pathname,'/api/dns/zones/zone-id/records');
  assert.deepEqual(Object.fromEntries(request.searchParams),{
    scope:'a/alpha/default',role:'admin',limit:'12',after:'abcdef',q:'%_ 搜索',type:'TXT',
  });
});
