import assert from 'node:assert/strict';
import test from 'node:test';
import { parseWorkspace, resolveWorkspace, validOrigin, workspaceHref } from '../src/workspace.mjs';
import { clusterHref, inventoryHref, loginHref, registerCluster } from '../src/api.mjs';

const scopes = [
  { id: 'system', kind: 'system', access: true },
  { id: 'a/one', kind: 'account', access: false },
  { id: 'a/one/p1', kind: 'project', parent: 'a/one', access: true },
  { id: 'a/one/p2', kind: 'project', parent: 'a/one', access: false },
];
const roles = { 'a/one': [{ id: 'developer', name: '开发', scopes: ['a/one/p1'] }] };

test('parent remains a selector choice but the implicit scope is the readable project', () => {
  const state=resolveWorkspace(scopes,{scope:null,role:null},roles);
  assert.equal(state.selected.id,'a/one/p1');
  assert.equal(state.account.id,'a/one');
  assert.deepEqual(state.accounts.map(row=>row.id),['a/one']);
  assert.deepEqual(state.projects.map(row=>row.id),['a/one/p1','a/one/p2']);
  assert.deepEqual(state.requested,{scope:'a/one/p1',role:null});
  assert.equal(resolveWorkspace(scopes,{scope:null,role:null},roles,'a/one').selected.id,'a/one/p1');
});

test('authorized account is preferred to navigation-only accounts and no access leaves no default',()=>{
  const usable=[...scopes,{id:'a/two',kind:'account',access:true}];
  assert.equal(resolveWorkspace(usable,{scope:null,role:null},roles,'system').selected.id,'a/two');
  assert.equal(resolveWorkspace(usable,{scope:null,role:null},roles,'a/one/p1').selected.id,'a/one/p1');
  const empty=resolveWorkspace(scopes.filter(s=>s.id!=='a/one/p1'),{scope:null,role:null},roles);
  assert.equal(empty.selected,null);
  assert.deepEqual(empty.requested,{scope:null,role:null});
  assert.deepEqual(resolveWorkspace(usable,{scope:'a/one',role:'unavailable'},roles,'a/two').requested,
    {scope:'a/one',role:'unavailable'});
});

test('an explicit missing scope or revoked role is preserved for the server decision', () => {
  for(const scope of ['a/two','a/one/p2','a/forged','system']){
    const state=resolveWorkspace(scopes,{scope,role:'removed'},roles);
    assert.deepEqual(state.requested,{scope,role:'removed'});
  }
  const chosen=resolveWorkspace(scopes,{scope:'a/one/p1',role:'developer'},roles);
  assert.deepEqual(chosen.roles.map(role=>role.id),['developer']);
});

test('product navigation and auth preserve only the intended local path and workspace query', () => {
  const base = 'https://kube.example/';
  const href = new URL('https://kube.example/?aux=yes#old');
  const link = workspaceHref(href.href, { scope: 'a/one/p1', role: 'developer' });
  assert.equal(link,'/?aux=yes&account=one&project=p1&role=developer');
  assert.deepEqual(parseWorkspace(new URL(link, base).href), { scope: 'a/one/p1', role: 'developer' });
  assert.equal(new URL(loginHref(new URL(link, base).href), base).searchParams.get('return_to'), '/?scope=a%2Fone%2Fp1&role=developer');
  assert.equal(new URLSearchParams(clusterHref('a/one/p1','developer').split('?')[1]).get('scope'), 'a/one/p1');
  assert.equal(validOrigin('https://iam.example'), 'https://iam.example');
  for (const unsafe of ['javascript:alert(1)', 'https://iam.example/path', 'https://admin:password@iam.example']) assert.equal(validOrigin(unsafe), undefined);
});

test('cluster registration forwards a narrowed role and surfaces a backend denial',async t=>{
  const originalFetch=globalThis.fetch;
  t.after(()=>{globalThis.fetch=originalFetch;});
  globalThis.fetch=async (url,options)=>{
    const target=new URL(url,'https://kubernetes.acloud.example.test');
    assert.equal(target.pathname,'/api/kubernetes/clusters');
    assert.equal(target.searchParams.get('scope'),'a/one/p1');
    assert.equal(target.searchParams.get('role'),'a/one/p1/reader');
    assert.equal(options.headers['X-ACloud-Intent'],'cluster-mutation');
    assert.equal(options.method,'POST');
    return Response.json({error:'服务端拒绝录入集群'},{status:403});
  };
  await assert.rejects(registerCluster('a/one/p1','a/one/p1/reader',{name:'example'}),
    error=>error.status===403&&error.message==='服务端拒绝录入集群');
});

test('lists preserve scope, role, filters and exact server cursor',()=>{
  const params=path=>new URLSearchParams(path.split('?')[1]);
  assert.deepEqual(Object.fromEntries(params(clusterHref('a/core','a/core/read',{
    limit:20,q:'north & observability',after:'cluster-x',
  }))),{scope:'a/core',role:'a/core/read',after:'cluster-x',limit:'20',q:'north & observability'});
  const pod=params(inventoryHref('pods','a/core/observability',null,{
    cluster:'fleet-1',namespace:'data',q:'handler',after:'fleet-1/data/pod-7',
  }));
  assert.equal(pod.get('after'),'fleet-1/data/pod-7');
  assert.equal(pod.get('namespace'),'data');
  assert.equal(params(inventoryHref('nodes','a/core',null,{cluster:'fleet-1',namespace:'ignored'})).has('namespace'),false);
});
