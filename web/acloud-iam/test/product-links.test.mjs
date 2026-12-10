import test from 'node:test';
import assert from 'node:assert/strict';
import {deployedConsoleLinks,productMenuHref,consoleLoginHref,consoleResumeHref} from '../../packages/console-shell/product-links.mjs';

test('every product switches to the sibling host root on a custom deployment DNS suffix',()=>{
  for(const scheme of ['http','https']){
    for(const home of ['acloud.example.test','acloud.lab.test']){
      const hosts={home,iam:'iam.'+home,kubernetes:'kubernetes.'+home,account:'account.'+home,dns:'dns.'+home};
      const links=Object.fromEntries(Object.entries(hosts).map(([key,host])=>[key,scheme+'://'+host+':8443/']));
      for(const from of Object.values(hosts)){
        const current=scheme+'://'+from+':8443/roles?account=wrong#unrelated';
        assert.deepEqual(deployedConsoleLinks(current),links);
        for(const key of Object.keys(links)){
          const href=productMenuHref(links[key],{scope:'a/engineering/monitoring',role:'a/engineering/reader'},key,current);
          const url=new URL(href);
          assert.equal(url.origin+'/',links[key]);
          assert.equal(url.pathname,'/');
          assert.equal(url.hash,'');
          assert.equal(url.searchParams.get('account'),key==='account'?null:'engineering');
          assert.equal(url.searchParams.get('project'),key==='account'?null:'monitoring');
        }
      }
    }
  }
});

test('custom-host login and return keep the product and workspace without cross-site redirects',()=>{
  const page='https://iam.acloud.lab.test/roles?account=engineering&project=&role=';
  const login=new URL(consoleLoginHref('iam',page));
  assert.equal(login.origin,'https://acloud.lab.test');
  assert.equal(consoleResumeHref(login.href),page);
  login.searchParams.set('entry_page','//outside.example.test/roles');
  assert.equal(consoleResumeHref(login.href),null);
  login.searchParams.set('entry_page','/roles');
  login.searchParams.set('entry_product','outside');
  assert.equal(consoleResumeHref(login.href),null);
});

test('unknown hosts and local development do not infer product siblings',()=>{
  for(const url of ['http://localhost:8090/','http://127.0.0.1:8090/','https://other.acloud.lab.test/',
    'https://notacloud.lab.test/','https://acloud.lab.test@outside.example.test/','ftp://acloud.lab.test/',
    'https://acloud.lab.test/?to=outside.example.test']){
    if(url.includes('?to=')){assert.equal(deployedConsoleLinks(url).home,'https://acloud.lab.test/');continue;}
    assert.equal(deployedConsoleLinks(url),null);
  }
  assert.equal(productMenuHref('/iam/',null,'iam','http://localhost:8090/'),'http://localhost:8090/iam/');
  assert.equal(productMenuHref('http://outside.example.test/',null,'iam','http://acloud.lab.test/'),null);
});
