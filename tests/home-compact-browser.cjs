const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_IAM_TEST;
const host=service=>{
  const url=new URL(origin);
  url.hostname=service+'.acloud.example.test';
  return url.origin;
};
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],
    proxy:{server:'http://127.0.0.1:'+new URL(origin).port,bypass:'localhost,127.0.0.1'}});
  try{
    const page=await browser.newPage({viewport:{width:1380,height:880}});
    const errors=[];page.on('pageerror',e=>errors.push(e.message));
    const match=(url,api)=>r=>{
      const request=new URL(r.url());
      return request.origin===url&&request.pathname==='/api/'+api;
    };
    async function expectHomeResponse(response){
      assert.equal(response.status(),200);
      assert.equal((await response.request().allHeaders())['x-acloud-session-view'],undefined);
      const body=await response.json();
      assert.equal(body.authenticated,true);
      assert.equal(body.mode,'scoped-db');
      assert.equal(body.user.username,'gaoyan');
      assert.equal(body.session_view,'home-v1');
      for(const collection of ['scopes','roles_by_account','default_scope'])
        assert.equal(Object.prototype.hasOwnProperty.call(body,collection),false,collection);
      return body;
    }
    async function json(url,change,status=change===undefined?200:201){
      const r=await page.evaluate(async ({url,change})=>{
        const res=await fetch(url,change===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(change)});
        return {status:res.status,body:await res.json()};
      },{url,change});
      assert.equal(r.status,status,JSON.stringify(r.body));
      return r.body;
    }
    await page.goto(origin);
    await page.getByTestId('login-username').fill('gaoyan');
    await page.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    const post=page.waitForResponse(match(origin,'login'));
    await page.getByTestId('login-submit').click();
    const login=await expectHomeResponse(await post);
    const name=login.user.display_name||login.user.id;
    const welcome=page.getByRole('heading',{name:'欢迎，'+name,exact:true});
    await welcome.waitFor();

    const session=(await page.context().cookies()).find(c=>c.name==='acloud_scope_review');
    assert.equal(session?.domain,'.acloud.example.test');
    assert.equal(session?.httpOnly,true);

    await page.getByTestId('home-iam').click();
    await page.waitForURL(u=>u.origin===host('iam'));
    await page.getByRole('heading',{name:'用户',exact:true}).waitFor();
    const base=await json('/api/session');
    assert.equal(base.authenticated,true);
    const accountId='a/compact-test';
    await json('/api/scoped/changes',{expected_revision:base.revision,change:{
      kind:'account',owner_user:'gaoyan',code:'compact-test',name:'轻量首页测试',
    }});
    const scoped=await json('/api/session');
    assert.equal(scoped.session_view,'home-v1');
    assert.equal(scoped.scopes,undefined);
    const newContext=await json('/api/scoped/workspace-context',{product:'iam',scope:accountId},200);
    assert.equal(newContext.selected.id,accountId);

    const get=page.waitForResponse(match(origin,'session'));
    await page.goto(origin);
    const light=await expectHomeResponse(await get);
    assert.equal(light.revision,scoped.revision);
    assert.equal(light.user.id,scoped.user.id);
    await welcome.waitFor();
    await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'01-首页轻量会话.png'),animations:'disabled'});
    const inspections=[
      ['kubernetes','/api/session',body=>body.authenticated&&body.session_view==='home-v1'&&!('scopes' in body)],
      ['dns','/api/dns/profile?'+new URLSearchParams({scope:accountId}),body=>body.current?.id===accountId&&!('scopes' in body)],
      ['account','/api/account/summary',body=>body.authenticated&&body.user.id===login.user.id&&!('scopes' in body)],
    ];
    for(const [service,api,check] of inspections){
      await page.goto(origin);
      await page.getByTestId('home-'+service).click();
      await page.waitForURL(u=>u.origin===host(service));
      assert.ok(check(await json(api)),service);
      assert.equal(await page.getByLabel('密码',{exact:true}).count(),0,service);
    }
    await page.goto(origin);
    await welcome.waitFor();
    await page.getByLabel('个人菜单：'+name).click();
    await page.getByRole('button',{name:'退出登录',exact:true}).click();
    await page.getByLabel('密码',{exact:true}).waitFor();
    assert.equal((await json('/api/session')).authenticated,false);
    assert.deepEqual(errors,[]);
    console.log(`Identity-only login/session, IAM/Kubernetes/DNS/Account same-cookie hops and logout passed.`);
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
