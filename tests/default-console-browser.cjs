const {urlScope}=require('./workspace-url-fixture.cjs');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_IAM_TEST,out=process.env.ACLOUD_CONSOLE_OUT;
const custom = process.env.ACLOUD_TEST_PRODUCT_DOMAINS === '1';
const host = key => {
  const url = new URL(origin);
  if(custom&&key)url.hostname=key+'.acloud.example.test';
  return url.origin;
};
const pw=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
const account='a/engineering',project=account+'/monitoring';
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,args:['--no-sandbox','--disable-dev-shm-usage'],
      ...(custom?{proxy:{server:'http://127.0.0.1:'+new URL(origin).port,bypass:'localhost,127.0.0.1'}}:{})});
  try{
    const page=await browser.newPage({viewport:{width:1380,height:880},deviceScaleFactor:1});
    const errors=[];
    page.on('pageerror',e=>errors.push(e.message));
    const shot=name=>page.screenshot({path:path.join(out,name),animations:'disabled'});
    const api=async(url,status=200,data)=>{
      const r=await page.evaluate(async ({url,data})=>{
        const res=await fetch(url,data===undefined?{}:{method:'POST',
          headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
        return {status:res.status, body:await res.text()};
      },{url,data});
      assert.equal(r.status,status,r.body);
      return status===204?null:JSON.parse(r.body);
    };
    // No Origin or a mismatched Origin must not mask authentication checks.
    const targetPort=process.env.ACLOUD_DIRECT_WEB_PORT??new URL(origin).port;
    for(const requestOrigin of [undefined, 'http://different.localhost']){
      const reply=await page.request.post('http://127.0.0.1:' + targetPort + '/api/login',{
        headers:requestOrigin?{Origin:requestOrigin}:{},data:{username:'not_a_user',password:'wrong'},
      });
      assert.equal(reply.status(),401);
    }
    await page.goto(origin);
    await page.getByTestId('login-username').fill('gaoyan');
    await page.getByLabel('密码',{exact:true}).fill(pw);
    await page.getByTestId('login-submit').click();
    await page.getByRole('heading',{name:'欢迎，高岩',exact:true}).waitFor();
    assert.equal(new URL(page.url()).pathname,'/');
    assert.equal((await api('/api/session')).mode,'scoped-db');
    await shot('01-ACloud-首页.png');
    await page.getByTestId('home-iam').click();
    const iamPath=custom?'':'/iam';
    await page.waitForURL(u=>u.origin===host('iam')&&u.pathname===iamPath+'/users');
    await page.getByRole('heading',{name:'用户',exact:true}).waitFor();
    const navigation=page.getByRole('navigation',{name:'管理工作区'});
    const nav=await navigation.getByRole('link').allTextContents();
    assert.equal(nav[0],'用户');
    assert.equal(nav.at(-1),'项目管理');
    assert.ok(nav.includes('授权全览'));
    assert.ok(!nav.includes('总览'));
    assert.ok(!nav.includes('系统资源'));
    assert.equal(await page.getByTestId('open-account').count(),0);
    const update=async(change)=>{
      const version=(await api('/api/scoped/catalog/system')).revision;
      return api('/api/scoped/changes',201,{expected_revision:version,change});
    };
    await update({kind:'account',owner_user:'gaoyan',id:'engineering',name:'研发中心'});
    await update({kind:'project',account,id:'monitoring',name:'监控平台'});
    await page.goto(host('iam')+'/iam/?scope=system#scoped?scope=system&tab=overview');
    await page.getByRole('heading',{name:'用户',exact:true}).waitFor();
    assert.equal(page.url(),host('iam')+iamPath+'/users?scope=system');
    await page.getByRole('link',{name:'策略',exact:true}).click();
    await page.getByRole('heading',{name:'策略',exact:true}).waitFor();
    assert.equal(page.url(),host('iam')+iamPath+'/policies?scope=system');
    await page.reload();
    await page.getByRole('heading',{name:'策略',exact:true}).waitFor();
    await page.goBack();
    await page.getByRole('heading',{name:'用户',exact:true}).waitFor();
    await page.goto(host('iam')+iamPath+'/roles?'+new URLSearchParams({scope:project}));
    await page.getByRole('heading',{name:'角色',exact:true}).waitFor();
    assert.equal(urlScope(page.url()),project);
    await page.goto(host('iam')+iamPath+'/');
    await page.waitForURL(u=>u.pathname===iamPath+'/users'&&u.searchParams.get('account')==='engineering'&&u.searchParams.get('project')===''&&u.searchParams.get('role')==='');
    await page.getByRole('heading',{name:'用户',exact:true}).waitFor();
    assert.equal(await navigation.getByRole('link',{name:'系统资源',exact:true}).count(),0);
    assert.equal((await navigation.getByRole('link').allTextContents()).at(-1),'项目管理');
    await shot('02-IAM-默认用户页.png');
    await navigation.getByRole('link',{name:'项目管理',exact:true}).click();
    await page.getByRole('heading',{name:'项目管理',exact:true}).waitFor();
    await page.getByText('monitoring',{exact:true}).click();
    await page.waitForURL(u=>u.pathname===iamPath+'/projects/detail/groups'&&u.searchParams.get('project')==='monitoring');
    await page.getByRole('heading',{name:'监控平台',exact:true}).waitFor();
    await page.getByRole('tab',{name:'策略',exact:true}).click();
    await page.waitForURL(u=>u.pathname===iamPath+'/projects/detail/policies');
    await page.reload();
    await page.getByRole('tab',{name:'策略',exact:true,selected:true}).waitFor();
    await page.getByRole('link',{name:'返回项目列表'}).click();
    await page.getByRole('heading',{name:'项目管理',exact:true}).waitFor();
    assert.equal(urlScope(page.url()),account);
    await page.getByRole('link',{name:'返回 ACloud 首页',exact:true}).click();
    await page.getByTestId('home-kubernetes').click();
    await page.waitForURL(u=>u.origin===host('kubernetes')&&u.pathname===(custom?'/':'/kubernetes/'));
    await page.getByRole('heading',{name:'全部集群',exact:true}).waitFor();
    assert.equal(await page.getByLabel('密码',{exact:true}).count(),0);
    const empty=await api('/api/kubernetes/clusters?'+new URLSearchParams({scope:account}));
    assert.deepEqual(empty.items,[]);
    const registered=await page.request.post(host('kubernetes')+'/api/kubernetes/clusters?'+new URLSearchParams({scope:project}),{
      headers:{'X-ACloud-Intent':'cluster-mutation'},data:{name:'监控集群',description:''},
    });
    assert.equal(registered.status(),201,await registered.text());
    // This fixture logs in as a user explicitly bound to the platform-admin
    // wildcard policy. Test its allowed action, not an ordinary user's denial.
    await page.goto(host('kubernetes')+(custom?'/':'/kubernetes/')+'?account=engineering&project=monitoring&role=');
    await page.getByText('监控集群',{exact:true}).waitFor();
    assert.equal((await api('/api/kubernetes/clusters?'+new URLSearchParams({scope:project}))).items.length,1);
    await shot('03-Kubernetes-从主页进入.png');
    if(custom){
      const cookies=await page.context().cookies();
      const session=cookies.find(c=>c.name==='acloud_scope_review');
      assert.equal(session?.domain,'.acloud.example.test');
      assert.equal(session?.httpOnly,true);
      await page.getByTestId('product-menu').click();
      await page.getByTestId('product-iam').click();
      await page.waitForURL(u=>u.origin===host('iam')&&u.pathname==='/');
      assert.equal((await api('/api/session')).authenticated,true);
    }
    await page.getByRole('link',{name:'返回 ACloud 首页',exact:true}).click();
    await page.getByTestId('home-iam').waitFor();
    const person=page.getByLabel('个人菜单：高岩');
    const logout=page.getByRole('button',{name:'退出登录',exact:true});
    assert.equal(await logout.isVisible(),false);
    await person.click();
    await logout.waitFor();
    await page.keyboard.press('Escape');
    assert.equal(await logout.isVisible(),false);
    assert.equal(await person.evaluate(el=>document.activeElement===el),true);
    await person.click();
    await page.getByRole('heading',{name:'欢迎，高岩',exact:true}).click();
    assert.equal(await logout.isVisible(),false);
    await page.setViewportSize({width:390,height:844});
    await person.click();
    const menuBox=await logout.boundingBox();
    assert.ok(menuBox.x>=0 && menuBox.x+menuBox.width<=390);
    await logout.click();
    await page.getByLabel('密码',{exact:true}).waitFor();
    if(custom){
      await page.goto(host('iam')+'/');
      await page.waitForURL(u=>u.origin===origin);
      await page.getByLabel('密码',{exact:true}).waitFor();
      assert.equal((await api('/api/session')).authenticated,false);
    }
    const old=await browser.newPage();
    await old.route('**/api/session',r=>r.fulfill({json:{authenticated:true,expires_at:'2026-12-06T14:58:12.065Z'}}));
    await old.goto(origin);
    await old.getByRole('alert').getByText(/还连接着旧的 IAM 服务/).waitFor();
    assert.equal(await old.getByTestId('home-iam').count(),0);
    assert.deepEqual(errors,[]);
    console.log('Default dev deployment: first boot bootstraps personal login, root lands on ACloud home, IAM and independent Kubernetes routes use one browser session, the system role can view registered resources, and old backend has no UI fallback.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
