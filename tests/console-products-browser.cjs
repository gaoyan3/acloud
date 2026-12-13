const assert=require('node:assert/strict');
const path=require('node:path');
const crypto=require('node:crypto');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const iam=process.env.ACLOUD_IAM_TEST,kube=process.env.ACLOUD_KUBE_TEST,out=process.env.ACLOUD_CONSOLE_OUT;
const owner=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
const reader=crypto.randomBytes(24).toString('base64url');
const one='a/engineering',two='a/customer',mon=one+'/monitoring',net=one+'/network',client=two+'/monitoring';
const devRole=one+'/dev-clusters';
const cluster=x=>'arn:acloud:kubernetes:::cluster/'+x;
const shot=name=>path.join(out,name);
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage','--host-resolver-rules=MAP iam.localhost 127.0.0.1, MAP kube.localhost 127.0.0.1']});
  try{
    const c=await browser.newContext({viewport:{width:1380,height:880},deviceScaleFactor:1});
    const page=await c.newPage(),system=await c.newPage();
    const faults=[];
    page.on('pageerror',e=>faults.push(e.message));
    async function login(p,username,password){
      await p.getByTestId('login-username').fill(username);
      await p.getByTestId('login-password').fill(password);
      await p.getByTestId('login-submit').click();
    }
    async function read(p,url,status=200,data){
      const r=await p.evaluate(async({url,data})=>{
        const reply=await fetch(url,data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
        return {status:reply.status,value:reply.status===204?null:await reply.json()};
      },{url,data});
      assert.equal(r.status,status,JSON.stringify(r));
      return r.value;
    }
    await system.goto(iam);
    await login(system,'review-owner',owner);
    await system.getByTestId('home-iam').click();
    await system.getByTestId('person-menu').waitFor();
    const rev=async()=> (await read(system,'/api/scoped/catalog/system')).revision;
    const write=async change=>read(system,'/api/scoped/changes',201,{expected_revision:await rev(),change});
    for(const [id,name] of [['engineering','研发中心'],['customer','客户交付']])await write({kind:'account',owner_user:'review-owner',id,name});
    for(const [account,id,name] of [[one,'monitoring','监控平台'],[one,'network','网络服务'],[two,'monitoring','客户监控']])
      await write({kind:'project',account,id,name});
    const policy={Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'kubernetes:ListClusters',Resource:'*'}]};
    await write({kind:'policy',scope:'system',id:'cluster-reader',name:'集群浏览',reusable:true,document_json:JSON.stringify(policy)});
    await write({kind:'role',scope:one,id:'dev-clusters',name:'开发',reusable:true,policies:['system/cluster-reader']});
    await write({kind:'role',scope:one,id:'ops-clusters',name:'运维',reusable:true,policies:['system/cluster-reader']});
    await write({kind:'role',scope:two,id:'client-clusters',name:'交付',reusable:true,policies:['system/cluster-reader']});
    await write({kind:'user',id:'review-developer',name:'林可',password:reader});
    for(const scope of [client,one])await write({kind:'add_member',username:'review-developer',scope});
    for(const [scope,role] of [[mon,devRole],[net,one+'/ops-clusters'],[client,two+'/client-clusters']])
      await write({kind:'grant',subject_kind:'user',subject:'review-developer',scope,role});
    for(const [scope,id,name] of [[mon,'engineering-monitoring','监控集群'],[net,'engineering-network','网络联调集群'],[client,'customer-monitoring','客户交付集群']])
      await write({kind:'resource',scope,id:cluster(id),name,resource_type:'cluster'});

    const guest=await browser.newContext({viewport:{width:1380,height:880}});
    const p=await guest.newPage();
    p.on('pageerror',e=>faults.push(e.message));
    let lastCallback;
    p.on('request',request=>{const u=new URL(request.url());if(u.origin===kube&&u.pathname==='/auth/callback')lastCallback=request.url();});
    await p.goto(iam);
    await login(p,'review-developer',reader);
    await p.getByTestId('home-iam').waitFor();
    await p.goto(iam+'/iam/?'+new URLSearchParams({scope:one,role:devRole}));
    await p.getByTestId('active-role').getByText('开发',{exact:true}).waitFor();
    const iamProduct=p.locator('.ac-console-header').getByTestId('product-menu');
    await iamProduct.waitFor();
    assert.equal(await p.locator('.scope-sidebar').getByTestId('product-menu').count(),0);
    const iamHeader=await p.locator('.ac-console-header').boundingBox();
    assert(iamHeader.y<=1&&iamHeader.width>=1370);
    assert((await p.locator('.scope-sidebar').boundingBox()).y>=iamHeader.height-1);
    assert.equal(await p.getByTestId('product-options').isVisible(),false);
    await iamProduct.hover();
    assert.equal(await p.getByTestId('product-options').isVisible(),false);
    await iamProduct.focus();
    await p.keyboard.press('Enter');
    await p.getByTestId('product-kubernetes').waitFor();
    await p.keyboard.press('Escape');
    await p.getByTestId('product-options').waitFor({state:'hidden'});
    await iamProduct.click();
    await p.getByTestId('product-kubernetes').waitFor();
    await p.screenshot({path:shot('01-IAM-左侧产品图标.png'),animations:'disabled'});
    await p.getByTestId('product-kubernetes').click();
    await p.waitForURL(u=>u.origin===kube);
    // The Kubernetes home may present a single explicit "统一登录" button
    // or automatically begin the configured local handoff.
    const entry=p.getByRole('link',{name:/使用 ACloud 账号登录|使用 ACloud 登录|统一登录/});
    const action=p.getByRole('button',{name:/使用 ACloud 账号登录|使用 ACloud 登录|统一登录/});
    const show=p.getByText('监控集群',{exact:true});
    await Promise.race([show.waitFor(),entry.first().waitFor(),action.first().waitFor()]);
    if(await entry.first().isVisible())await entry.first().click();
    if(await action.first().isVisible())await action.first().click();
    await show.waitFor();
    assert.equal((new URL(p.url())).origin,kube);
    assert.equal(await p.getByTestId('login-password').count(),0);
    assert.equal(await p.getByText('网络联调集群',{exact:true}).count(),0);
    assert.equal((await read(p,'/api/kubernetes/clusters?'+new URLSearchParams({scope:one,role:devRole}))).items.length,1);
    assert.equal((await read(p,'/api/kubernetes/clusters?'+new URLSearchParams({scope:one}))).items.length,2);
    await read(p,'/api/kubernetes/clusters?'+new URLSearchParams({scope:client,role:devRole}),403);
    const cookies=await guest.cookies();
    assert(cookies.some(x=>x.name==='acloud_scope_review'&&x.domain==='iam.localhost'));
    assert(cookies.some(x=>x.name==='acloud_kube_session'&&x.domain==='kube.localhost'));
    assert(!cookies.some(x=>x.name==='acloud_scope_review'&&x.domain==='kube.localhost'));
    await p.screenshot({path:shot('02-Kubernetes-我的集群.png'),animations:'disabled'});
    await p.getByRole('button',{name:/监控集群/}).click();
    await p.getByText('集群详情',{exact:true}).waitFor();
    await p.screenshot({path:shot('03-Kubernetes-集群详情.png'),animations:'disabled'});
    const drawerClose=p.getByRole('button',{name:'关闭详情',exact:true});
    await drawerClose.waitFor();
    await drawerClose.focus();
    await p.keyboard.press('Escape');
    await p.getByText('集群详情',{exact:true}).waitFor({state:'hidden'});
    assert(lastCallback);
    const replay=await guest.newPage();
    assert.equal((await replay.goto(lastCallback)).status(),403);
    await replay.close();
    const kubeProduct=p.locator('.ac-console-header').getByTestId('product-menu');
    await kubeProduct.waitFor();
    assert.equal(await p.locator('.kw-rail').getByTestId('product-menu').count(),0);
    const kubeHeader=await p.locator('.ac-console-header').boundingBox();
    assert(kubeHeader.y<=1&&kubeHeader.width>=1370);
    assert((await p.locator('.kw-rail').boundingBox()).y>=kubeHeader.height-1);
    assert.equal(await p.getByTestId('product-options').isVisible(),false);
    await kubeProduct.click();
    await p.getByTestId('product-iam').waitFor();
    await p.screenshot({path:shot('04-Kube-左侧产品图标.png'),animations:'disabled'});
    await p.getByRole('heading',{name:'全部集群',exact:true}).click();
    await p.getByTestId('product-options').waitFor({state:'hidden'});
    await p.setViewportSize({width:390,height:844});
    await kubeProduct.click();
    await p.getByTestId('product-iam').waitFor();
    const mobileMenu=await p.getByTestId('product-options').boundingBox();
    assert(mobileMenu&&mobileMenu.x>=0&&mobileMenu.x+mobileMenu.width<=390);
    await p.screenshot({path:shot('05-Kube-窄屏产品菜单.png'),animations:'disabled'});
    await p.keyboard.press('Escape');
    await p.getByTestId('product-options').waitFor({state:'hidden'});
    await p.setViewportSize({width:1380,height:880});
    await kubeProduct.click();
    await p.getByTestId('product-iam').click();
    await p.waitForURL(u=>u.origin===iam);
    await p.getByTestId('active-role').getByText('开发',{exact:true}).waitFor();

    // Drop the original IAM session and verify the downstream session is rejected.
    await read(p,'/api/logout',204,{});
    await p.goto(kube);
    assert.equal((await read(p,'/api/session')).authenticated,false);

    const cold=await browser.newContext();
    const fresh=await cold.newPage();
    await fresh.goto(kube+'/?'+new URLSearchParams({scope:client}));
    const coldEntry=fresh.getByRole('link',{name:/使用 ACloud 账号登录|使用 ACloud 登录|统一登录/});
    const coldButton=fresh.getByRole('button',{name:/使用 ACloud 账号登录|使用 ACloud 登录|统一登录/});
    const password=fresh.getByTestId('login-password');
    await Promise.race([password.waitFor(),coldEntry.first().waitFor(),coldButton.first().waitFor()]);
    if(await coldEntry.first().isVisible())await coldEntry.first().click();
    if(await coldButton.first().isVisible())await coldButton.first().click();
    await fresh.waitForURL(u=>u.origin===iam);
    await login(fresh,'review-developer',reader);
    await fresh.getByText('客户交付集群',{exact:true}).waitFor();
    assert.equal((new URL(fresh.url())).origin,kube);
    assert.equal(await fresh.getByText('网络联调集群',{exact:true}).count(),0);
    await read(fresh,'/api/kubernetes/clusters?'+new URLSearchParams({scope:two,role:devRole}),403);
    assert.deepEqual(faults,[]);
    console.log('Product menu: sidebar icon only, hover does not open, keyboard Escape and outside click close, and 390px popup fits.');
    console.log('Two independent Vite apps on iam.localhost and kube.localhost. Native MySQL; one personal login across distinct host-only Cookies; context preserved both directions; only authorized fixture clusters; IAM logout invalidates downstream; first-time Kubernetes entry returns after IAM login.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
