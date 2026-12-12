// The old console route retires the UI, not the authorized diagnostic API.
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const origin=process.env.ACLOUD_SCOPE_UI;
    const page=await browser.newPage();
    page.setDefaultTimeout(12000);
    const post=(pathname,data,intent)=>page.request.post(origin+'/api'+pathname,{
      headers:{Origin:origin,...(intent?{'X-ACloud-Intent':intent}:{})},data,
    });
    const login=await post('/login',{username:'admin',password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD});
    assert.equal(login.status(),200,await login.text());
    const query=new URLSearchParams({account:'default',project:'default',role:'a/default/account-admin'});
    const checks=[];
    page.on('request',r=>{if(new URL(r.url()).pathname==='/api/scoped/check')checks.push(r.url());});
    await page.goto(origin+'/iam/checks?'+query);
    await page.getByRole('heading',{name:'用户',exact:true}).waitFor();
    assert.equal(new URL(page.url()).pathname,'/iam/users');
    assert.equal(new URL(page.url()).search, '?'+query);
    assert.equal(await page.getByRole('link',{name:'鉴权验证',exact:true}).count(),0);
    assert.equal(await page.getByRole('button',{name:'运行鉴权验证',exact:true}).count(),0);
    assert.equal(await page.locator('textarea[name=resources]').count(),0);
    for(const section of ['授权绑定','授权全览']){
      await page.getByRole('link',{name:section,exact:true}).click();
      await page.getByRole('heading',{name:section,exact:true}).waitFor();
    }
    assert.deepEqual(checks,[],'rendering console pages must not simulate policy decisions');
    // Open the native disclosures and hit Escape before the asynchronous
    // toggle event can run. Focus must return to the most recent trigger.
    const disclosure=await page.getByTestId('person-menu').evaluate(person=>{
      const product=document.querySelector('[data-testid="product-menu"]');
      const open=el=>el.parentElement.open;
      const escape=()=>document.activeElement.dispatchEvent(new KeyboardEvent('keydown',
        {key:'Escape',bubbles:true,cancelable:true}));
      person.focus();person.click();
      product.focus();product.click();
      const both=open(person)&&open(product);
      escape();
      const productOnly=!open(product)&&open(person)&&document.activeElement===product;
      escape();
      return {both,productOnly,personClosed:!open(person)&&document.activeElement===person};
    });
    assert.deepEqual(disclosure,{both:true,productOnly:true,personClosed:true},'Escape must work before toggle dispatch');
    const person=page.getByTestId('person-menu');
    const personal=page.getByTestId('person-accounts');
    for(const key of ['Enter','Space']){
      await person.press(key);
      await personal.waitFor({state:'visible'});
      await page.keyboard.press('Escape');
      await personal.waitFor({state:'hidden'});
      assert.equal(await person.evaluate(el=>el===document.activeElement),true);
    }
    await person.click();
    const switchAccount=page.getByTestId('open-account-picker');
    await switchAccount.click();
    const search=page.getByRole('searchbox',{name:'搜索账号'});
    await search.press('Escape');
    await search.waitFor({state:'hidden'});
    await personal.waitFor({state:'visible'});
    assert.equal(await switchAccount.evaluate(el=>el===document.activeElement),true);
    await page.keyboard.press('Escape');
    await personal.waitFor({state:'hidden'});


    const username='check-subject-peer';
    const session=await (await page.request.get(origin+'/api/session')).json();
    const peer=await post('/account/changes',{expected_revision:session.revision,change:{
      kind:'user',username,password:randomBytes(24).toString('base64url'),
    }},'account-admin');
    assert.equal(peer.status(),201,await peer.text());
    const peerId=(await peer.json()).id;
    const input={action:'docs:Get',resources:['arn:jaco:docs:::bucket/browser-check']};
    const active_role={account:'a/default',role:'a/default/account-admin'};
    const self=await post('/scoped/check',{...input,active_role,user:'admin'});
    assert.equal(self.status(),200,await self.text());
    assert.equal((await self.json()).user,session.user.id);
    const denied=await post('/scoped/check',{...input,active_role,user:username});
    assert.equal(denied.status(),403,await denied.text());
    assert.match((await denied.json()).error,/选定角色时只能验证自己的权限/);
    const permitted=await post('/scoped/check',{...input,user:username});
    assert.equal(permitted.status(),200,await permitted.text());
    assert.equal((await permitted.json()).user,peerId);
    console.log('Old checks URL returns to Users preserving workspace; adjacent navigation, Escape and existing diagnostic API permissions remain intact.');
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
