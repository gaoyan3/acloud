// Browser state regression. The check replies are controlled so delivery
// order is deterministic, independent of Policy response times.
const assert=require('node:assert/strict');
const {createServer}=require('node:http');
const {randomBytes}=require('node:crypto');
const {readFile}=require('node:fs/promises');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const dist=process.env.ACLOUD_CHECK_TEST_DIST;
const account={kind:'account',id:'a/default',name:'default'};
const project={kind:'project',id:'a/default/default',name:'默认项目',parent:account.id};
const roleId='a/default/account-admin';
const resource='arn:jaco:docs:::bucket/browser-check';

(async()=>{
  let server, browser;
  try{
    let origin=process.env.ACLOUD_SCOPE_UI;
    if(dist){
      server=createServer(async(req,res)=>{
        const pathname=new URL(req.url,'http://localhost').pathname;
        const asset=pathname.match(/^\/iam\/assets\/([\w.-]+\.(?:js|css))$/)?.[1];
        try{
          const data=await readFile(path.join(dist,asset?'assets/'+asset:'index.html'));
          res.writeHead(200,{'Content-Type':!asset?'text/html':asset.endsWith('.js')?'text/javascript':'text/css'}).end(data);
        }catch{res.writeHead(404).end();}
      });
      await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
      origin='http://127.0.0.1:'+server.address().port;
    }
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
    const page=await browser.newPage();
    page.setDefaultTimeout(12000);
    if(dist){
      let selected=account;
      await page.route('**/api/scoped/workspace-context',route=>{
        const q=route.request().postDataJSON();
        selected=q.scope===project.id?project:account;
        return route.fulfill({json:{session_view:'workspace-v1',user:{id:'fixture-user',username:'fixture'},
          selected,account,role_account:account.id,selected_role:q.role?{id:q.role,name:'账号管理员'}:null}});
      });
      await page.route('**/api/scoped/catalog/**',route=>route.fulfill({json:{scope:selected}}));
    }else{
      const login=await page.request.post(origin+'/api/login',{headers:{Origin:origin},
        data:{username:'admin',password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD}});
      assert.equal(login.status(),200,await login.text());
    }
    const earlier=[], sendReply=[];
    await page.route('**/api/scoped/check',async route=>{
      const q=route.request().postDataJSON();
      earlier.push(q);
      const reply=await new Promise(resolve=>{sendReply.push(resolve);});
      await route.fulfill(reply).catch(()=>{}); // A fixed client can abort.
    });
    const begin=async(actions)=>{
      const i=earlier.length;
      const received=page.waitForRequest(req=>new URL(req.url()).pathname==='/api/scoped/check');
      if(actions)await page.locator('input[name=action]').fill(actions);
      await page.locator('textarea[name=resources]').fill(resource);
      await page.getByRole('button',{name:'运行鉴权验证'}).click();
      await received;
      assert.deepEqual(earlier[i].resources,[resource]);
      return i;
    };
    const result=(decision,scope=project.id)=>({status:200,json:{checks:[{resource,decision,scope}]}});
    const navigate=async(projectQuery,role='')=>{
      const entered=page.waitForResponse(res=>new URL(res.url()).pathname==='/api/scoped/workspace-context'&&
        res.request().postDataJSON().role===(role||null)&&res.request().postDataJSON().scope===project.id);
      await page.evaluate(({projectQuery,role})=>{
        history.pushState({},'', '/iam/checks?'+new URLSearchParams({account:'default',project:projectQuery,role}));
        window.dispatchEvent(new PopStateEvent('popstate'));
      },{projectQuery,role});
      assert.equal((await entered).status(),200);
      await page.locator('textarea[name=resources]').waitFor();
    };
    const panel=page.getByTestId('check-results');
    await page.goto(origin+'/iam/checks?account=default&project=&role=');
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

    const browsing=label=>panel.locator('dl[aria-label="本次验证参数"] > div')
      .filter({has:page.getByText(label,{exact:true})}).locator('dd');
    const accountCheck=await begin();
    assert.deepEqual(earlier[accountCheck],{action:'docs:Get',resources:[resource]});
    sendReply[accountCheck](result('allow',account.id));
    await panel.getByText('允许',{exact:true}).waitFor();
    assert.equal(await browsing('浏览账号').count(),1,'show the browsing account without inferring resource ownership');
    assert.equal(await browsing('浏览账号').textContent(),account.name);
    assert.equal(await browsing('浏览项目').textContent(),'全部项目');
    await panel.getByText('浏览项目不限制鉴权范围；每条结果按资源的实际归属判定。',{exact:true}).waitFor();

    const first=await begin();
    await navigate('default');
    const second=await begin('docs:Put');
    await page.locator('input[name=action]').fill('docs:Get');
    sendReply[second](result('explicit_deny',account.id));
    await panel.getByText('明确拒绝',{exact:true}).waitFor();
    await panel.getByText('命中拒绝规则；拒绝优先于允许。',{exact:true}).waitFor();
    assert.equal(await panel.getByText('docs:Put',{exact:true}).count(),1,'show the submitted action, not current form text');
    assert.equal(await panel.getByText('全部角色',{exact:true}).count(),1);
    assert.deepEqual(earlier[second],{action:'docs:Put',resources:[resource]});
    assert.equal(await browsing('浏览项目').textContent(),project.name);
    assert.equal(await panel.getByRole('row').last().getByText(account.id,{exact:true}).count(),1,
      'a selected project must not be substituted for the actual resource owner');
    await page.setViewportSize({width:390,height:844});
    const tag=panel.getByRole('row').last().getByText('明确拒绝',{exact:true});
    assert.equal(await tag.evaluate(el=>el.getBoundingClientRect().right<=
      el.closest('.scope-table').getBoundingClientRect().right),true,'the verdict must fit on mobile');
    await page.setViewportSize({width:1280,height:720});
    sendReply[first](result('allow'));
    // With the fixed client, fulfillment fails after its fetch is canceled.
    // Give a non-canceling client enough time to process the released response.
    await page.waitForTimeout(250);
    assert.equal(await panel.getByText('允许',{exact:true}).count(),0,'previous workspace must not overwrite results');
    assert.equal(await panel.getByText('明确拒绝',{exact:true}).count(),1);

    const third=await begin();
    await navigate('default',roleId);
    const fourth=await begin();
    assert.deepEqual(earlier[fourth],{action:'docs:Get',resources:[resource],active_role:{account:account.id,role:roleId}});
    sendReply[fourth](result('allow'));
    await panel.getByText('允许',{exact:true}).waitFor();
    assert.equal(await panel.getByText('账号管理员',{exact:true}).count(),1);
    await panel.getByText('所选角色只能缩小权限，不能覆盖拒绝。',{exact:true}).waitFor();
    sendReply[third]({status:503,json:{error:'旧工作区测试错误'}});
    await page.waitForTimeout(250);
    assert.equal(await page.getByText('旧工作区测试错误',{exact:true}).count(),0,'previous role must not display an error');
    assert.equal(await panel.getByText('允许',{exact:true}).count(),1);
    const fifth=await begin();
    sendReply[fifth]({status:503,json:{error:'当前鉴权请求暂不可用'}});
    await page.getByText('当前鉴权请求暂不可用',{exact:true}).waitFor();
    assert.equal(await panel.count(),0);
    const retry=await begin();
    sendReply[retry](result('implicit_deny',null));
    await panel.getByText('隐式拒绝',{exact:true}).waitFor();
    await panel.getByText('未得到允许判定。不区分资源不可见与不存在。',{exact:true}).waitFor();
    assert.equal(await panel.getByText(project.id,{exact:true}).count(),0,'do not infer ownership of an undisclosed resource');
    assert.equal(await page.getByText('当前鉴权请求暂不可用',{exact:true}).count(),0);
    assert.equal(earlier.length,7,'each submission sends one check; context uses existing workspace state');
    console.log('Prior workspace/role responses are discarded; the latest failure remains visible and can be retried.');

    if(!dist){
      await page.unroute('**/api/scoped/check');
      const username='check-subject-peer';
      const session=await (await page.request.get(origin+'/api/session')).json();
      const peer=await page.request.post(origin+'/api/account/changes',{
        headers:{Origin:origin,'X-ACloud-Intent':'account-admin'},
        data:{expected_revision:session.revision,change:{kind:'user',username,
          password:randomBytes(24).toString('base64url')}},
      });
      assert.equal(peer.status(),201,await peer.text());
      const peerId=(await peer.json()).id;
      const realChecks=[];
      page.on('request',r=>{
        if(new URL(r.url()).pathname==='/api/scoped/check')realChecks.push(r.postDataJSON());
      });
      const runReal=async who=>{
        await page.locator('input[name=user]').fill(who);
        const response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/check');
        await page.getByRole('button',{name:'运行鉴权验证'}).click();
        return response;
      };
      const active_role={account:account.id,role:roleId};
      const self=await runReal('admin');
      assert.equal(self.status(),200,await self.text());
      assert.equal((await self.json()).user,session.user.id);
      const roleUrl=page.url();
      const denied=await runReal(username);
      assert.equal(denied.status(),403,await denied.text());
      const hint='选定角色时只能验证自己的权限。验证其他用户请先切换到「全部角色」，并且需要相应权限。';
      assert.equal((await denied.json()).error,hint,'selected-role refusal must explain the manual next step');
      await page.getByText(hint,{exact:true}).waitFor();
      assert.equal(await panel.count(),0);
      assert.equal(page.url(),roleUrl);
      assert.deepEqual(realChecks,['admin',username].map(user=>({action:'docs:Get',resources:[resource],user,active_role})));
      const permitted=await page.request.post(origin+'/api/scoped/check',{
        headers:{Origin:origin},data:{action:'docs:Get',resources:[resource],user:username},
      });
      assert.equal(permitted.status(),200,await permitted.text());
      assert.equal((await permitted.json()).user,peerId);
      console.log('Actual API allows the same user with a selected role; other users receive 403 with manual guidance and no automatic role reset.');
    }
  }finally{
    if(browser)await browser.close();
    if(server)server.close();
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
