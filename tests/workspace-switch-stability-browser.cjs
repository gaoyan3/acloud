// Real browser and IAM backend; defer only the selected workspace response.
const assert=require('node:assert/strict');
const path=require('node:path');
const {randomBytes}=require('node:crypto');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const {accountPerson}=require('./account-person-fixture.cjs');
const {urlScope}=require('./workspace-url-fixture.cjs');
const portal=new URL(process.env.ACLOUD_IAM_TEST);
const host=key=>{const u=new URL(portal);u.hostname=key+'.acloud.example.test';return u;};
const one='a/stable-switch-a',two='a/stable-switch-b',project=one+'/alpha';
const slowMode=process.env.ACLOUD_TEST_WORKSPACE_SWITCH_BASELINE==='1';
const person='switch-probe-person';
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,
    args:['--no-sandbox','--disable-dev-shm-usage'],
    proxy:{server:'http://127.0.0.1:'+portal.port,bypass:'localhost,127.0.0.1'}});
  try{
    const ctx=await browser.newContext({viewport:{width:1380,height:920}});
    const page=await ctx.newPage(), editor=await ctx.newPage();
    const errors=[];
    page.on('pageerror',e=>errors.push(e.message));
    await editor.goto(portal.href);
    await editor.getByTestId('login-username').fill('gaoyan');
    await editor.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    await editor.getByTestId('login-submit').click();
    await editor.getByTestId('home-iam').waitFor();
    async function api(url,params,expect=200){
      const [status,body]=await editor.evaluate(async({url,params})=>{
        const response=await fetch(url,params?{method:'POST',headers:{'Content-Type':'application/json',
          ...(url.startsWith('/api/account/')?{'X-ACloud-Intent':'account-admin'}:{})},
          body:JSON.stringify(params)}:{});
        return [response.status,await response.json()];
      },{url,params});
      assert.equal(status,expect,JSON.stringify(body));
      return body;
    }
    let revision=(await api('/api/session')).revision;
    await editor.goto(host('account').href);
    for(const [code,name] of [['stable-switch-a','切换测试 A'],['stable-switch-b','切换测试另一个较长名称的账号 B']]){
      revision=(await api('/api/account/changes',{expected_revision:revision,change:{
        kind:'account',code,name,owner_user:'gaoyan',
      }},201)).revision;
    }
    const created=await accountPerson(editor,{expected_revision:revision,change:{
      kind:'user',username:person,name:'仅账号 A 可见的人',password:randomBytes(24).toString('base64url'),
    }});
    assert.equal(created.status,201);
    revision=created.data.revision;
    await editor.goto(host('iam').href);
    async function edit(change){
      const data=await api('/api/scoped/changes',{expected_revision:revision,change},201);
      revision=data.revision;return data.id;
    }
    await edit({kind:'project',account:one,code:'alpha',name:'切换测试 Alpha'});
    await edit({kind:'add_member',scope:one,username:person});
    const p=await edit({kind:'policy',scope:one,name:'切换测试只读策略',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Allow',Action:[
        'iam:GetAccount','iam:GetProject','iam:GetRole','iam:ListWorkspace','iam:ListUsers',
      ],Resource:'*'}],
    })});
    const role=await edit({kind:'role',scope:one,name:'切换测试开发者',policies:[p]});
    await edit({kind:'grant',scope:one,subject_kind:'user',subject:'gaoyan',role});
    const url=host('iam');url.searchParams.set('scope',one);
    await page.goto(url.href);
    const oldPerson=page.getByRole('row').filter({hasText:'仅账号 A 可见的人'});
    await oldPerson.waitFor();
    const header=page.locator('.ac-console-header'),aside=page.locator('.scope-sidebar'),main=page.locator('.scope-content');
    const size=selector=>page.evaluate(s=>{
      const box=document.querySelector(s)?.getBoundingClientRect();
      return box&&[box.x,box.y,box.width,box.height].map(Math.round);
    },selector);
    let documents=0;
    page.on('request',req=>{if(req.resourceType()==='document')documents++;});
    async function chooseProject(){
      const select=page.getByTestId('project-switch');
      await select.click();await select.locator('input').fill('切换测试 Alpha');
      return page.getByRole('option',{name:'切换测试 Alpha',exact:true});
    }
    async function chooseRole(){
      const select=page.getByTestId('role-choice');
      await select.click();await select.locator('input').fill('切换测试开发者');
      return page.getByRole('option',{name:'切换测试开发者',exact:true});
    }
    async function chooseAccount(id,label){
      await page.getByTestId('person-menu').click();
      await page.getByTestId('open-account-picker').click();
      await page.getByRole('searchbox',{name:'搜索账号'}).fill(label);
      return page.getByTestId('account-choice-'+id);
    }
    async function turn(name,scope,picked,select,{fail=false}={}){
      const pick=await select();
      await pick.waitFor();
      const snapshot=await header.elementHandle(), side=await aside.elementHandle(), panel=await main.elementHandle();
      const before={header:await size('.ac-console-header'),sidebar:await size('.scope-sidebar'),panel:await size('.scope-content')};
      let arrived, release, finished, triggered=false;
      const blocked=new Promise(r=>arrived=r), unlock=new Promise(r=>release=r), handled=new Promise(r=>finished=r);
      const pattern='**/api/scoped/workspace-context';
      const intercept=async route=>{
        const payload=route.request().postDataJSON();
        if(triggered||payload?.scope!==scope || (payload?.role??null)!==picked)return route.continue();
        triggered=true;arrived();
        try{
          await unlock;
          if(fail)await route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({error:'测试：工作区暂不可用'})});
          else await route.continue();
        }finally{finished();}
      };
      await page.route(pattern,intercept);
      const beforeDocs=documents;
      let during,frames;
      try{
        await pick.click();
        let timer;
        try{await Promise.race([blocked,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('没有观察到切换请求 '+name)),5000);})]);}
        finally{clearTimeout(timer);}
        // Sample browser frames during a real held network request. React
        // must not remove the chrome while waiting for the new permissions.
        frames=await page.evaluate(async()=>{
          const result=[];
          for(let i=0;i<8;i++){
            await new Promise(r=>requestAnimationFrame(r));
            result.push(!!document.querySelector('.ac-console-header'));
          }
          return result;
        });
        during={
          sameHeader:await snapshot.evaluate(e=>e===document.querySelector('.ac-console-header')),
          sameSidebar:await side.evaluate(e=>e===document.querySelector('.scope-sidebar')),
          samePanel:await panel.evaluate(e=>e===document.querySelector('.scope-content')),
          oldRows:await oldPerson.count(), header:await size('.ac-console-header'), sidebar:await size('.scope-sidebar'),
        };
        if(slowMode){
          assert.equal(during.sameHeader,false);
          assert.equal(during.sameSidebar,false);
          assert.equal(frames.filter(Boolean).length,0);
        }else{
          assert.equal(during.sameHeader,true);
          assert.equal(during.sameSidebar,true);
          assert.equal(during.samePanel,true);
          assert.deepEqual(during.header,before.header);
          assert.deepEqual(during.sidebar,before.sidebar);
          assert.equal(frames.filter(Boolean).length,frames.length);
        }
        assert.equal(during.oldRows,0,'do not display previously authorized rows while switching');
        if(process.env.ACLOUD_CONSOLE_OUT)await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,name+'-pending.png')});
      }finally{release();if(triggered)await handled;await page.unroute(pattern,intercept);}
      await page.waitForURL(u=>urlScope(u)===scope&&(u.searchParams.get('role')||null)===picked);
      if(fail){
        await page.getByText('测试：工作区暂不可用',{exact:true}).waitFor();
        assert.equal(await oldPerson.count(),0);
        if(!slowMode)assert.equal(await snapshot.evaluate(e=>e===document.querySelector('.ac-console-header')),true);
        await page.getByRole('button',{name:'重试',exact:true}).click();
      }
      await page.getByRole('heading',{name:'用户',exact:true}).waitFor();
      await page.getByRole('table').waitFor();
      const expectedPerson=scope!==two;
      if(expectedPerson)await oldPerson.waitFor();
      else assert.equal(await oldPerson.count(),0);
      assert.equal(documents,beforeDocs,'workspace selection is client-side');
      console.log(JSON.stringify({name,before,during,headerFrames:frames.filter(Boolean).length,totalFrames:frames.length,documentReloads:documents-beforeDocs,fail}));
    }
    await turn('01-project',project,null,chooseProject);
    await turn('02-role',project,role,chooseRole);
    await turn('03-account',two,null,()=>chooseAccount(two,'账号 B'));
    if(!slowMode){
      await page.setViewportSize({width:390,height:844});
      await turn('04-mobile-retry',one,null,()=>chooseAccount(one,'切换测试 A'),{fail:true});
      const overflow=await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth);
      assert.equal(overflow,false);
    }
    assert.deepEqual(errors,[]);
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
