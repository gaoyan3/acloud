const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI;
const endpoint='/api/scoped/restricted-grant-detail';
const account='a/dns-limited', scope=account+'/prod';
const subject='dns-limited-reader', role=scope+'/reader';
const nameRole=scope+'/dns-detail-reader', bindingRole=scope+'/binding-reader';
const hiddenName='b.scope.test', hiddenId='00000000000000000000000000000002';

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage();
    page.setDefaultTimeout(15000);
    const login=await page.request.post(origin+'/api/login',{data:{username:'limited-binding-viewer',
      password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD},headers:{Origin:origin}});
    assert.equal(login.status(),200,await login.text());
    const watched=[];
    const reads=[];
    page.on('request',req=>{
      const path=new URL(req.url()).pathname;
      if(path===endpoint||path==='/api/scoped/restricted-grants-page'||path==='/api/scoped/entitlements-page')reads.push(path);
      if(path===endpoint||path.endsWith('/scoped/changes'))watched.push(path);
    });
    const dialog=page.getByRole('dialog',{name:'授权范围明细',exact:true});
    const detailRow=page.getByRole('region',{name:'受限授权绑定列表',exact:true})
      .getByRole('row').filter({has:page.getByText(subject,{exact:true})})
      .filter({has:page.getByText(role,{exact:true})});
    const open=()=>detailRow.getByRole('button',{name:'查看明细',exact:true}).click();
    async function select(selected){
      const before=watched.length;
      await page.goto(origin+'/iam/grants?'+new URLSearchParams({account:'dns-limited',project:'prod',role:selected}));
      const tab=page.getByRole('tab',{name:'受限授权',exact:true});
      await tab.waitFor();
      const listed=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/restricted-grants-page');
      await tab.click();
      const response=await listed;
      assert.equal(response.status(),200,await response.text());
      await detailRow.waitFor();
      assert.equal(await dialog.count(),0);
      assert.equal(watched.length,before,'opening the list must not prefetch domain details');
      return (await response.json()).revision;
    }
    async function read(selected,visible){
      const revision=await select(selected);
      const before=watched.length;
      const response=page.waitForResponse(r=>new URL(r.url()).pathname===endpoint);
      await open();
      const observed=await response;
      assert.equal(observed.status(),200,await observed.text());
      assert.deepEqual(observed.request().postDataJSON(),{scope,subject_kind:'user',subject,role,
        expected_revision:revision,active_role:{account,role:selected}});
      await dialog.getByText(`已配置 2 个域名 · 当前可查看 ${visible} 个`,{exact:true}).waitFor();
      await dialog.getByText(`另有 ${2-visible} 个域名无法展示。`,{exact:true}).waitFor();
      if(visible)await dialog.getByText('a.scope.test',{exact:true}).waitFor();
      else assert.equal(await dialog.getByText('a.scope.test',{exact:true}).count(),0);
      assert.equal(await dialog.getByText(hiddenName,{exact:true}).count(),0);
      assert.ok(!(await observed.text()).includes(hiddenId));
      assert.deepEqual(watched.slice(before),[endpoint]);
      await page.keyboard.press('Escape');
      await dialog.waitFor({state:'hidden'});
    }
    await read(nameRole,1);
    await read(bindingRole,0);

    // Stale response must not reopen the drawer after a switch or dismissal.
    await select(nameRole);
    let entered,release;
    const requested=new Promise(resolve=>{entered=resolve;});
    const hold=new Promise(resolve=>{release=resolve;});
    await page.route('**'+endpoint,async route=>{
      entered();
      await hold;
      await route.fulfill({json:{scope,revision:route.request().postDataJSON().expected_revision,
        resource_count:2,unavailable_count:1,items:[{id:'stale',name:'stale.scope.test'}]}}).catch(()=>{});
    });
    await open();
    await requested;
    await dialog.waitFor();
    await page.keyboard.press('Escape');
    await dialog.waitFor({state:'hidden'});
    await select(bindingRole);
    release();
    await page.unrouteAll({behavior:'wait'});
    assert.equal(await page.getByText('stale.scope.test',{exact:true}).count(),0);

    // A stale binding needs an explicit refresh; no permission preflight or mutation.
    await page.route('**'+endpoint,r=>r.fulfill({status:409,json:{error:'stale revision'}}));
    await open();
    await dialog.getByText('授权数据已更新，请刷新列表后重新查看。',{exact:true}).waitFor();
    assert.equal(await dialog.getByText('a.scope.test',{exact:true}).count(),0);
    const refreshed=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/restricted-grants-page');
    await dialog.getByRole('button',{name:'刷新绑定列表',exact:true}).click();
    assert.equal((await refreshed).status(),200);
    await dialog.waitFor({state:'hidden'});
    assert.ok(watched.every(path=>path===endpoint),'readback must not submit any mutation');
    await page.unrouteAll({behavior:'wait'});
    function overviewUrl(selected,project='prod'){
      return origin+'/iam/entitlements?'+new URLSearchParams({account:'dns-limited',project,role:selected});
    }
    const restrictedTab=page.getByRole('tab',{name:'受限授权',exact:true});
    const overviewRegion=page.getByTestId('iam-entitlements');
    const overviewRead='/api/scoped/entitlements-page';
    const restrictedRead='/api/scoped/restricted-grants-page';
    function responseFor(path){return page.waitForResponse(r=>new URL(r.url()).pathname===path);}
    const ordinary=responseFor(overviewRead);
    const initial=reads.length;
    await page.goto(overviewUrl(nameRole));
    assert.equal((await ordinary).status(),200);
    await overviewRegion.getByText('全量',{exact:true}).first().waitFor();
    assert.deepEqual(reads.slice(initial),[overviewRead],'overview must not prefetch restricted data');
    const before=reads.length;
    const summary=responseFor(restrictedRead);
    await restrictedTab.click();
    const summaryReply=await summary;
    assert.equal(summaryReply.status(),200,await summaryReply.text());
    assert.deepEqual(summaryReply.request().postDataJSON().active_role,{account,role:nameRole});
    assert.equal(summaryReply.request().postDataJSON().overview,true);
    await detailRow.getByText('指定资源 · 2 项',{exact:true}).waitFor();
    assert.deepEqual(reads.slice(before),[restrictedRead]);
    const overviewDetail=responseFor(endpoint);
    await open();
    assert.equal((await overviewDetail).request().postDataJSON().overview,true);
    await dialog.getByText('a.scope.test',{exact:true}).waitFor();
    assert.equal(await dialog.getByText(hiddenName,{exact:true}).count(),0);
    await page.keyboard.press('Escape');
    await page.goto(overviewUrl(bindingRole));
    const denied=responseFor(restrictedRead);
    await restrictedTab.click();
    assert.equal((await denied).status(),403);
    assert.equal(await detailRow.count(),0);
    await page.goto(overviewUrl('',''));
    await overviewRegion.waitFor();
    assert.equal(await restrictedTab.count(),0,'account overview cannot select a project implicitly');
    const personal=await browser.newPage();
    personal.setDefaultTimeout(15000);
    const admin=await personal.request.post(origin+'/api/login',{data:{username:'gaoyan',
      password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD},headers:{Origin:origin}});
    assert.equal(admin.status(),200,await admin.text());
    const calls=[];
    personal.on('request',r=>{
      if(new URL(r.url()).pathname==='/api/account/user-relations-page')calls.push(r.postDataJSON().tab);
    });
    await personal.goto(origin+'/account/users/detail/accounts?'+new URLSearchParams({user:subject}));
    const personalTabs=personal.getByTestId('personal-user-details');
    await personalTabs.getByRole('heading',{name:subject,exact:true}).waitFor();
    assert.deepEqual(calls,[]);
    await personalTabs.getByRole('tab',{name:'受限角色',exact:true}).click();
    const limited=personalTabs.getByRole('region',{name:'受限角色列表',exact:true});
    await limited.getByRole('row').filter({hasText:'指定资源 · 2 项'}).filter({hasText:'用户授权'}).waitFor();
    await limited.getByText('用户组：Developers',{exact:true}).waitFor();
    assert.deepEqual(calls,['restricted_roles']);
    assert.equal(await limited.getByRole('button',{name:'撤销',exact:true}).count(),0);
    await personalTabs.getByRole('tab',{name:'角色',exact:true}).click();
    const normal=personalTabs.getByRole('region',{name:'角色列表',exact:true});
    await normal.getByText('直接授予',{exact:true}).first().waitFor();
    assert.equal(await normal.getByText('指定资源',{exact:false}).count(),0);
    assert.deepEqual(calls,['restricted_roles','roles']);
    await personal.close();
    console.log('Account personal user detail: restricted roles load only on entry, source/count shown, no write action.');
    console.log('Authorization overview: full/restricted readback; lazy project list, exact role and DNS visibility.');
    console.log('Restricted DNS readback: actual browser and backend, zero prefetch, partial/hidden names, exact selected role, dismissal and stale refresh passed.');
  }finally{
    await browser.close();
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
