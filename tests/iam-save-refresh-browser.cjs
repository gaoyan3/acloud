// Disposable browser regression: actual IAM mutation, then one injected read failure.
const assert = require('node:assert/strict');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const origin = process.env.ACLOUD_SCOPE_UI;
const account='a/default', project=account+'/default', role=account+'/account-admin';
(async () => {
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try {
    const page=await browser.newPage({viewport:{width:1440,height:960}});
    page.setDefaultTimeout(12000);
    const post=(path,data)=>page.request.post(origin+'/api'+path,{data,headers:{Origin:origin}});
    assert.equal((await post('/login',{username:'admin',password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD})).status(),200);
    const locate=page.getByRole('region',{name:'角色列表',exact:true});
    await page.goto(origin+'/iam/roles?'+new URLSearchParams({account:'default',project:'default',role}));
    await locate.waitFor();
    const before=await locate.boundingBox();
    const selection=new URL(page.url());
    let rejectRead=false, rejectWrite=false, writes=0, readFailures=0;
    await page.route('**/api/scoped/workspace-context', async route=>{
      if(!rejectRead)return route.continue();
      rejectRead=false;readFailures++;
      await route.fulfill({status:503,json:{error:'fixture refresh unavailable'}});
    });
    await page.route('**/api/scoped/changes', async route=>{
      writes++;
      if(rejectWrite)return route.fulfill({status:403,json:{error:'fixture save refused'}});
      const result=await route.fetch({maxRetries:0});
      // The refresh may only be failed after the actual commit succeeds.
      if(result.status()===201)rejectRead=true;
      await route.fulfill({response:result});
    });
    const form=page.getByTestId('form-role');
    const start=async name=>{
      await page.getByTestId('open-role').click();
      await form.getByLabel('名称',{exact:true}).fill(name);
      await form.getByRole('button',{name:'保存',exact:true}).click();
    };
    const watch=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
    await start('Refresh failure fixture role');
    const result=await watch;assert.equal(result.status(),201,await result.text());
    const {id}=await result.json();
    const persisted=await post('/scoped/catalog-item',{
      workspace:{scope:project,all_projects:false,active_role:{account,role}},kind:'role',id,view:project,
    });
    assert.equal(persisted.status(),200,await persisted.text());
    assert.equal((await persisted.json()).item.name,'Refresh failure fixture role');
    const message=page.locator('.arco-message-success');
    if(process.env.ACLOUD_OBSERVE_OLD==='1'){
      await form.getByText('fixture refresh unavailable').waitFor();
      assert.equal(await message.count(),0);
      assert.equal(writes,1);assert.equal(readFailures,1);
      console.log('Baseline reproduced: real create persisted, then failed read suppressed success and stranded the form.');
      return;
    }
    await message.filter({hasText:'已创建角色'}).waitFor();
    assert.equal(await message.count(),1);
    await form.waitFor({state:'hidden'});
    await locate.waitFor();
    assert.equal(await page.locator('main .scope-notice').count(),0);
    assert.ok(Math.abs((await locate.boundingBox()).y-before.y)<=1);
    for(const key of ['account','project','role']){
      assert.equal(new URL(page.url()).searchParams.get(key),selection.searchParams.get(key));
    }
    await page.getByRole('row').filter({hasText:'Refresh failure fixture role'}).waitFor();
    assert.equal(writes,1);assert.equal(readFailures,1);
    await message.waitFor({state:'hidden'});
    rejectWrite=true;
    await start('Rejected fixture role');
    await form.getByText('fixture save refused').waitFor();
    assert.equal(await message.count(),0);assert.equal(writes,2);assert.equal(readFailures,1);
    console.log('Committed save shows one toast and recovers after refresh failure, with stable layout and selection; refused write shows error only.');
  } finally { await browser.close(); }
})().catch(error=>{console.error(error);process.exitCode=1;});
