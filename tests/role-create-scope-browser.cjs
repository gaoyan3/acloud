// Disposable real IAM + Policy and MySQL fixture; use the IAM console to create roles.
const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI,password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
const account='a/default', project=account+'/role-view', role=account+'/account-admin';
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage({viewport:{width:1440,height:960}});
    page.setDefaultTimeout(12000);
    const post=(path,data)=>page.request.post(origin+'/api'+path,{data,headers:{Origin:origin}});
    assert.equal((await post('/login',{username:'admin',password})).status(),200);
    const revision=(await (await page.request.get(origin+'/api/session')).json()).revision;
    const added=await post('/scoped/changes',{expected_revision:revision,change:{kind:'project',account,code:'role-view',name:'归属验证项目'}});
    assert.equal(added.status(),201,await added.text());
    const ids=[], filterChanges=[];
    for(const [target,title,level] of [[account,'账号级 · default','account'],[project,'项目级 · default / 归属验证项目','project']]){
      await page.goto(origin+'/iam/roles?'+new URLSearchParams({account:'default',project:'',role}));
      const roleList=page.getByRole('region',{name:'角色列表',exact:true});
      await roleList.waitFor();
      const beforeBox=await roleList.boundingBox();
      const afterOpen=new URL(page.url());
      await page.getByTestId('open-role').click();
      const form=page.getByTestId('form-role');
      await form.getByTestId('owner-scope').click();
      await page.getByRole('option',{name:title,exact:true}).click();
      await form.getByLabel('名称',{exact:true}).fill('相同名称的归属测试');
      const pending=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
      await form.getByRole('button',{name:'保存',exact:true}).click();
      const write=await pending;
      assert.equal(write.status(),201,await write.text());
      assert.equal(write.request().postDataJSON().change.scope,target,'write must use selected owner');
      const {id}=await write.json(); ids.push(id);
      await form.waitFor({state:'hidden'});
      await roleList.waitFor();
      const toast=page.locator('.arco-message-success').filter({hasText:'已创建角色'});
      await toast.waitFor();
      assert.equal(await page.locator('.arco-message-success').count(),1,'one success message for each save');
      assert.equal(await page.locator('main .scope-notice').count(),0);
      assert.ok(Math.abs((await roleList.boundingBox()).y-beforeBox.y)<=1,'success message moved the role list');
      await toast.waitFor({state:'hidden'});
      const afterSave=new URL(page.url());
      for(const key of ['account','project','role']){
        if(afterOpen.searchParams.has(key)&&afterSave.searchParams.get(key)!==afterOpen.searchParams.get(key)){
          filterChanges.push([target,key,afterOpen.searchParams.get(key),afterSave.searchParams.get(key)]);
        }
      }
      assert.equal(afterSave.pathname,afterOpen.pathname);
      const item=await post('/scoped/catalog-item',{
        workspace:{scope:account,all_projects:true,active_role:{account,role}},kind:'role',id,view:target
      });
      assert.equal(item.status(),200,await item.text());
      const {item:created}=await item.json();
      assert.equal(created.owner,target);
      assert.equal(created.ownership.level,level);
    }
    assert.notEqual(...ids);
    await page.goto(origin+'/iam/roles?'+new URLSearchParams({account:'default',project:'',role}));
    const rows=page.getByRole('row').filter({hasText:'相同名称的归属测试'});
    await rows.filter({hasText:'账号级'}).waitFor();
    await rows.filter({hasText:'项目级'}).waitFor();
    assert.equal(await rows.count(),2);
    if(process.env.ACLOUD_OBSERVE_OLD==='1'){
      assert.deepEqual(filterChanges,[[project,'project','','role-view']],'baseline should reproduce changing the project filter only');
      console.log('baseline changed navigation: '+JSON.stringify(filterChanges)+'; persisted owner and role labels match the submit for both distinct IDs');
    }else{
      assert.deepEqual(filterChanges,[],'role creation changed the browser filter');
      assert.ok(await page.getByRole('columnheader',{name:'实际归属',exact:true}).isVisible());
    }
    console.log('Account and project role creation preserve chosen ownership in API and original list account / project / selected role.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
