const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage({viewport:{width:1440,height:960}});
    page.setDefaultTimeout(12000);
    const origin=process.env.ACLOUD_SCOPE_UI;
    const scope='a/default',name='Wildcard browser role';
    const post=(path,data)=>page.request.post(origin+'/api'+path,{data,headers:{Origin:origin}});
    assert.equal((await post('/login',{username:'admin',password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD})).status(),200);
    async function change(change){
      const session=await (await page.request.get(origin+'/api/session')).json();
      const res=await post('/scoped/changes',{expected_revision:session.revision,change});
      assert.equal(res.status(),201,await res.text());
      return res.json();
    }
    const {id:role}=await change({kind:'role',scope,name,reusable:true,policies:[]});
    // Represent a binding created before the console hid the wildcard choice.
    await change({kind:'grant_targets',account:scope,target:{kind:'all_projects'},subject_kind:'user',subject:'admin',role});
    await page.goto(origin+'/iam/users?account=default&project=&role=');
    await page.locator('.iam-members-name').getByRole('link',{name:'admin',exact:true}).click();
    const region=page.getByTestId('permission-summary');
    const row=region.getByRole('row').filter({has:page.getByRole('link',{name,exact:true})});
    const historical=row.filter({hasText:'全部项目（*） · default'});
    await historical.waitFor();
    await region.getByRole('button',{name:'授予角色',exact:true}).click();
    const dialog=page.getByRole('dialog',{name:'授予角色',exact:true});
    const mode=dialog.getByTestId('grant-target-mode');
    assert.equal(await dialog.getByRole('button',{name:'确认授权',exact:true}).isDisabled(),true);
    await mode.click();
    await page.getByRole('option',{name:'账号：default',exact:true}).waitFor();
    assert.deepEqual((await page.getByRole('option').allTextContents()).map(x=>x.trim()),['账号：default','指定项目']);
    await page.getByRole('option',{name:'账号：default',exact:true}).click();
    await dialog.getByText(/覆盖账号级资源及其项目/).waitFor();
    await dialog.getByTestId('grant-subject-role').click();
    const search=dialog.getByTestId('grant-subject-role').locator('input');
    await search.fill(name);
    await page.getByRole('option',{name,exact:true}).click();
    const changed=()=>page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
    let mutation=changed();
    await dialog.getByRole('button',{name:'确认授权',exact:true}).click();
    let response=await mutation;
    assert.equal(response.status(),201,await response.text());
    assert.deepEqual(response.request().postDataJSON().change.target,{kind:'account'});
    assert.equal(response.request().postDataJSON().change.role,role);
    await historical.getByRole('button',{name:'撤销授权 '+name,exact:true}).click();
    const revoke=page.getByRole('dialog',{name:'撤销授权',exact:true});
    await revoke.getByText(/全部项目（\*）/).waitFor();
    mutation=changed();
    await revoke.getByRole('button',{name:'确认撤销',exact:true}).click();
    response=await mutation;
    assert.equal(response.status(),201,await response.text());
    assert.equal(response.request().postDataJSON().change.kind,'revoke_all_projects');
    await historical.waitFor({state:'hidden'});
    await row.waitFor(); // The account binding was not removed.

    await page.getByText('授权绑定',{exact:true}).click();
    await page.getByRole('button',{name:'新增授权',exact:true}).click();
    const form=page.getByTestId('form-grant');
    await form.getByTestId('grant-target-mode').click();
    await page.getByRole('option',{name:'指定项目',exact:true}).waitFor();
    assert.deepEqual((await page.getByRole('option').allTextContents()).map(x=>x.trim()),['账号：default','指定项目']);
    await page.getByRole('option',{name:'指定项目',exact:true}).click();
    await form.getByTestId('grant-target-projects').waitFor();
    assert.equal(await form.getByRole('button',{name:'保存',exact:true}).isDisabled(),true);
    console.log('User detail and central grant form require explicit account/project scope. Existing wildcard remains separately visible and revocable.');
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
