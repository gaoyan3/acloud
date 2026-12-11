const assert=require('node:assert/strict');
const {createServer}=require('node:http');
const {readFile}=require('node:fs/promises');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const dist=process.env.ACLOUD_ROLE_PREVIEW_DIST;
const account={kind:'account',id:'a/default',name:'default'};
const roleName='Preview fixture role', policyName='Preview fixture read';
const policyFixture=[
  {id:'fixture-policy-one',name:policyName,arn:'arn:acloud:iam::100000000000:policy/fixture-read'},
  {id:'fixture-policy-two',name:policyName,arn:null},
];
const mockRole={id:'preview-fixture-role',owner:account.id,owner_kind:'account',name:roleName};

(async()=>{
  let server,browser;
  try{
    let origin=process.env.ACLOUD_SCOPE_UI;
    if(dist){
      server=createServer(async(req,res)=>{
        const asset=new URL(req.url,'http://localhost').pathname.match(/^\/iam\/assets\/([\w.-]+\.(?:js|css))$/)?.[1];
        try{
          const body=await readFile(path.join(dist,asset?'assets/'+asset:'index.html'));
          res.writeHead(200,{'Content-Type':!asset?'text/html':asset.endsWith('.js')?'text/javascript':'text/css'}).end(body);
        }catch{res.writeHead(404).end();}
      });
      await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
      origin='http://127.0.0.1:'+server.address().port;
    }
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
    const page=await browser.newPage();
    page.setDefaultTimeout(12000);
    const post=(uri,data)=>page.request.post(origin+'/api'+uri,{data,headers:{Origin:origin}});
    let revision=307,role=mockRole.id,policies=policyFixture;
    if(dist){
      await page.route('**/api/scoped/workspace-context',r=>r.fulfill({json:{
        revision,session_view:'workspace-v1',user:{id:'fixture-user',username:'admin'},account,selected:account}}));
      await page.route('**/api/scoped/catalog-page',r=>r.fulfill({json:{revision,
        items:r.request().postDataJSON().kind==='role'?[mockRole]:policies,next_cursor:null}}));
      await page.route('**/api/scoped/role-policy-preview',r=>r.fulfill({json:{revision,role:mockRole,
        attach:policies.filter(p=>r.request().postDataJSON().change.attach.includes(p.id)),detach:[]}}));
      await page.route('**/api/scoped/changes',r=>r.fulfill({status:201,json:{revision:revision+1}}));
    }else{
      assert.equal((await post('/login',{username:'admin',password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD})).status(),200);
      revision=(await (await page.request.get(origin+'/api/session')).json()).revision;
      async function write(change){
        const r=await post('/scoped/changes',{expected_revision:revision,change});
        assert.equal(r.status(),201,await r.text());
        const result=await r.json();revision=result.revision;return result.id;
      }
      role=await write({kind:'role',scope:account.id,name:roleName,policies:[]});
      const id=await write({kind:'policy',scope:account.id,name:policyName,document_json:JSON.stringify({
        Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'docs:Get',Resource:'*'}],
      })});
      policies=[{id,name:policyName}];
    }
    await page.goto(origin+'/iam/roles?account=default&project=&role=');
    await page.getByRole('button',{name:'新增授权 '+roleName,exact:true}).click();
    const dialog=page.getByRole('dialog',{name:'新增授权',exact:true});
    const picker=dialog.getByTestId('quick-role-policies');
    await picker.click();
    for(const policy of policies){
      await picker.locator('input').fill(policyName);
      await page.getByRole('option',{name:policyName+' · '+policy.id,exact:true}).click();
    }
    await dialog.getByText(roleName,{exact:true}).click();
    const writes=[];
    page.on('request',r=>{if(new URL(r.url()).pathname==='/api/scoped/changes')writes.push(r.postDataJSON());});
    const waiting=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/role-policy-preview');
    await dialog.getByRole('button',{name:'预览授权',exact:true}).click();
    const response=await waiting;
    assert.equal(response.status(),200,await response.text());
    const preview=await response.json();
    const expected=policies.map(p=>p.id);
    const change={kind:'role_policy_delta',role,attach:expected,detach:[]};
    assert.deepEqual(response.request().postDataJSON(),{expected_revision:revision,change});
    assert.deepEqual(preview.attach.map(p=>p.id),expected);
    if(!dist)assert.match(preview.attach[0].arn,/^arn:acloud:iam:/);
    const list=dialog.getByRole('list',{name:'将关联以下策略',exact:true});
    for(const policy of preview.attach){
      await dialog.getByText(policy.arn||policy.id,{exact:true}).waitFor();
      const row=list.getByRole('listitem').filter({hasText:policy.arn||policy.id});
      await row.getByText(policy.name,{exact:true}).waitFor();
    }
    assert.equal(writes.length,0);
    const saved=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
    await dialog.getByRole('button',{name:'确认授权',exact:true}).click();
    assert.equal((await saved).status(),201);
    await dialog.waitFor({state:'hidden'});
    assert.deepEqual(writes,[{expected_revision:preview.revision,change}]);
    if(!dist){
      const linked=await post('/scoped/catalog-page',{workspace:{scope:account.id},kind:'policy',linked_role:role,limit:15});
      assert.equal(linked.status(),200);
      assert.deepEqual((await linked.json()).items.map(p=>p.id),expected);

      const secondName='Policy lost association response fixture';
      const created=await post('/scoped/changes',{expected_revision:(await (await page.request.get(origin+'/api/session')).json()).revision,
        change:{kind:'policy',scope:account.id,name:secondName,document_json:JSON.stringify({
          Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'docs:Get',Resource:'*'}],
        })}});
      assert.equal(created.status(),201,await created.text());
      const {id:secondId,revision:secondRevision}=await created.json();
      await page.getByRole('link',{name:roleName,exact:true}).click();
      const details=page.getByTestId('role-policy-details');
      const url=page.url();
      await details.getByRole('button',{name:'新增授权',exact:true}).click();
      await picker.click();
      await picker.locator('input').fill(secondName);
      await page.getByRole('option',{name:secondName+' · '+secondId,exact:true}).click();
      await dialog.getByText(roleName,{exact:true}).click();
      await dialog.getByRole('button',{name:'预览授权',exact:true}).click();
      await dialog.getByRole('list',{name:'将关联以下策略'}).getByText(secondName,{exact:true}).waitFor();
      const target={kind:'role_policy_delta',role,attach:[secondId],detach:[]};
      let attempts=0,committed;
      await page.route('**/api/scoped/changes',async route=>{
        attempts++;
        assert.deepEqual(route.request().postDataJSON(),{expected_revision:secondRevision,change:target});
        const res=await route.fetch({maxRetries:0});
        assert.equal(res.status(),201,await res.text());
        committed=(await res.json()).revision;
        await route.abort('connectionreset');
      });
      const confirm=dialog.getByRole('button',{name:'确认授权',exact:true});
      await confirm.click();
      await dialog.getByText(/提交结果未知/).waitFor();
      assert.equal(await confirm.isDisabled(),true,'a lost reply must not allow resubmitting the association');
      assert.equal(await dialog.getByRole('button',{name:'返回修改',exact:true}).isDisabled(),true);
      const reloaded=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/catalog-page'
        &&r.request().postDataJSON()?.linked_role===role);
      await dialog.getByRole('button',{name:'关闭并核对关联',exact:true}).click();
      await dialog.waitFor({state:'hidden'});
      const listReply=await reloaded;
      assert.equal(listReply.status(),200);
      const bindings=await listReply.json();
      assert.equal(bindings.revision,committed);
      assert.deepEqual(bindings.items.map(p=>p.id).sort(),[...expected,secondId].sort());
      await details.getByRole('link',{name:'查看策略 '+secondName,exact:true}).waitFor();
      assert.equal(attempts,1,'verifying only reads the linked policies');
      assert.equal(page.url(),url);
      console.log('Lost policy association reply: one real mutation, exact linked policies refreshed in place.');
    }
    console.log('Role policy preview names exact policies by ARN/ID before one confirmed write.');
  }finally{
    if(browser)await browser.close();
    if(server)server.close();
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
