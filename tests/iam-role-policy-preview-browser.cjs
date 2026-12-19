const assert=require('node:assert/strict');
const {createServer}=require('node:http');
const {mkdir,readFile}=require('node:fs/promises');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const dist=process.env.ACLOUD_ROLE_PREVIEW_DIST;
const account={kind:'account',id:'a/default',name:'default'};
const roleName='预览验收角色', policyName='文档只读策略（验收）';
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
    const context=await browser.newContext({viewport:{width:1380,height:900}});
    const page=await context.newPage();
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
      role=await write({kind:'role',scope:account.id,name:roleName,reusable:true,policies:[]});
      const id=await write({kind:'policy',scope:account.id,name:policyName,document_json:JSON.stringify({
        Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'docs:Get',Resource:'*'}],
      })});
      policies=[{id,name:policyName}];
    }
    await page.goto(origin+'/iam/roles?account=default&project=&role=');
    const addQuick=page.getByRole('button',{name:'新增授权 '+roleName,exact:true});
    const dialog=page.getByRole('dialog',{name:'新增授权',exact:true});
    const picker=dialog.getByTestId('quick-role-policies');
    const candidates=[], writes=[], previews=[];
    page.on('request',r=>{
      const pathname=new URL(r.url()).pathname;
      if(pathname==='/api/scoped/changes')writes.push(r.postDataJSON());
      if(pathname==='/api/scoped/role-policy-preview')previews.push(r.postDataJSON());
    });
    const observeCandidate=r=>{
      if(new URL(r.url()).pathname==='/api/scoped/catalog-page'&&r.postDataJSON()?.exclude_linked_role===role)candidates.push(r);
    };
    page.on('request',observeCandidate);
    await addQuick.click();
    await picker.waitFor();
    await dialog.getByRole('button',{name:'取消',exact:true}).click();
    await dialog.waitFor({state:'hidden'});
    assert.equal(candidates.length,0,'opening and cancelling policy attach must not fetch candidate policies');
    assert.deepEqual(previews,[],'opening/cancelling must not authorize write preview');
    assert.deepEqual(writes,[],'opening/cancelling must not write');
    await addQuick.click();
    const opened=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/catalog-page'
      &&r.request().postDataJSON()?.exclude_linked_role===role);
    await picker.click();
    assert.equal((await opened).status(),200,'expanding the control fetches candidates');
    assert.equal(candidates.length,1);
    page.off('request',observeCandidate);
    for(const policy of policies){
      await picker.locator('input').fill(policyName);
      await page.getByRole('option',{name:policyName+' · '+policy.id,exact:true}).click();
    }
    await dialog.getByText(roleName,{exact:true}).click();
    assert.deepEqual(previews,[],'selecting a policy does not trigger preview');
    assert.deepEqual(writes,[],'selecting a policy does not write');
    const waiting=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/role-policy-preview');
    await dialog.getByRole('button',{name:'预览授权',exact:true}).click();
    const response=await waiting;
    assert.equal(response.status(),200,await response.text());
    const preview=await response.json();
    const expected=policies.map(p=>p.id);
    const change={kind:'role_policy_delta',role,attach:expected,detach:[]};
    assert.deepEqual(response.request().postDataJSON(),{expected_revision:revision,change});
    assert.deepEqual(previews,[{expected_revision:revision,change}],'explicit preview requests exactly one Policy preview');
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
      const readOnlyStart=writes.length;
      const roleSummary=details.getByRole('region',{name:'角色基本信息',exact:true});
      await roleSummary.getByText('角色归属',{exact:true}).waitFor();
      await details.getByRole('link',{name:'查看策略 '+policyName,exact:true}).click();
      const policyDetail=page.getByTestId('policy-details');
      const policySummary=policyDetail.getByRole('region',{name:'策略基本信息',exact:true});
      const policyArn=preview.attach[0].arn;
      await policySummary.getByRole('heading',{name:policyName,exact:true}).waitFor();
      await policySummary.getByText(policyArn,{exact:true}).waitFor();
      await policySummary.getByText('策略归属',{exact:true}).waitFor();
      await policySummary.getByText('授权范围',{exact:true}).waitFor();
      assert.equal(await policySummary.locator('textarea,details,button').count(),0,'ARN is direct text, no extra card/action');
      const policyRules=policyDetail.getByRole('table',{name:'策略规则',exact:true});
      await policyRules.getByText('docs:Get',{exact:true}).waitFor();
      await policyRules.getByText('授权范围内的所有资源',{exact:true}).waitFor();
      const policyActions=policyDetail.getByRole('group',{name:'列表操作',exact:true});
      await policyActions.getByRole('button',{name:'编辑',exact:true}).waitFor();
      await policyActions.getByRole('button',{name:'删除策略 '+policyName,exact:true}).waitFor();
      assert.equal(await policyDetail.getByText(/^原始 JSON/).count(),0);
      const layoutOut=process.env.IAM_POLICY_LAYOUT_OUT;
      if(layoutOut){
        await mkdir(layoutOut,{recursive:true});
        await page.locator('.arco-message').first().waitFor({state:'hidden'});
        await page.mouse.move(3,3);
        await page.screenshot({path:path.join(layoutOut,'iam-policy-rules.png'),animations:'disabled'});
      }
      await policyDetail.getByRole('tab',{name:'策略 JSON',exact:true}).click();
      const json=policyDetail.getByLabel('策略 JSON 文档');
      await json.locator('.iam-json-key').first().waitFor();
      assert.deepEqual(JSON.parse(await json.textContent()),{
        Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'docs:Get',Resource:'*'}],
      });
      assert.equal(await policyRules.isVisible(),false);
      if(layoutOut)await page.screenshot({path:path.join(layoutOut,'iam-policy-json.png'),animations:'disabled'});
      await policyDetail.getByRole('tab',{name:'关联角色',exact:true}).click();
      await policyDetail.getByRole('region',{name:'关联角色列表',exact:true}).getByText(roleName,{exact:true}).waitFor();
      if(layoutOut)await page.screenshot({path:path.join(layoutOut,'iam-policy-roles.png'),animations:'disabled'});
      await page.setViewportSize({width:390,height:844});
      await policyDetail.getByRole('tab',{name:'策略内容',exact:true}).click();
      await policyRules.waitFor();
      const fits=await policySummary.evaluate(node=>{
        const pageWidth=document.documentElement.clientWidth;
        const arn=node.querySelector('code');
        const scroll=node.parentElement.querySelector('.iam-policy-rules-table .arco-table-content-inner');
        return node.getBoundingClientRect().right<=pageWidth+1
          && arn.getBoundingClientRect().right<=pageWidth+1
          && scroll.scrollWidth>scroll.clientWidth;
      });
      assert.equal(fits,true,'mobile keeps ARN in view and scrolls only the rules table');
      if(layoutOut)await page.screenshot({path:path.join(layoutOut,'iam-policy-mobile.png'),animations:'disabled'});
      await page.setViewportSize({width:1380,height:900});
      await page.getByRole('link',{name:'返回角色详情',exact:true}).click();
      await roleSummary.waitFor();
      assert.equal(page.url(),url);
      await page.goto(origin+'/iam/policies?account=default&project=&role=');
      await page.getByRole('link',{name:'查看策略 '+policyName,exact:true}).click();
      await policyRules.waitFor();
      await page.getByRole('link',{name:'返回策略列表',exact:true}).click();
      await page.getByRole('link',{name:'查看策略 '+policyName,exact:true}).waitFor();
      const systemPolicySearch=await post('/scoped/catalog-page',{
        workspace:{scope:account.id,all_projects:true},kind:'policy',search:'账号管理员',limit:15,
      });
      assert.equal(systemPolicySearch.status(),200,await systemPolicySearch.text());
      const systemPolicy=(await systemPolicySearch.json()).items.find(p=>p.id==='system/builtin-account-admin');
      assert.ok(systemPolicy);
      await page.goto(origin+'/iam/policies/actions?'+new URLSearchParams({
        account:'default',project:'',role:'',action:'detail',id:systemPolicy.id,...(systemPolicy.view?{resource_view:systemPolicy.view}:{}),
      }));
      await policySummary.getByRole('heading',{name:'账号管理员',exact:true}).waitFor();
      await policySummary.getByText('授权范围',{exact:true}).waitFor();
      await policySummary.getByText('由实际授权绑定和策略条件决定，与当前浏览范围无关。',{exact:true}).waitFor();
      await policySummary.getByText('系统级',{exact:true}).waitFor();
      assert.equal(await policySummary.getByText('适用授权级别',{exact:true}).count(),0);
      await policyRules.getByText('授权范围内的所有资源',{exact:true}).waitFor();
      await policyActions.getByRole('button',{name:'编辑',exact:true}).waitFor();
      if(layoutOut)await page.screenshot({path:path.join(layoutOut,'iam-policy-built-in.png'),animations:'disabled'});
      assert.equal(writes.length,readOnlyStart,'reading any policy tab never writes');
      await page.goto(url);
      await roleSummary.waitFor();
      console.log('Policy detail: shared role summary, direct ARN, Arco rule table, syntax-highlighted JSON, related roles, both round trips and mobile fit verified.');
      let tableToolbar;
      for(const [tab,searchName,action] of [['关联策略','搜索关联策略','关联策略'],['关联用户','搜索关联用户','授权用户'],
        ['关联用户组','搜索关联用户组','授权用户组'],['关联策略','搜索关联策略','关联策略']]){
        await details.getByRole('tab',{name:tab,exact:true}).click();
        const search=details.getByRole('textbox',{name:searchName,exact:true});
        const toolbar=details.locator('.iam-list-toolbar').filter({has:page.getByRole('textbox',{name:searchName,exact:true})});
        tableToolbar=toolbar.getByRole('group',{name:'列表操作'});
        const buttons=tableToolbar.getByRole('button');
        await tableToolbar.getByRole('button',{name:action,exact:true}).waitFor();
        assert.deepEqual(await buttons.allTextContents(),tab==='关联策略'?['编辑',action,'删除']:[action]);
        assert.equal(await details.locator('.scope-actions').getByRole('button',{name:'新增授权',exact:true}).count(),0);
        const [left,right]=await Promise.all([search.boundingBox(),tableToolbar.boundingBox()]);
        assert.ok(left&&right&&right.x>=left.x+left.width,'role actions stay to the right of search');
        assert.ok(Math.abs((right.y+right.height/2)-(left.y+left.height/2))<8,'role actions align with search');
      }
      assert.equal(page.url(),url);
      const summary=details.getByRole('region',{name:'角色基本信息'});
      await summary.getByRole('heading',{name:roleName,exact:true}).waitFor();
      await summary.getByText('角色归属',{exact:true}).waitFor();
      await summary.getByText('授权范围',{exact:true}).waitFor();
      assert.equal(await details.getByRole('heading',{name:'已关联策略',exact:true}).count(),0);
      const labels=summary.locator("dt");
      assert.deepEqual((await labels.allTextContents()).slice(0,3),["角色归属","授权范围","资源名"]);
      const fullArn=summary.locator("dd code");
      await fullArn.waitFor();
      assert.match(await fullArn.textContent(),/^arn:acloud:iam:/);
      assert.equal(await summary.getByRole("button",{name:"复制 ARN",exact:true}).count(),0);
      for(const label of await labels.all()){
        const [key,value]=await Promise.all([label.boundingBox(),label.locator("xpath=following-sibling::dd").boundingBox()]);
        assert.ok(key&&value&&value.x>=key.x+key.width&&Math.abs(key.y-value.y)<12,"each role label and value share a line");
      }
      if(process.env.ROLE_DETAIL_SCREENSHOT){
        await details.getByText(policyName,{exact:true}).first().waitFor();
        await page.getByText('已保存',{exact:true}).waitFor({state:'hidden'});
        await page.screenshot({path:process.env.ROLE_DETAIL_SCREENSHOT,fullPage:true,animations:'disabled'});
      }
      await tableToolbar.getByRole('button',{name:'关联策略',exact:true}).click();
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

      await page.unroute('**/api/scoped/changes');
      await page.goto(origin+'/iam/roles?account=default&project=&role=');
      await page.getByRole('button',{name:'管理策略 '+roleName,exact:true}).click();
      const editor=page.getByTestId('manage-relation-role');
      await editor.getByRole('button',{name:'解除关联 '+secondName,exact:true}).click();
      const unlinkReview=page.getByRole('dialog',{name:'解除策略关联',exact:true});
      const detach={kind:'role_policy_delta',role,attach:[],detach:[secondId]};
      await unlinkReview.getByRole('list',{name:'将解除关联',exact:true}).getByText(secondName,{exact:true}).waitFor();
      let detachAttempts=0,detachRevision;
      await page.route('**/api/scoped/changes',async route=>{
        detachAttempts++;
        assert.deepEqual(route.request().postDataJSON(),{expected_revision:committed,change:detach});
        const res=await route.fetch({maxRetries:0});
        assert.equal(res.status(),201,await res.text());
        detachRevision=(await res.json()).revision;
        await route.abort('connectionreset');
      });
      const confirmDetach=unlinkReview.getByRole('button',{name:'确认解除关联',exact:true});
      const editUrl=page.url();
      await confirmDetach.click();
      await page.getByText(/提交结果未知/).waitFor();
      assert.equal(await unlinkReview.isVisible(),true,'a lost detach reply must retain the reviewed change');
      assert.equal(await confirmDetach.isDisabled(),true,'the lost reply must not enable a second write');
      let recoveryReads=0;
      await page.route('**/api/scoped/catalog-page',async route=>{
        if(route.request().postDataJSON()?.linked_role===role&&++recoveryReads===1)
          return route.fulfill({status:503,json:{error:'测试：关联列表暂不可用'}});
        return route.continue();
      });
      await page.keyboard.press('Escape');
      await unlinkReview.waitFor({state:'hidden'});
      const retry=editor.getByRole('button',{name:'重新读取关联',exact:true});
      await retry.waitFor();
      const editPicker=editor.getByRole('button',{name:'关联策略',exact:true});
      assert.equal(await editPicker.isDisabled(),true);
      const checked=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/catalog-page'
        &&r.request().postDataJSON()?.linked_role===role&&r.status()===200);
      await retry.click();
      const fetched=await (await checked).json();
      assert.equal(fetched.revision,detachRevision);
      assert.deepEqual(fetched.items.map(p=>p.id),expected);
      const retained=editor.getByRole('button',{name:'解除关联 '+policyName,exact:true});
      await retained.waitFor();
      assert.equal(await editPicker.isEnabled(),true);
      assert.equal(await retained.isEnabled(),true);
      assert.equal(await editor.getByRole('button',{name:'解除关联 '+secondName,exact:true}).count(),0);
      assert.equal(detachAttempts,1);
      assert.equal(recoveryReads,2);
      assert.equal(page.url(),editUrl);
      console.log('Lost detach reply: one real mutation, failed verification stays locked, retry reads exact remaining policies.');

      await page.unroute('**/api/scoped/changes');
      await page.unroute('**/api/scoped/catalog-page');
      // The standalone management entry uses the same compact table toolbar
      // as the directory. The picker is mounted only when explicitly opened.
      const add=editor.getByRole('button',{name:'关联策略',exact:true});
      const search=editor.getByRole('textbox',{name:'搜索已关联策略'});
      assert.equal(await page.getByTestId('edit-role-policies').count(),0);
      const [left,right]=await Promise.all([search.boundingBox(),add.boundingBox()]);
      assert.ok(left&&right&&right.x>left.x+left.width&&Math.abs(right.y-left.y)<8);
      const snapshots=process.env.ROLE_POLICY_LAYOUT_SCREENSHOTS;
      if(snapshots)await page.screenshot({path:path.join(snapshots,'关联策略列表.png'),animations:'disabled'});
      const review=page.getByRole('dialog',{name:'确认策略关联变更',exact:true});
      const chooser=page.getByRole('dialog',{name:'关联策略',exact:true});
      const previewLink=chooser.getByRole('button',{name:'预览关联',exact:true});
      const beforeCancel=writes.length;
      const previewsBeforeChooser=previews.length;
      await add.click();
      await chooser.waitFor();
      assert.equal(await previewLink.isDisabled(),true);
      await page.keyboard.press('Escape');
      await chooser.waitFor({state:'hidden'});
      assert.equal(page.url(),editUrl);
      assert.equal(writes.length,beforeCancel);
      await add.click();
      const choice=chooser.getByTestId('edit-role-policies');
      await choice.click();
      await choice.locator('input').fill(secondName);
      await page.getByRole('option',{name:secondName+' · '+secondId,exact:true}).click();
      await page.keyboard.press('Escape');
      await chooser.waitFor(); // Escape closes the select first, not the dialog.
      for(const width of [390,1380]){
        await page.setViewportSize({width,height:900});
        await page.waitForFunction(el=>{
          const dialog=el.closest('[role="dialog"]');
          const input=el.getBoundingClientRect(), box=dialog?.getBoundingClientRect();
          return box&&input.width>0&&input.left>=box.left&&input.right<=box.right;
        },await choice.elementHandle());
      }
      if(snapshots)await page.screenshot({path:path.join(snapshots,'选择关联策略.png'),animations:'disabled'});
      assert.equal(previews.length,previewsBeforeChooser);
      assert.equal(writes.length,beforeCancel);
      await previewLink.click();
      await review.getByRole('list',{name:'新增关联',exact:true}).getByText(secondName,{exact:true}).waitFor();
      assert.equal(previews.length,previewsBeforeChooser+1);
      assert.equal(writes.length,beforeCancel);
      await review.getByRole('button',{name:'取消',exact:true}).click();
      await review.waitFor({state:'hidden'});
      assert.equal(writes.length,beforeCancel);
      assert.equal(previews.length,previewsBeforeChooser+1);
      const uncommitted=await post('/scoped/catalog-page',{workspace:{scope:account.id},kind:'policy',linked_role:role,limit:15});
      assert.equal(uncommitted.status(),200);
      assert.deepEqual((await uncommitted.json()).items.map(p=>p.id),expected);
      await add.click();
      await choice.click();
      await choice.locator('input').fill(secondName);
      await page.getByRole('option',{name:secondName+' · '+secondId,exact:true}).click();
      await page.keyboard.press('Escape');
      assert.equal(previews.length,previewsBeforeChooser+1);
      await previewLink.click();
      await review.getByRole('list',{name:'新增关联',exact:true}).getByText(secondName,{exact:true}).waitFor();
      assert.equal(previews.length,previewsBeforeChooser+2);
      assert.equal(writes.length,beforeCancel);
      console.log('Both policy attach entries: selection never preflights, explicit preview reads once, cancelling preview preserves links.');
      const restored=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
      await review.getByRole('button',{name:'确认变更',exact:true}).click();
      const restoredReply=await restored;
      assert.equal(restoredReply.status(),201,await restoredReply.text());
      assert.deepEqual(restoredReply.request().postDataJSON().change,target);
      const restoredRevision=(await restoredReply.json()).revision;
      await editor.getByRole('button',{name:'解除关联 '+secondName,exact:true}).waitFor();
      assert.equal(page.url(),editUrl);

      await page.goto(url);
      const fixtureGroup='验收组（账号）';
      const createdGroup=await post('/scoped/changes',{expected_revision:restoredRevision,
        change:{kind:'group',scope:account.id,code:'role-tab-grant-fixture',name:fixtureGroup}});
      assert.equal(createdGroup.status(),201,await createdGroup.text());
      const groupId=(await createdGroup.json()).id;
      let grantRevision,adminId;
      for(const [kind,tab,action] of [['user','关联用户','授权用户'],['group','关联用户组','授权用户组']]){
        await details.getByRole('tab',{name:tab,exact:true}).click();
        const button=details.getByRole('button',{name:action,exact:true});
        await button.click();
        const grant=page.getByRole('dialog',{name:action,exact:true});
        await grant.getByText(roleName,{exact:true}).waitFor();
        assert.equal(await grant.getByTestId('grant-target-role').count(),0,'current role is fixed');
        await grant.getByTestId('grant-target-mode').click();
        await page.getByRole('option',{name:'账号：default',exact:true}).click();
        if(kind==='user'){
          assert.equal(await grant.locator('input[name="subject"]').count(),0);
          const user=grant.getByTestId('grant-target-user');
          await user.click();
          const candidates=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/grant-user-options-page'
            &&r.request().postDataJSON()?.query==='admin'&&r.status()===200);
          await user.locator('input').fill('admin');
          adminId=(await (await candidates).json()).items.find(u=>u.username==='admin').id;
          await page.getByRole('option',{name:'admin',exact:true}).click();
        }else{
          const group=grant.getByTestId('grant-target-group');
          await group.click();await group.locator('input').fill(fixtureGroup);
          await page.getByRole('option',{name:fixtureGroup+' · 账号级 · default',exact:true}).click();
        }
        const saved=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
        await grant.getByRole('button',{name:'确认授权',exact:true}).click();
        const savedReply=await saved;
        assert.equal(savedReply.status(),201,await savedReply.text());
        assert.deepEqual(savedReply.request().postDataJSON().change,{kind:'grant_targets',account:account.id,
          target:{kind:'account'},subject_kind:kind,subject:kind==='user'?adminId:groupId,role});
        grantRevision=(await savedReply.json()).revision;
        await grant.waitFor({state:'hidden'});
        await details.getByRole('region',{name:tab+'列表',exact:true}).getByText(kind==='user'?'admin':fixtureGroup,{exact:true}).waitFor();
        assert.equal(page.url(),url);
      }
      const projectName='验收项目', projectGroup='验收组（项目）';
      async function make(change){
        const reply=await post('/scoped/changes',{expected_revision:grantRevision,change});
        assert.equal(reply.status(),201,await reply.text());
        const data=await reply.json();grantRevision=data.revision;return data.id;
      }
      const projectId=await make({kind:'project',account:account.id,code:'owner-review',name:projectName});
      const projectGroupId=await make({kind:'group',scope:projectId,code:'owner-review-group',name:projectGroup});
      const groups=details.getByRole('region',{name:'关联用户组列表',exact:true});
      await groups.getByRole('button',{name:'授权用户组',exact:true}).click();
      const groupGrant=page.getByRole('dialog',{name:'授权用户组',exact:true});
      await groupGrant.getByTestId('grant-target-mode').click();
      await page.getByRole('option',{name:'指定项目',exact:true}).click();
      const projects=groupGrant.getByTestId('grant-target-projects');
      const projectChoices=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/grant-project-options-page'
        &&r.request().postDataJSON()?.query===projectName);
      await projects.click();await projects.locator('input').fill(projectName);
      const choicesReply=await projectChoices;
      assert.equal(choicesReply.status(),200,await choicesReply.text());
      await page.getByRole('option',{name:new RegExp('^'+projectName+' · ')}).click();
      await page.keyboard.press('Escape');
      const groupPicker=groupGrant.getByTestId('grant-target-group');
      await groupPicker.click();await groupPicker.locator('input').fill('验收组');
      await page.getByRole('option',{name:fixtureGroup+' · 账号级 · default',exact:true}).waitFor();
      const projectOption=page.getByRole('option',{name:projectGroup+' · 项目级 · '+projectName,exact:true});
      await projectOption.waitFor();
      const screenshots=process.env.ROLE_GROUP_OWNER_SHOTS;
      if(screenshots)await page.screenshot({path:path.join(screenshots,'03-授权用户组-账号级和项目级.png'),animations:'disabled'});
      await projectOption.click();
      const grouped=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
      await groupGrant.getByRole('button',{name:'确认授权',exact:true}).click();
      const groupedReply=await grouped;
      assert.equal(groupedReply.status(),201,await groupedReply.text());
      assert.deepEqual(groupedReply.request().postDataJSON().change,{kind:'grant_targets',account:account.id,
        target:{kind:'projects',ids:[projectId]},subject_kind:'group',subject:projectGroupId,role});
      grantRevision=(await groupedReply.json()).revision;
      await groupGrant.waitFor({state:'hidden'});
      await groups.getByRole('columnheader',{name:'归属范围',exact:true}).waitFor();
      await groups.getByRole('columnheader',{name:'生效范围',exact:true}).waitFor();
      await groups.getByRole('row').filter({hasText:fixtureGroup}).getByText('账号级 · default',{exact:true}).waitFor();
      await groups.getByRole('row').filter({hasText:projectGroup}).getByText('项目级 · '+projectName,{exact:true}).waitFor();
      if(screenshots){
        await page.waitForFunction(()=>document.querySelectorAll('.arco-message').length===0);
        await page.screenshot({path:path.join(screenshots,'04-关联用户组-归属范围和撤销.png'),animations:'disabled'});
      }

      console.log('Role detail tabs: correct action, fixed role grant to real user and group, same tab refresh.');

      await details.getByRole('tab',{name:'关联策略',exact:true}).click();
      const detachRow=details.getByRole('button',{name:'解除关联 '+secondName,exact:true});
      const detachBox=page.getByRole('dialog',{name:'解除策略关联',exact:true});
      const confirmUnlink=detachBox.getByRole('button',{name:'确认解除关联',exact:true});
      const beforeUnlink=writes.length;
      let detachPreviews=0;
      const countDetachPreview=r=>{if(new URL(r.url()).pathname==='/api/scoped/role-policy-preview')detachPreviews++;};
      page.on('request',countDetachPreview);
      await detachRow.click();
      await detachBox.getByRole('list',{name:'将解除关联'}).getByText(secondName,{exact:true}).waitFor();
      await page.waitForFunction(el=>!el.disabled,await confirmUnlink.elementHandle());
      await page.keyboard.press('Escape');
      await detachBox.waitFor({state:'hidden'});
      assert.equal(writes.length,beforeUnlink);
      assert.equal(detachPreviews,0);
      if(process.env.ROLE_DETACH_SCREENSHOT){
        await page.waitForFunction(()=>document.querySelectorAll('.arco-message').length===0);
        await page.screenshot({path:process.env.ROLE_DETACH_SCREENSHOT,animations:'disabled'});
      }
      let unlinkAttempts=0,unlinkRevision;
      await page.route('**/api/scoped/changes',async route=>{
        unlinkAttempts++;
        assert.deepEqual(route.request().postDataJSON(),{expected_revision:grantRevision,change:detach});
        const result=await route.fetch({maxRetries:0});
        assert.equal(result.status(),201,await result.text());
        unlinkRevision=(await result.json()).revision;
        await route.abort('connectionreset');
      });
      await detachRow.click();
      await confirmUnlink.click();
      await detachBox.getByText(/提交结果未知/).waitFor();
      assert.equal(await confirmUnlink.isDisabled(),true);
      await detachBox.getByRole('button',{name:'关闭并核对关联',exact:true}).click();
      await detachBox.waitFor({state:'hidden'});
      await details.getByRole('link',{name:'查看策略 '+policyName,exact:true}).waitFor();
      await detachRow.waitFor({state:'hidden'});
      assert.equal(unlinkAttempts,1);
      assert.equal(page.url(),url);
      assert.equal((await post('/scoped/catalog-item',{workspace:{scope:account.id},kind:'policy',id:secondId})).status(),200);
      await page.unroute('**/api/scoped/changes');
      assert.equal(detachPreviews,0);
      page.off('request',countDetachPreview);
      console.log('Direct row detach: no policy preview, cancel writes nothing, refresh after unknown response without repeating write, policy preserved.');

      let afterRevoke=unlinkRevision, revokePreviews=0;
      page.on('request',r=>{if(new URL(r.url()).pathname==='/api/scoped/grant-revoke-capability')revokePreviews++;});
      for(const [kind,tab,name,id,scope,left] of [
        ['user','关联用户','admin',adminId,account.id,0],
        ['group','关联用户组',fixtureGroup,groupId,account.id,1],
        ['group','关联用户组',projectGroup,projectGroupId,projectId,0],
      ]){
        await details.getByRole('tab',{name:tab,exact:true}).click();
        const button=details.getByRole('button',{name:'撤销授权 '+name,exact:true});
        await button.click();
        const revoke=page.getByRole('dialog',{name:'撤销角色授权',exact:true});
        await revoke.getByText(name,{exact:true}).waitFor();
        await revoke.getByText(roleName,{exact:true}).waitFor();
        await page.keyboard.press('Escape');
        await revoke.waitFor({state:'hidden'});
        await button.click();
        const response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
        await revoke.getByRole('button',{name:'确认撤销',exact:true}).click();
        const result=await response;
        assert.equal(result.status(),201,await result.text());
        assert.deepEqual(result.request().postDataJSON(),{expected_revision:afterRevoke,
          change:{kind:'revoke',scope,subject_kind:kind,subject:id,role}});
        afterRevoke=(await result.json()).revision;
        await revoke.waitFor({state:'hidden'});
        const region=details.getByRole('region',{name:tab+'列表',exact:true});
        await region.getByText('第 1 页 · 本页 '+left+' 条',{exact:true}).waitFor();
        assert.equal(page.url(),url);
      }
      assert.equal(revokePreviews,0);
      console.log('Direct exact user and group revocation: proper scope and subject, same tab stays open.');

      const deleteName='Role lost deletion response fixture';
      const toDelete=await post('/scoped/changes',{expected_revision:afterRevoke,
        change:{kind:'role',scope:account.id,name:deleteName,policies:[]}});
      assert.equal(toDelete.status(),201,await toDelete.text());
      const {id:deleteId,revision:deleteAt}=await toDelete.json();
      await page.goto(origin+'/iam/roles?account=default&project=&role=');
      const listUrl=page.url();
      await page.getByRole('link',{name:deleteName,exact:true}).click();
      await page.getByTestId('role-policy-details').getByRole('button',{name:'删除角色 '+deleteName,exact:true}).click();
      const deleteDialog=page.getByRole('dialog',{name:'删除角色',exact:true});
      const confirmDelete=deleteDialog.getByRole('button',{name:'确认删除',exact:true});
      let deleteAttempts=0,deletedAt;
      await page.route('**/api/scoped/changes',async route=>{
        deleteAttempts++;
        assert.deepEqual(route.request().postDataJSON(),{expected_revision:deleteAt,
          change:{kind:'delete_role',role:deleteId}});
        const res=await route.fetch({maxRetries:0});
        assert.equal(res.status(),201,await res.text());
        deletedAt=(await res.json()).revision;
        await route.abort('connectionreset');
      });
      await confirmDelete.click();
      await deleteDialog.getByText(/提交结果未知/).waitFor();
      assert.equal(await confirmDelete.isDisabled(),true,'uncertain role deletion must not permit a second delete');
      assert.equal(await page.getByText('角色已删除',{exact:true}).count(),0);
      const freshRoles=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/catalog-page'
        &&r.request().postDataJSON()?.kind==='role'&&r.status()===200);
      await page.keyboard.press('Escape');
      await deleteDialog.waitFor({state:'hidden'});
      const roles=await (await freshRoles).json();
      assert.equal(roles.revision,deletedAt);
      assert.ok(!roles.items.some(r=>r.id===deleteId));
      assert.ok(roles.items.some(r=>r.id===role));
      await page.getByRole('link',{name:roleName,exact:true}).waitFor();
      assert.equal(await page.getByRole('link',{name:deleteName,exact:true}).count(),0);
      assert.equal(new URL(page.url()).pathname,new URL(listUrl).pathname);
      assert.equal(new URL(page.url()).searchParams.get('account'),'default');
      assert.equal(deleteAttempts,1);
      console.log('Lost role delete reply: one real mutation; Escape checks same-account role list without a success claim.');
      await page.unroute('**/api/scoped/changes');
      const seededName='IAM 只读';
      const seededRole='system/iam-reader';
      await page.getByLabel('编辑角色 '+seededName,{exact:true}).click();
      const seeded=page.getByTestId('edit-role-metadata');
      const seededDescription=seeded.locator('textarea[name="description"]');
      await seededDescription.fill('浏览器验证：由策略授权，不按内置名称锁定');
      const seededWrite=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes'
        &&r.request().postDataJSON()?.change?.role===seededRole);
      await seeded.getByRole('button',{name:'保存',exact:true}).click();
      assert.equal((await seededWrite).status(),201);
      await seeded.waitFor({state:'hidden'});
      const persistedSeed=await post('/scoped/catalog-item',{workspace:{scope:account.id},kind:'role',id:seededRole});
      assert.equal(persistedSeed.status(),200,await persistedSeed.text());
      assert.equal((await persistedSeed.json()).item.description,'浏览器验证：由策略授权，不按内置名称锁定');
      console.log('Seeded global IAM reader can be edited through the real catalog by a Policy-authorized system operator.');

      {
        const code='DNSRecordWrite-example.com';
        const display='验证策略英文标识';
        const initialRev=(await (await page.request.get(origin+'/api/session')).json()).revision;
        const versioned=(expected_revision,change)=>post('/scoped/changes',{expected_revision,change});
        const document_json=JSON.stringify({
          Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'dns:UpdateRecord',Resource:'*'}],
        });
        const create={kind:'policy',scope:account.id,code,name:display,document_json};
        for(const invalid of ['中文','DNS/Path','DNS*',' DNS','p_'+ 'a'.repeat(32),'A'.repeat(65)]){
          const refused=await versioned(initialRev,{...create,code:invalid});
          assert.equal(refused.status(),400,await refused.text());
        }
        await page.goto(origin+'/iam/policies?account=default&project=&role=');
        await page.getByTestId('open-policy').click();
        const form=page.getByTestId('form-policy');
        await form.locator('[name=code]').fill(code);
        await form.locator('[name=name]').fill(display);
        await form.locator('[name=document_json]').fill(document_json);
        const saved=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
        await form.getByRole('button',{name:'保存',exact:true}).click();
        const savedResponse=await saved;
        assert.equal(savedResponse.status(),201,await savedResponse.text());
        const first=await savedResponse.json();
        assert.equal(first.id,account.id+'/'+code);
        await form.waitFor({state:'hidden'});
        const duplicate=await versioned(first.revision,{...create,code:code.toLowerCase()});
        assert.equal(duplicate.status(),409,await duplicate.text());
        const synthetic=await versioned(first.revision,{...create,code});
        assert.equal(synthetic.status(),409,await synthetic.text());
        const systemPolicy=await versioned(first.revision,{...create,scope:'system',name:display+'（系统）'});
        assert.equal(systemPolicy.status(),201,await systemPolicy.text());
        const systemSaved=await systemPolicy.json();
        const system=await post('/scoped/catalog-item',{workspace:{scope:'system'},kind:'policy',id:systemSaved.id});
        assert.equal(system.status(),200,await system.text());
        assert.equal((await system.json()).item.arn,'arn:acloud:iam:::policy/'+code);
        const project=await versioned(systemSaved.revision,{...create,scope:projectId,name:display+'（项目）'});
        assert.equal(project.status(),201,await project.text());
        const projectSaved=await project.json();
        const inProject=await post('/scoped/catalog-item',{workspace:{scope:projectId},kind:'policy',id:projectSaved.id});
        assert.equal(inProject.status(),200,await inProject.text());
        assert.match((await inProject.json()).item.arn,/^arn:acloud:iam::[0-9]+:project\/[0-9]+\/policy\/DNSRecordWrite-example\.com$/);
        const attached=await versioned(projectSaved.revision,{kind:'role',scope:account.id,name:'命名策略绑定验证',policies:[first.id]});
        assert.equal(attached.status(),201,await attached.text());
        const attachedRole=await attached.json();
        await page.reload();
        await page.getByRole('textbox',{name:'搜索策略',exact:true}).fill(display);
        await page.getByRole('textbox',{name:'搜索策略',exact:true}).press('Enter');
        await page.getByRole('link',{name:'查看策略 '+display,exact:true}).click();
        const details=page.getByTestId('policy-details');
        const info=details.getByRole('region',{name:'策略基本信息',exact:true});
        await info.getByText(code,{exact:true}).waitFor();
        const arn=await info.locator('code').textContent();
        assert.match(arn,/^arn:acloud:iam::[0-9]+:policy\/DNSRecordWrite-example\.com$/);
        await details.getByRole('button',{name:'编辑',exact:true}).click();
        const editor=page.getByTestId('edit-policy-metadata');
        assert.equal(await editor.locator('[name=code]').count(),0);
        const updated='显示名改了，英文标识不变';
        await editor.locator('[name=name]').fill(updated);
        const changed=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
        await editor.getByRole('button',{name:'保存',exact:true}).click();
        assert.equal((await changed).status(),201);
        await editor.waitFor({state:'hidden'});
        await page.getByRole('textbox',{name:'搜索策略',exact:true}).fill(updated);
        await page.getByRole('textbox',{name:'搜索策略',exact:true}).press('Enter');
        await page.getByRole('link',{name:'查看策略 '+updated,exact:true}).click();
        await info.getByText(updated,{exact:true}).waitFor();
        assert.equal(await info.locator('code').textContent(),arn);
        const exact=await post('/scoped/identity/read',{scope:account.id,arn});
        assert.equal(exact.status(),200,await exact.text());
        assert.equal((await exact.json()).id,first.id);
        const wrong=await post('/scoped/identity/read',{scope:account.id,arn:arn.replace(code,code.toLowerCase())});
        assert.equal(wrong.status(),403,await wrong.text());
        const linked=await post('/scoped/catalog-page',{workspace:{scope:account.id},kind:'policy',linked_role:attachedRole.id,limit:15});
        assert.equal(linked.status(),200,await linked.text());
        assert.deepEqual((await linked.json()).items.map(item=>[item.id,item.arn,item.name]),[[first.id,arn,updated]]);
        console.log('Policy names: canonical account, project and system ARN; scope uniqueness, rejections, and display rename preserve attachment.');
      }

      {
        // A delegate can attach a readable policy without a workspace-list
        // grant; ordinary ListPolicies does not filter individual rows.
        let revision=(await (await page.request.get(origin+'/api/session')).json()).revision;
        const write=async change=>{
          const result=await post('/scoped/changes',{expected_revision:revision,change});
          assert.equal(result.status(),201,await result.text());
          const saved=await result.json();
          revision=saved.revision;
          return saved.id;
        };
        const scope='a/policy-picker-exact';
        await write({kind:'account',code:'policy-picker-exact',name:'关联选项验收账号',owner_user:'admin'});
        const makePolicy=(name,Statement)=>write({kind:'policy',scope,name,
          document_json:JSON.stringify({Version:'2012-10-17',Statement})});
        const placeholder={Effect:'Allow',Action:'docs:Get',Resource:'*'};
        const permit=await makePolicy('Exact picker allowed',placeholder);
        const noAttach=await makePolicy('Exact picker attachment denied',placeholder);
        const noRead=await makePolicy('Exact picker unreadable',placeholder);
        const target=await write({kind:'role',scope,name:'Exact picker target',policies:[]});
        const roleArn=async id=>(await (await post('/scoped/catalog-item',{workspace:{scope},kind:'role',id})).json()).item.arn;
        const policyArn=async id=>(await (await post('/scoped/catalog-item',{workspace:{scope},kind:'policy',id})).json()).item.arn;
        const operatorPolicy=await makePolicy('Delegate attachment actions',[
          {Effect:'Allow',Action:['iam:GetAccount','iam:GetRole','iam:ListRoles','iam:ListPolicies',
            'iam:GetPolicy','iam:CreateRole','iam:AttachRolePolicy','iam:AttachPolicy'],Resource:'*'},
          {Effect:'Deny',Action:'iam:ListWorkspace',Resource:'*'},
          {Effect:'Deny',Action:'iam:AttachPolicy',Resource:await policyArn(noAttach)},
          {Effect:'Deny',Action:'iam:GetPolicy',Resource:await policyArn(noRead)},
        ]);
        const readerPolicy=await makePolicy('Read only picker test',[
          {Effect:'Allow',Action:['iam:GetRole','iam:GetPolicy','iam:ListPolicies'],Resource:'*'},
        ]);
        const operator=await write({kind:'role',scope,name:'Exact picker delegate',policies:[operatorPolicy]});
        const reader=await write({kind:'role',scope,name:'Exact picker reader',policies:[readerPolicy]});
        const username='exact-picker-delegate';
        const password=require('node:crypto').randomBytes(24).toString('base64url');
        const person=await page.request.post(origin+'/api/account/changes',{headers:{Origin:origin,'X-ACloud-Intent':'account-admin'},
          data:{expected_revision:revision,change:{kind:'user',username,password}}});
        assert.equal(person.status(),201,await person.text());
        const created=await person.json(); revision=created.revision;
        const loginPolicy=await write({kind:'policy',scope:'system',name:'Attachment delegate self session',
          document_json:JSON.stringify({Version:'2012-10-17',Statement:[{
            Effect:'Allow',Action:['iam:GetOwnSession','iam:ListOwnWorkspaces'],Resource:'arn:acloud:iam:::user/'+created.id,
          }]})});
        const loginRole=await write({kind:'role',scope:'system',name:'Attachment delegate self session',policies:[loginPolicy]});
        await write({kind:'grant',scope:'system',subject_kind:'user',subject:created.id,role:loginRole});
        await write({kind:'add_member',scope,username});
        for(const role of [operator,reader])await write({kind:'grant',scope,subject_kind:'user',subject:created.id,role});
        const delegate=await browser.newPage({viewport:{width:1380,height:900}});
        const send=(url,data)=>delegate.request.post(origin+'/api'+url,{data,headers:{Origin:origin}});
        const signedIn=await send('/login',{username,password});
        assert.equal(signedIn.status(),200,await signedIn.text());
        const getPage=(args={})=>send('/scoped/catalog-page',{
          workspace:{scope,active_role:{account:scope,role:operator}},kind:'policy',limit:15,
          search:'Exact picker',...args,
        });
        // A target read is invariant to how many policies are attached.
        // Read access to linked summaries and full documents remains independent.
        const fs=require('node:fs');
        const log=process.env.ACLOUD_SCOPE_POLICY_LOG;
        assert.ok(log);
        const links=[permit,noRead];
        for(let i=0;i<14;i++)links.push(await makePolicy('Lookup count '+String(i).padStart(2,'0'),placeholder));
        const one=await write({kind:'role',scope,name:'Exact read one linked policy',policies:[permit]});
        const many=await write({kind:'role',scope,name:'Exact read sixteen linked policies',policies:links});
        for(const id of [one,many]){
          const arn=await roleArn(id);
          const offset=fs.statSync(log).size;
          const exact=await send('/scoped/identity/read',{scope,arn});
          assert.equal(exact.status(),200,await exact.text());
          const row=await exact.json();
          assert.equal(row.id,id);
          assert.equal(Object.hasOwn(row,'policies'),false);
          let entries;
          for(let i=0;i<40;i++){
            entries=fs.readFileSync(log).subarray(offset).toString('utf8').split('\n').flatMap(line=>{
              try{return [JSON.parse(line)];}catch{return [];}
            }).filter(e=>e.event==='policy_decision'&&e.username===username);
            if(entries.length)break;
            await new Promise(resolve=>setTimeout(resolve,25));
          }
          assert.deepEqual(entries.map(e=>e.action),['iam:GetRole']);
        }
        const related=await getPage({linked_role:many,search:'',limit:15});
        assert.equal(related.status(),200,await related.text());
        const firstPage=await related.json();
        assert.equal(firstPage.items.length,15);
        assert.ok(firstPage.next_cursor);
        const last=await getPage({linked_role:many,search:'',limit:15,cursor:firstPage.next_cursor});
        assert.equal(last.status(),200,await last.text());
        const lastPage=await last.json();
        assert.equal(lastPage.next_cursor,null);
        assert.deepEqual(new Set([...firstPage.items,...lastPage.items].map(policy=>policy.id)),new Set(links));
        const hidden=await send('/scoped/identity/read',{scope,arn:await policyArn(noRead)});
        assert.equal(hidden.status(),403,await hidden.text());
        console.log('Exact IAM role ARN: 1 or 16 linked policies, one GetRole only; relationship pages and exact policy document access stay separate.');
        const options={assignable:true,exclude_linked_role:target};
        const picked=await getPage(options);
        assert.equal(picked.status(),200,await picked.text());
        assert.deepEqual(new Set((await picked.json()).items.map(r=>r.id)),new Set([permit,noAttach,noRead]));
        const drafting=await getPage({assignable:true});
        assert.equal(drafting.status(),200,await drafting.text());
        assert.deepEqual(new Set((await drafting.json()).items.map(r=>r.id)),new Set([permit,noAttach,noRead]));
        const ordinary=await getPage();
        assert.equal(ordinary.status(),200,await ordinary.text());
        assert.deepEqual(new Set((await ordinary.json()).items.map(r=>r.id)),new Set([permit,noAttach,noRead]));
        const asReader=await getPage({...options,workspace:{scope,active_role:{account:scope,role:reader}}});
        assert.equal(asReader.status(),200,await asReader.text());
        assert.deepEqual(new Set((await asReader.json()).items.map(r=>r.id)),new Set([permit,noAttach,noRead]));
        assert.equal((await getPage({...options,workspace:{scope:account.id}})).status(),403);
        assert.equal((await getPage({assignable:true,workspace:{scope,all_projects:true}})).status(),400);
        const unrelated=await write({kind:'role',scope,name:'Exact picker other role',policies:[]});
        await write({kind:'role_policy_delta',role:unrelated,attach:[noRead],detach:[]});
        const explicitRoleDeny=await makePolicy('Unrelated role attachment denied',[
          {Effect:'Deny',Action:['iam:GetRole','iam:AttachRolePolicy'],Resource:await roleArn(unrelated)},
        ]);
        await write({kind:'role_policy_delta',role:reader,attach:[explicitRoleDeny],detach:[]});
        const unreadableParent=await getPage({...options,exclude_linked_role:unrelated});
        assert.equal(unreadableParent.status(),200,await unreadableParent.text());
        assert.deepEqual(new Set((await unreadableParent.json()).items.map(r=>r.id)),new Set([permit,noAttach,noRead]),
          'do not disclose a hidden role association by omitting a candidate');
        const missingParent=await getPage({...options,exclude_linked_role:'a/default/nonexistent-picker-parent'});
        assert.equal(missingParent.status(),200,await missingParent.text());
        assert.deepEqual(new Set((await missingParent.json()).items.map(r=>r.id)),new Set([permit,noAttach,noRead]),
          'unreadable and absent role hints must have the same collection result');
        const active_role={account:scope,role:operator};
        const hiddenPolicy=await send('/scoped/catalog-item',{workspace:{scope,active_role},kind:'policy',id:noRead});
        assert.equal(hiddenPolicy.status(),403,await hiddenPolicy.text());
        for(const [role,attach] of [[target,noAttach],[target,noRead],[unrelated,permit]]){
          const payload={expected_revision:revision,active_role,change:{kind:'role_policy_delta',role,attach:[attach],detach:[]}};
          for(const endpoint of ['/scoped/role-policy-preview','/scoped/changes']){
            const denied=await send(endpoint,payload);
            assert.equal(denied.status(),403,await denied.text());
          }
        }
        assert.equal((await (await page.request.get(origin+'/api/session')).json()).revision,revision);
        await delegate.goto(origin+'/iam/roles?account=policy-picker-exact&project=&role=');
        await delegate.getByRole('button',{name:'新增授权 Exact picker target',exact:true}).click();
        const delegatedDialog=delegate.getByRole('dialog',{name:'新增授权',exact:true});
        const delegatedPicker=delegatedDialog.getByTestId('quick-role-policies');
        await delegatedPicker.click();
        await delegatedPicker.locator('input').fill('Exact picker allowed');
        await delegate.getByRole('option',{name:'Exact picker allowed · '+permit,exact:true}).click();
        await delegatedDialog.getByText('Exact picker target',{exact:true}).click();
        await delegatedDialog.getByRole('button',{name:'预览授权',exact:true}).click();
        await delegatedDialog.getByRole('heading',{name:'将关联以下策略',exact:true}).waitFor();
        const linkedReply=delegate.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
        await delegatedDialog.getByRole('button',{name:'确认授权',exact:true}).click();
        const committedLink=await linkedReply;
        assert.equal(committedLink.status(),201);
        revision=(await committedLink.json()).revision;
        const afterAttach=await getPage(options);
        assert.equal(afterAttach.status(),200,await afterAttach.text());
        assert.deepEqual(new Set((await afterAttach.json()).items.map(r=>r.id)),new Set([noAttach,noRead]));
        const policiesListDeny=await makePolicy('Attachment collection denial',[
          {Effect:'Deny',Action:'iam:ListPolicies',Resource:'*'},
        ]);
        await write({kind:'role_policy_delta',role:reader,attach:[policiesListDeny],detach:[]});
        assert.equal((await getPage(options)).status(),403);
        await delegate.close();
        console.log('Policy picker: ListPolicies controls candidates; no row authorization, hidden role edges stay hidden, exact preview and writes deny separately.');
      }

      {
        let rev=(await (await page.request.get(origin+'/api/session')).json()).revision;
        const write=async(change,asAccount=false)=>{
          const result=asAccount
            ?await page.request.post(origin+'/api/account/changes',{headers:{Origin:origin,'X-ACloud-Intent':'account-admin'},
                data:{expected_revision:rev,change}})
            :await post('/scoped/changes',{expected_revision:rev,change});
          assert.equal(result.status(),201,await result.text());
          const saved=await result.json(); rev=saved.revision;
          return saved.id;
        };
        const memberA='grant-picker-joined-a',memberB='grant-picker-joined-both',memberC='grant-picker-joined-duplicate';
        const pickerRoleName='验收多项目选人';
        const projectA=await write({kind:'project',account:account.id,code:'picker-target-a',name:'候选范围甲'});
        const projectB=await write({kind:'project',account:account.id,code:'picker-target-b',name:'候选范围乙'});
        const pickerRole=await write({kind:'role',scope:account.id,name:pickerRoleName,reusable:true,policies:[]});
        const password=require('node:crypto').randomBytes(24).toString('base64url');
        const people={};
        for(const username of [memberA,memberB,memberC]){
          people[username]=await write({kind:'user',username,name:'Fixture Ångström',password},true);
          await write({kind:'add_member',username,scope:projectA});
          if(username!==memberA)await write({kind:'add_member',username,scope:projectB});
        }
        await write({kind:'grant',scope:projectB,subject_kind:'user',subject:people[memberC],role:pickerRole});
        const groupNameA='候选用户组仅甲',groupNameB='候选用户组两边可用',groupNameC='候选用户组乙已绑定';
        const groupA=await write({kind:'group',scope:projectA,code:'grant-multi-only-a',name:groupNameA});
        const groupB=await write({kind:'group',scope:account.id,code:'grant-multi-both',name:groupNameB});
        const groupC=await write({kind:'group',scope:account.id,code:'grant-multi-already',name:groupNameC});
        await write({kind:'grant',scope:projectB,subject_kind:'group',subject:groupC,role:pickerRole});
        const selected={kind:'projects',ids:[projectA,projectB]};
        const lookup=(target,extra={})=>post('/scoped/grant-user-options-page',{
          account:account.id,role:pickerRole,target,query:'grant-picker-joined-',limit:15,...extra,
        });
        const names=async response=>{
          assert.equal(response.status(),200,await response.text());
          return new Set((await response.json()).items.map(u=>u.username));
        };
        assert.deepEqual(await names(await lookup({kind:'projects',ids:[projectA]})),new Set([memberA,memberB,memberC]));
        assert.deepEqual(await names(await lookup(selected)),new Set([memberB]));
        assert.deepEqual(await names(await lookup(selected,{query:'ÅNGSTRÖM'})),new Set([memberB]));
        assert.deepEqual(await names(await lookup({kind:'projects',ids:[projectB,projectA]})),new Set([memberB]));
        const short=await lookup({kind:'projects',ids:[projectA]},{limit:1});
        const cursor=(await short.json()).next_cursor;
        assert.ok(cursor);
        assert.equal((await lookup(selected,{cursor})).status(),400);
        assert.equal((await lookup({kind:'projects',ids:[projectA,'a/outside/project']})).status(),403);
        assert.equal((await lookup(selected,{active_role:{account:account.id,role:pickerRole}})).status(),403);
        await page.goto(origin+'/iam/roles?account=default&project=&role=');
        await page.getByRole('link',{name:pickerRoleName,exact:true}).click();
        const roleDetail=page.getByTestId('role-policy-details');
        await roleDetail.getByRole('tab',{name:'关联用户',exact:true}).click();
        await roleDetail.getByRole('button',{name:'授权用户',exact:true}).click();
        const grant=page.getByRole('dialog',{name:'授权用户',exact:true});
        await grant.getByTestId('grant-target-mode').click();
        await page.getByRole('option',{name:'指定项目',exact:true}).click();
        for(const label of ['候选范围甲','候选范围乙']){
          const projects=grant.getByTestId('grant-target-projects');
          const userProjects=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/grant-project-options-page'
            &&r.request().postDataJSON()?.query===label);
          await projects.click();
          await projects.locator('input').fill(label);
          const optionsReply=await userProjects;
          assert.equal(optionsReply.status(),200,await optionsReply.text());
          await page.getByRole('option',{name:new RegExp('^'+label+' · ')}).click();
          await page.keyboard.press('Escape');
        }
        const picker=grant.getByTestId('grant-target-user');
        await picker.click();
        await picker.locator('input').fill('ÅNGSTRÖM');
        // Arco renders the dropdown outside the enclosing modal.
        const option=username=>page.getByRole('option',{name:'Fixture Ångström · '+username,exact:true});
        await option(memberB).waitFor();
        assert.equal(await option(memberA).count(),0);
        assert.equal(await option(memberC).count(),0);
        await option(memberB).click();
        // Another operator update advances the revision while this dialog
        // still holds the earlier choice. A stale confirmation must not retry.
        await write({kind:'role',scope:account.id,name:'Open chooser revision fixture',policies:[]});
        const confirm=grant.getByRole('button',{name:'确认授权',exact:true});
        const stale=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
        await confirm.click();
        const staleReply=await stale;
        assert.equal(staleReply.status(),409,await staleReply.text());
        assert.ok(staleReply.request().postDataJSON().expected_revision<rev);
        await grant.getByText('授权关系或可选范围已变化，请重新确认后保存。',{exact:true}).waitFor();
        assert.equal(await confirm.isDisabled(),true);
        assert.deepEqual(await names(await lookup(selected)),new Set([memberB]));
        await grant.getByTestId('grant-target-user').click();
        await grant.getByTestId('grant-target-user').locator('input').fill('ÅNGSTRÖM');
        await option(memberB).click();
        console.log('Open fixed-role picker: stale confirmation is rejected, clears selection and requires explicit reselection.');
        const saving=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
        await grant.getByRole('button',{name:'确认授权',exact:true}).click();
        const result=await saving;
        assert.equal(result.status(),201,await result.text());
        assert.deepEqual(result.request().postDataJSON().change,{kind:'grant_targets',account:account.id,
          target:selected,subject_kind:'user',subject:people[memberB],role:pickerRole});
        await grant.waitFor({state:'hidden'});
        assert.deepEqual(await names(await lookup(selected)),new Set());
        rev=(await result.json()).revision;

        const groupQuery=(target,extra={})=>({
          account:account.id,target,kind:'group',for_group:true,fixed_role:pickerRole,
          query:'候选用户组',limit:15,...extra,
        });
        const groupLookup=(target,extra={})=>post('/scoped/grant-options-page',groupQuery(target,extra));
        const groupIds=async response=>{
          assert.equal(response.status(),200,await response.text());
          return new Set((await response.json()).items.map(g=>g.id));
        };
        const onlyA={kind:'projects',ids:[projectA]};
        assert.deepEqual(await groupIds(await groupLookup(onlyA)),new Set([groupA,groupB,groupC]));
        assert.deepEqual(await groupIds(await groupLookup(selected)),new Set([groupB]));
        assert.deepEqual(await groupIds(await groupLookup({kind:'projects',ids:[projectB,projectA]})),new Set([groupB]));
        const groupCursor=(await (await groupLookup(onlyA,{limit:1})).json()).next_cursor;
        assert.ok(groupCursor);
        assert.equal((await groupLookup(onlyA,{fixed_role:null,cursor:groupCursor})).status(),400);
        assert.equal((await groupLookup({kind:'projects',ids:[projectA,'a/outside/project']})).status(),403);
        async function chooseGroup(targetPage,detail){
          await detail.getByRole('tab',{name:'关联用户组',exact:true}).click();
          await detail.getByRole('button',{name:'授权用户组',exact:true}).click();
          const dialog=targetPage.getByRole('dialog',{name:'授权用户组',exact:true});
          await dialog.getByTestId('grant-target-mode').click();
          await targetPage.getByRole('option',{name:'指定项目',exact:true}).click();
          for(const label of ['候选范围甲','候选范围乙']){
            const projects=dialog.getByTestId('grant-target-projects');
            await projects.click();
            await projects.locator('input').fill(label);
            await targetPage.getByRole('option',{name:new RegExp('^'+label+' · ')}).click();
            await targetPage.keyboard.press('Escape');
          }
          const picker=dialog.getByTestId('grant-target-group');
          await picker.click();
          await picker.locator('input').fill('候选用户组');
          const usable=targetPage.getByRole('option',{name:groupNameB+' · 账号级 · default',exact:true});
          await usable.waitFor();
          assert.equal(await targetPage.getByRole('option',{name:new RegExp('^'+groupNameA+' · ')}).count(),0);
          assert.equal(await targetPage.getByRole('option',{name:new RegExp('^'+groupNameC+' · ')}).count(),0);
          await usable.click();
          return dialog;
        }
        const groupGrant=await chooseGroup(page,roleDetail);
        const secondTab=await page.context().newPage();
        await secondTab.goto(page.url());
        const secondGrant=await chooseGroup(secondTab,secondTab.getByTestId('role-policy-details'));
        const endpoint='**/api/scoped/changes';
        let release,attempts=0;
        const both=new Promise(resolve=>{release=resolve;});
        const stage=async route=>{
          if(++attempts===2)release();
          await both;
          await route.continue();
        };
        await page.context().route(endpoint,stage);
        const tabs=[page,secondTab],dialogs=[groupGrant,secondGrant];
        const confirmButtons=dialogs.map(dialog=>dialog.getByRole('button',{name:'确认授权',exact:true}));
        const responses=tabs.map(tab=>tab.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes'));
        await Promise.all(confirmButtons.map(button=>button.click()));
        const results=await Promise.all(responses);
        assert.deepEqual(results.map(r=>r.status()).sort(),[201,409]);
        const winning=results.findIndex(r=>r.status()===201), losing=1-winning;
        for(const response of results){
          assert.deepEqual(response.request().postDataJSON().change,{kind:'grant_targets',account:account.id,
            target:selected,subject_kind:'group',subject:groupB,role:pickerRole});
          assert.equal(response.request().postDataJSON().expected_revision,rev);
        }
        await dialogs[winning].waitFor({state:'hidden'});
        await dialogs[losing].getByText('授权关系或可选范围已变化，请重新确认后保存。',{exact:true}).waitFor();
        assert.equal(await confirmButtons[losing].isDisabled(),true);
        assert.deepEqual(await groupIds(await groupLookup(selected)),new Set());
        const committed=(await results[winning].json()).revision;
        assert.equal(committed,rev+1);
        for(const scope of selected.ids){
          const audit=await post('/scoped/grant-audit-page',{scope,limit:30,
            filter:{field:'subject',match_kind:'id',value:groupB},operation:'grant'});
          assert.equal(audit.status(),200,await audit.text());
          const rows=(await audit.json()).items;
          assert.deepEqual(rows.map(row=>[row.revision,row.subject,row.role,row.scope]),[[committed,groupB,pickerRole,scope]]);
        }
        assert.equal(attempts,2,'the losing tab must not automatically retry');
        await page.context().unroute(endpoint,stage);
        if(losing===0)await groupGrant.getByRole('button',{name:'取消',exact:true}).click();
        await secondTab.close();
        rev=committed;
        console.log('Two tabs confirm group grant: one commit, one conflict, one audit per project, no automatic retry.');
        const policy=(scope,name,Statement)=>write({kind:'policy',scope,name,
          document_json:JSON.stringify({Version:'2012-10-17',Statement})});
        const sessionPolicy=await policy('system','Scoped user picker test session',[{
          Effect:'Allow',Action:['iam:GetOwnSession','iam:ListOwnWorkspaces'],Resource:'arn:acloud:iam:::user/'+people[memberB],
        }]);
        const sessionRole=await write({kind:'role',scope:'system',name:'Scoped user picker test session',policies:[sessionPolicy]});
        await write({kind:'grant',scope:'system',subject_kind:'user',subject:people[memberB],role:sessionRole});
        const rules=[
          {Effect:'Allow',Action:['iam:ListUsers','iam:ListGrantOptions','iam:GetGroup','iam:GrantRole'],Resource:'*'},
          {Effect:'Deny',Action:'iam:GetRole',Resource:'*'},
        ];
        const allow=await policy(account.id,'Scoped user picker allowance',rules);
        const deny=await policy(account.id,'Scoped user picker refusal',[{Effect:'Deny',Action:'iam:GrantRole',Resource:'*'}]);
        const operator=await write({kind:'role',scope:account.id,name:'Scoped user picker operator',reusable:true,policies:[allow]});
        const blocker=await write({kind:'role',scope:account.id,name:'Scoped user picker blocker',reusable:true,policies:[deny]});
        for(const scope of [projectA,projectB]){
          await write({kind:'grant',scope,subject_kind:'user',subject:people[memberB],role:operator});
        }
        const denyBinding={kind:'grant',scope:projectB,subject_kind:'user',subject:people[memberB],role:blocker};
        await write(denyBinding);
        const viewer=await browser.newPage();
        const send=(route,data)=>viewer.request.post(origin+'/api'+route,{data,headers:{Origin:origin}});
        const loginReply=await send('/login',{username:memberB,password});
        assert.equal(loginReply.status(),200,await loginReply.text());
        const asOperator=target=>send('/scoped/grant-user-options-page',{
          account:account.id,role:pickerRole,target,active_role:{account:account.id,role:operator},
          query:'grant-picker-joined-',limit:15,
        });
        const groupOperator=target=>send('/scoped/grant-options-page',groupQuery(target,{
          active_role:{account:account.id,role:operator},
        }));
        assert.deepEqual(await names(await asOperator(onlyA)),new Set([memberA,memberB,memberC]));
        assert.deepEqual(await groupIds(await groupOperator(onlyA)),new Set([groupA,groupB,groupC]));
        // Collection results do not change when a specific grant is denied.
        assert.deepEqual(await names(await asOperator(selected)),new Set([memberB,memberC]));
        assert.deepEqual(await groupIds(await groupOperator(selected)),new Set([groupB,groupC]));
        const newTarget=await write({kind:'user',username:'scoped-grant-deny-target',password},true);
        for(const scope of [projectA,projectB])await write({kind:'add_member',username:'scoped-grant-deny-target',scope});
        const rejected=await send('/scoped/changes',{expected_revision:rev,
          active_role:{account:account.id,role:operator},
          change:{kind:'grant_targets',account:account.id,target:selected,subject_kind:'user',
            subject:newTarget,role:pickerRole}});
        assert.equal(rejected.status(),403,await rejected.text());
        assert.equal((await (await page.request.get(origin+'/api/session')).json()).revision,rev);
        await write({...denyBinding,kind:'revoke'});
        // A delegate that cannot view the role's bindings must not learn
        // cached duplicate state from which options disappear.
        assert.deepEqual(await names(await asOperator(selected)),new Set([memberB,memberC]));
        assert.deepEqual(await groupIds(await groupOperator(selected)),new Set([groupB,groupC]));
        await write({kind:'edit_policy',policy:allow,name:'Scoped user picker allowance',description:'',
          document_json:JSON.stringify({Version:'2012-10-17',Statement:[...rules,{
            Effect:'Allow',Action:'iam:ListRoleSubjects',Resource:'*',
          }]})});
        assert.deepEqual(await names(await asOperator(selected)),new Set());
        assert.deepEqual(await groupIds(await groupOperator(selected)),new Set());
        await viewer.close();
        console.log('Fixed-role group picker: actual multi-project grant; lists ignore GrantRole Deny but the write refuses it, and duplicate visibility requires role-subject read for both pickers.');
        console.log('Fixed-role user picker: intersects membership and excludes duplicates across both projects, independent of order; actual browser grant committed.');
      }

    }
    console.log('Role policy preview names exact policies by ARN/ID before one confirmed write.');
  }finally{
    if(browser)await browser.close();
    if(server)server.close();
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
