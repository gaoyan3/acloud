const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage({viewport:{width:1440,height:960}});
    page.setDefaultTimeout(15000);
    const origin=process.env.ACLOUD_SCOPE_UI,account='a/default',project=account+'/default';
    const post=(route,data)=>page.request.post(origin+'/api'+route,{data,headers:{Origin:origin}});
    assert.equal((await post('/login',{username:'admin',password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD})).status(),200);
    async function change(change){
      const session=await (await page.request.get(origin+'/api/session')).json();
      const res=await post('/scoped/changes',{change,expected_revision:session.revision});
      assert.equal(res.status(),201,await res.text());
      return res.json();
    }
    const name='Reusable group browser role',local='Local group browser role';
    const {id:role}=await change({kind:'role',scope:account,name,reusable:true,policies:[]});
    const localExtra='Second local role for batch';
    const accountExtra='Second account role for batch';
    const {id:localRole}=await change({kind:'role',scope:project,name:local,policies:[]});
    const {id:localExtraId}=await change({kind:'role',scope:project,name:localExtra,policies:[]});
    const {id:accountExtraId}=await change({kind:'role',scope:account,name:accountExtra,policies:[]});
    const {id:group}=await change({kind:'group',scope:account,name:'Wildcard drawer group',code:'wildcard-drawer-account'});
    const {id:projectGroup}=await change({kind:'group',scope:project,name:'Project drawer group',code:'wildcard-drawer-project'});
    const panel=page.getByRole('tabpanel',{name:'角色',exact:true});
    const drawer=page.getByRole('dialog',{name:'授予角色',exact:true});
    function expectResponse(matches){
      const response=page.waitForResponse(matches);
      response.catch(()=>{}); // Surface a failing click instead of masking it during browser cleanup.
      return response;
    }
    function awaitOptions(target){return expectResponse(r=>
      new URL(r.url()).pathname==='/api/scoped/grant-options-page'&&r.request().postDataJSON()?.target?.kind===target);}
    async function openGroup(code,projectSlug=''){
      await page.goto(origin+'/iam/groups?account=default&project='+projectSlug+'&role=');
      await page.getByRole('link',{name:code,exact:true}).click();
      await page.getByRole('tab',{name:'角色',exact:true}).click();
    }
    const rowBy=name=>drawer.getByRole('row').filter({hasText:name});
    const changeResponse=()=>expectResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
    const open=()=>panel.getByRole('button',{name:'添加权限',exact:true}).click();
    async function save(){
      const p=changeResponse();
      await drawer.getByRole('button',{name:'确认授权',exact:true}).click();
      const r=await p;assert.equal(r.status(),201,await r.text());
      const change=r.request().postDataJSON().change;
      if(change.roles)change.roles.sort();
      return change;
    }
    await page.goto(origin+'/iam/groups?account=default&project=&role=');
    const person=page.getByTestId('person-menu');
    await person.waitFor();
    const avatarBox=await person.boundingBox();
    assert.ok(avatarBox&&avatarBox.width>=40&&avatarBox.width<=148&&avatarBox.height<=40,JSON.stringify(avatarBox));
    assert.equal(await person.getByTestId('person-trigger-name').textContent(),'admin');
    assert.equal(await person.getByTestId('person-trigger-account').textContent(),'default');
    await person.focus();
    await page.keyboard.press('Enter');
    const personal=page.getByTestId('person-accounts');
    await personal.getByTestId('person-profile').getByText('admin',{exact:true}).waitFor();
    await personal.getByTestId('current-account').getByText('default',{exact:true}).waitFor();
    await personal.getByRole('button',{name:'退出登录',exact:true}).waitFor();
    await page.keyboard.press('Escape');
    await personal.waitFor({state:'hidden'});

    await page.getByLabel('添加权限 Wildcard drawer group',{exact:true}).click();
    await drawer.getByTestId('group-permission-scope').waitFor();
    await drawer.getByRole('button',{name:'取消',exact:true}).click();
    await drawer.waitFor({state:'hidden'});
    await page.getByLabel('更多操作 Wildcard drawer group',{exact:true}).click();
    await page.getByText('管理角色',{exact:true}).click();
    await page.waitForURL(u=>u.searchParams.get('action')==='members'&&u.searchParams.get('detail_tab')==='roles');
    await page.getByRole('tab',{name:'角色',selected:true}).waitFor();
    await open();
    await drawer.getByTestId('group-permission-scope').waitFor();
    await drawer.getByRole('button',{name:'取消',exact:true}).click();
    await drawer.waitFor({state:'hidden'});

    await change({kind:'grant_targets',account,target:{kind:'all_projects'},subject_kind:'group',subject:group,role});
    await openGroup('wildcard-drawer-account');
    const wildcard=panel.getByRole('row').filter({hasText:'全部项目（*）'});
    await wildcard.waitFor();
    let req=awaitOptions('account');
    await open();
    await drawer.getByTestId('group-permission-scope').waitFor();
    assert.equal(await drawer.getByRole('button',{name:'确认授权',exact:true}).isDisabled(),true);
    async function pickMode(name,accountLabel='账号：default'){
      await drawer.getByTestId('group-permission-scope').click();
      await page.getByRole('option',{name,exact:true}).waitFor();
      assert.deepEqual((await page.getByRole('option').allTextContents()).map(x=>x.trim()),[accountLabel,'指定项目（可多选）']);
      await page.getByRole('option',{name,exact:true}).click();
    }
    await pickMode('账号：default');
    const optionsForAccount=await req;
    assert.equal(optionsForAccount.status(),200,await optionsForAccount.text());
    assert.ok((await optionsForAccount.json()).items.some(x=>x.id===role));
    await rowBy(name).getByText('账号：default',{exact:true}).waitFor();
    const search=drawer.getByRole('textbox',{name:'搜索可授予角色'});
    await search.fill('no-such-group-wildcard-role');
    await drawer.getByText('没有匹配的可授予角色，请换个关键词。',{exact:true}).waitFor();
    await search.fill('');
    await rowBy(name).locator('label').click();
    await drawer.getByRole('button',{name:'取消',exact:true}).click();
    await drawer.waitFor({state:'hidden'});
    assert.equal(await panel.getByRole('row').filter({hasText:name}).count(),1);
    await open();
    await pickMode('账号：default');
    await rowBy(name).locator('label').click();
    await rowBy(accountExtra).locator('label').click();
    assert.deepEqual(await save(),{kind:'group_role_grants',account,target:{kind:'account'},group,roles:[role,accountExtraId].sort()});
    await wildcard.getByRole('button',{name:'撤销角色 '+name,exact:true}).click();
    const pending=changeResponse();
    await page.getByRole('button',{name:'确定',exact:true}).click();
    const removed=await pending;
    assert.equal(removed.status(),201,await removed.text());
    assert.equal(removed.request().postDataJSON().change.kind,'revoke_all_projects');
    const ordinary=panel.getByRole('row').filter({hasText:name});
    await wildcard.waitFor({state:'hidden'});
    await ordinary.getByRole('cell',{name:'账号：default',exact:true}).last().waitFor();

    await openGroup('wildcard-drawer-project','default');
    req=awaitOptions('projects');
    await open();
    assert.deepEqual((await req).request().postDataJSON().target,{kind:'projects',ids:[project]});
    assert.equal(await drawer.getByText('全部项目（*）',{exact:true}).count(),0);
    await rowBy(local).locator('label').click();
    await rowBy(localExtra).locator('label').click();
    assert.deepEqual(await save(),{kind:'group_role_grants',account,target:{kind:'projects',ids:[project]},group:projectGroup,roles:[localRole,localExtraId].sort()});
    await panel.getByText(local,{exact:true}).waitFor();
    // Test direct selection of one or multiple permitted projects from group detail.
    const peer='a/peer-owner-demo', peerProject=peer+'/scope-lab', peerRole='Peer project role';
    const {id:peerGroup}=await change({kind:'group',scope:peer,name:'Peer Drawer Group',code:'peer-drawer-group'});
    const {id:peerRoleId}=await change({kind:'role',scope:peerProject,name:peerRole,policies:[]});
    const {id:peerOther}=await change({kind:'project',account:peer,code:'group-other',name:'Another group project'});
    const {id:peerReusable}=await change({kind:'role',scope:peer,name:'Shared group project role',reusable:true,policies:[]});
    const secondName='Another reusable batch role';
    const {id:secondReusable}=await change({kind:'role',scope:peer,name:secondName,reusable:true,policies:[]});
    const roleCatalogue=await post('/scoped/catalog-page',{workspace:{scope:peer},kind:'role',limit:30,search:secondName});
    assert.equal(roleCatalogue.status(),200,await roleCatalogue.text());
    const blockedArn=(await roleCatalogue.json()).items.find(r=>r.id===secondReusable).arn;
    const projectCatalogue=await post('/scoped/project-directory-page',{account:peer,limit:30});
    assert.equal(projectCatalogue.status(),200,await projectCatalogue.text());
    const projectArn=(await projectCatalogue.json()).items.find(item=>item.id===peerProject).arn;
    const document_json=JSON.stringify({Version:'2012-10-17',Statement:[
      {Effect:'Allow',Action:'*',Resource:'*'},
      {Effect:'Deny',Action:'iam:GrantRole',Resource:blockedArn},
      {Effect:'Deny',Action:'iam:GetProject',Resource:projectArn},
    ]});
    const {id:narrowPolicy}=await change({kind:'policy',scope:peer,name:'Batch fixture restricted grant policy',reusable:true,document_json});
    const {id:narrow}=await change({kind:'role',scope:peer,name:'Batch fixture restricted grant role',policies:[narrowPolicy]});
    await change({kind:'grant',scope:peer,role:narrow,subject_kind:'user',subject:'admin'});
    const {id:unbound}=await change({kind:'role',scope:peer,name:'Still unbound after duplicate',reusable:true,policies:[]});
    const {id:controlGroup}=await change({kind:'group',scope:peer,name:'Batch control group',code:'batch-control-group'});
    const target={kind:'projects',ids:[peerProject,peerOther].sort()};
    const roleBatch={kind:'group_role_grants',account:peer,target,group:peerGroup,roles:[peerReusable,secondReusable].sort()};
    const active_role={account:peer,role:narrow};
    const optionsPath='/scoped/grant-project-options-page';
    const listRequest={account:peer,limit:30,active_role};
    const listed=await post(optionsPath,listRequest);
    assert.equal(listed.status(),200,await listed.text());
    const projectRows=(await listed.json()).items;
    assert.ok(projectRows.some(item=>item.id===peerProject),'GetProject deny must not remove a ListProjects row');
    assert.ok(projectRows.every(item=>item.id.startsWith(peer+'/')&&
      Object.keys(item).sort().join(',')==='id,name,slug'));
    const crossAccountOptions=await post(optionsPath,{...listRequest,account});
    assert.equal(crossAccountOptions.status(),403,await crossAccountOptions.text());
    const {id:projectDetailPolicy}=await change({kind:'policy',scope:peer,name:'Only project detail fixture',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Allow',Action:'iam:GetProject',Resource:projectArn},
      ]})});
    const {id:projectDetailRole}=await change({kind:'role',scope:peer,name:'Only project detail role',policies:[projectDetailPolicy]});
    await change({kind:'grant',scope:peer,role:projectDetailRole,subject_kind:'user',subject:'admin'});
    const listDenied=await post(optionsPath,{...listRequest,active_role:{account:peer,role:projectDetailRole}});
    assert.equal(listDenied.status(),403,'selected GetProject role cannot borrow ListProjects from admin');
    await change({kind:'revoke',scope:peer,role:projectDetailRole,subject_kind:'user',subject:'admin'});
    const revision=async()=>(await (await page.request.get(origin+'/api/session')).json()).revision;
    const narrowedGrant=await post('/scoped/changes',{expected_revision:await revision(),active_role,
      change:{kind:'grant_targets',account:peer,target,subject_kind:'group',subject:controlGroup,role:peerReusable}});
    assert.equal(narrowedGrant.status(),201,await narrowedGrant.text());
    const beforeDenied=await revision();
    const denied=await post('/scoped/changes',{expected_revision:beforeDenied,active_role,change:roleBatch});
    assert.equal(denied.status(),403,await denied.text());
    assert.equal(await revision(),beforeDenied,'one Policy deny rolls back the whole batch');
    const deniedList=await post('/scoped/grants-page',{scope:peer,all_projects:true,group:peerGroup,limit:30});
    assert.equal(deniedList.status(),200,await deniedList.text());
    assert.deepEqual((await deniedList.json()).items,[]);
    const malformed=await post('/scoped/changes',{expected_revision:beforeDenied,
      change:{...roleBatch,roles:[peerReusable,peerReusable]}});
    assert.equal(malformed.status(),400,await malformed.text());
    assert.equal(await revision(),beforeDenied);
    const crossAccount=await post('/scoped/changes',{expected_revision:beforeDenied,
      change:{...roleBatch,target:{kind:'projects',ids:[peerProject,project]}}});
    assert.equal(crossAccount.status(),403,await crossAccount.text());
    const stale=await post('/scoped/changes',{expected_revision:beforeDenied-1,change:roleBatch});
    assert.equal(stale.status(),409,await stale.text());
    assert.equal(await revision(),beforeDenied);
    // Exercise the same denial through the real drawer, not just the write API.
    // Candidate reads must not hide a role that this session cannot grant.
    await page.goto(origin+'/iam/groups?account=peer-owner-demo&project=&role='+encodeURIComponent(narrow));
    await page.getByRole('link',{name:'peer-drawer-group',exact:true}).click();
    await page.getByRole('tab',{name:'角色',exact:true}).click();
    await open();
    await pickMode('指定项目（可多选）','账号：Peer owner fixture');
    const deniedPicker=drawer.getByTestId('group-grant-projects');
    await deniedPicker.click();
    let narrowedOptions=awaitOptions('projects');
    await page.getByRole('option',{name:/Foreign owner project/}).click();
    assert.equal((await narrowedOptions).status(),200);
    await drawer.getByText('授权给用户组',{exact:true}).click();
    await deniedPicker.locator('input').press('Enter');
    narrowedOptions=expectResponse(r=>new URL(r.url()).pathname==='/api/scoped/grant-options-page'&&
      r.request().postDataJSON()?.target?.ids?.length===2);
    await page.getByRole('option',{name:/Another group project/}).click();
    const narrowedReply=await narrowedOptions;
    assert.equal(narrowedReply.status(),200);
    const narrowedQuery=narrowedReply.request().postDataJSON();
    assert.deepEqual(narrowedQuery.active_role,active_role);
    assert.equal((await narrowedReply.json()).items.some(item=>item.id===secondReusable),true,
      'a write denial must not hide a readable candidate');
    await drawer.getByText('授权给用户组',{exact:true}).click();
    await rowBy('Shared group project role').locator('label').click();
    await rowBy(secondName).locator('label').click();
    const deniedConfirmation=changeResponse();
    await drawer.getByRole('button',{name:'确认授权',exact:true}).click();
    const rejected=await deniedConfirmation;
    assert.equal(rejected.status(),403,await rejected.text());
    assert.deepEqual(rejected.request().postDataJSON().change,roleBatch);
    await drawer.getByRole('alert').waitFor();
    assert.equal(await revision(),beforeDenied,'a denied browser confirmation advances no revision');
    const unchangedAfterConfirmation=await post('/scoped/grants-page',{scope:peer,all_projects:true,group:peerGroup,limit:30});
    assert.equal(unchangedAfterConfirmation.status(),200,await unchangedAfterConfirmation.text());
    assert.deepEqual((await unchangedAfterConfirmation.json()).items,[]);
    await drawer.getByRole('button',{name:'取消',exact:true}).click();
    await drawer.waitFor({state:'hidden'});
    console.log('Selected-role denial remains visible as a candidate and rejects the confirmed group batch atomically.');

    await change({kind:'revoke',scope:peer,role:narrow,subject_kind:'user',subject:'admin'});
    await page.goto(origin+'/iam/groups?account=peer-owner-demo&project=&role=');
    await page.getByRole('link',{name:'peer-drawer-group',exact:true}).click();
    await page.getByRole('tab',{name:'角色',exact:true}).click();
    const location=page.url();
    const projectRequests=[];
    const observeProjects=r=>{
      if(new URL(r.url()).pathname==='/api'+optionsPath&&r.postDataJSON()?.account===peer)projectRequests.push(r);
    };
    page.on('request',observeProjects);
    await open();
    await pickMode('指定项目（可多选）','账号：Peer owner fixture');
    const picker=drawer.getByTestId('group-grant-projects');
    await picker.waitFor();
    await drawer.getByRole('button',{name:'取消',exact:true}).click();
    await drawer.waitFor({state:'hidden'});
    assert.equal(projectRequests.length,0,'choosing project mode and cancelling must not fetch unused options');
    await open();
    await pickMode('指定项目（可多选）','账号：Peer owner fixture');
    await drawer.getByText(/可选当前账号和系统级中允许在所选项目使用的角色/).waitFor();
    const pickerRequest=expectResponse(r=>new URL(r.url()).pathname==='/api'+optionsPath
      &&r.request().postDataJSON()?.account===peer);
    await picker.click();
    const pickerReply=await pickerRequest;
    assert.equal(pickerReply.status(),200,await pickerReply.text());
    assert.equal(projectRequests.length,1);
    page.off('request',observeProjects);
    let options=awaitOptions('projects');
    await page.getByRole('option',{name:/Foreign owner project/}).click();
    const projectOptions=await options;
    assert.equal(projectOptions.status(),200,await projectOptions.text());
    assert.ok((await projectOptions.json()).items.some(item=>item.id===peerRoleId));
    await drawer.getByText('授权给用户组',{exact:true}).click();
    await rowBy(peerRole).locator('label').click();
    assert.equal(await drawer.getByRole('button',{name:'确认授权',exact:true}).isEnabled(),true);

    const secondChoice=page.getByRole('option',{name:/Another group project/});
    await secondChoice.waitFor({state:'hidden'});
    // The control center can be the first selected chip's remove icon.
    // Reopen from the search input with Enter without changing the selection.
    await picker.locator('input').press('Enter');
    await secondChoice.waitFor();
    options=expectResponse(r=>new URL(r.url()).pathname==='/api/scoped/grant-options-page'&&r.request().postDataJSON()?.target?.ids?.length===2);
    await secondChoice.click();
    const multi=await options;
    assert.equal(multi.status(),200,await multi.text());
    const roleIds=(await multi.json()).items.map(r=>r.id);
    assert.ok(roleIds.includes(peerReusable)&&roleIds.includes('system/dns-reader')&&!roleIds.includes(peerRoleId));
    await drawer.getByText('授权给用户组',{exact:true}).click();
    assert.equal(await drawer.getByRole('button',{name:'确认授权',exact:true}).isDisabled(),true);
    const drawerRequests=[];
    const observeDrawer=r=>{
      const path=new URL(r.url()).pathname;
      if(path.startsWith('/api/'))drawerRequests.push(path);
    };
    page.on('request',observeDrawer);
    await rowBy('Shared group project role').locator('label').click();
    await drawer.getByRole('complementary',{name:'已选角色'}).getByText('已选 1 项',{exact:true}).waitFor();
    assert.deepEqual(drawerRequests,[],'checking a candidate must not run another read or a grant preflight');
    const roleSearch=drawer.getByRole('textbox',{name:'搜索可授予角色'});
    const searched=expectResponse(r=>new URL(r.url()).pathname==='/api/scoped/grant-options-page'
      &&r.request().postDataJSON()?.query===secondName);
    await roleSearch.fill(secondName);
    assert.equal((await searched).status(),200);
    await rowBy('Shared group project role').waitFor({state:'hidden'});
    assert.deepEqual(drawerRequests.splice(0),['/api/scoped/grant-options-page'],'search fetches only one candidate page');
    await rowBy(secondName).locator('label').click();
    await drawer.getByRole('complementary',{name:'已选角色'}).getByText('已选 2 项',{exact:true}).waitFor();
    assert.deepEqual(drawerRequests,[],'adding a second role must not precompute write permission');
    await drawer.getByRole('button',{name:'移除 '+secondName,exact:true}).click();
    await drawer.getByRole('complementary',{name:'已选角色'}).getByText('已选 1 项',{exact:true}).waitFor();
    await rowBy(secondName).locator('label').click();
    await drawer.getByRole('complementary',{name:'已选角色'}).getByText('已选 2 项',{exact:true}).waitFor();
    assert.deepEqual(drawerRequests,[],'removing and reselecting a role are local until confirmation');
    page.off('request',observeDrawer);
    if(process.env.GROUP_BATCH_SCREENSHOT_OUT)await page.screenshot({path:process.env.GROUP_BATCH_SCREENSHOT_OUT});
    // Drop the browser's response only after the real, atomic grant commits.
    const changeEndpoint='**/api/scoped/changes';
    let attempts=0, committedRevision;
    await page.route(changeEndpoint,async route=>{
      attempts++;
      assert.deepEqual(route.request().postDataJSON().change,
        roleBatch);
      const result=await route.fetch({maxRetries:0});
      assert.equal(result.status(),201,await result.text());
      committedRevision=(await result.json()).revision;
      await route.abort('connectionreset');
    });
    const confirm=drawer.getByRole('button',{name:'确认授权',exact:true});
    await confirm.click();
    await drawer.getByText(/提交结果未知/).waitFor();
    assert.equal(await confirm.isDisabled(),true,'a lost reply must not allow the batch to be resubmitted');
    await drawer.getByRole('button',{name:'关闭并核对授权',exact:true}).waitFor();
    const reloaded=expectResponse(r=>new URL(r.url()).pathname==='/api/scoped/grants-page'
      &&r.request().postDataJSON()?.group===peerGroup);
    await page.keyboard.press('Escape');
    await drawer.waitFor({state:'hidden'});
    const list=await reloaded;
    assert.equal(list.status(),200,await list.text());
    const bindings=(await list.json()).items.filter(item=>item.role===peerReusable&&item.subject===peerGroup);
    assert.deepEqual(bindings.map(item=>item.scope).sort(),target.ids);
    const otherBindings=(await post('/scoped/grants-page',{scope:peer,all_projects:true,group:peerGroup,limit:30}));
    assert.equal(otherBindings.status(),200,await otherBindings.text());
    assert.deepEqual((await otherBindings.json()).items.filter(item=>item.role===secondReusable).map(item=>item.scope).sort(),target.ids);
    assert.equal(attempts,1,'verification only reads');
    assert.ok(Number.isSafeInteger(committedRevision));
    await page.unroute(changeEndpoint);
    for(const scope of target.ids){
      const audit=await post('/scoped/grant-audit-page',{scope,limit:10,filter:{field:'role',value:peerReusable}});
      assert.equal(audit.status(),200,await audit.text());
      const rows=(await audit.json()).items;
      assert.deepEqual(rows.map(row=>[row.revision,row.operation,row.scope,row.subject]),
        [[committedRevision,'grant',scope,peerGroup],[beforeDenied,'grant',scope,controlGroup]]);
      const readPage=async(cursor)=>{
        const response=await post('/scoped/grant-audit-page',{scope,limit:1,...(cursor?{cursor}:{})});
        assert.equal(response.status(),200,await response.text());
        return response.json();
      };
      const first=await readPage();
      const second=await readPage(first.next_cursor);
      assert.deepEqual(new Set([first.items[0].role,second.items[0].role]),new Set([peerReusable,secondReusable]));
      assert.equal(first.items[0].revision,committedRevision);
      assert.equal(second.items[0].revision,committedRevision);
      const third=await readPage(second.next_cursor);
      assert.equal(third.items[0].revision,beforeDenied);
    }
    const beforeDuplicate=await revision();
    const duplicate=await post('/scoped/changes',{expected_revision:beforeDuplicate,
      change:{...roleBatch,roles:[unbound,peerReusable]}});
    assert.equal(duplicate.status(),409,await duplicate.text());
    assert.equal(await revision(),beforeDuplicate);
    const unchanged=await post('/scoped/grants-page',{scope:peer,all_projects:true,group:peerGroup,query:unbound,limit:30});
    assert.equal(unchanged.status(),200,await unchanged.text());
    assert.deepEqual((await unchanged.json()).items,[]);
    assert.equal(page.url(),location);
    console.log('Multi-project group picker: select/remove does not call the API, search reads one page, confirm writes once.');
    console.log('Lost multi-project grant reply: one commit, exact bindings and audit in both projects, Escape only refreshes.');

    const read=(target)=>post('/scoped/grant-options-page',{account:peer,target,group:peerGroup,kind:'role',for_group:true,limit:100});
    const duplicateMulti=await read(target);
    assert.equal(duplicateMulti.status(),200,await duplicateMulti.text());
    assert.equal((await duplicateMulti.json()).items.some(item=>item.id===peerReusable),false);
    const cross=await read({kind:'projects',ids:[peerProject,project]});
    assert.equal(cross.status(),403,await cross.text());
    const wrongGroup=await post('/scoped/grant-options-page',{account:peer,target,group:projectGroup,kind:'role',for_group:true,limit:30});
    assert.equal(wrongGroup.status(),403,await wrongGroup.text());
    const binds=panel.getByRole('row').filter({hasText:'Shared group project role'});
    await binds.filter({hasText:'Foreign owner project'}).waitFor();
    await binds.filter({hasText:'Another group project'}).waitFor();
    assert.equal(await binds.count(),2);
    const firstBinding=binds.filter({hasText:'Foreign owner project'});
    await firstBinding.getByRole('button',{name:'撤销角色 Shared group project role',exact:true}).click();
    const revoke=changeResponse();
    await page.getByRole('button',{name:'确定',exact:true}).click();
    const revoked=await revoke;
    assert.equal(revoked.status(),201,await revoked.text());
    assert.equal(revoked.request().postDataJSON().change.scope,peerProject);
    await firstBinding.waitFor({state:'hidden'});
    await binds.filter({hasText:'Another group project'}).waitFor();

    console.log('Group details: explicit scope, wildcard, account, fixed project, multi-project selection, role intersection, independent bindings, duplicate exclusion and account isolation verified.');
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
