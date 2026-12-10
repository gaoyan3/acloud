// Run with the disposable four-service console and its seeded admin.
const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=process.env.ACLOUD_SCOPE_UI, password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
const account='a/default', project=account+'/default', peer=account+'/grant-peer', role=account+'/account-admin';
const scopeRole={account,role};
const loginName='project-grant-member', displayName='Project Grant Member';

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const admin=await browser.newPage({viewport:{width:1440,height:960}});
    const member=await browser.newPage();
    function post(page,path,data,intent){
      return page.request.post(home+'/api'+path,{data,
        headers:{Origin:home,...(intent?{'X-ACloud-Intent':intent}:{})}});
    }
    async function login(page,username){
      const res=await post(page,'/login',{username,password});
      assert.equal(res.status(),200,await res.text());
    }
    await login(admin,'admin');
    const session=await admin.request.get(home+'/api/session');
    let revision=(await session.json()).revision;
    async function change(body,{identity=false,allRoles=false}={}){
      const res=await post(admin,identity?'/account/changes':'/scoped/changes',
        {expected_revision:revision,change:body,...(identity||allRoles?{}:{active_role:scopeRole})},
        identity?'account-admin':null);
      assert.equal(res.status(),201,await res.text());
      const value=await res.json();
      revision=value.revision;
      return value;
    }
    const subject=(await change({kind:'user',username:loginName,name:displayName,password},{identity:true})).id;
    await change({kind:'add_member',scope:account,username:loginName});
    await change({kind:'project',account,code:'grant-peer',name:'Grant Peer'});
    await login(member,loginName);
    const users=home+'/iam/users?'+new URLSearchParams({scope:account,role});
    const targetRow=admin.getByRole('row').filter({hasText:loginName});
    const dialog=admin.getByRole('dialog',{name:'授予角色',exact:true});
    async function choose(testId,text){
      await dialog.getByTestId(testId).click();
      await admin.getByRole('option',{name:text,exact:true}).click();
    }
    async function save(expectedTarget,expectedRole){
      const waiting=admin.waitForResponse(res=>new URL(res.url()).pathname==='/api/scoped/changes');
      await dialog.getByRole('button',{name:'确认授权',exact:true}).click();
      const res=await waiting;
      assert.equal(res.status(),201,await res.text());
      revision=(await res.json()).revision;
      assert.deepEqual(res.request().postDataJSON().active_role,scopeRole);
      assert.deepEqual(res.request().postDataJSON().change,
        {kind:'grant_targets',account,target:expectedTarget,subject_kind:'user',subject,role:expectedRole});
      await dialog.waitFor({state:'hidden'});
    }
    async function list(scope,status){
      const res=await post(member,'/scoped/workspace-members-page',{scope,limit:15});
      assert.equal(res.status(),status,await res.text());
    }
    await list(project,403);
    await admin.goto(users);
    await targetRow.getByRole('link',{name:displayName,exact:true}).click();
    await admin.getByTestId('permission-summary').getByRole('button',{name:'授予角色',exact:true}).click();
    await dialog.getByText(displayName,{exact:true}).waitFor();
    assert.equal(await dialog.locator('input[name="subject"]').count(),0);
    // Keep the grant dialog open while Escape dismisses a nested selector.
    await dialog.getByTestId('grant-target-mode').click();
    const mode=admin.getByRole('option',{name:'指定项目',exact:true});
    await mode.waitFor();
    await admin.keyboard.press('Escape');
    await mode.waitFor({state:'hidden'});
    await dialog.waitFor();
    await admin.keyboard.press('Escape');
    await dialog.waitFor({state:'hidden'});
    await admin.getByTestId('permission-summary').getByRole('button',{name:'授予角色',exact:true}).click();
    await dialog.getByText(displayName,{exact:true}).waitFor();
    await choose('grant-target-mode','指定项目');
    await choose('grant-target-projects','默认项目 · default');
    if(await admin.getByRole('option',{name:/ · /}).first().isVisible())await admin.keyboard.press('Escape');
    await choose('grant-subject-role','项目只读');
    await save({kind:'projects',ids:[project]},'system/builtin-project-reader');
    await list(project,200);
    await list(peer,403);
    await list(account,403);

    await admin.goto(users);
    await targetRow.getByRole('button',{name:'管理角色 '+loginName,exact:true}).click();
    const manager=admin.getByTestId('manage-relation-user');
    await manager.getByRole('button',{name:'授予角色',exact:true}).click();
    await dialog.getByText(displayName,{exact:true}).waitFor();
    await choose('grant-target-mode','指定项目');
    await choose('grant-target-projects','Grant Peer · grant-peer');
    if(await admin.getByRole('option',{name:/ · /}).first().isVisible())await admin.keyboard.press('Escape');
    await choose('grant-subject-role','项目只读');
    await save({kind:'projects',ids:[peer]},'system/builtin-project-reader');
    await list(peer,200);
    await list(account,403);

    await manager.getByRole('button',{name:'授予角色',exact:true}).click();
    await choose('grant-target-mode','账号：default');
    await choose('grant-subject-role','账号只读');
    await save({kind:'account'},'system/builtin-account-reader');
    await list(account,200);
    const group=(await change({kind:'group',scope:peer,code:'grant-fixture',name:'Peer Group'})).id;
    await change({kind:'group_member',group,user:subject});
    await change({kind:'grant',scope:peer,subject_kind:'group',subject:group,role:'system/builtin-project-reader'});
    async function read(path,data,status=200){
      const res=await post(admin,path,{user:subject,scope:account,all_projects:true,limit:1,active_role:scopeRole,...data});
      assert.equal(res.status(),status,await res.text());
      return res.json();
    }
    const permissions='/scoped/user-permissions-page',direct='/scoped/grants-page';
    async function across(path,data){
      let cursor=null;
      const rows=[];
      do{
        const result=await read(path,{...data,cursor});
        assert.ok(result.items.length<=1);
        rows.push(...result.items);
        cursor=result.next_cursor;
        assert.ok(rows.length<10,'pagination must terminate without duplicate rows');
      }while(cursor);
      return rows;
    }
    const roleRows=await across(permissions,{collection:'roles'});
    assert.deepEqual(roleRows.map(r=>[r.scope,r.source,r.scope_kind]).sort(),[
      [account,'user','account'],[project,'user','project'],[peer,'group','project'],[peer,'user','project']
    ].sort());
    assert.deepEqual((await read(permissions,{collection:'roles',grant_scope:peer,limit:30})).items.map(r=>r.scope),[peer,peer]);
    assert.deepEqual((await read(permissions,{collection:'roles',scope:project,all_projects:false,limit:30})).items.map(r=>r.scope).sort(),[account,project].sort());
    assert.deepEqual((await read(permissions,{collection:'roles',query:'Peer Group'})).items.map(r=>r.source),['group']);
    assert.deepEqual((await across(direct,{})).map(r=>r.scope).sort(),[account,project,peer].sort());
    const first=await read(direct,{});
    await read(direct,{cursor:first.next_cursor,all_projects:false},400);
    const roleFirst=await read(permissions,{collection:'roles'});
    await read(permissions,{collection:'roles',cursor:roleFirst.next_cursor,all_projects:false},400);
    await admin.reload(); // Other mutations advanced the revision; reopen the current list before revoking.
    await manager.getByRole('cell',{name:'账号：default',exact:true}).waitFor();
    assert.equal(await manager.getByText('整个账号',{exact:true}).count(),0);
    await manager.getByRole('row').filter({hasText:'项目：Grant Peer'}).getByRole('button',{name:'撤销角色 项目只读',exact:true}).waitFor();
    if(process.env.ACLOUD_GRANT_ALL_SCREEN_DIR)
      await admin.screenshot({path:process.env.ACLOUD_GRANT_ALL_SCREEN_DIR+'/管理角色-全部项目.png',animations:'disabled'});
    await manager.getByRole('row').filter({hasText:'项目：Grant Peer'}).getByRole('button',{name:'撤销角色 项目只读',exact:true}).click();
    const revoked=admin.waitForResponse(res=>new URL(res.url()).pathname==='/api/scoped/changes');
    await admin.getByRole('button',{name:'确定',exact:true}).click();
    const revRes=await revoked;
    assert.equal(revRes.status(),201,await revRes.text());
    assert.equal(revRes.request().postDataJSON().change.scope,peer);
    revision=(await revRes.json()).revision;
    assert.deepEqual((await across(direct,{})).map(r=>r.scope).sort(),[account,project].sort());
    await list(peer,200); // The group grant is independent and was not revoked.
    await admin.goto(users);
    await targetRow.getByRole('link',{name:displayName,exact:true}).click();
    const summary=admin.getByTestId('permission-summary');
    await summary.getByText('账号：default',{exact:true}).last().waitFor();
    await summary.getByRole('row').filter({hasText:'项目：Grant Peer'}).getByText('Peer Group',{exact:true}).waitFor();
    if(process.env.ACLOUD_GRANT_ALL_SCREEN_DIR)
      await admin.screenshot({path:process.env.ACLOUD_GRANT_ALL_SCREEN_DIR+'/用户角色-全部项目.png',animations:'disabled'});
    await summary.getByRole('row').filter({hasText:'项目：Grant Peer'}).getByRole('link',{name:'项目只读',exact:true}).click();
    await admin.waitForURL(u=>u.searchParams.get('resource_view')===peer);
    await admin.getByTestId('role-policy-details').waitFor();
    await admin.getByRole('link',{name:/返回用户权限/}).click();
    await summary.getByRole('row').filter({hasText:'项目：Grant Peer'}).waitFor();
    // Use the same user detail entry with the operator's selected role.
    await change({kind:'set_account_access',account,user:subject,disabled:true});
    await list(account,403);
    await list(peer,403);
    await admin.goto(users);
    await targetRow.getByRole('link',{name:displayName,exact:true}).click();
    await summary.getByText('此用户在该账号的访问已禁用。', {exact:false}).waitFor();
    await summary.getByRole('row').filter({hasText:'项目：Grant Peer'}).getByText('Peer Group',{exact:true}).waitFor();
    await summary.getByRole('link',{name:'账号只读',exact:true}).waitFor();
    if(process.env.ACLOUD_SUSPENSION_SCREEN_DIR)
      await admin.screenshot({path:process.env.ACLOUD_SUSPENSION_SCREEN_DIR+'/suspended-user-role-detail.png',animations:'disabled'});
    await change({kind:'set_account_access',account,user:subject,disabled:false});
    await list(account,200);
    const foreign='a/grant-foreign';
    await change({kind:'account',code:'grant-foreign',name:'Foreign Account',owner_user:subject},{allRoles:true});
    const notForeign=await read(permissions,{collection:'roles',limit:30});
    assert.ok(notForeign.items.every(r=>r.scope===account||r.scope.startsWith(account+'/')));
    assert.deepEqual((await read(permissions,{collection:'roles',grant_scope:foreign})).items,[]);
    await read(direct,{scope:foreign},403);
    // Header selectors change only workspace context; the selected tab and
    // target user/resource stay in the URL and the document does not reload.
    const userPath='/iam/users/permissions';
    await admin.goto(home+userPath+'?'+new URLSearchParams({scope:account,role,user:subject,view:'groups',q:'keep-this'}));
    await summary.getByRole('tab',{name:'用户组',exact:true}).waitFor();
    await admin.evaluate(()=>{window.__acloudSwitchProbe='same-document';});
    async function switchHeader(testId,label,path,params){
      await admin.getByTestId(testId).click();
      await admin.getByRole('option',{name:label,exact:true}).click();
      await admin.waitForURL(url=>url.pathname===path&&
        Object.entries(params).every(([key,value])=>url.searchParams.get(key)===value));
      await admin.getByTestId('workspace-switch-state').waitFor({state:'hidden'});
    }
    await switchHeader('project-switch','Grant Peer',userPath,{project:'grant-peer',role,user:subject,view:'groups',q:'keep-this'});
    await summary.getByRole('link',{name:'Peer Group',exact:true}).waitFor();
    await switchHeader('role-choice','全部角色（默认）',userPath,{project:'grant-peer',role:'',user:subject,view:'groups',q:'keep-this'});
    await summary.getByRole('link',{name:'Peer Group',exact:true}).waitFor();
    assert.equal(await admin.evaluate(()=>window.__acloudSwitchProbe),'same-document');
    await admin.goBack();
    await admin.waitForURL(url=>url.pathname===userPath&&url.searchParams.get('role')===role);
    await summary.getByRole('link',{name:'Peer Group',exact:true}).waitFor();
    const projectPath='/iam/projects/detail/roles';
    await admin.goto(home+projectPath+'?'+new URLSearchParams({scope:peer,role}));
    await admin.getByRole('heading',{name:'Grant Peer',exact:true}).waitFor();
    await switchHeader('role-choice','全部角色（默认）',projectPath,{project:'grant-peer',role:''});
    await admin.getByRole('heading',{name:'Grant Peer',exact:true}).waitFor();
    await switchHeader('project-switch','全部项目',projectPath,{project:'',role:''});
    await admin.getByText('请从项目列表选择一个项目。',{exact:true}).waitFor();

    const denyPolicy=(await change({kind:'policy',scope:account,name:'Hide peer project grants',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'*',Resource:'*'},{Effect:'Deny',Action:'iam:GetProject',Resource:'*'}]
    })})).id;
    const narrowRole=(await change({kind:'role',scope:account,name:'No project metadata',policies:[denyPolicy]})).id;
    await change({kind:'grant',scope:account,subject_kind:'user',subject:'admin',role:narrowRole});
    const narrow={account,role:narrowRole};
    const hidden=await read(permissions,{collection:'roles',limit:30,active_role:narrow});
    assert.deepEqual(hidden.items.map(r=>r.scope),[account]);
    assert.deepEqual((await read(direct,{limit:30,active_role:narrow})).items.map(r=>r.scope),[account]);
    const denied=await post(member,permissions,{user:'admin',scope:account,all_projects:true,collection:'roles',limit:30});
    assert.equal(denied.status(),403,await denied.text());
    await member.goto(home+'/iam/users?'+new URLSearchParams({scope:foreign}));
    const foreignManager=member.getByTestId('manage-relation-user');
    await member.getByRole('button',{name:'管理角色 '+loginName,exact:true}).click();
    await foreignManager.getByRole('cell',{name:'账号：Foreign Account',exact:true}).waitFor();
    await foreignManager.getByRole('button',{name:'授予角色',exact:true}).click();
    await member.getByRole('dialog',{name:'授予角色',exact:true}).getByTestId('grant-target-mode').click();
    await member.getByRole('option',{name:'账号：Foreign Account',exact:true}).waitFor();
    console.log('User roles across projects: direct and group scopes, cursor isolation, scoped revoke, selected-role project Deny, and unprivileged viewer rejection verified.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
