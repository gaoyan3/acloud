const {urlScope}=require('./workspace-url-fixture.cjs');
const {accountPerson}=require('./account-person-fixture.cjs');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const path=require('node:path');
const fs=require('node:fs');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=process.env.ACLOUD_IAM_TEST;
const host=key=>{const url=new URL(home);url.hostname=key+'.acloud.example.test';return url.origin;};
const out=process.env.ACLOUD_CONSOLE_OUT;
const one='a/engineering',two='a/delivery';
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+new URL(home).port,bypass:'localhost,127.0.0.1'}});
  try{
    const [admin,member,owner,projectAdmin]=await Promise.all(Array.from({length:4},()=>browser.newPage({viewport:{width:1350,height:850}})));
    const pw=crypto.randomBytes(24).toString('base64url');
    const errors=[];
    for(const p of [admin,member,owner,projectAdmin]){
      p.setDefaultTimeout(12000);p.on('pageerror',e=>errors.push(e.message));
    }
    async function login(page,user,password){
      await page.goto(home);
      await page.getByTestId('login-username').fill(user);
      await page.getByLabel('密码',{exact:true}).fill(password);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
    }
    async function api(page,url,data,withIntent=true){
      return page.evaluate(async({url,data,withIntent})=>{
        const r=await fetch('/api'+url,data===undefined?{}:{method:'POST',headers:{
          'Content-Type':'application/json',...(withIntent?{'X-ACloud-Intent':'account-admin'}:{})
        },body:JSON.stringify(data)});
        return {status:r.status,data:await r.json().catch(()=>null)};
      },{url,data,withIntent});
    }
    async function workspace(page,scope,role=null){
      const r=await api(page,'/scoped/workspace-context',{product:'iam',scope,role});
      assert.equal(r.status,200,JSON.stringify(r.data));
      return r.data;
    }
    async function requireWorkspace(page,scope,available,role=null){
      const result=await workspace(page,scope,role);
      if(available){
        assert.equal(result.selected?.id,scope);
        assert.equal(Boolean(result.role_unavailable),false);
        if(role)assert.equal(result.selected_role?.id,role);
      }else{
        assert.equal(result.scope_unavailable,true);
        assert.equal(result.selected,null);
      }
      return result;
    }
    const memberPage=(page,scope,active_role=null)=>api(page,'/scoped/workspace-members-page',{scope,limit:30,active_role});
    async function membersOf(page,scope){
      const result=await memberPage(page,scope);
      assert.equal(result.status,200,JSON.stringify(result.data));
      assert.equal(result.data.next_cursor,null);
      return result.data;
    }
    await login(admin,'gaoyan',process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    const adminSession=await api(admin,'/session');
    let rev=adminSession.data.revision;
    async function writeAs(page,change,status=201){
      const result=await (change.kind==='user'?accountPerson(page,{expected_revision:rev,change}):api(page,'/scoped/changes',{expected_revision:rev,change}));
      assert.equal(result.status,status,JSON.stringify({kind:change.kind,...result}));
      if(status===201)rev=result.data.revision;
      return result.data;
    }
    const write=change=>writeAs(admin,change);
    for(const name of ['portal-member','portal-owner','portal-project-admin']){
      const person=await write({kind:'user',username:name,password:pw});
      await write({kind:'grant',scope:'system',subject_kind:'user',subject:person.id,role:'system/personal-self-service'});
    }
    await login(member,'portal-member',pw);
    await admin.getByTestId('home-account').click();
    await admin.waitForURL(host('account')+'/');
    await admin.getByRole('heading',{name:'账号管理',exact:true}).waitFor();
    await admin.goto(host('account')+'/users');
    await admin.getByRole('link',{name:'新建用户',exact:true}).click();
    await admin.getByRole('heading',{name:'新建个人用户',exact:true}).waitFor();
    assert.equal(await admin.getByRole('region',{name:'用户列表'}).count(),0);
    const newPerson=admin.getByTestId('form-person');
    await newPerson.locator('[name=username]').fill('profile-create-fixture');
    await newPerson.locator('[name=name]').fill('个人用户创建测试');
    await newPerson.locator('input[type=password]').fill(pw);
    await newPerson.getByRole('button',{name:'保存',exact:true}).click();
    await admin.getByText(/已创建个人用户/).waitFor();
    await admin.getByRole('link',{name:'编辑资料 portal-member',exact:true}).click();
    const editUrl=admin.url();
    assert.equal(new URL(editUrl).pathname,'/users');
    await admin.reload();
    const form=admin.getByTestId('form-person');
    await form.waitFor();
    assert.equal(await admin.getByRole('region',{name:'用户列表'}).count(),0);
    assert.equal(await form.locator('[name=username]').inputValue(),'portal-member');
    assert.equal(await form.locator('[name=username]').isDisabled(),true);
    const exact=await api(admin,'/account/users-page',{limit:15,user:new URL(editUrl).searchParams.get('edit')});
    assert.equal(exact.status,200);
    assert.equal(exact.data.users.length,1);
    assert.equal((await api(admin,'/account/users-page',{limit:15,user:'missing-record'})).status,403);
    await member.goto(host('account')+'/users');
    assert.equal((await api(member,'/account/users-page',{limit:15,user:exact.data.users[0].id})).status,403);
    const update={kind:'edit_person',user:exact.data.users[0].id,name:'不应保存',details:{}};
    const denied=await accountPerson(member,{expected_revision:exact.data.revision,change:update});
    assert.equal(denied.status,403);
    await form.locator('[name=name]').fill('控制台测试用户');
    await form.locator('[name=description]').fill('用于验证独立资料编辑');
    await form.locator('[name=email]').fill('member@example.test');
    await form.locator('[name=phone]').fill('1234567890');
    await admin.screenshot({path:path.join(out,'acloud-account-edit-person.png'),animations:'disabled'});
    await form.getByRole('button',{name:'保存',exact:true}).click();
    await admin.getByText('已保存个人资料',{exact:true}).waitFor();
    await admin.getByRole('row').filter({hasText:'控制台测试用户'}).getByText('member@example.test',{exact:true}).waitFor();
    assert.equal((await api(admin,'/account/changes',{expected_revision:exact.data.revision,change:update})).status,409);
    const reLogin=await browser.newPage();
    await login(reLogin,'portal-member',pw);
    await reLogin.close();
    rev=(await api(admin,'/account/users-page',{user:exact.data.users[0].id,limit:15})).data.revision;
    await admin.goto(host('account')+'/');
    assert.equal(await admin.getByText(/数据版本/).count(),0);
    assert.equal(await admin.getByLabel('密码',{exact:true}).count(),0);
    const ownerReads=[];
    const observeOwners=request=>{
      if(new URL(request.url()).pathname==='/api/account/owner-options-page')ownerReads.push(request);
    };
    admin.on('request',observeOwners);
    const createAccount=admin.getByRole('button',{name:'新建账号',exact:true});
    const ownerPicker=admin.getByRole('combobox',{name:'账号负责人',exact:true});
    await createAccount.click();
    await ownerPicker.waitFor();
    await admin.getByRole('button',{name:'取消',exact:true}).click();
    await ownerPicker.waitFor({state:'hidden'});
    assert.equal(ownerReads.length,0,'unused account-owner selector must not request choices');
    await createAccount.click();
    const blankOwners=admin.waitForResponse(r=>new URL(r.url()).pathname==='/api/account/owner-options-page'
      &&r.request().postDataJSON()?.query==='');
    await ownerPicker.click();
    assert.equal((await blankOwners).status(),200);
    assert.equal(ownerReads.length,1,'opening account-owner selector loads its first page once');
    await admin.keyboard.press('Escape');
    await admin.getByRole('button',{name:'取消',exact:true}).click();
    await ownerPicker.waitFor({state:'hidden'});
    admin.off('request',observeOwners);
    const create=async(page,type,code,name,accountOwner)=>{
      await page.getByRole('button',{name:'新建'+type,exact:true}).click();
      await page.locator('form [name=id]').fill(code);
      await page.locator('form [name=name]').fill(name);
      if(accountOwner){
        const chosen=await api(page,'/account/owner-options-page',{query:accountOwner,limit:15});
        assert.equal(chosen.status,200);
        const [person]=chosen.data.users.filter(row=>row.username===accountOwner);
        assert.ok(person,accountOwner);
        await page.getByRole('combobox',{name:'账号负责人'}).click();
        await page.getByRole('combobox',{name:'账号负责人'}).locator('input').fill(accountOwner);
        await page.getByRole('option',{name:person.name+' · '+person.username,exact:true}).click();
      }
      if(code==='engineering')await page.screenshot({path:path.join(out,'03-新建账号指定负责人.png'),animations:'disabled'});
      await page.locator('form').getByRole('button',{name:'保存',exact:true}).click();
      await page.getByRole('row').filter({hasText:name}).waitFor();
    };
    const before=(await api(admin,'/account/summary')).data;
    assert.equal((await api(admin,'/account/profile')).status,404);
    for(const change of [{kind:'account',code:'missing-owner'},{kind:'account',code:'unknown-owner',owner_user:'unknown-person'}]){
      assert.equal((await api(admin,'/account/changes',{expected_revision:before.revision,change})).status,400);
    }
    await create(admin,'账号','engineering','研发平台','portal-owner');
    await create(admin,'账号','delivery','交付平台','gaoyan');
    await admin.screenshot({path:path.join(out,'01-独立账号管理.png'),animations:'disabled'});
    assert.equal(await admin.getByRole('navigation').getByRole('link',{name:'项目管理',exact:true}).count(),0);
    const info=await api(admin,'/account/accounts-page',{limit:15});
    assert.equal(info.status,200);
    assert.match(info.data.accounts.find(s=>s.id===one).public_id,/^[1-9][0-9]{11}$/);
    assert.equal(info.data.accounts.some(s=>s.kind==='project'),false);
    const exactOwner=await api(admin,'/account/account-identity',{account:one});
    assert.equal(exactOwner.status,200);
    assert.equal(exactOwner.data.account.owner.username,'portal-owner');
    await member.goto(host('iam')+'/?'+new URLSearchParams({scope:one}));
    await requireWorkspace(member,one,false);
    assert.equal((await memberPage(member,one)).status,403);
    assert.equal((await api(admin,'/account/changes',{expected_revision:info.data.revision,
      change:{kind:'account',code:'cross-site'}},false)).status,403);
    assert.equal((await api(admin,'/account/changes',{expected_revision:info.data.revision,
      change:{kind:'project',account:one,code:'project-does-not-belong-here'}})).status,400);

    await admin.goto(host('iam')+'/?'+new URLSearchParams({scope:one}));
    await admin.getByRole('heading',{name:'用户',exact:true}).waitFor();
    const iamNav=admin.getByRole('navigation',{name:'管理工作区'});
    assert.equal(await iamNav.getByRole('link',{name:'账号管理',exact:true}).count(),0);
    assert.equal(await iamNav.getByRole('link',{name:'资源',exact:true}).count(),0);
    await iamNav.getByRole('link',{name:'项目管理',exact:true}).click();
    await admin.waitForURL(url=>url.pathname==='/projects'&&urlScope(url)===one);
    await create(admin,'项目','observability','观测项目');
    await admin.reload();
    await admin.getByRole('row').filter({hasText:'观测项目'}).waitFor();
    assert.equal((await api(admin,'/account/summary')).status,404);
    assert.equal((await api(admin,'/scoped/account-admin/summary')).status,404);
    const project=one+'/observability';
    assert.match((await requireWorkspace(admin,project,true)).selected.public_id,/^[1-9][0-9]{15}$/);

    rev=(await api(admin,'/session')).data.revision;
    await writeAs(admin,{kind:'remove_member',user:'portal-owner',scope:one},409);
    await writeAs(admin,{kind:'member',user:'portal-owner',scope:one},400);
    await login(owner,'portal-owner',pw);
    assert.equal((await memberPage(owner,one)).status,403);
    await writeAs(admin,{kind:'grant',scope:one,role:'system/builtin-account-admin',subject_kind:'user',subject:'portal-owner'});
    await owner.goto(host('iam')+'/?'+new URLSearchParams({scope:one}));
    const ownerAccount=await membersOf(owner,one);
    assert.equal(ownerAccount.items.find(u=>u.username==='portal-owner').is_account_owner,true);
    const ownerProject=await membersOf(owner,project);
    const inherited=ownerProject.items.find(u=>u.username==='portal-owner');
    assert.ok(inherited, 'account owner must be visible in an empty child project');
    assert.equal(inherited.is_account_owner,true);
    assert.equal(inherited.inherited_from_account,true);
    assert.equal(inherited.direct_membership,false);
    await writeAs(owner,{kind:'remove_member',scope:project,user:inherited.id},404);
    assert.deepEqual(ownerProject.items.map(row=>row.id),[inherited.id]);
    assert.equal((await api(owner,'/scoped/identity/read',{scope:project,arn:inherited.arn})).status,200);
    assert.equal((await memberPage(owner,two+'/default')).status,403);
    const duplicate=await api(owner,'/scoped/changes',{expected_revision:ownerProject.revision,
      change:{kind:'add_member',username:'portal-owner',scope:project}});
    assert.equal(duplicate.status,409);
    assert.match(JSON.stringify(duplicate.data),/该用户已是此范围的成员/);
    await owner.goto(host('iam')+'/users?'+new URLSearchParams({scope:project}));
    const inheritedRow=owner.getByRole('row').filter({hasText:'portal-owner'});
    await inheritedRow.getByRole('link',{name:'管理角色 portal-owner',exact:true}).waitFor();
    assert.equal(await owner.getByRole('columnheader',{name:'成员资格',exact:true}).count(),0);
    assert.equal(await inheritedRow.getByRole('button',{name:'更多操作 portal-owner',exact:true}).count(),0);

    // Establish the direct project membership before adding its ancestor.
    await write({kind:'add_member',scope:project,username:'portal-member'});
    await writeAs(owner,{kind:'add_member',username:'portal-member',scope:one});
    const reader=await writeAs(owner,{kind:'policy',scope:one,name:'账号查看',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Allow',Action:['iam:GetAccount','iam:GetProject','iam:GetRole','iam:ListWorkspace'],Resource:'*'}]
    })});
    const role=await writeAs(owner,{kind:'role',scope:one,name:'账号只读',policies:[reader.id]});
    await writeAs(owner,{kind:'grant',scope:one,subject_kind:'user',subject:'portal-member',role:role.id});
    await requireWorkspace(member,one,true);
    await requireWorkspace(member,two,false);
    await requireWorkspace(member,project,true,role.id);
    const selected={account:one,role:role.id};
    assert.equal((await memberPage(member,project,selected)).status,403,'a selected role without ListUsers cannot enumerate members');
    assert.equal((await api(member,'/scoped/identity/read',{scope:project,arn:inherited.arn,active_role:selected})).status,403);

    await member.goto(host('iam')+'/');
    await member.getByTestId('person-menu').click();
    await member.getByTestId('open-account-picker').click();
    const picker=member.getByTestId('account-picker');
    assert.equal(await picker.getByTestId('account-choice-'+two).count(),0);
    await picker.getByTestId('account-choice-'+one).click();
    await member.getByTestId('person-menu').click();
    await member.getByTestId('current-account').getByText('研发平台',{exact:true}).waitFor();
    await write({kind:'add_member',username:'portal-project-admin',scope:one+'/observability'});
    await write({kind:'grant',subject_kind:'user',subject:'portal-project-admin',scope:one+'/observability',role:'system/builtin-project-admin'});

    for(const [page,user] of [[member,'portal-member'],[projectAdmin,'portal-project-admin']]){
      if(page===projectAdmin)await login(page,user,pw);
      await page.goto(home);
      await page.getByTestId('home-account').waitFor();
      await page.goto(host('account')+'/');
      await page.getByRole('heading',{name:'没有账号管理权限'}).waitFor();
      assert.equal((await api(page,'/account/summary')).status,403);
      assert.equal((await api(page,'/account/changes',{expected_revision:rev,
        change:{kind:'edit_workspace',id:one+'/observability',name:'不允许的修改'}})).status,403);
    }

    await owner.goto(home);
    await owner.getByTestId('home-account').click();
    await owner.getByRole('heading',{name:'账号管理',exact:true}).waitFor();
    const visible=(await api(owner,'/account/accounts-page',{limit:15})).data;
    assert.deepEqual(visible.accounts.map(s=>s.id),[one]);
    assert.equal(visible.owner_candidates,undefined);
    assert.equal((await api(owner,'/account/users-page',{limit:15})).status,403);
    assert.equal((await api(owner,'/account/user-accounts-page',{user:'portal-member',page:{limit:15}})).status,403);

    await owner.getByRole('button',{name:'新建账号',exact:true}).waitFor();
    assert.equal((await api(owner,'/account/changes',{expected_revision:visible.revision,
      change:{kind:'edit_workspace',id:one+'/observability',name:'不可从账号服务改项目'}})).status,400);
    await owner.goto(host('iam')+'/projects?'+new URLSearchParams({scope:one}));
    await owner.getByRole('heading',{name:'项目管理',exact:true}).waitFor();
    assert.equal((await api(owner,'/scoped/changes',{expected_revision:visible.revision,
      change:{kind:'project',account:two,code:'forged'}})).status,403);
    await create(owner,'项目','runtime','运行项目');
    await owner.getByRole('button',{name:'编辑 运行项目'}).click();
    await owner.locator('form [name=name]').fill('运行平台项目');
    await owner.locator('form').getByRole('button',{name:'保存',exact:true}).click();
    await owner.getByRole('row').filter({hasText:'运行平台项目'}).waitFor();
    await owner.screenshot({path:path.join(out,'02-IAM账号负责人管理项目.png'),animations:'disabled'});

    await projectAdmin.goto(host('iam')+'/projects?'+new URLSearchParams({scope:one}));
    await projectAdmin.getByRole('heading',{name:'项目管理',exact:true}).waitFor();
    await projectAdmin.getByRole('button',{name:'新建项目',exact:true}).waitFor();
    assert.equal((await api(projectAdmin,'/scoped/project-directory-page',{account:one,limit:15})).status,403,
      'a project role does not grant the account-wide ListProjects permission');
    await projectAdmin.goto(host('iam')+'/projects/edit?'+new URLSearchParams({scope:project,edit_target:project}));
    await projectAdmin.locator('form [name=name]').waitFor();
    const projectView=await requireWorkspace(projectAdmin,project,true);
    rev=projectView.revision;
    await writeAs(projectAdmin,{kind:'edit_workspace',id:project,name:'观测项目',description:'项目角色经 Policy 更新'});
    const denyUpdate=await write({kind:'policy',scope:project,name:'禁止更新此项目',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:{Effect:'Deny',Action:'iam:UpdateProject',Resource:projectView.selected.arn},
    })});
    const denyUpdateRole=await write({kind:'role',scope:project,name:'冻结项目元数据',policies:[denyUpdate.id]});
    const updateBlock={scope:project,role:denyUpdateRole.id,subject_kind:'user',subject:'portal-project-admin'};
    await write({kind:'grant',...updateBlock});
    await writeAs(projectAdmin,{kind:'edit_workspace',id:project,name:'不应修改'},403);
    const unchanged=await requireWorkspace(projectAdmin,project,true);
    assert.equal(unchanged.revision,rev);
    assert.equal(unchanged.selected.name,'观测项目');
    assert.equal(unchanged.selected.description,'项目角色经 Policy 更新');
    await write({kind:'revoke',...updateBlock});
    await write({kind:'add_member',scope:two,username:'portal-member'});
    await write({kind:'grant',scope:two,subject_kind:'user',subject:'portal-member',role:'system/builtin-account-reader'});
    await admin.goto(host('account')+'/users');
    await admin.getByRole('heading',{name:'个人用户',exact:true}).waitFor();
    const requested=async user=>{
      const r=await api(admin,'/account/user-accounts-page',{user,page:{limit:15}});
      assert.equal(r.status,200,JSON.stringify(r));
      return r.data.accounts.map(a=>[a.id,a.status]);
    };
    const policyLog=process.env.ACLOUD_CONSOLE_POLICY_LOG;
    const offset=policyLog&&fs.statSync(policyLog).size;
    assert.deepEqual(await requested('portal-member'),[[two,'account'],[one,'account']]);
    if(policyLog){
      const rows=() => fs.readFileSync(policyLog).subarray(offset).toString().split('\n')
        .slice(0,-1).filter(line=>line.startsWith('{')).map(JSON.parse)
        .filter(row=>row.username==='gaoyan');
      let projected=[];
      for(let i=0;i<100;i++){
        projected=rows().filter(row=>row.event==='account_collection_projection'&&row.evaluation_programs===3&&row.status===200);
        if(projected.length)break;
        await new Promise(resolve=>setTimeout(resolve,20));
      }
      // The account/user/relation programs now cover the scope collection
      // instead of producing one GetAccount/GetUser/ViewMemberPermissions row per account.
      const ids=new Set(projected.map(row=>row.policy_request_id));
      assert.ok(ids.size>=1&&ids.size<=2,JSON.stringify(projected));
      assert.equal(rows().filter(row=>row.action==='iam:ViewMemberPermissions').length,0);
      console.log('Personal account relationships: collection projection, no per-account relation decisions.');
    }
    assert.deepEqual(await requested('portal-project-admin'),[[one,'projects']]);
    assert.equal((await api(admin,'/account/user-accounts-page',{user:'unknown-user',page:{limit:15}})).status,403);
    assert.equal((await api(admin,'/account/user-accounts-page',{user:'portal-member',page:{limit:15}},false)).status,403);
    await admin.getByRole('link',{name:'查看账号访问 portal-member',exact:true}).click();
    const accessDialog=admin.getByRole('region',{name:'关联账号列表'});
    await accessDialog.getByRole('row').filter({hasText:'研发平台'}).getByText('账号级',{exact:true}).waitFor();
    await accessDialog.getByRole('row').filter({hasText:'交付平台'}).getByText('账号级',{exact:true}).waitFor();
    await admin.screenshot({path:path.join(out,'acloud-account-user-access.png'),animations:'disabled'});
    await admin.getByRole('link',{name:'返回个人用户列表'}).click();
    await accessDialog.waitFor({state:'hidden'});
    const joined=await membersOf(owner,project);
    assert.equal(joined.items.filter(u=>u.username==='portal-member').length,1);
    const both=joined.items.find(u=>u.username==='portal-member');
    assert.equal(both.direct_membership,true);
    assert.equal(both.inherited_from_account,true);
    await owner.goto(host('iam')+'/users?'+new URLSearchParams({scope:project}));
    const projectMemberRow=owner.getByRole('row').filter({hasText:'portal-member'});
    await projectMemberRow.getByRole('button',{name:'更多操作 portal-member',exact:true}).click();
    await owner.getByRole('menuitem',{name:'移除项目成员',exact:true}).waitFor();
    await owner.keyboard.press('Escape');

    const projectOnly='portal-project-admin';
    assert.equal((await membersOf(owner,one)).items.find(u=>u.username===projectOnly).project_only,true);
    // Account ownership is not a suspension exemption. The account
    // membership itself is still required by the ownership record.
    await admin.goto(host('iam')+'/users?'+new URLSearchParams({scope:one}));
    await writeAs(admin,{kind:'set_account_access',account:one,user:'portal-owner',disabled:true});
    assert.equal((await memberPage(owner,one)).status,403);
    await writeAs(admin,{kind:'remove_account_access',account:one,user:'portal-owner'},409);
    await writeAs(admin,{kind:'set_account_access',account:one,user:'portal-owner',disabled:false});
    assert.equal((await memberPage(owner,one)).status,200);
    await admin.goto(host('account')+'/users');
    await writeAs(owner,{kind:'remove_account_access',account:two,user:'portal-member'},403);
    await owner.goto(host('iam')+'/users?'+new URLSearchParams({scope:one}));
    const memberRow=owner.getByRole('row').filter({hasText:'portal-member'});
    const perform=async name=>{
      await memberRow.getByRole('button',{name:'更多操作 portal-member',exact:true}).click();
      await owner.getByRole('menuitem',{name,exact:true}).click();
      await owner.getByRole('dialog').getByRole('button',{name:name==='恢复访问'?'确定':'确认',exact:true}).click();
    };
    await member.goto(host('iam')+'/?'+new URLSearchParams({scope:one}));
    const verifyRemovedScope=async()=>{
      await requireWorkspace(member,one,false);
      await requireWorkspace(member,project,false);
      await requireWorkspace(member,two,true);
      assert.equal((await memberPage(member,one)).status,403);
      assert.equal((await memberPage(member,project)).status,403);
      assert.equal((await memberPage(member,two)).status,200);
    };
    await perform('禁用账号访问');
    await memberRow.getByText('已禁用',{exact:true}).waitFor();
    assert.deepEqual(await requested('portal-member'),[[two,'account'],[one,'suspended']]);
    await verifyRemovedScope();
    await owner.screenshot({path:path.join(out,'04-禁用账号访问.png'),animations:'disabled'});
    await perform('恢复访问');
    await memberRow.getByText('正常',{exact:true}).waitFor();
    await requireWorkspace(member,one,true,role.id);
    const roleBindings=()=>api(owner,'/scoped/grants-page',{scope:one,all_projects:true,limit:15,query:'账号只读'});
    const beforeRemove=await roleBindings();
    assert.equal(beforeRemove.status,200);
    assert.deepEqual(beforeRemove.data.items.map(row=>row.role),[role.id]);
    await perform('移除账号权限');
    await memberRow.waitFor({state:'hidden'});
    assert.deepEqual(await requested('portal-member'),[[two,'account']]);
    // Delegated personnel readers still need permission to see each account
    // and individual user; never leak hidden rows or their names.
    rev=(await api(admin,'/account/summary')).data.revision;
    await admin.goto(host('iam')+'/');
    const delegateUser=await write({kind:'user',username:'directory-delegate',password:pw});
    await write({kind:'grant',scope:'system',subject_kind:'user',subject:delegateUser.id,role:'system/personal-self-service'});
    const twoArn=info.data.accounts.find(s=>s.id===two).arn;
    assert.ok(twoArn);
    const delegatedPolicy=await write({kind:'policy',scope:'system',name:'委派个人目录读取',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[
        {Effect:'Allow',Action:['iam:ListPersonalUsers','iam:GetUser','iam:GetAccount','iam:ViewAccountConsole'],Resource:'*'},
        {Effect:'Deny',Action:'iam:GetAccount',Resource:twoArn},
      ],
    })});
    const delegatedRole=await write({kind:'role',scope:'system',name:'个人目录读取',policies:[delegatedPolicy.id]});
    await write({kind:'grant',scope:'system',subject_kind:'user',subject:'directory-delegate',role:delegatedRole.id});
    const delegate=await browser.newPage();
    await login(delegate,'directory-delegate',pw);
    await delegate.goto(host('account')+'/users');
    const delegated=await api(delegate,'/account/user-accounts-page',{user:'portal-member',page:{limit:15}});
    assert.equal(delegated.status,200,JSON.stringify(delegated));
    assert.deepEqual(delegated.data.accounts,[]);
    assert(!JSON.stringify(delegated.data).includes('交付平台'));

    const canInspectOne=await write({kind:'policy',scope:'system',name:'仅研发账号的人员关系读取',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Allow',Action:'iam:ViewMemberPermissions',Resource:'*',
          Condition:{StringEquals:{'acloud:workspaceaccount':info.data.accounts.find(s=>s.id===one).public_id}}}
      ]})});
    const relationshipRole=await write({kind:'role',scope:'system',name:'研发人员账号关系读取',policies:[canInspectOne.id]});
    const relationshipBinding={scope:'system',subject_kind:'user',subject:delegateUser.id,role:relationshipRole.id};
    await write({kind:'grant',...relationshipBinding});
    const relational=async user=>(await api(delegate,'/account/user-accounts-page',{user,page:{limit:15}})).data.accounts;
    assert.deepEqual((await relational('portal-project-admin')).map(row=>[row.id,row.status]),[[one,'projects']]);
    assert.deepEqual(await relational('portal-member'),[],'proofs from two accounts cannot be combined');
    await write({kind:'revoke',...relationshipBinding});
    assert.deepEqual(await relational('portal-project-admin'),[]);
    const directory=async(query='')=>{
      const response=await api(delegate,'/account/accounts-page',{query,limit:15});
      assert.equal(response.status,200,JSON.stringify(response));
      return response.data.accounts;
    };
    const directoryOffset=policyLog&&fs.statSync(policyLog).size;
    const visibleDirectory=await directory('研发平台');
    assert.deepEqual(visibleDirectory.map(row=>[row.id,row.owner]),[[one,undefined]]);
    if(policyLog){
      await new Promise(resolve=>setTimeout(resolve,40));
      const events=fs.readFileSync(policyLog).subarray(directoryOffset).toString().split('\n')
        .filter(line=>line.startsWith('{')).map(JSON.parse)
        .filter(row=>row.event==='policy_decision'&&row.username==='directory-delegate');
      assert(!events.some(row=>['iam:GetAccount','iam:GetUser','iam:ViewAccountConsole'].includes(row.action)));
      console.log('Account directory: one typed Policy collection with no per-account or per-owner evaluations.');
    }
    assert.deepEqual(await directory('交付平台'),[],'console permission cannot substitute for a denied GetAccount');
    const directoryDeny=async(action,arn)=>{
      const deny=await write({kind:'policy',scope:'system',name:'账号目录核对 '+action,document_json:JSON.stringify({
        Version:'2012-10-17',Statement:[{Effect:'Deny',Action:action,Resource:arn}]
      })});
      const role=await write({kind:'role',scope:'system',name:'账号目录核对 '+action,policies:[deny.id]});
      const binding={scope:'system',subject_kind:'user',subject:delegateUser.id,role:role.id};
      await write({kind:'grant',...binding});return binding;
    };
    // A scoped console fallback must not ask Policy for one verdict per
    // account, even when the operator has platform visibility.
    const summaryAfterSystemDeny=await directoryDeny('iam:ViewAccountConsole','arn:acloud:iam:::workspace/system');
    const fallbackOffset=policyLog&&fs.statSync(policyLog).size;
    const fallback=await api(delegate,'/account/summary');
    assert.equal(fallback.status,200,JSON.stringify(fallback));
    assert.equal(fallback.data.user.username,'directory-delegate');
    if(policyLog){
      await new Promise(resolve=>setTimeout(resolve,40));
      const events=fs.readFileSync(policyLog).subarray(fallbackOffset).toString().split('\n')
        .filter(line=>line.startsWith('{')).map(JSON.parse)
        .filter(row=>row.event==='policy_decision'&&row.username==='directory-delegate');
      assert.equal(events.filter(row=>row.action==='iam:GetAccount').length,0);
      const admission=events.filter(row=>row.action==='iam:ViewAccountConsole');
      assert.equal(admission.length,1);
      assert.equal(admission[0].resource,'arn:acloud:iam:::workspace/system');
    }
    await write({kind:'revoke',...summaryAfterSystemDeny});
    console.log('Account console admission: exact system check, grouped account fallback, no per-account policy requests.');
    const identity=async (id=one,expect=200)=>{
      const result=await api(delegate,'/account/account-identity',{account:id});
      assert.equal(result.status,expect,JSON.stringify(result));
      return result.data?.account;
    };
    assert.equal((await identity()).owner.username,'portal-owner');
    await identity(two,403);
    const oneMeta=info.data.accounts.find(row=>row.id===one);
    const denyOwner=await directoryDeny('iam:GetUser','arn:acloud:iam:::user/'+exactOwner.data.account.owner.id);
    assert.deepEqual((await directory('研发平台')).map(row=>[row.id,row.owner]),[[one,undefined]]);
    assert.equal((await identity()).owner,null);
    await write({kind:'revoke',...denyOwner});
    assert.equal((await identity()).owner.username,'portal-owner');
    const denyEntry=await directoryDeny('iam:ViewAccountConsole',oneMeta.arn);
    assert.deepEqual(await directory('研发平台'),[],'GetAccount cannot substitute for denied account console admission');
    await identity(one,403);
    await write({kind:'revoke',...denyEntry});
    assert.deepEqual((await directory('研发平台')).map(row=>row.id),[one]);
    console.log('Account user access panel: true account, project-only, disabled, removed, and denied delegated requests verified.');
    if(process.env.ACLOUD_TEST_ACCOUNT_USER_PAGING==='1'){
      const fixture=[];
      for(let i=0;i<17;i++){
        const username='paging-user-'+String(i).padStart(2,'0');
        fixture.push(await write({kind:'user',username,name:'分页样本 '+String(i).padStart(2,'0'),password:pw}));
      }
      const hide=await write({kind:'policy',scope:'system',name:'拒绝读取一个用户的详情',document_json:JSON.stringify({
        Version:'2012-10-17',Statement:[{Effect:'Deny',Action:'iam:GetUser',Resource:'arn:acloud:iam:::user/'+fixture[4].id}],
      })});
      const guard=await write({kind:'role',scope:'system',name:'用户详情授权过滤',policies:[hide.id]});
      await write({kind:'grant',scope:'system',subject_kind:'user',subject:'directory-delegate',role:guard.id});
      await admin.goto(host('account')+'/users');
      const pager=admin.getByTestId('account-users-pagination');
      const search=admin.getByRole('textbox',{name:'搜索个人用户'});
      await search.fill('paging-user-');
      await admin.getByText('paging-user-14',{exact:true}).waitFor();
      await pager.getByText('第 1 页 · 本页 15 人',{exact:true}).waitFor();
      assert.equal(await admin.getByText('paging-user-15',{exact:true}).count(),0);
      await pager.getByRole('button',{name:'下一页',exact:true}).click();
      await admin.getByText('paging-user-16',{exact:true}).waitFor();
      await pager.getByText('第 2 页 · 本页 2 人',{exact:true}).waitFor();
      assert.equal(await pager.getByRole('button',{name:'下一页',exact:true}).isDisabled(),true);
      assert.equal(await admin.getByText('paging-user-14',{exact:true}).count(),0);
      await admin.screenshot({path:path.join(out,'acloud-backend-user-page-two.png'),animations:'disabled'});
      await pager.getByRole('button',{name:'上一页',exact:true}).click();
      await admin.getByText('paging-user-00',{exact:true}).waitFor();
      await admin.screenshot({path:path.join(out,'acloud-backend-user-page-one.png'),animations:'disabled'});
      const first=(await api(admin,'/account/users-page',{query:'paging-user-',limit:15})).data;
      const second=(await api(admin,'/account/users-page',{query:'paging-user-',limit:15,after:first.next_after,revision:first.revision})).data;
      assert.equal(second.next_after,null);
      assert.deepEqual([...first.users,...second.users].map(u=>u.username),Array.from({length:17},(_,i)=>'paging-user-'+String(i).padStart(2,'0')));
      const detailDeniedList=(await api(delegate,'/account/users-page',{query:'paging-user-04',limit:15}));
      assert.equal(detailDeniedList.status,200);
      assert.deepEqual(detailDeniedList.data.users.map(user=>user.username),['paging-user-04']);
      assert.equal(detailDeniedList.data.next_after,null);
      assert.equal((await api(delegate,'/account/users-page',{user:fixture[4].id,limit:15})).status,403);
      assert.equal((await api(admin,'/account/users-page',{query:'paging-user-',limit:999})).status,400);
      const editor=await browser.newPage();
      await login(editor,'gaoyan',process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
      await editor.goto(host('iam')+'/');
      const changed=await api(editor,'/scoped/changes',{expected_revision:first.revision,
        change:{kind:'policy',scope:'system',name:'分页版本变更',document_json:'{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"docs:Get","Resource":"*"}]}' }});
      assert.equal(changed.status,201,JSON.stringify(changed));
      assert.equal((await api(admin,'/account/users-page',{query:'paging-user-',limit:15,after:first.next_after,revision:first.revision})).status,409);
      await pager.getByRole('button',{name:'下一页',exact:true}).click();
      await admin.getByText('用户列表已更新，已返回第一页。',{exact:true}).waitFor();
      await pager.getByText('第 1 页 · 本页 15 人',{exact:true}).waitFor();
      await search.fill('样本 16');
      await admin.getByText('paging-user-16',{exact:true}).waitFor();
      await pager.getByText('第 1 页 · 本页 1 人',{exact:true}).waitFor();
      console.log('Authorized backend personal user pagination: real second page, global search, separate GetUser denial, revision conflict and retry from first page verified.');
    }

    if(process.env.ACLOUD_TEST_ACCOUNT_ALL_PAGING==='1'){
      const ownerRows=await api(admin,'/account/owner-options-page',{query:'paging-user-',limit:15});
      assert.equal(ownerRows.status,200,JSON.stringify(ownerRows));
      assert.equal(ownerRows.data.users.length,15);
      const ownerSecond=await api(admin,'/account/owner-options-page',{query:'paging-user-',limit:15,
        after:ownerRows.data.next_after,revision:ownerRows.data.revision});
      assert.deepEqual(ownerSecond.data.users.map(row=>row.username),['paging-user-15','paging-user-16']);
      await owner.goto(host('account')+'/');
      const deniedCandidates=await api(owner,'/account/owner-options-page',{limit:15});
      assert.equal(deniedCandidates.status,403);

      const requests=[];
      admin.on('request',r=>requests.push(new URL(r.url()).pathname));
      await admin.goto(host('account')+'/');
      const accountPager=admin.getByTestId('account-list-pagination');
      await accountPager.waitFor();
      let summary=(await api(admin,'/account/summary')).data;
      assert.equal(summary.scopes,undefined);
      assert.equal(summary.owner_candidates,undefined);
      const initialRevision=summary.revision;
      for(let i=0;i<17;i++){
        const n=String(i).padStart(2,'0');
        const created=await api(admin,'/account/changes',{expected_revision:summary.revision,
          change:{kind:'account',code:'paged-account-'+n,name:'分页账号 '+n,owner_user:'paging-user-16'}});
        assert.equal(created.status,201,JSON.stringify(created));
        summary=created.data;
      }
      const query={query:'paged-account-',limit:15};
      const listPageOne=await api(admin,'/account/accounts-page',query);
      assert.equal(listPageOne.status,200);
      assert.equal(listPageOne.data.accounts.length,15);
      assert.equal(listPageOne.data.next_after,'a/paged-account-14');
      const staleLast=await api(admin,'/account/accounts-page',{...query,after:listPageOne.data.next_after,revision:initialRevision});
      assert.equal(staleLast.status,409);
      const hiddenOther=await api(owner,'/account/accounts-page',{query:'paged-account-16',limit:15});
      assert.equal(hiddenOther.status,200);
      assert.deepEqual(hiddenOther.data.accounts,[]);

      await admin.getByRole('textbox',{name:'搜索账号'}).fill('paged-account-');
      await accountPager.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();
      assert.equal(await admin.getByRole('row').filter({hasText:'分页账号 15'}).count(),0);
      await accountPager.getByRole('button',{name:'下一页',exact:true}).click();
      await accountPager.getByText('第 2 页 · 本页 2 条',{exact:true}).waitFor();
      assert.equal(await accountPager.getByRole('button',{name:'下一页',exact:true}).isDisabled(),true);
      await admin.getByRole('row').filter({hasText:'分页账号 16'}).waitFor();
      await admin.screenshot({path:path.join(out,'acloud-account-server-page-two.png'),animations:'disabled'});
      await admin.getByRole('textbox',{name:'搜索账号'}).fill('分页账号 16');
      await accountPager.getByText('第 1 页 · 本页 1 条',{exact:true}).waitFor();
      await admin.getByRole('row').filter({hasText:'分页账号 16'}).waitFor();

      const portal=(await api(admin,'/account/user-accounts-page',{user:'portal-project-admin',page:{limit:15}}));
      assert.equal(portal.status,200);
      assert.deepEqual(portal.data.accounts.map(a=>[a.id,a.status]),[[one,'projects']]);
      const deniedAccess=await api(owner,'/account/user-accounts-page',{user:'paging-user-16',page:{limit:15}});
      assert.equal(deniedAccess.status,403);
      await admin.goto(host('account')+'/users');
      await admin.getByRole('textbox',{name:'搜索个人用户'}).fill('paging-user-16');
      await admin.getByRole('link',{name:'查看账号访问 paging-user-16',exact:true}).click();
      const accessPager=admin.getByTestId('personal-user-accounts-pagination');
      await accessPager.getByRole('combobox',{name:'每页条数'}).click();
      await admin.getByRole('option',{name:'15 条／页',exact:true}).click();
      await accessPager.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();
      await accessPager.getByRole('button',{name:'下一页',exact:true}).click();
      await accessPager.getByText('第 2 页 · 本页 2 条',{exact:true}).waitFor();
      await admin.getByRole('region',{name:'关联账号列表'}).getByText('分页账号 16',{exact:true}).waitFor();
      await admin.getByRole('textbox',{name:'搜索可访问账号'}).fill('分页账号 16');
      await accessPager.getByText('第 1 页 · 本页 1 条',{exact:true}).waitFor();
      assert.equal(requests.includes('/api/account/profile'),false);
      assert.equal(requests.includes('/api/account/user-accounts'),false);
      await admin.goto(host('account')+'/');
      await admin.getByRole('button',{name:'新建账号',exact:true}).click();
      const ownerSelect=admin.getByRole('combobox',{name:'账号负责人'});
      await ownerSelect.click();
      await ownerSelect.locator('input').fill('paging-user-');
      const ownerPager=admin.getByRole('group',{name:'负责人候选分页'});
      await ownerPager.getByText('第 1 页 · 本页 15 人',{exact:true}).waitFor();
      await ownerPager.getByRole('button',{name:'下一页',exact:true}).click();
      await ownerPager.getByText('第 2 页 · 本页 2 人',{exact:true}).waitFor();
      await admin.getByRole('option',{name:'分页样本 16 · paging-user-16',exact:true}).click();
      await ownerSelect.getByText('分页样本 16 · paging-user-16',{exact:true}).waitFor();
      await admin.getByRole('button',{name:'取消',exact:true}).click();
      const costs=await admin.evaluate(async()=>{
        async function request(url,body) {
          const start=performance.now();
          const r=await fetch(url,body?{method:'POST',headers:{
            'Content-Type':'application/json','X-ACloud-Intent':'account-admin',
          },body:JSON.stringify(body)}:{});
          if(!r.ok)throw new Error('Account cost fixture inactive '+r.status);
          const text=await r.text();
          return {ms:performance.now()-start,bytes:new TextEncoder().encode(text).length};
        }
        const results=[];
        for(let i=0;i<5;i++){
          const compact=await request('/api/account/summary');
          const page=await request('/api/account/accounts-page',{limit:15});
          results.push({ms:compact.ms+page.ms,bytes:compact.bytes+page.bytes});
        }
        return results;
      });
      console.log('Five measurements in real MySQL workspace with 19+ accounts and 20+ users (summary + first page): '+JSON.stringify(costs));

      console.log('Account directory and access links: actual second pages, global search, missing hidden rows, stale cursor, owner options, and no legacy full-account fetch.');
      await owner.goto(host('iam')+'/');
    }

    await verifyRemovedScope();
    const outstanding=await roleBindings();
    assert.equal(outstanding.status,200);
    assert.deepEqual(outstanding.data.items,[]);
    assert.equal(outstanding.data.next_cursor,null);
    console.log('Account access: disabled all projects, preserved other accounts, restored the original role, then removed account/project access.');
    // One readable direct project proves the target's status without
    // evaluating every other membership. Scoped Deny must not create a witness.
    await admin.goto(host('iam')+'/');
    rev=(await api(admin,'/session')).data.revision;
    const laterProject=one+'/zz-witness-0';
    for(let i=0;i<7;i++){
      const createdProject=await write({kind:'project',account:one,code:'zz-witness-'+i,name:'项目访问验证 '+i});
      assert.equal(createdProject.id,one+'/zz-witness-'+i);
      await write({kind:'add_member',scope:createdProject.id,username:projectOnly});
    }
    const accountProbe=await browser.newPage();
    await login(accountProbe,'gaoyan',process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    await accountProbe.goto(host('account')+'/');
    await accountProbe.getByRole('heading',{name:'账号管理',exact:true}).waitFor();
    const readTarget=async()=>{
      const r=await api(accountProbe,'/account/user-accounts-page',{user:projectOnly,page:{limit:15}});
      assert.equal(r.status,200,JSON.stringify(r));
      return r.data.accounts.map(row=>[row.id,row.status]);
    };
    const projectOffset=policyLog&&fs.statSync(policyLog).size;
    assert.deepEqual(await readTarget(),[[one,'projects']]);
    if(policyLog){
      const rows=() => fs.readFileSync(policyLog).subarray(projectOffset).toString().split('\n')
        .slice(0,-1).filter(line=>line.startsWith('{')).map(JSON.parse);
      let projected=[];
      for(let i=0;i<100;i++){
        projected=rows().filter(row=>row.event==='workspace_project_projection'&&row.username==='gaoyan');
        if(projected.length)break;
        await new Promise(resolve=>setTimeout(resolve,20));
      }
      assert.equal(projected.length,1);
      assert.equal(projected[0].status,200);
      assert.equal(rows().filter(row=>row.action==='iam:GetProject').length,0);
      console.log('Project-only status: one collection proof and no per-project GetProject decisions for eight memberships.');
    }
    const subjectBinding={scope:laterProject,role:'system/builtin-project-admin',subject_kind:'user',subject:projectOnly};
    await write({kind:'grant',...subjectBinding});
    const blockFirst=await write({kind:'policy',scope:project,name:'拒绝第一个项目见证',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Deny',Action:'iam:GetProject',Resource:'*'}
      ]})});
    const blockFirstRole=await write({kind:'role',scope:project,name:'首个项目不允许访问',policies:[blockFirst.id]});
    const blockFirstBinding={scope:project,role:blockFirstRole.id,subject_kind:'user',subject:projectOnly};
    await write({kind:'grant',...blockFirstBinding});
    assert.deepEqual(await readTarget(),[[one,'projects']],'another project can establish its own Allow');
    await write({kind:'revoke',...subjectBinding});
    assert.deepEqual(await readTarget(),[[one,'restricted']],'membership alone cannot be an access witness');
    await write({kind:'revoke',...blockFirstBinding});
    assert.deepEqual(await readTarget(),[[one,'projects']]);
    await accountProbe.close();
    assert.deepEqual(errors,[]);
    console.log('Account console: dedicated domain and service, shared login, platform and scoped admins, wrong host and cross-account forgery denied, account-only mutations on Account; Policy-controlled project management on IAM.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
