const {urlScope}=require('./workspace-url-fixture.cjs');
const {accountPerson}=require('./account-person-fixture.cjs');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');

const home=process.env.ACLOUD_IAM_TEST;
const iam=new URL(home);iam.hostname='iam.acloud.example.test';
const out=process.env.ACLOUD_CONSOLE_OUT;
const project='a/research/observability';
const allowed='arn:jaco:docs:::bucket/workflow/overview';
const denied='arn:jaco:docs:::bucket/workflow/private';
const missing='arn:jaco:docs:::bucket/workflow/unregistered';

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'], proxy:{server:'http://127.0.0.1:'+new URL(home).port,bypass:'localhost,127.0.0.1'}});
  try{
    const admin=await browser.newPage({viewport:{width:1320,height:860}});
    const err=[];admin.on('pageerror',e=>err.push(e.message));
    const guest=await browser.newPage({viewport:{width:1320,height:860}});
    guest.on('pageerror',e=>err.push(e.message));
    admin.setDefaultTimeout(10000);guest.setDefaultTimeout(10000);
    const pw='云7'; // Short UTF-8 password in a disposable test database.
    const login=async(p,user,pass,empty=false)=>{
      await p.goto(home);
      await p.getByTestId('login-username').fill(user);
      await p.getByLabel('密码',{exact:true}).fill(pass);
      await p.getByTestId('login-submit').click();
      await p.getByTestId('home-iam').click();
      if(!empty)await p.getByRole('heading',{name:'用户',exact:true}).waitFor();
    };
    const api=(p,url,body)=>p.evaluate(async({url,body})=>{
      const r=await fetch('/api'+url,body===undefined?{}:{
        method:'POST',headers:{'Content-Type':'application/json',...(url.startsWith('/account/')?{'X-ACloud-Intent':'account-admin'}:{})},body:JSON.stringify(body),
      });
      return {status:r.status,data:await r.json()};
    },{url,body});
    const workspace={scope:project,all_projects:false};
    const members=p=>api(p,'/scoped/workspace-members-page',{scope:project,limit:30});
    const items=async(url,body)=>{
      const rows=[];
      let cursor;
      do{
        const reply=await api(admin,url,{...body,...(cursor?{cursor}:{})});
        assert.equal(reply.status,200,JSON.stringify(reply.data));
        rows.push(...reply.data.items);
        cursor=reply.data.next_cursor;
      }while(cursor);
      return rows;
    };
    const catalog=(kind,extra)=>items('/scoped/catalog-page',{workspace,kind,limit:30,...extra});
    const groupItem=async()=> (await items('/scoped/groups-page',{
      scope:project,query:'monitor-readers',limit:30
    })).find(x=>x.id===project+'/monitor-readers');
    const object=async(kind,id)=>{
      const reply=await api(admin,'/scoped/catalog-item',{workspace,kind,id});
      assert.equal(reply.status,200,JSON.stringify(reply.data));
      return reply.data.item;
    };
    const policyLinks=async role=>(await catalog('policy',{linked_role:role})).map(p=>p.id);
    const grantLinks=async()=> (await items('/scoped/grants-page',{scope:project,limit:30}))
      .map(x=>[x.kind,x.subject,x.role]);
    const tab=(p,name)=>p.getByRole('navigation',{name:'管理工作区'}).getByRole('link',{name,exact:true}).click();
    const form=id=>id?admin.getByTestId('form-'+id):admin.locator('form');
    const field=(f,n,v)=>f.locator('[name="'+n+'"]').fill(v);
    const saved=async(f)=>{
      await f.getByRole('button',{name:'保存',exact:true}).click();
      try{await f.waitFor({state:'hidden'});}catch(e){
        throw Error((await f.textContent())+'\n'+e.message);
      }
    };
    const named=async(f,id,name)=>{
      await field(f,'id',id);await field(f,'name',name);
    };
    const pick=async(f,id,name)=>{
      await f.getByTestId('field-select-'+id).click();
      await admin.getByRole('option',{name}).click();
    };
    await login(admin,'gaoyan',process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    console.log('Admin logged in');
    let workspaceRevision=(await api(admin,'/session')).data.revision;
    for(const change of [{kind:'account',owner_user:'gaoyan',code:'research',name:'研发平台'},{kind:'project',account:'a/research',code:'observability',name:'可观测性'}]){
      const created=await api(admin,'/scoped/changes',{expected_revision:workspaceRevision,change});
      assert.equal(created.status,201);
      workspaceRevision=created.data.revision;
    }
    await admin.goto(iam.origin+'/?'+new URLSearchParams({scope:project}));
    await admin.getByRole('heading',{name:'用户',exact:true}).waitFor();
    await tab(admin,'用户');
    assert.equal(await admin.getByRole('link',{name:'新建用户',exact:true}).count(),0);
    const blocked=await api(admin,'/scoped/changes',{expected_revision:workspaceRevision,
      change:{kind:'user',username:'forbidden-inline',password:pw}});
    assert.equal(blocked.status,403);
    const account=new URL(home);account.hostname='account.acloud.example.test';account.pathname='/users';
    await admin.goto(account.href);
    await admin.getByRole('heading',{name:'个人用户',exact:true}).waitFor();
    const invalidRev=(await api(admin,'/account/summary')).data.revision;
    for(const invalid of ['', ' \t ', 'a'.repeat(1025)]){
      const rejected=await accountPerson(admin,{expected_revision:invalidRev,
        change:{kind:'user',username:'invalid-test-pass',password:invalid}});
      assert.equal(rejected.status,400,JSON.stringify(rejected));
    }

    await admin.getByRole('link',{name:'新建用户',exact:true}).click();
    const person=admin.getByTestId('form-person');
    await field(person,'username','monitor-reader');
    await field(person,'name','监控读者');
    await field(person,'email','monitor-reader@example.com');
    await field(person,'phone','+86 13800000000');
    await field(person,'description','平台测试用户');
    await admin.screenshot({path:path.join(out,'03-新建用户.png'),animations:'disabled'});
    await field(person,'password',pw);
    await saved(person);
    await admin.getByRole('row').filter({hasText:'monitor-reader'}).waitFor();
    const info=await api(admin,'/account/users-page',{query:'monitor-reader',limit:15});
    const personRecord=info.data.users.find(u=>u.username==='monitor-reader');
    assert.deepEqual(personRecord.details,{description:'平台测试用户',email:'monitor-reader@example.com',phone:'+86 13800000000'});
    assert.equal('password' in personRecord,false);
    await admin.getByRole('link',{name:'编辑资料 monitor-reader',exact:true}).click();
    assert.equal(await person.locator('input[name=username]').isDisabled(),true);
    await field(person,'description','已更新的用户描述');
    await saved(person);
    await admin.getByText('已保存个人资料',{exact:true}).waitFor();
    assert.equal((await api(admin,'/account/users-page',{query:'monitor-reader',limit:15})).data.users.find(u=>u.username==='monitor-reader').details.description,'已更新的用户描述');
    const profile=(await api(admin,'/account/summary')).data;
    assert.equal((await accountPerson(admin,{expected_revision:profile.revision,
      change:{kind:'user',username:'monitor-reader',password:pw}})).status,409);
    await admin.goto(iam.origin+'/users?'+new URLSearchParams({scope:project}));
    const loginGrant=await api(admin,'/scoped/changes',{
      expected_revision:(await api(admin,'/session')).data.revision,
      change:{kind:'grant',scope:'system',subject_kind:'user',subject:'monitor-reader',role:'system/personal-self-service'}
    });
    assert.equal(loginGrant.status,201,JSON.stringify(loginGrant.data));
    await login(guest,'monitor-reader',pw,true);
    assert.equal((await api(guest,'/scoped/workspace-context',{product:'iam',scope:project})).data.selected?.id===project,false);
    assert.equal((await members(guest)).status,403);
    const second=await accountPerson(admin,{expected_revision:(await api(admin,'/session')).data.revision,
      change:{kind:'user',username:'unadded-reader',name:'未添加用户',password:pw}});
    assert.equal(second.status,201);
    await admin.reload();
    await admin.getByTestId('open-add_member').click();
    await field(form('add_member'),'username','monitor-reader');
    await admin.screenshot({path:path.join(out,'07-IAM直接添加用户.png'),animations:'disabled'});
    await saved(form('add_member'));
    await admin.getByText('用户已添加',{exact:true}).waitFor();
    await admin.getByRole('row').filter({hasText:'monitor-reader'}).waitFor();
    await admin.screenshot({path:path.join(out,'08-IAM添加后立即显示.png'),animations:'disabled'});
    const currentRev=(await api(admin,'/session')).data.revision;
    assert.equal((await api(admin,'/scoped/changes',{expected_revision:currentRev,
      change:{kind:'add_member',scope:project,username:'monitor-reader'}})).status,409);
    assert.equal((await api(guest,'/scoped/changes',{expected_revision:currentRev,
      change:{kind:'add_member',scope:project,username:'unadded-reader'}})).status,403);
    assert.equal((await api(admin,'/scoped/changes',{expected_revision:currentRev,
      change:{kind:'add_member',scope:project,username:'no-such-local-user'}})).status,400);
    const legacy=await api(admin,'/scoped/changes',{expected_revision:currentRev,
      change:{kind:'reply_invitation',scope:project,accept:true}});
    assert.ok([400,422].includes(legacy.status),JSON.stringify(legacy));
    assert.equal((await members(guest)).status,403);
    await admin.goto(iam.origin+'/users?'+new URLSearchParams({scope:project}));
    const userBefore=await api(admin,'/scoped/user-permissions-page',{scope:project,user:'monitor-reader',collection:'roles'});
    assert.equal(userBefore.status,200);
    assert.match(userBefore.data.user.id,/^u_[0-9a-f]{32}$/);
    assert.deepEqual(userBefore.data.items,[]);
    assert.equal(userBefore.data.scope,project);
    const grantedReader=await api(admin,'/scoped/changes',{expected_revision:currentRev,
      change:{kind:'grant',scope:project,subject_kind:'user',subject:'monitor-reader',role:'system/builtin-project-reader'}});
    assert.equal(grantedReader.status,201);
    assert.equal((await api(guest,'/scoped/workspace-context',{product:'iam',scope:project})).data.selected?.id===project,true);
    const guestMembers=await members(guest);
    assert.equal(guestMembers.status,200);
    assert.equal(JSON.stringify(guestMembers.data).includes('monitor-reader@example.com'),false);
    console.log('IAM direct add creates membership only; an explicit reader grant updates the existing session; duplicates and unauthorized adds denied');

    await tab(admin,'策略');
    await admin.getByTestId('open-policy').click();
    assert.equal(await form('policy').locator('[name=id]').count(),0);
    await field(form('policy'),'code','MonitorDocumentRead');
    await field(form('policy'),'name','监控文档规则');
    await field(form('policy'),'document_json',JSON.stringify({Version:'2012-10-17',Statement:[
      {Effect:'Allow',Action:'docs:Get',Resource:[allowed,denied,missing]},
      {Effect:'Deny',Action:'docs:Get',Resource:denied},
    ]},null,2));
    await saved(form('policy'));
    await tab(admin,'角色');
    await admin.getByTestId('open-role').click();
    assert.equal(await form('role').locator('[name=id]').count(),0);
    await field(form('role'),'name','监控文档只读');
    await field(form('role'),'description','仅允许指定文档的读取');
    await admin.screenshot({path:path.join(out,'04-新建角色.png'),animations:'disabled'});
    await saved(form('role'));
    const empty=(await catalog('role',{search:'监控文档只读'})).find(x=>x.name==='监控文档只读');
    assert.deepEqual(await policyLinks(empty.id),[]);
    await admin.getByRole('button',{name:'管理策略 监控文档只读',exact:true}).click();
    const editingEmpty=admin.getByTestId('manage-relation-role');
    await editingEmpty.getByRole('button',{name:'关联策略',exact:true}).click();
    await admin.getByRole('dialog',{name:'关联策略',exact:true}).getByTestId('edit-role-policies').click();
    await admin.getByRole('option',{name:/监控文档规则/}).click();
    await admin.keyboard.press('Escape');
    await admin.getByRole('dialog',{name:'关联策略',exact:true}).getByRole('button',{name:'预览关联',exact:true}).click();
    await admin.getByRole('dialog',{name:'确认策略关联变更'}).getByRole('button',{name:'确认变更',exact:true}).click();
    await editingEmpty.getByRole('button',{name:'解除关联 监控文档规则',exact:true}).waitFor();
    await admin.getByRole('link',{name:'返回角色列表',exact:true}).click();
    await editingEmpty.waitFor({state:'hidden'});
    await tab(admin,'用户组');
    await admin.getByTestId('open-group').click();
    assert.equal(await form('group').locator('[name=id]').count(),0);
    await field(form('group'),'code','monitor-readers');
    await field(form('group'),'name','监控读者组');
    await field(form('group'),'description','监控项目文档读者');
    await admin.screenshot({path:path.join(out,'05-新建用户组.png'),animations:'disabled'});
    await saved(form('group'));
    const group=await groupItem();
    const role=await object('role',empty.id);
    const policyId=(await catalog('policy',{search:'监控文档规则'})).find(x=>x.name==='监控文档规则').id;
    assert.equal(policyId,project+'/MonitorDocumentRead');
    assert.equal(group.id,project+'/monitor-readers');
    assert.match(group.arn,/\/group\/monitor-readers$/);
    assert.match(role.id,/\/r_[0-9a-f]{32}$/);
    assert.equal(group.description,'监控项目文档读者');
    assert.equal(role.description,'仅允许指定文档的读取');
    const openGroupAction=async label=>{
      await admin.getByRole('button',{name:'更多操作 监控读者组',exact:true}).click();
      await admin.getByRole('menuitem',{name:label,exact:true}).click();
    };
    await openGroupAction('编辑用户组');
    await admin.waitForURL(u=>u.pathname==='/groups/actions'&&u.searchParams.get('action')==='edit_group');
    await admin.getByRole('heading',{name:'编辑用户组',exact:true}).waitFor();
    assert.equal(await admin.getByRole('region',{name:'用户组列表'}).count(),0);
    const groupEdit=admin.getByTestId('form-group-profile');
    await field(groupEdit,'description','更新后的组说明');
    await saved(groupEdit);
    assert.equal((await groupItem()).description,'更新后的组说明');
    const groupList=admin.getByRole('region',{name:'用户组列表'});
    const groupsUrl=admin.url();
    const groupSearch=groupList.getByRole('textbox',{name:'搜索用户组'});
    await groupSearch.fill('不匹配的用户组');
    await groupList.getByText('第 1 页 · 本页 0 条',{exact:true}).waitFor();
    await groupSearch.fill('更新后的组说明');
    await groupList.getByRole('link',{name:'monitor-readers',exact:true}).waitFor();
    await groupSearch.clear();
    await groupList.getByRole('button',{name:'设置用户组表格列'}).click();
    await admin.locator('.iam-group-column-settings').getByText('资源名',{exact:true}).click();
    await groupList.getByRole('columnheader',{name:'资源名'}).waitFor();
    await admin.locator('.iam-group-column-settings').getByText('资源名',{exact:true}).click();
    await groupList.getByRole('columnheader',{name:'资源名'}).waitFor({state:'hidden'});
    await groupList.getByRole('button',{name:'设置用户组表格列'}).click();
    const refreshed=admin.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/groups-page');
    await groupList.getByRole('button',{name:'刷新用户组'}).click();
    assert.equal((await refreshed).status(),200);
    const pickerQuery={scope:project,limit:30,for_group:group.id};
    const initialOptions=await api(admin,'/scoped/workspace-members-page',pickerQuery);
    assert.equal(initialOptions.status,200);
    const chooserUsers=initialOptions.data.items;
    const firstUser=chooserUsers.find(u=>u.username==='monitor-reader');
    const secondUser=chooserUsers.find(u=>u.username==='gaoyan');
    assert.ok(firstUser&&secondUser);
    assert.ok(!chooserUsers.some(u=>u.username==='unadded-reader'));
    const pickerFirst=await api(admin,'/scoped/workspace-members-page',{...pickerQuery,limit:1});
    assert.equal(pickerFirst.data.items.length,1);
    assert.ok(pickerFirst.data.next_cursor);
    const pickerNext=await api(admin,'/scoped/workspace-members-page',{...pickerQuery,limit:1,cursor:pickerFirst.data.next_cursor});
    assert.equal(pickerNext.data.items.length,1);
    assert.notEqual(pickerFirst.data.items[0].id,pickerNext.data.items[0].id);
    assert.equal((await api(admin,'/scoped/workspace-members-page',{...pickerQuery,scope:'a/research'})).status,403);

    const readerCandidates=await api(guest,'/scoped/workspace-members-page',pickerQuery);
    assert.equal(readerCandidates.status,200,'authorized reads do not require AddGroupMember');
    assert.deepEqual(readerCandidates.data.items,chooserUsers);
    const readerAdd=await api(guest,'/scoped/changes',{expected_revision:readerCandidates.data.revision,
      change:{kind:'group_members',group:group.id,users:[firstUser.id]}});
    assert.equal(readerAdd.status,403);
    assert.equal((await api(admin,'/scoped/workspace-members-page',pickerQuery)).data.revision,initialOptions.data.revision);
    const invalidBatch=await api(admin,'/scoped/changes',{expected_revision:initialOptions.data.revision,
      change:{kind:'group_members',group:group.id,users:[firstUser.id,'not-a-fixture-user']}});
    assert.equal(invalidBatch.status,403);
    const unchanged=await api(admin,'/scoped/workspace-members-page',pickerQuery);
    assert.equal(unchanged.data.revision,initialOptions.data.revision);
    assert.ok(unchanged.data.items.some(u=>u.id===firstUser.id));

    const launch=()=>groupList.getByRole('button',{name:'添加用户 监控读者组',exact:true}).click();
    await launch();
    const addToGroup=admin.getByRole('dialog',{name:'添加用户',exact:true});
    const options=addToGroup.getByRole('region',{name:'候选用户'});
    const search=options.getByRole('textbox',{name:'搜索候选用户'});
    const selected=addToGroup.getByRole('complementary',{name:'已选用户'});
    const selectUser=async name=>{
      const row=options.getByRole('row').filter({hasText:name});
      await row.locator('label').click();
      await selected.getByText(name,{exact:true}).waitFor();
    };
    await search.fill('已更新的用户描述');
    await options.getByText('已更新的用户描述',{exact:true}).waitFor();
    await selectUser('monitor-reader');
    await addToGroup.getByRole('button',{name:'取消',exact:true}).click();
    await addToGroup.waitFor({state:'hidden'});
    assert.equal((await api(admin,'/scoped/workspace-members-page',pickerQuery)).data.revision,initialOptions.data.revision);

    await launch();
    await search.fill('monitor-reader');
    await selectUser('monitor-reader');
    await search.fill('gaoyan');
    await selectUser('gaoyan');
    await selected.getByText('已选 2 项 / 200 项',{exact:true}).waitFor();
    await addToGroup.locator('.iam-group-member-drawer').screenshot({path:path.join(out,'IAM-添加用户抽屉.png'),animations:'disabled'});
    await addToGroup.getByRole('button',{name:'确定',exact:true}).click();
    await addToGroup.waitFor({state:'hidden'});
    const afterAdd=await api(admin,'/scoped/workspace-members-page',pickerQuery);
    assert.equal(afterAdd.data.revision,initialOptions.data.revision+1);
    assert.deepEqual(afterAdd.data.items.map(u=>u.id).filter(id=>[firstUser.id,secondUser.id].includes(id)),[]);
    assert.equal(admin.url(),groupsUrl);
    await groupList.getByRole('button',{name:'添加权限 监控读者组',exact:true}).click();
    const quickGrant=admin.getByRole('dialog',{name:'授予角色',exact:true});
    await quickGrant.getByRole('textbox',{name:'搜索可授予角色'}).fill('监控文档只读');
    await quickGrant.getByRole('row').filter({hasText:'监控文档只读'}).locator('label').click();
    await admin.screenshot({path:path.join(out,'IAM-添加权限.png'),animations:'disabled'});
    await quickGrant.getByRole('button',{name:'确认授权',exact:true}).click();
    await quickGrant.waitFor({state:'hidden'});
    const groupStats=await api(admin,'/scoped/groups-page',{scope:project,limit:30,query:'monitor-readers'});
    const stats=groupStats.data.items.find(item=>item.id===group.id);
    assert.equal(stats.user_count,2);
    assert.equal(stats.policy_count,1);
    assert.match(stats.created_at,/^\d{4}-\d{2}-\d{2} /);
    await groupList.getByRole('row').filter({hasText:'monitor-readers'}).getByText('1',{exact:true}).first().waitFor();
    await admin.reload();
    await groupList.getByRole('row').filter({hasText:'monitor-readers'}).waitFor();
    await admin.evaluate(()=>window.scrollTo(0,0));
    await admin.locator('.scope-content').screenshot({path:path.join(out,'IAM-用户组列表-参考样式.png'),animations:'disabled'});
    assert.equal(admin.url(),groupsUrl);
    const groupEditorRequests=[];
    const captureGroupEditor=r=>groupEditorRequests.push(new URL(r.url()).pathname);
    admin.on('request',captureGroupEditor);
    await openGroupAction('管理角色');
    const grantRole=async kind=>{
      const editor=kind==='group'?admin.getByRole('tabpanel',{name:'角色',exact:true}):admin.getByTestId('permission-summary');
      assert.equal(await admin.getByTestId('grant-subject-role').count(),0);
      await editor.getByRole('button',{name:kind==='group'?'添加权限':'授予角色',exact:true}).click();
      const dialog=admin.getByRole('dialog',{name:'授予角色',exact:true});
      if(kind==='group')await dialog.getByRole('row').filter({hasText:'监控文档只读'}).locator('label').click();
      else{
        await dialog.getByTestId('grant-subject-role').click();
        await admin.getByRole('option',{name:/监控文档只读/}).click();
      }
      if(kind==='group')await admin.screenshot({path:path.join(out,'06-用户组授予角色弹窗.png'),animations:'disabled'});
      await dialog.getByRole('button',{name:'确认授权',exact:true}).click();
      await dialog.waitFor({state:'hidden'});
      await editor.getByRole('row').filter({hasText:'监控文档只读'}).filter(kind==='user'?{hasText:'用户授权'}:{}).waitFor();
      await admin.screenshot({path:path.join(out,kind==='group'?'06-用户组管理角色.png':'07-用户管理角色.png'),animations:'disabled'});
    };
    await admin.waitForURL(u=>u.pathname==='/groups/actions'&&u.searchParams.get('action')==='members'&&u.searchParams.get('detail_tab')==='roles');
    assert.equal(await admin.getByRole('region',{name:'用户组列表'}).count(),0);
    await admin.reload();
    const groupEditor=admin.getByRole('tabpanel',{name:'角色',exact:true});
    await groupEditor.getByRole('row').filter({hasText:'监控文档只读'}).waitFor();
    await groupEditor.getByText('第 1 页 · 本页 1 条',{exact:true}).waitFor();
    const groupRoleOptions={account:'a/research',target:{kind:'projects',ids:[project]},kind:'role',for_group:true,group:group.id,query:'监控文档只读',limit:15};
    const groupCandidates=await api(admin,'/scoped/grant-options-page',groupRoleOptions);
    assert.equal(groupCandidates.status,200);
    assert.equal(groupCandidates.data.items.length,0,'already attached role must not be listed again');
    await groupEditor.getByRole('button',{name:'撤销角色 监控文档只读',exact:true}).click();
    await admin.getByRole('button',{name:'确定',exact:true}).click();
    await groupEditor.getByText('第 1 页 · 本页 0 条',{exact:true}).waitFor();
    await grantRole('group');
    assert.ok(groupEditorRequests.includes('/api/scoped/grants-page')&&groupEditorRequests.includes('/api/scoped/grant-options-page'));
    assert.ok(!groupEditorRequests.some(p=>p.startsWith('/api/scoped/catalog/')),JSON.stringify(groupEditorRequests));
    admin.off('request',captureGroupEditor);
    await admin.getByRole('link',{name:/返回用户组列表/}).click();
    await admin.getByRole('link',{name:'monitor-readers',exact:true}).click();
    await admin.waitForURL(u=>u.pathname.endsWith('/groups/actions')&&u.searchParams.get('action')==='members');
    const groupDetail=admin.getByTestId('iam-operation');
    await groupDetail.getByRole('region',{name:'用户组成员'}).getByText('monitor-reader',{exact:true}).waitFor();
    const detailMembers=groupDetail.getByRole('region',{name:'用户组成员'});
    const memberData=await api(admin,'/scoped/group-members-page',{scope:project,group:group.id,limit:30});
    assert.equal(memberData.data.group.code,'monitor-readers');
    assert.match(memberData.data.group.created_at,/^\d{4}-\d{2}-\d{2} /);
    assert.equal(memberData.data.items.length,2);
    assert.ok(memberData.data.items.every(row=>/^\d{4}-\d{2}-\d{2} /.test(row.added_at)));
    await groupDetail.screenshot({path:path.join(out,'IAM-用户组详情.png'),animations:'disabled'});
    const mixed=await api(admin,'/scoped/changes',{expected_revision:memberData.data.revision,
      change:{kind:'remove_group_members',group:group.id,users:[memberData.data.items[0].id,'missing-fixture-user']}});
    assert.equal(mixed.status,404);
    assert.equal((await api(guest,'/scoped/changes',{expected_revision:memberData.data.revision,
      change:{kind:'remove_group_members',group:group.id,users:memberData.data.items.map(x=>x.id)}})).status,403);
    assert.equal((await api(admin,'/scoped/group-members-page',{scope:project,group:group.id,limit:30})).data.items.length,2);
    for(const username of ['monitor-reader','gaoyan']){
      await detailMembers.getByRole('row').filter({hasText:username}).locator('label').click();
    }
    await detailMembers.getByText('已选 2 条',{exact:true}).waitFor();
    await detailMembers.getByRole('button',{name:'移出用户',exact:true}).click();
    const bulkDialog=admin.getByRole('dialog',{name:'批量移出用户'});
    await bulkDialog.getByText('将移出 2 名用户：',{exact:true}).waitFor();
    await bulkDialog.screenshot({path:path.join(out,'IAM-批量移出确认.png'),animations:'disabled'});
    await bulkDialog.getByRole('button',{name:'取消',exact:true}).click();
    await bulkDialog.waitFor({state:'hidden'});
    assert.equal((await api(admin,'/scoped/group-members-page',{scope:project,group:group.id,limit:30})).data.revision,memberData.data.revision);
    await detailMembers.getByRole('button',{name:'移出用户',exact:true}).click();
    await bulkDialog.getByRole('button',{name:'确认移除',exact:true}).click();
    await bulkDialog.waitFor({state:'hidden'});
    await detailMembers.getByText('暂无匹配组员',{exact:true}).waitFor();
    const detailUrl=admin.url();
    await detailMembers.getByRole('button',{name:'添加用户',exact:true}).click();
    await addToGroup.getByRole('region',{name:'候选用户'}).getByRole('row').filter({hasText:'monitor-reader'}).locator('label').click();
    await addToGroup.getByRole('button',{name:'确定',exact:true}).click();
    await addToGroup.waitFor({state:'hidden'});
    await detailMembers.getByText('monitor-reader',{exact:true}).waitFor();
    assert.equal(admin.url(),detailUrl);
    await detailMembers.getByRole('button',{name:'添加用户',exact:true}).click();
    await addToGroup.getByRole('complementary',{name:'已选用户'}).getByText('已选 0 项 / 200 项',{exact:true}).waitFor();
    const reopened=addToGroup.getByRole('region',{name:'候选用户'});
    await reopened.getByRole('row').filter({hasText:'gaoyan'}).waitFor();
    assert.equal(await reopened.getByText('monitor-reader',{exact:true}).count(),0);
    await admin.screenshot({path:path.join(out,'IAM-详情添加用户.png'),animations:'disabled'});
    await addToGroup.getByRole('button',{name:'取消',exact:true}).click();
    await addToGroup.waitFor({state:'hidden'});


    await groupDetail.getByRole('tab',{name:'角色',exact:true}).click();
    await admin.waitForURL(u=>u.searchParams.get('detail_tab')==='roles');
    await admin.reload();
    await groupDetail.getByRole('link',{name:'监控文档只读',exact:true}).waitFor();
    const permissions=groupDetail.getByRole('region',{name:'授权绑定列表'});
    const groupPermissionUrl=admin.url();
    const preview=permissions.getByRole('region',{name:'角色关联策略 监控文档只读'});
    assert.equal(await preview.count(),0);
    await permissions.getByRole('button',{name:'关联策略 监控文档只读'}).click();
    await preview.getByRole('button',{name:/查看策略详情/}).first().click();
    const policyDialog=admin.getByRole('dialog',{name:/策略详情/});
    await policyDialog.getByRole('tab',{name:'策略 JSON'}).waitFor();
    const jsonPreview=policyDialog.getByLabel('策略 JSON 文档');
    await jsonPreview.getByText('"docs:Get"',{exact:true}).first().waitFor();
    const visibleJson=await jsonPreview.textContent();
    assert.ok([JSON.parse(visibleJson).Statement[0].Action].flat().includes('docs:Get'));
    const syntaxColors=await jsonPreview.evaluate(el=>[
      '.iam-json-key','.iam-json-string','.iam-json-punctuation',
    ].map(selector=>getComputedStyle(el.querySelector(selector)).color));
    assert.equal(new Set(syntaxColors).size,3);
    await policyDialog.screenshot({path:path.join(out,'IAM-用户组权限-策略JSON.png'),animations:'disabled'});
    await policyDialog.getByRole('tab',{name:'权限摘要'}).click();
    assert.equal(await policyDialog.getByText(/^原始 JSON/).count(),0);
    await policyDialog.getByRole('table',{name:'策略规则'}).waitFor();
    await policyDialog.screenshot({path:path.join(out,'IAM-用户组权限-权限摘要.png'),animations:'disabled'});
    await policyDialog.getByRole('button',{name:'关闭',exact:true}).click();
    await policyDialog.waitFor({state:'hidden'});
    await permissions.getByRole('button',{name:'关联策略 监控文档只读'}).click();
    await preview.waitFor({state:'hidden'});
    await permissions.getByRole('button',{name:'撤销角色 监控文档只读',exact:true}).click();
    await admin.getByRole('button',{name:'确定',exact:true}).click();
    await permissions.getByRole('link',{name:'监控文档只读',exact:true}).waitFor({state:'hidden'});
    const groupGrants=()=>api(admin,'/scoped/grants-page',{scope:project,group:group.id,limit:30});
    assert.ok(!(await groupGrants()).data.items.some(r=>r.role===role.id));
    await permissions.getByRole('button',{name:'添加权限',exact:true}).click();
    const fromDetailGrant=admin.getByRole('dialog',{name:'授予角色',exact:true});
    await fromDetailGrant.getByRole('textbox',{name:'搜索可授予角色'}).fill('监控文档只读');
    await fromDetailGrant.getByRole('row').filter({hasText:'监控文档只读'}).locator('label').click();
    await fromDetailGrant.getByRole('complementary',{name:'已选角色'}).getByText('监控文档只读',{exact:true}).waitFor();
    await admin.screenshot({path:path.join(out,'IAM-用户组添加权限.png'),animations:'disabled'});
    await fromDetailGrant.getByRole('button',{name:'确认授权',exact:true}).click();
    await fromDetailGrant.waitFor({state:'hidden'});
    await permissions.getByRole('link',{name:'监控文档只读',exact:true}).waitFor();
    assert.equal(admin.url(),groupPermissionUrl);
    assert.ok((await groupGrants()).data.items.some(r=>r.role===role.id));
    await groupDetail.getByRole('link',{name:'监控文档只读',exact:true}).click();
    await admin.getByTestId('role-policy-details').getByRole('tab',{name:'关联策略',exact:true}).waitFor();
    await admin.getByRole('link',{name:/返回用户组/}).click();
    await groupDetail.getByRole('link',{name:'监控文档只读',exact:true}).waitFor();
    await tab(admin,'用户');
    await admin.getByRole('link',{name:'管理角色 monitor-reader',exact:true}).click();
    await admin.waitForURL(u=>u.pathname==='/users/permissions'&&u.searchParams.has('user'));
    await grantRole('user');
    assert.equal(await admin.getByRole('navigation',{name:'管理工作区'}).getByRole('link',{name:'资源',exact:true}).count(),0);
    // Publish trusted test resources after the policy already exists. The
    // unknown ARN in the policy is not registered and still fails closed.
    for(const [id,name] of [[allowed,'监控报表'],[denied,'内部文档']]){
      const state=await api(admin,'/session');
      const published=await api(admin,'/scoped/changes',{expected_revision:state.data.revision,
        change:{kind:'resource',scope:project,id,name,resource_type:'object'}});
      assert.equal(published.status,201);
    }
    await admin.reload();
    await tab(admin,'用户');
    async function checkPlainText(entry){
      await entry.waitFor();
      await admin.mouse.move(0,0);
      const style=el=>{
        const s=getComputedStyle(el);
        return [s.textDecorationLine,s.color,s.backgroundColor,s.borderTopWidth,s.boxShadow,s.fontWeight,s.transform];
      };
      const before=await entry.evaluate(style);
      await entry.hover();
      assert.deepEqual(await entry.evaluate(style),before);
      assert.equal(before[0],'none');
      assert.equal(before[2],'rgba(0, 0, 0, 0)');
      assert.equal(before[3],'0px');
    }
    const userName=admin.locator('.iam-members-table tbody tr')
      .filter({has:admin.getByText('monitor-reader',{exact:true})}).locator('.iam-members-name a');
    await checkPlainText(userName);
    await userName.click();
    const panel=admin.getByTestId('permission-summary');
    const detailsTabs=panel.getByRole('tab');
    assert.deepEqual(await detailsTabs.allTextContents(),['角色','用户组']);
    assert.equal(await panel.getByRole('tab',{name:'角色',exact:true}).getAttribute('aria-selected'),'true');
    const firstPanel=panel.getByRole('tabpanel');
    await firstPanel.getByRole('heading',{name:'关联角色',exact:true}).waitFor();
    await firstPanel.getByRole('link',{name:'监控文档只读',exact:true}).first().waitFor();

    await panel.getByText('用户授权',{exact:true}).first().waitFor();
    assert.equal(await panel.getByText(/数据版本/).count(),0);
    await panel.getByText('用户组授权',{exact:true}).waitFor();
    assert.equal(await panel.getByText('监控文档规则',{exact:true}).count(),0); // Loaded only when opening the role.
    await admin.screenshot({path:path.join(out,'01-用户权限明细.png'),animations:'disabled'});
    const currentDetail=new URL(admin.url());
    assert.match(currentDetail.pathname,/\/users\/permissions$/);
    assert.equal(urlScope(currentDetail),project);
    const roleRow=panel.getByRole('row').filter({hasText:'用户授权'}).filter({hasText:'监控文档只读'});
    assert.equal(await roleRow.getByRole('button',{name:/查看策略/}).count(),0);
    const roleName=roleRow.getByRole('link',{name:'监控文档只读',exact:true});
    await checkPlainText(roleName);
    await roleName.focus();
    await roleName.press('Enter');
    await admin.waitForURL(u=>u.pathname.endsWith('/roles/actions')&&u.searchParams.get('from_user'));
    assert.equal(await admin.getByRole('dialog').count(),0);
    const roleDetail=admin.getByTestId('role-policy-details');
    const policyName=roleDetail.getByRole('link',{name:'查看策略 监控文档规则',exact:true});
    assert.equal(await policyName.textContent(),'监控文档规则');
    assert.equal(await roleDetail.getByRole('columnheader',{name:'操作',exact:true}).count(),1);
    await checkPlainText(policyName);
    await policyName.click();
    const details=admin.getByTestId('policy-details');
    await details.getByRole('table',{name:'策略规则'}).waitFor();
    await details.getByRole('tab',{name:'策略 JSON',exact:true}).click();
    await details.getByLabel('策略 JSON 文档').locator('.iam-json-key').first().waitFor();
    await admin.screenshot({path:path.join(out,'acloud-iam-role-policy-page.png'),animations:'disabled'});
    await admin.getByRole('link',{name:'返回角色详情',exact:true}).click();
    await admin.getByRole('link',{name:/返回用户权限/}).click();
    await admin.waitForURL(u=>u.pathname===currentDetail.pathname);
    assert.equal(await panel.getByRole('tab',{name:'角色',exact:true}).getAttribute('aria-selected'),'true');
    await panel.getByRole('tab',{name:'用户组',exact:true}).click();
    await panel.getByRole('tabpanel').getByRole('link',{name:'监控读者组',exact:true}).click();
    await admin.getByTestId('iam-operation').getByText('monitor-reader',{exact:true}).waitFor();
    await admin.getByRole('link',{name:'返回用户权限',exact:true}).click();
    await panel.getByRole('tabpanel').getByRole('heading',{name:'所属用户组',exact:true}).waitFor();
    await panel.getByRole('link',{name:'返回用户列表',exact:true}).click();
    await userName.waitFor();
    await admin.goBack();
    await panel.getByRole('tabpanel').getByRole('heading',{name:'所属用户组',exact:true}).waitFor();
    console.log('Master-compatible user details: policy provenance, group links and refresh/return verified');

    assert.equal((await api(guest,'/session')).data.user.id,userBefore.data.user.id);
    const decisions=await api(guest,'/scoped/check',{action:'docs:Get',resources:[allowed,denied,missing]});
    assert.equal(decisions.status,200);
    assert.deepEqual(decisions.data.checks.map(item=>item.decision),['allow','explicit_deny','implicit_deny']);
    console.log('New user login and all three decisions verified through the diagnostic API');
    assert.equal((await api(guest,'/scoped/user-permissions-page',{user:'gaoyan',scope:project,collection:'roles'})).status,403);
    // The guest need not be able to list all workspace users to open their
    // own user page. Exercise the canonical self detail at the granted scope.
    await guest.goto(iam.origin+'/users/permissions?'+new URLSearchParams({scope:project,user:userBefore.data.user.id}));
    await guest.getByTestId('permission-summary').getByText('用户组授权',{exact:true}).waitFor();

    const roleRevision=(await api(admin,'/session')).data.revision;
    const beforeLinks=await grantLinks();
    assert.equal(beforeLinks.filter(x=>x[2]===role.id).length,2);
    const denyChange=await api(guest,'/scoped/changes',{expected_revision:roleRevision,
      change:{kind:'role_policies',role:role.id,policies:[]}});
    assert.equal(denyChange.status,403);
    const invalidChange=await api(admin,'/scoped/changes',{expected_revision:roleRevision,
      change:{kind:'role_policies',role:role.id,policies:['a/other/private-policy']}});
    assert.equal(invalidChange.status,403);
    assert.deepEqual(await policyLinks(role.id),[policyId]);

    await tab(admin,'角色');
    const openRole=async()=>{
      await admin.getByRole('button',{name:'管理策略 监控文档只读',exact:true}).click();
      return admin.getByTestId('manage-relation-role');
    };
    let edit=await openRole();
    await admin.screenshot({path:path.join(out,'08-角色管理策略.png'),animations:'disabled'});
    const removePolicy=edit.getByRole('button',{name:'解除关联 监控文档规则',exact:true});
    await removePolicy.click();
    await admin.getByRole('dialog',{name:'确认策略关联变更'}).getByRole('button',{name:'确认变更',exact:true}).click();
    await removePolicy.waitFor({state:'hidden'});
    await admin.getByRole('link',{name:'返回角色列表',exact:true}).click();
    await edit.waitFor({state:'hidden'});
    assert.deepEqual(await policyLinks(role.id),[]);
    assert.deepEqual(await grantLinks(),beforeLinks);
    assert.equal((await api(guest,'/scoped/check',{action:'docs:Get',resources:[allowed]})).data.checks[0].decision,'implicit_deny');
    const staleEdit=await api(admin,'/scoped/changes',{expected_revision:roleRevision,
      change:{kind:'role_policies',role:role.id,policies:[policyId]}});
    assert.equal(staleEdit.status,409);
    edit=await openRole();
    await edit.getByRole('button',{name:'关联策略',exact:true}).click();
    await admin.getByRole('dialog',{name:'关联策略',exact:true}).getByTestId('edit-role-policies').click();
    await admin.getByRole('option',{name:/监控文档规则/}).click();
    await admin.keyboard.press('Escape');
    await admin.getByRole('dialog',{name:'关联策略',exact:true}).getByRole('button',{name:'预览关联',exact:true}).click();
    await admin.getByRole('dialog',{name:'确认策略关联变更'}).getByRole('button',{name:'确认变更',exact:true}).click();
    await edit.getByRole('button',{name:'解除关联 监控文档规则',exact:true}).waitFor();
    await admin.getByRole('link',{name:'返回角色列表',exact:true}).click();
    await edit.waitFor({state:'hidden'});
    assert.equal((await api(guest,'/scoped/check',{action:'docs:Get',resources:[allowed]})).data.checks[0].decision,'allow');
    console.log('Existing role: detach/attach policy through the UI, grant IDs preserved, stale/unauthorized edits rejected.');

    const revokeRole=async (tabName,kind,subject)=>{
      await tab(admin,tabName);
      if(kind==='group')await openGroupAction('管理角色');
      else await admin.getByRole('link',{name:'管理角色 '+subject,exact:true}).click();
      const editor=kind==='group'?admin.getByRole('tabpanel',{name:'角色',exact:true}):admin.getByTestId('permission-summary');
      const action=editor.getByRole('button',{name:kind==='group'?'撤销角色 监控文档只读':'撤销授权 监控文档只读',exact:true});
      await action.click();
      await admin.getByRole('button',{name:kind==='group'?'确定':'确认撤销',exact:true}).click();
      await action.waitFor({state:'hidden'});
    };
    await revokeRole('用户','user','monitor-reader');
    assert.equal((await api(guest,'/scoped/check',{action:'docs:Get',resources:[allowed]})).data.checks[0].decision,'allow');
    await revokeRole('用户组','group','监控读者组');
    const after=await api(guest,'/scoped/check',{action:'docs:Get',resources:[allowed]});
    assert.deepEqual(after.data.checks.map(x=>x.decision),['implicit_deny']);
    const update=async(page,change,status)=>{
      const version=(await api(page,'/session')).data.revision;
      const reply=await api(page,'/scoped/changes',{expected_revision:version,change});
      assert.equal(reply.status,status,JSON.stringify(reply.data));
      return version;
    };
    await update(admin,{kind:'grant',scope:project,subject_kind:'user',subject:'monitor-reader',role:role.id},201);
    const policyBefore=await object('policy',policyId);
    const document_json=JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Deny',Action:'docs:Get',Resource:allowed}]});
    const change={kind:'edit_policy',policy:policyId,name:'监控文档限制',description:'拒绝该资源',document_json};
    await update(guest,change,403);
    const failedAt=await update(admin,{...change,document_json:'{broken'},400);
    assert.equal((await api(admin,'/session')).data.revision,failedAt);
    await update(admin,{...change,policy:project+'/MissingPolicyFixture'},403);
    assert.equal((await api(admin,'/session')).data.revision,failedAt);
    assert.equal((await api(guest,'/scoped/check',{action:'docs:Get',resources:[allowed]})).data.checks[0].decision,'allow');
    await tab(admin,'策略');
    await admin.getByRole('button',{name:'编辑策略 监控文档规则',exact:true}).click();
    await admin.waitForURL(u=>u.pathname==='/policies/actions'&&u.searchParams.get('action')==='edit_policy');
    await admin.reload();
    const policyForm=admin.getByTestId('edit-policy-metadata');
    await field(policyForm,'name',change.name);
    await field(policyForm,'description',change.description);
    await policyForm.locator('textarea[name=document_json]').fill(document_json);
    await admin.screenshot({path:path.join(out,'09-编辑策略.png'),animations:'disabled'});
    await saved(policyForm);
    await admin.getByRole('row').filter({hasText:'监控文档限制'}).waitFor();
    assert.equal((await api(guest,'/scoped/check',{action:'docs:Get',resources:[allowed]})).data.checks[0].decision,'explicit_deny');
    const policyAfter=await object('policy',policyId);
    assert.equal(policyAfter.arn,policyBefore.arn);
    assert.equal(policyAfter.description,change.description);
    assert.equal(policyAfter.document,document_json);
    const goodRevision=(await api(admin,'/session')).data.revision;
    const staleDoc=await api(admin,'/scoped/changes',{expected_revision:goodRevision-1,change:{...change,document_json:policyBefore.document}});
    assert.equal(staleDoc.status,409);
    const roleChange={kind:'edit_role',role:role.id,name:'新显示名称',description:'更名不影响绑定'};
    await update(guest,roleChange,403);
    await tab(admin,'角色');
    await admin.getByRole('button',{name:'编辑角色 监控文档只读',exact:true}).click();
    const roleForm=admin.getByTestId('edit-role-metadata');
    await field(roleForm,'name',roleChange.name);
    await field(roleForm,'description',roleChange.description);
    await admin.screenshot({path:path.join(out,'10-编辑角色.png'),animations:'disabled'});
    await saved(roleForm);
    assert.equal((await object('role',role.id)).description,roleChange.description);
    assert.deepEqual(await policyLinks(role.id),[policyId]);
    assert.ok((await grantLinks()).some(([,subject,id])=>id===role.id&&subject===userBefore.data.user.id));
    assert.equal((await api(guest,'/scoped/check',{action:'docs:Get',resources:[allowed]})).data.checks[0].decision,'explicit_deny');
    await update(admin,{kind:'grant',scope:project,subject_kind:'user',subject:'monitor-reader',role:'system/builtin-project-admin'},201);
    await update(guest,{...roleChange,description:'项目管理员可编辑本项目角色'},201);
    await update(guest,{...change,description:'项目管理员可编辑本项目策略'},201);
    const beforeSystemAttempt=(await api(admin,'/session')).data.revision;
    await update(guest,{...change,policy:'system/platform-admin'},403);
    assert.equal((await api(admin,'/session')).data.revision,beforeSystemAttempt);
    console.log('Existing policy JSON updates the bound user decision; exact IDs and role links stable; stale, invalid, missing and cross-scope writes denied.');
    assert.deepEqual(err,[]);
    console.log('Browser: account → project → personal password and membership → group/role/policy grants → permissions → new user sign-in → Allow/ExplicitDeny/ImplicitDeny → revoke passed.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
