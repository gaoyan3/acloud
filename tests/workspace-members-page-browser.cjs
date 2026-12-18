const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const path=require('node:path');
const home=new URL(process.env.ACLOUD_IAM_TEST);
const iam=new URL(home);iam.hostname='iam.acloud.example.test';
const accountHost=new URL(home);accountHost.hostname='account.acloud.example.test';
const account='a/members-fixture', project=account+'/reporting', other='a/members-other';
const actionsRoute="/api/scoped/workspace-member-actions";
const route='/api/scoped/workspace-members-page';
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],
    proxy:{server:'http://127.0.0.1:'+home.port,bypass:'localhost,127.0.0.1'}});
  try{
    const ownerContext=await browser.newContext({viewport:{width:1360,height:900}});
    const owner=await ownerContext.newPage(), guest=await browser.newPage();
    owner.setDefaultTimeout(12000);
    const accountPage=await owner.context().newPage();
    const errors=[];for(const p of [owner,guest,accountPage])p.on('pageerror',e=>errors.push(e.message));
    async function request(page,url,data,status=200){
      const res=await page.evaluate(async({url,data})=>{
        const r=await fetch(url,data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json',
          ...(url==='/api/account/changes'?{'X-ACloud-Intent':'account-admin'}:{})},body:JSON.stringify(data)});
        return [r.status,await r.text()];
      },{url,data});
      assert.equal(res[0],status,url+" "+res[1]);return JSON.parse(res[1]);
    }
    async function login(page,user,password){
      await page.goto(home.href);
      await page.getByTestId('login-username').fill(user);
      await page.getByLabel('密码',{exact:true}).fill(password);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
    }
    await login(owner,'gaoyan',process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    if(process.env.ACLOUD_TEST_LIST_SCOPE_BASELINE!=='1')await request(owner,actionsRoute,{},404);
    await accountPage.goto(accountHost.href);
    const ownerSession=await request(owner,'/api/session');
    let revision=ownerSession.revision;
    async function change(change){
      const url=change.kind==='user'?'/api/account/changes':'/api/scoped/changes';
      const data=await request(change.kind==='user'?accountPage:owner,url,{expected_revision:revision,change},201);
      revision=data.revision;return data.id;
    }
    await change({kind:'account',owner_user:'gaoyan',code:'members-fixture',name:'分页账号'});
    await change({kind:'project',account,code:'reporting',name:'报表项目'});
    await change({kind:'account',owner_user:'gaoyan',code:'members-other',name:'外部账号'});
    const password=randomBytes(24).toString('base64url');
    const identities=[];
    for(let i=0;i<20;i++){
      const username='workspace-person-'+String(i).padStart(2,'0');
      const id=await change({kind:'user',username,name:'分页用户 '+i,password});
      await change({kind:'add_member',username,scope:i%2===0?project:account});
      identities.push({id,username});
    }
    await change({kind:'set_account_access',account,user:identities[0].id,disabled:true});
    const q={scope:account,limit:15};
    const grantUser=(subject,scope,role)=>change({kind:'grant',scope,role,subject_kind:'user',subject});
    for(const {id} of identities.slice(1,3))await grantUser(id,'system','system/personal-self-service');
    await grantUser(identities[1].id,account,'system/builtin-account-reader');
    await grantUser(identities[2].id,project,'system/builtin-project-reader');
    const first=await request(owner,route,q);
    assert.equal(first.items.length,15);
    assert.ok(first.next_cursor);
    const second=await request(owner,route,{...q,cursor:first.next_cursor});
    assert.equal(second.next_cursor,null);
    const ids=xs=>xs.map(r=>r.id).sort();
    const expectedIds=[ownerSession.user.id,...identities.map(row=>row.id)].sort();
    const accountRows=[...first.items,...second.items];
    assert.deepEqual(ids(accountRows),expectedIds);
    const disabled=accountRows.find(r=>r.id===identities[0].id);
    assert.deepEqual([disabled.disabled,disabled.project_only],[true,true]);
    const projectRows=(await request(owner,route,{scope:project,limit:50})).items;
    assert.ok(projectRows.some(r=>r.inherited_from_account));
    assert.ok(projectRows.some(r=>r.direct_membership));
    const deep=second.items.find(i=>i.username!=='gaoyan'&&!i.disabled);
    assert.ok(deep);
    const search=await request(owner,route,{...q,query:deep.username});
    assert.deepEqual(search.items.map(r=>r.id),[deep.id]);
    await request(owner,route,{...q,cursor:first.next_cursor,query:'bad-filter'},400);
    await request(owner,route,{...q,limit:101},400);
    await login(guest,identities[2].username,password);
    await request(guest,route,{...q,scope:account},403);
    const guestProject=await request(guest,route,{scope:project,query:identities[2].username,limit:15});
    assert.deepEqual(guestProject.items.map(user=>user.id),[identities[2].id]);
    await request(guest,route,{...q,scope:other},403);
    const denyAccountUser=identities[3];
    const denyTarget=accountRows.find(u=>u.id===denyAccountUser.id);
    assert.ok(denyTarget?.arn);
    const reader=await browser.newPage();
    reader.on('pageerror',e=>errors.push(e.message));
    await login(reader,identities[1].username,password);
    const baseline=(await request(reader,route,{scope:account,limit:50})).items;
    assert.ok(baseline.some(u=>u.id===denyAccountUser.id));
    const policy=await change({kind:'policy',scope:account,name:'禁止读取一个用户',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Deny',Action:'iam:GetUser',Resource:denyTarget.arn}],
    })});
    const role=await change({kind:'role',scope:account,name:'隐藏部分用户',policies:[policy]});
    await change({kind:'grant',scope:account,subject_kind:'user',subject:identities[1].id,role});
    const filtered=(await request(reader,route,{scope:account,limit:50})).items;
    if(process.env.ACLOUD_TEST_LIST_SCOPE_BASELINE==='1'){
      assert.deepEqual(ids(filtered),ids(baseline.filter(u=>u.id!==denyAccountUser.id)));
    }else{
      assert.deepEqual(filtered,baseline,'GetUser is not an ordinary list permission');
      assert.deepEqual((await request(reader,route,{scope:account,limit:15,query:denyAccountUser.username})).items.map(u=>u.id),[denyAccountUser.id]);
      assert.deepEqual(Object.keys(filtered[0]).sort(),['arn','direct_membership','disabled','id','inherited_from_account',
        'is_account_owner','name','project_only','username'].sort());
      const {revision}=await request(reader,route,{scope:account,limit:15});
      const submit=(page,change)=>request(page,'/api/scoped/changes',{expected_revision:revision,change},403);
      await submit(reader,{kind:'set_account_access',account,user:denyAccountUser.id,disabled:true});
      await submit(reader,{kind:'remove_account_access',account,user:denyAccountUser.id});
      await submit(guest,{kind:'remove_account_access',account:other,user:denyAccountUser.id});
      const detailBase={scope:account,collection:'roles',limit:15};
      const detail='/api/scoped/user-permissions-page';
      const detailPolicy=await change({kind:'policy',scope:account,name:'详情验证权限',document_json:JSON.stringify({
        Version:'2012-10-17',Statement:[{Effect:'Allow',Action:['iam:ViewMemberPermissions','iam:GetUser'],Resource:'*'}]
      })});
      const detailRole=await change({kind:'role',scope:account,name:'详情验证角色',policies:[detailPolicy]});
      await change({kind:'grant',scope:account,subject_kind:'user',subject:identities[1].id,role:detailRole});
      await request(reader,detail,{...detailBase,user:denyAccountUser.id},403);
      await request(reader,detail,{...detailBase,user:identities[5].id});
      await change({kind:'revoke',scope:account,subject_kind:'user',subject:identities[1].id,role:detailRole});
    }
    const filteredPages=[];
    let cursor;
    do{
      const page=await request(reader,route,{scope:account,limit:5,cursor});
      filteredPages.push(...page.items.map(row=>row.id));
      cursor=page.next_cursor;
    }while(cursor&&filteredPages.length<50);
    assert.deepEqual(filteredPages,filtered.map(row=>row.id),'ordinary pagination keeps the selected collection order');
    await change({kind:'project',account:other,code:'unrelated',name:'无关变更'});
    const livePage=await request(owner,route,{...q,cursor:first.next_cursor});
    assert.ok(livePage.revision>second.revision);
    assert.deepEqual(ids(livePage.items),ids(second.items));
    await request(owner,'/api/scoped/changes',{
      expected_revision:first.revision,change:{kind:'remove_account_access',account,user:deep.id}
    },409);

    // Selecting a role that can GetUser must not implicitly grant user directory enumeration.
    const rolePolicy=async(name,statements)=>change({kind:'policy',scope:account,name,document_json:JSON.stringify({
      Version:'2012-10-17',Statement:statements
    })});
    const getOnly=await rolePolicy('可读对象但不能列用户',[{Effect:'Allow',Action:[
      'iam:GetAccount','iam:GetProject','iam:GetUser','iam:GetGroup','iam:GetRole','iam:ListWorkspace',
      'iam:ListRoleGrants','iam:ListRoleSubjects'
    ],Resource:'*'}]);
    if(process.env.ACLOUD_TEST_LIST_SCOPE_BASELINE!=='1'){
      const listOnlyPolicy=await rolePolicy('只允许列用户',[{Effect:'Allow',Action:'iam:ListUsers',Resource:'*'}]);
      const listOnly=await change({kind:'role',scope:account,name:'只列用户角色',policies:[listOnlyPolicy]});
      await change({kind:'grant',scope:account,subject_kind:'user',subject:identities[1].id,role:listOnly});
      const selected={account,role:listOnly};
      const list=(await request(reader,route,{scope:account,limit:50,active_role:selected})).items;
      assert.deepEqual(ids(list),ids(baseline));
      assert.ok(list.every(row=>!Object.hasOwn(row,'can_set_account_access')));
      const {revision}=await request(reader,route,{scope:account,limit:15,active_role:selected});
      await request(reader,'/api/scoped/changes',{expected_revision:revision,active_role:selected,
        change:{kind:'set_account_access',account,user:denyAccountUser.id,disabled:true}},403);
      await request(reader,'/api/scoped/user-permissions-page',{
        scope:account,user:denyAccountUser.id,collection:'roles',limit:15,active_role:selected
      },403);
      const sibling=account+'/sibling',siblingOnly='workspace-sibling-person';
      await change({kind:'project',account,code:'sibling',name:'兄弟项目'});
      await change({kind:'user',username:siblingOnly,name:'其他项目的人',password});
      await change({kind:'add_member',scope:sibling,username:siblingOnly});
      const inProject=(await request(reader,route,{scope:project,limit:50,active_role:selected})).items;
      assert.ok(inProject.some(row=>row.direct_membership)&&inProject.some(row=>row.inherited_from_account));
      await request(guest,route,{scope:sibling,limit:15},403);
      assert.ok(!inProject.some(r=>r.username===siblingOnly));
      assert.ok((await request(reader,route,{scope:account,limit:50,active_role:selected})).items.some(r=>r.username===siblingOnly));
      await change({kind:'remove_member',scope:sibling,user:siblingOnly});
    }
    const limited=await change({kind:'role',scope:account,name:'不含用户列表权限',policies:[getOnly]});
    await change({kind:'grant',scope:account,subject_kind:'user',subject:identities[1].id,role:limited});
    const fixtureGroup=await change({kind:'group',scope:account,code:'user-list-test',name:'目录验证组'});
    await change({kind:'group_member',group:fixtureGroup,user:identities[3].id});
    await change({kind:'grant',scope:account,subject_kind:'user',subject:identities[3].id,role:limited});
    const active_role={account,role:limited};
    for(const workspaceScope of [account,project]){
      await request(reader,route,{scope:workspaceScope,limit:30,active_role},403);
      await request(reader,route,{scope:workspaceScope,limit:30,active_role,query:identities[3].username},403);
    }
    await request(reader,'/api/scoped/group-members-page',{scope:account,group:fixtureGroup,limit:15,active_role},403);
    const roleSubjects=await request(reader,'/api/scoped/catalog-relations-page',{
      workspace:{scope:account,active_role},kind:'role',id:limited,relation:'users',limit:15
    });
    assert.ok(roleSubjects.items.some(row=>row.id===identities[1].id),
      'ListRoleSubjects is separate from the workspace ListUsers permission');
    await reader.goto(iam.origin+'/users?'+new URLSearchParams({scope:account,role:limited}));
    await reader.getByText('当前角色没有查看此范围用户列表的权限。',{exact:true}).waitFor();
    assert.equal(await reader.locator('.iam-members-name a').count(),0);
    await reader.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-users-policy-denied.png'),animations:'disabled'});

    // An explicit ListUsers deny from any effective role wins even if
    // a stock reader is selected. Other permitted collections remain readable.
    const blockedPolicy=await rolePolicy('明确拒绝用户列表',[{Effect:'Deny',Action:'iam:ListUsers',Resource:'*'}]);
    const blockedRole=await change({kind:'role',scope:account,name:'阻止工作区用户枚举',policies:[blockedPolicy]});
    await change({kind:'grant',scope:account,subject_kind:'user',subject:identities[1].id,role:blockedRole});
    await request(reader,route,{...q},403);
    await request(reader,route,{...q,active_role:{account,role:'system/builtin-account-reader'}},403);
    await change({kind:'revoke',scope:account,subject_kind:'user',subject:identities[1].id,role:blockedRole});
    assert.ok((await request(reader,route,q)).items.length>0);
    for(const [url,payload] of [
      ['/api/scoped/groups-page',{scope:other,limit:15}],
      ['/api/scoped/catalog-page',{workspace:{scope:other},kind:'role',limit:15}],
      ['/api/scoped/catalog-page',{workspace:{scope:other},kind:'policy',limit:15}],
      ['/api/scoped/grants-page',{scope:other,limit:15}]
    ]) await request(reader,url,payload,403);
    const foreignProjects=await request(reader,'/api/scoped/projects-page',{account:other,limit:15});
    assert.deepEqual(foreignProjects.items,[]);
    assert.equal(foreignProjects.next_cursor,null);
    const collections=[
      ['/api/scoped/groups-page',{scope:account,limit:15},403],
      ['/api/scoped/catalog-page',{workspace:{scope:account},kind:'role',limit:15},403],
      ['/api/scoped/catalog-page',{workspace:{scope:account},kind:'policy',limit:15},403],
      ['/api/scoped/project-directory-page',{account,limit:15},403],
      ['/api/scoped/grants-page',{scope:account,limit:15},200]
    ];
    for(const [url,payload] of collections)assert.ok((await request(reader,url,payload)).items.length>0,url);
    const collectionPolicy=await rolePolicy('明确拒绝列表操作',[{Effect:'Deny',Action:[
      'iam:ListGroups','iam:ListRoles','iam:ListPolicies','iam:ListProjects',
      'iam:ListRoleGrants','iam:ListScopeRoleGrants'
    ],Resource:'*'}]);
    const collectionRole=await change({kind:'role',scope:account,name:'限制其他目录',policies:[collectionPolicy]});
    await change({kind:'grant',scope:account,subject_kind:'user',subject:identities[1].id,role:collectionRole});
    for(const [url,payload,status] of collections){
      const denied=await request(reader,url,payload,status);
      if(status===200){
        assert.deepEqual(denied.items,[],url);
        assert.equal(denied.next_cursor,null,url);
      }
    }
    await change({kind:'revoke',scope:account,subject_kind:'user',subject:identities[1].id,role:collectionRole});
    // Reading the collection does not grant any of its mutations.
    await reader.goto(iam.origin+'/users?'+new URLSearchParams({scope:account}));
    const readOnlyMore=reader.getByRole('button',{name:'更多操作 '+denyAccountUser.username,exact:true});
    let readPrechecks=0,readWrites=0;
    reader.on('request',r=>{
      const pathname=new URL(r.url()).pathname;
      if(pathname===actionsRoute)readPrechecks++;
      if(pathname==='/api/scoped/changes')readWrites++;
    });
    await readOnlyMore.click();
    await reader.getByText('移除账号权限',{exact:true}).click();
    const remove=reader.getByRole('dialog');
    await remove.getByRole('button',{name:'取消',exact:true}).click();
    assert.equal(readWrites,0);
    assert.equal(readPrechecks,0);
    await readOnlyMore.click();
    await reader.getByText('移除账号权限',{exact:true}).click();
    const refused=reader.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
    await remove.getByRole('button',{name:'确认',exact:true}).click();
    assert.equal((await refused).status(),403);
    await remove.getByRole('alert').waitFor();
    assert.equal(readWrites,1);
    assert.equal(readPrechecks,0);
    await remove.getByRole('button',{name:'取消',exact:true}).click();
    assert.ok((await request(owner,route,{scope:account,limit:15,query:denyAccountUser.username})).items.some(row=>row.id===denyAccountUser.id));
    console.log('List Policy checks: GetUser alone cannot list; explicit list deny survives role selection; HTTP, browser, group membership and role relation guards; same-account specific Policy denies and cross-account scope denial for groups, roles, policies, projects and grants.');

    let catalogs=0;
    owner.on('request',r=>{if(r.url().includes('/api/scoped/catalog/'))catalogs++;});
    await owner.goto(iam.origin+'/users?'+new URLSearchParams({scope:account}));
    await owner.getByRole('heading',{name:'用户',exact:true}).waitFor();
    await owner.getByText('第 1 页 · 本页 21 条').waitFor();
    assert.equal(await owner.getByRole('button',{name:'下一页',exact:true}).isDisabled(),true);
    await owner.getByText('30 条 / 页',{exact:true}).click();
    await owner.getByRole('option',{name:'15 条 / 页',exact:true}).click();
    await owner.getByText('第 1 页 · 本页 15 条').waitFor();
    await owner.getByRole('button',{name:'下一页',exact:true}).click();
    await owner.getByRole('row').filter({hasText:deep.username}).waitFor();
    const rows=owner.getByRole('row').filter({has:owner.locator('.iam-members-name a')});
    const deepRow=rows.filter({hasText:deep.username});
    const userLink=deepRow.locator('.iam-members-name').getByRole('link',{name:deep.name,exact:true});
    assert.equal(await deepRow.getByRole('link').count(),2);
    assert.equal(new URL(await userLink.getAttribute('href'),iam.origin).searchParams.get('user'),deep.id);
    assert.equal(await deepRow.getByRole('link',{name:'管理角色 '+deep.username,exact:true}).getAttribute('href'),await userLink.getAttribute('href'));
    const rowHeights=await rows.evaluateAll(elements=>elements.map(e=>e.getBoundingClientRect().height));
    assert.ok(rowHeights.length>=2&&rowHeights.every(n=>n>=44&&n<=52),JSON.stringify(rowHeights));
    const toolbar=owner.getByRole('navigation',{name:'工作区用户分页'});
    const next=toolbar.getByRole('button',{name:'下一页'});
    const summary=toolbar.getByText('第 2 页',{exact:false});
    assert.ok((await summary.boundingBox()).x<(await next.boundingBox()).x);
    await owner.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-users-arco.png'),animations:'disabled'});
    let openedActions=0;
    owner.on('request',r=>{if(new URL(r.url()).pathname===actionsRoute)openedActions++;});
    const more=owner.getByRole('button',{name:'更多操作 '+deep.username,exact:true});
    assert.equal(openedActions,0);
    await more.focus();await owner.keyboard.press('Enter');
    await owner.getByText('禁用账号访问',{exact:true}).waitFor();
    assert.equal(openedActions,0,'opening the menu must not precheck actions');
    assert.equal(await owner.getByRole('menuitem',{name:/查看权限|查看资源名/}).count(),0);
    await owner.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-users-menu.png'),animations:'disabled'});
    await owner.keyboard.press('Escape');
    const resource=owner.getByRole('row').filter({hasText:deep.username}).getByTestId('iam-resource-name');
    assert.equal(await resource.textContent(),deep.arn);
    await resource.click();
    assert.equal(await owner.getByRole('dialog').count(),0);
    await owner.setViewportSize({width:390,height:844});
    await owner.getByRole('columnheader',{name:'登录名',exact:true}).waitFor({state:'hidden'});
    await owner.getByRole('button',{name:'更多操作 '+deep.username,exact:true}).waitFor();
    const width=await owner.evaluate(()=>({view:document.documentElement.clientWidth,document:document.documentElement.scrollWidth}));
    assert.ok(width.document<=width.view,JSON.stringify(width));
    await owner.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-users-mobile.png'),animations:'disabled'});
    await more.click();
    await owner.getByText('管理角色',{exact:true}).waitFor();
    assert.equal(await owner.getByRole('menuitem',{name:/查看权限|查看资源名/}).count(),0);
    await owner.locator('.iam-members-name').getByRole('link',{name:deep.name,exact:true}).waitFor();
    await owner.keyboard.press('Escape');
    await owner.setViewportSize({width:1360,height:900});
    await owner.getByRole('columnheader',{name:'登录名',exact:true}).waitFor();
    assert.equal(await owner.getByRole('columnheader',{name:'成员资格',exact:true}).count(),0);
    assert.equal(await owner.getByText('账号负责人',{exact:true}).count(),0);
    assert.equal(await owner.getByText('作用域管理员',{exact:true}).count(),0);
    await owner.getByRole('button',{name:'上一页',exact:true}).click();
    await owner.getByText('第 1 页 · 本页 15 条').waitFor();
    await owner.getByRole('textbox',{name:'搜索工作区用户'}).fill(deep.username);
    await owner.getByRole('button',{name:'搜索',exact:true}).click();
    await owner.getByText('第 1 页 · 本页 1 条').waitFor();
    assert.equal(catalogs,0);
    await more.click();
    await owner.getByText('禁用账号访问',{exact:true}).click();
    await owner.getByRole('dialog').getByRole('button',{name:'确认',exact:true}).click();
    await owner.getByRole('row').filter({hasText:deep.username}).getByText('已禁用',{exact:true}).waitFor();
    await more.click();
    await owner.getByText('恢复访问',{exact:true}).click();
    await owner.getByRole('dialog').getByRole('button',{name:'确定',exact:true}).click();
    await owner.getByRole('row').filter({hasText:deep.username}).getByText('正常',{exact:true}).waitFor();
    await more.click();
    await owner.getByText('移除账号权限',{exact:true}).click();
    await owner.getByRole('dialog').getByRole('button',{name:'取消',exact:true}).click();
    await owner.getByRole('row').filter({hasText:deep.username}).waitFor();
    await more.click();
    await owner.getByText('移除账号权限',{exact:true}).click();
    await owner.getByRole('dialog').getByRole('button',{name:'确认',exact:true}).click();
    await owner.getByRole('row').filter({hasText:deep.username}).waitFor({state:'hidden'});
    assert.equal(openedActions,0);
    const afterRemove=await request(owner,route,{...q,cursor:first.next_cursor});
    assert.ok(!afterRemove.items.some(u=>u.id===deep.id));
    const aligned=[];
    for(const [routePath,name] of [['users','用户'],['groups','用户组'],['roles','角色'],['policies','策略'],['projects','项目管理'],['grants','授权绑定']]){
      const visit=()=>owner.goto(iam.origin+'/'+routePath+'?'+new URLSearchParams({scope:account}));
      const routes={users:'workspace-members-page',groups:'groups-page',roles:'catalog-page',policies:'catalog-page',
        projects:'project-directory-page',grants:'grants-page'};
      const firstRequest=owner.waitForRequest(r=>new URL(r.url()).pathname==='/api/scoped/'+routes[routePath]);
      await visit();
      assert.equal((await firstRequest).postDataJSON().limit,30,routePath+' default page size');
      const panel=owner.locator('.iam-list-panel');
      const heading=owner.getByRole('heading',{name,exact:true});
      await heading.waitFor();
      await panel.getByRole('table').waitFor();
      await panel.locator('.arco-spin-loading').waitFor({state:'hidden'});
      const h=await heading.boundingBox(),card=await panel.boundingBox();
      const operation=await panel.getByRole('columnheader',{name:'操作',exact:true}).locator('.arco-table-th-item-title').boundingBox();
      assert.ok(operation&&operation.width>0,routePath+' missing operation column');
      const action=await panel.getByRole('group',{name:'列表操作',exact:true}).boundingBox();
      const controls=await panel.locator('.iam-list-controls').boundingBox();
      assert.ok(Math.abs(h.x-card.x)<=1,{routePath,h,card});
      assert.ok(Math.abs(action.x+action.width-card.x-card.width)<=1,routePath+' right edge');
      assert.ok(Math.abs((action.y+action.height/2)-(controls.y+controls.height/2))<=1,routePath+' search baseline');
      if(routePath!=='grants'&&routePath!=='groups'){
        const resource=panel.getByRole('columnheader',{name:'资源名',exact:true});
        await resource.waitFor();
        assert.equal(await panel.locator('tbody details.scope-arn').count(),0,routePath+' inline expandable ARN');
        assert.ok(await panel.locator('.iam-list-arn').evaluateAll(buttons=>buttons.every(b=>{
          const text=b.getBoundingClientRect(),cell=b.closest('td').getBoundingClientRect();
          return text.right<cell.right&&text.left>=cell.left;
        })),routePath+' ARN crosses cell boundary');
        if(routePath==='roles'){
          assert.equal(await panel.getByText('内置',{exact:true}).count(),0);
          const arn=panel.locator('.iam-list-arn').first(),fullArn=await arn.getAttribute('title');
          await arn.click();
          assert.equal(await arn.textContent(),fullArn);
          assert.equal(await owner.getByRole('dialog').count(),0);
        }
      }
      const heights=await panel.locator('tbody .arco-table-tr:not(.arco-table-empty-row)').evaluateAll(
        rows=>rows.filter(r=>r.cells.length>1).map(r=>r.getBoundingClientRect().height));
      assert.ok(heights.every(n=>n>=50&&n<=52),routePath+' row heights '+heights);
      const searchBox=await panel.locator('.iam-list-controls').getByRole('textbox').first().boundingBox();
      assert.ok(searchBox&&Math.abs(controls.x-card.x)<=1&&searchBox.x>=controls.x,routePath+' search controls align with the table');
      aligned.push({x:card.x,right:card.x+card.width,y:card.y,titleY:h.y});
      if(['users','roles','projects'].includes(routePath)){
        await owner.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-aligned-'+routePath+'.png'),animations:'disabled'});
      }
      await owner.setViewportSize({width:390,height:844});
      assert.ok(await owner.evaluate(()=>document.documentElement.scrollWidth<=document.documentElement.clientWidth),routePath+' mobile page overflow');
      const mobileH=await heading.boundingBox(),mobileCard=await panel.boundingBox();
      assert.ok(Math.abs(mobileH.x-mobileCard.x)<=1,routePath+' mobile left edge');
      if(routePath==='users'){
        await owner.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-aligned-mobile.png'),animations:'disabled'});
      }
      await owner.setViewportSize({width:1360,height:900});
    }
    assert.ok(aligned.every(a=>['x','right','titleY'].every(k=>Math.abs(a[k]-aligned[0][k])<=1)),JSON.stringify(aligned));
    console.log('All six main IAM list routes share the same heading and table edges; 390px layout has no document overflow.');
    assert.deepEqual(errors,[]);
    const bytes=x=>Buffer.byteLength(JSON.stringify(x));
    console.log('Workspace members response bytes: first page '+bytes(first)+', second page '+bytes(second));
    console.log('IAM workspace members: '+expectedIds.length+' rows match the fixture; 15 + '+second.items.length+', deep server search, implicit account and cross-tenant isolation, project direct/inherited roles, explicit deny, suspension and zero full-catalog table requests.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
