const {urlScope}=require('./workspace-url-fixture.cjs');
const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const path=require('node:path');
const fs=require('node:fs');
const home=new URL(process.env.ACLOUD_IAM_TEST);
const iam=new URL(home);iam.hostname='iam.acloud.example.test';
const account='a/page-fixture', project=account+'/reporting';
const names=i=>'分页角色 '+String(i).padStart(2,'0');
const route='/api/scoped/grants-page';
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],
    proxy:{server:'http://127.0.0.1:'+home.port,bypass:'localhost,127.0.0.1'}});
  try{
    const page=await browser.newPage();
    const errors=[];page.on('pageerror',e=>errors.push(e.message));
    async function request(url,data,status=200){
      const res=await page.evaluate(async({url,data})=>{
        const r=await fetch(url,data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
        return [r.status,await r.text()];
      },{url,data});
      assert.equal(res[0],status,res[1]);return JSON.parse(res[1]);
    }
    await page.goto(home.href);
    await page.getByTestId('login-username').fill('gaoyan');
    await page.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    await page.getByTestId('login-submit').click();
    await page.getByTestId('home-iam').waitFor();
    const session=await request('/api/session');
    let revision=session.revision;
    async function change(change){
      const data=await request('/api/scoped/changes',{expected_revision:revision,change},201);
      revision=data.revision;return data.id;
    }
    await change({kind:'account',owner_user:'gaoyan',code:'page-fixture',name:'分页账号'});
    await change({kind:'project',account,code:'reporting',name:'报表项目'});
    const roles=[];
    for(let i=0;i<21;i++){
      const role=await change({kind:'role',scope:project,name:names(i),policies:[]});
      roles.push(role);
      await change({kind:'grant',scope:project,subject_kind:'user',subject:'gaoyan',role});
    }
    const q={scope:account,all_projects:true,limit:15};
    const first=await request(route,q);
    assert.equal(first.items.length,15);
    assert.ok(first.next_cursor);
    const second=await request(route,{...q,cursor:first.next_cursor});
    assert.equal(second.next_cursor,null);
    const keys=xs=>xs.map(r=>[r.scope,r.kind,r.subject,r.role].join('|')).sort();
    const expected=roles.map(role=>({scope:project,kind:'user',subject:session.user.id,role}));
    assert.deepEqual(keys([...first.items,...second.items]),keys(expected));
    const later=second.items.find(r=>roles.includes(r.role));
    assert.ok(later);
    const search=await request(route,{...q,query:later.role_name});
    assert.deepEqual(search.items.map(r=>r.role),[later.role]);
    await request(route,{...q,cursor:first.next_cursor,query:'different'},400);
    await request(route,{...q,limit:101},400);
    await change({kind:'account',owner_user:'gaoyan',code:'unrelated-writer',name:'其他账号'});
    const afterWrite=await request(route,{...q,cursor:first.next_cursor});
    assert.ok(afterWrite.revision>second.revision);
    assert.deepEqual(keys(afterWrite.items),keys(second.items));

    let fullRequests=0;
    const monitor=r=>{if(r.url().includes('/api/scoped/catalog/'))fullRequests++;};
    page.on('request',monitor);
    await page.goto(iam.origin+'/grants?'+new URLSearchParams({scope:account}));
    await page.getByRole('heading',{name:'授权绑定',exact:true}).waitFor();
    await page.getByText('30 条 / 页',{exact:true}).click();
    await page.getByRole('option',{name:'15 条 / 页',exact:true}).click();
    await page.getByText('第 1 页 · 本页 15 条').waitFor();
    await page.getByRole('button',{name:'下一页'}).click();
    await page.getByText(later.role_name,{exact:true}).waitFor();
    await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-grants-backend-page.png'),fullPage:true});
    await page.getByRole('button',{name:'上一页'}).click();
    await page.getByText('第 1 页 · 本页 15 条').waitFor();
    await page.getByRole('textbox',{name:'搜索授权绑定'}).fill(later.role_name);
    await page.getByRole('button',{name:'搜索',exact:true}).click();
    await page.getByText('第 1 页 · 本页 1 条').waitFor();
    assert.equal(fullRequests,0);
    page.off('request',monitor);
    await change({kind:'revoke',scope:later.scope,subject_kind:later.kind,subject:later.subject,role:later.role});
    const afterRevoke=await request(route,{...q,cursor:first.next_cursor});
    assert.ok(!afterRevoke.items.some(r=>r.role===later.role));
    assert.equal((await request(route,{...q,query:later.role_name})).items.length,0);
    for(let i=0;i<16;i++){
      await change({kind:'project',account,code:'paging-'+String(i).padStart(2,'0'),name:'项目分页 '+i});
    }
    const pq={account,limit:5};
    const p1=await request('/api/scoped/projects-page',pq);
    assert.equal(p1.items[0].is_default,true);
    assert.equal(p1.items.length,5);
    const p2=await request('/api/scoped/projects-page',{...pq,cursor:p1.next_cursor});
    assert.equal(p2.items.length,5);
    assert.ok(!p2.items.some(r=>p1.items.some(l=>l.id===r.id)));
    await page.goto(iam.origin+'/projects?'+new URLSearchParams({scope:account}));
    await page.getByRole('heading',{name:'项目管理',exact:true}).waitFor();
    await page.getByText('30 条 / 页',{exact:true}).click();
    await page.getByRole('option',{name:'15 条 / 页',exact:true}).click();
    await page.getByRole('button',{name:'下一页'}).click();
    await page.getByText(/^第 2 页 · 本页 [0-9]+ 条$/).waitFor();
    const searchRequest=page.waitForResponse(r=>r.url().endsWith('/api/scoped/project-directory-page')
      &&r.request().postDataJSON()?.query==='paging-15'&&r.status()===200);
    await page.getByRole('textbox',{name:'搜索项目'}).fill('paging-15');
    await searchRequest;
    await page.getByText('第 1 页 · 本页 1 条',{exact:true}).waitFor();
    await page.getByRole('row').filter({hasText:'paging-15'}).waitFor();
    assert.equal(await page.locator('tbody tr').count(),1);
    assert.deepEqual(errors,[]);
    console.log('IAM project paging: default first, cursor pages differ, deep server search resets to one visible result.');
    for(let i=0;i<17;i++){
      await change({kind:'group',scope:project,code:'grp-'+String(i).padStart(2,'0'),name:'用户组 '+i,description:'列表测试'});
    }
    const groups=await request('/api/scoped/groups-page',{scope:account,all_projects:true,limit:15});
    assert.equal(groups.items.length,15);
    assert.ok(groups.next_cursor);
    const groups2=await request('/api/scoped/groups-page',{scope:account,all_projects:true,limit:15,cursor:groups.next_cursor});
    assert.deepEqual(groups2.items.map(r=>r.code),['grp-15','grp-16']);
    page.on('request',monitor);
    await page.goto(iam.origin+'/groups?'+new URLSearchParams({scope:account}));
    await page.getByRole('heading',{name:'用户组',exact:true}).waitFor();
    await page.getByText('30 条 / 页',{exact:true}).click();
    await page.getByRole('option',{name:'15 条 / 页',exact:true}).click();
    await page.getByRole('button',{name:'下一页',exact:true}).click();
    await page.getByRole('row').filter({hasText:'grp-16'}).waitFor();
    const groupSearch=page.waitForResponse(r=>r.url().endsWith('/api/scoped/groups-page')
      &&r.request().postDataJSON()?.query==='grp-16'&&r.status()===200);
    await page.getByRole('textbox',{name:'搜索用户组'}).fill('grp-16');
    const groupSearchResult=await groupSearch;
    assert.equal(groupSearchResult.request().postDataJSON().cursor,null);
    assert.deepEqual((await groupSearchResult.json()).items.map(r=>r.code),['grp-16']);
    await page.getByRole('row').filter({hasText:'grp-15'}).waitFor({state:'detached'});
    assert.equal(fullRequests,0);
    page.off('request',monitor);
    console.log('IAM group directory: 17 rows as 15+2, search by code beyond first page and no legacy catalogue request.');
    const ancestorGroup=await change({kind:'group',scope:account,code:'ancestor',name:'账号用户组不应出现'});
    const sibling=account+'/paging-00';
    await change({kind:'group',scope:sibling,code:'sibling',name:'兄弟项目用户组不应出现'});
    const doc={Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'docs:Get',Resource:'*'}]};
    const policy=async(scope,name,reusable=false)=>await change({kind:'policy',scope,name,reusable,document_json:JSON.stringify(doc)});
    const parentPolicy=await policy(account,'账号策略不应出现',true);
    const desiredPolicy=await policy(project,'报表读取策略');
    await policy(sibling,'兄弟策略不应出现');
    const parentRole=await change({kind:'role',scope:account,name:'账号角色不应出现',reusable:true,policies:[parentPolicy]});
    const detailedRole=await change({kind:'role',scope:project,name:'报表操作角色',policies:[desiredPolicy]});
    await change({kind:'role',scope:sibling,name:'兄弟角色不应出现',policies:[]});
    const groupRequest={scope:project,limit:15};
    const groupOwned=await request('/api/scoped/groups-page',{...groupRequest,project_only:true});
    assert.equal(groupOwned.items.length,15);
    assert.ok(groupOwned.items.every(g=>g.owner===project));
    await request('/api/scoped/groups-page',{...groupRequest,cursor:groupOwned.next_cursor},400);
    assert.ok((await request('/api/scoped/groups-page',{...groupRequest,limit:100})).items.some(g=>g.id===ancestorGroup));
    const workspace={scope:project,all_projects:false};
    const cat=body=>request('/api/scoped/catalog-page',{workspace,limit:100,...body});
    for(const [kind,own,parent] of [['role',detailedRole,parentRole],['policy',desiredPolicy,parentPolicy]]){
      assert.ok((await cat({kind})).items.some(x=>x.id===parent));
      const data=await cat({kind,project_only:true});
      assert.ok(data.items.some(x=>x.id===own));
      assert.ok(data.items.every(x=>x.owner===project));
    }
    await request('/api/scoped/catalog-page',{workspace:{scope:account},kind:'role',limit:15,project_only:true},400);
    await request('/api/scoped/groups-page',{scope:account,limit:15,project_only:true},400);
    const narrowed={account,role:'system/builtin-account-reader'};
    await change({kind:'grant',scope:account,subject_kind:'user',subject:'gaoyan',role:narrowed.role});
    for(const kind of ['role','policy']){
      const result=await cat({kind,workspace:{...workspace,active_role:narrowed},project_only:true});
      assert.ok(result.items.length>0&&result.items.every(x=>x.owner===project));
    }
    await request('/api/scoped/catalog-page',{workspace:{...workspace,active_role:{account,role:'system/unassigned'}},kind:'role',limit:15,project_only:true},403);
    await request('/api/scoped/groups-page',{...groupRequest,active_role:narrowed,project_only:true});
    await request('/api/scoped/groups-page',{...groupRequest,active_role:{account,role:'system/unassigned'},project_only:true},403);
    const onlyObjects=await change({kind:'policy',scope:project,name:'仅对象读取',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Allow',Action:['iam:ListWorkspace','iam:GetGroup','iam:GetRole','iam:GetPolicy'],Resource:'*'}
      ]})});
    const noProject=await change({kind:'role',scope:project,name:'无查看项目权限',policies:[onlyObjects]});
    await change({kind:'grant',scope:project,subject_kind:'user',subject:'gaoyan',role:noProject});
    const noProjectSelection={account,role:noProject};
    await request('/api/scoped/catalog-page',{workspace:{...workspace,active_role:noProjectSelection},
      kind:'role',limit:15,project_only:true},403);
    await request('/api/scoped/groups-page',{...groupRequest,active_role:noProjectSelection,project_only:true},403);
    const projectDetailRequests=[];
    const watchProject=r=>{if(r.method()==='POST'&&/\/(?:groups-page|catalog-page)$/.test(r.url()))if(!r.postDataJSON()?.linked_role)projectDetailRequests.push(r.postDataJSON());};
    await page.goto(iam.origin+'/projects?'+new URLSearchParams({scope:account,role:narrowed.role}));
    page.on('request',watchProject);
    await page.getByRole('link',{name:'reporting',exact:true}).click();
    await page.waitForURL(u=>u.pathname==='/projects/detail/groups'&&u.searchParams.get('role')===narrowed.role);
    await page.getByRole('heading',{name:'报表项目',exact:true}).waitFor();
    await page.getByRole('row').filter({hasText:'grp-16'}).waitFor();
    assert.equal(await page.getByText('账号用户组不应出现',{exact:true}).count(),0);
    await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-project-detail-groups.png'),animations:'disabled'});
    await page.getByRole('tab',{name:'角色',exact:true}).click();
    await page.waitForURL('**/projects/detail/roles?*');
    await page.getByRole('link',{name:'报表操作角色',exact:true}).waitFor();
    await page.getByRole('button',{name:'新增授权 报表操作角色',exact:true}).waitFor();
    await page.getByRole('button',{name:'删除角色 报表操作角色',exact:true}).waitFor();
    await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-project-detail-roles.png'),animations:'disabled'});
    await page.getByRole('link',{name:'报表操作角色',exact:true}).click();
    await page.getByRole('heading',{name:'角色详情',exact:true}).waitFor();
    await page.getByRole('link',{name:'返回项目详情'}).click();
    await page.waitForURL('**/projects/detail/roles?*');
    await page.getByRole('tab',{name:'策略',exact:true}).click();
    await page.reload();
    await page.getByRole('tab',{name:'策略',exact:true,selected:true}).waitFor();
    await page.getByRole('link',{name:'查看策略 报表读取策略',exact:true}).waitFor();
    assert.equal(await page.getByText('账号策略不应出现',{exact:true}).count(),0);
    assert.ok(projectDetailRequests.length>=3&&projectDetailRequests.every(q=>
      q.project_only===true&&(q.workspace??q).scope===project));
    await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-project-detail-policies.png'),animations:'disabled'});
    await page.getByRole('link',{name:'查看策略 报表读取策略',exact:true}).click();
    await page.waitForURL(u=>u.pathname==='/policies/actions'&&u.searchParams.get('role')===narrowed.role);
    await page.getByTestId('policy-details').getByRole('heading',{name:'报表读取策略',exact:true}).waitFor();
    await page.getByRole('link',{name:'返回项目详情',exact:true}).click();
    await page.waitForURL('**/projects/detail/policies?*');
    page.off('request',watchProject);
    await page.getByRole('link',{name:'返回项目列表'}).click();
    await page.waitForURL(u=>u.pathname==='/projects'&&u.searchParams.get('role')===narrowed.role&&u.searchParams.get('project')==='');
    console.log('Project detail: 3 reloadable tabs, no sibling or inherited objects, project-bound cursor and exact active-role visibility.');
    const audit='/api/scoped/grant-audit-page';
    const firstAudit=await request(audit,{scope:project,limit:5});
    assert.equal(firstAudit.items.length,5);
    assert.ok(firstAudit.next_cursor);
    assert.ok(firstAudit.items.every(row=>row.scope===project&&row.actor_username==='gaoyan'&&
      row.role_arn.startsWith('arn:')&&row.subject_arn.startsWith('arn:')&&row.created_at.endsWith('Z')));
    const nextAudit=await request(audit,{scope:project,limit:5,cursor:firstAudit.next_cursor});
    assert.ok(nextAudit.items.every(row=>row.revision<firstAudit.items.at(-1).revision));
    const revoked=await request(audit,{scope:project,operation:'revoke',limit:30});
    assert.equal(revoked.items.length,1);
    assert.equal(revoked.items[0].role,later.role);
    const atAccount=await request(audit,{scope:account,limit:30});
    assert.equal(atAccount.items.length,1);
    assert.equal(atAccount.items[0].role,narrowed.role);
    await request(audit,{scope:project,active_role:narrowed,limit:5},403);
    await request(audit,{scope:account,limit:5,cursor:firstAudit.next_cursor},400);
    await request(audit,{scope:project,operation:'revoke',limit:5,cursor:firstAudit.next_cursor},400);
    await page.goto(iam.origin+'/grants?'+new URLSearchParams({scope:project}));
    await page.getByRole('navigation',{name:'管理工作区',exact:true}).getByRole('link',{name:'变更记录',exact:true}).click();
    await page.getByRole('heading',{name:'授权变更记录',exact:true}).waitFor();
    await page.reload();
    const history=page.getByRole('region',{name:'授权变更记录',exact:true});
    await history.getByRole('navigation',{name:'授权记录分页'}).getByText('第 1 页 · 本页 23 条',{exact:true}).waitFor();
    await history.getByRole('combobox',{name:'筛选变更类型'}).click();
    await page.getByRole('option',{name:'撤销授权',exact:true}).click();
    await history.getByRole('navigation',{name:'授权记录分页'}).getByText('第 1 页 · 本页 1 条',{exact:true}).waitFor();
    if(process.env.ACLOUD_CONSOLE_OUT)await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'IAM-授权变更记录.png'),animations:'disabled'});
    const auditActor={field:'actor',value:'gaoyan'};
    const filtered=(filter,extra={})=>request(audit,{scope:project,filter,limit:5,...extra});
    const actorPage=await filtered(auditActor);
    assert.deepEqual(actorPage.items,firstAudit.items);
    const actorNext=await filtered(auditActor,{cursor:actorPage.next_cursor});
    assert.deepEqual(actorNext.items,nextAudit.items);
    await request(audit,{scope:project,limit:5,filter:{...auditActor,value:'different'},cursor:actorPage.next_cursor},400);
    await request(audit,{scope:project,limit:5,filter:{field:'role',value:'  '}},400);
    await request(audit,{scope:project,limit:5,filter:{field:'unknown',value:'gaoyan'}},400);
    await request(audit,{scope:project,limit:5,filter:auditActor,active_role:narrowed},403);
    assert.deepEqual((await filtered({...auditActor,value:'GAOYAN'})).items,[]);
    const bySubject=await filtered({field:'subject',value:revoked.items[0].subject_arn},{operation:'revoke'});
    assert.deepEqual(bySubject.items,revoked.items);
    const byRole=await filtered({field:'role',value:revoked.items[0].role_arn},{operation:'revoke'});
    assert.deepEqual(byRole.items,revoked.items);
    assert.deepEqual((await filtered({field:'role',value:narrowed.role})).items,[],'account-only history does not appear in a project');
    assert.deepEqual((await filtered({field:'role',value:revoked.items[0].role_name+'x'},{operation:'revoke'})).items,[]);
    await history.getByRole('combobox',{name:'筛选变更类型'}).click();
    await page.getByRole('option',{name:'全部变更',exact:true}).click();
    await history.getByText('30 条 / 页',{exact:true}).click();
    await page.getByRole('option',{name:'15 条 / 页',exact:true}).click();
    await history.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();
    const visibleAudit=await request(audit,{scope:project,limit:15});
    const olderAudit=await request(audit,{scope:project,limit:15,cursor:visibleAudit.next_cursor});
    const olderRole=olderAudit.items.find(row=>roles.includes(row.role)&&
      !visibleAudit.items.some(visible=>visible.role_name===row.role_name));
    assert.ok(olderRole);
    assert.equal(await history.getByRole('button',{name:'筛选角色 '+olderRole.role_name,exact:true}).count(),0);
    const searchAudit=page.waitForResponse(r=>r.url().endsWith(audit)&&r.request().postDataJSON()?.filter?.value===olderRole.role_name);
    await history.getByRole('textbox',{name:'搜索授权变更记录'}).fill(olderRole.role_name);
    await history.getByRole('button',{name:'搜索',exact:true}).click();
    const searchAuditReply=await searchAudit;
    assert.equal(searchAuditReply.status(),200);
    assert.equal(searchAuditReply.request().postDataJSON().cursor,null);
    assert.deepEqual((await searchAuditReply.json()).items,[olderRole]);
    await history.getByText('第 1 页 · 本页 1 条',{exact:true}).waitFor();
    await history.getByRole('button',{name:'筛选角色 '+olderRole.role_name,exact:true}).waitFor();
    if(process.env.ACLOUD_CONSOLE_OUT)await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'IAM-授权变更搜索.png'),animations:'disabled'});
    console.log('Grant audit search: one filtered request finds an old role not present on the first 15-row page; exact historical actor/subject/role matching and scope/role/cursor checks.');
    const recreated=account+'/recreated';
    await change({kind:'project',account,code:'recreated',name:'重建用旧项目'});
    await change({kind:'grant',scope:recreated,subject_kind:'user',subject:'gaoyan',role:parentRole});
    await change({kind:'revoke',scope:recreated,subject_kind:'user',subject:'gaoyan',role:parentRole});
    const oldLifetime=await request(audit,{scope:recreated,limit:1});
    assert.ok(oldLifetime.next_cursor);
    await change({kind:'remove_workspace',id:recreated});
    await change({kind:'project',account,code:'recreated',name:'重建后新项目'});
    assert.deepEqual((await request(audit,{scope:recreated,limit:5})).items,[]);
    await request(audit,{scope:recreated,limit:5,cursor:oldLifetime.next_cursor},400);
    console.log('Grant audit: exact scope, immutable boundary, revision cursor, grant/revoke filter, denied selected role and reloadable browser page.');

    revision=(await request('/api/session')).revision;
    for(let i=0;i<11;i++){
      const code='zz-account-'+String(i).padStart(2,'0');
      await change({kind:'account',owner_user:'gaoyan',code,name:'切换测试 '+code});
    }
    fullRequests=0;
    page.on('request',monitor);
    await page.goto(iam.origin+'/?scope=system');
    await page.getByRole('heading',{name:'用户',exact:true}).waitFor();
    await page.getByTestId('person-menu').click();
    await page.getByTestId('open-account-picker').click();
    const picker=page.getByTestId('account-picker');
    await picker.getByRole('button',{name:'下一页',exact:true}).click();
    await picker.getByTestId('account-choice-a/zz-account-10').waitFor();
    const pSearch=page.waitForResponse(r=>r.url().endsWith('/api/scoped/workspace-accounts-page')
      &&r.request().postDataJSON()?.query==='zz-account-10'&&r.status()===200);
    await picker.getByRole('searchbox',{name:'搜索账号'}).fill('zz-account-10');
    await pSearch;
    await picker.getByText('本页 1 个账号',{exact:true}).waitFor();
    await picker.getByTestId('account-choice-a/zz-account-10').click();
    await page.waitForURL(u=>urlScope(u)==='a/zz-account-10');
    assert.equal(fullRequests,0);
    page.off('request',monitor);

    // Pin the open browser to the project before changing menu permissions.
    await page.goto(iam.origin+'/grants?'+new URLSearchParams({scope:project}));
    await page.getByRole('heading',{name:'授权绑定',exact:true}).waitFor();
    const addDeny=async(action,suffix,resource='*')=>{
      const id=await change({kind:'policy',scope:project,name:'绑定验证 '+suffix,
        document_json:JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Deny',Action:action,Resource:resource}]})});
      const role=await change({kind:'role',scope:project,name:'绑定验证 '+suffix,policies:[id]});
      const grant={scope:project,subject_kind:'user',subject:session.user.id,role};
      await change({kind:'grant',...grant});
      return grant;
    };
    await addDeny('iam:ListWorkspace','菜单');
    const probeIndex=roles.findIndex(id=>id!==later.role);
    const probeName=names(probeIndex),probeRole=roles[probeIndex];
    const probe={scope:project,limit:15,query:probeName};
    assert.deepEqual((await request(route,probe)).items.map(x=>x.role),[probeRole]);
    assert.deepEqual((await request(route,{...probe,user:session.user.id})).items.map(x=>x.role),[probeRole]);
    const exactReply=page.waitForResponse(r=>r.url().endsWith(route)&&r.request().postDataJSON()?.query===probeName);
    await page.getByRole('textbox',{name:'搜索授权绑定'}).fill(probeName);
    await page.getByRole('button',{name:'搜索',exact:true}).click();
    assert.equal((await exactReply).status(),200);
    await page.getByRole('row').filter({hasText:probeName}).waitFor();

    const itemQuery={workspace:{scope:project},kind:'role',id:probeRole};
    const roleDetail=await request('/api/scoped/catalog-item',itemQuery);
    const getDeny=await addDeny('iam:GetRole','仅角色详情',roleDetail.item.arn);
    assert.deepEqual((await request(route,probe)).items.map(x=>x.role),[probeRole]);
    assert.deepEqual((await request(route,{...probe,user:session.user.id})).items.map(x=>x.role),[probeRole]);
    await request('/api/scoped/catalog-item',itemQuery,403);
    await change({kind:'revoke',...getDeny});
    const log=process.env.ACLOUD_CONSOLE_POLICY_LOG;
    if(log){
      const measure=async limit=>{
        const offset=fs.statSync(log).size;
        const result=await request(route,{scope:project,limit});
        assert.equal(result.items.length,limit);
        assert(result.items.every(row=>!Object.hasOwn(row,'can_revoke')));
        await new Promise(resolve=>setTimeout(resolve,25));
        const events=fs.readFileSync(log).subarray(offset).toString().split('\n')
          .filter(line=>line.startsWith('{')).map(JSON.parse)
          .filter(event=>event.event==='policy_decision'&&event.username==='gaoyan');
        assert(!events.some(e=>['iam:GetRole','iam:GetUser','iam:GetGroup'].includes(e.action)));
        return {list_actions:events.filter(e=>e.action!=='iam:RevokeRole').map(e=>e.action).sort(),
          list_rpcs:new Set(events.filter(e=>e.action!=='iam:RevokeRole').map(e=>e.policy_request_id)).size,
          revoke_checks:events.filter(e=>e.action==='iam:RevokeRole').length};
      };
      const short=await measure(1),long=await measure(15);
      assert.deepEqual(short.list_actions,long.list_actions);
      assert.equal(short.list_rpcs,long.list_rpcs);
      assert.equal(long.list_rpcs,1);
      assert.deepEqual(long.list_actions,['iam:GetProject','iam:ListRoleGrants','iam:ListScopeRoleGrants']);
      assert.deepEqual([short.revoke_checks,long.revoke_checks],[0,0]);
      console.log(JSON.stringify({grant_rows:[1,15],list_actions:long.list_actions,list_rpcs:long.list_rpcs,
        revoke_checks_on_load:[short.revoke_checks,long.revoke_checks]}));
    }

    if(log){
      for(const limit of [1,15]){
        const offset=fs.statSync(log).size;
        const named=await request(route,{scope:project,user:session.user.id,limit});
        assert.equal(named.items.length,limit);
        await new Promise(resolve=>setTimeout(resolve,30));
        const events=fs.readFileSync(log).subarray(offset).toString().split('\n')
          .filter(line=>line.startsWith('{')).map(JSON.parse)
          .filter(event=>event.event==='policy_decision'&&event.username==='gaoyan');
        assert.equal(new Set(events.map(e=>e.policy_request_id)).size,1);
        assert.deepEqual(events.map(e=>e.action).sort(),
          ['iam:GetProject','iam:GetUser','iam:ListRoleGrants','iam:ListScopeRoleGrants']);
      }
      console.log('Named user grants: 1/15 rows, one batch with scoped list and exact subject read.');
    }
    const exactGroup=await change({kind:'group',scope:project,code:'named-grant-fixture',name:'精确绑定查询组'});
    const namedGroupQuery={scope:project,group:exactGroup,limit:15};
    const groupGrant={scope:project,subject_kind:'group',subject:exactGroup,role:probeRole};
    await change({kind:'grant',...groupGrant});
    const namedGroup=await request(route,namedGroupQuery);
    assert.equal(namedGroup.subject_name,'精确绑定查询组');
    assert.deepEqual(namedGroup.items.map(row=>row.role),[probeRole]);
    const groupInfo=(await request('/api/scoped/groups-page',{scope:project,query:'named-grant-fixture',limit:15}))
      .items.find(row=>row.id===exactGroup);
    assert.ok(groupInfo?.arn);
    const deniedNamed=await addDeny('iam:GetGroup','仅拒绝精确查询组',groupInfo.arn);
    await request(route,namedGroupQuery,403);
    assert.ok((await request(route,{scope:project,limit:100})).items.some(row=>row.subject===exactGroup));
    await change({kind:'revoke',...deniedNamed});
    await change({kind:'revoke',...groupGrant});
    const selfListPolicy=await change({kind:'policy',scope:project,name:'仅本人授权列表',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Allow',Action:'iam:ListRoleGrants',Resource:'*'}
      ]})});
    const selfListRole=await change({kind:'role',scope:project,name:'仅本人授权',policies:[selfListPolicy]});
    const selfBinding={scope:project,subject_kind:'user',subject:session.user.id,role:selfListRole};
    await change({kind:'grant',...selfBinding});
    const selected={account,role:selfListRole};
    const selectedPage=await request(route,{scope:project,limit:15,active_role:selected});
    assert.ok(selectedPage.items.length>0,'independently authorized project metadata is not restricted by a list-only selected role');
    assert(selectedPage.items.every(row=>row.kind==='user'&&row.subject===session.user.id));
    await request(route,{scope:project,user:session.user.id,limit:15,active_role:selected},403);
    await change({kind:'revoke',...selfBinding});
    await request(route,{scope:project,limit:15,active_role:selected},403);
    const denyList=await addDeny('iam:ListRoleGrants','列表');
    assert.deepEqual((await request(route,probe)).items,[]);
    await request(route,{...probe,user:session.user.id},403);
    assert.deepEqual((await request(route,{...q,query:probeName})).items,[]);
    await change({kind:'revoke',...denyList});
    assert.deepEqual((await request(route,probe)).items.map(x=>x.role),[probeRole]);

    const denyMetadata=await addDeny('iam:GetProject','项目名称');
    await request(route,probe,403);
    assert.deepEqual((await request(route,{...q,query:probeName})).items,[]);
    await change({kind:'revoke',...denyMetadata});
    assert.deepEqual((await request(route,{...q,query:probeName})).items.map(x=>x.role),[probeRole]);
    const revokeEndpoint='/api/scoped/grant-revoke-capability';
    await request(revokeEndpoint,{},404);
    const denyRevoke=await addDeny('iam:RevokeRole','仅拒绝单角色撤销',roleDetail.item.arn);
    const bindingRow=page.getByRole('row').filter({hasText:probeName});
    const button=bindingRow.getByRole('button',{name:'撤销 gaoyan 的 '+probeName,exact:true});
    let previews=0, writes=0;
    const changes=req=>{
      const pathname=new URL(req.url()).pathname;
      if(pathname===revokeEndpoint)previews++;
      if(pathname==='/api/scoped/changes'&&req.postDataJSON()?.change?.role===probeRole)writes++;
    };
    page.on('request',changes);
    await page.getByRole('button',{name:'刷新授权绑定',exact:true}).click();
    await button.waitFor();
    assert.equal(previews,0,'list refresh must not request action capabilities');
    const confirm=page.getByRole('button',{name:'确定',exact:true});
    await button.click();
    await confirm.waitFor();
    await page.keyboard.press('Escape');
    await confirm.waitFor({state:'hidden'});
    assert.equal(previews,0,'opening and canceling must not check capabilities');
    assert.equal(writes,0);
    await button.click();
    const rejected=page.waitForResponse(r=>r.url().endsWith('/api/scoped/changes'));
    await confirm.click();
    assert.equal((await rejected).status(),403);
    await button.waitFor();
    assert.equal(writes,1);
    assert.equal(previews,0);
    await change({kind:'revoke',...denyRevoke});
    let refreshList=page.waitForResponse(r=>r.url().endsWith(route)&&r.status()===200);
    await page.getByRole('button',{name:'刷新授权绑定',exact:true}).click();
    await refreshList;
    await button.click();
    const revokedByClick=page.waitForResponse(r=>r.url().endsWith('/api/scoped/changes')&&r.request().postDataJSON()?.change?.role===probeRole);
    await confirm.click();
    assert.equal((await revokedByClick).status(),201);
    await bindingRow.waitFor({state:'hidden'});
    assert.equal(previews,0);
    assert.equal(writes,2);
    page.off('request',changes);
    console.log('Opening and canceling make no revoke capability checks; exact submit enforces explicit Deny and same-session restored Allow.');
    console.log('Bindings use exact Policy: real browser list and exact subject unaffected by workspace menu Deny; exact ListRoleGrants and child GetProject Deny enforced, same-session revoke restores reads.');
    console.log('IAM Users entry + switch account: backend page 2 and deep search; no aggregate catalogue fetched.');
    console.log('IAM bindings backend paging: '+expected.length+' persisted fixture bindings, page 15 + '+second.items.length+', deep search, stable cursor across unrelated update, revoked row disappears, no full catalogue fetched by table.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
