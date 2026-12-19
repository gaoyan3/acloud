const assert=require('node:assert/strict');
const path=require('node:path');
const fs=require('node:fs');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=new URL(process.env.ACLOUD_IAM_TEST);
const iam=new URL(home);iam.hostname='iam.acloud.example.test';
const account='a/group-paging', scope=account+'/default', group=scope+'/readers';
const groupPane=new URL('/groups/actions',iam);
groupPane.search=new URLSearchParams({scope,action:'members',id:group});

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+home.port,bypass:'localhost,127.0.0.1'}});
  try{
    const page=await browser.newPage({viewport:{width:1230,height:870}});
    await page.goto(home.href);
    await page.getByTestId('login-username').fill('group-auditor');
    await page.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    await page.getByTestId('login-submit').click();
    await page.getByTestId('home-iam').waitFor();
    const catalogRequests=[];
    page.on('request',r=>{if(new URL(r.url()).pathname.startsWith('/api/scoped/catalog/'))catalogRequests.push(r.url());});
    // A selected role can see grants and exact group metadata without being
    // allowed to read the group's member list.
    const rolePane=new URL(groupPane);
    rolePane.searchParams.set('role',account+'/roles-only');
    rolePane.searchParams.set('detail_tab','roles');
    const tabsRequested=[];
    const endpointOf=url=>new URL(url).pathname;
    const observeTabs=request=>{
      const p=endpointOf(request.url());
      if(['/api/scoped/group-item','/api/scoped/group-members-page','/api/scoped/grants-page'].includes(p))tabsRequested.push(p);
    };
    page.on('request',observeTabs);
    const rolePage=page.waitForResponse(r=>endpointOf(r.url())==='/api/scoped/grants-page');
    const groupItem=page.waitForResponse(r=>endpointOf(r.url())==='/api/scoped/group-item');
    await page.goto(rolePane.href);
    const [grants,header]=await Promise.all([rolePage,groupItem]);
    assert.equal(grants.status(),200);
    assert.equal(header.status(),200);
    const groupMeta=(await header.json()).group;
    assert.equal(groupMeta.id,group);
    assert.equal(groupMeta.owner,scope);
    assert.ok(groupMeta.arn);
    assert.equal(grants.request().postDataJSON().active_role.role,account+'/roles-only');
    assert.equal(header.request().postDataJSON().active_role.role,account+'/roles-only');
    await page.getByRole('region',{name:'基本信息'}).getByText(groupMeta.arn,{exact:true}).waitFor();
    await page.getByRole('region',{name:'授权绑定列表'}).getByText('受限组员查看者',{exact:true}).waitFor();
    assert.deepEqual(tabsRequested.slice().sort(),['/api/scoped/grants-page','/api/scoped/group-item']);
    tabsRequested.length=0;
    const forbiddenMembers=page.waitForResponse(r=>endpointOf(r.url())==='/api/scoped/group-members-page');
    await page.getByRole('tab',{name:'用户',exact:true}).click();
    const memberRead=await forbiddenMembers;
    assert.equal(memberRead.status(),403);
    assert.equal((await memberRead.json()).items,undefined);
    assert.equal(memberRead.request().postDataJSON().active_role.role,account+'/roles-only');
    assert.deepEqual(tabsRequested,['/api/scoped/group-members-page']);
    assert.equal(new URL(page.url()).searchParams.get('role'),account+'/roles-only');
    page.off('request',observeTabs);
    console.log('Group Roles deep link: exact header and grants only; Members read starts on tab click and remains denied to the selected role.');
    await page.goto(groupPane.href);
    const panel=page.getByRole('region',{name:'用户组成员'});
    const rows=panel.locator('tbody tr');
    await panel.getByText('member-02',{exact:true}).waitFor();
    assert.equal(await rows.count(),25,'default is 30 rows per page');
    await panel.getByLabel('每页条数',{exact:true}).click();
    await page.getByRole('option',{name:'15 条 / 页',exact:true}).click();
    await panel.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();

    assert.equal(await rows.count(),15);
    assert.equal(await panel.getByText('member-01',{exact:true}).count(),1);
    assert.equal(await panel.getByText('member-25',{exact:true}).count(),0);
    await panel.getByRole('button',{name:'下一页',exact:true}).click();
    await panel.getByText('member-25',{exact:true}).waitFor();
    assert.equal(await rows.count(),10);
    assert.equal(await panel.getByRole('button',{name:'下一页',exact:true}).isDisabled(),true);
    await panel.getByRole('button',{name:'上一页',exact:true}).click();
    await panel.getByText('member-02',{exact:true}).waitFor();
    const search=panel.getByRole('textbox',{name:'搜索组员'});
    await search.fill('甲二十五');
    await panel.getByText('member-25',{exact:true}).waitFor();
    assert.equal(await rows.count(),1);
    assert.equal(await panel.getByRole('button',{name:'上一页',exact:true}).isDisabled(),true);
    const call=(body)=>page.evaluate(async(req)=>{
      const r=await fetch('/api/scoped/group-members-page',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(req)});
      return {status:r.status,body:await r.json()};
    },{scope,group,limit:15,...body});
    assert.deepEqual((await call({query:'member-01'})).body.items.map(row=>row.username),['member-01']);
    assert.equal((await call({query:'group-auditor'})).body.items.length,0);
    assert.equal((await call({scope:'a/platform/default'})).status,403);
    assert.equal((await call({limit:101})).status,400);
    assert.equal((await call({active_role:{account,role:scope+'/unassigned'}})).status,403);
    for(const slug of ['no-list','no-group']){
      const blocked=await call({active_role:{account,role:account+'/'+slug}});
      assert.equal(blocked.status,403,slug+' must not borrow permissions from another role');
      assert.equal(blocked.body.items,undefined);
    }
    const chosen=await call({active_role:{account,role:account+'/viewer'}});
    assert.equal(chosen.status,200);
    assert.equal(chosen.body.items.length,15);
    const accountView=await call({scope:account});
    assert.equal(accountView.status,200);
    assert.equal(accountView.body.items.length,15);
    const budgetFile=process.env.ACLOUD_CONSOLE_POLICY_READ_BUDGET;
    const offset=()=>fs.statSync(budgetFile).size;
    const traces=(since)=>fs.readFileSync(budgetFile).subarray(since).toString().trim().split('\n')
      .filter(Boolean).map(line=>JSON.parse(line));
    const endpoint=(url)=>new URL(url).pathname;
    const apiCalls=[];
    page.on('request',request=>{
      const p=endpoint(request.url());
      if(p.startsWith('/api/'))apiCalls.push(p);
    });
    let since=offset();
    const remove=panel.getByRole('button',{name:'移除组员 member-25',exact:true});
    await remove.click();
    const removal=page.getByRole('dialog',{name:'移除组员',exact:true});
    await removal.getByRole('button',{name:'取消',exact:true}).click();
    await removal.waitFor({state:'hidden'});
    assert.deepEqual(apiCalls,[]);
    assert.deepEqual(traces(since),[]);
    await remove.click();
    const changed=page.waitForResponse(r=>endpoint(r.url())==='/api/scoped/changes');
    await removal.getByRole('button',{name:'确认移除',exact:true}).click();
    assert.equal((await changed).status(),403);
    await removal.getByRole('alert').waitFor();
    assert.deepEqual(apiCalls.splice(0),['/api/scoped/changes']);
    assert.deepEqual(traces(since),[{status:200,actions:['iam:RemoveGroupMember','iam:GetGroup'],version_matches:true}]);
    await removal.getByRole('button',{name:'取消',exact:true}).click();
    await removal.waitFor({state:'hidden'});
    assert.equal(await panel.getByText('member-25',{exact:true}).count(),1);

    // Opening an add picker reads the authorized directory only. It must
    // not decide whether the actor may add members before confirmation.
    since=offset();
    const candidates=page.waitForResponse(r=>endpoint(r.url())==='/api/scoped/workspace-members-page');
    await panel.getByRole('button',{name:'添加用户',exact:true}).click();
    const drawer=page.getByRole('dialog',{name:'添加用户',exact:true});
    assert.equal((await candidates).status(),200);
    const candidate=drawer.getByRole('row').filter({hasText:'group-auditor'});
    await candidate.locator('label').click();
    await drawer.getByRole('button',{name:'移除 group-auditor',exact:true}).click();
    await candidate.locator('label').click();
    assert.deepEqual(apiCalls.splice(0),['/api/scoped/workspace-members-page']);
    const candidateReads=traces(since);
    assert.equal(candidateReads.length,1);
    assert.deepEqual(candidateReads[0].actions.slice().sort(),['iam:GetGroup','iam:ListUsers']);
    assert.equal(candidateReads[0].version_matches,true);
    since=offset();
    const added=page.waitForResponse(r=>endpoint(r.url())==='/api/scoped/changes');
    await drawer.getByRole('button',{name:'确定',exact:true}).click();
    assert.equal((await added).status(),403);
    await drawer.getByRole('alert').waitFor();
    assert.deepEqual(apiCalls.splice(0),['/api/scoped/changes']);
    assert.deepEqual(traces(since),[{status:200,actions:['iam:AddGroupMember'],version_matches:true}]);
    since=offset();
    await drawer.getByRole('button',{name:'取消',exact:true}).click();
    await drawer.waitFor({state:'hidden'});
    assert.deepEqual(apiCalls,[]);
    assert.deepEqual(traces(since),[]);
    assert.equal((await call({query:'group-auditor'})).body.items.length,0);
    assert.equal((await call({query:'member-25'})).body.items.length,1);
    console.log('Group member writes are checked only at confirmation: canceled removal zero; add picker one read-only call; both denied writes leave membership unchanged.');
    assert.equal(catalogRequests.length,0,'group detail must not fetch full catalog');
    await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-group-members-search.png'),animations:'disabled'});
    console.log('Group members: browser 15+10, whole-group server search, individual GetUser Deny does not filter ListUsers, ListWorkspace denied but exact reads allowed, selected role missing ListUsers or GetGroup denied, wrong scope denied, no catalog request');
  }finally{
    await browser.close();
  }
})().catch(e=>{console.error(e);process.exitCode=1;});
