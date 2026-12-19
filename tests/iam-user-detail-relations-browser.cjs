const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {accountPerson}=require('./account-person-fixture.cjs');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI;
const scope='a/default';

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage({viewport:{width:1440,height:960}});
    page.setDefaultTimeout(12000);
    const post=(path,data)=>page.request.post(origin+'/api'+path,{data,headers:{Origin:origin}});
    assert.equal((await post('/login',{username:'admin',password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD})).status(),200);
    const revision=async()=>(await (await page.request.get(origin+'/api/session')).json()).revision;
    async function change(change,expected=201,activeRole){
      const res=await post('/scoped/changes',{expected_revision:await revision(),change,...(activeRole?{active_role:activeRole}:{})});
      assert.equal(res.status(),expected,await res.text());return res.json();
    }
    const at=(tab,project='')=>origin+'/iam/'+tab+'?account=default&project='+project+'&role=';
    await page.goto(at('users'));
    const admin=page.locator('.iam-members-name').getByRole('link',{name:'admin',exact:true});
    const detailUrl=new URL(await admin.getAttribute('href'),origin);
    const user=detailUrl.searchParams.get('user');
    const manage=page.getByRole('link',{name:'管理角色 admin',exact:true});
    assert.equal(await manage.getAttribute('href'),await admin.getAttribute('href'));
    await manage.click();
    await page.waitForURL(detailUrl.href);
    const summary=page.getByTestId('permission-summary');
    await summary.getByRole('tab',{name:'角色',selected:true}).waitFor();
    await page.goBack();
    await page.waitForURL(at('users'));
    await page.setViewportSize({width:480,height:860});
    await admin.waitFor();
    const adminRow=page.getByRole('row').filter({has:admin});
    await adminRow.getByRole('button',{name:'更多操作 admin',exact:true}).click();
    await page.getByText('管理角色',{exact:true}).click();
    await page.waitForURL(detailUrl.href);
    await summary.getByRole('tab',{name:'角色',selected:true}).waitFor();
    await page.setViewportSize({width:1440,height:960});
    const legacy=new URL(detailUrl);
    legacy.pathname='/iam/users/actions';
    legacy.searchParams.delete('user');
    legacy.searchParams.set('action','manage_roles');
    legacy.searchParams.set('id',user);
    await page.goto(legacy.href);
    await page.waitForURL(detailUrl.href);
    await summary.getByRole('tab',{name:'角色',selected:true}).waitFor();
    await summary.getByRole('link',{name:/返回用户列表/}).click();
    await page.waitForURL(at('users'));
    const detail=async()=>{
      await admin.click();
      await page.waitForURL(detailUrl.href);
      await summary.getByRole('tab',{name:'角色',selected:true}).waitFor();
    };
    const relation='Relation smoke role';
    const projectRole='Relation smoke project role';
    const groupName='Relation smoke group';
    const {id:group}=await change({kind:'group',scope,code:'relation-smoke',name:groupName});
    const {id:role}=await change({kind:'role',scope,name:relation,policies:[]});
    const {id:project}=await change({kind:'project',account:scope,code:'relation-smoke',name:'Relation smoke project'});
    const {id:childRole}=await change({kind:'role',scope:project,name:projectRole,policies:[]});
    const {id:readRole}=await change({kind:'role',scope,name:'Relation smoke without write',policies:[]});
    await change({kind:'grant',scope,role:readRole,subject:user,subject_kind:'user'});
    await change({kind:'grant',scope,role,subject:group,subject_kind:'group'});
    await change({kind:'grant',scope,role,subject:user,subject_kind:'user'});
    await change({kind:'grant',scope:project,role:childRole,subject:user,subject_kind:'user'});
    const readOnly={account:scope,role:readRole};
    await change({kind:'revoke',scope,role,subject:user,subject_kind:'user'},403,readOnly);
    await change({kind:'group_members',group,users:[user]},403,readOnly);

    async function relations(collection){
      const res=await post('/scoped/user-permissions-page',{scope,user,collection,limit:30,
        ...(collection==='roles'?{all_projects:true}:{})});
      assert.equal(res.status(),200,await res.text());return (await res.json()).items;
    }
    const writes=[];
    page.on('request',req=>{if(new URL(req.url()).pathname==='/api/scoped/changes')writes.push(req.postDataJSON());});
    const result=()=>page.waitForResponse(res=>new URL(res.url()).pathname==='/api/scoped/changes');
    const region=page.getByTestId('permission-summary');
    const tab=name=>region.getByRole('tab',{name,exact:true}).click();
    const panel=()=>region.getByRole('tabpanel');
    const row=(name,source)=>panel().getByRole('row').filter({has:page.getByRole('link',{name,exact:true})})
      .filter(source?{hasText:source}:{});
    const modal=title=>page.getByRole('dialog',{name:title});
    const press=(loc,name)=>loc.getByRole('button',{name,exact:true}).click();
    await detail();
    await tab('用户组');
    const add=modal('添加到用户组');
    const picker=add.getByTestId('user-detail-group-picker');
    const groupRequests=[];
    const observeGroups=r=>{
      if(new URL(r.url()).pathname==='/api/scoped/groups-page')groupRequests.push(r);
    };
    page.on('request',observeGroups);
    await press(panel(),'添加到用户组');
    await picker.waitFor();
    await press(add,'取消');
    await add.waitFor({state:'hidden'});
    assert.equal(groupRequests.length,0,'unused user-group selector must not request choices');
    await press(panel(),'添加到用户组');
    await picker.click();
    const accountOption=page.getByRole('option').filter({hasText:'Relation smoke group'});
    await accountOption.getByText('账号级 · default',{exact:true}).waitFor();
    assert.equal(groupRequests.length,1,'opening user-group selector loads its first page once');
    page.off('request',observeGroups);
    await accountOption.click();
    let res=result();
    await press(add,'确认添加');
    assert.equal((await res).status(),201);
    await add.waitFor({state:'hidden'});
    await row(groupName).waitFor();
    assert.deepEqual(writes.at(-1).change,{kind:'group_members',group,users:[user]});

    // The full suite shares its database with earlier browser fixtures.
    const accountMemberships=(await relations('groups')).map(x=>x.id);
    assert.ok(accountMemberships.includes(group));

    // A project group without any role bindings still belongs in the user's
    // account-wide membership list. The scoped detail link keeps the header.
    const childGroupName='Relation project membership for observability and infrastructure engineering';
    const {id:childGroup}=await change({kind:'group',scope:project,code:'relation-project-members',name:childGroupName});
    const {id:sibling}=await change({kind:'project',account:scope,code:'relation-sibling',name:'Relation sibling project'});
    const siblingGroupName='Relation sibling membership';
    const {id:siblingGroup}=await change({kind:'group',scope:sibling,code:'relation-sibling-members',name:siblingGroupName});
    await change({kind:'group_members',group:siblingGroup,users:[user]});
    const originalUrl=page.url();
    await page.setViewportSize({width:390,height:844});
    const optionsResponse=page.waitForResponse(r=>{
      if(new URL(r.url()).pathname!=='/api/scoped/groups-page')return false;
      const query=r.request().postDataJSON();
      return query.scope===scope&&query.all_projects===true&&query.query===childGroupName;
    });
    await press(panel(),'添加到用户组');
    await picker.click();
    await picker.locator('input').fill(childGroupName);
    assert.equal((await optionsResponse).status(),200);
    const projectOption=page.getByRole('option').filter({hasText:childGroupName});
    const optionOwner=projectOption.getByText('项目级 · Relation smoke project',{exact:true});
    await optionOwner.waitFor();
    const withinViewport=await projectOption.evaluate(option=>{
      const rect=option.getBoundingClientRect();
      const content=option.querySelector('.iam-group-option');
      const [name,owner]=content.children;
      return rect.left>=0&&rect.right<=innerWidth+1&&content.scrollWidth<=content.clientWidth+1&&
        owner.getBoundingClientRect().top>=name.getBoundingClientRect().bottom;
    });
    assert.ok(withinViewport,'long group label and independent owner line fit at 390px');
    await projectOption.click();
    await add.getByText('归属范围：项目级 · Relation smoke project',{exact:true}).waitFor();
    res=result();
    await press(add,'确认添加');
    assert.equal((await res).status(),201);
    await add.waitFor({state:'hidden'});
    await page.setViewportSize({width:1440,height:960});
    assert.deepEqual(writes.at(-1).change,{kind:'group_members',group:childGroup,users:[user]});
    assert.equal(page.url(),originalUrl,'adding a project membership must not switch project');
    await press(panel(),'刷新所属用户组');
    const projectMembership=row(childGroupName);
    await projectMembership.getByText('项目：Relation smoke project',{exact:true}).waitFor();
    await row(siblingGroupName).getByText('项目：Relation sibling project',{exact:true}).waitFor();
    await row(groupName).getByText('账号：default',{exact:true}).waitFor();
    const groupHref=new URL(await projectMembership.getByRole('link',{name:childGroupName,exact:true}).getAttribute('href'),origin);
    assert.equal(groupHref.searchParams.get('project'),'');
    assert.equal(groupHref.searchParams.get('resource_view'),project);
    let cursor=null;const memberships=[];
    do{
      const result=await post('/scoped/user-permissions-page',{scope,user,collection:'groups',all_projects:true,limit:1,cursor});
      assert.equal(result.status(),200,await result.text());
      const slice=await result.json();
      assert.ok(slice.items.length<=1);
      memberships.push(...slice.items.map(x=>x.id));cursor=slice.next_cursor;
      assert.ok(memberships.length<20);
    }while(cursor);
    assert.deepEqual(new Set(memberships),new Set([...accountMemberships,childGroup,siblingGroup]));
    assert.equal(memberships.length,new Set(memberships).size);
    for(const [scopeHere,expected] of [[project,childGroup],[sibling,siblingGroup]]){
      const result=await post('/scoped/user-permissions-page',{scope:scopeHere,user,collection:'groups',limit:30});
      assert.equal(result.status(),200,await result.text());
      assert.deepEqual(new Set((await result.json()).items.map(x=>x.id)),new Set([...accountMemberships,expected]));
    }
    const accountOnly=await relations('groups');
    assert.ok(!accountOnly.some(x=>x.id===childGroup));
    const found=await post('/scoped/user-permissions-page',{scope,user,collection:'groups',all_projects:true,query:'Relation smoke project',limit:30});
    assert.equal(found.status(),200,await found.text());
    assert.deepEqual((await found.json()).items.map(x=>x.id),[childGroup]);
    for(const [name,groupId,groupScope] of [[childGroupName,childGroup,project],[groupName,group,scope]]){
      const loaded=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/group-members-page'
        &&r.request().postDataJSON()?.group===groupId);
      await row(name).getByRole('link',{name,exact:true}).click();
      const groupReply=await loaded;
      assert.equal(groupReply.status(),200,await groupReply.text());
      assert.equal(groupReply.request().postDataJSON()?.scope,groupScope);
      const expectedArn=(await groupReply.json()).group.arn;
      assert.match(expectedArn,/^arn:acloud:iam:/);
      const basic=page.getByRole('region',{name:'基本信息',exact:true});
      const arn=basic.getByText(expectedArn,{exact:true});
      await arn.waitFor();
      assert.equal(await basic.locator('details').count(),0,'resource name is not collapsed');
      assert.equal(await basic.getByRole('button',{name:'复制 ARN',exact:true}).count(),0);
      const [key,value]=await Promise.all([basic.getByText('资源名',{exact:true}).boundingBox(),arn.boundingBox()]);
      assert.ok(key&&value&&value.x>=key.x+key.width&&Math.abs(key.y-value.y)<12,'resource label aligns with its full ARN');
      await page.getByRole('link',{name:'返回用户权限'}).click();
      await projectMembership.waitFor();
    }
    const {id:denyProject}=await change({kind:'policy',scope,name:'Relation hide project metadata',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Allow',Action:'*',Resource:'*'},
        {Effect:'Deny',Action:'iam:GetProject',Resource:'*'}
      ]})});
    const {id:limited}=await change({kind:'role',scope,name:'Relation without project visibility',policies:[denyProject]});
    await change({kind:'grant',scope,role:limited,subject:user,subject_kind:'user'});
    const narrowed=await post('/scoped/user-permissions-page',{scope,user,collection:'groups',all_projects:true,
      active_role:{account:scope,role:limited},limit:30});
    assert.equal(narrowed.status(),200,await narrowed.text());
    assert.deepEqual(new Set((await narrowed.json()).items.map(x=>x.id)),new Set(accountMemberships));
    await change({kind:'revoke',scope,role:limited,subject:user,subject_kind:'user'});

    // Reopening and choosing the same group cannot create a duplicate.
    await press(panel(),'添加到用户组');
    await picker.click();
    await page.getByRole('option',{name:/Relation smoke group/}).click();
    const beforeDuplicate=await revision();
    res=result();
    await press(add,'确认添加');
    assert.equal((await res).status(),409);
    await add.getByText(/该用户已在所选组中/).waitFor();
    assert.equal(await revision(),beforeDuplicate);
    await press(add,'取消');

    await tab('角色');
    const direct=row(relation,'用户授权'),inherited=row(relation,'用户组授权');
    await inherited.waitFor();
    assert.equal(await inherited.getByRole('button',{name:/撤销授权/}).count(),0);
    const revoke=modal('撤销授权');
    const revokePreview=r=>new URL(r.url()).pathname==='/api/scoped/grant-revoke-capability';
    let previewCount=0;
    page.on('request',r=>{if(revokePreview(r))previewCount++;});
    const ordinaryRoles=await relations('roles');
    assert.equal(previewCount,0);
    assert(ordinaryRoles.every(r=>!Object.hasOwn(r,'can_revoke')));
    const rDetail=await post('/scoped/catalog-item',{workspace:{scope},kind:'role',id:role});
    assert.equal(rDetail.status(),200,await rDetail.text());
    const targetArn=(await rDetail.json()).item.arn;
    const {id:denyPolicy}=await change({kind:'policy',scope,name:'Exact revoke preview deny',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Deny',Action:'iam:RevokeRole',Resource:targetArn}]
    })});
    const {id:denyRole}=await change({kind:'role',scope,name:'Exact revoke preview deny',policies:[denyPolicy]});
    const denyBinding={scope,role:denyRole,subject:user,subject_kind:'user'};
    await change({kind:'grant',...denyBinding});
    await page.reload();
    await direct.waitFor();
    await press(direct,'撤销授权 '+relation);
    await revoke.getByText(/账号：/).waitFor();
    assert.equal(previewCount,0);
    const denied=result();
    await press(revoke,'确认撤销');
    assert.equal((await denied).status(),403);
    await revoke.getByRole('alert').waitFor();
    await press(revoke,'取消');
    await revoke.waitFor({state:'hidden'});
    await change({kind:'revoke',...denyBinding});
    await page.reload();
    await direct.waitFor();
    assert.equal(previewCount,0);
    await press(direct,'撤销授权 '+relation);
    await revoke.getByText(/账号：/).waitFor();
    const beforeCancel=writes.length;
    await press(revoke,'取消');
    await revoke.waitFor({state:'hidden'});
    assert.equal(writes.length,beforeCancel);
    await press(direct,'撤销授权 '+relation);
    res=result();
    await press(revoke,'确认撤销');
    assert.equal((await res).status(),201);
    await direct.waitFor({state:'hidden'});
    await inherited.waitFor();
    assert.equal((await relations('roles')).filter(x=>x.role===role).map(x=>x.source).join(','),'group');
    assert.deepEqual(writes.at(-1).change,{kind:'revoke',scope,role,subject:user,subject_kind:'user'});

    const changeRoute='**/api/scoped/changes';
    const relationsRoute='**/api/scoped/user-permissions-page';
    async function dropConfirmedWrite(expected){
      let count=0;
      await page.route(changeRoute,async route=>{
        count++;
        assert.deepEqual(route.request().postDataJSON().change,expected);
        const reply=await route.fetch({maxRetries:0});
        assert.equal(reply.status(),201,await reply.text());
        await route.abort('connectionreset');
      });
      return ()=>count;
    }
    // Account view routes a project revoke to its true scope. When a committed
    // response is lost, Escape must only refresh the current role relation list.
    const roleUrl=page.url();
    const roleWrites=await dropConfirmedWrite({kind:'revoke',scope:project,role:childRole,subject:user,subject_kind:'user'});
    await press(row(projectRole),'撤销授权 '+projectRole);
    await revoke.getByText(/项目：Relation smoke project/).waitFor();
    await press(revoke,'确认撤销');
    await revoke.getByText(/提交结果未知/).waitFor();
    assert.equal(await revoke.getByRole('button',{name:'确认撤销',exact:true}).count(),0);
    const roleReload=page.waitForResponse(r=>r.url().endsWith('/api/scoped/user-permissions-page')
      &&r.request().postDataJSON()?.collection==='roles');
    await page.keyboard.press('Escape');
    await revoke.waitFor({state:'hidden'});
    const refreshedRoles=await roleReload;
    assert.equal(refreshedRoles.status(),200);
    assert.equal(refreshedRoles.request().postDataJSON().scope,scope);
    await row(projectRole).waitFor({state:'hidden'});
    assert.equal(roleWrites(),1);
    assert.equal(page.url(),roleUrl);
    await page.unroute(changeRoute);
    assert.equal(writes.at(-1).change.scope,project);
    assert.ok(!(await relations('roles')).some(x=>x.role===childRole));

    await tab('用户组');
    const remove=modal('移出用户组');
    await projectMembership.waitFor();
    const membershipUrl=page.url();
    assert.equal(new URL(membershipUrl).searchParams.get('project'),'');
    await press(projectMembership,'移出用户组 '+childGroupName);
    await remove.getByText(/项目：Relation smoke project/).waitFor();
    const beforeMembershipCancel=writes.length;
    await page.keyboard.press('Escape');
    await remove.waitFor({state:'hidden'});
    assert.equal(writes.length,beforeMembershipCancel);
    const projectRemoval={kind:'remove_group_members',group:childGroup,users:[user]};
    await change(projectRemoval,403,readOnly);
    const projectRemoveWrites=await dropConfirmedWrite(projectRemoval);
    let readAttempts=0;
    await page.route(relationsRoute,async route=>{
      const query=route.request().postDataJSON();
      if(query?.collection!=='groups')return route.continue();
      assert.deepEqual(query,{scope,user,collection:'groups',all_projects:true,query:'',limit:30,cursor:null});
      if(++readAttempts===1)return route.fulfill({status:503,json:{error:'验收：暂时无法刷新所属用户组'}});
      return route.continue();
    });
    await press(projectMembership,'移出用户组 '+childGroupName);
    await press(remove,'确认移除');
    await remove.getByText(/提交结果未知/).waitFor();
    assert.equal(await remove.getByRole('button',{name:'确认移除',exact:true}).count(),0);
    await press(remove,'关闭并刷新列表');
    await remove.waitFor({state:'hidden'});
    await panel().getByText('验收：暂时无法刷新所属用户组',{exact:true}).waitFor();
    assert.equal(projectRemoveWrites(),1);
    await press(panel(),'重试');
    await projectMembership.waitFor({state:'hidden'});
    await row(siblingGroupName).waitFor();
    await row(groupName).waitFor();
    assert.equal(projectRemoveWrites(),1);
    assert.equal(readAttempts,2);
    await page.unroute(relationsRoute);
    await page.unroute(changeRoute);
    assert.equal(page.url(),membershipUrl,'removing a member must not switch project');
    assert.deepEqual(writes.at(-1).change,projectRemoval);
    const actualRemaining=await post('/scoped/user-permissions-page',{scope,user,collection:'groups',all_projects:true,limit:30});
    assert.equal(actualRemaining.status(),200,await actualRemaining.text());
    const remainingIds=(await actualRemaining.json()).items.map(x=>x.id);
    assert.ok(!remainingIds.includes(childGroup)&&remainingIds.includes(siblingGroup)&&remainingIds.includes(group));
    console.log('Lost revoke and group removal responses: each writes once; Escape, refresh and retry only read. Account, sibling and inherited relations are preserved.');

    const membershipWrite='**/api/scoped/changes';
    const membershipRead='**/api/scoped/user-permissions-page';
    let membershipWrites=0, membershipReads=0;
    await page.route(membershipWrite,async route=>{
      membershipWrites++;
      assert.deepEqual(route.request().postDataJSON().change,{kind:'group_members',group:childGroup,users:[user]});
      const real=await route.fetch({maxRetries:0});
      assert.equal(real.status(),201,await real.text());
      await route.abort('connectionreset');
    });
    await page.route(membershipRead,async route=>{
      const query=route.request().postDataJSON();
      if(query?.query!==childGroup)return route.continue();
      membershipReads++;
      assert.deepEqual(query,{user,scope,active_role:null,collection:'groups',all_projects:true,
        query:childGroup,limit:1,cursor:null});
      if(membershipReads===1)return route.fulfill({status:503,json:{error:'验收：临时读失败'}});
      if(membershipReads===2)return route.fulfill({json:{items:[]}});
      return route.continue();
    });
    await press(panel(),'添加到用户组');
    await picker.click();
    await picker.locator('input').fill(childGroupName);
    await page.getByRole('option').filter({hasText:childGroupName}).click();
    await press(add,'确认添加');
    await add.getByText(/提交结果未知/).waitFor();
    assert.equal(await add.getByRole('button',{name:'确认添加',exact:true}).count(),0);
    assert.equal(await picker.locator('input').isDisabled(),true);
    assert.equal(membershipReads,0);
    await press(add,'核对是否已加入');
    await add.getByText(/暂时无法核对/).waitFor();
    assert.equal(await add.getByRole('button',{name:'确认添加',exact:true}).count(),0);
    await press(add,'核对是否已加入');
    await add.getByText(/无法确认是否已保存/).waitFor();
    assert.equal(await add.getByRole('button',{name:'确认添加',exact:true}).count(),0);
    await press(add,'核对是否已加入');
    await add.getByText('已核对：该用户在所选用户组中。',{exact:true}).waitFor();
    await press(add,'关闭');
    await add.waitFor({state:'hidden'});
    await projectMembership.waitFor();
    assert.equal(page.url(),membershipUrl);
    assert.equal(membershipWrites,1);
    assert.equal(membershipReads,3);
    await page.unroute(membershipWrite);
    await page.unroute(membershipRead);
    console.log('Lost group-add response: one write, exact read-only verification, failed read does not unlock submission.');

    await press(row(groupName),'移出用户组 '+groupName);
    // Simulate another administrator saving after this page was loaded.
    await change({kind:'group',scope,code:'relation-stale',name:'Relation stale'});
    res=result();
    await press(remove,'确认移除');
    assert.equal((await res).status(),409);
    await remove.getByText(/列表已更新/).waitFor();
    assert.equal(await remove.getByRole('button',{name:'确认移除'}).isDisabled(),true);
    await press(remove,'取消');
    await row(groupName).waitFor();
    await change({kind:'remove_group_members',group,users:[user]},403,readOnly);
    await press(row(groupName),'移出用户组 '+groupName);
    res=result();
    await press(remove,'确认移除');
    assert.equal((await res).status(),201);
    await row(groupName).waitFor({state:'hidden'});
    assert.ok(!(await relations('groups')).some(x=>x.id===group));
    assert.deepEqual(writes.at(-1).change,{kind:'remove_group_members',group,users:[user]});
    await tab('角色');
    await row(relation).waitFor({state:'hidden'});
    assert.ok(!(await relations('roles')).some(x=>x.role===role));
    const grantName='Lost user grant response fixture';
    const {id:grantRole}=await change({kind:'role',scope,name:grantName,policies:[]});
    const originUrl=page.url();
    const changeEndpoint='**/api/scoped/changes';
    let commits=0,attempts=0;
    await page.route(changeEndpoint,async route=>{
      attempts++;
      const payload=route.request().postDataJSON();
      assert.deepEqual(payload.change,{kind:'grant_targets',account:scope,target:{kind:'account'},
        subject_kind:'user',subject:user,role:grantRole});
      const real=await route.fetch({maxRetries:0});
      assert.equal(real.status(),201,await real.text());
      commits++;
      await route.abort('connectionreset');
    });
    await press(panel(),'授予角色');
    const grant=modal('授予角色');
    await grant.getByTestId('grant-target-mode').click();
    await page.getByRole('option',{name:'账号：default',exact:true}).click();
    await grant.getByTestId('grant-subject-role').click();
    await page.getByRole('option',{name:grantName,exact:true}).click();
    await press(grant,'确认授权');
    await grant.getByText(/提交结果未知/).waitFor();
    assert.equal(await grant.getByRole('button',{name:'确认授权',exact:true}).isDisabled(),true);
    const refreshed=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/user-permissions-page'
      &&r.request().postDataJSON()?.collection==='roles');
    await press(grant,'关闭并核对授权');
    await grant.waitFor({state:'hidden'});
    assert.equal((await refreshed).status(),200);
    await row(grantName,'用户授权').waitFor();
    assert.equal(page.url(),originUrl);
    assert.equal(attempts,1);
    assert.equal(commits,1);
    const history=await post('/scoped/grant-audit-page',{scope,limit:10,filter:{field:'role',value:grantRole}});
    assert.equal(history.status(),200,await history.text());
    assert.deepEqual((await history.json()).items.map(g=>[g.operation,g.scope,g.subject]),[['grant',scope,user]]);
    await page.unroute(changeEndpoint);
    console.log('Lost grant reply: user dialog blocks resubmission and reloads exact role list, with one real grant and one audit record.');

    const selectedUrl=new URL(originUrl);
    const selected='a/default/account-admin';
    selectedUrl.searchParams.set('role',selected);
    await page.goto(selectedUrl.href);
    await panel().getByRole('button',{name:'授予角色',exact:true}).waitFor();
    const pickerCalls=[];
    const observePicker=req=>{
      if(new URL(req.url()).pathname==='/api/scoped/grant-options-page')pickerCalls.push(req.postDataJSON());
    };
    page.on('request',observePicker);
    async function chooseGrantAccount(){
      await press(panel(),'授予角色');
      await grant.getByTestId('grant-target-mode').click();
      await page.getByRole('option',{name:'账号：default',exact:true}).click();
    }
    await chooseGrantAccount();
    // Allow the picker mount and debounced effects to settle without opening it.
    await page.waitForTimeout(350);
    assert.deepEqual(pickerCalls,[],'cancelled grant never loaded unopened role options');
    await press(grant,'取消');
    await grant.waitFor({state:'hidden'});
    await chooseGrantAccount();
    const options=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/grant-options-page'
      &&r.request().postDataJSON()?.kind==='role');
    await grant.getByTestId('grant-subject-role').click();
    const response=await options;
    assert.equal(response.status(),200,await response.text());
    const request=response.request().postDataJSON();
    assert.equal(request.user,user);
    assert.deepEqual(request.active_role,{account:scope,role:selected});
    const search=grant.getByTestId('grant-subject-role').locator('input');
    const searched=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/grant-options-page'
      &&r.request().postDataJSON()?.query===grantName);
    await search.fill(grantName);
    const searchResponse=await searched;
    assert.equal(searchResponse.status(),200,await searchResponse.text());
    assert.deepEqual((await searchResponse.json()).items,[]);
    await page.keyboard.press('Escape');
    await press(grant,'取消');
    await grant.waitFor({state:'hidden'});
    page.off('request',observePicker);
    assert.deepEqual(pickerCalls.map(({query})=>query),['',grantName]);
    console.log('Opening role choices loads once, cancelling unopened choices loads none; selected role, exact user and existing grant exclusion preserved.');

    await page.goto(at('groups'));
    await page.getByRole('link',{name:'relation-smoke',exact:true}).waitFor();
    // Bulk removal authorizes the exact group, not each user's detail.
    const username='bulk-remove-fixture';
    const person=await accountPerson(page,{expected_revision:await revision(),change:{
      kind:'user',username,name:'Bulk Remove Fixture',password:randomBytes(18).toString('base64url')
    }});
    assert.equal(person.status,201,JSON.stringify(person.data));
    const other=person.data.id;
    await change({kind:'add_member',scope,username});
    const {id:bulk}=await change({kind:'group',scope,code:'bulk-remove-exact',name:'Bulk Remove Exact'});
    await change({kind:'group_members',group:bulk,users:[user,other]});
    const {id:bulkPolicy}=await change({kind:'policy',scope,name:'Bulk removal without user details',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Allow',Action:['iam:ListUsers','iam:ListGroups','iam:GetGroup','iam:ViewMemberPermissions','iam:RemoveGroupMember'],Resource:'*'},
        {Effect:'Deny',Action:'iam:GetUser',Resource:'*'},
      ]}),
    });
    const {id:bulkRole}=await change({kind:'role',scope,name:'Bulk Removal Exact',policies:[bulkPolicy]});
    await change({kind:'grant',scope,role:bulkRole,subject_kind:'user',subject:user});
    const removeRole={account:scope,role:bulkRole};
    const listBulk=async()=>{
      const reply=await post('/scoped/group-members-page',{scope,group:bulk,limit:30,active_role:removeRole});
      assert.equal(reply.status(),200,await reply.text());
      return (await reply.json()).items.map(row=>row.id).sort();
    };
    const members=[user,other].sort();
    assert.deepEqual(await listBulk(),members);
    const hiddenUser=await post('/scoped/user-permissions-page',{
      scope,user:other,collection:'groups',limit:30,active_role:removeRole
    });
    assert.equal(hiddenUser.status(),403,await hiddenUser.text());
    const beforeBulk=await revision();
    const bulkChange={kind:'remove_group_members',group:bulk,users:members};
    await change(bulkChange,403,readOnly);
    await change({...bulkChange,users:[user,'u_non_member_fixture']},404,removeRole);
    await change({...bulkChange,users:[user,user]},400,removeRole);
    assert.equal(await revision(),beforeBulk,'rejected bulk writes leave revision unchanged');
    assert.deepEqual(await listBulk(),members);
    await change(bulkChange,201,removeRole);
    assert.deepEqual(await listBulk(),[]);
    await change({kind:'revoke',scope,role:bulkRole,subject_kind:'user',subject:user});
    console.log('Bulk group removal: exact action, distinct detail Deny, stable rejected batches, and atomic removal of two valid members.');
    console.log('Role revoke, Cancel, true project scope, inherited authorization, group add/duplicate/remove, stale revision, backend selected-role denial and intact group verified.');
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
