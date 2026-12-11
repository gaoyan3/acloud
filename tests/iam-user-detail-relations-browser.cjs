const assert=require('node:assert/strict');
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
    const user=new URL(await admin.getAttribute('href'),origin).searchParams.get('user');
    const detail=async()=>await admin.click();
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
    await press(panel(),'添加到用户组');
    const add=modal('添加到用户组');
    const picker=add.getByTestId('user-detail-group-picker');
    await picker.click();
    await page.getByRole('option',{name:/Relation smoke group/}).click();
    let res=result();
    await press(add,'确认添加');
    assert.equal((await res).status(),201);
    await add.waitFor({state:'hidden'});
    await row(groupName).waitFor();
    assert.deepEqual(writes.at(-1).change,{kind:'group_members',group,users:[user]});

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
    await press(direct,'撤销授权 '+relation);
    const revoke=modal('撤销授权');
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

    // Account view routes a project binding to its true scope, not the account.
    await press(row(projectRole),'撤销授权 '+projectRole);
    await revoke.getByText(/项目：Relation smoke project/).waitFor();
    res=result();
    await press(revoke,'确认撤销');
    assert.equal((await res).status(),201);
    await row(projectRole).waitFor({state:'hidden'});
    assert.equal(writes.at(-1).change.scope,project);
    assert.ok(!(await relations('roles')).some(x=>x.role===childRole));

    await tab('用户组');
    await press(row(groupName),'移出用户组 '+groupName);
    const remove=modal('移出用户组');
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

    await page.goto(at('groups'));
    await page.getByRole('link',{name:'relation-smoke',exact:true}).waitFor();
    console.log('Role revoke, Cancel, true project scope, inherited authorization, group add/duplicate/remove, stale revision, backend selected-role denial and intact group verified.');
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
