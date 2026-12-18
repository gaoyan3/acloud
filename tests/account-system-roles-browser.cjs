const assert=require('node:assert/strict');
const fs=require('node:fs');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI;
const password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage({viewport:{width:1440,height:960}});
    const post=(path,data,who=page)=>who.request.post(origin+'/api'+path,
      {data,headers:{Origin:origin,'X-ACloud-Intent':'account-admin'}});
    const login=async(who,username)=>assert.equal((await post('/login',{username,password},who)).status(),200);
    await login(page,'admin');
    async function change(change,path='/scoped/changes'){
      const expected_revision=(await (await page.request.get(origin+'/api/session')).json()).revision;
      const response=await post(path,{change,expected_revision});
      assert.equal(response.status(),201,await response.text());
      return response.json();
    }
    const firstName='验收 · 支持值班', secondName='验收 · 审计值班';
    const addRole=name=>change({kind:'role',scope:'system',name,policies:[]});
    const first=(await addRole(firstName)).id, second=(await addRole(secondName)).id;
    const alice=(await change({kind:'user',username:'system-role-fixture-alice',password},'/account/changes')).id;
    const bob=(await change({kind:'user',username:'system-role-fixture-bob',password},'/account/changes')).id;
    for(const subject of [alice,bob]){
      await change({kind:'grant',role:'system/personal-self-service',scope:'system',subject_kind:'user',subject});
    }
    await page.goto(origin+'/account/users');
    const personTable=page.getByRole('region',{name:'用户列表',exact:true});
    await personTable.getByRole('row').filter({hasText:'system-role-fixture-alice'}).waitFor();
    assert.equal(await personTable.getByRole('columnheader',{name:'类型',exact:true}).count(),0);
    assert.equal(await personTable.getByText('平台管理员',{exact:true}).count(),0);
    const grantSecond={kind:'grant',role:second,scope:'system',subject_kind:'user',subject:alice};
    await change(grantSecond,'/account/changes');
    const list=async role=>{
      const response=await post('/account/system-role-members-page',{role,limit:15});
      assert.equal(response.status(),200,await response.text());
      return (await response.json()).items.map(r=>r.id);
    };
    const directory=page.getByTestId('system-role-directory');
    const members=page.getByTestId('system-role-members');
    await page.goto(origin+'/account/admins');
    await directory.getByRole('heading',{name:'系统角色授权'}).waitFor();
    assert.equal(await page.getByRole('button',{name:'添加角色成员'}).count(),0,'must choose a role');
    const select=async name=>{
      await directory.getByRole('textbox',{name:'搜索系统角色'}).fill(name);
      await directory.getByRole('button',{name:'查看系统角色 '+name,exact:true}).click();
      await members.getByRole('heading',{name,exact:true}).waitFor();
    };
    function pending(){
      return page.waitForResponse(r=>new URL(r.url()).pathname==='/api/account/changes'
        &&r.request().method()==='POST');
    }
    async function write(dialog,confirmation,expected){
      const wait=pending();
      await dialog.getByRole('button',{name:confirmation,exact:true}).click();
      const response=await wait;
      assert.equal(response.status(),201,await response.text());
      assert.deepEqual(response.request().postDataJSON().change,expected);
      await dialog.waitFor({state:'hidden'});
    }
    await select(secondName);
    await members.getByRole('link',{name:'system-role-fixture-alice',exact:true}).waitFor();
    await members.getByRole('button',{name:'返回系统角色'}).click();
    await select(firstName);
    await members.getByRole('button',{name:'添加角色成员'}).click();
    const add=page.getByRole('dialog',{name:'添加角色成员'});
    const directoryResponse=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/account/users-page'
      &&r.request().postDataJSON()?.query==='system-role-fixture-alice');
    await add.getByRole('textbox',{name:'搜索可添加用户'}).fill('system-role-fixture-alice');
    const candidateList=await directoryResponse;
    assert.equal(candidateList.status(),200,await candidateList.text());
    assert.equal(candidateList.request().postDataJSON().role,undefined);
    await add.getByRole('button',{name:'选择 system-role-fixture-alice'}).click();
    await write(add,'确认授权',{...grantSecond,role:first});
    await members.getByRole('button',{name:'更换 system-role-fixture-alice'}).click();
    const replace=page.getByRole('dialog',{name:'更换角色成员'});
    await replace.getByRole('textbox',{name:'搜索可添加用户'}).fill('system-role-fixture-bob');
    await replace.getByRole('button',{name:'选择 system-role-fixture-bob'}).click();
    await write(replace,'确认更换',{kind:'replace_system_role_member',role:first,previous:alice,next:bob});
    assert.deepEqual(await list(first),[bob]);
    assert.deepEqual(await list(second),[alice]);
    await members.getByRole('button',{name:'移除 system-role-fixture-bob'}).click();
    await write(page.getByRole('dialog',{name:'移除角色成员'}),'确认移除',
      {...grantSecond,kind:'revoke',role:first,subject:bob});
    assert.deepEqual(await list(first),[]);
    assert.deepEqual(await list(second),[alice]);

    const readable=await post('/account/system-role-directory-page',{query:firstName,limit:15});
    assert.equal(readable.status(),200,await readable.text());
    const [firstEntry]=(await readable.json()).items;
    assert.equal(firstEntry.id,first);
    const relationAccount='a/system-details-fixture';
    await change({kind:'account',code:'system-details-fixture',name:'个人关联验收账号',
      owner_user:'system-role-fixture-alice'},'/account/changes');
    const project=(await change({kind:'project',account:relationAccount,code:'relations',name:'个人关联验收项目'})).id;
    const teamName='个人关联验收组';
    const group=(await change({kind:'group',scope:project,code:'relations',name:teamName})).id;
    // Both users are in the same group; only Alice is readable as an association target.
    await change({kind:'add_member',scope:project,username:'system-role-fixture-bob'});
    for(const subject of [alice,bob]){
      await change({kind:'group_member',group,user:subject});
    }
    const aliceArn='arn:acloud:iam:::user/'+alice;
    const readerPolicyName='Role directory read only';
    const readerStatements=[{
      Effect:'Allow',Action:['iam:ViewAccountConsole','iam:GetRole','iam:ListRoles','iam:ListRoleGrants',
        'iam:ListPersonalUsers','iam:GetUser','iam:GetProject','iam:ListGroups','iam:GetGroup'],Resource:'*',
    },{Effect:'Allow',Action:'iam:ViewMemberPermissions',Resource:aliceArn},
    {Effect:'Deny',Action:'iam:ListWorkspace',Resource:'*'},
    {Effect:'Deny',Action:'iam:ListRoleGrants',Resource:firstEntry.arn}];
    const document=Statement=>JSON.stringify({Version:'2012-10-17',Statement});
    const readOnlyPolicy=(await change({kind:'policy',scope:'system',name:readerPolicyName,
      document_json:document(readerStatements)})).id;
    const readerRole=(await change({kind:'role',scope:'system',name:'Role directory reader',policies:[readOnlyPolicy]})).id;
    await change({kind:'grant',role:readerRole,scope:'system',subject_kind:'user',subject:bob},'/account/changes');
    const reader=await browser.newPage({viewport:{width:1440,height:960}});
    await login(reader,'system-role-fixture-bob');
    const membersPath='/account/system-role-members-page';
    const memberLog=process.env.ACLOUD_SCOPE_POLICY_LOG;
    const memberBudgets=[];
    for(const [query,expected] of [['not-a-fixture-member',0],['system-role-fixture-alice',1]]){
      const offset=fs.statSync(memberLog).size;
      const reply=await post(membersPath,{role:second,limit:15,query},reader);
      assert.equal(reply.status(),200,await reply.text());
      const data=await reply.json();
      assert.deepEqual(data.items.map(row=>row.id),expected?[alice]:[]);
      const events=fs.readFileSync(memberLog).subarray(offset).toString().split('\n')
        .filter(line=>line.startsWith('{')&&line.endsWith('}')).map(JSON.parse);
      const decisions=events.filter(e=>e.event==='policy_decision'&&e.username==='system-role-fixture-bob');
      const gateNames=['iam:GetRole','iam:ListRoleGrants','iam:ListPersonalUsers'];
      const gates=decisions.filter(e=>gateNames.includes(e.action));
      assert.deepEqual(gates.map(e=>e.action).sort(),['iam:GetRole','iam:ListRoleGrants']);
      assert.equal(new Set(gates.map(e=>e.policy_request_id)).size,1);
      assert(!decisions.some(e=>e.action.toLowerCase()==='iam:getuser'));
      const bindingDecisions=decisions.filter(e=>['iam:GrantRole','iam:RevokeRole'].includes(e.action));
      assert.equal(bindingDecisions.length,0);
      const ids=new Set(decisions.map(e=>e.policy_request_id));
      const wire=events.filter(e=>e.event==='http_request'&&e.route==='/v1/scoped/evaluate'
        &&e.method==='POST'&&e.status===200&&ids.has(e.policy_request_id));
      assert.equal(wire.length,ids.size);
      memberBudgets.push(wire.length);
    }
    assert.deepEqual(memberBudgets,[2,2]);
    const secondRoleResponse=await post('/account/system-role-directory-page',{query:secondName,limit:15},reader);
    assert.equal(secondRoleResponse.status(),200);
    const secondEntry=(await secondRoleResponse.json()).items.find(row=>row.id===second);
    assert.ok(secondEntry);
    const setReader=rules=>change({kind:'edit_policy',policy:readOnlyPolicy,name:readerPolicyName,description:'',
      document_json:document(rules)});
    await setReader([...readerStatements,{Effect:'Deny',Action:'iam:GetRole',Resource:secondEntry.arn}]);
    assert.equal((await post(membersPath,{role:second,limit:15},reader)).status(),403);
    await setReader([...readerStatements,{Effect:'Deny',Action:'iam:ListPersonalUsers',Resource:'*'}]);
    const stillVisible=await post(membersPath,{role:second,limit:15},reader);
    assert.equal(stillVisible.status(),200);
    assert.deepEqual((await stillVisible.json()).items.map(row=>row.id),[alice]);
    const bindingAllow={Effect:'Allow',Action:['iam:GrantRole','iam:RevokeRole'],Resource:secondEntry.arn,
      Condition:{StringEquals:{'acloud:roleownerkind':'system','acloud:bindingtargetkind':'system','acloud:bindingmode':'direct'}}};
    for(const denied of ['iam:GrantRole','iam:RevokeRole']){
      await setReader([...readerStatements,bindingAllow,{Effect:'Deny',Action:denied,Resource:secondEntry.arn}]);
      const response=await post(membersPath,{role:second,limit:15},reader);
      assert.equal(response.status(),200);
      const data=await response.json();
      assert.ok(!Object.hasOwn(data,'can_grant')&&!Object.hasOwn(data,'can_revoke'));
      const change=denied==='iam:GrantRole'?{...grantSecond,subject:bob}:{...grantSecond,kind:'revoke'};
      assert.equal((await post('/account/changes',{expected_revision:data.revision,change},reader)).status(),403);
      assert.deepEqual(await list(second),[alice]);
      assert.deepEqual(data.items.map(row=>row.id),[alice]);
    }
    await setReader(readerStatements);
    console.log('System role members: explicit grant/revoke Deny enforced only on confirmed writes.');
    console.log('System role members: 0 and 1 rows each used '+memberBudgets[0]+
      ' Policy HTTP requests; role and member list checks share one batch; no picker or write decisions.');
    await reader.goto(origin+'/account/admins');
    const blocked=reader.waitForResponse(r=>new URL(r.url()).pathname==='/api/account/system-role-directory-page'
      &&r.request().postDataJSON()?.query===firstName);
    await reader.getByRole('textbox',{name:'搜索系统角色'}).fill(firstName);
    const hidden=await blocked;
    assert.equal(hidden.status(),200);
    assert.deepEqual((await hidden.json()).items.map(row=>row.id),[first]);
    await reader.getByRole('button',{name:'查看系统角色 '+firstName,exact:true}).waitFor();
    assert.equal((await post('/account/system-role-members-page',{role:first,limit:15},reader)).status(),403);
    await reader.getByRole('textbox',{name:'搜索系统角色'}).fill(secondName);
    await reader.getByRole('button',{name:'查看系统角色 '+secondName,exact:true}).click();
    const readerMembers=reader.getByTestId('system-role-members');
    await readerMembers.getByRole('link',{name:'system-role-fixture-alice',exact:true}).waitFor();
    let memberWrites=0;
    const countMemberWrites=r=>{if(new URL(r.url()).pathname==='/api/account/changes')memberWrites++;};
    reader.on('request',countMemberWrites);
    await readerMembers.getByRole('button',{name:'添加角色成员'}).waitFor();
    await readerMembers.getByRole('button',{name:'更换 system-role-fixture-alice'}).waitFor();
    await readerMembers.getByRole('button',{name:'移除 system-role-fixture-alice'}).click();
    const readerRemoval=reader.getByRole('dialog',{name:'移除角色成员'});
    await readerRemoval.getByRole('button',{name:'取消',exact:true}).click();
    assert.deepEqual(await list(second),[alice]);
    assert.equal(memberWrites,0);
    await readerMembers.getByRole('button',{name:'移除 system-role-fixture-alice'}).click();
    const readerDenied=reader.waitForResponse(r=>new URL(r.url()).pathname==='/api/account/changes');
    await readerRemoval.getByRole('button',{name:'确认移除',exact:true}).click();
    assert.equal((await readerDenied).status(),403);
    await readerRemoval.getByRole('alert').waitFor();
    await readerRemoval.getByRole('button',{name:'取消',exact:true}).click();
    assert.deepEqual(await list(second),[alice]);
    assert.equal(memberWrites,1);
    reader.off('request',countMemberWrites);
    const candidatesForReader=await post('/account/users-page',{query:'system-role-fixture-',limit:15},reader);
    assert.equal(candidatesForReader.status(),200,await candidatesForReader.text());
    assert.deepEqual(new Set((await candidatesForReader.json()).users.map(row=>row.id)),new Set([alice,bob]));
    await readerMembers.getByRole('link',{name:'system-role-fixture-alice',exact:true}).click();
    const previewPath='/api/account/user-role-revoke-preview';
    assert.equal((await post('/account/user-role-revoke-preview',{})).status(),404);
    let previewCount=0,readerWrites=0;
    reader.on('request',r=>{
      const path=new URL(r.url()).pathname;
      if(path===previewPath)previewCount++;
      if(path==='/api/account/changes')readerWrites++;
    });
    const readerRoles=reader.getByTestId('personal-user-details');
    await readerRoles.getByRole('row').filter({hasText:secondName}).waitFor();
    assert.equal(previewCount,0,'viewing the list must not request a revoke check');
    const blockedRow=readerRoles.getByRole('row').filter({hasText:secondName});
    const readerConfirm=reader.getByRole('dialog',{name:'撤销系统角色'});
    const confirmRevoke=()=>blockedRow.getByRole('button',{name:'撤销',exact:true}).click();
    await confirmRevoke();
    await readerConfirm.waitFor();
    await reader.keyboard.press('Escape');
    await readerConfirm.waitFor({state:'hidden'});
    assert.equal(previewCount,0,'open and cancel must not precheck the write');
    assert.equal(readerWrites,0,'cancel must not submit a mutation');
    await confirmRevoke();
    const deniedWrite=reader.waitForResponse(r=>new URL(r.url()).pathname==='/api/account/changes');
    await readerConfirm.getByRole('button',{name:'撤销',exact:true}).click();
    assert.equal((await deniedWrite).status(),403);
    await readerRoles.getByRole('alert').waitFor();
    await readerConfirm.waitFor({state:'hidden'});
    assert.equal(readerWrites,1);
    assert.equal(previewCount,0);
    assert.deepEqual(await list(second),[alice]);
    await readerRoles.getByRole('tab',{name:'用户组',exact:true}).click();
    await readerRoles.getByRole('row').filter({hasText:teamName}).waitFor();
    async function personGroups(user){
      const response=await post('/account/user-relations-page',{user,tab:'groups',page:{limit:30}},reader);
      assert.equal(response.status(),200,await response.text());
      return (await response.json()).items.map(row=>row.id);
    }
    assert.deepEqual(await personGroups(bob),[],'another directory user is not an authorized relation target');
    const editReader=statements=>change({kind:'edit_policy',policy:readOnlyPolicy,name:readerPolicyName,
      description:'Local browser regression fixture',document_json:document(statements)});
    await editReader([...readerStatements,{Effect:'Deny',Action:'iam:ViewMemberPermissions',Resource:aliceArn}]);
    assert.deepEqual(await personGroups(alice),[],'explicit Deny must hide the relation in the same session');
    await editReader(readerStatements);
    assert.deepEqual(await personGroups(alice),[group]);
    // The group list permission is scoped to its owning project, not to a
    // GetGroup action for each output row.
    const moreGroups=[];
    for(const code of ['extra-a','extra-b']){
      const id=(await change({kind:'group',scope:project,code,name:'账号关联测试 '+code})).id;
      await change({kind:'group_member',group:id,user:alice});
      moreGroups.push(id);
    }
    const groupIds=[group,...moreGroups].sort();
    assert.deepEqual((await personGroups(alice)).sort(),groupIds);
    await editReader([...readerStatements,{Effect:'Deny',Action:'iam:GetGroup',Resource:'*'}]);
    assert.deepEqual((await personGroups(alice)).sort(),groupIds,'individual reads must not filter this list');
    const groupsResponse=reader.waitForResponse(r=>new URL(r.url()).pathname==='/api/account/user-relations-page'
      &&r.request().postDataJSON()?.tab==='groups');
    await readerRoles.getByRole('button',{name:'刷新',exact:true}).click();
    assert.equal((await groupsResponse).status(),200);
    await readerRoles.getByRole('row').filter({hasText:'账号关联测试 extra-b'}).waitFor();
    await editReader([...readerStatements,{Effect:'Deny',Action:'iam:ListGroups',Resource:'*'}]);
    assert.deepEqual(await personGroups(alice),[]);
    await editReader(readerStatements);
    assert.deepEqual((await personGroups(alice)).sort(),groupIds);
    const readableSecond=await post('/account/system-role-directory-page',{query:secondName,limit:15});
    const secondArn=(await readableSecond.json()).items.find(row=>row.id===second).arn;
    const personRoles=async()=>{
      const response=await post('/account/user-relations-page',{user:alice,tab:'roles',page:{limit:30}},reader);
      assert.equal(response.status(),200,await response.text());
      return response.json();
    };
    await editReader([...readerStatements,
      {Effect:'Allow',Action:'iam:RevokeRole',Resource:secondArn},
      {Effect:'Deny',Action:'iam:GetRole',Resource:secondArn}]);
    const readableRelation=await personRoles();
    assert.ok(readableRelation.items.some(row=>row.id===second),'GetRole Deny must not filter an authorized ListRoles collection');
    const hiddenSecond=await post('/account/system-role-directory-page',{query:secondName,limit:15},reader);
    assert.equal(hiddenSecond.status(),200);
    assert.deepEqual((await hiddenSecond.json()).items.map(row=>row.id),[second],
      'GetRole Deny does not change an independently authorized role collection');
    assert.equal((await post('/account/system-role-members-page',{role:second,limit:15},reader)).status(),403);
    await editReader([...readerStatements,{Effect:'Deny',Action:'iam:ListRoles',Resource:'*'}]);
    assert.deepEqual((await personRoles()).items,[],'explicit ListRoles Deny must hide the relation');
    await editReader(readerStatements);
    assert.ok((await personRoles()).items.some(row=>row.id===second));
    const groupProofRole=(await change({kind:'role',scope:project,name:'继承来源集合验收',policies:[]})).id;
    const groupBindings=groupIds.map(id=>({kind:'grant',scope:project,subject_kind:'group',subject:id,role:groupProofRole}));
    await change(groupBindings[0]);
    const log=process.env.ACLOUD_SCOPE_POLICY_LOG;
    async function inheritedRows(expected){
      if(log)await new Promise(resolve=>setTimeout(resolve,100));
      const off=log&&fs.statSync(log).size;
      const result=(await personRoles()).items.filter(row=>row.id===groupProofRole);
      assert.equal(result.length,expected);
      if(!log)return {count:null,rows:result};
      await new Promise(resolve=>setTimeout(resolve,100));
      const events=fs.readFileSync(log).subarray(off).toString().split('\n')
        .filter(line=>line.startsWith('{')).map(JSON.parse);
      const exact=events.filter(e=>e.event==='policy_decision'&&e.username==='system-role-fixture-bob');
      const projected=events.filter(e=>e.event==='group_source_projection'&&e.username==='system-role-fixture-bob');
      assert(!exact.some(e=>e.action.toLowerCase()==='iam:getgroup'),'inherited rows must not be checked by name');
      assert.equal(projected.length,1);
      assert.equal(projected[0].evaluation_programs,1);
      return {count:new Set([...exact,...projected].map(e=>e.policy_request_id)).size,rows:result};
    }
    const singleSource=await inheritedRows(1);
    await change(groupBindings[1]);
    await change(groupBindings[2]);
    const threeSources=await inheritedRows(3);
    assert.deepEqual(threeSources.rows.map(row=>row.source_id).sort(),groupIds);
    if(log)assert.equal(threeSources.count,singleSource.count);
    const groupRows=await post('/account/user-relations-page',{user:alice,tab:'groups',page:{limit:30}},reader);
    const deniedSource=(await groupRows.json()).items.find(row=>row.id===groupIds[1]);
    await editReader([...readerStatements,{Effect:'Deny',Action:'iam:GetGroup',Resource:deniedSource.arn}]);
    assert(!(await inheritedRows(2)).rows.some(row=>row.source_id===deniedSource.id));
    await editReader(readerStatements);
    assert.equal((await inheritedRows(3)).rows.length,3);
    for(const binding of groupBindings)await change({...binding,kind:'revoke'});
    console.log('Inherited role sources: fixed Policy request count, explicit GetGroup denial, no individual evaluation.');
    await readerRoles.getByRole('tab',{name:'角色',exact:true}).click();


    await page.goto(origin+'/account/admins');
    await select(secondName);
    await members.getByRole('link',{name:'system-role-fixture-alice',exact:true}).click();
    const ownerRoleRow=page.getByTestId('personal-user-details').getByRole('row').filter({hasText:secondName});
    await ownerRoleRow.getByRole('button',{name:'撤销',exact:true}).click();
    await write(page.getByRole('dialog',{name:'撤销系统角色'}),'撤销',{...grantSecond,kind:'revoke'});
    await ownerRoleRow.waitFor({state:'hidden'});
    assert.deepEqual(await list(second),[]);
    // Submit the actual Account console form. Naming a person as owner
    // records the association but must not give even the list capability.
    await page.goto(origin+'/account/');
    await page.getByRole('row').filter({hasText:'default'}).first().waitFor();
    await page.getByRole('button',{name:'新建账号',exact:true}).click();
    await page.getByText('负责人不会自动获得权限。创建后可在 IAM 授予所需角色。',{exact:true}).waitFor();
    const form=page.locator('form').filter({has:page.locator('[name=id]')});
    const code='explicit-owner-browser';
    const scope='a/'+code;
    await form.locator('[name=id]').fill(code);
    const selector=page.getByRole('combobox',{name:'账号负责人'});
    await selector.click();
    await selector.locator('input').fill('system-role-fixture-alice');
    await page.getByRole('option',{name:/system-role-fixture-alice/}).click();
    const created=pending();
    await form.getByRole('button',{name:'保存',exact:true}).click();
    const createdResponse=await created;
    assert.equal(createdResponse.status(),201,await createdResponse.text());
    assert.equal(createdResponse.request().postDataJSON().change.owner_user,alice);
    await page.getByRole('link',{name:code,exact:true}).click();
    await page.waitForURL('**/accounts/detail/users?account='+code);
    await page.getByText(/负责人：.*system-role-fixture-alice/).waitFor();
    const owner=await browser.newPage();
    await login(owner,'system-role-fixture-alice');
    assert.equal((await post('/scoped/workspace-members-page',{scope,limit:30},owner)).status(),403);
    const roles=await post('/account/user-relations-page',{user:alice,tab:'roles',page:{limit:30}});
    assert.equal(roles.status(),200,await roles.text());
    const rolePage=await roles.json();
    const ownerRoles=rolePage.items;
    assert.ok(ownerRoles.every(row=>row.scope!==scope));
    const selfService=ownerRoles.find(row=>row.id==="system/personal-self-service");
    assert.ok(selfService);
    assert.ok(ownerRoles.every(row=>!Object.hasOwn(row,'can_revoke')));
    const revoke=(role,expected_revision=rolePage.revision)=>post('/account/changes',{
      expected_revision,change:{kind:'revoke',scope:'system',subject_kind:'user',subject:alice,role}
    });
    assert.equal((await revoke(selfService.id,rolePage.revision-1)).status(),409);
    assert.equal((await revoke(first)).status(),404);
    await readerRoles.getByRole("row").filter({hasText:selfService.name}).waitFor();
    assert.equal(await readerRoles.getByRole("row").filter({hasText:selfService.name}).getByRole("button",{name:"撤销",exact:true}).count(),1);
    await page.goto(origin+"/account/users/detail/roles?user="+encodeURIComponent(alice));
    const selfRow=page.getByTestId("personal-user-details").getByRole("row").filter({hasText:selfService.name});
    let ownerPreviews=0;
    page.on('request',r=>{if(new URL(r.url()).pathname===previewPath)ownerPreviews++;});
    await selfRow.getByRole("button",{name:"撤销",exact:true}).click();
    const confirm=page.getByRole("dialog",{name:"撤销系统角色"});
    await confirm.waitFor();
    await page.keyboard.press('Escape');
    await confirm.waitFor({state:'hidden'});
    assert.equal(ownerPreviews,0);
    const afterCancel=await post('/account/user-relations-page',{user:alice,tab:'roles',page:{limit:30}});
    assert.equal(afterCancel.status(),200);
    assert.ok((await afterCancel.json()).items.some(row=>row.id===selfService.id),'Escape must not revoke the binding');
    await selfRow.getByRole("button",{name:"撤销",exact:true}).click();
    await confirm.waitFor();
    const bumped=await addRole('验收 · 刷新撤销版本');
    assert.ok(bumped.id);
    const staleWrite=pending();
    const freshPage=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/account/user-relations-page'&&r.status()===200);
    await confirm.getByRole('button',{name:'撤销',exact:true}).click();
    assert.equal((await staleWrite).status(),409);
    await freshPage;
    await confirm.waitFor({state:'hidden'});
    await selfRow.getByRole("button",{name:"撤销",exact:true}).click();
    await write(page.getByRole("dialog",{name:"撤销系统角色"}),"撤销",{...grantSecond,kind:"revoke",role:selfService.id});
    await selfRow.waitFor({state:"hidden"});
    assert.equal(ownerPreviews,0);
    assert.equal((await owner.request.get(origin+"/api/session")).status(),403);
    // Creating a person and granting a role remain separate writes.
    await page.goto(origin+'/account/users?new=1');
    const editor=page.getByTestId('form-person'), newcomer='onboarding-followup';
    await editor.locator('[name=username]').fill(newcomer);
    await editor.locator('[name=name]').fill('新建用户后续授权');
    await editor.locator('[name=password]').fill(password);
    const personWrite=pending();
    await editor.getByRole('button',{name:'保存',exact:true}).click();
    const personResponse=await personWrite;
    assert.equal(personResponse.status(),201);
    const directoryMatch=await post('/account/users-page',{query:newcomer,limit:15});
    assert.equal(directoryMatch.status(),200);
    const matches=(await directoryMatch.json()).users.filter(user=>user.username===newcomer);
    assert.equal(matches.length,1);
    const personId=matches[0].id;
    const followup=page.getByRole('link',{name:'查看新用户的角色'});
    await followup.waitFor();
    const next=await followup.getAttribute('href');
    assert.equal(next,'/account/users/detail/roles?user='+encodeURIComponent(personId));
    assert.deepEqual(await list(second),[],'saving the person must not grant the chosen system role');
    await followup.click();
    const createdDetails=page.getByTestId('personal-user-details');
    await createdDetails.getByRole('heading',{name:'新建用户后续授权',exact:true}).waitFor();
    assert.deepEqual(await list(second),[],'navigating to roles must not write a grant');
    await createdDetails.getByRole('button',{name:'授予系统角色'}).click();
    const picker=page.getByRole('dialog',{name:'授予系统角色'});
    const newcomerPage=await browser.newPage();
    const denied=await post('/login',{username:newcomer,password},newcomerPage);
    assert.equal(denied.status(),403);
    assert.equal(denied.headers()['set-cookie'],undefined);
    // Grant a user-defined policy for this exact principal through the Account UI.
    const sessionName='验收 · 登录本人会话';
    const policy=(await change({kind:'policy',scope:'system',name:sessionName,document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'iam:GetOwnSession',
        Resource:'arn:acloud:iam:::user/'+personId}]
    })})).id;
    const sessionRole=(await change({kind:'role',scope:'system',name:sessionName,policies:[policy]})).id;
    await picker.getByRole('textbox',{name:'搜索系统角色'}).fill(sessionName);
    await picker.getByRole('row').filter({hasText:sessionName}).locator('label.arco-radio').click();
    const binding={...grantSecond,role:sessionRole,subject:personId};
    await write(picker,'授予',binding);
    assert.deepEqual(await list(sessionRole),[personId],'only a confirmed grant should add the new person');
    await login(newcomerPage,newcomer);
    await change({...binding,kind:'revoke'},'/account/changes');
    assert.equal((await newcomerPage.request.get(origin+'/api/session')).status(),403);
    // A delegated operator may use the personal grant picker without the
    // broad system workspace menu, but only for visible and grantable roles.
    const pickerPrefix='验收 · 精确授权 ';
    const selectableName=pickerPrefix+'可授权', deniedName=pickerPrefix+'拒绝', hiddenName=pickerPrefix+'不展示';
    const selectable=(await addRole(selectableName)).id;
    const unavailableRole=(await addRole(deniedName)).id;
    const unreadableRole=(await addRole(hiddenName)).id;
    const roleArn=async id=>{
      const pageData=await post('/account/system-role-directory-page',{query:id,limit:15});
      assert.equal(pageData.status(),200,await pageData.text());
      const found=(await pageData.json()).items.find(row=>row.id===id);
      assert.ok(found,id);
      return found.arn;
    };
    const goodArn=await roleArn(selectable), badArn=await roleArn(unavailableRole), hiddenArn=await roleArn(unreadableRole);
    const delegateName='system-role-exact-delegate';
    const delegateId=(await change({kind:'user',username:delegateName,password},'/account/changes')).id;
    await change({kind:'grant',role:'system/personal-self-service',scope:'system',subject_kind:'user',subject:delegateId});
    const exactName='Exact system role delegation';
    const statements=[
      {Effect:'Allow',Action:['iam:ViewAccountConsole','iam:ListPersonalUsers','iam:ListGrantOptions'],Resource:'arn:acloud:iam:::workspace/system'},
      {Effect:'Allow',Action:['iam:GetUser','iam:ViewMemberPermissions'],Resource:aliceArn},
      {Effect:'Allow',Action:'iam:GetRole',Resource:[goodArn,badArn]},
      {Effect:'Allow',Action:'iam:GrantRole',Resource:[goodArn,badArn,hiddenArn],Condition:{StringEquals:{
        'acloud:roleownerkind':'system','acloud:bindingtargetkind':'system','acloud:bindingmode':'direct',
      }}},
      {Effect:'Deny',Action:'iam:ListWorkspace',Resource:'*'},
      {Effect:'Deny',Action:'iam:GrantRole',Resource:badArn},
    ];
    const exactPolicy=(await change({kind:'policy',scope:'system',name:exactName,document_json:document(statements)})).id;
    const exactRole=(await change({kind:'role',scope:'system',name:exactName,policies:[exactPolicy]})).id;
    await change({kind:'grant',role:exactRole,scope:'system',subject_kind:'user',subject:delegateId});
    const delegate=await browser.newPage();
    await login(delegate,delegateName);
    const optionsPath='/account/system-role-options-page';
    const optionRequest=(user=alice)=>post(optionsPath,{user,page:{query:pickerPrefix.trim(),limit:15}},delegate);
    assert.equal((await optionRequest(bob)).status(),403,'target must be visible');
    const optionsLog=process.env.ACLOUD_SCOPE_POLICY_LOG;
    // Use the same signed-in request client as the picker, with no active tab
    // requesting options behind this sample. Count transport requests via IDs.
    for(const [search,expected] of [[selectableName,1],[pickerPrefix.trim(),3]]){
      const offset=fs.statSync(optionsLog).size;
      const reply=await post(optionsPath,{user:alice,page:{query:search,limit:15}},delegate);
      assert.equal(reply.status(),200,await reply.text());
      assert.equal((await reply.json()).items.length,expected);
      const events=fs.readFileSync(optionsLog).subarray(offset).toString().split('\n')
        .filter(line=>line.startsWith('{')&&line.endsWith('}')).map(JSON.parse);
      const decisions=events.filter(e=>e.event==='policy_decision'&&e.username===delegateName);
      assert.deepEqual(decisions.map(e=>e.action).sort(),
        ['iam:GetUser','iam:ListGrantOptions','iam:ListPersonalUsers','iam:ViewAccountConsole']);
      const ids=new Set(decisions.map(e=>e.policy_request_id));
      assert.equal(ids.size,2);
      assert.equal(new Set(decisions.filter(e=>e.action!=='iam:ViewAccountConsole').map(e=>e.policy_request_id)).size,1);
      assert.equal(events.filter(e=>e.event==='http_request'&&e.route==='/v1/scoped/evaluate'
        &&e.method==='POST'&&e.status===200&&ids.has(e.policy_request_id)).length,2);
    }
    const noOptions={Effect:'Deny',Action:'iam:ListGrantOptions',Resource:'arn:acloud:iam:::workspace/system'};
    const setPickerPolicy=rules=>change({kind:'edit_policy',policy:exactPolicy,name:exactName,description:'',
      document_json:document(rules)});
    await setPickerPolicy([...statements,noOptions]);
    assert.equal((await optionRequest()).status(),403,'ListGrantOptions independently denies the picker');
    assert.equal((await post('/account/users-page',{user:alice,limit:15},delegate)).status(),200,
      'ListGrantOptions denial does not change exact person visibility');
    await setPickerPolicy(statements);
    assert.equal((await optionRequest()).status(),200);
    console.log('System role choices: 1 and 3 rows each used 2 real Policy HTTP requests; grant-options denial and recovery verified.');

    const candidatesForDelegate=()=>post('/account/users-page',{query:'system-role-fixture-',limit:15},delegate);
    const eligible=await candidatesForDelegate();
    assert.equal(eligible.status(),200,await eligible.text());
    const eligibleBody=await eligible.json();
    assert.deepEqual(new Set(eligibleBody.users.map(row=>row.id)),new Set([alice,bob]),
      'ListPersonalUsers is sufficient for candidate summaries; GetUser protects detail');
    assert.equal(eligibleBody.next_after,null);
    assert.equal((await post('/account/system-role-members-page',{role:selectable,limit:15},delegate)).status(),403,
      'GrantRole does not imply ListRoleGrants');
    await delegate.goto(origin+'/account/users/detail/roles?'+new URLSearchParams({user:alice}));
    await delegate.getByTestId('personal-user-details').getByRole('button',{name:'授予系统角色'}).click();
    const exactPicker=delegate.getByRole('dialog',{name:'授予系统角色'});
    const fetched=delegate.waitForResponse(r=>new URL(r.url()).pathname==='/api'+optionsPath
      &&r.request().postDataJSON()?.page.query===pickerPrefix.trim());
    await exactPicker.getByRole('textbox',{name:'搜索系统角色'}).fill(pickerPrefix.trim());
    const offered=await fetched;
    assert.equal(offered.status(),200,await offered.text());
    assert.deepEqual(new Set((await offered.json()).items.map(row=>row.id)),
      new Set([selectable,unavailableRole,unreadableRole]));
    await exactPicker.getByText(deniedName,{exact:true}).waitFor();
    await exactPicker.getByText(hiddenName,{exact:true}).waitFor();
    await exactPicker.getByRole('row').filter({hasText:selectableName}).locator('label.arco-radio').click();
    const wrote=delegate.waitForResponse(r=>new URL(r.url()).pathname==='/api/account/changes');
    await exactPicker.getByRole('button',{name:'授予',exact:true}).click();
    const committed=await wrote;
    assert.equal(committed.status(),201,await committed.text());
    assert.deepEqual(await list(selectable),[alice]);
    const noRepeat=await optionRequest();
    assert.equal(noRepeat.status(),200);
    assert.deepEqual(new Set((await noRepeat.json()).items.map(row=>row.id)),
      new Set([unavailableRole,unreadableRole]));
    const remaining=await candidatesForDelegate();
    assert.equal(remaining.status(),200);
    assert.deepEqual(new Set((await remaining.json()).users.map(row=>row.id)),new Set([alice,bob]),
      'the collection must not reveal role bindings by excluding candidates');
    const revBefore=(await (await page.request.get(origin+'/api/session')).json()).revision;
    const duplicate=await post('/account/changes',{expected_revision:revBefore,change:{...grantSecond,role:selectable}},delegate);
    assert.equal(duplicate.status(),409,await duplicate.text());
    assert.equal((await post('/account/changes',{expected_revision:revBefore,change:{...grantSecond,role:unavailableRole}},delegate)).status(),403);
    assert.equal((await (await page.request.get(origin+'/api/session')).json()).revision,revBefore);
    assert.deepEqual(await list(unavailableRole),[]);
    await change({kind:'edit_policy',policy:exactPolicy,name:exactName,description:'',
      document_json:document([...statements,{Effect:'Deny',Action:'iam:ViewAccountConsole',Resource:'*'}])});
    assert.equal((await optionRequest()).status(),403,'picker must honor the same Account product gate as the write');
    await delegate.close();
    console.log('System role directory uses ListRoles only; exact detail permission and grants remain independent.');
    console.log('Exact system-role picker: no menu permission required; visible target, conditional grant, explicit Deny, duplicate exclusion and product admission verified.');

    // Owners are listed by directory permission, not delegation permission.
    const ownerOptions=(query,who=reader)=>post('/account/owner-options-page',{query,limit:15},who);
    const readOnlyOwners=await ownerOptions('system-role-fixture-');
    assert.equal(readOnlyOwners.status(),200,await readOnlyOwners.text());
    assert.deepEqual(new Set((await readOnlyOwners.json()).users.map(user=>user.id)),new Set([alice,bob]));
    const creatorName='验收 · 委派创建账号';
    const creatorPolicy=(await change({kind:'policy',scope:'system',name:creatorName,document_json:document([
      {Effect:'Allow',Action:'iam:CreateAccount',Resource:'arn:acloud:iam:::workspace/system'},
      {Effect:'Allow',Action:'iam:DelegateWorkspaceAdmin',Resource:[aliceArn,'arn:acloud:iam:::user/'+bob]},
      {Effect:'Deny',Action:'iam:DelegateWorkspaceAdmin',Resource:'arn:acloud:iam:::user/'+bob},
    ])})).id;
    const creatorRole=(await change({kind:'role',scope:'system',name:creatorName,policies:[creatorPolicy]})).id;
    const creatorBinding={kind:'grant',scope:'system',subject_kind:'user',subject:bob,role:creatorRole};
    await change(creatorBinding);
    const choices=await ownerOptions('system-role-fixture-');
    assert.equal(choices.status(),200,await choices.text());
    assert.deepEqual(new Set((await choices.json()).users.map(user=>user.id)),new Set([alice,bob]));
    let rev=(await (await page.request.get(origin+'/api/session')).json()).revision;
    const invalid=(await post('/account/changes',{expected_revision:rev,
      change:{kind:'account',code:'denied-delegation-test',name:'Denied owner fixture',owner_user:bob}},reader));
    assert.equal(invalid.status(),403);
    assert.equal((await (await page.request.get(origin+'/api/session')).json()).revision,rev);

    await reader.goto(origin+'/account/');
    await reader.getByRole('button',{name:'新建账号',exact:true}).click();
    const delegatedForm=reader.locator('form').filter({has:reader.locator('[name=id]')});
    await delegatedForm.locator('[name=id]').fill('delegated-owner-fixture');
    const delegatedPicker=reader.getByRole('combobox',{name:'账号负责人'});
    await delegatedPicker.click();
    await delegatedPicker.locator('input').fill('system-role-fixture-');
    await reader.getByRole('option',{name:/system-role-fixture-alice/}).click();
    const createdByReader=reader.waitForResponse(r=>new URL(r.url()).pathname==='/api/account/changes'
      &&r.request().method()==='POST');
    await delegatedForm.getByRole('button',{name:'保存',exact:true}).click();
    const accepted=await createdByReader;
    assert.equal(accepted.status(),201,await accepted.text());
    assert.equal(accepted.request().postDataJSON().change.owner_user,alice);
    await change({...creatorBinding,kind:'revoke'});
    assert.equal((await ownerOptions('system-role-fixture-')).status(),200);
    rev=(await (await page.request.get(origin+'/api/session')).json()).revision;
    const cannotCreate=await post('/account/changes',{expected_revision:rev,
      change:{kind:'account',code:'creator-revoked-fixture',name:'Creator revoked',owner_user:alice}},reader);
    assert.equal(cannotCreate.status(),403);
    assert.equal((await (await page.request.get(origin+'/api/session')).json()).revision,rev);
    await editReader([...readerStatements,{Effect:'Deny',Action:'iam:ListPersonalUsers',Resource:'*'}]);
    assert.equal((await ownerOptions('system-role-fixture-')).status(),403);
    assert.equal((await post('/account/users-page',{query:'system-role-fixture-',limit:15},reader)).status(),403);
    console.log('Owner and available-person options use ListPersonalUsers; denied delegation or grant still fails on submission.');
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
