const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI,password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
const account='a/group-edit-lab',project=account+'/default';
const username='group-edit-account-admin';
const editRole='system/builtin-account-admin',readRole='system/builtin-account-reader';

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const platform=await browser.newPage();
    const page=await browser.newPage({viewport:{width:1440,height:960}});
    page.setDefaultTimeout(12000);
    const post=(tab,path,data,intent)=>tab.request.post(origin+'/api'+path,{data,
      headers:{Origin:origin,...(intent?{'X-ACloud-Intent':intent}:{})}});
    const login=async (tab,user)=>{
      const res=await post(tab,'/login',{username:user,password});
      assert.equal(res.status(),200,await res.text());
    };
    await login(platform,'admin');
    const rev=async tab=>(await (await tab.request.get(origin+'/api/session')).json()).revision;
    async function change(tab,body,status=201,active=null){
      const response=await post(tab,'/scoped/changes',{expected_revision:await rev(tab),change:body,
        ...(active?{active_role:{account,role:active}}:{})});
      assert.equal(response.status(),status,await response.text());
      return response.json();
    }
    const description='Résumé du compte de test';
    const person=await post(platform,'/account/changes',{expected_revision:await rev(platform),
      change:{kind:'user',username,name:'Group edit account owner',details:{description,email:'',phone:''},password}},'account-admin');
    assert.equal(person.status(),201,await person.text());
    const user=(await person.json()).id;
    await change(platform,{kind:'grant',scope:'system',role:'system/personal-self-service',subject_kind:'user',subject:user});
    await change(platform,{kind:'account',code:'group-edit-lab',name:'Group edit lab',owner_user:user});
    await change(platform,{kind:'grant',scope:account,role:editRole,subject_kind:'user',subject:user});
    await change(platform,{kind:'grant',scope:account,role:readRole,subject_kind:'user',subject:user});
    const create=async(scope,code)=>(await change(platform,{kind:'group',scope,code,name:'Group edit sample',description:code})).id;
    const accountGroup=await create(account,'account-sample');
    const projectGroup=await create(project,'project-sample');
    const foreignGroup=await create('a/default','foreign-sample');
    await login(page,username);
    const list=(p='',role='')=>origin+'/iam/groups?'+new URLSearchParams({account:'group-edit-lab',project:p,role});
    const action=async code=>{
      const row=page.getByRole('region',{name:'用户组列表'}).getByRole('row').filter({hasText:code});
      await row.getByRole('button',{name:/更多操作/}).click();
      await page.getByText('编辑用户组',{exact:true}).click();
    };
    await page.goto(list('default'));
    const catalogRequests=[];
    page.on('request',r=>{if(new URL(r.url()).pathname.startsWith('/api/scoped/catalog/'))catalogRequests.push(r.url());});
    const read=(scope,group,role,tab=page)=>post(tab,'/scoped/group-item',{scope,group,
      ...(role?{active_role:{account,role}}:{})});
    const form=page.getByTestId('form-group-profile');
    async function verifyEditor(code,scope,id,active,projectFilter,value){
      const meta=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/group-item');
      await action(code);
      const response=await meta;
      assert.equal(response.status(),200,await response.text());
      assert.deepEqual(response.request().postDataJSON(),{scope,group:id,...(active?{active_role:{account,role:active}}:{})});
      const row=(await response.json()).group;
      assert.equal(row.id,id);assert.equal(row.owner,scope);assert.equal(row.code,code);
      assert.equal(new URL(page.url()).searchParams.get('project'),projectFilter);
      await form.getByLabel('显示名称').fill(value);
      await form.getByLabel('说明（可选）').fill('Updated description');
      const saved=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
      await form.getByRole('button',{name:'保存',exact:true}).click();
      const mutation=await saved;
      assert.equal(mutation.status(),201,await mutation.text());
      assert.equal(mutation.request().postDataJSON().change.group,id);
      assert.equal(mutation.request().postDataJSON().expected_revision,(await response.json()).revision);
      await page.waitForURL(list(projectFilter,active));
      assert.equal((await (await read(scope,id,active)).json()).group.name,value);
    }
    await verifyEditor('account-sample',account,accountGroup,'','default','Account group from project');
    await page.goto(list('',editRole));
    await verifyEditor('account-sample',account,accountGroup,editRole,'','Account group from account');
    await verifyEditor('project-sample',project,projectGroup,editRole,'','Project group from account');
    assert.equal((await read(account,projectGroup,editRole)).status(),403);
    assert.equal((await read('a/default',foreignGroup,null)).status(),403);
    const readonly=await read(account,accountGroup,readRole);
    assert.equal(readonly.status(),200);
    const unchanged=await rev(page);
    await change(page,{kind:'edit_group',group:accountGroup,name:'not authorized',description:''},403,readRole);
    assert.equal(await rev(page),unchanged);
    const readOnlyContext=(role,extra={})=>post(page,'/scoped/groups-page',{scope:project,active_role:{account,role},limit:15,...extra});
    const directory=await readOnlyContext(readRole);
    assert.equal(directory.status(),200,await directory.text());
    assert((await directory.json()).items.some(row=>row.id===accountGroup&&row.owner_name==='Group edit lab'));
    const ownedOnly=await readOnlyContext(readRole,{project_only:true});
    assert.equal(ownedOnly.status(),200);
    assert.deepEqual((await ownedOnly.json()).items.map(row=>row.id),[projectGroup]);
    await page.goto(list('default',readRole));
    await page.getByRole('region',{name:'用户组列表'}).getByRole('row').filter({hasText:'account-sample'}).waitFor();

    // The same user has a broader role, but a selected project-only reader
    // cannot borrow its account/group read. A separate deny wins over Allows.
    const metadata=(await (await post(platform,'/scoped/groups-page',{scope:account,limit:15})).json()).items;
    const parentArn=metadata.find(row=>row.id===accountGroup).arn;
    const ownedMetadata=(await (await post(platform,'/scoped/groups-page',{scope:project,limit:15})).json()).items;
    const childArn=ownedMetadata.find(row=>row.id===projectGroup).arn;
    const roleFor=async(name,statements)=>{
      const policy=(await change(platform,{kind:'policy',scope:account,name,
        document_json:JSON.stringify({Version:'2012-10-17',Statement:statements})})).id;
      return (await change(platform,{kind:'role',scope:account,name,policies:[policy]})).id;
    };
    const projectReader=await roleFor('Exact project group reader',[
      {Effect:'Allow',Action:['iam:ListWorkspace','iam:GetAccount','iam:GetProject','iam:GetRole'],Resource:'*'},
      {Effect:'Allow',Action:'iam:GetGroup',Resource:childArn},
      {Effect:'Allow',Action:'iam:ListGroups',Resource:'*',Condition:{Null:{'acloud:workspaceproject':'false'}}},
    ]);
    await change(platform,{kind:'grant',scope:account,role:projectReader,subject_kind:'user',subject:user});
    const narrow=await readOnlyContext(projectReader);
    assert.equal(narrow.status(),200);
    assert.deepEqual((await narrow.json()).items.map(row=>row.id),[projectGroup]);
    const denyRole=await roleFor('Parent group deny',[{Effect:'Deny',Action:'iam:GetGroup',Resource:parentArn}]);
    const deny={scope:account,role:denyRole,subject_kind:'user',subject:user};
    await change(platform,{kind:'grant',...deny});
    const denied=await readOnlyContext(readRole);
    assert.equal(denied.status(),200);
    assert((await denied.json()).items.some(row=>row.id===accountGroup));
    assert.equal((await read(account,accountGroup,readRole)).status(),403);
    const denyParentList=await roleFor('Parent groups list deny',[
      {Effect:'Deny',Action:'iam:ListGroups',Resource:'*',Condition:{Null:{'acloud:workspaceproject':'true'}}},
    ]);
    const listDeny={scope:account,role:denyParentList,subject_kind:'user',subject:user};
    await change(platform,{kind:'grant',...listDeny});
    assert.deepEqual((await (await readOnlyContext(readRole)).json()).items.map(row=>row.id),[projectGroup]);
    await change(platform,{kind:'revoke',...listDeny});
    await change(platform,{kind:'revoke',...deny});
    const restored=await readOnlyContext(readRole);
    assert((await restored.json()).items.some(row=>row.id===accountGroup));
    // Old unscoped member-entry URLs no longer mount the free-text form.
    const oldMemberForm=new URL(list('default',editRole));
    oldMemberForm.pathname+='/actions';
    oldMemberForm.searchParams.set('action','group_member');
    await page.goto(oldMemberForm.href);
    const directoryPanel=page.getByRole('region',{name:'用户组列表'});
    const groupRow=directoryPanel.getByRole('row').filter({hasText:'project-sample'});
    await groupRow.waitFor();
    assert.equal(await page.getByTestId('form-group_member').count(),0);
    const picker=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/workspace-members-page');
    await groupRow.getByRole('button',{name:'添加用户 Project group from account'}).click();
    const candidates=await picker;
    assert.equal(candidates.status(),200,await candidates.text());
    assert.deepEqual(candidates.request().postDataJSON(),{
      scope:project,for_group:projectGroup,active_role:{account,role:editRole},query:'',limit:30,cursor:null,
    });
    await page.getByRole('dialog',{name:'添加用户'}).waitFor();
    await page.keyboard.press('Escape');
    await page.getByRole('dialog',{name:'添加用户'}).waitFor({state:'hidden'});
    const descriptionMatch=await post(page,'/scoped/workspace-members-page',{
      scope:project,for_group:projectGroup,active_role:{account,role:editRole},
      limit:1,query:'RÉSUMÉ DU COMPTE',
    });
    assert.equal(descriptionMatch.status(),200,await descriptionMatch.text());
    const descriptionPage=await descriptionMatch.json();
    assert.deepEqual(descriptionPage.items.map(row=>row.id),[user]);
    assert.equal(descriptionPage.items[0].description,description);
    assert.equal(descriptionPage.next_cursor,null);
    const pickerInRole=(role,group)=>post(page,'/scoped/workspace-members-page',{
      scope:project,for_group:group,active_role:{account,role},limit:15,
    });
    // New coded groups share the same ARN spelling. Add a readable code to
    // an existing ID to exercise both distinct resource names.
    const imported=(await change(platform,{kind:'group',scope:project,id:'fixture-group-id',name:'Imported group fixture'})).id;
    const prefix=childArn.slice(0,childArn.lastIndexOf('/')+1);
    const alias=prefix+'fixture-group-id', canonical=prefix+'fixture-group-code';
    assert.equal((await pickerInRole(editRole,imported)).status(),200,'group without a code');
    await change(platform,{kind:'edit_group',group:imported,code:'fixture-group-code',name:'Imported group fixture'});
    const changedDirectory=await post(page,'/scoped/groups-page',{scope:project,active_role:{account,role:editRole},limit:30});
    assert.equal(changedDirectory.status(),200,await changedDirectory.text());
    assert.equal((await changedDirectory.json()).items.find(row=>row.id===imported)?.arn,canonical);
    for(const [suffix,resource] of [['canonical',canonical],['alias',alias]]){
      const role=await roleFor('Group picker write deny '+suffix,[{Effect:'Deny',Action:'iam:AddGroupMember',Resource:resource}]);
      const binding={scope:account,role,subject_kind:'user',subject:user};
      await change(platform,{kind:'grant',...binding});
      const candidates=await pickerInRole(editRole,imported);
      assert.equal(candidates.status(),200,await candidates.text());
      assert.ok((await candidates.json()).items.some(row=>row.id===user));
      const before=await rev(page);
      await change(page,{kind:'group_members',group:imported,users:[user]},403,editRole);
      assert.equal(await rev(page),before);
      await change(platform,{kind:'revoke',...binding});
    }
    for(const [suffix,action,resource] of [
      ['canonical','iam:GetGroup',canonical],['alias','iam:GetGroup',alias],['directory','iam:ListUsers','*'],
    ]){
      const role=await roleFor('Group picker read deny '+suffix,[{Effect:'Deny',Action:action,Resource:resource}]);
      const binding={scope:account,role,subject_kind:'user',subject:user};
      await change(platform,{kind:'grant',...binding});
      assert.equal((await pickerInRole(editRole,imported)).status(),403,'picker ignored '+suffix+' read denial');
      await change(platform,{kind:'revoke',...binding});
      assert.equal((await pickerInRole(editRole,imported)).status(),200,'picker did not recover after '+suffix);
    }
    await change(page,{kind:'group_members',group:imported,users:[user]},201,editRole);
    const afterAdd=await pickerInRole(editRole,imported);
    assert.equal(afterAdd.status(),200);
    assert.ok(!(await afterAdd.json()).items.some(row=>row.id===user),'already linked member must be excluded');
    console.log('Group candidates authorize only ListUsers and exact GetGroup; write denial is checked on submission and existing links stay filtered.');
    const exactEditor=await roleFor('Exact group editor without menu access',[
      {Effect:'Allow',Action:['iam:GetAccount','iam:GetProject','iam:GetRole'],Resource:'*'},
      {Effect:'Allow',Action:'iam:GetGroup',Resource:parentArn},
      {Effect:'Allow',Action:'iam:UpdateGroup',Resource:'*',
        Condition:{StringEquals:{'acloud:workspaceaccount':parentArn.split(':')[4]}}},
      {Effect:'Deny',Action:'iam:ListWorkspace',Resource:'*'},
    ]);
    await change(platform,{kind:'grant',scope:account,role:exactEditor,subject_kind:'user',subject:user});
    const editUrl=new URL(list('',exactEditor));
    editUrl.pathname+='/actions';
    editUrl.searchParams.set('action','edit_group');
    editUrl.searchParams.set('id',accountGroup);
    const loading=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/group-item');
    await page.goto(editUrl.href);
    const exactItem=await loading;
    assert.equal(exactItem.status(),200,await exactItem.text());
    const exactData=await exactItem.json();
    assert.equal(exactData.group.id,accountGroup);
    assert.equal('items' in exactData,false);
    assert.equal((await read(project,projectGroup,exactEditor)).status(),403,'selected editor cannot borrow GetGroup');
    await form.getByLabel('显示名称').fill('Edited without menu access');
    const exactSave=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
    await form.getByRole('button',{name:'保存',exact:true}).click();
    const exactResult=await exactSave;
    assert.equal(exactResult.status(),201,await exactResult.text());
    assert.equal((await (await read(account,accountGroup,exactEditor)).json()).group.name,'Edited without menu access');
    const stopWriteRole=await roleFor('Group update deny',[{Effect:'Deny',Action:'iam:UpdateGroup',Resource:parentArn}]);
    const stopWrite={scope:account,role:stopWriteRole,subject_kind:'user',subject:user};
    await change(platform,{kind:'grant',...stopWrite});
    const writeDeniedRevision=await rev(page);
    assert.equal((await read(account,accountGroup,exactEditor)).status(),200,'write deny must not also deny reads');
    await change(page,{kind:'edit_group',group:accountGroup,name:'Must not change',description:''},403,exactEditor);
    assert.equal(await rev(page),writeDeniedRevision);
    assert.equal((await (await read(account,accountGroup,exactEditor)).json()).group.name,'Edited without menu access');
    await change(platform,{kind:'revoke',...stopWrite});
    await change(platform,{kind:'grant',...deny});
    assert.equal((await read(account,accountGroup,exactEditor)).status(),403,'explicit GetGroup Deny overrides the selected editor');
    console.log('Exact group editor loads and saves without ListWorkspace; different group and explicit GetGroup Deny still blocked.');
    assert.deepEqual(catalogRequests,[]);
    console.log('Account-admin group editing: inherited account group and native account/project rows, exact ownership, workspace preserved, foreign/mismatched targets and read-only mutation denied.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
