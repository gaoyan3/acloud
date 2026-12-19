const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI;
const password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,
    args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const root=await browser.newPage(),delegate=await browser.newPage();
    delegate.setDefaultTimeout(12000);
    const post=(who,path,data,intent)=>who.request.post(origin+'/api'+path,{
      data,headers:{Origin:origin,...(intent?{'X-ACloud-Intent':intent}:{})}});
    const expect=async(response,status)=>{
      assert.equal(response.status(),status,await response.text());
      return response.json();
    };
    const login=(tab,username)=>post(tab,'/login',{username,password}).then(r=>expect(r,200));
    const rev=async tab=>(await (await tab.request.get(origin+'/api/session')).json()).revision;
    await login(root,'admin');
    const change=async(change,tab=root,status=201,path='/scoped/changes',intent)=>
      expect(await post(tab,path,{expected_revision:await rev(tab),change},intent),status);
    const addRole=async(name,policies=[],scope='system')=>(await change({kind:'role',scope,name,policies})).id;
    const addUser=async username=>(await change({kind:'user',username,password},root,201,'/account/changes','account-admin')).id;
    const addPolicy=async(name,Statement)=>(await change({kind:'policy',scope:'system',name,
      document_json:JSON.stringify({Version:'2012-10-17',Statement})})).id;
    const operator=await addUser('system-grant-delegate'), username='system-grant-recipient';
    const recipient=await addUser(username);
    const searchable='Exact system option';
    const roleIds=[];
    for(const suffix of ['Alpha','Beta','Read only','Explicit deny','Wrong binding condition','No GetRole']){
      roleIds.push(await addRole(searchable+' '+suffix));
    }
    const [alpha,beta,,denied,wrongCondition,noRead]=roleIds;
    const tenant=await addRole(searchable+' Tenant',[],'a/default');
    const arn=id=>'arn:acloud:iam:::role/'+id.split('/').at(-1);
    const resource={Action:'iam:GrantRole',Resource:[arn(alpha),arn(beta),arn(denied),arn(noRead)]};
    const statements=[
      {Effect:'Allow',Action:['iam:GetOwnSession','iam:ListOwnWorkspaces'],Resource:'arn:acloud:iam:::user/'+operator},
      {Effect:'Allow',Action:['iam:ListWorkspace','iam:ListGrantOptions','iam:ListRoleGrants'],Resource:'arn:acloud:iam:::workspace/system'},
      {Effect:'Deny',Action:'iam:ViewAccountConsole',Resource:'*'},
      {Effect:'Allow',Action:'iam:GetRole',Resource:roleIds.filter(id=>id!==noRead).map(arn)},
      {Effect:'Allow',...resource,Condition:{StringEquals:{
        'acloud:roleownerkind':'system','acloud:bindingtargetkind':'system','acloud:bindingmode':'direct',
      }}},
      {Effect:'Deny',Action:'iam:GrantRole',Resource:arn(denied)},
      {Effect:'Allow',Action:'iam:GrantRole',Resource:arn(wrongCondition),Condition:{StringEquals:{'acloud:bindingtargetkind':'project'}}},
    ];
    const policy=await addPolicy('Exact system role delegation',statements);
    const operatorRole=await addRole('Exact system role operator',[policy]);
    const operatorBinding={kind:'grant',scope:'system',subject_kind:'user',subject:operator,role:operatorRole};
    await change(operatorBinding);
    await login(delegate,'system-grant-delegate');
    const options=(patch={},tab=delegate)=>post(tab,'/scoped/system-grant-options-page',
      {limit:1,query:searchable,active_role:null,...patch});
    const first=await expect(await options(),200);
    const second=await expect(await options({cursor:first.next_cursor}),200);
    assert.equal(first.items.length,1);assert.equal(second.items.length,1);
    const pages=[first,second];
    for(let cursor=second.next_cursor;cursor;){
      const next=await expect(await options({cursor}),200);
      pages.push(next);cursor=next.next_cursor;
      assert.ok(pages.length<=roleIds.length);
    }
    assert.deepEqual(pages.flatMap(r=>r.items.map(item=>item.id)),roleIds.slice().sort());
    assert.ok(!pages.some(r=>r.items.some(item=>item.id===tenant)));
    await expect(await options({limit:101}),400);
    await expect(await options({query:'another query',cursor:first.next_cursor}),400);
    await expect(await options({cursor:first.next_cursor},root),400);
    await expect(await options({active_role:{account:'a/default',role:operatorRole}}),403);
    const previous=await rev(delegate);
    await change({kind:'grant',scope:'system',subject_kind:'user',subject:recipient,role:denied},delegate,403);
    await change({kind:'grant',scope:'system',subject_kind:'user',subject:recipient,role:wrongCondition},delegate,403);
    assert.equal(await rev(delegate),previous);
    // Lack of GetRole does not block a grant explicitly allowed by Policy.
    await change({kind:'grant',scope:'system',subject_kind:'user',subject:recipient,role:noRead},delegate);

    const legacy=[];
    delegate.on('request',r=>{if(new URL(r.url()).pathname.startsWith('/api/scoped/catalog/'))legacy.push(r.url());});
    const grantUrl=origin+'/iam/grants/actions?scope=system&action=grant';
    const optionRequests=[];
    const observeOptions=r=>{
      if(new URL(r.url()).pathname==='/api/scoped/system-grant-options-page')optionRequests.push(r);
    };
    delegate.on('request',observeOptions);
    const form=delegate.getByTestId('form-grant');
    const picker=form.getByRole('combobox',{name:'角色',exact:true});
    await delegate.goto(grantUrl);
    await picker.waitFor();
    await form.getByRole('button',{name:'取消',exact:true}).click();
    await delegate.waitForURL(u=>u.pathname==='/iam/grants');
    assert.equal(optionRequests.length,0,'unused system-role selector must not request choices');
    await delegate.goto(grantUrl);
    await form.locator('input[name=username]').fill(username);
    const initial=delegate.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/system-grant-options-page'
      &&r.request().postDataJSON()?.query==='');
    await picker.click();
    assert.equal((await initial).status(),200);
    assert.equal(optionRequests.length,1,'opening system-role selector loads its first page once');
    delegate.off('request',observeOptions);
    const response=delegate.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/system-grant-options-page'
      &&r.request().postDataJSON()?.query===searchable&&r.status()===200);
    await picker.locator('input').fill(searchable);
    const page=await (await response).json();
    assert.deepEqual(page.items.map(r=>r.id).sort(),roleIds.slice().sort());
    await delegate.getByRole('option',{name:searchable+' Alpha',exact:true}).click();
    assert.equal(await form.getByLabel('授权主体类型',{exact:true}).count(),0,'system targets only personal users');
    const saved=delegate.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
    await form.getByRole('button',{name:'保存',exact:true}).click();
    const mutation=await saved;
    await expect(mutation,201);
    assert.deepEqual(mutation.request().postDataJSON(),{expected_revision:page.revision,
      change:{kind:'grant',scope:'system',subject_kind:'user',subject:username,role:alpha}});
    await delegate.waitForURL(u=>u.pathname==='/iam/grants');
    assert.deepEqual(legacy,[]);
    const members=await expect(await post(root,'/account/system-role-members-page',{role:alpha,limit:15},'account-admin'),200);
    assert.deepEqual(members.items.map(row=>row.id),[recipient]);
    await change({...operatorBinding,kind:'revoke'});
    await expect(await options(),403);
    console.log('System grants: collection-only options and exact writes; keyset pages, real browser confirmation, independent Deny and condition on submit.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
