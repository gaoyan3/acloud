const {accountPerson}=require('./account-person-fixture.cjs');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=process.env.ACLOUD_IAM_TEST;
const host=name=>{const url=new URL(home);url.hostname=name+'.acloud.example.test';return url.origin;};
const scope='a/ops', project=scope+'/dev', foreign='a/foreign';
const pw=crypto.randomBytes(24).toString('base64url');
const builtin=type=>'system/builtin-'+type;
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+new URL(home).port,bypass:'localhost,127.0.0.1'}});
  try{
    async function login(user,password=pw){
      const page=await browser.newPage({viewport:{width:1360,height:920}});
      await page.goto(home);
      await page.getByTestId('login-username').fill(user);
      await page.getByLabel('密码',{exact:true}).fill(password);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
      return page;
    }
    async function api(page,url,data){
      return page.evaluate(async({url,data})=>{
        const response=await fetch('/api'+url,data?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)}:{});
        return {status:response.status,data:await response.json().catch(()=>null)};
      },{url,data});
    }
    const entry=(page,scope)=>api(page,'/scoped/workspace-context',{product:'iam',scope});
    const roles=(page,where)=>api(page,'/scoped/workspace-roles-page',{account:scope,scope:where,limit:30});
    const pageFor=(page,scope,kind='role')=>api(page,'/scoped/catalog-page',{
      workspace:{scope,all_projects:false},kind,limit:100
    });
    async function list(page,scope,kind){
      const result=await pageFor(page,scope,kind);
      assert.equal(result.status,200,JSON.stringify(result));
      assert.equal(result.data.next_cursor,null);
      return result.data.items;
    }
    async function item(page,scope,kind,id){
      const result=await api(page,'/scoped/catalog-item',{workspace:{scope,all_projects:false},kind,id});
      assert.equal(result.status,200,JSON.stringify(result));
      return result.data.item;
    }
    const root=await login('gaoyan',process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    let rev=(await api(root,'/session')).data.revision;
    async function write(page,change,status=201,role){
      const data={expected_revision:rev,change,...(role?{active_role:{account:scope,role}}:{})};
      const result=change.kind==='user'?await accountPerson(page,data):await api(page,'/scoped/changes',data);
      assert.equal(result.status,status,JSON.stringify({change,result},(k,v)=>k==='password'?undefined:v));
      if(status===201)rev=result.data.revision;
      else assert.equal((await api(root,'/session')).data.revision,rev);
      return result.data;
    }
    for(const username of ['account-owner','account-reader','project-owner','project-reader']){
      await write(root,{kind:'user',username,password:pw});
      await write(root,{kind:'grant',scope:'system',role:'system/personal-self-service',subject_kind:'user',subject:username});
    }
    await write(root,{kind:'account',code:'ops',owner_user:'account-owner'});
    await write(root,{kind:'account',code:'foreign',owner_user:'gaoyan'});
    const owner=await login('account-owner');
    await write(owner,{kind:'project',account:scope,code:'before-grant'},403);
    await write(root,{kind:'grant',scope,role:builtin('account-admin'),subject_kind:'user',subject:'account-owner'});
    await write(owner,{kind:'project',account:scope,code:'dev'},201,builtin('account-admin'));
    for(const [user,s,admin] of [['account-reader',scope,false],['project-owner',project,true],['project-reader',project,false]]){
      await write(root,{kind:'add_member',scope:s,username:user});
      if(admin)await write(root,{kind:'grant',scope:s,subject_kind:'user',subject:user,role:builtin('project-admin')});
      if(!admin)await write(root,{kind:'grant',scope:s,subject_kind:'user',subject:user,
        role:builtin(s===scope?'account-reader':'project-reader')});
    }
    for(const [user,id] of [['account-owner','account-admin'],['account-reader','account-reader'],['project-owner','project-admin'],['project-reader','project-reader']]){
      const page=await login(user);
      const result=await roles(page,project);
      assert.equal(result.status,200,JSON.stringify(result));
      assert.deepEqual(result.data.items.map(x=>x.id).sort(),[builtin(id),'system/personal-self-service'].sort());
      assert.equal((await pageFor(page,foreign)).status,403);
      assert.equal((await pageFor(page,project)).status,200);
      if(id.endsWith('reader')){
        await write(page,{kind:'group',scope:project,code:'must-not-write',name:'Denied'},403);
        await write(page,{kind:'project',account:scope,code:'must-not-create'},403);
      }
      if(id==='project-admin'){
        await write(page,{kind:'group',scope:project,code:'project-local',name:'Local group'});
        await write(page,{kind:'group',scope,code:'account-escape',name:'Scope violation'},403);
      }
    }
    const wildcard=builtin('account-admin');
    const detail=await api(owner,'/scoped/catalog-item',{workspace:{scope,all_projects:false},kind:'policy',id:wildcard});
    assert.equal(detail.status,200,JSON.stringify(detail));
    assert.deepEqual(JSON.parse(detail.data.item.document).Statement,[{Effect:'Allow',Action:'*',Resource:'*',
      Condition:{Null:{'acloud:workspaceaccount':'false'}}}]);
    const targetHere='arn:jaco:docs:::bucket/account-admin-scope/here';
    const targetThere='arn:jaco:docs:::bucket/account-admin-scope/there';
    const targetSystem='arn:jaco:docs:::bucket/account-admin-scope/system';
    await write(root,{kind:'add_member',scope:foreign,username:'account-owner'});
    for(const [id,scope] of [[targetHere,project],[targetThere,foreign+'/default'],[targetSystem,'system']])
      await write(root,{kind:'resource',scope,id,name:'Wildcard boundary fixture',resource_type:'object'});
    const decision=async(page,id)=>{const r=await api(page,'/scoped/check',{action:'docs:Get',resources:[id]});
      assert.equal(r.status,200,JSON.stringify(r));return r.data.checks[0].decision;};
    // docs:Get is registered but was not in the previous enumerated template.
    assert.equal(await decision(owner,targetHere),'allow');
    assert.equal(await decision(owner,targetThere),'implicit_deny');
    assert.equal(await decision(owner,targetSystem),'implicit_deny');
    await write(owner,{kind:'account',code:'impossible',owner_user:'account-owner'},403);
    await write(owner,{kind:'role',scope:project,name:'复用已授权引用的策略',policies:[wildcard]});
    await write(root,{kind:'grant',subject_kind:'user',subject:'account-owner',role:builtin('project-reader'),scope:project});
    const change={kind:'group',scope:project,code:'selected-role-write',name:'切换角色写入验收'};
    await write(owner,change,403,builtin('project-reader'));
    await write(owner,change,201,builtin('account-admin'));
    await write(root,{kind:'grant',subject_kind:'user',subject:'project-owner',role:wildcard,scope:project});
    const projectOwner=await login('project-owner');
    assert.equal(await decision(projectOwner,targetHere),'allow');
    assert.equal(await decision(projectOwner,targetThere),'implicit_deny');
    assert.equal(await decision(projectOwner,targetSystem),'implicit_deny');
    await write(root,{kind:'revoke',subject_kind:'user',subject:'project-owner',role:wildcard,scope:project});
    const reader=await login('account-reader');
    assert.equal(await decision(reader,targetHere),'implicit_deny');
    await write(root,{kind:'grant',subject_kind:'user',subject:'account-reader',role:wildcard,scope});
    assert.equal(await decision(reader,targetHere),'allow');
    await write(root,{kind:'revoke',subject_kind:'user',subject:'account-reader',role:wildcard,scope});
    assert.equal(await decision(reader,targetHere),'implicit_deny');
    console.log('Account wildcard: previously unlisted action allowed inside the account; sibling/system denied, reusable role stays within its exact project, revoke effective.');
    for(const kind of ['role','policy']){
      const ids=new Set((await list(owner,scope,kind)).map(x=>x.id));
      for(const template of ['account-admin','account-reader','project-admin','project-reader'])
        assert.ok(ids.has(builtin(template)),`missing ${kind} template: ${template}`);
    }
    const grants=await api(owner,'/scoped/grants-page',{scope,limit:30});
    assert.equal(grants.status,200);
    const administrator=grants.data.items.find(x=>x.role===builtin('account-admin'));
    assert.ok(administrator&&!Object.hasOwn(administrator,'can_revoke'));
    const temporary={scope,role:administrator.role,subject_kind:'user',subject:'account-reader'};
    await write(root,{kind:'grant',...temporary});
    await write(owner,{kind:'revoke',...temporary});
    const remaining=await api(owner,'/scoped/grants-page',{scope,limit:30});
    assert.equal(remaining.status,200);
    const keys=page=>page.data.items.map(x=>[x.scope,x.kind,x.subject,x.role,x.all_projects]);
    assert.deepEqual(keys(remaining),keys(grants));
    await owner.goto(host('iam')+'/?scope='+encodeURIComponent(scope));
    await owner.getByRole('heading',{name:'用户',exact:true}).waitFor();
    const nav=owner.getByRole('navigation',{name:'管理工作区'});
    assert.equal((await nav.getByRole('link').allTextContents())[0],'用户');
    assert.equal(await nav.getByRole('link',{name:'总览',exact:true}).count(),0);
    await owner.goto(host('iam')+'/roles?scope='+encodeURIComponent(scope));
    await owner.getByRole('heading',{name:'角色',exact:true}).waitFor();
    await owner.getByRole('row').filter({hasText:'账号只读'}).waitFor();
    await owner.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'01-四种内置角色.png'),animations:'disabled'});
    const policy=(await write(root,{kind:'policy',scope:project,name:'禁止创建用户组',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Deny',Action:'iam:CreateGroup',Resource:'*'}]})})).id;
    const role=(await write(root,{kind:'role',scope:project,name:'拒绝探针',policies:[policy]})).id;
    await write(root,{kind:'grant',subject_kind:'user',subject:'account-owner',role,scope:project});
    const denied={kind:'group',scope:project,code:'blocked-by-policy',name:'Blocked'};
    await write(owner,denied,403);
    await write(owner,denied,403,builtin('account-admin'));
    await write(owner,{...denied,scope,code:'account-not-affected'},201);
    await write(root,{kind:'revoke',subject_kind:'user',subject:'account-owner',role,scope:project});
    await write(owner,denied,201);
    const delegatedPolicy=(await write(root,{kind:'policy',scope:project,name:'只允许新建用户组',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'iam:CreateGroup',Resource:'*'}]})})).id;
    const delegatedRole=(await write(root,{kind:'role',scope:project,name:'建组委派',policies:[delegatedPolicy]})).id;
    await write(root,{kind:'grant',subject_kind:'user',subject:'project-reader',role:delegatedRole,scope:project});
    const delegated=await login('project-reader');
    await write(delegated,{kind:'group',scope:project,code:'delegated-group',name:'Delegated group'},201,delegatedRole);
    await write(delegated,{kind:'group',scope,code:'outside-grant',name:'Outside scope'},403,delegatedRole);
    // Read routes must also honor an IAM policy denial, not only membership.
    await write(owner,{kind:'add_member',scope:project,username:'unused-invite'},400);
    const readPolicy=(await write(root,{kind:'policy',scope:project,name:'禁止读取授权目录',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Deny',Action:[
        'iam:ListRoles','iam:ListUsers','iam:ViewEntitlements','iam:ListGrantOptions','iam:ViewMemberPermissions'
      ],Resource:'*'}]})})).id;
    const readDeny=(await write(root,{kind:'role',scope:project,name:'目录读取拒绝',policies:[readPolicy]})).id;
    await write(root,{kind:'grant',subject_kind:'user',subject:'account-owner',role:readDeny,scope:project});
    const checks=[];
    for(const [url,body] of [
      ['/scoped/catalog-page',{workspace:{scope:project,all_projects:false},kind:'role',limit:15}],
      ['/scoped/entitlements-page',{scope:project,tab:'grants',limit:15}],
      ['/scoped/grant-options-page',{account:scope,target:{kind:'projects',ids:[project]},kind:'role',limit:20}],
      ['/scoped/user-permissions-page',{scope:project,user:'project-reader',collection:'roles'}]
    ]){
      const response=await api(owner,url,body);
      assert.equal(response.status,403,JSON.stringify({url,response}));
      checks.push({url,status:response.status,response:response.data});
    }
    assert.equal((await pageFor(owner,scope)).status,200);
    await owner.goto(host('iam')+'/users?scope='+encodeURIComponent(project));
    await owner.getByText('当前角色没有查看此范围用户列表的权限。',{exact:true}).waitFor();
    await owner.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'03-IAM后端拒绝目录读取.png'),animations:'disabled'});
    require('node:fs').writeFileSync(path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-denied-read-responses.json'),JSON.stringify(checks,null,2));
    await write(root,{kind:'revoke',subject_kind:'user',subject:'account-owner',role:readDeny,scope:project});
    assert.equal((await pageFor(owner,project)).status,200);
    // Source each exact native IAM ARN from the authority; don't match on ID substrings.
    const sampleBody=JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'docs:Get',Resource:'*'}]});
    const protectedPolicy=(await write(root,{kind:'policy',scope:project,name:'受保护策略',document_json:sampleBody})).id;
    const allowedPolicy=(await write(root,{kind:'policy',scope:project,name:'普通策略',document_json:sampleBody})).id;
    const protectedRole=(await write(root,{kind:'role',scope:project,name:'受保护角色'})).id;
    const allowedRole=(await write(root,{kind:'role',scope:project,name:'普通角色'})).id;
    const policyArn=(await item(owner,project,'policy',protectedPolicy)).arn;
    const roleArn=(await item(owner,project,'role',protectedRole)).arn;
    const accountScope=(await entry(owner,project)).data.selected;
    const objectRules=(await write(root,{kind:'policy',scope,name:'仅禁止指定 IAM 对象',reusable:true,
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Deny',Action:['iam:GetPolicy','iam:AttachPolicy'],Resource:policyArn},
        {Effect:'Deny',Action:['iam:GetRole','iam:AttachRolePolicy'],Resource:roleArn},
        {Effect:'Deny',Action:'iam:UpdateProject',Resource:accountScope.arn}
      ]})})).id;
    const objectDeny=(await write(root,{kind:'role',scope,name:'对象拒绝',policies:[objectRules]})).id;
    await write(root,{kind:'grant',subject_kind:'user',subject:'account-owner',role:objectDeny,scope});
    await write(owner,{kind:'edit_workspace',id:project,name:'不允许的修改'},403);
    await write(owner,{kind:'role_policies',role:protectedRole,policies:[allowedPolicy]},403);
    await write(owner,{kind:'role_policies',role:allowedRole,policies:[protectedPolicy]},403);
    await write(owner,{kind:'role_policies',role:allowedRole,policies:[allowedPolicy]},201);
    const listedRoles=await list(owner,project,'role');
    const listedPolicies=await list(owner,project,'policy');
    assert(listedRoles.some(x=>x.id===protectedRole));
    assert(listedPolicies.some(x=>x.id===protectedPolicy));
    assert(listedRoles.some(x=>x.id===allowedRole));
    assert(listedPolicies.some(x=>x.id===allowedPolicy));
    for(const [kind,id] of [['role',protectedRole],['policy',protectedPolicy]]){
      const detail=await api(owner,'/scoped/catalog-item',{workspace:{scope:project,all_projects:false},kind,id});
      assert.equal(detail.status,403,JSON.stringify(detail));
    }
    const hiddenDefault=(await entry(owner,scope+'/default')).data.selected;
    const hidePolicy=(await write(root,{kind:'policy',scope,name:'禁止查看指定项目',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Deny',Action:'iam:GetProject',Resource:hiddenDefault.arn}
      ]})})).id;
    const hideRole=(await write(root,{kind:'role',scope,name:'限制项目查看',policies:[hidePolicy]})).id;
    await write(root,{kind:'grant',subject_kind:'user',subject:'account-owner',role:hideRole,scope});
    assert.equal((await entry(owner,scope+'/default')).data.scope_unavailable,true);
    assert.equal((await pageFor(owner,scope+'/default')).status,200);
    assert.equal((await pageFor(owner,project)).status,200);
    console.log('IAM exact ARNs: blocked only the targeted project read and edit, role edit and policy attachment; unrelated objects remain available');
    await write(root,{kind:'revoke',scope:project,subject_kind:'user',subject:'project-owner',role:builtin('project-admin')});
    const demoted=await login('project-owner');
    assert.equal((await roles(demoted,project)).status,403);
    await write(demoted,{kind:'group',scope:project,code:'demoted',name:'Denied'},403);
    console.log('Default roles: 4 assignments, cross-account isolation, only-read direct POST denied, role switching, policy explicit Deny, revocation and demotion passed');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
