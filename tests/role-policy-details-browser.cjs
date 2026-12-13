const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const {accountPerson}=require('./account-person-fixture.cjs');
const home=process.env.ACLOUD_IAM_TEST;
const scope='a/default';
const adminPassword=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
const details=process.env.ACLOUD_CONSOLE_OUT;
const readerPassword=require('node:crypto').randomBytes(24).toString('base64url');

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try {
    const login=async(username,password)=>{
      const page=await browser.newPage({viewport:{width:1440,height:960}});
      await page.goto(home);
      await page.getByTestId('login-username').fill(username);
      await page.getByLabel('密码',{exact:true}).fill(password);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
      return page;
    };
    const call=(page,url,data)=>page.evaluate(async({url,data})=>{
      const r=await fetch('/api'+url,data?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)}:{});
      return {status:r.status,body:await r.json()};
    },{url,data});
    const admin=await login('admin',adminPassword);
    let rev=(await call(admin,'/session')).body.revision;
    const write=async change=>{
      const data={expected_revision:rev,change};
      const r=change.kind==='user'?await accountPerson(admin,data):await call(admin,'/scoped/changes',data);
      const body=r.body??r.data;
      assert.equal(r.status,201,JSON.stringify({kind:change.kind,body}));
      rev=body.revision;
      return body.id;
    };
    const sql='{"Version":"2012-10-17","Statement":[{"Sid":"Read","Effect":"Allow","Action":["dns:List*","dns:GetZone"],"Resource":"*"},{"Sid":"DenyChange","Effect":"Deny","NotAction":"dns:GetZone","NotResource":"arn:acloud:dns::*:*","Condition":{"StringLike":{"aws:PrincipalTag/team":"ops-*"}}}]}';
    const policy=await write({kind:'policy',scope,name:'演示策略',document_json:sql});
    await write({kind:'role',scope,name:'演示角色',policies:[policy]});
    await write({kind:'role',scope,name:'空角色',policies:[]});
    await write({kind:'user',username:'details-reader',password:readerPassword});
    await write({kind:'grant',scope:'system',subject_kind:'user',subject:'details-reader',role:'system/personal-self-service'});
    await write({kind:'add_member',scope,username:'details-reader'});
    const iam=(tab)=>home+'/iam/'+tab+'?scope='+encodeURIComponent(scope);
    await admin.goto(iam('roles'));
    await admin.getByRole('link',{name:'空角色',exact:true}).click();
    await admin.getByText('当前没有可查看的关联策略。',{exact:true}).waitFor();
    await admin.getByRole('link',{name:/返回角色列表/}).click();
    await admin.getByTestId('role-policy-details').waitFor({state:'hidden'});
    await admin.getByRole('link',{name:'演示角色',exact:true}).click();
    const role=admin.getByTestId('role-policy-details');
    await role.getByRole('link',{name:'查看策略 演示策略',exact:true}).click();
    const policyDetail=admin.getByTestId('policy-details');
    const rules=policyDetail.getByRole('table',{name:'策略规则'});
    await rules.waitFor();
    assert.equal(await rules.getByRole('row').count(),3);
    for(const name of ['允许','拒绝','除以下动作外','除以下资源外']){
      await rules.getByText(name,{exact:true}).waitFor();
    }
    await rules.getByText('1 组条件',{exact:true}).click();
    await rules.getByText('"ops-*"',{exact:true}).waitFor();
    await policyDetail.getByRole('tab',{name:'策略 JSON',exact:true}).click();
    assert.deepEqual(JSON.parse(await policyDetail.locator('pre').textContent()),JSON.parse(sql));
    if(details){fs.mkdirSync(details,{recursive:true});await admin.screenshot({path:path.join(details,'ACloud-角色关联策略.png'),animations:'disabled'});}
    await admin.goto(iam('policies'));
    await admin.getByRole('link',{name:'查看策略 演示策略',exact:true}).click();
    await admin.getByTestId('policy-details').getByRole('table',{name:'策略规则'}).waitFor();
    const reader=await login('details-reader',readerPassword);
    await reader.goto(iam('roles'));
    await reader.getByRole('link',{name:'演示角色',exact:true}).click();
    await reader.getByTestId('role-policy-details').getByRole('link',{name:'查看策略 演示策略',exact:true}).click();
    await reader.getByTestId('policy-details').getByRole('table',{name:'策略规则'}).waitFor();
    await reader.getByRole('link',{name:'返回角色详情',exact:true}).click();
    await reader.getByTestId('role-policy-details').waitFor();
    assert.equal(await reader.getByRole('button',{name:'管理策略 演示角色',exact:true}).count(),1);
    await reader.getByRole('link',{name:/返回角色列表/}).click();
    await reader.getByTestId('role-policy-details').waitFor({state:'hidden'});
    const submitRole=async(page,name,expected)=>{
      await page.getByTestId('open-role').click();
      const form=page.getByTestId('form-role');
      await form.locator('[name=name]').fill(name);
      const waiting=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes'&&r.request().method()==='POST');
      await form.getByRole('button',{name:'保存',exact:true}).click();
      const result=await waiting;
      assert.equal(result.status(),expected,JSON.stringify(await result.json()));
      return result.request().postDataJSON();
    };
    await submitRole(reader,'未许可角色',403);
    await reader.getByTestId('form-role').getByText('没有此作用域的权限',{exact:true}).waitFor();
    const scopedPolicy=await write({kind:'policy',scope,name:'只允许建角色',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Allow',Action:['iam:CreateRole','iam:GetRole'],Resource:'*'}]
    })});
    const delegated=await write({kind:'role',scope,name:'仅创建角色',policies:[scopedPolicy]});
    await write({kind:'grant',scope,subject_kind:'user',subject:'details-reader',role:delegated});
    await reader.goto(iam('roles')+'&role='+encodeURIComponent(delegated));
    const allowed=await submitRole(reader,'细粒度授权新建角色',201);
    assert.deepEqual(allowed.active_role,{account:scope,role:delegated});
    await reader.getByText('已保存',{exact:true}).waitFor();
    const saved=await call(admin,'/scoped/catalog-page',{
      workspace:{scope,all_projects:false},kind:'role',search:'细粒度授权新建角色',limit:15
    });
    assert.equal(saved.status,200);
    assert.deepEqual(saved.body.items.map(r=>r.name),['细粒度授权新建角色']);
    await reader.goto(iam('projects')+'&role='+encodeURIComponent(delegated));
    await reader.getByRole('button',{name:'新建项目',exact:true}).click();
    const project=reader.locator('form');
    await project.locator('[name=id]').fill('not-allowed');
    const onProject=reader.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes'&&r.request().method()==='POST');
    await project.getByRole('button',{name:'保存',exact:true}).click();
    const projectResult=await onProject;
    assert.equal(projectResult.status(),403);
    assert.deepEqual(projectResult.request().postDataJSON().active_role,{account:scope,role:delegated});
    console.log('Role and policy details and server-only action availability passed: denied CreateRole -> delegated 201 with exact Policy action, role-narrowed project request -> 403');
  } finally {await browser.close();}
})().catch(e=>{console.error(e);process.exit(1);});
