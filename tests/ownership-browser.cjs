const {urlScope}=require('./workspace-url-fixture.cjs');
const {accountPerson}=require('./account-person-fixture.cjs');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const app=process.env.ACLOUD_IAM_TEST;
const iam=new URL(app);iam.hostname='iam.acloud.example.test';
const password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
const out=process.env.ACLOUD_CONSOLE_OUT;
const account='a/engineering',project=account+'/monitoring',other='a/customer/apps';
const arn=id=>'arn:jaco:docs:::bucket/'+id;
const scopeLevels=[
  {scope:'system',ownership:{level:'system',scope_id:'system',account_id:null,project_id:null}},
  {scope:account,ownership:{level:'account',scope_id:account,account_id:account,project_id:null}},
  {scope:project,ownership:{level:'project',scope_id:project,account_id:account,project_id:project}},
];
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],
    proxy:{server:'http://127.0.0.1:'+new URL(app).port,bypass:'localhost,127.0.0.1'}});
  try{
    const page=await browser.newPage({viewport:{width:1320,height:820}});
    const faults=[];
    page.on('pageerror',err=>faults.push(err.message));
    const login=async(p,user)=>{
      await p.goto(app);
      await p.getByTestId('login-username').fill(user);
      await p.getByLabel('密码',{exact:true}).fill(password);
      await p.getByTestId('login-submit').click();
      await p.getByTestId('home-iam').click();
      await p.getByRole('heading',{name:'用户',exact:true}).waitFor();
    };
    const api=async(p,url,body)=>{
      return p.evaluate(async({url,body})=>{
        const r=await fetch('/api'+url,body===undefined?{}:{
          method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),
        });
        return {status:r.status,data:await r.json()};
      },{url,body});
    };
    const write=async(change,status=201,p=page)=>{
      const session=(await api(p,'/session')).data;
      const result=await (change.kind==='user'?accountPerson(p,{expected_revision:session.revision,change}):api(p,'/scoped/changes',{expected_revision:session.revision,change}));
      assert.equal(result.status,status,JSON.stringify(result));
    };
    const list=async(scope,kind,p=page,all_projects=false)=>{
      const request=kind==='group'
        ?api(p,'/scoped/groups-page',{scope,all_projects,limit:30})
        :api(p,'/scoped/catalog-page',{workspace:{scope,all_projects},kind,limit:30});
      const result=await request;
      assert.equal(result.status,200,JSON.stringify(result));
      assert.equal(result.data.next_cursor,null);
      return result.data.items;
    };
    const resourceScope=async(id,p=page)=>{
      const result=await api(p,'/scoped/check',{action:'docs:Get',resources:[id]});
      assert.equal(result.status,200,JSON.stringify(result));
      return result.data.checks[0].scope;
    };
    const tab=async(name)=>page.getByRole('navigation',{name:'管理工作区'}).getByRole('link',{name,exact:true}).click();
    await login(page,'gaoyan');
    await write({kind:'account',owner_user:'gaoyan',id:'engineering',name:'研发中心'});
    await write({kind:'project',account,id:'monitoring',name:'监控项目'});
    await write({kind:'account',owner_user:'gaoyan',id:'customer',name:'交付中心'});
    await write({kind:'project',account:'a/customer',id:'apps',name:'交付项目'});
    const doc=JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'docs:Get',Resource:'*'}]});
    for(const {scope,ownership} of scopeLevels){
      await write({kind:'policy',scope,id:'reader',name:'只读'+ownership.level,reusable:true,document_json:doc});
      await write({kind:'role',scope,id:'reader',name:'角色'+ownership.level,reusable:true,policies:[scope+'/reader']});
      await write({kind:'group',scope,id:'reader',name:'用户组'+ownership.level});
      await write({kind:'resource',scope,id:arn(ownership.level),name:'资源'+ownership.level,resource_type:'object'});
      for(const kind of ['policy','role','group']){
        const object=(await list(scope,kind)).find(item=>item.owner===scope&&item.name.endsWith(ownership.level));
        assert.ok(object,kind+' missing in '+scope);
        assert.deepEqual(object.ownership,ownership);
      }
      assert.equal(await resourceScope(arn(ownership.level)),scope);
    }
    const inheritedPolicies=(await list(project,'policy')).filter(p=>p.owner!==project);
    assert.ok(inheritedPolicies.some(p=>p.id==='system/reader'));
    for(const inherited of inheritedPolicies){
      assert.equal(inherited.ownership.scope_id,inherited.owner);
      assert.notEqual(inherited.ownership.level,'project');
    }
    await write({kind:'resource',scope:other,id:arn('other'),name:'外部项目资源',resource_type:'object'});
    await write({kind:'project',account,id:'network',name:'网络项目'});
    await write({kind:'resource',scope:account+'/network',id:arn('net'),name:'网络报表',resource_type:'object'});
    assert.deepEqual(await Promise.all(['net','project','other'].map(id=>resourceScope(arn(id)))),
      [account+'/network',project,other]);
    await write({kind:'resource',scope:project,id:arn('manual'),name:'监控报表',resource_type:'object'});
    await page.goto(iam.origin+'/?'+new URLSearchParams({scope:account}));
    await page.getByRole('heading',{name:'用户',exact:true}).waitFor();
    assert.equal(await page.getByRole('navigation',{name:'管理工作区'}).getByRole('link',{name:'资源',exact:true}).count(),0);
    assert.equal(await resourceScope(arn('manual')),project);
    const projectFilter=page.getByTestId('project-switch');
    assert.match(await projectFilter.textContent(),/全部项目/);
    await page.getByTestId('person-menu').click();
    assert.equal(await page.getByText('系统工作区',{exact:true}).count(),0);
    await page.keyboard.press('Escape');
    await page.screenshot({path:path.join(out,'03-全部项目.png'),animations:'disabled'});
    await projectFilter.click();
    await page.getByRole('option',{name:'监控项目',exact:true}).click();
    await page.waitForURL(url=>urlScope(url)===project);
    assert.equal(urlScope(page.url()),project);

    // Switch to the owning account; role creation must not offer another account as an owner.
    await page.goto(iam.origin+'/roles?'+new URLSearchParams({scope:'a/customer'}));
    await page.getByTestId('open-role').click();
    const opts=page.getByTestId('field-select-policies');
    await opts.click();
    await page.getByRole('option',{name:/只读system/}).waitFor();
    assert.equal(await page.getByRole('option',{name:/只读project|只读account/}).count(),0);
    await page.keyboard.press('Escape');
    await page.getByTestId('form-role').getByRole('button',{name:'取消',exact:true}).click();
    await write({kind:'user',username:'reader-user',name:'监控访客',password});
    await write({kind:'grant',scope:'system',subject_kind:'user',subject:'reader-user',role:'system/personal-self-service'});
    await write({kind:'add_member',username:'reader-user',scope:project});
    await write({kind:'grant',scope:project,subject_kind:'user',subject:'reader-user',role:'system/builtin-project-reader'});
    await write({kind:'grant',scope:project,subject_kind:'user',subject:'reader-user',role:'system/reader'});
    const metadataName='监控资源归属读取';
    await write({kind:'policy',scope:project,name:metadataName,document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'iam:GetResource',Resource:'*'}]
    })});
    const metadataPolicy=(await list(project,'policy')).find(item=>item.name===metadataName);
    assert.ok(metadataPolicy);
    await write({kind:'role',scope:project,name:metadataName,policies:[metadataPolicy.id]});
    const metadataRole=(await list(project,'role')).find(item=>item.name===metadataName);
    assert.ok(metadataRole);
    await write({kind:'grant',scope:project,subject_kind:'user',subject:'reader-user',role:metadataRole.id});
    const guest=await browser.newPage();
    await login(guest,'reader-user');
    const membersIn=scope=>api(guest,'/scoped/workspace-members-page',{scope,limit:15});
    assert.equal((await membersIn(account+'/network')).status,403);
    assert.equal((await membersIn(account)).status,403);
    assert.equal(await resourceScope(arn('manual'),guest),project);
    assert.equal(await resourceScope(arn('net'),guest),null);
    assert.match(await guest.getByTestId('project-switch').textContent(),/全部项目/);

    await write({kind:'resource',scope:other,id:arn('bad'),name:'错误归属',resource_type:'object'},403,guest);
    const check=await api(guest,'/scoped/check',{action:'docs:Get',resources:[arn('manual'),arn('other')]});
    assert.equal(check.status,200,JSON.stringify(check));
    assert.deepEqual(check.data.checks.map(x=>[x.scope,x.decision]),[[project,'allow'],[null,'implicit_deny']]);
    const clusterPolicy=JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'kubernetes:ListClusters',Resource:'*'}]});
    await write({kind:'policy',scope:'system',id:'browse-clusters',name:'查看集群',reusable:true,document_json:clusterPolicy});
    await write({kind:'role',scope:'system',id:'browse-clusters',name:'集群只读',reusable:true,policies:['system/browse-clusters']});
    await write({kind:'grant',scope:project,subject_kind:'user',subject:'reader-user',role:'system/browse-clusters'});
    await write({kind:'resource',scope:project,id:'arn:acloud:kubernetes:::cluster/engineering-monitoring',name:'监控集群',resource_type:'cluster'});
    await write({kind:'resource',scope:account+'/network',id:'arn:acloud:kubernetes:::cluster/engineering-network',name:'网络联调集群',resource_type:'cluster'});
    const kube=new URL(app);kube.hostname='kubernetes.acloud.example.test';
    await guest.goto(kube.href);
    await guest.getByText('监控集群',{exact:true}).waitFor();
    assert.match(await guest.getByTestId('project-switch').textContent(),/全部项目/);
    assert.equal(await guest.getByText('网络联调集群',{exact:true}).count(),0);
    assert.deepEqual(faults,[]);
    console.log('Ownership: four object types × three levels; UI owner selection, target policy filtering, inheritance and cross-account authorization verified.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
