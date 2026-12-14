const {urlScope}=require('./workspace-url-fixture.cjs');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const root=process.env.ACLOUD_SCOPE_WEB;
const out=process.env.ACLOUD_SCOPE_SCREENSHOTS;
const admin=process.env.ACLOUD_SCOPE_ADMIN;
const localPassword=()=>crypto.randomBytes(24).toString('base64url');
const scopes={sys:'system',one:'a/engineering',two:'a/customer',net:'a/engineering/network',mon:'a/engineering/monitoring',client:'a/customer/monitoring'};
const arn=(name)=>'arn:jaco:docs:::bucket/'+name;
const a=arn('monitoring/dashboards'),b=arn('network/routes'),c=arn('customer-site/a');
const go=(s,tab='overview')=>root+'/iam/'+(tab==='overview'?'':tab==='members'?'users':tab)+(s==='system'?'':'?'+new URLSearchParams({scope:s}));
const allow='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"docs:Get","Resource":"*"}]}';
const deny='{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"docs:Get","Resource":"*"}]}';
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,args:['--no-sandbox','--disable-dev-shm-usage']});
  try {
    const browserContext=await browser.newContext({viewport:{width:1380,height:880},deviceScaleFactor:1});
    const page=await browserContext.newPage(), pageErrors=[];
    const optionsFor=(p,name)=>p.getByRole('option',{name,exact:true});
    const pick=async(p,id,label)=>{
      await p.getByTestId(id).click();
      await optionsFor(p,label).click();
    };
    const chooseAccount=async(p,id)=>{
      await p.getByTestId('person-menu').click();
      await p.getByTestId('open-account-picker').click();
      await p.getByTestId('account-choice-'+id).click();
      assert.equal(await p.getByTestId('person-accounts').isVisible(),false);
    };
    page.on('pageerror',e=>pageErrors.push(e.message));
    const login=async(p,user,pw,dst)=>{
      await p.goto(root);
      await p.getByTestId('login-username').fill(user);
      await p.getByTestId('login-password').fill(pw);
      await p.getByTestId('login-submit').click();
      await p.getByTestId('home-iam').waitFor();
      await p.goto(dst);
      await p.getByText('管理工作区',{exact:true}).waitFor();
    };
    const req=async (p,url,status=200,body,origin=root)=>{
      const response=await p.request.fetch(root+'/api/'+url,{method:body?'POST':'GET',headers:{Origin:origin},data:body});
      const value=await response.json();
      assert.equal(response.status(),status,JSON.stringify({url,value,status}));
      return value;
    };
    await login(page,'review-admin',admin,go(scopes.sys));
    if(process.argv.includes('--restart')){
      await chooseAccount(page,scopes.one);
      const saved=await req(page,'scoped/catalog-item',200,{
        workspace:{scope:scopes.mon,all_projects:false},kind:'role',id:scopes.one+'/reader'
      });
      assert.equal(saved.item.id,scopes.one+'/reader');
      const result=await req(page,'scoped/check',200,{user:'review-reader',action:'docs:Get',resources:[a,b,c]});
      assert.deepEqual(result.checks.map(x=>x.decision),['implicit_deny','implicit_deny','implicit_deny']);
      console.log('Restart: database scopes, roles, memberships and resource move reloaded.');
      return;
    }
    await page.getByRole('heading',{name:'用户',exact:true}).waitFor();
    const form=async(kind,values)=>{
      await page.getByTestId('open-'+kind).click();
      const f=page.getByTestId('form-'+kind);
      for(const [k,v] of Object.entries(values)){
        const l=f.locator('[name="'+k+'"]');
        if(typeof v==='boolean')await l.setChecked(v);
        else if(Array.isArray(v))await l.selectOption(v);
        else await l.fill(v);
      }
      await f.getByRole('button',{name:'保存'}).click();
      await f.waitFor({state:'hidden'});
    };
    const get=()=>req(page,'session');
    const list=(scope,kind,extra={})=>req(page,'scoped/catalog-page',200,{
      workspace:{scope,all_projects:false},kind,limit:30,...extra
    });
    const mut=async (change,status=201,expected)=>{
      const rev=expected??(await get()).revision;
      const value=await req(page,'scoped/changes',status,{expected_revision:rev,change});
      if(status===201)assert.equal(value.revision,rev+1);
      else assert.equal((await get()).revision,rev);
      return value;
    };
    await mut({kind:'account',owner_user:'review-admin',code:'engineering',name:'研发中心'});
    await page.reload();
    await chooseAccount(page,scopes.one);
    await mut({kind:'account',owner_user:'review-admin',code:'customer',name:'客户交付'});
    await page.reload();
    await chooseAccount(page,scopes.two);
    await page.screenshot({path:path.join(out,'01-系统与账号.png')});
    await chooseAccount(page,scopes.one);
    await mut({kind:'project',account:scopes.one,code:'monitoring',name:'监控平台'});
    await page.reload();
    await pick(page,'project-switch','监控平台');
    await page.waitForURL(u=>urlScope(u)===scopes.mon);
    await pick(page,'project-switch','全部项目');
    await mut({kind:'project',account:scopes.one,code:'network',name:'网络服务'});
    await page.reload();
    await pick(page,'project-switch','网络服务');
    await page.waitForURL(u=>urlScope(u)===scopes.net);
    await pick(page,'project-switch','全部项目');
    await mut({kind:'project',account:scopes.two,id:'monitoring',name:'客户监控'});
    assert.equal(await page.getByTestId('person-trigger-name').textContent(),'高岩');
    assert.equal(await page.getByTestId('person-trigger-account').textContent(),'研发中心');
    await page.getByTestId('person-menu').click();
    await page.getByTestId('person-profile').getByText('高岩',{exact:true}).waitFor();
    await page.getByTestId('current-account').getByText('研发中心',{exact:true}).waitFor();
    assert.equal(await page.getByTestId('account-choice-'+scopes.one).count(),0);
    await page.getByTestId('open-account-picker').click();
    assert.equal(await page.getByTestId('account-choice-'+scopes.one).getAttribute('aria-current'),'true');
    await page.getByRole('searchbox',{name:'搜索账号'}).press('Escape');
    await page.screenshot({path:path.join(out,'04-个人菜单与账号切换.png')});
    await page.keyboard.press('Escape');
    assert.equal(await page.getByTestId('person-accounts').isVisible(),false);
    await pick(page,'project-switch','监控平台');
    await page.waitForURL(u=>urlScope(u)===scopes.mon);
    await pick(page,'project-switch','全部项目');
    await page.waitForURL(u=>urlScope(u)===scopes.one);
    await req(page,'login',403,{username:'review-admin',password:admin},'http://other.invalid');
    await mut({kind:'policy',scope:scopes.sys,id:'readonly',name:'系统内置文档只读',reusable:true,document_json:allow});
    await mut({kind:'policy',scope:scopes.one,id:'deny-all',name:'账号级明确拒绝',reusable:false,document_json:deny});
    await mut({kind:'role',scope:scopes.one,id:'reader',name:'文档观察者',reusable:true,policies:['system/readonly']});
    await mut({kind:'role',scope:scopes.one,id:'block',name:'账号限制',policies:[scopes.one+'/deny-all']});
    await mut({kind:'role',scope:scopes.two,id:'cross',name:'越界引用',policies:[scopes.one+'/deny-all']},403);
    const reader=localPassword(), guest=localPassword();
    await mut({kind:'user',id:'review-reader',name:'李守信',password:reader});
    await mut({kind:'user',id:'review-guest',name:'项目成员',password:guest});
    await mut({kind:'add_member',scope:scopes.one,username:'review-reader'});
    await mut({kind:'add_member',scope:scopes.mon,username:'review-guest'});
    await mut({kind:'add_member',scope:scopes.client,username:'review-guest'});
    await mut({kind:'group',scope:scopes.one,id:'operators',name:'研发观察组'});
    await mut({kind:'group_member',group:scopes.one+'/operators',user:'review-reader'});
    await mut({kind:'grant',scope:scopes.mon,subject_kind:'group',subject:scopes.one+'/operators',role:scopes.one+'/reader'});
    await mut({kind:'grant',scope:scopes.mon,subject_kind:'user',subject:'review-guest',role:scopes.one+'/reader'});
    await mut({kind:'grant',scope:scopes.client,subject_kind:'user',subject:'review-guest',role:scopes.one+'/reader'},403);
    for(const [scope,id,name] of [[scopes.mon,a,'监控仪表盘'],[scopes.net,b,'网络路由'],[scopes.client,c,'客户报表']])
      await mut({kind:'resource',scope,id,name,resource_type:'object'});
    const rev=(await get()).revision;
    await req(page,'scoped/changes',409,{expected_revision:rev-1,change:{kind:'account',owner_user:'review-admin',id:'stale',name:'不应提交'}});
    assert.equal((await get()).revision,rev);
    assert.equal((await req(page,'scoped/workspace-context',200,{product:'iam',scope:'a/stale'})).scope_unavailable,true);
    const check=async(resources,extra={})=>await req(page,'scoped/check',200,{user:'review-reader',action:'docs:Get',resources,...extra});
    const edge=process.env.ACLOUD_SCOPE_EDGE;
    const edgeHeaders={Authorization:'Bearer '+process.env.ACLOUD_SCOPE_EDGE_TOKEN};
    async function edgeAt(revision,resources,expect=200){
      for(let attempt=0;attempt<80;attempt++){
        const r=await page.request.get(edge+'/v1/scoped/status');
        if((await r.json()).active_revision>=revision)break;
        if(attempt===79)throw Error('Edge did not reach revision '+revision);
        await new Promise(r=>setTimeout(r,100));
      }
      const r=await page.request.post(edge+'/v1/scoped/check',{headers:edgeHeaders,
        data:{user:'review-reader',action:'docs:Get',resources,revision_floor:revision}});
      assert.equal(r.status(),expect);
      return (await r.json()).checks.map(x=>x.decision);
    }

    assert.deepEqual((await check([a,b,c])).checks.map(x=>x.decision),['allow','implicit_deny','implicit_deny']);
    assert.deepEqual((await check([b,a])).checks.map(x=>x.decision),['implicit_deny','allow']);
    assert.deepEqual(await edgeAt(rev,[b,a]),['implicit_deny','allow']);
    const detached=(await mut({kind:'role_policies',role:scopes.one+'/reader',policies:[]})).revision;
    assert.deepEqual(await edgeAt(detached,[b,a]),['implicit_deny','implicit_deny']);
    const linked=(await mut({kind:'role_policies',role:scopes.one+'/reader',policies:['system/readonly']})).revision;
    assert.deepEqual(await edgeAt(linked,[b,a]),['implicit_deny','allow']);
    await req(page,'scoped/check',400,{user:'review-reader',action:'docs:Get',resources:[a],project:scopes.net});
    await req(page,'scoped/check',503,{user:'review-reader',action:'docs:Get',resources:[a],revision_floor:linked+1});
    await page.goto(go(scopes.mon,'grants'));
    await page.getByText('用户组 研发观察组',{exact:true}).waitFor();
    await page.screenshot({path:path.join(out,'02-项目授权绑定.png')});
    assert.equal(await page.getByRole('link',{name:'鉴权验证',exact:true}).count(),0);
    const guestContext=await browser.newContext();
    const gp=await guestContext.newPage();
    await login(gp,'review-guest',guest,go(scopes.mon));
    await gp.getByRole('heading',{name:'用户',exact:true}).waitFor();
    await gp.getByTestId('project-switch').click();
    await optionsFor(gp,'监控平台').waitFor();
    assert.equal(await optionsFor(gp,'网络服务').count(),0);
    await gp.keyboard.press('Escape');
    const account=await req(gp,'scoped/workspace-members-page',403,{scope:scopes.one,limit:15});
    assert.equal(account.error,'没有此作用域的权限');
    await chooseAccount(gp,scopes.two);
    await gp.getByTestId('project-switch').getByText('全部项目',{exact:true}).waitFor();
    await gp.getByTestId('project-switch').click();
    await optionsFor(gp,'客户监控').click();
    await gp.getByText('客户交付 / 客户监控',{exact:true}).waitFor();
    await gp.goto(go(scopes.net));
    await gp.getByText('没有该作用域的访问权限',{exact:true}).waitFor();
    await req(gp,'scoped/check',403,{user:'review-reader',action:'docs:Get',resources:[a]});
    await req(gp,'scoped/changes',403,{expected_revision:(await get()).revision,change:{kind:'grant',scope:scopes.mon,subject_kind:'user',subject:'review-guest',role:'system/builtin-project-admin'}});
    const denyRevision=(await mut({kind:'grant',scope:scopes.one,subject_kind:'user',subject:'review-reader',role:scopes.one+'/block'})).revision;
    assert.deepEqual(await edgeAt(denyRevision,[a,b,c]),['explicit_deny','explicit_deny','implicit_deny']);
    assert.deepEqual((await check([a,b,c])).checks.map(x=>x.decision),['explicit_deny','explicit_deny','implicit_deny']);
    await mut({kind:'revoke',scope:scopes.one,subject_kind:'user',subject:'review-reader',role:scopes.one+'/block'});
    assert.equal((await check([a])).checks[0].decision,'allow');
    const moveRevision=(await mut({kind:'move_resource',id:a,scope:scopes.net})).revision;
    assert.deepEqual(await edgeAt(moveRevision,[a,b,c]),['implicit_deny','implicit_deny','implicit_deny']);
    const moved=(await check([a,b,c])).checks;
    assert.equal(moved[0].scope,scopes.net);
    assert.deepEqual(moved.map(x=>x.decision),['implicit_deny','implicit_deny','implicit_deny']);
    await mut({kind:'move_resource',id:a,scope:scopes.client},400);
    // One person, two independently assigned roles in the same account.
    const rolePassword=localPassword();
    const dev=arn('dev/builds'),ops=arn('ops/services');
    const devRole=scopes.one+'/developer',opsRole=scopes.one+'/operations';
    const active_role={account:scopes.one,role:devRole};
    await mut({kind:'user',id:'role-reviewer',name:'林可',password:rolePassword});
    await mut({kind:'add_member',scope:scopes.one,username:'role-reviewer'});
    await mut({kind:'grant',scope:scopes.one,subject_kind:'user',subject:'role-reviewer',role:'system/builtin-account-admin'});
    await mut({kind:'role',scope:scopes.one,id:'developer',name:'开发',reusable:true,policies:['system/readonly']});
    await mut({kind:'role',scope:scopes.one,id:'operations',name:'运维',reusable:true,policies:['system/readonly']});
    await mut({kind:'grant',scope:scopes.mon,subject_kind:'user',subject:'role-reviewer',role:devRole});
    await mut({kind:'grant',scope:scopes.net,subject_kind:'user',subject:'role-reviewer',role:opsRole});
    await mut({kind:'resource',scope:scopes.mon,id:dev,name:'开发构建',resource_type:'object'});
    const rolesRev=(await mut({kind:'resource',scope:scopes.net,id:ops,name:'运维服务',resource_type:'object'})).revision;
    const roleContext=await browser.newContext({viewport:{width:1380,height:880},deviceScaleFactor:1});
    const rp=await roleContext.newPage();
    await login(rp,'role-reviewer',rolePassword,go(scopes.one,'members'));
    await rp.getByTestId('active-role').getByText('全部角色',{exact:true}).waitFor();
    const rolePage={account:scopes.one,scope:scopes.one,limit:30};
    const options=(await req(rp,'scoped/workspace-roles-page',200,rolePage)).items.map(r=>r.id).filter(id=>id===devRole||id===opsRole).sort();
    assert.deepEqual(options,[devRole,opsRole]);
    assert(!(await req(gp,'scoped/workspace-roles-page',200,rolePage)).items.some(r=>r.id===devRole));
    const roleCheck=(active,resources=[dev,ops])=>req(rp,'scoped/check',200,{action:'docs:Get',resources,...(active?{active_role:active}:{})});
    const roleDecisions=async(active,resources)=> (await roleCheck(active,resources)).checks.map(x=>x.decision);
    assert.deepEqual(await roleDecisions(null),['allow','allow']);
    const picker=rp.getByTestId('role-choice');
    await picker.click();
    await optionsFor(rp,'开发').waitFor();
    for(const o of ['全部角色（默认）','开发','运维'])assert.equal(await optionsFor(rp,o).count(),1);
    await rp.screenshot({path:path.join(out,'05-个人菜单与角色选择.png'),animations:'disabled'});
    await optionsFor(rp,'开发').click();
    await rp.getByTestId('active-role').getByText('开发',{exact:true}).waitFor();
    assert.deepEqual(await roleDecisions(active_role),['allow','implicit_deny']);
    assert.deepEqual(await roleDecisions(active_role,[ops,dev]),['implicit_deny','allow']);
    await req(rp,'scoped/workspace-members-page',403,{scope:scopes.one,active_role,limit:15});
    await rp.getByRole('link',{name:'用户',exact:true}).click();
    await rp.getByRole('heading',{name:'用户',exact:true}).waitFor();
    assert.equal(await rp.getByTestId('open-project').count(),0);
    assert.equal((await req(rp,'scoped/changes',403,{expected_revision:rolesRev,active_role,change:{kind:'project',account:scopes.one,id:'blocked',name:'不应创建'}})).error.includes('全部角色'),true);
    await req(rp,'scoped/check',403,{action:'docs:Get',resources:[dev],active_role:{account:scopes.two,role:devRole}});
    await req(gp,'scoped/check',403,{action:'docs:Get',resources:[dev],active_role});
    await pick(rp,'role-choice','运维');
    assert.deepEqual(await roleDecisions({account:scopes.one,role:opsRole}),['implicit_deny','allow']);
    await pick(rp,'role-choice','全部角色（默认）');
    await rp.getByTestId('active-role').getByText('全部角色',{exact:true}).waitFor();
    assert.deepEqual(await roleDecisions(null),['allow','allow']);
    assert.equal(await rp.getByTestId('open-project').count(),0);
    async function edgeRole(revision,selection,status=200){
      for(let attempt=0;attempt<80;attempt++){
        const r=await page.request.get(edge+'/v1/scoped/status');
        if((await r.json()).active_revision>=revision)break;
        if(attempt===79)throw Error('Edge did not reach revision '+revision);
        await new Promise(r=>setTimeout(r,100));
      }
      const r=await page.request.post(edge+'/v1/scoped/check',{headers:edgeHeaders,
        data:{user:'role-reviewer',action:'docs:Get',resources:[dev,ops],revision_floor:revision,active_role:selection}});
      assert.equal(r.status(),status);
      const v=await r.json();
      return v.checks?.map(x=>x.decision);
    }
    assert.deepEqual(await edgeRole(rolesRev,active_role),['allow','implicit_deny']);
    const roleDeny=(await mut({kind:'grant',scope:scopes.one,subject_kind:'user',subject:'role-reviewer',role:scopes.one+'/block'})).revision;
    assert.deepEqual(await roleDecisions(active_role),['explicit_deny','explicit_deny']);
    assert.deepEqual(await edgeRole(roleDeny,active_role),['explicit_deny','explicit_deny']);
    await mut({kind:'revoke',scope:scopes.one,subject_kind:'user',subject:'role-reviewer',role:scopes.one+'/block'});
    assert.deepEqual(await roleDecisions(active_role),['allow','implicit_deny']);
    const roleRevoked=(await mut({kind:'revoke',scope:scopes.mon,subject_kind:'user',subject:'role-reviewer',role:devRole})).revision;
    await req(rp,'scoped/check',403,{action:'docs:Get',resources:[dev],active_role});
    await edgeRole(roleRevoked,active_role,403);
    assert.deepEqual(await roleDecisions(null),['implicit_deny','allow']);
    // Drive real Arco Form, validation, textarea, multi-select and submit,
    // not just the API seed used by the policy-engine scenarios.
    await page.goto(go(scopes.two,'policies'));
    await page.getByTestId('open-policy').click();
    const policyForm=page.getByTestId('form-policy');
    await policyForm.getByRole('button',{name:'保存'}).click();
    assert.equal((await list(scopes.two,'policy',{search:'界面创建的策略'})).items.some(p=>p.name==='界面创建的策略'),false);
    assert.equal(await policyForm.locator('[name=id]').count(),0);
    await policyForm.locator('[name=code]').fill('ConsoleCreatedPolicy');
    await policyForm.locator('[name=name]').fill('界面创建的策略');
    await policyForm.locator('[name=document_json]').fill(allow);
    await policyForm.getByText('允许下级作用域引用',{exact:true}).click();
    await page.screenshot({path:path.join(out,'09-Arco策略表单.png')});
    await policyForm.getByRole('button',{name:'保存'}).click();
    await policyForm.waitFor({state:'hidden'});
    const uiPolicy=(await list(scopes.two,'policy',{search:'界面创建的策略'})).items.find(p=>p.name==='界面创建的策略');
    assert(uiPolicy.reusable);
    assert.match(uiPolicy.id,/\/ConsoleCreatedPolicy$/);
    await page.getByRole('link',{name:'角色',exact:true}).click();
    await page.getByTestId('open-role').click();
    const roleForm=page.getByTestId('form-role');
    assert.equal(await roleForm.locator('[name=id]').count(),0);
    await roleForm.locator('[name=name]').fill('界面创建的角色');
    await pick(page,'field-select-policies','界面创建的策略 · '+uiPolicy.id);
    await page.keyboard.press('Escape');
    await roleForm.getByRole('button',{name:'保存'}).click();
    await roleForm.waitFor({state:'hidden'});
    const uiRole=(await list(scopes.two,'role',{search:'界面创建的角色'})).items.find(r=>r.name==='界面创建的角色');
    assert.match(uiRole.id,/\/r_[0-9a-f]{32}$/);
    assert.deepEqual((await list(scopes.two,'policy',{linked_role:uiRole.id})).items.map(x=>x.id),[uiPolicy.id]);
    console.log('Arco: Form validation, checkbox, multi-select, catalog table and both context selectors verified.');
    const polishContext=await browser.newContext({viewport:{width:1380,height:880},deviceScaleFactor:1});
    const polish=await polishContext.newPage();
    await login(polish,'review-admin',admin,go(scopes.one));
    await polish.getByRole('heading',{name:'用户',exact:true}).waitFor();
    await polish.screenshot({path:path.join(out,'07-新版账号工作区.png')});
    const mobileContext=await browser.newContext({viewport:{width:390,height:844},isMobile:true,hasTouch:true,deviceScaleFactor:1});
    const mobile=await mobileContext.newPage();
    await login(mobile,'review-admin',admin,go(scopes.one));
    await mobile.getByRole('heading',{name:'用户',exact:true}).waitFor();
    assert(await mobile.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
    assert.equal(await mobile.getByTestId('person-trigger-account').textContent(),'研发中心');
    assert(await mobile.getByTestId('person-trigger-name').isVisible());
    await mobile.getByTestId('person-menu').tap();
    await mobile.getByTestId('current-account').getByText('研发中心',{exact:true}).waitFor();
    const card=await mobile.getByTestId('person-accounts').boundingBox();
    assert(card&&card.x>=0&&card.x+card.width<=390);
    await mobile.keyboard.press('Escape');
    assert.equal(await mobile.getByTestId('person-accounts').isVisible(),false);
    await mobile.getByRole('heading',{name:'用户',exact:true}).tap();
    await mobile.screenshot({path:path.join(out,'08-窄屏工作区.png')});
    console.log('Visual pass: desktop and 390px mobile; role/account disclosures stay in the viewport and the page does not overflow.');
    console.log('Role view: all → developer → operations → all, forged roles denied, admin not inherited, Deny preserved, revoked selection blocked by the edge.');
    assert.deepEqual(pageErrors,[]);
    console.log('Chromium and HTTP: created two accounts/projects, one login, database-driven scope catalogs, role and group bindings, mixed-resource order independence, inherited Deny, rollback, cross-account isolation and resource move.');
  } finally {await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
