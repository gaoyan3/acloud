const assert=require('node:assert/strict');
const path=require('node:path');
const fs=require('node:fs');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_IAM_TEST;
const host=service=>{
  const url=new URL(origin);
  url.hostname=service+'.acloud.example.test';
  return url.origin;
};
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],
    proxy:{server:'http://127.0.0.1:'+new URL(origin).port,bypass:'localhost,127.0.0.1'}});
  try{
    const page=await browser.newPage({viewport:{width:1380,height:880}});
    const errors=[];page.on('pageerror',e=>errors.push(e.message));
    const match=(url,api)=>r=>{
      const request=new URL(r.url());
      return request.origin===url&&request.pathname==='/api/'+api;
    };
    async function expectHomeResponse(response){
      assert.equal(response.status(),200);
      assert.equal((await response.request().allHeaders())['x-acloud-session-view'],undefined);
      const body=await response.json();
      assert.equal(body.authenticated,true);
      assert.equal(body.mode,'scoped-db');
      assert.equal(body.user.username,'gaoyan');
      assert.equal(body.session_view,'home-v1');
      for(const collection of ['scopes','roles_by_account','default_scope'])
        assert.equal(Object.prototype.hasOwnProperty.call(body,collection),false,collection);
      return body;
    }
    async function json(url,change,status=change===undefined?200:201,client=page){
      const r=await client.evaluate(async ({url,change})=>{
        const res=await fetch(url,change===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(change)});
        return {status:res.status,body:await res.json()};
      },{url,change});
      assert.equal(r.status,status,JSON.stringify(r.body));
      return r.body;
    }
    const budgetFile=process.env.ACLOUD_CONSOLE_POLICY_READ_BUDGET;
    const anonymousCalls=[];
    const logAnonymous=req=>{
      const url=new URL(req.url());
      if(url.origin===origin&&url.pathname.startsWith('/api/'))anonymousCalls.push(req.method()+' '+url.pathname);
    };
    const beforeAnonymous=fs.statSync(budgetFile).size;
    page.on('request',logAnonymous);
    const prelogin=page.waitForResponse(match(origin,'scoped/workspace-context'));
    await page.goto(origin);
    const anonymous=await prelogin;
    assert.equal(anonymous.status(),200);
    assert.deepEqual(await anonymous.json(),{authenticated:false,mode:'scoped-db',password_login:true});
    await page.getByTestId('login-username').waitFor();
    page.off('request',logAnonymous);
    assert.deepEqual(anonymousCalls,['POST /api/scoped/workspace-context']);
    assert.equal(fs.statSync(budgetFile).size,beforeAnonymous,'anonymous launcher must not call Policy');
    console.log('Signed-out launcher: HTTP requests=1, Policy requests=0');
    await page.getByTestId('login-username').fill('gaoyan');
    await page.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    const post=page.waitForResponse(match(origin,'login'));
    await page.getByTestId('login-submit').click();
    const login=await expectHomeResponse(await post);
    const name=login.user.display_name||login.user.id;
    const welcome=page.getByRole('heading',{name:'欢迎，'+name,exact:true});
    await welcome.waitFor();

    const session=(await page.context().cookies()).find(c=>c.name==='acloud_scope_review');
    assert.equal(session?.domain,'.acloud.example.test');
    assert.equal(session?.httpOnly,true);

    await page.getByTestId('home-iam').click();
    await page.waitForURL(u=>u.origin===host('iam'));
    await page.getByRole('heading',{name:'用户',exact:true}).waitFor();
    const base=await json('/api/session');
    assert.equal(base.authenticated,true);
    const accountId='a/compact-test';
    await json('/api/scoped/changes',{expected_revision:base.revision,change:{
      kind:'account',owner_user:'gaoyan',code:'compact-test',name:'轻量首页测试',
    }});
    const scoped=await json('/api/session');
    assert.equal(scoped.session_view,'home-v1');
    assert.equal(scoped.scopes,undefined);
    const newContext=await json('/api/scoped/workspace-context',{product:'iam',scope:accountId},200);
    assert.equal(newContext.selected.id,accountId);

    // Re-enter the launcher in the same session. Only identity and the
    // current navigation context are needed before selecting a product.
    const pageRequests=[];
    const track=request=>{
      const url=new URL(request.url());
      if(url.origin===origin&&url.pathname.startsWith('/api/'))pageRequests.push(request.method()+' '+url.pathname);
    };
    const policyBudget=process.env.ACLOUD_CONSOLE_POLICY_READ_BUDGET;
    const offset=fs.statSync(policyBudget).size;
    function readChecks(start){
      return fs.readFileSync(policyBudget).subarray(start).toString().trim().split('\n')
        .filter(Boolean).map(line=>JSON.parse(line));
    }
    page.on('request',track);
    const contextResponse=page.waitForResponse(match(origin,'scoped/workspace-context'));
    await page.goto(origin);
    const entry=await contextResponse;
    assert.equal(entry.status(),200);
    const light=await entry.json();
    assert.equal(light.session_view,'workspace-v1');
    assert.equal(light.authenticated,true);
    assert(!('scopes' in light)&&!('roles_by_account' in light));
    assert.equal(light.revision,scoped.revision);
    assert.equal(light.user.id,scoped.user.id);
    await welcome.waitFor();
    await page.getByTestId('home-iam').waitFor();
    await page.getByTestId('home-account').waitFor();
    page.off('request',track);
    assert.deepEqual(pageRequests,['POST /api/scoped/workspace-context']);
    const readActions=new Set(['iam:GetOwnSession','iam:ListOwnWorkspaces','iam:ListWorkspace','iam:GetAccount','iam:GetProject']);
    const reloadChecks=readChecks(offset);
    const reloadActions=reloadChecks.flatMap(row=>row.actions);
    assert.equal(reloadActions.filter(action=>action==='iam:GetOwnSession').length,1,JSON.stringify(reloadActions));
    assert(reloadActions.includes('iam:GetAccount')&&reloadActions.every(action=>readActions.has(action)),JSON.stringify(reloadActions));
    assert(reloadChecks.every(row=>row.status===200&&row.version_matches));
    console.log('Launcher reload: HTTP requests='+pageRequests.length+
      ', Policy requests='+reloadChecks.length+', read actions='+[...new Set(reloadActions)].sort().join(', '));
    await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'01-首页轻量会话.png'),animations:'disabled'});
    await page.goto(origin+'/?scope='+encodeURIComponent('a/compact-test'));
    await page.getByTestId('home-iam').waitFor();
    const linked=new URL(await page.getByTestId('home-iam').getAttribute('href'));
    assert.equal(linked.searchParams.get('account'),'compact-test');

    await page.goto(origin+'/?scope='+encodeURIComponent('a/missing-launcher'));
    await page.getByText('链接里的账号、项目或角色不可用。',{exact:true}).waitFor();
    await page.getByTestId('home-iam').waitFor();
    assert.equal(new URL(await page.getByTestId('home-iam').getAttribute('href')).search,'');

    await page.goto(origin+'/?account=compact-test&account=duplicate');
    await welcome.waitFor();
    await page.getByTestId('home-iam').waitFor();
    assert.equal(new URL(await page.getByTestId('home-iam').getAttribute('href')).search,'');
    // A context-only failure must not leave behind the previous account in
    // product URLs. The independent identity session still allows navigation.
    const contextURL=origin+'/api/scoped/workspace-context';
    await page.route(contextURL,route=>route.fulfill({status:503,json:{error:'测试：工作区暂不可用'}}));
    await page.goto(origin+'/?scope='+encodeURIComponent('a/compact-test'));
    await page.getByText('测试：工作区暂不可用',{exact:true}).waitFor();
    await page.getByTestId('home-iam').waitFor();
    assert.equal(new URL(await page.getByTestId('home-iam').getAttribute('href')).search,'');
    await page.unroute(contextURL);

    const inspections=[
      ['iam','POST','/api/scoped/workspace-context','POST','/api/scoped/workspace-members-page'],
      ['kubernetes','POST','/api/scoped/workspace-context','GET','/api/kubernetes/clusters'],
      ['dns','GET','/api/dns/profile','GET','/api/dns/zones'],
      ['account','GET','/api/account/summary','POST','/api/account/accounts-page'],
    ];
    for(const [service,entryMethod,entryPath,listMethod,listPath] of inspections){
      await page.goto(origin+'/?scope='+encodeURIComponent(accountId));
      const card=page.getByTestId('home-'+service);
      await card.waitFor();
      const hostname=new URL(host(service)).hostname;
      const site=host(service);
      const calls=[];
      const observe=req=>{
        const url=new URL(req.url());
        if(url.hostname===hostname&&url.pathname.startsWith('/api/'))
          calls.push(req.method()+' '+url.pathname);
      };
      const started=fs.statSync(policyBudget).size;
      page.on('request',observe);
      try{
        const entered=page.waitForResponse(r=>new URL(r.url()).origin===site&&new URL(r.url()).pathname===entryPath);
        const listed=page.waitForResponse(r=>new URL(r.url()).origin===site&&new URL(r.url()).pathname===listPath);
        await card.click();
        const entry=await entered;
        assert.equal(entry.status(),200,service);
        const body=await entry.json();
        assert.equal(body.authenticated,true,service);
        assert.equal(body.user.id,login.user.id,service);
        assert(!('scopes' in body),service);
        if(service==='dns')assert.equal(body.current?.id,accountId);
        if(service==='iam'||service==='kubernetes')assert.equal(body.selected?.id,accountId);
        const list=await listed;
        assert.equal(list.status(),200,service);
        await list.json();
        assert.deepEqual(calls,[entryMethod+' '+entryPath,listMethod+' '+listPath],service);
        const rows=readChecks(started),actions=rows.flatMap(row=>row.actions);
        assert(rows.every(row=>row.status===200&&row.version_matches),service);
        assert(actions.length>0&&actions.every(action=>/^(?:iam|dns|kubernetes):(?:Get|List|View)/.test(action)),JSON.stringify({service,actions}));
        console.log('Product entry '+service+': HTTP requests='+calls.length+
          ', Policy requests='+rows.length+
          ', read actions='+[...new Set(actions)].sort().join(', '));
        assert.equal(await page.getByLabel('密码',{exact:true}).count(),0,service);
      }finally{page.off('request',observe);}
    }
    // Reproduce an invalidated session on a real product origin. The
    // restart regression covers the same 401 with a stopped IAM process.
    const iamSite=host('iam');
    await page.goto(iamSite+'/roles?account=compact-test&project=&role=');
    await page.getByRole('heading',{name:'角色',exact:true}).waitFor();
    let fixtureRevision=(await json('/api/session')).revision;
    async function create(change){
      const saved=await json('/api/scoped/changes',{expected_revision:fixtureRevision,change});
      fixtureRevision=saved.revision;
      return saved.id;
    }
    const owner=accountId, project=owner+'/resume-project';
    const subjectName='返回授权用户组', targetRoleName='返回授权目标角色';
    await create({kind:'project',account:owner,code:'resume-project',name:'返回授权项目'});
    const subject=await create({kind:'group',scope:project,code:'resume-subject',name:subjectName});
    const targetRole=await create({kind:'role',scope:project,name:targetRoleName,policies:[]});
    const policy=await create({kind:'policy',scope:project,name:'返回授权操作策略',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'iam:*',Resource:'*'}]})});
    const selectedRole=await create({kind:'role',scope:project,name:'返回授权操作角色',policies:[policy]});
    await create({kind:'grant',scope:project,subject_kind:'user',subject:'gaoyan',role:selectedRole});
    const replacementName='重新选择后的角色';
    const replacementRole=await create({kind:'role',scope:project,name:replacementName,policies:[policy]});
    await create({kind:'grant',scope:project,subject_kind:'user',subject:'gaoyan',role:replacementRole});
    const original=new URL('/roles',iamSite);
    original.searchParams.set('account','compact-test');
    original.searchParams.set('project','resume-project');
    original.searchParams.set('role',selectedRole);
    await page.goto(original.href);
    await page.getByRole('link',{name:targetRoleName,exact:true}).click();
    const roleDetail=page.getByTestId('role-policy-details');
    await roleDetail.getByRole('tab',{name:'关联用户组',exact:true}).click();
    await roleDetail.getByRole('button',{name:'授权用户组',exact:true}).click();
    const modal=page.getByRole('dialog',{name:'授权用户组',exact:true});
    const picker=modal.getByTestId('grant-target-group');
    await picker.click();
    await page.getByRole('option',{name:new RegExp('^'+subjectName+' · ')}).click();
    const beforeExpiry=new URL(page.url());
    const writeRequests=[];
    const trackConfirmation=r=>{
      if(new URL(r.url()).pathname==='/api/scoped/changes')writeRequests.push(r.postDataJSON());
    };
    page.on('request',trackConfirmation);
    // Real logout invalidates the server-side session without closing the old
    // tab or changing the selections in its still-open authorization dialog.
    assert.equal(await page.evaluate(async()=>(
      await fetch('/api/logout',{method:'POST'})).status),204);
    // The expiry handler can replace the document before Chromium emits
    // the rejected request's response event. Wait on the resulting page.
    const denied=page.waitForURL(url=>url.origin===origin&&url.searchParams.get('entry_product')==='iam');
    await modal.getByRole('button',{name:'确认授权',exact:true}).click();
    await denied;
    const returnPage=new URL(new URL(page.url()).searchParams.get('entry_page'),iamSite);
    assert.equal(returnPage.pathname,beforeExpiry.pathname);
    for(const key of ['account','project','role'])assert.equal(returnPage.searchParams.get(key),beforeExpiry.searchParams.get(key),key);
    await page.getByTestId('login-username').fill('gaoyan');
    await page.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    await page.getByTestId('login-submit').click();
    await page.waitForURL(url=>url.origin===iamSite&&url.pathname===beforeExpiry.pathname);
    await roleDetail.getByRole('tab',{name:'关联用户组',exact:true}).waitFor();
    const restored=new URL(page.url());
    assert.deepEqual([...restored.searchParams].sort(),[...beforeExpiry.searchParams].sort());
    assert.equal(await modal.count(),0);
    assert.equal(writeRequests.length,1,'login must not replay the old confirmation');
    assert.equal(writeRequests[0].expected_revision,fixtureRevision);
    assert.equal(writeRequests[0].change.subject,subject);
    assert.equal((await json('/api/session')).revision,fixtureRevision,'the expired confirmation did not mutate grants');
    const audit=await json('/api/scoped/grant-audit-page',{scope:project,limit:15,
      filter:{field:'role',match_kind:'id',value:targetRole}},200);
    assert.deepEqual(audit.items,[]);
    console.log('Real expired grant session: resume the original IAM page and project after login; no replay or grant audit.');

    // A separate signed-in fixture tab revokes the selection while the
    // original tab is at the login page, leaving another valid role available.
    const other=await browser.newPage();
    await other.goto(origin);
    await other.getByTestId('login-username').fill('gaoyan');
    await other.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    await other.getByTestId('login-submit').click();
    await other.getByTestId('home-iam').waitFor();

    await roleDetail.getByRole('tab',{name:'关联用户组',exact:true}).click();
    await roleDetail.getByRole('button',{name:'授权用户组',exact:true}).click();
    await picker.click();
    await page.getByRole('option',{name:new RegExp('^'+subjectName+' · ')}).click();
    const pinned=new URL(page.url());
    assert.equal(await page.evaluate(async()=>(
      await fetch('/api/logout',{method:'POST'})).status),204);
    // The expiry handler can replace the document before Chromium emits
    // the rejected request's response event. Wait on the resulting page.
    const expiredAgain=page.waitForURL(url=>url.origin===origin&&url.searchParams.get('entry_product')==='iam');
    await modal.getByRole('button',{name:'确认授权',exact:true}).click();
    await expiredAgain;
    const revoked=await json('/api/scoped/changes',{expected_revision:fixtureRevision,
      change:{kind:'revoke',scope:project,subject_kind:'user',subject:'gaoyan',role:selectedRole}},201,other);
    assert.equal(revoked.revision,fixtureRevision+1);

    const resumedRequests=[];
    const observeResume=request=>{
      const url=new URL(request.url());
      if(url.origin===iamSite&&url.pathname.startsWith('/api/'))resumedRequests.push(url.pathname);
    };
    page.on('request',observeResume);
    await page.getByTestId('login-username').fill('gaoyan');
    await page.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    const blockedEntry=page.waitForResponse(match(iamSite,'scoped/workspace-context'));
    await page.getByTestId('login-submit').click();
    await page.waitForURL(url=>url.origin===iamSite&&url.pathname===pinned.pathname);
    const refused=await blockedEntry;
    assert.equal(refused.status(),200);
    const unavailable=await refused.json();
    assert.equal(unavailable.role_unavailable,true);
    assert.equal(unavailable.selected_role,null);
    assert.equal(unavailable.revision,revoked.revision);
    await page.getByText('当前工作区或角色不可用，请选择有权访问的范围。',{exact:true}).waitFor();
    assert.deepEqual([...new URL(page.url()).searchParams].sort(),[...pinned.searchParams].sort());
    assert.deepEqual(resumedRequests,['/api/scoped/workspace-context'],'invalid selection must not load privileged detail data');
    assert.equal(await roleDetail.count(),0);
    assert.equal(await modal.count(),0);
    assert.equal(writeRequests.length,2);
    page.off('request',observeResume);

    const switcher=page.getByTestId('role-choice');
    await switcher.click();
    await switcher.locator('input').fill(replacementName);
    const recovered=page.waitForResponse(r=>match(iamSite,'scoped/workspace-context')(r)&&
      r.request().postDataJSON()?.role===replacementRole);
    await page.getByRole('option',{name:replacementName,exact:true}).click();
    await page.waitForURL(url=>url.searchParams.get('role')===replacementRole);
    const recoveredReply=await recovered;
    assert.equal(recoveredReply.status(),200);
    const recoveredData=await recoveredReply.json();
    assert.equal(recoveredData.selected_role?.id,replacementRole);
    assert.equal(recoveredData.role_unavailable,false);
    await page.getByText('当前工作区或角色不可用，请选择有权访问的范围。',{exact:true}).waitFor({state:'hidden'});
    assert.equal(new URL(page.url()).searchParams.get('project'),'resume-project');
    assert.equal(await modal.count(),0);
    assert.equal(writeRequests.length,2,'choosing a valid role does not replay the expired confirmation');
    const finalAudit=await json('/api/scoped/grant-audit-page',{scope:project,limit:15,
      active_role:{account:owner,role:replacementRole},
      filter:{field:'role',match_kind:'id',value:targetRole}},200);
    assert.deepEqual(finalAudit.items,[]);
    assert.equal((await json('/api/session')).revision,revoked.revision);
    console.log('Revoked role on relogin: original scope stays blocked, no automatic fallback or write, explicit role restores access.');

    // Remove access to the project itself while another project remains
    // available. A project metadata Deny is separate from the role binding.
    fixtureRevision=revoked.revision;
    const adminChange=async change=>{
      const result=await json('/api/scoped/changes',{expected_revision:fixtureRevision,change},201,other);
      fixtureRevision=result.revision;
      return result.id;
    };
    const sibling=await adminChange({kind:'project',account:owner,code:'resume-sibling',name:'另一个可访问的项目'});
    const siblingGroup='另一个项目的对照用户组';
    await adminChange({kind:'group',scope:sibling,code:'sibling-group',name:siblingGroup});
    const projects=await json('/api/scoped/project-directory-page',{account:owner,limit:30},200,other);
    const oldProjectArn=projects.items.find(item=>item.id===project)?.arn;
    assert.ok(oldProjectArn,'the original project must be reachable before the Deny');
    const denial=await adminChange({kind:'policy',scope:owner,name:'仅拒绝返回项目入口',
      document_json:JSON.stringify({Version:'2012-10-17',
        Statement:[{Effect:'Deny',Action:'iam:GetProject',Resource:oldProjectArn}]})});
    const denialRole=await adminChange({kind:'role',scope:owner,name:'返回项目拒绝角色',policies:[denial]});
    const oldProjectPage=new URL(beforeExpiry.href);
    oldProjectPage.searchParams.set('role','');
    await page.goto(oldProjectPage.href);
    await roleDetail.getByRole('tab',{name:'关联用户组',exact:true}).waitFor();
    assert.equal(await page.evaluate(async()=>(
      await fetch('/api/logout',{method:'POST'})).status),204);
    await page.goto(oldProjectPage.href);
    await page.waitForURL(url=>url.origin===origin&&url.searchParams.get('entry_product')==='iam');
    const pinnedProject=new URL(new URL(page.url()).searchParams.get('entry_page'),iamSite);
    assert.equal(pinnedProject.pathname,oldProjectPage.pathname);
    assert.deepEqual([...pinnedProject.searchParams].sort(),[...oldProjectPage.searchParams].sort());

    await adminChange({kind:'grant',scope:owner,subject_kind:'user',subject:'gaoyan',role:denialRole});
    const denyProjectEntry=page.waitForResponse(match(iamSite,'scoped/workspace-context'));
    resumedRequests.length=0;
    page.on('request',observeResume);
    await page.getByTestId('login-username').fill('gaoyan');
    await page.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    await page.getByTestId('login-submit').click();
    await page.waitForURL(url=>url.origin===iamSite&&url.pathname===oldProjectPage.pathname);
    const missingProject=await denyProjectEntry;
    assert.equal(missingProject.status(),200);
    const missing=await missingProject.json();
    assert.equal(missing.scope_unavailable,true);
    assert.equal(missing.selected,null);
    assert.equal(missing.revision,fixtureRevision);
    await page.getByText('当前工作区或角色不可用，请选择有权访问的范围。',{exact:true}).waitFor();
    assert.deepEqual([...new URL(page.url()).searchParams].sort(),[...oldProjectPage.searchParams].sort());
    assert.deepEqual(resumedRequests,['/api/scoped/workspace-context'],'a denied project must not fetch detail or another project');
    assert.equal(await roleDetail.count(),0);
    assert.equal(await modal.count(),0);
    assert.equal(writeRequests.length,2);
    page.off('request',observeResume);

    // A deliberate navigation to the sibling is still authorized normally.
    const siblingHref=new URL('/groups',iamSite);
    siblingHref.searchParams.set('account','compact-test');
    siblingHref.searchParams.set('project','resume-sibling');
    siblingHref.searchParams.set('role','');
    const siblingEntry=page.waitForResponse(match(iamSite,'scoped/workspace-context'));
    await page.goto(siblingHref.href);
    const siblingReply=await siblingEntry;
    assert.equal(siblingReply.status(),200);
    assert.equal((await siblingReply.json()).selected?.id,sibling);
    await page.getByRole('link',{name:'sibling-group',exact:true}).waitFor();
    assert.equal((await json('/api/session')).revision,fixtureRevision);
    assert.equal(writeRequests.length,2);
    page.off('request',trackConfirmation);
    console.log('Denied project on relogin: old scope stays pinned with no detail or write; explicit navigation opens the allowed sibling.');

    // Product collection permissions are independent from IAM project visibility.
    const inventorySlug='product-scope-test';
    const inventoryProject=await adminChange({kind:'project',account:owner,code:inventorySlug,name:'产品范围测试项目'});
    const productLists=[
      ['dns','/api/dns/zones','dns-mutation',403,'无法显示数据'],
      ['kubernetes','/api/kubernetes/clusters','cluster-mutation',200,'此页暂无集群'],
    ];
    async function openInventory(service,listPath,slug,scope,expected,{empty=false,errorText,id}={}){
      const site=host(service), url=new URL('/',site), calls=[];
      url.search=new URLSearchParams({account:'compact-test',project:slug,role:''});
      const observe=req=>{
        const reqUrl=new URL(req.url());
        if(reqUrl.origin===site&&reqUrl.pathname===listPath)calls.push(reqUrl.searchParams.get('scope'));
      };
      page.on('request',observe);
      try{
        const pending=page.waitForResponse(r=>match(site,listPath.slice(5))(r));
        await page.goto(url.href);
        const res=await pending, body=await res.json();
        assert.equal(res.status(),expected,JSON.stringify({service,scope,body}));
        if(expected===403)assert.equal('items' in body,false);
        else if(empty)assert.deepEqual(body.items,[]);
        else if(id)assert.deepEqual(body.items.map(item=>item.id),[id],service);
        else assert.ok(Array.isArray(body.items),service);
        if(errorText)await page.getByText(errorText,{exact:true}).waitFor();
        assert.equal(new URL(page.url()).pathname,url.pathname,service);
        assert.deepEqual([...new URL(page.url()).searchParams].sort(),[...url.searchParams].sort(),service);
        assert.deepEqual(calls,[scope],service+' must not read another scope or retry on denial');
        return body;
      }finally{page.off('request',observe);}
    }

    const inventoryFixtures=new Map();
    for(const [service,listPath,intent] of productLists){
      const ids=[];
      for(const [slug,scope,side] of [[inventorySlug,inventoryProject,'original'],['resume-sibling',sibling,'sibling']]){
        await openInventory(service,listPath,slug,scope,200);
        const saved=await page.evaluate(async ({path,scope,intent,name})=>{
          const r=await fetch(path+'?'+new URLSearchParams({scope}),{method:'POST',
            headers:{'Content-Type':'application/json','X-ACloud-Intent':intent},
            body:JSON.stringify({name,description:''})});
          return {status:r.status,body:await r.json()};
        },{path:listPath,scope,intent,name:service==='dns'?side+'-scope.test':side+' scope cluster'});
        assert.equal(saved.status,201,JSON.stringify(saved.body));
        assert.ok(saved.body.id);
        ids.push(saved.body.id);
        await openInventory(service,listPath,slug,scope,200,{id:saved.body.id});
      }
      inventoryFixtures.set(service,ids);
    }
    fixtureRevision=(await json('/api/session',undefined,200,other)).revision;
    const inventoryDeny=await adminChange({kind:'policy',scope:inventoryProject,name:'仅拒绝当前项目产品目录',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Deny',Action:['dns:ListZones','kubernetes:ListClusters'],Resource:'*'},
      ]})});
    const inventoryDenyRole=await adminChange({kind:'role',scope:inventoryProject,name:'当前项目产品目录拒绝角色',policies:[inventoryDeny]});
    await adminChange({kind:'grant',scope:inventoryProject,subject_kind:'user',subject:'gaoyan',role:inventoryDenyRole});
    for(const [service,listPath,,status,errorText] of productLists){
      await openInventory(service,listPath,inventorySlug,inventoryProject,status,{empty:true,errorText});
      await openInventory(service,listPath,'resume-sibling',sibling,200,{id:inventoryFixtures.get(service)[1]});
    }
    console.log('Denied product inventory: DNS and Kubernetes keep the requested project pinned; explicit sibling navigation succeeds.');
    const productWriteDeny=await adminChange({kind:'policy',scope:sibling,name:'产品目录禁止写入',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Deny',Action:['dns:UpdateZone','dns:DeleteZone','kubernetes:UpdateCluster','kubernetes:DeleteCluster'],Resource:'*'},
      ]})});
    const productWriteRole=await adminChange({kind:'role',scope:sibling,name:'产品目录禁止写入',policies:[productWriteDeny]});
    await adminChange({kind:'grant',scope:sibling,subject_kind:'user',subject:'gaoyan',role:productWriteRole});
    for(const [service,path,action,name,button,dialogName] of [
      ['dns','/api/dns/zones','dns:UpdateZone','sibling-scope.test','编辑域名','编辑域名'],
      ['kubernetes','/api/kubernetes/clusters','kubernetes:UpdateCluster','sibling scope cluster','修改','修改集群 · sibling scope cluster'],
    ]){
      const id=inventoryFixtures.get(service)[1];
      const original=await openInventory(service,path,'resume-sibling',sibling,200,{id});
      const open=page.getByRole('button',{name:button+' '+name,exact:true});
      const dialog=page.getByRole('dialog',{name:dialogName,exact:true});
      const input=service==='dns'?dialog.getByTestId('dns-zone-description'):
        dialog.getByRole('textbox',{name:'集群名称',exact:true});
      const productAPI=[];
      const capture=req=>{
        const u=new URL(req.url());
        if(u.origin===host(service)&&u.pathname.startsWith('/api/'))productAPI.push(req.method()+' '+u.pathname);
      };
      page.on('request',capture);
      try{
        const beforeOpen=fs.statSync(policyBudget).size;
        await open.click();
        await input.fill('取消后不应写入');
        await dialog.getByRole('button',{name:'取消',exact:true}).click();
        await dialog.waitFor({state:'hidden'});
        await open.click();
        await input.fill('拒绝后不应写入');
        assert.deepEqual(productAPI,[],service+' editor open and cancel');
        assert.deepEqual(readChecks(beforeOpen),[],service+' editor preflight');
        const expectedPath=path+'/'+encodeURIComponent(id);
        const changed=page.waitForResponse(r=>{
          const u=new URL(r.url());
          return u.origin===host(service)&&u.pathname===expectedPath&&r.request().method()==='PATCH';
        });
        const beforeWrite=fs.statSync(policyBudget).size;
        await dialog.getByRole('button',{name:'保存',exact:true}).click();
        const denied=await changed;
        assert.equal(denied.status(),403,service);
        await dialog.locator('.arco-alert').waitFor();
        assert.equal(new URL(denied.url()).searchParams.get('scope'),sibling);
        assert.deepEqual(productAPI,['PATCH '+expectedPath]);
        const checks=readChecks(beforeWrite);
        assert.equal(checks.length,1,JSON.stringify({service,checks}));
        assert.ok(checks[0].version_matches,JSON.stringify({service,checks}));
        // A DNS zone write keeps workspace inheritance plus the exact
        // zone decision. Kubernetes keeps the list witness and target write.
        const expectedActions=service==='dns'?[action,action]:['kubernetes:ListClusters',action];
        assert.deepEqual(checks[0].actions.slice().sort(),expectedActions.slice().sort());
        await dialog.getByRole('button',{name:'取消',exact:true}).click();
        await dialog.waitFor({state:'hidden'});
      }finally{page.off('request',capture);}
      const unchanged=await openInventory(service,path,'resume-sibling',sibling,200,{id});
      assert.deepEqual(unchanged.items,original.items);
    }
    console.log('Product editors: DNS zone and Kubernetes cluster open/cancel make zero API or Policy calls; denied Save makes one exact Policy call, preserving data.');

    for(const [service,path,action,name,button,confirm] of [
      ['dns','/api/dns/zones','dns:DeleteZone','sibling-scope.test','删除域名','确认删除'],
      ['kubernetes','/api/kubernetes/clusters','kubernetes:DeleteCluster','sibling scope cluster','移除','确定'],
    ]){
      const id=inventoryFixtures.get(service)[1];
      const original=await openInventory(service,path,'resume-sibling',sibling,200,{id});
      const open=page.getByRole('button',{name:button+' '+name,exact:true});
      const dialog=service==='dns'?page.getByRole('dialog',{name:'删除域名',exact:true}):
        page.locator('.arco-popconfirm').filter({hasText:'从目录移除此集群？不会删除真实 Kubernetes 集群。'});
      const submit=dialog.getByRole('button',{name:confirm,exact:true});
      const productAPI=[];
      const capture=req=>{
        const u=new URL(req.url());
        if(u.origin===host(service)&&u.pathname.startsWith('/api/'))productAPI.push(req.method()+' '+u.pathname);
      };
      page.on('request',capture);
      try{
        const beforeOpen=fs.statSync(policyBudget).size;
        await open.click();
        await submit.waitFor();
        await dialog.getByRole('button',{name:'取消',exact:true}).click();
        await dialog.waitFor({state:'hidden'});
        await open.click();
        await submit.waitFor();
        assert.deepEqual(productAPI,[],service+' delete confirmation open and cancel');
        assert.deepEqual(readChecks(beforeOpen),[],service+' delete preflight');
        const expectedPath=path+'/'+encodeURIComponent(id);
        const deleted=page.waitForResponse(r=>{
          const u=new URL(r.url());
          return u.origin===host(service)&&u.pathname===expectedPath&&r.request().method()==='DELETE';
        });
        const beforeWrite=fs.statSync(policyBudget).size;
        await submit.click();
        const denied=await deleted;
        assert.equal(denied.status(),403,service);
        await (service==='dns'?dialog.locator('.arco-alert'):page.locator('.arco-alert-error')).waitFor();
        assert.equal(new URL(denied.url()).searchParams.get('scope'),sibling);
        assert.deepEqual(productAPI,['DELETE '+expectedPath]);
        const checks=readChecks(beforeWrite);
        assert.equal(checks.length,1,JSON.stringify({service,checks}));
        assert.ok(checks[0].version_matches,JSON.stringify({service,checks}));
        const expectedActions=service==='dns'?[action,action]:['kubernetes:ListClusters',action];
        assert.deepEqual(checks[0].actions.slice().sort(),expectedActions.slice().sort());
      }finally{page.off('request',capture);}
      const unchanged=await openInventory(service,path,'resume-sibling',sibling,200,{id});
      assert.deepEqual(unchanged.items,original.items);
    }
    console.log('Product deletes: DNS zone and Kubernetes directory open/cancel make zero API or Policy calls; denied confirmation makes one exact Policy call, preserving data.');

    const dnsSite=host('dns');
    const recordList='/api/dns/zones/'+encodeURIComponent(inventoryFixtures.get('dns')[1])+'/records';
    await openInventory('dns','/api/dns/zones','resume-sibling',sibling,200,{id:inventoryFixtures.get('dns')[1]});
    const recordDraft={name:'lazy-check',type:'A',value:'192.0.2.67',ttl:300};
    const createdRecord=await page.evaluate(async ({path,scope,body})=>{
      const reply=await fetch(path+'?'+new URLSearchParams({scope}),{method:'POST',
        headers:{'Content-Type':'application/json','X-ACloud-Intent':'dns-mutation'},body:JSON.stringify(body)});
      return {status:reply.status,data:await reply.json()};
    },{path:recordList,scope:sibling,body:recordDraft});
    assert.equal(createdRecord.status,201,JSON.stringify(createdRecord));
    assert.ok(createdRecord.data.id);
    const recordPath=recordList+'/'+encodeURIComponent(createdRecord.data.id);
    async function readRecordPage(button){
      const pending=page.waitForResponse(r=>match(dnsSite,recordList.slice(5))(r)&&r.request().method()==='GET');
      await button.click();
      const response=await pending;
      assert.equal(response.status(),200);
      assert.equal(new URL(response.url()).searchParams.get('scope'),sibling);
      const items=(await response.json()).items;
      assert.equal(items.length,1);
      const {arn,...fields}=items[0];
      assert.ok(arn.endsWith('/zone/'+inventoryFixtures.get('dns')[1]+'/record/'+createdRecord.data.id));
      assert.deepEqual(fields,createdRecord.data);
      await page.getByText(recordDraft.value,{exact:true}).waitFor();
      return items[0];
    }
    const originalRecord=await readRecordPage(page.getByRole('button',{name:'查看记录 sibling-scope.test',exact:true}));
    const recordDeny=await adminChange({kind:'policy',scope:sibling,name:'禁止已打开的解析记录写入',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Deny',
        Action:['dns:UpdateRecord','dns:DeleteRecord'],
        Resource:originalRecord.arn}]})});
    const recordDenyRole=await adminChange({kind:'role',scope:sibling,name:'禁止已打开的解析记录写入',policies:[recordDeny]});
    const dnsRequests=[];
    const captureDns=req=>{
      const url=new URL(req.url());
      if(url.origin===dnsSite&&url.pathname.startsWith('/api/'))dnsRequests.push(req.method()+' '+url.pathname);
    };
    page.on('request',captureDns);
    try{
      for(const [label,method,action,submitId] of [
        ['编辑记录','PATCH','dns:UpdateRecord','dns-record-save'],
        ['删除记录','DELETE','dns:DeleteRecord','dns-delete-confirm'],
      ]){
        const open=page.getByRole('button',{name:label+' '+recordDraft.name,exact:true});
        const dialog=page.getByRole('dialog',{name:label,exact:true});
        const cancel=dialog.getByRole('button',{name:'取消',exact:true});
        const submit=dialog.getByTestId(submitId);
        const beforeOpen=fs.statSync(policyBudget).size;
        await open.click();
        await submit.waitFor();
        await cancel.click();
        await dialog.waitFor({state:'hidden'});
        await open.click();
        await submit.waitFor();
        if(method==='PATCH')await dialog.getByTestId('dns-record-value').fill('192.0.2.68');
        assert.deepEqual(dnsRequests,[],label);
        assert.deepEqual(readChecks(beforeOpen),[],label+' preflight');
        // Change only write authority after the browser has the row and
        // already has an editor open. The old view must not authorize Save.
        if(method==='PATCH')await adminChange({kind:'grant',scope:sibling,subject_kind:'user',subject:'gaoyan',role:recordDenyRole});
        const beforeCommit=fs.statSync(policyBudget).size;
        const pending=page.waitForResponse(r=>match(dnsSite,recordPath.slice(5))(r)&&r.request().method()===method);
        await submit.click();
        const denied=await pending;
        assert.equal(denied.status(),403,method);
        assert.equal(new URL(denied.url()).searchParams.get('scope'),sibling);
        await dialog.locator('.arco-alert-error').waitFor();
        assert.deepEqual(dnsRequests.splice(0),[method+' '+recordPath]);
        const checks=readChecks(beforeCommit);
        assert.equal(checks.length,1,JSON.stringify({action,checks}));
        assert.ok(checks[0].version_matches,JSON.stringify({action,checks}));
        assert.deepEqual(checks[0].actions,[action,action,action]);
        await cancel.click();
        await dialog.waitFor({state:'hidden'});
      }
    }finally{page.off('request',captureDns);}
    assert.deepEqual(await readRecordPage(page.getByRole('button',{name:'刷新',exact:true})),originalRecord);
    console.log('DNS records: open/cancel make zero API or Policy calls; a write Deny added while editing blocks Save and Delete in one exact Policy call each, with unchanged rows.');

    const kubeSite=host('kubernetes'), kubeDirectory='/api/kubernetes/clusters';
    const registerDeny=await adminChange({kind:'policy',scope:sibling,name:'禁止登记目录集群',
      document_json:JSON.stringify({Version:'2012-10-17',
        Statement:[{Effect:'Deny',Action:'kubernetes:RegisterCluster',Resource:'*'}]})});
    const registerDenyRole=await adminChange({kind:'role',scope:sibling,name:'禁止登记目录集群',policies:[registerDeny]});
    await adminChange({kind:'grant',scope:sibling,subject_kind:'user',subject:'gaoyan',role:registerDenyRole});
    const existingDirectory=await openInventory('kubernetes',kubeDirectory,'resume-sibling',sibling,200,{id:inventoryFixtures.get('kubernetes')[1]});
    await openInventory('kubernetes',kubeDirectory,'',owner,200);
    const addCluster=page.getByRole('button',{name:'添加集群',exact:true});
    const registerDialog=page.getByRole('dialog',{name:'添加集群',exact:true});
    const registerName=registerDialog.getByRole('textbox',{name:'集群名称',exact:true});
    const registerCancel=registerDialog.getByRole('button',{name:'取消',exact:true});
    const kubernetesRequests=[];
    const captureKube=req=>{
      const url=new URL(req.url());
      if(url.origin===kubeSite&&url.pathname.startsWith('/api/'))kubernetesRequests.push(req.method()+' '+url.pathname);
    };
    page.on('request',captureKube);
    try{
      const beforeOpen=fs.statSync(policyBudget).size;
      await addCluster.click();
      await registerName.fill('取消登记');
      await registerCancel.click();
      await registerDialog.waitFor({state:'hidden'});
      await addCluster.click();
      await registerName.waitFor();
      assert.deepEqual(kubernetesRequests,[]);
      assert.deepEqual(readChecks(beforeOpen),[]);
      const beforePicker=fs.statSync(policyBudget).size;
      await registerDialog.getByTestId('register-workspace').click();
      await page.getByRole('option',{name:'另一个可访问的项目',exact:true}).click();
      await registerName.fill('没有登记权限的目录集群');
      assert.deepEqual(kubernetesRequests.splice(0),['POST /api/scoped/projects-page']);
      const pickerChecks=readChecks(beforePicker);
      const pickerActions=pickerChecks.flatMap(call=>call.actions);
      assert.ok(pickerChecks.every(call=>call.version_matches));
      assert.ok(pickerActions.length>0&&pickerActions.every(action=>
        ['iam:ListOwnWorkspaces','iam:ListProjects','iam:GetProject','iam:GetAccount'].includes(action)),JSON.stringify(pickerChecks));
      const beforeRegister=fs.statSync(policyBudget).size;
      const pending=page.waitForResponse(r=>match(kubeSite,'kubernetes/clusters')(r)&&r.request().method()==='POST');
      await registerDialog.getByRole('button',{name:'添加',exact:true}).click();
      const denied=await pending;
      assert.equal(denied.status(),403);
      await registerDialog.locator('.arco-alert-error').waitFor();
      assert.equal(new URL(denied.url()).searchParams.get('scope'),sibling);
      assert.deepEqual(kubernetesRequests,['POST '+kubeDirectory]);
      const checks=readChecks(beforeRegister);
      assert.equal(checks.length,1,JSON.stringify(checks));
      assert.ok(checks[0].version_matches,JSON.stringify(checks));
      assert.deepEqual(checks[0].actions,['kubernetes:RegisterCluster']);
    }finally{page.off('request',captureKube);}
    assert.deepEqual((await openInventory('kubernetes',kubeDirectory,'resume-sibling',sibling,200,
      {id:inventoryFixtures.get('kubernetes')[1]})).items,existingDirectory.items);
    console.log('Kubernetes registration: open/cancel make zero calls; the project picker only reads; denied registration checks one current Policy request on submit.');

    // Arco retains a visited pane. A successful grant refreshes role
    // details, but that must not fetch the now-hidden linked-policy list.
    const lazyGroupName='角色按需加载测试组';
    const lazyGroup=await adminChange({kind:'group',scope:sibling,code:'lazy-policy-group',name:lazyGroupName});
    const lazyPolicyName='角色按需加载测试策略';
    const lazyPolicy=await adminChange({kind:'policy',scope:sibling,name:lazyPolicyName,document_json:
      JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'iam:GetOwnSession',Resource:'*'}]})});
    const lazyRole=await adminChange({kind:'role',scope:sibling,name:'角色按需加载测试角色',policies:[lazyPolicy]});
    const lazyURL=new URL('/roles/actions',iamSite);
    lazyURL.search=new URLSearchParams({account:'compact-test',project:'resume-sibling',role:'',action:'detail',id:lazyRole});
    const linkedPolicyRequest=req=>{
      const url=new URL(req.url());
      return url.origin===iamSite&&url.pathname==='/api/scoped/catalog-page'&&req.postDataJSON()?.linked_role===lazyRole;
    };
    const policyLoads=[];
    const captureLinked=req=>{if(linkedPolicyRequest(req))policyLoads.push(req.postDataJSON());};
    page.on('request',captureLinked);
    await page.goto(lazyURL.href);
    const linkedPanel=roleDetail.getByRole('region',{name:'关联策略列表'});
    await linkedPanel.getByText(lazyPolicyName,{exact:true}).waitFor();
    assert.equal(policyLoads.length,1);
    await roleDetail.getByRole('tab',{name:'关联用户组',exact:true}).click();
    await roleDetail.getByRole('button',{name:'授权用户组',exact:true}).click();
    const groupPicker=page.getByRole('dialog',{name:'授权用户组',exact:true});
    await groupPicker.getByTestId('grant-target-group').click();
    await page.getByRole('option',{name:new RegExp('^'+lazyGroupName+' · ')}).click();
    const grantSaved=page.waitForResponse(match(iamSite,'scoped/changes'));
    await groupPicker.getByRole('button',{name:'确认授权',exact:true}).click();
    const grantReply=await grantSaved;
    assert.equal(grantReply.status(),201);
    assert.equal(grantReply.request().postDataJSON().change.subject,lazyGroup);
    const grantRevision=(await grantReply.json()).revision;
    await groupPicker.waitFor({state:'hidden'});
    await roleDetail.getByRole('region',{name:'关联用户组列表'}).getByText(lazyGroupName,{exact:true}).waitFor();
    assert.equal(policyLoads.length,1,'grant refresh must not read linked policies in a hidden tab');
    const reopened=page.waitForResponse(r=>linkedPolicyRequest(r.request()));
    await roleDetail.getByRole('tab',{name:'关联策略',exact:true}).click();
    const reopenedReply=await reopened;
    assert.equal(reopenedReply.status(),200);
    assert.equal((await reopenedReply.json()).revision,grantRevision);
    await linkedPanel.getByText(lazyPolicyName,{exact:true}).waitFor();
    assert.equal(policyLoads.length,2,'returning to the linked-policy tab starts one current read');
    page.off('request',captureLinked);
    console.log('Role linked policies: successful group grant refresh skips the hidden list; returning to it reads the current revision exactly once.');

    // Keep the editor readable, and publish a new exact write Deny while
    // the first draft is open. The old draft must not be silently retried.
    fixtureRevision=grantRevision;
    const itemQuery={workspace:{scope:sibling},kind:'policy',id:lazyPolicy,view:null};
    const originalPolicy=await json('/api/scoped/catalog-item',itemQuery,200,other);
    assert.ok(originalPolicy.item.arn);
    const editUrl=new URL('/policies/actions',iamSite);
    editUrl.search=new URLSearchParams({account:'compact-test',project:'resume-sibling',role:'',action:'edit_policy',id:lazyPolicy});
    const edit=page.getByTestId('edit-policy-metadata');
    const editName=edit.getByRole('textbox',{name:'显示名称',exact:true});
    const editWrites=[];
    const observeEdit=req=>{if(match(iamSite,'scoped/changes')(req))editWrites.push(req.postDataJSON());};
    page.on('request',observeEdit);
    const beforeOpen=fs.statSync(policyBudget).size;
    await page.goto(editUrl.href);
    await editName.fill('取消的策略更名');
    await edit.getByRole('button',{name:'取消',exact:true}).click();
    await edit.waitFor({state:'hidden'});
    const openActions=readChecks(beforeOpen).flatMap(row=>row.actions);
    assert.ok(openActions.includes('iam:GetPolicy'),JSON.stringify(openActions));
    assert(!openActions.includes('iam:UpdatePolicy'),JSON.stringify(openActions));
    assert.deepEqual(editWrites,[]);
    await page.goto(editUrl.href);
    await editName.fill('禁止的策略更名');
    const editDeny=await adminChange({kind:'policy',scope:sibling,name:'禁止编辑测试策略',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Deny',Action:'iam:UpdatePolicy',Resource:originalPolicy.item.arn},
      ]})});
    const editDenyRole=await adminChange({kind:'role',scope:sibling,name:'禁止编辑测试角色',policies:[editDeny]});
    await adminChange({kind:'grant',scope:sibling,subject_kind:'user',subject:'gaoyan',role:editDenyRole});
    async function savePolicy(expected){
      const before=fs.statSync(policyBudget).size;
      const saved=page.waitForResponse(match(iamSite,'scoped/changes'));
      await edit.getByRole('button',{name:'保存',exact:true}).click();
      const res=await saved;
      assert.equal(res.status(),expected);
      await edit.getByRole('alert').waitFor();
      const calls=readChecks(before);
      if(expected===403){
        assert.equal(calls.length,1);
        assert.equal(calls[0].version_matches,true);
        assert.deepEqual(calls[0].actions.slice().sort(),['iam:GetPolicy','iam:UpdatePolicy']);
      }else assert.deepEqual(calls,[]);
    }
    await savePolicy(409);
    assert.equal(editWrites.length,1);
    assert.equal(editWrites[0].expected_revision,grantRevision);
    assert.equal(await edit.getByRole('button',{name:'保存',exact:true}).isDisabled(),true);
    assert.equal(await editName.inputValue(),'禁止的策略更名');
    const refreshedItem=page.waitForResponse(match(iamSite,'scoped/catalog-item'));
    await edit.getByRole('button',{name:'加载最新版本',exact:true}).click();
    assert.equal((await (await refreshedItem).json()).revision,fixtureRevision);
    await editName.fill('明确拒绝的策略更名');
    await savePolicy(403);
    assert.equal(editWrites.length,2);
    assert.equal(editWrites[1].expected_revision,fixtureRevision);
    assert.equal(editWrites[1].change.policy,lazyPolicy);
    assert.equal(editWrites[1].change.name,'明确拒绝的策略更名');
    const unchangedPolicy=await json('/api/scoped/catalog-item',itemQuery,200,other);
    assert.equal(unchangedPolicy.revision,fixtureRevision);
    assert.deepEqual(unchangedPolicy.item,originalPolicy.item);
    page.off('request',observeEdit);
    console.log('Policy editor: open and cancel do not check writes; stale save does not evaluate Policy; current denied save preserves the policy.');

    await other.close();

    await page.goto(origin);
    await welcome.waitFor();
    await page.getByTestId('person-menu').click();
    await page.getByRole('button',{name:'退出登录',exact:true}).click();
    await page.getByLabel('密码',{exact:true}).waitFor();
    assert.equal((await json('/api/session')).authenticated,false);
    assert.deepEqual(errors,[]);
    console.log(`Identity-only login/session, IAM/Kubernetes/DNS/Account same-cookie hops and logout passed.`);
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
