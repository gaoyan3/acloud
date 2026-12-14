const {urlScope}=require('./workspace-url-fixture.cjs');
const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=new URL(process.env.ACLOUD_IAM_TEST);
const site=product=>{const u=new URL(home);u.hostname=product+'.acloud.example.test';return u.origin;};
const password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
const count=Number(process.env.ACLOUD_TEST_WORKSPACE_CONTEXT_SCALE);
const account='a/compact-'+String(count-1).padStart(5,'0');
const project=account+'/default';
const reader='system/builtin-project-reader';
const context='/api/scoped/workspace-context';
const legacy=new Set(['/api/session','/api/scoped/scopes']);

async function api(page,url,data){
  return page.evaluate(async({url,data})=>{
    const start=performance.now();
    const r=await fetch(url,data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
    const json=await r.text();
    return {status:r.status,ms:performance.now()-start,bytes:new TextEncoder().encode(json).length,body:JSON.parse(json)};
  },{url,data});
}
async function login(page,user){
  await page.goto(home.href);
  await page.getByTestId('login-username').fill(user);
  await page.getByLabel('密码',{exact:true}).fill(password);
  await page.getByTestId('login-submit').click();
  await page.getByTestId('home-iam').waitFor();
}
(async()=>{
const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,
  args:['--no-sandbox','--disable-dev-shm-usage'],
  proxy:{server:'http://127.0.0.1:'+home.port,bypass:'localhost,127.0.0.1'}});
try{
  const admin=await browser.newPage(), guest=await browser.newPage();
  admin.setDefaultTimeout(30000);
  await login(admin,'gaoyan');
  await login(guest,'entry-fixture-reader');
  const exact=await browser.newPage();
  await login(exact,'entry-fixture-exact');
  await exact.waitForURL(url=>urlScope(url)===account);
  await exact.goto(site('iam')+'/');
  await exact.waitForURL(url=>urlScope(url)===account);
  const exactEntry=await api(exact,context,{product:'iam'});
  assert.equal(exactEntry.body.selected.id,account);
  assert.equal(exactEntry.body.system_available,undefined);
  const foreign=await api(exact,context,{product:'iam',scope:'a/compact-00000'});
  assert.equal(foreign.body.scope_unavailable,true);
  await exact.close();
  const routes=[];
  for(const p of [admin,guest])p.on('request',r=>{routes.push(new URL(r.url()).pathname);});
  await admin.getByTestId('home-iam').click();
  await admin.getByRole('heading',{name:'用户',exact:true}).waitFor();
  const adminInitial=await api(admin,context,{product:'iam'});
  assert.equal(adminInitial.body.selected.id,'a/compact-00000');
  assert.equal(adminInitial.body.system_available,true);
  assert.equal((await api(admin,context,{product:'iam',scope:'system'})).body.selected.id,'system');
  const guestHome=new URL(guest.url()).searchParams;
  assert.equal(guestHome.get('account'),account.split('/').at(-1));
  assert.equal(guestHome.get('project'),project.split('/').at(-1),'default must be a readable project for a project-only member');
  assert.equal(guestHome.get('role'),'');
  const adminKube=await api(admin,context,{product:'kubernetes'});
  assert.equal(adminKube.body.selected.id,'a/compact-00000');
  // Start without any inherited launcher query: a navigation-only account
  // must not become the page's default, and the actual URL pins the project.
  await guest.goto(site('kubernetes')+'/');
  await guest.getByRole('heading',{name:'全部集群',exact:true}).waitFor();
  await guest.waitForURL(url=>urlScope(url)===project);
  assert.equal((await api(guest,context,{product:'kubernetes'})).body.selected.id,project);
  const deep=site('iam')+'/projects?'+new URLSearchParams({scope:project,role:reader});
  const guestFirst=guest.waitForResponse(r=>r.url().endsWith(context)&&r.status()===200);
  await guest.goto(deep);
  const entry=await (await guestFirst).json();
  assert.equal(entry.selected.id,project);
  assert.equal(entry.account.id,account);
  assert.equal(entry.account.access,false);
  const slug=account.split('/').at(-1);
  assert.equal(entry.account.name,slug);
  assert.equal(entry.account.public_id,null);
  assert.equal(entry.account.arn,null);
  const accountPage='/api/scoped/workspace-accounts-page';
  assert.deepEqual((await api(guest,accountPage,{query:'范围 '+slug,limit:10})).body.items,[]);
  assert.equal((await api(guest,accountPage,{query:slug,limit:10})).body.items[0]?.name,slug);
  assert.equal(entry.selected_role.id,reader);
  await guest.getByRole('heading',{name:'项目管理',exact:true}).waitFor();
  await guest.getByTestId('active-role').getByText(/只读/).waitFor();
  const rolled=await api(guest,context,{product:'iam',scope:'a/compact-00000/default',role:reader});
  assert.equal(rolled.body.scope_unavailable,true);
  assert.equal(rolled.body.selected,null);assert.equal(rolled.body.account,undefined);
  await guest.reload();
  await guest.getByRole('heading',{name:'项目管理',exact:true}).waitFor();
  await guest.getByTestId('product-menu').click();
  await guest.getByTestId('product-kubernetes').click();
  await guest.getByRole('heading',{name:'全部集群',exact:true}).waitFor();
  await guest.getByTestId('active-role').getByText(/只读/).waitFor();
  assert.equal(urlScope(guest.url()),project);
  assert.equal(new URL(guest.url()).searchParams.get('role'),reader);
  await guest.goBack();
  await guest.getByRole('heading',{name:'项目管理',exact:true}).waitFor();
  assert.equal(urlScope(guest.url()),project);
  assert.equal(new URL(guest.url()).searchParams.get('role'),reader);
  const choiceApi='/api/scoped/workspace-choices-page';
  const privateChoices=await api(guest,choiceApi,{query:'compact-00000',limit:15,within:account,include_ancestors:true});
  assert.equal(privateChoices.status,200);assert.deepEqual(privateChoices.body.items,[]);
  const guestChoices=await api(guest,choiceApi,{limit:15,within:account,include_ancestors:false});
  assert.deepEqual(guestChoices.body.items.map(v=>v.id),[account,project]);
  assert.equal(guestChoices.body.items[1].parent_name,slug);
  // Create-role searches only within the current account, even for staff
  // who could switch to the other account themselves.
  const initialAccount='a/compact-00000';
  const target=account.split('/').at(-1);
  const owners=async(scope,within)=>{
    await admin.goto(site('iam')+'/roles?'+new URLSearchParams({scope}));
    await admin.getByTestId('open-role').click();
    const owner=admin.getByTestId('owner-scope');
    await owner.click();
    const search=admin.waitForResponse(r=>{
      if(!r.url().endsWith(choiceApi))return false;
      const q=r.request().postDataJSON();
      return q?.query===target&&q.within===within;
    });
    await owner.locator('input').fill(target);
    return (await search).json();
  };
  assert.deepEqual((await owners(initialAccount,initialAccount)).items,[]);
  assert.ok((await owners(project,account)).items.some(item=>item.id===account));
  await admin.getByRole('option',{name:'账号级 · 范围 '+target,exact:true}).click();
  await admin.getByRole('button',{name:'取消',exact:true}).click();
  assert.equal(routes.filter(p=>legacy.has(p)).length,0,JSON.stringify(routes));
  const stats=[];
  for(let i=0;i<4;i++){
    const after=await api(admin,context,{product:'iam',scope:project});
    assert.equal(after.body.selected.id,project);
    assert.equal(after.body.scopes,undefined);
    assert.equal(after.body.roles_by_account,undefined);
    stats.push({after:{ms:after.ms,bytes:after.bytes}});
  }
  if(count<=400){
    for(let i=0;i<3;i++){
      const session=await api(admin,'/api/session');
      assert.equal(session.body.session_view,'home-v1');
      assert.equal(session.body.scopes,undefined);
      assert.equal(session.body.roles_by_account,undefined);
      stats[i].identity={ms:session.ms,bytes:session.bytes};
    }
    const change=await api(admin,'/api/scoped/changes',{expected_revision:adminInitial.body.revision,
      change:{kind:'revoke',subject_kind:'user',subject:'entry-fixture-reader',scope:project,role:reader}});
    assert.equal(change.status,201,JSON.stringify(change));
    // In this fixture the only project permission came from the role. After
    // revoke, the explicit project becomes unavailable rather than pivoting.
    await guest.reload();
    await guest.getByRole('alert').getByText('当前工作区或角色不可用，请选择有权访问的范围。',{exact:true}).waitFor();
    assert.equal(new URL(guest.url()).searchParams.get('role'),reader);
    const gone=await api(guest,context,{product:'kubernetes',scope:project,role:reader});
    assert.equal(gone.body.role_unavailable,true);
    assert.equal(gone.body.selected,null);
  }
  console.log('WORKSPACE_CONTEXT_SCALE '+JSON.stringify({count,stats,requestPaths:routes.slice(0,24)}));
  console.log('Compact IAM and Kubernetes: deep link, project-only parent, reload/back, role and forbidden sibling, no legacy boot fetch.');
}finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
