// Uses the disposable same-origin product gateway with real IAM, DNS, MySQL and Policy.
const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const root=process.env.ACLOUD_SCOPE_UI;
const password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
const account='a/default', project=account+'/dns-allowed', sibling=account+'/dns-sibling';
const alternate='a/dns-alt', alternateProject=alternate+'/other-project';
const role='system/dns-reader', reader='dns-project-entry-reader';
const search=(scope,extra={})=>new URLSearchParams({scope,role,...extra}).toString();
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const owner=await browser.newPage(), user=await browser.newPage({viewport:{width:1440,height:900}});
    user.setDefaultTimeout(10_000);
    function call(page,path,data,{method=data?'POST':'GET',intent}={}){
      return page.request.fetch(root+'/api'+path,{method,data,headers:{Origin:root,...(intent?{'X-ACloud-Intent':intent}:{})}});
    }
    async function expect(page,route,code,data,options){
      const res=await call(page,route,data,options);
      assert.equal(res.status(),code,await res.text());
      return code===204?null:res.json();
    }
    await expect(owner,'/login',200,{username:'admin',password});
    let revision=(await expect(owner,'/session',200)).revision;
    async function change(data,accountEndpoint=false){
      const res=await expect(owner,accountEndpoint?'/account/changes':'/scoped/changes',201,
        {expected_revision:revision,change:data},accountEndpoint?{intent:'account-admin'}:undefined);
      revision=res.revision;
    }
    await change({kind:'project',account,code:'dns-allowed',name:'DNS Allowed Project'});
    await change({kind:'project',account,code:'dns-sibling',name:'DNS Sibling Private'});
    await change({kind:'user',username:reader,name:'DNS Project Reader',password},true);
    await change({kind:'add_member',scope:project,username:reader});
    await change({kind:'grant',scope:project,subject_kind:'user',subject:reader,role});
    await change({kind:'account',code:'dns-alt',name:'Private Alt Account',owner_user:'admin'});
    await change({kind:'project',account:alternate,code:'other-project',name:'Private Alt Project'});
    await change({kind:'add_member',scope:alternateProject,username:reader});
    await change({kind:'grant',scope:alternateProject,subject_kind:'user',subject:reader,role});
    const zone=await expect(owner,'/dns/zones?'+new URLSearchParams({scope:project}),201,
      {name:'only-this-project.test'},{intent:'dns-mutation'});
    await expect(owner,'/dns/zones/'+zone.id+'/records?'+new URLSearchParams({scope:project}),201,
      {name:'www',type:'A',value:'192.0.2.11',ttl:600},{intent:'dns-mutation'});
    await expect(user,'/login',200,{username:reader,password});
    await user.goto(root+'/dns/?'+search(account));
    await user.waitForURL(u=>u.pathname==='/dns/'&&u.searchParams.get('project')==='dns-allowed'&&u.searchParams.get('role')===role);
    const header=user.locator('.ac-console-header');
    await header.getByTestId('project-switch').getByText(/dns-allowed/).waitFor();
    await header.getByTestId('active-role').waitFor();
    await header.getByTestId('project-switch').click();
    await user.getByRole('option',{name:'dns-allowed',exact:true}).waitFor();
    assert.equal(await user.getByRole('option',{name:/dns-sibling/}).count(),0);
    assert.equal(await user.getByRole('option',{name:/other-project|dns-alt/}).count(),0);
    const accounts=await expect(user,'/dns/scopes?kind=accounts&limit=1',200);
    assert.equal(accounts.items[0].kind,'account');
    assert.ok(accounts.next_cursor);
    const next=await expect(user,'/dns/scopes?'+new URLSearchParams({kind:'accounts',limit:1,cursor:accounts.next_cursor}),200);
    assert.deepEqual([...accounts.items,...next.items].map(a=>[a.id,a.name,a.public_id]),[
      [account,'default',null],[alternate,'dns-alt',null],
    ]);
    await expect(user,'/dns/scopes?'+new URLSearchParams({kind:'projects',scope:project,cursor:accounts.next_cursor}),400);
    await user.keyboard.press('Escape');
    await header.getByTestId('person-menu').click();
    await header.getByTestId('open-account-picker').click();
    const accountMenu=header.getByTestId('account-picker');
    await accountMenu.getByTestId('account-choice-'+alternate).click();
    await user.waitForURL(u=>u.searchParams.get('account')==='dns-alt'&&u.searchParams.get('project')==='other-project'&&u.searchParams.get('role')==='');
    await header.getByTestId('project-switch').getByText('other-project',{exact:true}).waitFor();
    await expect(user,'/dns/zones?'+new URLSearchParams({scope:alternate}),403);
    await user.goBack();
    await user.waitForURL(u=>u.searchParams.get('project')==='dns-allowed'&&u.searchParams.get('role')===role);
    await user.getByRole('button',{name:'查看记录 only-this-project.test',exact:true}).click();
    await user.getByText('192.0.2.11',{exact:true}).waitFor();
    await expect(user,'/dns/zones?'+search(project),403,{name:'forbidden.test'},{intent:'dns-mutation'});
    await expect(user,'/dns/zones?'+search(account),403);
    await user.goto(root+'/dns/?'+search(sibling));
    await user.getByText('当前账号或项目没有 DNS 管理权限',{exact:true}).waitFor();
    assert.equal(new URL(user.url()).searchParams.get('project')??new URL(user.url()).searchParams.get('scope'),'a/default/dns-sibling');
    // Give only IAM navigation/read permission separately. The product switch
    // must preserve both the actual project and the user's chosen DNS role.
    await change({kind:'grant',scope:project,subject_kind:'user',subject:reader,role:'system/builtin-project-reader'});
    await user.goto(root+'/iam/users?'+search(project));
    await header.getByTestId('product-menu').click();
    const product=header.getByTestId('product-dns');
    const link=new URL(await product.getAttribute('href'),root);
    assert.equal(link.searchParams.get('account'),'default');
    assert.equal(link.searchParams.get('project'),'dns-allowed');
    assert.equal(link.searchParams.get('role'),role);
    await product.click();
    await user.waitForURL(u=>u.pathname==='/dns/'&&u.searchParams.get('project')==='dns-allowed'&&u.searchParams.get('role')===role);
    await header.getByTestId('project-switch').getByText(/DNS Allowed Project/).waitFor();
    await user.getByRole('button',{name:'查看记录 only-this-project.test',exact:true}).waitFor();
    console.log('DNS avatar account switch and paging, same-account project picker, role and back, cross-product context, and read-only/account/sibling isolation verified.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
