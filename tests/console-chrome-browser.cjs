const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=new URL(process.env.ACLOUD_IAM_TEST);
const host=name=>{const url=new URL(home);url.hostname=name+'.acloud.example.test';return url.origin;};
const account='a/console-ui',project=account+'/obsi';
const adminRole='system/builtin-account-admin';
const products=['iam','kubernetes','account','dns'];
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage'],
    proxy:{server:'http://127.0.0.1:'+home.port,bypass:'localhost,127.0.0.1'}});
  try{
    const privileged=await browser.newContext({viewport:{width:1440,height:900}});
    const page=await privileged.newPage();
    const faults=[];page.on('pageerror',err=>faults.push(String(err)));
    const header=page.locator('.ac-console-header');
    const menu=header.getByTestId('product-menu');
    const options=header.getByTestId('product-options');
    const person=header.getByTestId('person-menu');
    const selectedRole=header.getByTestId('role-choice');
    const selectedProject=header.getByTestId('project-switch');
    const snap=name=>page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,name+'.png'),animations:'disabled'});
    async function call(uri,data,status=200){
      const r=await page.evaluate(async({uri,data})=>{
        const r=await fetch('/api'+uri,data?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)}:{});
        return {status:r.status,data:await r.json()};
      },{uri,data});
      assert.equal(r.status,status,JSON.stringify(r.data));return r.data;
    }
    async function openProduct(){
      await menu.focus();await page.keyboard.press('Enter');
      await options.waitFor();
      for(const product of products)await options.getByTestId('product-'+product).waitFor();
    }
    await page.goto(home.href);
    await page.getByTestId('login-username').fill('gaoyan');
    await page.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    await page.getByTestId('login-submit').click();
    await menu.waitFor();
    await openProduct();await snap('01-统一首页产品入口');
    await options.getByTestId('product-iam').click();
    await page.waitForURL(url=>url.origin===host('iam'));
    await header.waitFor();
    let revision=(await call('/session')).revision;
    const write=async change=>{
      const result=await call('/scoped/changes',{expected_revision:revision,change},201);
      revision=result.revision;return result.id;
    };
    await write({kind:'account',owner_user:'gaoyan',code:'console-ui',name:'研发平台'});
    await write({kind:'project',account,code:'obsi',name:'可观测性',description:'监控、日志和告警'});
    await write({kind:'project',account,code:'delivery',name:'交付平台'});
    const document=JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'docs:Get',Resource:'arn:jaco:docs:::bucket/obsi/*'}]});
    await write({kind:'group',scope:project,code:'monitor-readers',name:'监控读者组'});
    for(const [name,reusable] of [['监控报表查看者',false],['平台资源审计员',true],['日志数据观察员',false],['告警运营协调员',true]]){
      const policy=await write({kind:'policy',scope:project,name:name+'策略',reusable,document_json:document});
      await write({kind:'role',scope:project,name,reusable,description:'只读访问示例',policies:[policy]});
    }
    const defaultContext=u=>u.searchParams.get('account')==='console-ui'&&
      u.searchParams.get('project')===''&&u.searchParams.get('role')==='';
    // Default is pinned on Home and independently at each product's bare URL.
    await page.goto(home.href);
    await page.waitForURL(defaultContext);
    assert(defaultContext(new URL(await page.getByTestId('home-iam').getAttribute('href'))));
    assert(defaultContext(new URL(await page.getByTestId('home-kubernetes').getAttribute('href'))));
    const homeDns=new URL(await page.getByTestId('home-dns').getAttribute('href'));
    assert(defaultContext(homeDns));
    await snap('08-首页默认账号与地址');
    for(const [key,route] of [['iam','/groups'],['kubernetes','/nodes'],['dns','/']]){
      await page.goto(host(key)+route);
      await page.waitForURL(key==='dns'?u=>u.searchParams.get('account')==='console-ui'&&
        u.searchParams.get('project')==='default'&&u.searchParams.get('role')==='':defaultContext);
      assert.equal(new URL(page.url()).pathname,route);
      const direct=page.url();
      await page.reload();
      await page.waitForURL(u=>u.href===direct);
    }
    await page.goto(host('iam')+'/roles?scope=system');
    await page.getByRole('heading',{name:'角色',exact:true}).waitFor();
    assert.equal(await header.getByText('系统级',{exact:true}).count(),0);
    assert.equal(await selectedRole.count(),0);
    assert.equal(await selectedProject.count(),0);
    await page.goto(host('iam')+'/roles?'+new URLSearchParams({scope:account}));
    await selectedProject.click();await page.getByRole('option',{name:'可观测性',exact:true}).click();
    await page.waitForURL(url=>url.searchParams.get('account')==='console-ui'&&url.searchParams.get('project')==='obsi'&&!url.searchParams.has('scope'));
    await selectedRole.click();await page.getByRole('option',{name:'账号管理员',exact:true}).waitFor();
    await snap('06-IAM顶栏角色选择');
    await page.getByRole('option',{name:'账号管理员',exact:true}).click();
    await page.waitForURL(url=>url.searchParams.get('role')===adminRole);
    await header.getByTestId('active-role').getByText('账号管理员',{exact:true}).waitFor();
    await page.getByRole('row').filter({hasText:'监控报表查看者'}).waitFor();
    assert.equal(await selectedRole.locator('xpath=ancestor::details').count(),0);
    assert.equal(await header.getByText('系统级',{exact:true}).count(),0);
    await snap('02-IAM项目与角色顶栏');
    await openProduct();
    assert.equal(await options.getByTestId('product-iam').getAttribute('aria-current'),'page');
    const kube=new URL(await options.getByTestId('product-kubernetes').getAttribute('href'));
    assert.equal(kube.searchParams.get('account'),'console-ui');assert.equal(kube.searchParams.get('project'),'obsi');
    assert.equal(kube.searchParams.get('role'),adminRole);assert.equal(kube.searchParams.has('scope'),false);
    const acc=new URL(await options.getByTestId('product-account').getAttribute('href'));
    assert.equal(acc.search,'');
    await snap('03-IAM产品切换');
    await page.keyboard.press('Escape');await options.waitFor({state:'hidden'});
    assert.equal(await menu.evaluate(el=>document.activeElement===el),true);
    await person.click();await header.getByTestId('current-account').getByText('研发平台',{exact:true}).waitFor();
    assert.equal(await header.getByTestId('person-accounts').getByTestId('role-choice').count(),0);
    await snap('04-IAM个人菜单');
    await page.keyboard.press('Escape');
    const context=new URLSearchParams({account:'console-ui',project:'obsi',role:adminRole});
    async function assertAlignment(){
      const title=await page.locator('.iam-list-heading h1').boundingBox();
      const desc=await page.locator('.iam-list-heading p').boundingBox();
      const panel=await page.locator('.scope-content > .iam-list-panel').boundingBox();
      const search=await page.locator('.scope-content > .iam-list-panel .iam-list-toolbar .arco-input-group-wrapper').boundingBox();
      const table=await page.locator('.scope-content > .iam-list-panel .iam-list-table').boundingBox();
      assert(title&&desc&&panel&&search&&table);
      for(const edge of [desc.x,panel.x,search.x,table.x])assert(Math.abs(title.x-edge)<=1,JSON.stringify([title.x,edge]));
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),page.viewportSize().width);
      console.log('IAM alignment width/heading/search/table:',page.viewportSize().width,title.x,search.x,table.x);
    }
    for(const [key,heading,name] of [['users','用户','用户'],['groups','用户组','监控读者组'],['policies','策略','监控报表查看者策略'],
      ['projects','项目管理','可观测性'],['grants','授权绑定','账号管理员']]){
      await page.goto(host('iam')+'/'+key+'?'+context);
      await page.getByRole('heading',{name:heading,exact:true}).waitFor();
      if(key!=='grants'&&key!=='users')await page.getByRole('row').filter({hasText:name}).first().waitFor();
      if(key==='groups')await assertAlignment();
      await snap('IAM-'+heading);
    }
    await page.setViewportSize({width:390,height:844});
    await page.goto(host('iam')+'/groups?'+context);
    await page.getByRole('row').filter({hasText:'监控读者组'}).first().waitFor();
    await assertAlignment();
    await snap('IAM-用户组-窄屏');
    await page.goto(host('iam')+'/roles?'+context);
    await selectedProject.waitFor();await selectedRole.waitFor();
    await menu.click();await options.waitFor();
    const box=await options.boundingBox();
    assert(box&&box.x>=0&&box.x+box.width<=391);
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),390);
    await snap('05-IAM窄屏产品切换');
    await page.keyboard.press('Escape');
    await person.click();
    const pbox=await header.getByTestId('person-accounts').boundingBox();
    assert(pbox&&pbox.x>=0&&pbox.x+pbox.width<=391);
    await page.keyboard.press('Escape');
    await page.setViewportSize({width:1440,height:900});
    for(const product of ['kubernetes','dns','account']){
      await page.goto(host('iam')+'/roles?'+context);
      await menu.click();await options.getByTestId('product-'+product).click();
      await page.waitForURL(u=>u.origin===host(product));await person.waitFor();
      await menu.click();await options.getByTestId('product-'+product).waitFor();
      assert.equal(await options.getByTestId('product-'+product).getAttribute('aria-current'),'page');
      if(product==='kubernetes'){
        await selectedProject.getByText('可观测性',{exact:true}).waitFor();
        await selectedRole.getByText('账号管理员',{exact:true}).waitFor();
      }
      await snap('产品-'+product);
    }
    const permalink=host('iam')+'/roles?'+context;
    const bookmark=await page.context().newPage();
    await bookmark.goto(permalink);
    await bookmark.getByTestId('active-role').getByText('账号管理员',{exact:true}).waitFor();
    await bookmark.getByRole('row').filter({hasText:'监控报表查看者'}).waitFor();
    await bookmark.reload();
    await bookmark.getByRole('row').filter({hasText:'监控报表查看者'}).waitFor();
    await bookmark.goto(host('iam')+'/roles?'+new URLSearchParams({scope:project,role:adminRole}));
    await bookmark.getByRole('row').filter({hasText:'监控报表查看者'}).waitFor();
    await bookmark.goto(permalink+'&scope=a%2Fother');
    await bookmark.getByRole('alert').getByText(/链接里的账号、项目或角色参数无效/).waitFor();
    await bookmark.goto(host('iam')+'/roles?account=console-ui&project=obsi&role=unavailable-role');
    await bookmark.getByText('当前工作区或角色不可用，请选择有权访问的范围。',{exact:true}).waitFor();
    assert.equal(await bookmark.getByRole('row').filter({hasText:'监控报表查看者'}).count(),0);
    await bookmark.goto(host('iam')+'/roles?account=missing&project=obsi');
    await bookmark.getByText('当前工作区或角色不可用，请选择有权访问的范围。',{exact:true}).waitFor();
    const signedOut=await browser.newPage();
    await signedOut.goto(permalink);
    await signedOut.getByTestId('login-username').fill('gaoyan');
    await signedOut.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    await signedOut.getByTestId('login-submit').click();
    await signedOut.waitForURL(url=>url.origin===host('iam')&&url.pathname==='/roles'&&
      url.searchParams.get('account')==='console-ui'&&url.searchParams.get('project')==='obsi'&&url.searchParams.get('role')===adminRole);
    await signedOut.getByRole('row').filter({hasText:'监控报表查看者'}).waitFor();
    await signedOut.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'07-账号项目角色直达.png'),animations:'disabled'});
    console.log('Workspace permalinks: canonical account/project/role, reload, old scope URL, rejected conflicts and unknown selections, and post-login resume passed.');
    assert.deepEqual(faults,[]);
    console.log('Shared launcher: five products share one header, keyboard and narrow viewport passed; live project/role context, permission-backed choices, product navigation and person menu verified.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
