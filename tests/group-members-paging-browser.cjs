const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=new URL(process.env.ACLOUD_IAM_TEST);
const iam=new URL(home);iam.hostname='iam.acloud.example.test';
const account='a/group-paging', scope=account+'/default', group=scope+'/readers';
const groupPane=new URL('/groups/actions',iam);
groupPane.search=new URLSearchParams({scope,action:'members',id:group});

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+home.port,bypass:'localhost,127.0.0.1'}});
  try{
    const page=await browser.newPage({viewport:{width:1230,height:870}});
    await page.goto(home.href);
    await page.getByTestId('login-username').fill('group-auditor');
    await page.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    await page.getByTestId('login-submit').click();
    await page.getByTestId('home-iam').waitFor();
    const catalogRequests=[];
    page.on('request',r=>{if(new URL(r.url()).pathname.startsWith('/api/scoped/catalog/'))catalogRequests.push(r.url());});
    await page.goto(groupPane.href);
    const panel=page.getByRole('region',{name:'用户组成员'});
    const rows=panel.locator('tbody tr');
    await panel.getByText('member-02',{exact:true}).waitFor();
    assert.equal(await rows.count(),25,'default is 30 rows per page');
    await panel.getByLabel('每页条数',{exact:true}).click();
    await page.getByRole('option',{name:'15 条 / 页',exact:true}).click();
    await panel.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();

    assert.equal(await rows.count(),15);
    assert.equal(await panel.getByText('member-01',{exact:true}).count(),1);
    assert.equal(await panel.getByText('member-25',{exact:true}).count(),0);
    await panel.getByRole('button',{name:'下一页',exact:true}).click();
    await panel.getByText('member-25',{exact:true}).waitFor();
    assert.equal(await rows.count(),10);
    assert.equal(await panel.getByRole('button',{name:'下一页',exact:true}).isDisabled(),true);
    await panel.getByRole('button',{name:'上一页',exact:true}).click();
    await panel.getByText('member-02',{exact:true}).waitFor();
    const search=panel.getByRole('textbox',{name:'搜索组员'});
    await search.fill('甲二十五');
    await panel.getByText('member-25',{exact:true}).waitFor();
    assert.equal(await rows.count(),1);
    assert.equal(await panel.getByRole('button',{name:'上一页',exact:true}).isDisabled(),true);
    const call=(body)=>page.evaluate(async(req)=>{
      const r=await fetch('/api/scoped/group-members-page',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(req)});
      return {status:r.status,body:await r.json()};
    },{scope,group,limit:15,...body});
    assert.deepEqual((await call({query:'member-01'})).body.items.map(row=>row.username),['member-01']);
    assert.equal((await call({query:'group-auditor'})).body.items.length,0);
    assert.equal((await call({scope:'a/platform/default'})).status,403);
    assert.equal((await call({limit:101})).status,400);
    assert.equal((await call({active_role:{account,role:scope+'/unassigned'}})).status,403);
    for(const slug of ['no-list','no-group']){
      const blocked=await call({active_role:{account,role:account+'/'+slug}});
      assert.equal(blocked.status,403,slug+' must not borrow permissions from another role');
      assert.equal(blocked.body.items,undefined);
    }
    const chosen=await call({active_role:{account,role:account+'/viewer'}});
    assert.equal(chosen.status,200);
    assert.equal(chosen.body.items.length,15);
    const accountView=await call({scope:account});
    assert.equal(accountView.status,200);
    assert.equal(accountView.body.items.length,15);
    assert.equal(catalogRequests.length,0,'group detail must not fetch full catalog');
    await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-group-members-search.png'),animations:'disabled'});
    console.log('Group members: browser 15+10, whole-group server search, individual GetUser Deny does not filter ListUsers, ListWorkspace denied but exact reads allowed, selected role missing ListUsers or GetGroup denied, wrong scope denied, no catalog request');
  }finally{
    await browser.close();
  }
})().catch(e=>{console.error(e);process.exitCode=1;});
