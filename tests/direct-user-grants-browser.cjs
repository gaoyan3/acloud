const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const root=new URL(process.env.ACLOUD_IAM_TEST);
const app=new URL(root);
app.hostname='iam.acloud.example.test';
const account='a/direct-grants',scope=account+'/default';
const publicRoute='/api/scoped/grants-page',options='/api/scoped/grant-options-page';
const subject='direct-subject',second='direct-other';
const role=i=>scope+'/r-'+String(i).padStart(4,'0');
const label=i=>'项目候选角色 '+String(i).padStart(4,'0');
const pageQuery={scope,user:subject,limit:15};
const optionQuery={account,user:subject,target:{kind:'projects',ids:[scope]},kind:'role',limit:15};
const url=()=>app.origin+'/users?'+new URLSearchParams({scope});
async function call(page,path,body,status=200){
  const r=await page.evaluate(async({path,body})=>{
    const t=performance.now();
    const r=await fetch(path,body===undefined?{}:{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
    const raw=await r.text();
    return {status:r.status,value:JSON.parse(raw),bytes:new TextEncoder().encode(raw).length,ms:performance.now()-t};
  },{path,body});
  assert.equal(r.status,status,JSON.stringify(r.value).slice(0,1000));return r;
}
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+root.port,bypass:'localhost,127.0.0.1'}});
  try{
    async function login(user){
      const page=await browser.newPage();
      await page.goto(root.href);
      await page.getByTestId('login-username').fill(user);
      await page.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
      await page.goto(url());
      return page;
    }
    const admin=await login('gaoyan');
    const actual=await call(admin,publicRoute,pageQuery);
    assert.equal(actual.value.items.length,15);
    assert.ok(actual.value.items.every(x=>x.kind==='user'&&x.subject===subject&&x.scope===scope));
    const p2=(await call(admin,publicRoute,{...pageQuery,cursor:actual.value.next_cursor})).value;
    const p3=(await call(admin,publicRoute,{...pageQuery,cursor:p2.next_cursor})).value;
    assert.equal(p3.next_cursor,null);
    assert.deepEqual([...actual.value.items,...p2.items,...p3.items].map(x=>x.role),Array.from({length:34},(_,i)=>role(i)));
    const searched=(await call(admin,publicRoute,{...pageQuery,query:'0033'})).value;
    assert.deepEqual(searched.items.map(x=>x.role),[role(33)]);
    await call(admin,publicRoute,{...pageQuery,user:second,cursor:actual.value.next_cursor},400);
    const across=(await call(admin,publicRoute,{...pageQuery,scope:account,all_projects:true})).value;
    assert.equal(across.items[0].role,account+'/shared-reader');
    assert.ok(across.items.slice(1).every(r=>r.scope===scope&&r.scope_kind==='project'));
    assert.ok(across.next_cursor);
    assert.deepEqual((await call(admin,publicRoute,{scope:account,user:subject,limit:15})).value.items.map(x=>x.role),[account+'/shared-reader']);
    assert.equal((await call(admin,publicRoute,{...pageQuery,scope:account+'/other'})).value.items.length,0);
    const menu=(await call(admin,options,optionQuery)).value;
    assert.equal(menu.items.length,15);
    assert.ok(menu.next_cursor);
    assert.deepEqual((await call(admin,options,{...optionQuery,query:'0033'})).value.items,[]);
    assert.deepEqual((await call(admin,options,{...optionQuery,query:'0999'})).value.items.map(x=>x.id),[role(999)]);
    await call(admin,options,{...optionQuery,user:second,cursor:menu.next_cursor},400);
    const measures=[];
    for(let i=0;i<5;i++){
      const before=await call(admin,'/api/scoped/catalog/'+scope+'?memberships=omit');
      const list=await call(admin,publicRoute,pageQuery);
      const choices=await call(admin,options,optionQuery);
      assert.equal(before.value.roles.filter(x=>x.id.startsWith(scope+'/r-')).length,1000);
      measures.push({legacy:{ms:before.ms,bytes:before.bytes},bindings:{ms:list.ms,bytes:list.bytes},choices:{ms:choices.ms,bytes:choices.bytes}});
    }
    console.log('DIRECT_GRANTS_SCALE '+JSON.stringify(measures));
    const userPage=await login(subject);
    const verdict=async ()=>(await call(userPage,'/api/scoped/check',{
      action:'docs:Get',resources:['arn:jaco:docs:::bucket/direct-grants-fixture/report']
    })).value.checks[0].decision;
    assert.equal(await verdict(),'implicit_deny');
    let full=0;
    admin.on('request',r=>{if(new URL(r.url()).pathname.startsWith('/api/scoped/catalog/'))full++;});
    await admin.getByRole('button',{name:'管理角色 '+subject,exact:true}).click();
    await admin.waitForURL(u=>u.pathname==='/users/actions'&&u.searchParams.get('action')==='manage_roles'&&u.searchParams.get('id')===subject);
    await admin.getByRole('heading',{name:'管理角色',exact:true}).waitFor();
    assert.equal(await admin.getByRole('region',{name:'工作区用户列表',exact:true}).count(),0);
    const permalink=admin.url();
    await admin.reload();
    const panel=admin.getByTestId('manage-relation-user');
    await panel.getByText('第 1 页 · 本页 15 条').waitFor();
    await panel.getByRole('button',{name:'下一页',exact:true}).click();
    await panel.getByText(label(15),{exact:true}).waitFor();
    const dialog=admin.getByRole('dialog',{name:'授予角色',exact:true});
    const open=panel.getByRole('button',{name:'授予角色',exact:true});
    assert.equal(await admin.getByTestId('grant-subject-role').count(),0);
    await open.click();
    await dialog.getByRole('button',{name:'取消',exact:true}).click();
    await dialog.waitFor({state:'hidden'});
    assert.equal(await admin.getByTestId('grant-subject-role').count(),0);
    await open.click();
    const picker=dialog.getByTestId('grant-subject-role');
    async function choose(){
      await picker.click();
      await picker.locator('input').fill('0999');
      await admin.getByRole('option',{name:label(999),exact:true}).click();
    }
    await choose();
    const now=(await call(admin,publicRoute,pageQuery)).value.revision;
    await call(admin,'/api/scoped/changes',{expected_revision:now,change:{kind:'role',scope,name:'并发新增角色',policies:[]}},201);
    await dialog.getByRole('button',{name:'确认授权',exact:true}).click();
    await dialog.getByText('数据已更新，请重新选择要授予的角色。',{exact:true}).waitFor();
    assert.deepEqual((await call(admin,publicRoute,{...pageQuery,query:'0999'})).value.items,[]);
    await choose();
    await dialog.getByRole('button',{name:'确认授权',exact:true}).click();
    await dialog.waitFor({state:'hidden'});
    const query=panel.getByRole('textbox',{name:'搜索授权绑定'});
    await query.fill('0999');
    await panel.getByRole('button',{name:'搜索',exact:true}).click();
    await panel.getByText(label(999),{exact:true}).waitFor();
    assert.equal(await verdict(),'allow');
    await panel.getByRole('button',{name:'撤销角色 '+label(999),exact:true}).click();
    await admin.getByRole('button',{name:'确定',exact:true}).click();
    await panel.getByText('第 1 页 · 本页 0 条').waitFor();
    assert.equal(await verdict(),'implicit_deny');
    if(process.env.ACLOUD_CONSOLE_OUT){
      await query.fill('');
      await panel.getByRole('button',{name:'搜索',exact:true}).click();
      await panel.getByText(label(0),{exact:true}).waitFor();
      await admin.screenshot({path:require('node:path').join(process.env.ACLOUD_CONSOLE_OUT,'用户管理角色-独立页.png'),animations:'disabled'});
    }
    await admin.getByRole('link',{name:/返回用户列表/}).click();
    await admin.waitForURL(u=>u.pathname==='/users'&&u.searchParams.get('project')==='default');
    assert.equal(await panel.count(),0);
    assert.equal(full,0);
    assert.deepEqual((await call(admin,publicRoute,{scope:account,user:subject,limit:15})).value.items.map(x=>x.role),[account+'/shared-reader']);
    const observer=await login('direct-observer');
    const visible=(await call(observer,publicRoute,{...pageQuery,query:'0001'})).value;
    assert.deepEqual(visible.items,[]);
    const menuDenied=(await call(observer,options,{...optionQuery,query:'0998'})).value;
    assert.deepEqual(menuDenied.items,[]);
    const readable=(await call(observer,options,{...optionQuery,query:'0997'})).value;
    assert.deepEqual(readable.items.map(x=>x.id),[role(997)]);
    await call(observer,'/api/scoped/changes',{expected_revision:readable.revision,
      change:{kind:'grant',scope,subject_kind:'user',subject,role:role(997)}},403);
    assert.deepEqual((await call(admin,publicRoute,{...pageQuery,query:'0997'})).value.items,[]);

    await call(observer,publicRoute,{...pageQuery,active_role:{account,role:scope+'/observer'}},403);
    const foreign=await login('direct-foreign');
    await call(foreign,publicRoute,pageQuery,403);
    await call(foreign,options,optionQuery,403);
    await foreign.goto(permalink);
    await foreign.getByText('当前工作区或角色不可用，请选择有权访问的范围。',{exact:true}).waitFor();
    assert.equal(await foreign.getByTestId('manage-relation-user').count(),0);
    console.log('Exact user cursor, 1,000 roles/edges, grant and revoke UI, stale reload, inherited binding unchanged, selected role and explicit-deny guards, unrelated account denial, zero aggregate catalogue requests.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
