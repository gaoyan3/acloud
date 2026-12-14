// A disposable MySQL/Policy fixture exercises the grant picker with real writes.
const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const path=require('node:path');
const home=process.env.ACLOUD_IAM_TEST;
const account='a/option-pages', p1=account+'/p01', p18=account+'/p18';
const active_role=null;
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage({viewport:{width:1420,height:900}});
    await page.goto(home);
    await page.getByTestId('login-username').fill('gaoyan');
    await page.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    await page.getByTestId('login-submit').click();
    await page.getByTestId('home-iam').waitFor();
    const request=(url,body)=>page.evaluate(async({url,body})=>{
      const res=await fetch('/api'+url,body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
      return {status:res.status,data:await res.json()};
    },{url,body});
    let revision=(await request('/session')).data.revision;
    async function write(change){
      const res=await request('/scoped/changes',{expected_revision:revision,change});
      assert.equal(res.status,201,JSON.stringify({change,res}));
      revision=res.data.revision;
      return res.data.id;
    }
    await write({kind:'account',code:'option-pages',owner_user:'gaoyan',name:'选项账号'});
    const roles=[],groups=[];
    for(let i=1;i<=19;i++){
      const id=String(i).padStart(2,'0');
      await write({kind:'project',account,code:'p'+id,name:'项目 '+id});
      roles.push(await write({kind:'role',scope:account,name:'角色 '+id,reusable:true,policies:[]}));
      groups.push(await write({kind:'group',scope:account,code:'g'+id,name:'组 '+id}));
    }
    const only=await write({kind:'role',scope:p1,name:'单项目专用角色',policies:[]});
    const systemOnly=await write({kind:'role',scope:'system',name:'系统专用角色',reusable:false,policies:[]});
    const scopedGroup=await write({kind:'group',scope:p1,code:'only',name:'单项目专用组'});
    const target={kind:'projects',ids:[p1,p18]}, params={account,target,active_role,limit:15,for_group:true};
    const opts='/scoped/grant-options-page';
    const first=await request(opts,{...params,kind:'role'});
    assert.equal(first.status,200);assert.equal(first.data.items.length,15);
    assert.ok(first.data.next_cursor);
    const next=await request(opts,{...params,kind:'role',cursor:first.data.next_cursor});
    const reversed={kind:'projects',ids:[p18,p1]};
    assert.deepEqual(await request(opts,{...params,target:reversed,kind:'role',cursor:first.data.next_cursor}),next);
    const changed={kind:'projects',ids:[p1,account+'/p17']};
    assert.equal((await request(opts,{...params,target:changed,kind:'role',cursor:first.data.next_cursor})).status,400);
    const ids=new Set([...first.data.items,...next.data.items].map(e=>e.id));
    assert(roles.every(id=>ids.has(id)));assert(!ids.has(only));
    assert(!ids.has(systemOnly),'a non-reusable system role must not appear in project options');
    assert.equal((await request(opts,{...params,kind:'group',cursor:first.data.next_cursor})).status,400);
    const secondGroup=await request(opts,{...params,kind:'group',query:'单项目专用组'});
    assert.deepEqual(secondGroup.data.items,[]);assert(scopedGroup);
    const selectedRole=await request(opts,{...params,kind:'role',query:'角色 19'});
    assert.deepEqual(selectedRole.data.items.map(i=>i.id),[roles[18]]);

    const legacy=[];
    page.on('request',r=>{if(/\/api\/scoped\/(grant-options$|catalog\/)/.test(r.url()))legacy.push(r.url());});
    await page.goto(home+'/iam/grants?'+new URLSearchParams({scope:account}));
    await page.getByTestId('open-grant').click();
    const form=page.getByTestId('form-grant');
    await form.getByTestId('grant-target-mode').click();
    await page.getByRole('option',{name:'指定项目',exact:true}).click();
    async function choose(test,term,name){
      const select=form.getByTestId(test);
      await select.click();
      await select.locator('input').fill(term);
      await page.getByRole('option',{name,exact:true}).click();
      await page.keyboard.press('Escape');
    }
    await choose('grant-target-projects','项目 18','项目 18 · p18');
    await choose('grant-target-projects','项目 01','项目 01 · p01');
    await form.getByTestId('grant-target-projects').getByText('项目 18 · p18',{exact:true}).waitFor();
    await form.getByLabel('授权主体类型',{exact:true}).click();
    await page.getByRole('option',{name:'用户组',exact:true}).click();
    await choose('grant-target-group','组 19','组 19');
    await form.getByTestId('grant-target-role').click();
    const nextButton=page.getByRole('button',{name:'角色下一页',exact:true});
    await nextButton.click();
    await page.getByRole('navigation',{name:'角色选项分页',exact:true}).getByText('第 2 页').waitFor();
    await form.getByTestId('grant-target-role').locator('input').fill('角色 19');
    await page.getByRole('option',{name:'角色 19',exact:true}).click();
    await page.keyboard.press('Escape');
    assert.deepEqual(legacy,[]);
    await write({kind:'role',scope:account,name:'另一个更新',policies:[]});
    const waitSave=()=>page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
    let pending=waitSave();
    await form.getByRole('button',{name:'保存',exact:true}).click();
    assert.equal((await pending).status(),409);
    await form.getByText('授权关系或可选范围已变化，请重新确认后保存。').waitFor();
    await choose('grant-target-group','组 19','组 19');
    await choose('grant-target-role','角色 19','角色 19');
    pending=waitSave();
    await form.getByRole('button',{name:'保存',exact:true}).click();
    const saved=await pending;
    assert.equal(saved.status(),201,await saved.text());
    const payload=saved.request().postDataJSON();
    assert.deepEqual(payload.change.target.ids,[p1,p18]);
    assert.equal(payload.change.subject,groups[18]);
    assert.equal(payload.change.role,roles[18]);
    await form.waitFor({state:'hidden'});
    const assignments=await request('/scoped/grants-page',{scope:account,all_projects:true,limit:15,query:'角色 19'});
    assert.deepEqual(assignments.data.items.map(r=>r.scope).sort(),[p1,p18]);
    if(process.env.ACLOUD_CONSOLE_OUT)await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'ACloud-分页授权选项.png'),animations:'disabled'});
    // Both scopes allow listing. A single object Deny must omit just that
    // option, even for an administrator who otherwise has wildcard Allow.
    revision=(await request('/session')).data.revision;
    const projectPage=await request('/scoped/projects-page',{account,query:'p18',limit:15});
    const workspace=projectPage.data.items.find(row=>row.id===p18);
    const roleDetail=await request('/scoped/catalog-item',{workspace:{scope:account},kind:'role',id:roles[18]});
    assert.equal(roleDetail.status,200);
    assert.equal(roleDetail.data.item.id,roles[18]);
    const roleArn=roleDetail.data.item.arn;
    const groupPage=await request('/scoped/groups-page',{scope:account,query:'组 19',limit:15});
    assert.equal(groupPage.status,200);
    assert.deepEqual(groupPage.data.items.map(row=>row.id),[groups[18]]);
    const groupArn=groupPage.data.items[0].arn;
    const denyInB=(Action,Resource)=>({Effect:'Deny',Action,Resource,
      Condition:{StringEquals:{'acloud:workspaceproject':workspace.public_id}}});
    async function denySubject(name,statements){
      const policy=await write({kind:'policy',scope:account,name,
        document_json:JSON.stringify({Version:'2012-10-17',Statement:statements})});
      const role=await write({kind:'role',scope:account,name,policies:[policy]});
      await write({kind:'grant',scope:account,subject_kind:'user',subject:'gaoyan',role});
    }
    await denySubject('选项逐项拒绝回归',[denyInB('iam:GetRole',roleArn),denyInB('iam:GetGroup',groupArn)]);
    for (const [kind,query,id] of [['role','角色 19',roles[18]],['group','组 19',groups[18]]]){
      const single=await request(opts,{...params,kind,query,target:{kind:'projects',ids:[p1]}});
      assert.equal(single.status,200);
      assert.deepEqual(single.data.items.map(item=>item.id),[id]);
      const pair=await request(opts,{...params,kind,query});
      assert.equal(pair.status,200);
      assert.deepEqual(pair.data.items.map(item=>item.id),[id]);
    }
    const legacyRoute='/scoped/grant-options';
    const aggregate=await request(legacyRoute,{account,target});
    assert.equal(aggregate.status,404);
    const selectedPolicy=await write({kind:'policy',scope:account,name:'单项目选择角色策略',reusable:true,
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Allow',Action:['iam:ListGrantOptions','iam:GetRole','iam:GrantRole'],Resource:'*'},
      ]})});
    const selected=await write({kind:'role',scope:account,name:'单项目选择角色',reusable:true,policies:[selectedPolicy]});
    await write({kind:'grant',scope:p1,subject_kind:'user',subject:'gaoyan',role:selected});
    const narrowed={...params,kind:'role',query:'角色 18',active_role:{account,role:selected}};
    const narrowedA=await request(opts,{...narrowed,target:{kind:'projects',ids:[p1]}});
    assert.equal(narrowedA.status,200);
    assert.deepEqual(narrowedA.data.items.map(item=>item.id),[roles[17]]);
    assert.equal((await request(opts,narrowed)).status,403);
    await denySubject('选项范围拒绝回归',[denyInB('iam:ListGrantOptions','*')]);
    for (const kind of ['role','group']){
      assert.equal((await request(opts,{...params,kind})).status,403);
      assert.equal((await request(opts,{...params,kind,target:reversed})).status,403);
      assert.equal((await request(opts,{...params,kind,target:{kind:'projects',ids:[p1]}})).status,200);
    }
    console.log('Grant picker scope guard: cursor stable under target reordering, individual GetRole/GetGroup Deny leaves the candidate rows unchanged, collection Deny rejects the whole selection.');
    console.log('Grant picker: 19 projects/groups/roles, retain selected project across server searches, role continuation, exact target intersection, stale 409 then 201 with two grants, no aggregate request.');
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exit(1);});
