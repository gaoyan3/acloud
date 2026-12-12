// Real local console: mutate a child resource without switching the header context.
const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const root=process.env.ACLOUD_SCOPE_UI,password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
const account='a/default',project=account+'/scope-audit',role=account+'/account-admin';
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage({viewport:{width:1440,height:960}});
    page.setDefaultTimeout(15000);
    const post=(path,data)=>page.request.post(root+'/api'+path,{data,headers:{Origin:root}});
    assert.equal((await post('/login',{username:'admin',password})).status(),200);
    let rev=(await (await page.request.get(root+'/api/session')).json()).revision;
    for(const code of ['scope-audit','scope-peer']){
      const add=await post('/scoped/changes',{expected_revision:rev,change:{kind:'project',account,code,name:code}});
      assert.equal(add.status(),201,await add.text());rev=(await add.json()).revision;
    }
    const go=(tab,p='')=>page.goto(root+'/iam/'+tab+'?'+new URLSearchParams({account:'default',project:p,role}));
    function context(project=''){
      const q=new URL(page.url()).searchParams;
      assert.deepEqual(['account','project','role'].map(k=>q.get(k)),['default',project,role],page.url());
    }
    async function save(form,kind){
      const pending=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
      await form.getByRole('button',{name:'保存',exact:true}).click();
      const r=await pending;
      assert.equal(r.status(),201,await r.text());
      const change=r.request().postDataJSON().change;
      assert.equal(change.kind,kind);
      const saved=await r.json();rev=saved.revision;
      await page.waitForURL(u=>!u.pathname.endsWith('/actions')&&!u.pathname.endsWith('/edit'));
      return [change,saved.id];
    }
    let groupId;
    for(const [kind,tab,label] of [['group','groups','用户组'],['policy','policies','策略']]){
      await go(tab);
      await page.getByTestId('open-'+kind).click();
      const form=page.getByTestId('form-'+kind);
      await form.getByTestId('owner-scope').click();
      await page.getByRole('option',{name:'项目级 · default / scope-audit',exact:true}).click();
      if(kind==='group')await form.getByLabel('英文组名').fill('scope-review-group');
      await form.getByLabel(kind==='group'?'显示名称':'名称',{exact:true}).fill('归属回归'+label);
      const [change,id]=await save(form,kind);
      assert.equal(change.scope,project);
      if(kind==='group')groupId=id;
      context();
      await page.getByRole('row').filter({hasText:'归属回归'+label}).waitFor();
    }
    await go('groups');
    await page.getByRole('button',{name:'更多操作 归属回归用户组',exact:true}).click();
    await page.getByText('编辑用户组',{exact:true}).click();
    context();
    const form=page.getByTestId('form-group-profile');
    await form.getByLabel('显示名称',{exact:true}).fill('已更名用户组');
    const [change]=await save(form,'edit_group');assert.equal(change.group,groupId);
    context();
    await page.getByRole('button',{name:'更多操作 已更名用户组',exact:true}).click();
    await page.getByText('管理角色',{exact:true}).click();
    const groupDetail=page.getByTestId('iam-operation');
    await groupDetail.getByRole('heading',{name:'用户组详情',exact:true}).waitFor();
    await groupDetail.getByRole('tab',{name:'角色',selected:true}).waitFor();
    await groupDetail.getByRole('button',{name:'添加权限',exact:true}).waitFor();
    context();
    const canonical=new URL(page.url());
    assert.equal(canonical.searchParams.get('action'),'members');
    assert.equal(canonical.searchParams.get('detail_tab'),'roles');
    assert.equal(canonical.searchParams.get('resource_view'),project);
    const old=new URL(canonical);
    old.searchParams.set('action','manage_roles');
    old.searchParams.delete('detail_tab');
    await page.goto(old.href);
    await page.waitForURL(u=>u.pathname===canonical.pathname&&u.searchParams.size===canonical.searchParams.size
      &&[...canonical.searchParams].every(([key,value])=>u.searchParams.get(key)===value));
    await groupDetail.getByRole('tab',{name:'角色',selected:true}).waitFor();
    await groupDetail.getByRole('link',{name:'返回用户组列表',exact:true}).click();
    context();
    await go('grants','scope-audit');
    await page.getByTestId('open-grant').click();
    await page.getByLabel('授权主体类型',{exact:true}).click();
    await page.getByRole('option',{name:'用户组',exact:true}).click();
    await page.getByTestId('grant-target-group').click();
    await page.getByRole('option',{name:'已更名用户组',exact:true}).click();
    await page.getByTestId('grant-target-role').click();
    await page.getByRole('option',{name:'项目只读',exact:true}).click();
    const [grant]=await save(page.locator('main form').last(),'grant_targets');
    assert.deepEqual(grant.target,{kind:'projects',ids:[project]});
    assert.equal(grant.subject,groupId);
    context('scope-audit');
    const revoke=await post('/scoped/changes',{expected_revision:rev,change:{
      kind:'revoke',subject_kind:'group',subject:groupId,role:grant.role,scope:project
    }});
    assert.equal(revoke.status(),201,await revoke.text());
    await go('groups');
    await page.getByRole('button',{name:'删除用户组 已更名用户组',exact:true}).click();
    const removed=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
    await page.getByRole('dialog').getByRole('button',{name:/删除/}).click();
    assert.equal((await removed).status(),201);
    context();
    await go('projects','scope-peer');
    const edit=page.getByRole('button',{name:'编辑 scope-audit',exact:true});
    await edit.click();
    context('scope-peer');
    assert.equal(new URL(page.url()).searchParams.get('edit_target'),project);
    await page.reload();
    const pf=page.locator('form.iam-project-editor');
    await pf.locator('[name=name]').fill('已更名项目');
    const [projectChange]=await save(pf,'edit_workspace');
    assert.equal(projectChange.id,project);context('scope-peer');
    await page.getByRole('row').filter({hasText:'已更名项目'}).waitFor();
    // A forged cross-account edit target does not select another account or show a form.
    const invalid=new URL('/iam/projects/edit',root);
    invalid.search=new URLSearchParams({account:'default',project:'scope-peer',role,edit_target:'a/not-this-account/project'});
    await page.goto(invalid.href);
    await page.getByText('请选择当前账号下的项目。',{exact:true}).waitFor();
    assert.equal(await pf.count(),0);context('scope-peer');
    console.log('IAM project filter preserved: create group/policy, edit and delete group, group role management, save a project grant, and edit a different project across reload. Foreign target rejected.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
