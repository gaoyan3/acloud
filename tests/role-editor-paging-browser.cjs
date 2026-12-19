// Exercise paged creation and explicit attachment deltas with actual IAM Policy.
const assert=require('node:assert/strict');
const path=require('node:path');
const {randomBytes}=require('node:crypto');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE);
const {accountPerson}=require('./account-person-fixture.cjs');
const origin=process.env.ACLOUD_IAM_TEST, scope='a/editor-pages', workspace={scope,all_projects:true};
const doc=JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'docs:Get',Resource:'*'}]});
const password=randomBytes(24).toString('base64url');
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    async function login(user,pw){
      const page=await browser.newPage({viewport:{width:1380,height:900}});
      await page.goto(origin);
      await page.getByTestId('login-username').fill(user);
      await page.getByLabel('密码',{exact:true}).fill(pw);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
      return page;
    }
    const api=(page,route,body)=>page.evaluate(async({route,body})=>{
      const res=await fetch('/api'+route,body===undefined?undefined:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
      return {status:res.status,data:await res.json()};
    },{route,body});
    const admin=await login('gaoyan',process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    let revision=(await api(admin,'/session')).data.revision;
    const write=async change=>{
      const request={expected_revision:revision,change};
      const r=await (change.kind==='user'?accountPerson(admin,request):api(admin,'/scoped/changes',request));
      const data=r.data??r.body;assert.equal(r.status,201,JSON.stringify(data));revision=data.revision;return data.id;
    };
    await write({kind:'account',code:'editor-pages',owner_user:'gaoyan',name:'角色编辑账号'});
    const visible=[];
    for(let i=1;i<=19;i++)visible.push(await write({kind:'policy',scope,name:'已关联规则 '+String(i).padStart(2,'0'),document_json:doc}));
    const hidden=await write({kind:'policy',scope,name:'隐藏规则',document_json:doc});
    const candidate=await write({kind:'policy',scope,name:'待关联策略',document_json:doc});
    const role=await write({kind:'role',scope,name:'多策略编辑测试角色',policies:[...visible,hidden]});
    const hiddenArn=(await api(admin,'/scoped/catalog-item',{workspace,kind:'policy',id:hidden})).data.item.arn;
    const permissions=await write({kind:'policy',scope,name:'允许管理角色但是隐藏单项策略',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[
        {Effect:'Allow',Action:['iam:CreateRole','iam:GetAccount','iam:GetRole','iam:GetPolicy','iam:ListRoles','iam:ListPolicies','iam:AttachRolePolicy','iam:AttachPolicy','iam:DetachPolicy'],Resource:'*'},
        {Effect:'Deny',Action:'iam:GetPolicy',Resource:hiddenArn}
      ]
    })});
    const delegated=await write({kind:'role',scope,name:'策略维护账户',policies:[permissions]});
    const readPolicy=await write({kind:'policy',scope,name:'只能查看角色和策略',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Allow',Action:['iam:GetRole','iam:GetPolicy'],Resource:'*'}]
    })});
    const readRole=await write({kind:'role',scope,name:'只读切换角色',policies:[readPolicy]});
    await write({kind:'user',username:'role-editor-reader',password});
    await write({kind:'grant',scope:'system',subject_kind:'user',subject:'role-editor-reader',role:'system/personal-self-service'});
    await write({kind:'add_member',scope,username:'role-editor-reader'});
    await write({kind:'grant',scope,subject_kind:'user',subject:'role-editor-reader',role:delegated});
    await write({kind:'grant',scope,subject_kind:'user',subject:'role-editor-reader',role:readRole});
    const actor=await login('role-editor-reader',password);
    const legacy=[];actor.on('request',r=>{if(r.url().includes('/api/scoped/catalog/'))legacy.push(r.url());});
    await actor.goto(origin+'/iam/roles?'+new URLSearchParams({scope}));
    const blindBody={expected_revision:revision,change:{kind:'role_policy_delta',role,attach:[],detach:[hidden]}};
    for(const route of ['/scoped/role-policy-preview','/scoped/changes']){
      const blind=await api(actor,route,blindBody);
      assert.equal(blind.status,403,JSON.stringify(blind.data));
      assert.ok(!JSON.stringify(blind.data).includes(hidden));
    }
    const invalid=await api(actor,'/scoped/role-policy-preview',{expected_revision:revision,change:{
      kind:'role_policies',role,policies:[]}});
    assert.equal(invalid.status,400);
    const already=await api(actor,'/scoped/role-policy-preview',{expected_revision:revision,change:{
      kind:'role_policy_delta',role,attach:[visible[0]],detach:[]}});
    assert.equal(already.status,409);
    const selectedBody={expected_revision:revision,change:{kind:'role_policy_delta',role,attach:[candidate],detach:[]}};
    const selected=role=>api(actor,'/scoped/role-policy-preview',{...selectedBody,active_role:{account:scope,role}});
    const accepted=await selected(delegated);
    assert.equal(accepted.status,200,JSON.stringify(accepted.data));
    assert.equal(accepted.data.attach[0].id,candidate);
    const narrowed=await selected(readRole);
    assert.equal(narrowed.status,403,JSON.stringify(narrowed.data));
    assert.equal((await api(admin,'/session')).data.revision,revision);

    await actor.getByRole('button',{name:'管理策略 多策略编辑测试角色',exact:true}).click();
    const editor=actor.getByTestId('manage-relation-role');
    const pager=editor.getByRole('navigation',{name:'已关联策略分页'});
    await pager.getByText('第 1 页 · 本页 20 条',{exact:true}).waitFor();
    await pager.getByText('30 条 / 页',{exact:true}).click();
    await actor.getByRole('option',{name:'15 条 / 页',exact:true}).click();
    await pager.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();
    await pager.getByRole('button',{name:'下一页',exact:true}).click();
    await pager.getByText('第 2 页 · 本页 5 条',{exact:true}).waitFor();
    // ListPolicies admits the linked collection; GetPolicy is independent.
    assert.equal((await api(actor,'/scoped/catalog-item',{workspace,kind:'policy',id:hidden})).status,403);
    const remove=editor.getByRole('button',{name:/^解除关联 已关联规则 /}).first();
    const removeName=(await remove.getAttribute('aria-label')).slice('解除关联 '.length);
    const waitChange=()=>actor.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
    const mutationRequests=[];
    actor.on('request',r=>{if(new URL(r.url()).pathname==='/api/scoped/changes')mutationRequests.push(r);});
    const waitPreview=()=>actor.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/role-policy-preview');
    const confirm=actor.getByRole('dialog',{name:'确认策略关联变更'});
    const detachBox=actor.getByRole('dialog',{name:'解除策略关联'});
    let detachPreviews=0;
    const countPreview=r=>{if(new URL(r.url()).pathname==='/api/scoped/role-policy-preview')detachPreviews++;};
    actor.on('request',countPreview);
    await remove.click();
    await detachBox.getByRole('list',{name:'将解除关联'}).getByText(removeName,{exact:true}).waitFor();
    await detachBox.getByRole('button',{name:'取消',exact:true}).click();
    await detachBox.waitFor({state:'hidden'});
    assert.equal(mutationRequests.length,0);
    assert.equal(detachPreviews,0);
    assert.equal((await api(admin,'/session')).data.revision,revision);

    await remove.click();
    await detachBox.waitFor();
    const reviewedRevision=revision;
    await write({kind:'policy',scope,name:'确认期间新增的独立策略',document_json:doc});
    let request=waitChange();
    await detachBox.getByRole('button',{name:'确认解除关联',exact:true}).click();
    let reply=await request;assert.equal(reply.status(),409,await reply.text());
    assert.equal(reply.request().postDataJSON().expected_revision,reviewedRevision);
    await detachBox.getByText('策略关联或权限版本已更新，请关闭后重新确认。',{exact:true}).waitFor();
    await detachBox.getByRole('button',{name:'关闭并核对关联',exact:true}).click();
    await editor.getByText('策略关联或权限版本已更新，请重新确认。',{exact:true}).waitFor();
    await pager.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();
    await pager.getByRole('button',{name:'下一页',exact:true}).click();
    await pager.getByText('第 2 页 · 本页 5 条',{exact:true}).waitFor();

    await editor.getByRole('button',{name:'解除关联 '+removeName,exact:true}).click();
    await detachBox.waitFor();
    request=waitChange();
    await detachBox.getByRole('button',{name:'确认解除关联',exact:true}).click();
    reply=await request;assert.equal(reply.status(),201,await reply.text());
    assert.equal(detachPreviews,0);
    assert.equal(mutationRequests.length,2,'one stale attempt and one confirmed write');
    actor.off('request',countPreview);
    console.log('Standalone role editor: zero detach preview requests; stale submit must reread; confirmed submit writes once.');
    const removed=reply.request().postDataJSON().change.detach[0];
    assert.ok(visible.includes(removed)&&removed!==hidden);
    revision=(await reply.json()).revision;
    await editor.getByText(removeName,{exact:true}).waitFor({state:'hidden'});
    async function choose(test,term){
      const picker=actor.getByTestId(test);
      await picker.click();await picker.locator('input').fill(term);
      await actor.getByRole('option',{name:new RegExp('^'+term+' · ')}).click();
      await actor.keyboard.press('Escape');
    }
    assert.equal(await editor.getByTestId('edit-role-policies').count(),0,'picker is not an inline form');
    const add=editor.getByRole('button',{name:'关联策略',exact:true});
    const search=editor.getByRole('textbox',{name:'搜索已关联策略'});
    const [left,right]=await Promise.all([search.boundingBox(),add.boundingBox()]);
    assert.ok(right.x>left.x+left.width&&Math.abs(right.y-left.y)<8,'search and action share one desktop toolbar');
    if(process.env.ACLOUD_CONSOLE_OUT)await actor.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'ACloud-关联策略列表.png'),animations:'disabled'});
    await add.click();
    const chooser=actor.getByRole('dialog',{name:'关联策略',exact:true});
    await chooser.waitFor();
    assert.equal(await chooser.getByRole('button',{name:'预览关联',exact:true}).isDisabled(),true);
    await actor.keyboard.press('Escape');
    await chooser.waitFor({state:'hidden'});
    await add.click();
    await choose('edit-role-policies','待关联策略');
    if(process.env.ACLOUD_CONSOLE_OUT)await actor.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'ACloud-选择关联策略.png'),animations:'disabled'});
    const received=waitPreview();
    await chooser.getByRole('button',{name:'预览关联',exact:true}).click();
    const attachReply=await received;
    assert.equal(attachReply.status(),200,await attachReply.text());
    assert.equal((await attachReply.json()).attach[0].id,candidate);
    await confirm.getByText('新增关联',{exact:true}).waitFor();
    assert.equal(await actor.locator('.arco-modal-wrapper').filter({has:confirm}).evaluate(el=>getComputedStyle(el).position),'fixed');
    if(process.env.ACLOUD_CONSOLE_OUT)await actor.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'ACloud-角色策略预检.png'),animations:'disabled'});
    request=waitChange();
    await confirm.getByRole('button',{name:'确认变更',exact:true}).click();
    reply=await request;assert.equal(reply.status(),201,await reply.text());
    assert.deepEqual(reply.request().postDataJSON().change,{kind:'role_policy_delta',role,attach:[candidate],detach:[]});
    revision=(await reply.json()).revision;
    await actor.getByRole('link',{name:'返回角色列表',exact:true}).click();
    await actor.getByTestId('open-role').click();
    const create=actor.getByTestId('form-role');
    await create.locator('input[name=name]').fill('分页选项创建角色');
    await choose('field-select-policies','已关联规则 19');
    request=waitChange();
    await create.getByRole('button',{name:'保存',exact:true}).click();
    reply=await request;assert.equal(reply.status(),201,await reply.text());
    assert.deepEqual(reply.request().postDataJSON().change.policies,[visible[18]]);
    const created=(await reply.json()).id;
    const linked=async role=>(await api(admin,'/scoped/catalog-page',{workspace,kind:'policy',linked_role:role,limit:100})).data.items.map(p=>p.id);
    const ids=await linked(role);
    assert.ok(ids.includes(hidden)&&ids.includes(candidate)&&!ids.includes(removed));
    assert.deepEqual((await linked(created)),[visible[18]]);
    const stale=await api(actor,'/scoped/changes',{expected_revision:revision,change:{
      kind:'role_policy_delta',role,attach:[],detach:[candidate]}});
    assert.equal(stale.status,409);
    revision=(await api(admin,'/session')).data.revision;
    const quickRole=await write({kind:'role',scope,name:'快捷授权角色',policies:[visible[0]]});
    const quickCandidate=await write({kind:'policy',scope,name:'快捷授权可选策略',document_json:doc});
    const group=await write({kind:'group',scope,code:'role-action-group',name:'绑定测试组'});
    await write({kind:'grant',scope,subject_kind:'group',subject:group,role:quickRole});
    await write({kind:'grant',scope,subject_kind:'user',subject:'role-editor-reader',role:quickRole});
    const mutation=(page,change,rev=revision)=>api(page,'/scoped/changes',{expected_revision:rev,change});
    const deniedDelete=await mutation(actor,{kind:'delete_role',role:quickRole});
    assert.equal(deniedDelete.status,403,JSON.stringify(deniedDelete.data));
    await admin.goto(origin+'/iam/roles?'+new URLSearchParams({scope}));
    await admin.getByRole('button',{name:'新增授权 快捷授权角色',exact:true}).click();
    const quick=admin.getByRole('dialog',{name:'新增授权',exact:true});
    const choice=quick.getByTestId('quick-role-policies');
    await choice.click();
    const excluded=await api(admin,'/scoped/catalog-page',{workspace:{scope},kind:'policy',limit:15,
      assignable:true,exclude_linked_role:quickRole,search:'已关联规则 01'});
    assert.equal(excluded.status,200,JSON.stringify(excluded.data));
    assert.deepEqual(excluded.data.items,[]);
    await choice.locator('input').fill('快捷授权可选策略');
    await admin.getByRole('option',{name:/^快捷授权可选策略 · /}).click();
    await quick.getByText('快捷授权角色',{exact:true}).click();
    await quick.getByRole('button',{name:'预览授权',exact:true}).click();
    await quick.getByRole('heading',{name:'将关联以下策略',exact:true}).waitFor();
    assert.equal((await api(admin,'/session')).data.revision,revision);
    if(process.env.ACLOUD_CONSOLE_OUT)await admin.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'ACloud-角色新增授权.png'),animations:'disabled'});
    await quick.getByRole('button',{name:'确认授权',exact:true}).click();
    await quick.waitFor({state:'hidden'});
    revision=(await api(admin,'/session')).data.revision;
    assert.deepEqual(new Set(await linked(quickRole)),new Set([visible[0],quickCandidate]));

    await admin.getByRole('button',{name:'删除角色 快捷授权角色',exact:true}).click();
    const removing=admin.getByRole('dialog',{name:'删除角色',exact:true});
    await removing.getByRole('button',{name:'确认删除',exact:true}).click();
    await removing.getByText('角色仍绑定用户或用户组，请先撤销授权',{exact:true}).waitFor();
    assert.equal((await api(admin,'/session')).data.revision,revision);
    await removing.getByRole('button',{name:'取消',exact:true}).click();
    await write({kind:'revoke',scope,subject_kind:'user',subject:'role-editor-reader',role:quickRole});
    assert.equal((await mutation(admin,{kind:'delete_role',role:quickRole})).status,409);
    await write({kind:'revoke',scope,subject_kind:'group',subject:group,role:quickRole});
    const linkedRole=await mutation(admin,{kind:'delete_role',role:quickRole});
    assert.equal(linkedRole.status,409,JSON.stringify(linkedRole.data));
    assert.match(JSON.stringify(linkedRole.data),/角色仍关联策略/);
    assert.equal((await api(admin,'/session')).data.revision,revision);
    assert.deepEqual(new Set(await linked(quickRole)),new Set([visible[0],quickCandidate]));
    await write({kind:'role_policy_delta',role:quickRole,attach:[],detach:[visible[0],quickCandidate]});
    const staleRole=await mutation(admin,{kind:'delete_role',role:quickRole},revision-1);
    assert.equal(staleRole.status,409);
    await admin.reload();
    await admin.getByRole('button',{name:'删除角色 快捷授权角色',exact:true}).click();
    await removing.getByRole('button',{name:'确认删除',exact:true}).click();
    await removing.waitFor({state:'hidden'});
    await admin.getByRole('link',{name:'快捷授权角色',exact:true}).waitFor({state:'hidden'});
    assert.equal((await api(admin,'/scoped/catalog-item',{workspace,kind:'role',id:quickRole})).status,403);
    assert.equal((await api(admin,'/scoped/catalog-item',{workspace,kind:'policy',id:quickCandidate})).status,200);
    if(process.env.ACLOUD_TEST_IAM_EDIT_UPGRADE==='1'){
      revision=(await api(admin,'/session')).data.revision;
      const project=scope+'/managed';
      await write({kind:'project',account:scope,code:'managed',name:'被管理项目'});
      const projectRole=await write({kind:'role',scope:project,name:'项目可删除角色',description:'随角色删除'});
      await write({kind:'grant',scope:project,subject_kind:'user',subject:'role-editor-reader',role:'system/builtin-project-admin'});
      const result=await api(actor,'/scoped/changes',{expected_revision:revision,
        active_role:{account:scope,role:'system/builtin-project-admin'},change:{kind:'delete_role',role:projectRole}});
      assert.equal(result.status,201,JSON.stringify(result.data));
      revision=result.data.revision;
      const cross=await api(actor,'/scoped/changes',{expected_revision:revision,
        active_role:{account:scope,role:'system/builtin-project-admin'},change:{kind:'delete_role',role:created}});
      assert.equal(cross.status,403,JSON.stringify(cross.data));
    }
    console.log('Quick role actions: preview and confirmed attach; already linked policy excluded; role deletion Policy denied, pinned revision and direct/group grants protected; shared policy preserved.');
    assert.deepEqual(legacy,[]);
    if(process.env.ACLOUD_CONSOLE_OUT)await actor.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'ACloud-策略关联分页.png'),animations:'disabled'});
    console.log('Role policy editor: 20 linked rows 15+5; GetPolicy and mutation remain denied for restricted policy; no write on preview or cancel; concurrent revision rejects stale confirmation; explicit removal and attachment preserve restricted link; remote create; no aggregate requests.');
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exit(1);});
