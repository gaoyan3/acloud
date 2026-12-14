const assert=require('node:assert/strict');
const path=require('node:path');
const {randomBytes}=require('node:crypto');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const {accountPerson}=require('./account-person-fixture.cjs');

const home=new URL(process.env.ACLOUD_IAM_TEST);
const iam=new URL(home);iam.hostname='iam.acloud.example.test';
const scope='a/crud-resources', workspace={scope,all_projects:true};
const project=scope+'/temporary', sibling=scope+'/sibling';
const user='crud-readonly', resource='arn:jaco:docs:::bucket/iam-crud/fixture';
const password=randomBytes(24).toString('base64url');
const out=process.env.ACLOUD_CONSOLE_OUT;
const doc=(action,effect='Allow')=>JSON.stringify({Version:'2012-10-17',Statement:[{Effect:effect,Action:action,Resource:'*'}]});

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+home.port,bypass:'localhost,127.0.0.1'}});
  try{
    async function login(username,password){
      const page=await browser.newPage({viewport:{width:1440,height:920}});
      page.setDefaultTimeout(15000);
      await page.goto(home.href);
      await page.getByTestId('login-username').fill(username);
      await page.getByLabel('密码',{exact:true}).fill(password);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
      await page.goto(iam.origin);
      return page;
    }
    const api=(page,route,body)=>page.evaluate(async({route,body})=>{
      const res=await fetch('/api'+route,body===undefined?undefined:{method:'POST',
        headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
      return {status:res.status,data:await res.json()};
    },{route,body});
    const admin=await login('gaoyan',process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    const session=async()=>{const reply=await api(admin,'/session');assert.equal(reply.status,200);return reply.data;};
    let revision=(await session()).revision;
    const byId=(kind,id)=>kind==='group'?api(admin,'/scoped/group-members-page',{scope,group:id,limit:15}):
      api(admin,'/scoped/catalog-item',{workspace,kind,id});
    const mutate=(page,change,active_role)=>api(page,'/scoped/changes',{expected_revision:revision,change,active_role});
    async function write(change){
      const r=change.kind==='user'?await accountPerson(admin,{expected_revision:revision,change}):await mutate(admin,change);
      assert.equal(r.status,201,JSON.stringify(r.data));
      assert.equal(r.data.revision,revision+1);
      revision=r.data.revision;
      return r.data.id;
    }
    async function blocked(page,change,status,message,active_role){
      const r=await mutate(page,change,active_role);
      assert.equal(r.status,status,JSON.stringify(r.data));
      if(message)assert.match(JSON.stringify(r.data),message);
      assert.equal((await session()).revision,revision,'unsuccessful change must not advance revision');
    }
    async function decision(action,expected){
      const r=await api(admin,'/scoped/check',{user,action,resources:[resource]});
      assert.equal(r.status,200,JSON.stringify(r.data));
      assert.deepEqual(r.data.checks.map(check=>check.decision),[expected]);
    }
    const visit=(page,route,params={})=>page.goto(iam.origin+route+'?'+new URLSearchParams({scope,...params}));
    const screenshot=async name=>{if(out)await admin.screenshot({path:path.join(out,name+'.png'),animations:'disabled'});};
    function waitMutation(kind){
      return admin.waitForResponse(res=>{
        const req=res.request();
        return new URL(res.url()).pathname==='/api/scoped/changes'&&req.method()==='POST'&&req.postDataJSON()?.change?.kind===kind;
      });
    }
    async function uiWrite(kind,action,expectedStatus=201){
      const response=waitMutation(kind);
      await action();
      const res=await response;
      const data=await res.json();
      assert.equal(res.status(),expectedStatus,JSON.stringify(data));
      if(expectedStatus===201){assert.equal(data.revision,revision+1);revision=data.revision;}
      else assert.equal((await session()).revision,revision,'rejected UI write must not advance revision');
      return {data,change:res.request().postDataJSON().change};
    }
    const open=(title,name)=>admin.getByRole('button',{name:title+' '+name,exact:true}).click();
    const dialog=title=>admin.getByRole('dialog',{name:title,exact:true});
    const button=(locator,name)=>locator.getByRole('button',{name,exact:true});
    async function confirm(title,kind,status,label='确认删除'){
      return uiWrite(kind,()=>button(dialog(title),label).click(),status);
    }
    async function catalog(kind,id,attributes){
      const r=await byId(kind,id);
      assert.equal(r.status,200,JSON.stringify(r.data));
      let item=r.data.item??r.data.group;
      if(kind==='group'&&Object.hasOwn(attributes,'description')){
        const page=await api(admin,'/scoped/groups-page',{scope,all_projects:true,query:attributes.name,limit:15});
        assert.equal(page.status,200,JSON.stringify(page.data));
        item=page.data.items.find(group=>group.id===id);
        assert.ok(item,'updated group not present in list');
      }
      for(const [key,expected] of Object.entries(attributes))assert.deepEqual(item[key],expected,key);
    }
    const deleted=async(kind,id)=>{const r=await byId(kind,id);assert.equal(r.status,403,JSON.stringify(r.data));};

    await write({kind:'account',code:'crud-resources',name:'资源 CRUD 测试',owner_user:'gaoyan'});
    const policy=await write({kind:'policy',scope,name:'待编辑策略',document_json:doc('docs:Get')});
    const group=await write({kind:'group',scope,code:'stage-crud',name:'待编辑用户组'});
    const role=await write({kind:'role',scope,name:'待编辑角色',policies:[policy]});
    await write({kind:'user',username:user,password});
    await write({kind:'grant',scope:'system',subject_kind:'user',subject:user,role:'system/personal-self-service'});
    await write({kind:'add_member',scope,username:user});
    await write({kind:'group_member',group,user});
    await write({kind:'grant',scope,subject_kind:'group',subject:group,role});
    for(const [kind,id,name] of [['policy',policy,'待编辑策略'],['group',group,'待编辑用户组'],['role',role,'待编辑角色']]){
      await catalog(kind,id,{name});
    }
    await write({kind:'resource',scope,id:resource,name:'CRUD 文档',resource_type:'object'});
    await decision('docs:Get','allow');
    const changeDoc=doc('docs:Get','Deny');
    await write({kind:'edit_policy',policy,name:'资源策略',description:'策略已修改',document_json:changeDoc});
    await write({kind:'edit_group',group,name:'资源用户组',description:'用户组已修改'});
    await write({kind:'edit_role',role,name:'资源角色',description:'角色已修改'});
    await catalog('policy',policy,{name:'资源策略',description:'策略已修改',document:changeDoc});
    await decision('docs:Get','explicit_deny');
    await catalog('group',group,{name:'资源用户组',description:'用户组已修改'});
    await catalog('role',role,{name:'资源角色',description:'角色已修改'});

    await visit(admin,'/projects');
    const list=admin.getByRole('region',{name:'项目列表'});
    const defaultRow=list.getByRole('row').filter({hasText:'内置默认项目'});
    await defaultRow.waitFor();
    assert.equal(await defaultRow.getByRole('button',{name:/编辑|删除/}).count(),0);
    await blocked(admin,{kind:'edit_workspace',id:scope+'/default',name:'不能修改'},409,/默认项目/);
    await blocked(admin,{kind:'remove_workspace',id:scope+'/default'},409,/默认项目/);
    await blocked(admin,{kind:'remove_workspace',id:'a/crud-dns-guard/dns-used'},409,/不能删除工作区/);
    await button(admin,'新建项目').click();
    await admin.getByRole('heading',{name:'新建项目',exact:true}).waitFor();
    const form=admin.locator('form.iam-project-editor');
    const fill=(field,value)=>form.locator('[name='+field+']').fill(value);
    await fill('id','temporary');await fill('name','待编辑项目');await fill('description','空项目');
    assert.equal((await uiWrite('project',()=>button(form,'保存').click())).data.id,project);
    const row=name=>list.getByRole('row').filter({hasText:name});
    await row('待编辑项目').waitFor();
    const publicId=await row('待编辑项目').getByRole('cell').nth(2).locator('code').textContent();
    assert.match(publicId,/^[1-9][0-9]{15}$/);
    await open('编辑','待编辑项目');
    await admin.getByRole('heading',{name:'编辑项目',exact:true}).waitFor();
    assert.equal(await form.locator('[name=id]').isDisabled(),true);
    await fill('name','资源项目');await fill('description','项目已修改');
    await uiWrite('edit_workspace',()=>button(form,'保存').click());
    await row('资源项目').getByText('项目已修改',{exact:true}).waitFor();
    assert.equal(await row('资源项目').getByRole('cell').nth(2).locator('code').textContent(),publicId);

    // An exact UpdateProject grant at project scope must not be evaluated against the parent account.
    assert.equal(await write({kind:'project',account:scope,code:'sibling',name:'授权测试项目'}),sibling);
    const siblingArn=(await api(admin,'/scoped/workspace-context',{product:'iam',scope:sibling})).data.selected?.arn;
    assert.match(siblingArn,/^arn:acloud:iam::[1-9][0-9]{11}:project\/[1-9][0-9]{15}$/);
    const editorName='crud-project-editor';
    await write({kind:'user',username:editorName,password});
    await write({kind:'grant',scope:'system',subject_kind:'user',subject:editorName,role:'system/personal-self-service'});
    await write({kind:'add_member',scope:sibling,username:editorName});
    const editPolicy=await write({kind:'policy',scope:sibling,name:'只允许编辑授权测试项目',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Allow',Action:'iam:UpdateProject',Resource:siblingArn},
      ]})});
    const editRole=await write({kind:'role',scope:sibling,name:'本项目编辑员',policies:[editPolicy]});
    await write({kind:'grant',scope:sibling,subject_kind:'user',subject:editorName,role:editRole});
    const editor=await login(editorName,password);
    const title='授权测试项目（已更新）';
    const r=await mutate(editor,{kind:'edit_workspace',id:sibling,name:title,description:'项目级授权编辑'});
    assert.equal(r.status,201,JSON.stringify(r.data));
    assert.equal(r.data.revision,revision+1);revision=r.data.revision;
    assert.equal((await api(admin,'/scoped/workspace-context',{product:'iam',scope:sibling})).data.selected?.name,title);
    await blocked(editor,{kind:'edit_workspace',id:project,name:'不能越权编辑'},403);

    const reader=await login(user,password);
    for(const change of [
      {kind:'delete_policy',policy},{kind:'delete_group',group},{kind:'remove_group_member',group,user},
      {kind:'delete_role',role},{kind:'remove_workspace',id:project}
    ])await blocked(reader,change,403);
    // A real cross-account operation by the reader, even when its valid readonly role is selected.
    await blocked(reader,{kind:'remove_workspace',id:'a/crud-dns-guard/dns-used'},403,undefined,
      {account:scope,role:'system/builtin-account-reader'});
    const selected={account:scope,role:'system/builtin-account-reader'};
    await blocked(reader,{kind:'delete_group',group},403,undefined,selected);

    await visit(admin,'/policies');
    await open('删除策略','资源策略');
    const linkedPolicy=await confirm('删除策略','delete_policy',409);
    assert.match(linkedPolicy.data.error,/策略仍关联角色，请先解除关联/);
    await dialog('删除策略').getByText(/策略仍关联角色，请先解除关联/).waitFor();
    assert.equal(await button(dialog('删除策略'),'确认删除').isDisabled(),true);
    await screenshot('IAM-关联策略删除被阻止');
    await button(dialog('删除策略'),'取消').click();

    await visit(admin,'/groups');
    await open('删除用户组','资源用户组');
    const occupiedGroup=await confirm('删除用户组','delete_group',409);
    assert.match(occupiedGroup.data.error,/用户组仍有成员，请先移除成员/);
    await dialog('删除用户组').getByText(/用户组仍有成员，请先移除成员/).waitFor();
    await button(dialog('删除用户组'),'取消').click();
    await admin.getByRole('link',{name:'stage-crud',exact:true}).click();
    await open('移除组员',user);
    await dialog('移除组员').waitFor();
    await screenshot('IAM-移除用户组成员');
    const removed=await confirm('移除组员','remove_group_member',201,'确认移除');
    assert.equal(removed.change.group,group);
    await dialog('移除组员').waitFor({state:'hidden'});
    await admin.getByRole('region',{name:'用户组成员'}).getByText('暂无匹配组员',{exact:true}).waitFor();
    const memberList=await api(admin,'/scoped/group-members-page',{scope,group,limit:15});
    assert.equal(memberList.status,200,JSON.stringify(memberList.data));
    assert.deepEqual(memberList.data.items,[]);
    await decision('docs:Get','implicit_deny');
    // Removing group membership must not erase the person's account access.
    assert.equal((await api(reader,'/session')).status,200);
    await blocked(admin,{kind:'delete_group',group},409,/用户组仍绑定角色/);
    await blocked(admin,{kind:'delete_role',role},409,/角色仍绑定用户或用户组/);
    await write({kind:'revoke',scope,subject_kind:'group',subject:group,role});

    await visit(admin,'/groups');
    await open('删除用户组','资源用户组');
    assert.equal((await confirm('删除用户组','delete_group',201)).change.group,group);
    await dialog('删除用户组').waitFor({state:'hidden'});
    await admin.getByRole('link',{name:'stage-crud',exact:true}).waitFor({state:'hidden'});
    await deleted('group',group);

    await blocked(admin,{kind:'delete_role',role},409,/角色仍关联策略/);
    await write({kind:'role_policy_delta',role,attach:[],detach:[policy]});
    await visit(admin,'/roles');
    await open('删除角色','资源角色');
    assert.equal((await confirm('删除角色','delete_role',201)).change.role,role);
    await dialog('删除角色').waitFor({state:'hidden'});
    await deleted('role',role);
    await catalog('policy',policy,{name:'资源策略'});
    await visit(admin,'/policies');
    await open('删除策略','资源策略');
    assert.equal((await confirm('删除策略','delete_policy',201)).change.policy,policy);
    await dialog('删除策略').waitFor({state:'hidden'});
    await deleted('policy',policy);

    await visit(admin,'/projects');
    await open('删除','资源项目');
    await uiWrite('remove_workspace',()=>button(admin,'确定').click());
    await row('资源项目').waitFor({state:'hidden'});
    await defaultRow.waitFor();
    const projects=await api(admin,'/scoped/projects-page',{account:scope,limit:30});
    assert.equal(projects.status,200,JSON.stringify(projects.data));
    assert.deepEqual(new Set(projects.data.items.map(p=>p.id)),new Set([scope+'/default',sibling]));
    console.log('IAM CRUD: policy/group/role/project create, read, edit, delete; linked policy, members, role grants and linked role policy guarded; empty project deleted, default and DNS-linked projects preserved; unauthorized/cross-account/selected-role and conflicts leave revision unchanged.');
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exit(1);});
