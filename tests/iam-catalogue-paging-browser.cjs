// Runs against real MySQL and local Policy with tests/default-console-local.py.
const assert=require('node:assert/strict');
const path=require('node:path');
const fs=require('node:fs');
const {randomBytes}=require('node:crypto');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const {accountPerson}=require('./account-person-fixture.cjs');
const home=process.env.ACLOUD_IAM_TEST;
const seeded=process.env.ACLOUD_TEST_ACCESS_BOOTSTRAP==='1';
const username=seeded?'admin':'gaoyan';
const scope='a/paged-catalogue';
const workspace={scope,all_projects:true,active_role:null};
const out=process.env.ACLOUD_CONSOLE_OUT;
const policyDocument=JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'dns:ListZones',Resource:'*'}]});
const readerPassword=randomBytes(24).toString('base64url');
const [route,object]=['/scoped/catalog-page','/scoped/catalog-item'];

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    async function login(person,password){
      const page=await browser.newPage({viewport:{width:1360,height:900}});
      await page.goto(home);
      await page.getByTestId('login-username').fill(person);
      await page.getByLabel('密码',{exact:true}).fill(password);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
      return page;
    }
    const call=(page,url,data)=>page.evaluate(async({url,data})=>{
      const res=await fetch('/api'+url,data?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)}:{});
      const str=await res.text();
      return {status:res.status,bytes:new TextEncoder().encode(str).length,body:JSON.parse(str)};
    },{url,data});
    const admin=await login(username,process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    let revision=(await call(admin,'/session')).body.revision;
    const write=async change=>{
      const data={expected_revision:revision,change};
      const res=change.kind==='user'?await accountPerson(admin,data):await call(admin,'/scoped/changes',data);
      const body=res.body??res.data;
      assert.equal(res.status,201,JSON.stringify({kind:change.kind,body}));
      revision=body.revision;
      return body.id;
    };
    await write({kind:'account',id:'paged-catalogue',name:'分页验证账号',owner_user:username});
    await write({kind:'project',account:scope,id:'child',name:'分页验证项目'});
    await write({kind:'project',account:scope,id:'other',name:'另一个项目'});
    const linked=[];
    for(let i=1;i<=34;i++){
      linked.push(await write({kind:'policy',scope,name:'分页策略 '+String(i).padStart(2,'0'),document_json:policyDocument}));
      await write({kind:'role',scope,name:'分页角色 '+String(i).padStart(2,'0'),policies:[]});
    }
    const parentRole=await write({kind:'role',scope,name:'附带多项策略',policies:linked});
    const child=await write({kind:'policy',scope:scope+'/child',name:'子项目分页策略',document_json:policyDocument});
    const denied=await write({kind:'policy',scope,name:'需隐藏策略',document_json:policyDocument});
    const deniedItem=await call(admin,object,{workspace,kind:'policy',id:denied});
    assert.equal(deniedItem.status,200);
    assert.ok(deniedItem.body.item.arn);
    const deny=await write({kind:'policy',scope,name:'管理员精确拒绝读取',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Deny',Action:'iam:GetPolicy',Resource:deniedItem.body.item.arn}]
    })});
    const denyRole=await write({kind:'role',scope,name:'精确拒绝读取',policies:[deny]});
    await write({kind:'user',username:'catalogue-reader',password:readerPassword});
    await write({kind:'grant',scope:'system',subject_kind:'user',subject:'catalogue-reader',role:'system/personal-self-service'});
    await write({kind:'add_member',scope,username:'catalogue-reader'});
    await write({kind:'grant',scope,subject_kind:'user',subject:'catalogue-reader',role:denyRole});
    for(const [code,name] of [['relation-a','关联组甲'],['relation-b','关联组乙']]){
      const id=await write({kind:'group',scope,code,name});
      await write({kind:'grant',scope,subject_kind:'group',subject:id,role:parentRole});
    }
    await write({kind:'grant',scope,subject_kind:'user',subject:'catalogue-reader',role:parentRole});
    const viewerPolicy=await write({kind:'policy',scope,name:'分页目录查看规则',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Allow',
        Action:['iam:GetAccount','iam:GetProject','iam:ListWorkspace','iam:ListRoles','iam:ListPolicies','iam:GetRole','iam:GetPolicy'],Resource:'*'}]
    })});
    const viewerRole=await write({kind:'role',scope,name:'分页目录查看',policies:[viewerPolicy]});
    await write({kind:'grant',scope,subject_kind:'user',subject:'catalogue-reader',role:viewerRole});
    await write({kind:'role',scope:scope+'/child',name:'子项目关联角色',policies:[child]});
    await write({kind:'role',scope,name:'另一关联角色',policies:[linked[0]]});
    const relations='/scoped/catalog-relations-page';
    const rp={workspace,kind:'role',id:parentRole,relation:'groups',limit:1};
    const r1=await call(admin,relations,rp);
    assert.equal(r1.status,200);assert.equal(r1.body.items.length,1);assert.ok(r1.body.next_cursor);
    const r2=await call(admin,relations,{...rp,cursor:r1.body.next_cursor});
    assert.equal(r2.status,200);assert.equal(r2.body.next_cursor,null);
    assert.deepEqual(new Set([...r1.body.items,...r2.body.items].map(i=>i.name)),new Set(['关联组甲','关联组乙']));
    assert.equal((await call(admin,relations,{...rp,relation:'users',cursor:r1.body.next_cursor})).status,400);
    const p1=await call(admin,relations,{workspace,kind:'policy',id:linked[0],relation:'roles',limit:1});
    assert.equal(p1.status,200);assert.equal(p1.body.items.length,1);assert.ok(p1.body.next_cursor);
    const p2=await call(admin,relations,{workspace,kind:'policy',id:linked[0],relation:'roles',limit:1,cursor:p1.body.next_cursor});
    assert.equal(p2.status,200);assert.equal(p2.body.next_cursor,null);
    assert.deepEqual(new Set([...p1.body.items,...p2.body.items].map(i=>i.name)),new Set(['附带多项策略','另一关联角色']));
    const requests=[];
    admin.on('request',req=>{if(req.url().includes('/api/scoped/'))requests.push(new URL(req.url()).pathname);});
    const iam=(tab)=>home+'/iam/'+tab+'?scope='+encodeURIComponent(scope);
    await admin.goto(iam('roles'));
    const roles=admin.getByRole('navigation',{name:'角色分页'});
    await roles.getByText('30 条 / 页',{exact:true}).click();
    await admin.getByRole('option',{name:'15 条 / 页',exact:true}).click();
    await roles.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();
    await roles.getByRole('button',{name:'下一页',exact:true}).click();
    await roles.getByText(/第 2 页 · 本页/).waitFor();
    await roles.getByRole('button',{name:'上一页',exact:true}).click();
    await roles.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();
    const findRole=admin.getByRole('textbox',{name:'搜索角色',exact:true});
    await findRole.fill('附带多项策略');await findRole.press('Enter');
    await admin.getByRole('link',{name:'附带多项策略',exact:true}).click();
    await admin.waitForURL(u=>u.pathname==='/iam/roles/actions'&&u.searchParams.get('id')===parentRole);
    const roleDetailUrl=admin.url();
    assert.equal(await admin.getByRole('dialog').count(),0);
    assert.equal(await admin.getByRole('region',{name:'角色列表',exact:true}).count(),0);
    await admin.reload();
    const rows=admin.getByTestId('role-policy-details');
    await rows.getByRole('heading',{name:'附带多项策略',exact:true}).waitFor();
    const pager=rows.getByRole('navigation',{name:'关联策略分页'});
    await pager.getByText('第 1 页 · 本页 30 条',{exact:true}).waitFor();
    const table=rows.getByRole('region',{name:'已关联策略表格'});
    assert.equal(await table.getByRole('row').count(),31);
    await table.getByRole('columnheader',{name:'资源名'}).waitFor();
    await table.getByRole('columnheader',{name:'实际归属'}).waitFor();
    const arnFits=await table.locator('td .iam-list-arn').evaluateAll(nodes=>nodes.length===30&&nodes.every(node=>{
      const cell=node.closest('td');
      return node.getBoundingClientRect().right<=cell.getBoundingClientRect().right;
    }));
    assert.ok(arnFits,'ARN controls must not paint over adjacent policy columns');

    await pager.getByRole('button',{name:'下一页',exact:true}).click();
    await pager.getByText('第 2 页 · 本页 4 条',{exact:true}).waitFor();
    const policyBtn=table.getByRole('link',{name:/^查看策略 /}).first();
    const selectedName=(await policyBtn.getAttribute('aria-label')).slice('查看策略 '.length);
    await policyBtn.click();
    await admin.waitForURL(u=>u.pathname==='/iam/policies/actions'&&u.searchParams.has('from_role'));
    const linkedPolicy=admin.getByTestId('policy-details');
    await linkedPolicy.getByRole('heading',{name:selectedName}).waitFor();
    const linkedRules=linkedPolicy.getByRole('table',{name:'策略规则'});
    await linkedRules.waitFor();
    assert.equal(await linkedRules.getByRole('row').count(),2);
    assert.equal(await admin.getByRole('dialog').count(),0);
    await admin.getByRole('link',{name:'返回角色详情',exact:true}).click();
    await pager.getByText('第 2 页 · 本页 4 条',{exact:true}).waitFor();
    if(out){fs.mkdirSync(out,{recursive:true});await admin.screenshot({path:path.join(out,'ACloud-IAM-角色策略后端分页.png'),animations:'disabled'});}
    assert.equal(requests.includes('/api/scoped/catalog-relations-page'),false,'non-default relations must load on demand');
    await rows.getByRole('tab',{name:'关联用户',exact:true}).click();
    await rows.getByRole('region',{name:'关联用户列表'}).getByText('catalogue-reader',{exact:true}).waitFor();
    await rows.getByRole('tab',{name:'关联用户组',exact:true}).click();
    await rows.getByRole('region',{name:'关联用户组列表'}).getByText('关联组甲',{exact:true}).waitFor();
    const groupArnFits=await rows.getByRole('region',{name:'关联用户组列表'})
      .locator('td .iam-list-arn').evaluateAll(nodes=>nodes.length===2&&nodes.every(node=>
        node.getBoundingClientRect().right<=node.closest('td').getBoundingClientRect().right));
    assert.ok(groupArnFits,'ARN controls must stay inside association table cells');
    if(out)await admin.screenshot({path:path.join(out,'角色详情-关联用户组.png'),animations:'disabled'});
    await admin.getByRole('link',{name:/返回角色列表/}).click();
    await admin.waitForURL(u=>u.pathname==='/iam/roles');
    await admin.goto(iam('policies'));
    const policies=admin.getByRole('navigation',{name:'策略分页'});
    await policies.getByText('30 条 / 页',{exact:true}).click();
    await admin.getByRole('option',{name:'15 条 / 页',exact:true}).click();
    await policies.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();
    const findPolicy=admin.getByRole('textbox',{name:'搜索策略',exact:true});
    await findPolicy.fill('子项目分页策略');await findPolicy.press('Enter');
    await policies.getByText('第 1 页 · 本页 1 条',{exact:true}).waitFor();
    await admin.getByRole('link',{name:'查看策略 子项目分页策略',exact:true}).click();
    await admin.waitForURL(u=>u.pathname==='/iam/policies/actions'&&u.searchParams.has('resource_view'));
    const childPolicyUrl=admin.url();
    await admin.reload();
    assert.equal(await admin.getByRole('dialog').count(),0);
    await admin.getByTestId('policy-details').getByRole('table',{name:'策略规则'}).waitFor();
    const details=admin.getByTestId('policy-details');
    await details.getByRole('tab',{name:'关联角色',exact:true}).click();
    await details.getByRole('region',{name:'关联角色列表'}).getByText('子项目关联角色',{exact:true}).waitFor();
    if(out)await admin.screenshot({path:path.join(out,'策略详情-关联角色.png'),animations:'disabled'});
    assert.ok(requests.includes('/api/scoped/catalog-page')&&requests.includes('/api/scoped/catalog-item'));
    assert.ok(!requests.some(p=>p.startsWith('/api/scoped/catalog/')),JSON.stringify(requests));
    const page=await call(admin,route,{workspace,kind:'policy',limit:15});
    assert.equal(page.status,200);assert.equal(page.body.items.length,15);
    assert.ok(page.body.items.every(r=>!('document' in r)));assert.ok(page.body.next_cursor);
    const changed=await call(admin,route,{workspace,kind:'role',limit:15,cursor:page.body.next_cursor});
    assert.equal(changed.status,400);
    await write({kind:'policy',scope:scope+'/other',name:'游标间更新',document_json:policyDocument});
    const page2=await call(admin,route,{workspace,kind:'policy',limit:15,cursor:page.body.next_cursor});
    assert.equal(page2.status,200);assert.ok(page2.body.revision>page.body.revision);
    const ids=new Set(page.body.items.map(i=>i.id));
    assert.ok(page2.body.items.every(i=>!ids.has(i.id)));let nextPage=page2;
    let childVisible=nextPage.body.items.some(i=>i.id===child);
    for(let i=0;!childVisible&&nextPage.body.next_cursor&&i<30;i++){
      nextPage=await call(admin,route,{workspace,kind:'policy',limit:15,cursor:nextPage.body.next_cursor});
      assert.equal(nextPage.status,200);
      childVisible=nextPage.body.items.some(row=>row.id===child);
    }
    assert.ok(childVisible,'the child policy must be found across correctly consumed pages');
    const reader=await login('catalogue-reader',readerPassword);
    await reader.getByTestId('home-iam').click();
    await reader.waitForURL(url=>url.pathname.startsWith('/iam'),{waitUntil:'domcontentloaded'});
    const invisible=await call(reader,route,{workspace,kind:'policy',search:'需隐藏策略',limit:15});
    assert.equal(invisible.status,200,JSON.stringify(invisible.body));
    assert.deepEqual(invisible.body.items.map(row=>row.id),[denied]);assert.equal(invisible.body.next_cursor,null);
    assert.equal((await call(reader,object,{workspace,kind:'policy',id:denied})).status,403);
    assert.equal((await call(reader,relations,rp)).status,403);
    assert.equal((await call(reader,relations,{workspace,kind:'policy',id:denied,relation:'roles',limit:15})).status,403);
    assert.equal((await call(reader,route,{workspace:{scope:'system',all_projects:false},kind:'policy',limit:15})).status,403);
    const a=scope+'/child',b=scope+'/other';
    const accountOnly={...workspace,all_projects:false};
    const inProject=p=>({scope:p,all_projects:false});
    const reusableRole=await write({kind:'role',scope,name:'跨范围共享角色',reusable:true});
    const sharedGroup=await write({kind:'group',scope,code:'scoped-proof',name:'跨范围组'});
    for(const place of [scope,a,b]){
      await write({kind:'grant',scope:place,subject_kind:'user',subject:'catalogue-reader',role:reusableRole});
    }
    await write({kind:'grant',scope:b,subject_kind:'group',subject:sharedGroup,role:reusableRole});
    const reusablePolicy=await write({kind:'policy',scope,name:'跨范围共享策略',reusable:true,document_json:policyDocument});
    const homeRole=await write({kind:'role',scope,name:'账号关联角色',policies:[reusablePolicy]});
    const roleA=await write({kind:'role',scope:a,name:'需隐藏的子角色甲',policies:[reusablePolicy]});
    const roleB=await write({kind:'role',scope:b,name:'可见的子角色乙',policies:[reusablePolicy]});
    const users={...rp,id:reusableRole,relation:'users'};
    const inverse={workspace,kind:'policy',id:reusablePolicy,relation:'roles',limit:1};
    async function relationRows(params){
      const rows=[];
      let cursor=null;
      for(let n=0;n<8;n++){
        const response=await call(admin,relations,{...params,cursor});
        assert.equal(response.status,200,JSON.stringify(response.body));
        assert(response.body.items.length<=1);
        rows.push(...response.body.items);
        cursor=response.body.next_cursor;
        if(!cursor)return rows;
      }
      throw Error('关系分页未结束');
    }
    const scopes=async(ws)=> (await relationRows({...users,workspace:ws})).map(row=>row.scope);
    const roleIds=async(ws,query='')=> (await relationRows({...inverse,workspace:ws,query})).map(row=>row.id);
    assert.deepEqual(await scopes(workspace),[scope,a,b]);
    assert.equal(new Set((await relationRows(users)).map(row=>row.id)).size,1);
    assert.deepEqual(await scopes(accountOnly),[scope]);
    assert.deepEqual(await scopes(inProject(a)),[scope,a]);
    assert.deepEqual(await roleIds(accountOnly),[homeRole]);
    assert.deepEqual(new Set(await roleIds(workspace)),new Set([homeRole,roleA,roleB]));
    const projects=(await call(admin,'/scoped/projects-page',{account:scope,limit:15})).body.items;
    const bNumber=projects.find(row=>row.id===b).public_id;
    const roleAArn=(await call(admin,object,{workspace,kind:'role',id:roleA})).body.item.arn;
    async function restrict(name,statements){
      const policy=await write({kind:'policy',scope,name,document_json:JSON.stringify({Version:'2012-10-17',Statement:statements})});
      const role=await write({kind:'role',scope,name,policies:[policy]});
      const binding={scope,subject_kind:'user',subject:username,role};
      await write({kind:'grant',...binding});
      return binding;
    }
    const groupRelation={...rp,workspace:accountOnly,limit:2};
    const policyLogForSubjects=process.env.ACLOUD_CONSOLE_POLICY_LOG;
    async function measureSubjects(limit){
      const offset=policyLogForSubjects&&fs.statSync(policyLogForSubjects).size;
      const page=await call(admin,relations,{...groupRelation,limit});
      assert.equal(page.status,200);
      assert.equal(page.body.items.length,limit);
      if(!policyLogForSubjects)return null;
      await new Promise(resolve=>setTimeout(resolve,25));
      const events=fs.readFileSync(policyLogForSubjects).subarray(offset).toString().split('\n')
        .filter(line=>line.startsWith('{')).map(JSON.parse)
        .filter(event=>event.event==='policy_decision'&&event.username===username);
      const actions=events.map(event=>event.action).sort();
      assert.deepEqual(actions,['iam:ListRoleSubjects']);
      const rpc=new Set(events.map(event=>event.policy_request_id)).size;
      assert.equal(rpc,1);
      return {actions,rpc};
    }
    const subjectsOne=await measureSubjects(1),subjectsTwo=await measureSubjects(2);
    assert.deepEqual(subjectsOne,subjectsTwo);
    if(subjectsTwo)console.log(JSON.stringify({role_group_rows:[1,2],...subjectsTwo}));
    const currentUser=(await relationRows({...users,workspace:accountOnly}))[0];
    assert.ok(currentUser.arn&&r1.body.items[0].arn);
    await restrict('拒绝单条详情不影响角色关系列表',[
      {Effect:'Deny',Action:'iam:GetGroup',Resource:r1.body.items[0].arn},
      {Effect:'Deny',Action:'iam:GetUser',Resource:currentUser.arn},
    ]);
    assert.deepEqual(await scopes(accountOnly),[scope]);
    assert.deepEqual(new Set((await call(admin,relations,groupRelation)).body.items.map(row=>row.name)),
      new Set(['关联组甲','关联组乙']));
    const genericDeny=await restrict('目录动作不影响关联列表',[
      {Effect:'Deny',Action:['iam:ListUsers','iam:ListRoleGrants','iam:ListWorkspace'],Resource:'*'},
    ]);
    assert.deepEqual(await scopes(workspace),[scope,a,b]);
    await write({kind:'revoke',...genericDeny});
    await restrict('详情动作不影响反向关联列表',[
      {Effect:'Deny',Action:'iam:GetRole',Resource:roleAArn},
    ]);
    const denySubjects=await restrict('拒绝子项目角色关联',[
      {Effect:'Deny',Action:'iam:ListRoleSubjects',Resource:'*',Condition:{StringEquals:{'acloud:workspaceproject':bNumber}}},
    ]);
    assert.deepEqual(await scopes(workspace),[scope,a]);
    assert.equal((await call(admin,relations,{...users,workspace:inProject(b)})).status,403);
    assert.deepEqual(await relationRows({...users,relation:'groups'}),[]);
    await write({kind:'revoke',...denySubjects});
    assert.deepEqual((await relationRows({...users,relation:'groups'})).map(row=>[row.scope,row.id]),[[b,sharedGroup]]);
    assert.deepEqual(new Set(await roleIds(workspace)),new Set([homeRole,roleA,roleB]));
    assert.deepEqual(await roleIds(workspace,'需隐藏的子角色甲'),[roleA]);
    assert.equal((await call(admin,object,{workspace,kind:'role',id:roleA})).status,403);
    const deniedChildRoleList=await restrict('拒绝子项目关联角色列表',[
      {Effect:'Deny',Action:'iam:ListRoles',Resource:'*',Condition:{StringEquals:{'acloud:workspaceproject':bNumber}}},
    ]);
    assert.deepEqual(new Set(await roleIds(workspace)),new Set([homeRole,roleA]));
    assert.equal((await call(admin,object,{workspace,kind:'role',id:roleB})).status,200);
    await write({kind:'revoke',...deniedChildRoleList});
    assert.deepEqual(await roleIds(workspace,'可见的子角色乙'),[roleB]);
    const denyAccountSubjects=await restrict('详情视图关联集合拒绝',[{Effect:'Deny',Action:'iam:ListRoleSubjects',Resource:'*',
      Condition:{Null:{'acloud:workspaceproject':'true'}}}]);
    assert.equal((await call(admin,relations,users)).status,403);
    assert.equal((await call(admin,relations,{...users,relation:'groups'})).status,403);
    assert.deepEqual(new Set(await roleIds(workspace)),new Set([homeRole,roleA,roleB]));
    await write({kind:'revoke',...denyAccountSubjects});
    console.log('Catalogue relations: base gate 403, denied child collections skipped, duplicate subject preserves each scope, ancestor retained, item Deny stays separate from ListRoles.');
    if(policyLogForSubjects){
      const measure=async(limit)=>{
        const offset=fs.statSync(policyLogForSubjects).size;
        const result=await call(admin,relations,{workspace:accountOnly,kind:'policy',id:linked[0],relation:'roles',limit});
        assert.equal(result.status,200);assert.equal(result.body.items.length,limit);
        await new Promise(resolve=>setTimeout(resolve,25));
        const events=fs.readFileSync(policyLogForSubjects).subarray(offset).toString().split('\n')
          .filter(line=>line.startsWith('{')).map(JSON.parse)
          .filter(event=>event.event==='policy_decision'&&event.username===username);
        const actions=events.map(event=>event.action).sort();
        assert.deepEqual(actions,['iam:GetPolicy','iam:ListRoles']);
        return {actions,rpc:new Set(events.map(event=>event.policy_request_id)).size};
      };
      const inverseOne=await measure(1), inverseTwo=await measure(2);
      assert.deepEqual(inverseOne,inverseTwo);
      console.log(JSON.stringify({policy_role_rows:[1,2],...inverseTwo}));
    }
    async function restrictReader(name,statements){
      const policy=await write({kind:'policy',scope,name,document_json:JSON.stringify({Version:'2012-10-17',Statement:statements})});
      const role=await write({kind:'role',scope,name,policies:[policy]});
      const binding={scope,subject_kind:'user',subject:'catalogue-reader',role};
      await write({kind:'grant',...binding});
      return binding;
    }
    await restrictReader('拒绝目录但允许精确详情',[{Effect:'Deny',Action:'iam:ListWorkspace',Resource:'*'}]);
    const active_role={account:scope,role:viewerRole};
    const roleItem={workspace:{...workspace,active_role},kind:'role',id:parentRole};
    const childItem={workspace:{...workspace,active_role},kind:'policy',id:child,view:a};
    assert.equal((await call(reader,route,{workspace,kind:'role',limit:15})).status,200);
    const denyRoleList=await restrictReader('仅拒绝角色列表',[{Effect:'Deny',Action:'iam:ListRoles',Resource:'*'}]);
    assert.equal((await call(reader,route,{workspace,kind:'role',limit:15})).status,403);
    assert.equal((await call(reader,route,{workspace,kind:'policy',limit:15})).status,200);
    await write({kind:'revoke',...denyRoleList});
    assert.equal((await call(reader,object,roleItem)).body.item.name,'附带多项策略');
    const visiblePolicy=await call(reader,object,childItem);
    assert.equal(visiblePolicy.status,200,JSON.stringify(visiblePolicy.body));
    assert.equal(visiblePolicy.body.item.document,policyDocument);
    assert.equal((await call(reader,object,{...childItem,view:b})).status,403);
    assert.equal((await call(reader,object,{...childItem,workspace:{scope:b}})).status,403);
    assert.equal((await call(reader,object,{...roleItem,workspace:{...workspace,active_role:{account:scope,role:parentRole}}})).status,403);
    await reader.goto(roleDetailUrl);
    await reader.getByTestId('role-policy-details').getByRole('heading',{name:'附带多项策略',exact:true}).waitFor();
    await reader.goto(childPolicyUrl);
    await reader.getByTestId('policy-details').getByRole('table',{name:'策略规则'}).waitFor();
    const deniedChild=await restrictReader('精确禁止角色和子项目策略',[
      {Effect:'Deny',Action:'iam:GetRole',Resource:(await call(reader,object,roleItem)).body.item.arn},
      {Effect:'Deny',Action:'iam:GetPolicy',Resource:visiblePolicy.body.item.arn},
    ]);
    assert.equal((await call(reader,object,roleItem)).status,403);
    const blocked=await call(reader,object,childItem);
    assert.equal(blocked.status,403);assert.equal(blocked.body.item,undefined);
    await write({kind:'revoke',...deniedChild});
    assert.equal((await call(reader,object,roleItem)).status,200);
    assert.equal((await call(reader,object,childItem)).status,200);
    const linkedQuery={workspace:{...workspace,active_role},kind:'policy',linked_role:parentRole,limit:15};
    const linkedOne={workspace:{...workspace,active_role},kind:'policy',id:linked[0]};
    const exactLink=await call(reader,object,linkedOne);
    assert.equal(exactLink.status,200);
    const linkedGetDeny=await restrictReader('拒绝关联策略详情不影响列表',[
      {Effect:'Deny',Action:'iam:GetPolicy',Resource:exactLink.body.item.arn},
    ]);
    const linkedPage=await call(reader,route,{...linkedQuery,search:exactLink.body.item.name});
    assert.equal(linkedPage.status,200,JSON.stringify(linkedPage.body));
    assert(linkedPage.body.items.some(row=>row.id===linked[0]&&!Object.hasOwn(row,'document')));
    assert.equal((await call(reader,object,linkedOne)).status,403);
    const linkedListDeny=await restrictReader('拒绝关联策略列表',[
      {Effect:'Deny',Action:'iam:ListPolicies',Resource:'*'},
    ]);
    assert.equal((await call(reader,route,linkedQuery)).status,403);
    assert.equal((await call(reader,object,roleItem)).status,200);
    await write({kind:'revoke',...linkedListDeny});
    await write({kind:'revoke',...linkedGetDeny});
    assert.equal((await call(reader,route,linkedQuery)).status,200);
    const navigationDeny=await restrictReader('禁止读取导航范围元数据',[
      {Effect:'Deny',Action:['iam:GetAccount','iam:GetProject'],Resource:'*'},
    ]);
    assert.equal((await call(reader,object,roleItem)).status,200);
    assert.equal((await call(reader,object,childItem)).status,200);
    assert.equal((await call(reader,object,{...childItem,view:b})).status,403);
    assert.equal((await call(reader,object,{...childItem,workspace:{scope:b}})).status,403);
    assert.equal((await call(reader,route,linkedQuery)).status,200);
    await write({kind:'revoke',...navigationDeny});
    const policyLog=process.env.ACLOUD_CONSOLE_POLICY_LOG;
    if(policyLog){
      const measure=async(limit)=>{
        const offset=fs.statSync(policyLog).size;
        const result=await call(reader,route,{...linkedQuery,limit});
        assert.equal(result.status,200);assert.equal(result.body.items.length,limit);
        await new Promise(resolve=>setTimeout(resolve,25));
        const observed=fs.readFileSync(policyLog).subarray(offset).toString().split('\n')
          .filter(line=>line.startsWith('{')).map(JSON.parse)
          .filter(event=>event.event==='policy_decision'&&event.username==='catalogue-reader');
        const actions=observed.map(event=>event.action).sort();
        assert.deepEqual(new Set(actions),new Set(['iam:GetRole','iam:ListPolicies']));
        return {actions,rpc:new Set(observed.map(event=>event.policy_request_id)).size};
      };
      const short=await measure(1), long=await measure(15);
      assert.deepEqual(short,long);
      console.log(JSON.stringify({linked_policy_rows:[1,15],...long}));
    }
    console.log('Linked policy list: menu Deny does not block list, exact GetPolicy Deny hides detail only, ListPolicies Deny blocks the table, revoke restores same session.');

    console.log('Exact catalogue item: real permalink pages under menu Deny; explicit object Deny, selected role, sibling isolation and same-session restoration.');
    console.log(JSON.stringify({checks:'roles/policies/34 linked policies; scoped child search; live cursor; forged context; deny; no aggregate requests',
      first_page_bytes:page.bytes,linked_role:parentRole,requests}));
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exit(1);});
