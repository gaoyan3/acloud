const {accountPerson}=require('./account-person-fixture.cjs');
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const path=require('node:path');
const fs=require('node:fs');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=new URL(process.env.ACLOUD_IAM_TEST);
const iam=new URL(home);iam.hostname='iam.acloud.example.test';
const out=process.env.ACLOUD_CONSOLE_OUT;
const account='a/ops', prod=account+'/prod', qa=account+'/qa', elsewhere='a/sales';
const policyDoc=JSON.stringify({Version:'2012-10-17',Statement:[{Sid:'DocumentMustNotAppearInGrantCatalog',
  Effect:'Allow',Action:'docs:Get',Resource:'*'}]});

async function api(page,url,data){
  return page.evaluate(async({url,data})=>{
    const r=await fetch('/api'+url,data===undefined?{}:{
      method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data),
    });
    return {status:r.status,data:await r.json()};
  },{url,data});
}

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],
    proxy:{server:'http://127.0.0.1:'+home.port,bypass:'localhost,127.0.0.1'}});
  try{
    const admin=await browser.newPage({viewport:{width:1360,height:900}});
    const owner=await browser.newPage({viewport:{width:1360,height:900}});
    const member=await browser.newPage();
    const errors=[];
    for(const page of [admin,owner,member])page.on('pageerror',e=>errors.push(e.message));
    async function login(page,user,password){
      await page.goto(home.href);
      await page.getByTestId('login-username').fill(user);
      await page.getByLabel('密码',{exact:true}).fill(password);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
    }
    await login(admin,'gaoyan',process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    let revision=(await api(admin,'/session')).data.revision;
    async function change(data) {
      const r=await (data.kind==='user'?accountPerson(admin,{expected_revision:revision,change:data}):api(admin,'/scoped/changes',{expected_revision:revision,change:data}));
      assert.equal(r.status,201,JSON.stringify({kind:data.kind,response:r.data}));
      revision=r.data.revision;
      return r.data.id;
    }
    await change({kind:'account',owner_user:'gaoyan',code:'ops',name:'平台'});
    await change({kind:'account',owner_user:'gaoyan',code:'sales',name:'销售'});
    await change({kind:'project',account,code:'prod',name:'生产'});
    await change({kind:'project',account,code:'qa',name:'测试'});
    const pw=randomBytes(24).toString('base64url');
    const adminId=await change({kind:'user',username:'ops-admin',name:'平台管理员',password:pw});
    const bobId=await change({kind:'user',username:'entitlements-reader',name:'目录读者',password:pw});
    await change({kind:'add_member',username:'ops-admin',scope:account});
    await change({kind:'grant',subject_kind:'user',subject:adminId,scope:account,role:'system/builtin-account-admin'});
    await change({kind:'add_member',username:'entitlements-reader',scope:account});
    await change({kind:'add_member',username:'entitlements-reader',scope:elsewhere});
    const group=await change({kind:'group',scope:account,code:'operators',name:'平台运营组'});
    await change({kind:'group_member',group,user:bobId});
    const doc=await change({kind:'policy',scope:account,name:'平台文档查看',document_json:policyDoc,reusable:true});
    const lonely=await change({kind:'policy',scope:account,name:'未引用策略',document_json:policyDoc});
    const role=await change({kind:'role',scope:account,name:'平台运营角色',policies:[doc],reusable:true});
    const unused=await change({kind:'role',scope:qa,name:'未授出角色',policies:[doc]});
    const foreignDoc=await change({kind:'policy',scope:elsewhere,name:'销售内部策略',document_json:policyDoc});
    const foreignRole=await change({kind:'role',scope:elsewhere,name:'销售内部角色',policies:[foreignDoc]});
    await change({kind:'grant',scope:prod,subject_kind:'group',subject:group,role});
    await change({kind:'grant',scope:qa,subject_kind:'user',subject:bobId,role});
    await change({kind:'grant',scope:elsewhere,subject_kind:'user',subject:bobId,role:foreignRole});
    for(const subject of [adminId,bobId])await change({kind:'grant',subject_kind:'user',subject,scope:'system',role:'system/personal-self-service'});
    await login(owner,'ops-admin',pw);
    await login(member,'entitlements-reader',pw);
    const get=(page,scope,tab='grants')=>api(page,'/scoped/entitlements-page',{scope,tab,limit:100});
    const system=await get(admin,'system');
    assert.equal(system.status,200);
    assert(system.data.items.some(x=>x.role.id===foreignRole));
    assert.equal((await api(admin,'/scoped/entitlements',{scope:'system'})).status,404);
    const expectedTabs={};
    for(const tab of ['grants','roles','policies']){
      const response=await get(owner,account,tab);
      assert.equal(response.status,200);
      assert.equal(response.data.next_cursor,null);
      expectedTabs[tab]=response.data.items;
    }
    assert(expectedTabs.grants.some(x=>x.role.id==='system/builtin-account-admin'));
    const manual=grants=>grants.filter(x=>!x.role.id.startsWith('system/builtin-'));
    const scopedGrants=manual(expectedTabs.grants);
    assert.deepEqual(scopedGrants.map(x=>[x.scope.id,x.subject.kind,x.role.id]),[[prod,'group',role],[qa,'user',role]]);
    assert.deepEqual(scopedGrants[0].links.map(x=>x.id),[doc]);
    assert.equal(scopedGrants[0].scope.label,'平台 / 生产');
    assert.equal(scopedGrants[1].role.arn,scopedGrants[0].role.arn);
    assert(expectedTabs.roles.some(x=>x.id===unused));
    assert(!expectedTabs.grants.some(x=>x.role.id===unused));
    assert.deepEqual(expectedTabs.policies.find(x=>x.id===lonely).links,[]);
    assert(expectedTabs.policies.find(x=>x.id===doc).links.some(x=>x.id===unused));
    assert(!JSON.stringify(expectedTabs).includes('DocumentMustNotAppearInGrantCatalog'));
    assert(!JSON.stringify(expectedTabs).includes('销售内部'));
    assert.equal(manual((await get(owner,prod)).data.items).length,1);
    assert.equal(manual((await get(owner,qa)).data.items).length,1);
    assert.equal((await get(owner,elsewhere)).status,403);
    assert.equal((await get(owner,'system')).status,403);
    assert.equal((await get(member,account)).status,403);

    const key=(row,tab)=>tab==='grants'?[row.scope.id,row.subject.kind,row.subject.id,row.role.id].join('|'):row.id;
    for(const tab of ['grants','roles','policies']){
      let cursor=null;
      const actual=[];
      do{
        const response=await api(owner,'/scoped/entitlements-page',{scope:account,tab,limit:1,cursor});
        assert.equal(response.status,200,JSON.stringify(response));
        assert.ok(response.data.items.length<=1);
        assert.equal('total' in response.data,false);
        assert.ok(response.data.items.every(x=>x.links.length<=3));
        actual.push(...response.data.items.map(row=>key(row,tab)));
        cursor=response.data.next_cursor;
        assert.ok(actual.length<100);
      }while(cursor);
      assert.deepEqual(actual.sort(),expectedTabs[tab].map(row=>key(row,tab)).sort(),tab);
    }
    const late=await api(owner,'/scoped/entitlements-page',{scope:account,tab:'grants',limit:1,query:'测试'});
    assert.equal(late.data.items[0].scope.id,qa);
    const first=await api(owner,'/scoped/entitlements-page',{scope:account,tab:'grants',limit:1});
    assert(first.data.next_cursor);
    assert.equal((await api(owner,'/scoped/entitlements-page',{scope:account,tab:'roles',limit:1,cursor:first.data.next_cursor})).status,400);
    assert.equal((await api(owner,'/scoped/entitlements-page',{scope:account,tab:'grants',limit:1,active_role:{account,role}})).status,403);
    assert.equal((await api(member,'/scoped/entitlements-page',{scope:account,tab:'policies',limit:1})).status,403);
    assert.equal((await api(owner,'/scoped/entitlements-page',{scope:elsewhere,tab:'grants',limit:1})).status,403);
    const nested=await api(owner,'/scoped/entitlements-page',{scope:account,tab:'role_policies',target:role,link_view:prod,limit:1});
    assert.deepEqual(nested.data.items.map(x=>x.id),[doc]);
    const owners=await api(owner,'/scoped/entitlements-page',{scope:account,tab:'policy_roles',target:doc,limit:1});
    assert(owners.data.next_cursor);
    const owners2=await api(owner,'/scoped/entitlements-page',{scope:account,tab:'policy_roles',target:doc,limit:1,cursor:owners.data.next_cursor});
    assert.deepEqual([...owners.data.items,...owners2.data.items].map(x=>x.id).sort(),[role,unused].sort());
    console.log('Entitlements: all three pages match visible fixed-revision baseline; continued nested links, cross-scope/role denial, deep search and bounded response verified.');

    const fullRequests=[];
    owner.on('request',r=>{const p=new URL(r.url()).pathname;
      if(p==='/api/scoped/entitlements'||p.startsWith('/api/scoped/catalog/'))fullRequests.push(p);
    });
    await owner.goto(new URL('/entitlements?'+new URLSearchParams({scope:account}),iam).href);
    const table=owner.getByTestId('iam-entitlements');
    await table.getByText('平台运营组',{exact:true}).waitFor();
    assert.equal(await table.getByText(/数据版本/).count(),0);
    await table.getByText('目录读者 · entitlements-reader',{exact:true}).first().waitFor();
    await owner.screenshot({path:path.join(out,'IAM-用户角色策略授权总览.png'),animations:'disabled'});
    const search=table.getByRole('textbox',{name:'搜索授权关系'});
    await search.fill('生产');
    await table.getByText('平台运营组',{exact:true}).waitFor();
    assert.equal(await table.getByText('目录读者 · entitlements-reader',{exact:true}).count(),0);
    await search.fill('');
    await table.getByRole('tab',{name:/角色与策略/}).click();
    await table.getByText('未授出角色',{exact:true}).waitFor();
    await table.getByRole('tab',{name:/策略引用/}).click();
    await table.getByText('未引用策略',{exact:true}).waitFor();
    await table.getByText('无可见引用角色',{exact:true}).waitFor();
    assert.deepEqual(fullRequests,[],'entitlement tabs must not fetch any full catalogue');
    await change({kind:'role',scope:account,name:'引用测试一',policies:[doc],reusable:true});
    await change({kind:'role',scope:account,name:'引用测试二',policies:[doc],reusable:true});
    await table.getByRole('button',{name:'刷新授权全览',exact:true}).click();
    const docRow=table.getByRole('row').filter({hasText:'平台文档查看'});
    await docRow.getByRole('button',{name:'查看更多',exact:true}).click();
    const linkDialog=owner.getByRole('dialog',{name:'平台文档查看 · 引用角色'});
    await linkDialog.getByText('引用测试二',{exact:true}).waitFor();
    assert.equal(await linkDialog.locator('tbody tr').count(),4);
    await owner.keyboard.press('Escape');
    await linkDialog.waitFor({state:'hidden'});


    // Exercise the actual grant UI against a login which has no previously assigned custom roles.
    const batchUser=await change({kind:'user',username:'batch-reader',name:'批量授权测试',password:pw});
    await change({kind:'add_member',username:'batch-reader',scope:account});
    await change({kind:'project',account:elsewhere,code:'foreign-project',name:'外部项目'});
    const batchDoc=await change({kind:'policy',scope:account,name:'批量文档权限',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'docs:Get',Resource:'arn:jaco:docs:::bucket/batch/*'}],
    }),reusable:true});
    const batchRole=await change({kind:'role',scope:account,name:'测试批量授权角色',policies:[batchDoc],reusable:true});
    const defaultProject=account+'/default';
    const resource=id=>'arn:jaco:docs:::bucket/batch/'+id;
    const outside='arn:jaco:docs:::bucket/outside';
    for(const [target,id] of [[prod,resource('prod')],[qa,resource('qa')],[defaultProject,resource('default')],[qa,outside]]){
      await change({kind:'resource',scope:target,id,name:'测试文档',resource_type:'object'});
    }
    await owner.goto(new URL('/grants?'+new URLSearchParams({scope:account}),iam).href);
    await owner.getByTestId('open-grant').click();
    const grant=owner.getByTestId('form-grant');
    await grant.getByTestId('grant-target-mode').click();
    await owner.getByRole('option',{name:'指定项目',exact:true}).click();
    await grant.getByTestId('grant-target-projects').click();
    await owner.getByRole('option',{name:'生产 · prod',exact:true}).click();
    await owner.getByRole('option',{name:'测试 · qa',exact:true}).click();
    await owner.keyboard.press('Escape');
    await grant.locator('input[name=subject]').fill('batch-reader');
    await grant.getByTestId('grant-target-role').click();
    await owner.getByRole('option',{name:'测试批量授权角色',exact:true}).click();
    await owner.screenshot({path:path.join(out,'IAM-一次授权多个项目.png'),animations:'disabled'});
    await grant.getByRole('button',{name:'保存',exact:true}).click();
    await owner.getByText('已授权 2 个项目',{exact:true}).waitFor();
    const ownedRows=owner.getByRole('row').filter({hasText:'batch-reader'}).filter({hasText:'测试批量授权角色'});
    await ownedRows.nth(1).waitFor();
    assert.equal(await ownedRows.count(),2);
    const evaluate=async targets=>(await api(admin,'/scoped/check',{user:'batch-reader',action:'docs:Get',resources:targets})).data.checks.map(c=>c.decision);
    assert.deepEqual(await evaluate([resource('prod'),resource('qa'),resource('default'),outside]),['allow','allow','implicit_deny','implicit_deny']);
    async function ownerChange(data,status){
      const profile=(await api(owner,'/session')).data;
      const r=await api(owner,'/scoped/changes',{expected_revision:profile.revision,change:data});
      assert.equal(r.status,status,JSON.stringify(r));
      return r;
    }
    const batch=ids=>({kind:'grant_targets',account,target:{kind:'projects',ids},subject_kind:'user',subject:batchUser,role:batchRole});
    await ownerChange(batch([defaultProject,qa]),409);
    await ownerChange(batch([defaultProject,elsewhere+'/foreign-project']),403);
    await ownerChange(batch([defaultProject,defaultProject]),400);
    await ownerChange(batch([]),400);
    assert.deepEqual(await evaluate([resource('default')]),['implicit_deny']);
    await ownerChange({kind:'revoke',scope:qa,subject_kind:'user',subject:batchUser,role:batchRole},201);
    await owner.reload();
    await ownedRows.first().waitFor();
    assert.equal(await ownedRows.count(),1);
    // Verify individual revocation did not remove the binding in the other project.
    assert.deepEqual(await evaluate([resource('prod'),resource('qa')]),['allow','implicit_deny']);
    await owner.getByTestId('open-grant').click();
    await grant.getByTestId('grant-target-mode').click();
    await owner.getByRole('option',{name:'账号：平台',exact:true}).click();
    await grant.locator('input[name=subject]').fill('batch-reader');
    await grant.getByTestId('grant-target-role').click();
    await owner.getByRole('option',{name:'测试批量授权角色',exact:true}).click();
    await grant.getByRole('button',{name:'保存',exact:true}).click();
    await ownedRows.nth(1).waitFor();
    const accountBindings=await api(owner,'/scoped/grants-page',{scope:account,user:batchUser,limit:15});
    assert.equal(accountBindings.status,200);
    assert.ok(accountBindings.data.items.some(row=>row.role===batchRole&&row.scope===account&&!row.all_projects));
    revision=(await api(admin,'/session')).data.revision;
    await change({kind:'project',account,code:'future',name:'新项目'});
    await change({kind:'resource',scope:account+'/future',id:resource('future'),name:'新项目资源',resource_type:'object'});
    assert.deepEqual(await evaluate([resource('qa'),resource('default'),resource('future'),outside]),
      ['allow','allow','allow','implicit_deny']);
    const auditRows=async scope=>{
      const result=await api(owner,'/scoped/grant-audit-page',{scope,limit:50});
      assert.equal(result.status,200,JSON.stringify(result));
      return result.data.items.filter(row=>row.role===batchRole);
    };
    const projectAudit=await auditRows(prod);
    const qaAudit=await auditRows(qa);
    const accountAudit=await auditRows(account);
    assert.ok(projectAudit.every(row=>row.scope===prod)&&qaAudit.every(row=>row.scope===qa));
    assert.deepEqual(projectAudit.map(x=>x.operation),['grant']);
    assert.deepEqual(qaAudit.map(x=>x.operation),['revoke','grant']);
    assert.equal(projectAudit[0].revision,qaAudit[1].revision);
    assert.deepEqual(accountAudit.map(x=>x.operation),['grant']);
    assert.deepEqual(await auditRows(defaultProject),[]);
    console.log('Scoped grants: multi-project UI, individual revoke, entire account inheritance, policy intersection, and rejected batch rollback verified.');
    // Test an authorized search match beyond the inline preview and an
    // ExplicitDeny for the same policy ARN in the sibling grant scope.
    revision=(await api(admin,'/session')).data.revision;
    const latePolicies=[];
    for(const suffix of ['甲','乙','丙','丁']){
      latePolicies.push(await change({kind:'policy',scope:account,name:'专属策略搜索'+suffix,
        document_json:policyDoc,reusable:true}));
    }
    const scopedRole=await change({kind:'role',scope:account,name:'跨项目关联预览角色',policies:latePolicies,reusable:true});
    for(const scope of [prod,qa]){
      await change({kind:'grant',scope,subject_kind:'user',subject:bobId,role:scopedRole});
    }
    async function overview(params,status=200){
      const res=await api(owner,'/scoped/entitlements-page',{scope:account,tab:'grants',limit:30,...params});
      assert.equal(res.status,status,JSON.stringify(res));
      return res.data;
    }
    const links=await overview({tab:'role_policies',target:scopedRole,link_view:prod});
    assert.equal(links.items.length,4);
    const lastLink=links.items.at(-1);
    const policyLog=process.env.ACLOUD_CONSOLE_POLICY_LOG;
    async function measureExpansion(limit){
      const offset=policyLog&&fs.statSync(policyLog).size;
      const page=await overview({tab:'role_policies',target:scopedRole,link_view:prod,limit});
      assert.equal(page.items.length,limit);
      assert(!JSON.stringify(page).includes('DocumentMustNotAppearInGrantCatalog'));
      if(!policyLog)return null;
      await new Promise(resolve=>setTimeout(resolve,40));
      const decisions=fs.readFileSync(policyLog).subarray(offset).toString().split('\n')
        .filter(row=>row.startsWith('{')).map(JSON.parse)
        .filter(row=>row.event==='policy_decision'&&row.username==='ops-admin');
      const actions=decisions.map(row=>row.action).sort();
      assert.deepEqual(actions,['iam:GetRole','iam:ListPolicies','iam:ViewEntitlements','iam:ViewEntitlements']);
      const rpc=new Set(decisions.map(row=>row.policy_request_id)).size;
      assert.equal(rpc,1);
      return {actions,rpc};
    }
    const oneExpansion=await measureExpansion(1), fullExpansion=await measureExpansion(4);
    assert.deepEqual(oneExpansion,fullExpansion);
    if(fullExpansion)console.log(JSON.stringify({entitlement_linked_policy_rows:[1,4],...fullExpansion}));
    const projectRows=(await api(admin,'/scoped/projects-page',{account,limit:15})).data.items;
    const qaId=projectRows.find(row=>row.id===qa).public_id;
    const prodId=projectRows.find(row=>row.id===prod).public_id;
    const restriction=await change({kind:'policy',scope:account,name:'拒绝测试项目链接',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[{
        Effect:'Deny',Action:'iam:GetPolicy',Resource:lastLink.arn,
        Condition:{StringEquals:{'acloud:workspaceproject':qaId}},
      },{
        Effect:'Deny',Action:'iam:GetGroup',Resource:scopedGrants[0].subject.arn,
        Condition:{StringEquals:{'acloud:workspaceproject':prodId}},
      }]})});
    const restrictionRole=await change({kind:'role',scope:account,name:'关联浏览范围限制',policies:[restriction]});
    await change({kind:'grant',scope:account,subject_kind:'user',subject:adminId,role:restrictionRole});
    // A group is read at its owning account, even for a project binding.
    assert.deepEqual((await overview({query:'平台运营组',filter_scope:prod})).items.map(row=>row.subject.id),[group]);
    const relevant=(await overview({query:'跨项目关联预览角色'})).items.filter(row=>row.role.id===scopedRole);
    assert.deepEqual(relevant.map(row=>[row.scope.id,row.link_view,row.links.length,row.more_links]),
      [[prod,prod,3,true],[qa,qa,3,true]]);
    assert(relevant.every(row=>!row.links.some(link=>link.id===lastLink.id)));
    assert.deepEqual((await overview({query:lastLink.name})).items.map(row=>[row.scope.id,row.role.id]),
      [[prod,scopedRole],[qa,scopedRole]], 'GetPolicy Deny applies to the policy document, not list metadata');
    for(const scope of [prod,qa]){
      const filtered=await overview({query:'跨项目关联预览角色',filter_scope:scope});
      assert.deepEqual(filtered.items.map(row=>row.scope.id),[scope]);
      const expanded=await overview({tab:'role_policies',target:scopedRole,link_view:scope,query:lastLink.name});
      assert.deepEqual(expanded.items.map(row=>row.id),[lastLink.id]);
    }
    const policyItem=(scope)=>api(owner,'/scoped/catalog-item',{
      workspace:{scope,all_projects:false},kind:'policy',id:lastLink.id,
    });
    assert.equal((await policyItem(qa)).status,403);
    assert.equal((await policyItem(prod)).status,200);
    const listDeny=await change({kind:'policy',scope:account,name:'拒绝该项目展开策略列表',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[{
        Effect:'Deny',Action:'iam:ListPolicies',Resource:'*',
        Condition:{StringEquals:{'acloud:workspaceproject':prodId}},
      }]})});
    const listDenyRole=await change({kind:'role',scope:account,name:'仅阻止策略关系展开',policies:[listDeny]});
    const listDenyGrant={scope:account,subject_kind:'user',subject:adminId,role:listDenyRole};
    await change({kind:'grant',...listDenyGrant});
    await overview({tab:'role_policies',target:scopedRole,link_view:prod},403);
    assert.equal((await policyItem(prod)).status,200);
    assert.equal((await overview({tab:'role_policies',target:scopedRole,link_view:qa})).items.length,4);
    await change({kind:'revoke',...listDenyGrant});
    assert.equal((await overview({tab:'role_policies',target:scopedRole,link_view:prod})).items.length,4);
    await overview({tab:'role_policies',target:scopedRole,link_view:elsewhere},403);
    const targetRole=(await api(owner,'/scoped/catalog-item',{
      workspace:{scope:account,all_projects:false},kind:'role',id:scopedRole,
    })).data.item.arn;
    for(const [action,resource] of [['iam:ViewEntitlements','*'],['iam:GetRole',targetRole]]){
      const denyPolicy=await change({kind:'policy',scope:account,name:'展开权限拒绝 '+action,
        document_json:JSON.stringify({Version:'2012-10-17',Statement:[{
          Effect:'Deny',Action:action,Resource:resource,Condition:{StringEquals:{'acloud:workspaceproject':prodId}},
        }]})});
      const denyRole=await change({kind:'role',scope:account,name:'展开验证 '+action,policies:[denyPolicy]});
      const binding={scope:account,subject_kind:'user',subject:adminId,role:denyRole};
      await change({kind:'grant',...binding});
      await overview({tab:'role_policies',target:scopedRole,link_view:prod},403);
      assert.equal((await overview({tab:'role_policies',target:scopedRole,link_view:qa})).items.length,4);
      await change({kind:'revoke',...binding});
    }
    assert.deepEqual((await overview({filter_scope:elsewhere})).items,[]);
    const globalForeign=await api(admin,'/scoped/entitlements-page',{
      scope:'system',tab:'grants',limit:15,query:'销售内部角色',
    });
    assert.equal(globalForeign.status,200);
    assert.deepEqual(globalForeign.data.items.map(row=>[row.scope.id,row.role.id]),[[elsewhere,foreignRole]]);
    const projectOnly=await overview({scope:prod,query:'跨项目关联预览角色'});
    assert.deepEqual(projectOnly.items.map(row=>row.scope.id),[prod]);
    const byProject={filter_scope:prod,limit:1};
    const initial=await overview(byProject);
    assert(initial.next_cursor);
    await overview({...byProject,filter_scope:qa,cursor:initial.next_cursor},400);
    const pages=[];
    let cursor=null;
    do {
      const next=await overview({...byProject,cursor});
      pages.push(...next.items);
      cursor=next.next_cursor;
      assert(pages.length<20);
    }while(cursor);
    assert.deepEqual(pages,(await overview({filter_scope:prod})).items);
    console.log('Entitlement grant seek: exact scope paging, rejected cross-filter cursor, late authorized link search, sibling ExplicitDeny and scoped more_links verified.');
    // Role selection and policy visibility are separate decisions. A later
    // policy match must not change the role's first complete grant view.
    const inverseName='逆向策略范围校验';
    const inverse=await change({kind:'policy',scope:account,name:inverseName,document_json:policyDoc,reusable:true});
    const chosenName='依次检查授权视图';
    const mixedName='不可拼接授权视图';
    const scopedPolicyRole=await change({kind:'role',scope:account,name:chosenName,policies:[inverse],reusable:true});
    const mixedRole=await change({kind:'role',scope:account,name:mixedName,policies:[inverse],reusable:true});
    for(const scope of [prod,qa]){
      await change({kind:'grant',scope,subject_kind:'user',subject:bobId,role:scopedPolicyRole});
      await change({kind:'grant',scope,subject_kind:'user',subject:batchUser,role:mixedRole});
    }
    const roleArn=async name=>(await overview({tab:'roles',query:name})).items.find(row=>row.name===name).arn;
    const chosenArn=await roleArn(chosenName);
    const mixedArn=await roleArn(mixedName);
    const inverseArn=(await overview({tab:'policies',query:inverseName})).items.find(row=>row.id===inverse).arn;
    const mixedSubject=(await overview({query:mixedName,filter_scope:prod})).items.find(row=>row.role.id===mixedRole).subject.arn;
    const deny=(Action,Resource,Condition)=>({Effect:'Deny',Action,Resource,Condition});
    const evidencePolicy=await change({kind:'policy',scope:account,name:'按授权视图检查权限',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        deny('iam:GetRole',[chosenArn,mixedArn],{Null:{'acloud:workspaceproject':'true'}}),
        deny('iam:GetPolicy',inverseArn,{StringEquals:{'acloud:workspaceproject':prodId}}),
        deny('iam:GetUser',mixedSubject,{StringEquals:{'acloud:workspaceproject':prodId}}),
        deny('iam:GetRole',mixedArn,{StringEquals:{'acloud:workspaceproject':qaId}}),
      ]})});
    const evidenceRole=await change({kind:'role',scope:account,name:'限制授权视图',policies:[evidencePolicy]});
    await change({kind:'grant',scope:account,subject_kind:'user',subject:adminId,role:evidenceRole});
    const knownRoles=[scopedPolicyRole,mixedRole].sort();
    const inspectChoice=async()=>{
      for(const [name,role] of [[chosenName,scopedPolicyRole],[mixedName,mixedRole]]){
        const rows=(await overview({tab:'roles',query:name})).items;
        assert.deepEqual(rows.map(row=>[row.id,row.link_view,row.links.map(link=>link.id),row.more_links]),
          [[role,account,[inverse],false]], 'role summaries are collection metadata');
        await overview({tab:'role_policies',target:role,link_view:account},403);
      }
      const source=(await overview({tab:'policies',query:inverseName})).items;
      assert.deepEqual(source.map(row=>[row.id,row.links.map(link=>link.id).sort(),row.more_links]),
        [[inverse,knownRoles,false]]);
      assert.deepEqual((await overview({tab:'policy_roles',target:inverse})).items.map(row=>row.id).sort(),knownRoles);
      assert.deepEqual((await overview({tab:'role_policies',target:scopedPolicyRole,link_view:qa})).items.map(row=>row.id),[inverse]);
      assert.deepEqual((await overview({tab:'role_policies',target:mixedRole,link_view:prod})).items.map(row=>row.id),
        [inverse], 'the selected role and scope do not depend on any bound user read');
      await overview({tab:'role_policies',target:mixedRole,link_view:qa},403);
      assert.deepEqual((await overview({tab:'roles',query:inverseName})).items.map(row=>row.id).sort(),knownRoles);
    };
    await inspectChoice();
    await overview({tab:'role_policies',target:scopedPolicyRole},400);
    await overview({scope:prod,tab:'policy_roles',target:inverse},403);
    const scopedInverse=await overview({scope:qa,tab:'policy_roles',target:inverse});
    assert.deepEqual(scopedInverse.items.map(row=>row.id).sort(),knownRoles,
      'fixed project ListRoles does not borrow a policy read from a different view');
    await change({kind:'revoke',scope:prod,subject_kind:'user',subject:bobId,role:scopedPolicyRole});
    assert.deepEqual((await overview({filter_scope:prod,query:chosenName})).items,[]);
    await inspectChoice();
    // A project detail can still include its account-owned reusable role
    // and policy. A sibling project's private objects cannot appear here.
    const ancestor=(await overview({scope:qa,tab:'roles',filter_scope:account,query:chosenName})).items;
    assert.deepEqual(ancestor.map(row=>[row.id,row.scope.id,row.link_view]),[[scopedPolicyRole,account,qa]]);
    const ancestorPolicy=(await overview({scope:qa,tab:'policies',filter_scope:account,query:inverseName})).items;
    assert.deepEqual(ancestorPolicy.map(row=>[row.id,row.scope.id]),[[inverse,account]]);
    assert.deepEqual((await overview({scope:qa,tab:'roles',filter_scope:prod})).items,[]);
    console.log('Entitlement role views: exact selected scope, independent list metadata, no subject witness, same-session revoke and reusable ancestors verified.');
    // Policy visibility, search, and the order of displayed links are
    // separate obligations; exercise all combinations through the real API.
    async function addPolicy(name){
      return await change({kind:'policy',scope:account,name,document_json:policyDoc,reusable:true});
    }
    async function addPolicyRole(name,policy){
      return await change({kind:'role',scope:prod,name,policies:[policy]});
    }
    const hiddenPolicyName='目录策略可读但关联不可读';
    const hiddenRoleName='仅隐藏角色匹配商品绿';
    const hiddenPolicy=await addPolicy(hiddenPolicyName);
    const hiddenRole=await addPolicyRole(hiddenRoleName,hiddenPolicy);
    const alternateName='仅通过关联可读的目录策略';
    const alternateRoleName='可证明关联视图的角色';
    const alternate=await addPolicy(alternateName);
    const alternateRole=await addPolicyRole(alternateRoleName,alternate);
    const matchesLateName='较晚关联搜索专用策略';
    const matchesLate=await addPolicy(matchesLateName);
    for(const suffix of ['蓝','红','灰','白','紫']){
      await addPolicyRole('可见链接名称体例'+suffix,matchesLate);
    }
    const policyPage=async(query)=>await overview({tab:'policies',query});
    const alternateArn=(await policyPage(alternateName)).items.find(row=>row.id===alternate).arn;
    const hiddenRoleArn=await roleArn(hiddenRoleName);
    const hiddenAccess=await change({kind:'policy',scope:account,name:'仅限目录边界回归',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        {Effect:'Deny',Action:'iam:GetRole',Resource:hiddenRoleArn},
        deny('iam:GetPolicy',alternateArn,{Null:{'acloud:workspaceproject':'true'}}),
      ]})});
    const hiddenAccessRole=await change({kind:'role',scope:account,name:'策略列表回归限制',policies:[hiddenAccess]});
    await change({kind:'grant',scope:account,subject_kind:'user',subject:adminId,role:hiddenAccessRole});

    async function projectPolicyRows(query){
      return (await policyPage(query)).items.map(row=>[row.id,row.links.map(link=>link.id),row.more_links]);
    }
    assert.deepEqual(await projectPolicyRows('未引用策略'),[[lonely,[],false]]);
    assert.deepEqual(await projectPolicyRows(hiddenPolicyName),[[hiddenPolicy,[hiddenRole],false]]);
    assert.deepEqual(await projectPolicyRows(hiddenRoleName),[[hiddenPolicy,[hiddenRole],false]]);
    assert.deepEqual(await projectPolicyRows(alternateName),[[alternate,[alternateRole],false]]);
    assert.deepEqual(await projectPolicyRows(alternateRoleName),[[alternate,[alternateRole],false]]);
    const allInverse=(await overview({tab:'policy_roles',target:matchesLate})).items;
    assert.equal(allInverse.length,5);
    const normalPreview=allInverse.slice(0,3).map(row=>row.id);
    const lateRoleName=allInverse.at(-1).name;
    assert.deepEqual(await projectPolicyRows(matchesLateName),[[matchesLate,normalPreview,true]]);
    assert.deepEqual(await projectPolicyRows(lateRoleName),[[matchesLate,normalPreview,true]]);
    // Project inverse links have exactly one possible view. Policy detail
    // remains exact, while ListRoles authorizes the collection in that view.
    const projectLinks={scope:prod,tab:'policy_roles',target:matchesLate};
    const measuredProject=async limit=>{
      const offset=policyLog&&fs.statSync(policyLog).size;
      const linkPage=await overview({...projectLinks,limit});
      assert.equal(linkPage.items.length,limit);
      if(policyLog){
        await new Promise(resolve=>setTimeout(resolve,40));
        const decisions=fs.readFileSync(policyLog).subarray(offset).toString().split('\n')
          .filter(row=>row.startsWith('{')).map(JSON.parse)
          .filter(row=>row.event==='policy_decision'&&row.username==='ops-admin');
        assert.deepEqual(decisions.map(row=>row.action).sort(),['iam:GetPolicy','iam:ListRoles','iam:ViewEntitlements']);
        assert.equal(new Set(decisions.map(row=>row.policy_request_id)).size,1);
      }
      return linkPage;
    };
    const projectFirst=await measuredProject(1);
    assert.ok(projectFirst.next_cursor);
    assert.deepEqual((await measuredProject(5)).items.map(row=>row.id),allInverse.map(row=>row.id));
    await overview({...projectLinks,scope:qa,cursor:projectFirst.next_cursor},400);
    assert.deepEqual((await overview({...projectLinks,scope:qa})).items,[]);
    const hiddenRows=await overview({scope:prod,tab:'policies',query:hiddenRoleName});
    assert.deepEqual(hiddenRows.items.map(row=>row.id),[hiddenPolicy],'GetRole Deny must not suppress a permitted ListRoles relationship');
    assert.deepEqual((await overview({scope:prod,tab:'policy_roles',target:hiddenPolicy})).items.map(row=>row.name),[hiddenRoleName]);
    await owner.goto(new URL('/entitlements?'+new URLSearchParams({scope:prod}),iam).href);
    await table.getByRole('tab',{name:/策略引用/}).click();
    await table.getByRole('textbox',{name:'搜索授权关系'}).fill(matchesLateName);
    const projectLinkRow=table.getByRole('row').filter({hasText:matchesLateName});
    await projectLinkRow.getByText('查看更多',{exact:true}).click();
    const projectLinkDialog=owner.getByRole('dialog',{name:matchesLateName+' · 引用角色'});
    for(const row of allInverse)await projectLinkDialog.getByText(row.name,{exact:true}).waitFor();
    await owner.keyboard.press('Escape');
    await projectLinkDialog.waitFor({state:'hidden'});

    const listDenied=await change({kind:'policy',scope:account,name:'明确拒绝生产关联角色列表',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[
        deny('iam:ListRoles','*',{StringEquals:{'acloud:workspaceproject':prodId}})
      ]})});
    const listDeniedRole=await change({kind:'role',scope:account,name:'限制生产关联角色',policies:[listDenied]});
    const listDeniedBinding={scope:account,role:listDeniedRole,subject_kind:'user',subject:adminId};
    await change({kind:'grant',...listDeniedBinding});
    await overview(projectLinks,403);
    const noPreview=(await overview({scope:prod,tab:'policies',query:matchesLateName})).items;
    assert.deepEqual(noPreview.map(row=>[row.id,row.links]),[[matchesLate,[]]]);
    assert.deepEqual((await overview({scope:prod,tab:'policies',query:lateRoleName})).items,[]);
    await change({kind:'revoke',...listDeniedBinding});
    assert.equal((await overview(projectLinks)).items.length,5);
    console.log('Project inverse role links: 1/5 rows per one Policy batch, exact policy admission, relation preview/search parity, browser expansion, explicit ListRoles Deny and scope-bound cursor.');
    console.log('Entitlement policies: readable orphan, list metadata independent of exact role read, and late link search keeps normal preview order.');
    const selectedAllow=await change({kind:'policy',scope:account,name:'所选角色授权全览权限',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[{
        Effect:'Allow',Action:['iam:ViewEntitlements','iam:GetRole','iam:GetPolicy','iam:ListPolicies','iam:ListRoles','iam:GetUser','iam:GetGroup'],Resource:'*',
        Condition:{StringNotEquals:{'acloud:workspaceproject':qaId}},
      }]})});
    const selectedRole=await change({kind:'role',scope:account,name:'所选角色仅查看生产授权',policies:[selectedAllow]});
    const selectedBinding={scope:account,subject_kind:'user',subject:adminId,role:selectedRole};
    await change({kind:'grant',...selectedBinding});
    const selected={account,role:selectedRole};
    const selectedQuery={active_role:selected,query:'跨项目关联预览角色'};
    assert.deepEqual((await overview(selectedQuery)).items.map(row=>row.scope.id),[prod]);
    const selectedExpansion={active_role:selected,tab:'role_policies',target:scopedRole,link_view:prod};
    assert.equal((await overview(selectedExpansion)).items.length,4);
    await overview({...selectedExpansion,link_view:qa},403);
    assert.equal((await overview({...projectLinks,active_role:selected})).items.length,5);
    await overview({...projectLinks,scope:qa,active_role:selected},403);
    await overview({...selectedQuery,scope:elsewhere},403);
    const selectedPage=await overview({active_role:selected,limit:1});
    assert.ok(selectedPage.next_cursor);
    await overview({limit:1,cursor:selectedPage.next_cursor},400);
    const outsideDeny=await change({kind:'policy',scope:account,name:'其他角色拒绝授权全览',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[{
        Effect:'Deny',Action:'iam:ViewEntitlements',Resource:'*',
        Condition:{StringEquals:{'acloud:workspaceproject':prodId}},
      }]})});
    const outsideRole=await change({kind:'role',scope:account,name:'独立的生产拒绝',policies:[outsideDeny]});
    const outsideBinding={scope:account,subject_kind:'user',subject:adminId,role:outsideRole};
    await change({kind:'grant',...outsideBinding});
    assert.deepEqual((await overview(selectedQuery)).items,[]);
    await overview(selectedExpansion,403);
    await change({kind:'revoke',...outsideBinding});
    assert.equal((await overview(selectedExpansion)).items.length,4);
    await change({kind:'revoke',...selectedBinding});
    await overview(selectedQuery,403);
    console.log('Selected-role overview: exact Allow, child isolation, independent Deny, cursor separation and same-session revocation.');
    assert.deepEqual(errors,[]);
    console.log('Entitlements: /entitlements, group and direct grants, true scope, orphan links, filtering, selected-role denial and account isolation passed.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
