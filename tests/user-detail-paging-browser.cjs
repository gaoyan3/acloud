const assert=require('node:assert/strict');
const path=require('node:path');
const fs=require('node:fs');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=new URL(process.env.ACLOUD_IAM_TEST);
const iam=new URL(home);iam.hostname='iam.acloud.example.test';
const account='a/detail-paging',scope=account+'/default',user='detail-user';
const endpoint='/api/scoped/user-permissions-page';
const detailHref=(params={})=>iam.origin+'/users/permissions?'+new URLSearchParams({scope,user,...params});
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+home.port,bypass:'localhost,127.0.0.1'}});
  try{
    const page=await browser.newPage({viewport:{width:1350,height:900}});
    page.setDefaultTimeout(12000);
    const issues=[];page.on('pageerror',e=>issues.push(e.message));
    async function request(client,url,data,status=200){
      const result=await client.evaluate(async({url,data})=>{
        const r=await fetch(url,data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
        return [r.status,await r.text()];
      },{url,data});
      assert.equal(result[0],status,result[1]);return JSON.parse(result[1]);
    }
    async function login(p,username){
      await p.goto(home.href);
      await p.getByTestId('login-username').fill(username);
      await p.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
      await p.getByTestId('login-submit').click();
      await p.getByTestId('home-iam').waitFor();
    }
    const admin=await browser.newPage();
    await login(admin,'gaoyan');
    let rev=(await request(admin,'/api/session')).revision;
    async function change(data){
      const applied=await request(admin,'/api/scoped/changes',{expected_revision:rev,change:data},201);
      rev=applied.revision;
      return applied.id;
    }
    const observerId=scope+'/observer';
    const observerItem=(await request(admin,'/api/scoped/catalog-item',{
      workspace:{scope},kind:'policy',id:observerId
    })).item;
    const observerDocument=JSON.parse(observerItem.document);
    observerDocument.Statement.push({Effect:'Allow',Action:['iam:ListPolicies','iam:ListGroups','iam:ListRoles'],Resource:'*'});
    await change({kind:'edit_policy',policy:observerId,name:observerItem.name,description:observerItem.description,
      document_json:JSON.stringify(observerDocument)});
    await login(page,'detail-auditor');
    await request(page,'/api/scoped/permissions',{scope,user},404);
    const call=(data,status=200)=>request(page,endpoint,{scope,user,limit:5,...data},status);
    async function all(q){
      let cursor=null,returned=[],first=null;
      for(let n=0;n<10;n++){
        const response=await call({...q,cursor});
        if(!first)first=response;
        assert(response.items.length<=5);
        returned.push(...response.items);
        cursor=response.next_cursor;
        if(!cursor)return {first,returned};
      }
      throw Error('分页没有到达末页');
    }
    const roles=await all({collection:'roles'});
    const groups=await all({collection:'groups'});
    const primary=roles.returned.find(r=>r.role===scope+'/r-00'&&r.source==='user');
    assert.ok(primary);
    const policies=await all({collection:'policies',grant:primary.grant});
    const fixtureIds=prefix=>Array.from({length:25},(_,i)=>i).filter(i=>i!==1)
      .map(i=>scope+'/'+prefix+String(i).padStart(2,'0'));
    assert.deepEqual(roles.returned.filter(r=>r.source==='user').map(r=>r.role).sort(),[...fixtureIds('r-'),scope+'/r-01'].sort());
    assert.deepEqual(roles.returned.filter(r=>r.source==='group').map(r=>[r.grant.source_id,r.role]),[[scope+'/g-01',scope+'/r-00'],[scope+'/g-24',scope+'/r-00']]);
    assert.deepEqual(groups.returned.map(x=>x.id).sort(),[...fixtureIds('g-'),scope+'/g-01'].sort());
    assert.deepEqual(policies.returned.map(x=>x.id).sort(),[...fixtureIds('p-'),scope+'/p-01'].sort());
    assert.equal(roles.returned.length,27);
    assert.equal(groups.returned.length,25);
    assert.equal(policies.returned.length,25);
    await request(page,'/api/scoped/catalog-item',{workspace:{scope},kind:'role',id:scope+'/r-01'},403);
    assert(!policies.returned.some(p=>'document' in p));
    assert(!roles.returned.some(r=>'policies' in r));
    assert.equal((await call({collection:'roles',query:'机密策略'})).items.length,3);
    assert.deepEqual((await call({collection:'roles',query:'Ｐ－２４',source:'user',grant_scope:scope})).items.map(r=>r.role),[scope+'/r-00']);
    assert.deepEqual((await call({collection:'groups',query:' 24'})).items.map(g=>g.id),[scope+'/g-24']);
    assert.equal((await call({collection:'policy',grant:primary.grant,policy:scope+'/p-24'})).name,'策略 24');
    await call({collection:'policy',grant:primary.grant,policy:scope+'/p-01'},403);
    await call({collection:'policy',grant:{...primary.grant,role:scope+'/observer'},policy:scope+'/p-24'},403);
    await call({collection:'policy',grant:{...primary.grant,source:'group',source_id:scope+'/g-01'},policy:scope+'/p-24'},403);
    await call({collection:'roles',scope:'a/unrelated/default'},403);
    await request(page,'/api/scoped/group-item',{scope,group:scope+'/g-01'},403);
    const selected=await call({collection:'roles',active_role:{account,role:scope+'/observer'}});
    assert.deepEqual(selected.items,roles.first.items);
    await call({collection:'roles',active_role:{account,role:scope+'/r-00'}},403);
    await call({collection:'roles',query:'unrelated-search',cursor:roles.first.next_cursor},400);
    await call({collection:'roles',limit:101},400);
    const log=process.env.ACLOUD_CONSOLE_POLICY_LOG;
    if(log){
      async function measure(collection,action,detail,limit){
        const offset=fs.statSync(log).size;
        assert.equal((await call({collection,...(collection==='policies'?{grant:primary.grant}:{}),limit})).items.length,limit);
        await new Promise(resolve=>setTimeout(resolve,25));
        const events=fs.readFileSync(log).subarray(offset).toString().split('\n').filter(line=>line.startsWith('{'))
          .map(JSON.parse).filter(e=>e.event==='policy_decision'&&e.username==='detail-auditor');
        assert(!events.some(e=>e.action==='iam:RevokeRole'));
        const reads=events;
        const actions=reads.map(e=>e.action).sort();
        assert.equal(actions.filter(a=>a===action).length,1);
        assert(!actions.includes(detail));
        return {actions,rpc:new Set(reads.map(e=>e.policy_request_id)).size};
      }
      for(const [collection,action,detail] of [
        ['policies','iam:ListPolicies','iam:GetPolicy'],['groups','iam:ListGroups','iam:GetGroup'],['roles','iam:ListRoles','iam:GetRole']
      ]){
        const one=await measure(collection,action,detail,1),many=await measure(collection,action,detail,15);
        assert.deepEqual(one,many);
        console.log(JSON.stringify({user_detail_collection:collection,rows:[1,15],...many}));
      }
    }
    const listDenyId=await change({kind:'policy',scope,name:'拒绝关联策略列表',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Deny',Action:['iam:ListPolicies','iam:ListGroups','iam:ListRoles'],Resource:'*'}]
    })});
    const listDenyRole=await change({kind:'role',scope,name:'列表拒绝样本',policies:[listDenyId]});
    const listDenyBinding={scope,subject_kind:'user',subject:'detail-auditor',role:listDenyRole};
    await change({kind:'grant',...listDenyBinding});
    await call({collection:'policies',grant:primary.grant},403);
    await call({collection:'groups'},403);
    await call({collection:'roles'},403);
    await request(page,'/api/scoped/catalog-item',{workspace:{scope},kind:'role',id:primary.role});
    await request(page,'/api/scoped/group-item',{scope,group:scope+'/g-24'});
    assert.equal((await call({collection:'policy',grant:primary.grant,policy:scope+'/p-24'})).name,'策略 24');
    await change({kind:'revoke',...listDenyBinding});
    assert.equal((await call({collection:'policies',grant:primary.grant})).items.length,5);
    console.log("Paged role, group and policy rows match the visible fixture IDs; the retired endpoint returns 404.");

    const requests=[];
    page.on('request',r=>requests.push({url:new URL(r.url()).pathname,body:r.postData()}));
    await page.goto(detailHref());
    const section=page.getByTestId('permission-summary');
    await section.getByRole('heading',{name:'测试用户',exact:true}).waitFor();
    const rolePanel=section.getByRole('tabpanel');
    const directRole=rolePanel.getByRole('row').filter({hasText:/用户授权/}).getByRole('link',{name:'角色 00',exact:true});
    await directRole.waitFor();
    const rolePager=rolePanel.getByRole('navigation',{name:'关联角色分页'});
    await rolePager.getByText('30 条 / 页',{exact:true}).waitFor();
    await rolePager.getByText('30 条 / 页',{exact:true}).click();
    await page.getByRole('option',{name:'15 条 / 页',exact:true}).click();
    await rolePager.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();
    await rolePager.getByRole('button',{name:'下一页',exact:true}).click();
    await rolePager.getByText('第 2 页 · 本页 12 条',{exact:true}).waitFor();
    await rolePanel.getByRole('button',{name:'上一页',exact:true}).click();
    await directRole.click();
    await page.waitForURL(u=>u.pathname==='/roles/actions');
    assert.equal(await page.getByRole('dialog').count(),0);
    const roleDetail=page.getByTestId('role-policy-details');
    const linkedTable=roleDetail.getByRole('region',{name:'已关联策略表格'});
    await linkedTable.getByRole('columnheader',{name:'资源名'}).waitFor();
    const linkedPager=roleDetail.getByRole('navigation',{name:'关联策略分页'});
    await linkedPager.getByText('第 1 页 · 本页 25 条',{exact:true}).waitFor();
    await linkedPager.getByText('30 条 / 页',{exact:true}).click();
    await page.getByRole('option',{name:'15 条 / 页',exact:true}).click();
    await linkedPager.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();
    await linkedPager.getByRole('button',{name:'下一页',exact:true}).click();
    await linkedTable.getByRole('link',{name:'查看策略 策略 24',exact:true}).click();
    await page.getByTestId('policy-details').getByRole('heading',{name:'策略 24',exact:true}).waitFor();
    await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-user-policy-detail-paging.png'),animations:'disabled'});
    await page.getByRole('link',{name:'返回角色详情',exact:true}).click();
    await page.getByRole('link',{name:/返回用户权限/}).click();
    await section.getByRole('tab',{name:'用户组',exact:true}).click();
    const groupPanel=section.getByRole('tabpanel');
    await groupPanel.getByRole('link',{name:'用户组 00',exact:true}).waitFor();
    const groupPager=groupPanel.getByRole('navigation',{name:'所属用户组分页'});
    await groupPager.getByText('30 条 / 页',{exact:true}).click();
    await page.getByRole('option',{name:'15 条 / 页',exact:true}).click();
    await groupPager.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();
    await groupPager.getByRole('button',{name:'下一页',exact:true}).click();
    await groupPanel.getByRole('link',{name:'用户组 24',exact:true}).waitFor();
    await groupPanel.getByRole('textbox',{name:'搜索所属用户组',exact:true}).fill('用户组 24');
    await groupPanel.getByText('第 1 页 · 本页 1 条').waitFor();
    assert.equal(new URL(page.url()).searchParams.get('view'),'groups');
    await page.goto(detailHref({source:'user',grant_scope:scope,q:'Ｐ－２４'}));
    await section.getByRole('tabpanel').getByText('第 1 页 · 本页 1 条').waitFor();
    assert.ok(requests.every(r=>r.url!=='/api/scoped/permissions'&&!r.url.startsWith('/api/scoped/catalog/')));
    const intents=requests.filter(r=>r.url===endpoint).map(r=>JSON.parse(r.body).collection);
    assert.ok(intents.includes('roles')&&intents.includes('groups')&&requests.some(r=>r.url==='/api/scoped/catalog-item'));
    const mix=await change({kind:'group',scope,name:'ＧＲＡＮＴＭＩＸ',code:'grant-mix'});
    await change({kind:'group_member',group:mix,user});
    await change({kind:'grant',scope,subject_kind:'group',subject:mix,role:primary.role});
    const overview=await all({collection:'roles',query:'角色 00',limit:1});
    assert.equal(overview.returned.length,4);
    assert.deepEqual(overview.returned.map(r=>r.grant.source_id),[user,...[scope+'/g-01',scope+'/g-24',mix].sort()]);
    assert(overview.returned.every(r=>r.role===primary.role&&r.scope===scope));
    const combined={collection:'roles',query:'grantmix p-23 p-24'};
    const mixedRows=(await call(combined)).items;
    assert.deepEqual(mixedRows.map(r=>r.grant.source_id),[mix]);
    const groupDetail={collection:'policy',grant:mixedRows[0].grant,policy:scope+'/p-24'};
    const directDetail={...groupDetail,grant:primary.grant};
    assert.equal((await call(groupDetail)).name,'策略 24');
    const denial=await change({kind:'policy',scope,name:'隐藏搜索所需的另一条策略',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Deny',Action:'iam:ListPolicies',Resource:'*'}]
    })});
    const denyRole=await change({kind:'role',scope,name:'搜索策略拒绝样本',policies:[denial]});
    await change({kind:'grant',scope,subject_kind:'user',subject:'detail-auditor',role:denyRole});
    assert.deepEqual((await call(combined)).items,[]);
    assert.deepEqual((await all({collection:'roles',query:'角色 00',limit:1})).returned.map(r=>r.grant),
      overview.returned.map(r=>r.grant));
    // Revoke the exact group-to-role binding, not the shared role or direct grant.
    await change({kind:'revoke',scope,subject_kind:'group',subject:mix,role:primary.role});
    await call(groupDetail,403);
    assert.equal((await call(directDetail)).name,'策略 24');
    console.log('User detail source regression: exact direct/group tuples and cursor, NFKC tokens across visible policies, hidden-policy search, and stale group grant fail closed.');
    assert.deepEqual(issues,[]);
    console.log('User detail: role/group/policy lists are backend-paged; whole-scope search, deep-link filters, exact visible policy details, Policy denies, and browser next/prev passed without a full catalogue request.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
