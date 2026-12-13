const {accountPerson}=require('./account-person-fixture.cjs');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=process.env.ACLOUD_IAM_TEST;
const iam=new URL(home);iam.hostname='iam.acloud.example.test';
const out=process.env.ACLOUD_CONSOLE_OUT;
const acct='a/platform',obsi=acct+'/obsi',sand=acct+'/sandbox',other='a/delivery';
const allowDocs=JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Allow',Action:'docs:Get',Resource:'*'}]});

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+new URL(home).port,bypass:'localhost,127.0.0.1'}});
  try{
    const admin=await browser.newPage({viewport:{width:1360,height:860}});
    const guest=await browser.newPage({viewport:{width:1360,height:860}});
    const pw=crypto.randomBytes(24).toString('base64url');
    const errors=[];
    for(const p of [admin,guest])p.on('pageerror',e=>errors.push(e.message));
    async function login(page,user,password){
      await page.goto(home);
      await page.getByTestId('login-username').fill(user);
      await page.getByLabel('密码',{exact:true}).fill(password);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
    }
    const api=(page,url,data)=>page.evaluate(async({url,data})=>{
      const r=await fetch('/api'+url,data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
      return {status:r.status,data:await r.json()};
    },{url,data});
    await login(admin,'gaoyan',process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    let version=(await api(admin,'/session')).data.revision;
    async function write(change){
      const r=await (change.kind==='user'?accountPerson(admin,{expected_revision:version,change}):api(admin,'/scoped/changes',{expected_revision:version,change}));
      assert.equal(r.status,201,JSON.stringify({change:change.kind,body:r.data}));
      version=r.data.revision;
      return r.data.id;
    }
    await write({kind:'account',owner_user:'gaoyan',code:'platform',name:'平台'});
    await write({kind:'account',owner_user:'gaoyan',code:'delivery',name:'交付'});
    await write({kind:'project',account:acct,code:'obsi',name:'可观测'});
    await write({kind:'project',account:acct,code:'sandbox',name:'演练'});
    const sid=await write({kind:'user',username:'iam-auditor',name:'目录审阅员',password:pw});
    await write({kind:'add_member',username:'iam-auditor',scope:acct});
    await write({kind:'add_member',username:'iam-auditor',scope:other});
    await write({kind:'grant',scope:'system',subject_kind:'user',subject:sid,role:'system/personal-self-service'});
    const navigationPolicy=await write({kind:'policy',scope:acct,name:'目录入口权限',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:{Effect:'Allow',Action:['iam:GetAccount','iam:GetProject','iam:ListWorkspace'],Resource:'*'},
    })});
    const navigationRole=await write({kind:'role',scope:acct,name:'目录入口角色',policies:[navigationPolicy]});
    await write({kind:'grant',scope:acct,subject_kind:'user',subject:sid,role:navigationRole});
    for(const scope of [obsi,sand,other]){
      await write({kind:'policy',scope,id:'legacy-docs',name:'保留的旧策略',document_json:allowDocs});
      await write({kind:'role',scope,id:'inspect',name:scope===obsi?'观测只读角色':'不应显示的角色',policies:[scope+'/legacy-docs']});
    }
    await write({kind:'role',scope:obsi,id:'blocked',name:'明确拒绝的角色',policies:[obsi+'/legacy-docs']});
    const namedGroup=await write({kind:'group',scope:obsi,code:'obsi-readers',name:'观测用户组'});
    await write({kind:'group',scope:obsi,id:'12',name:'存量测试组'});
    const generated=await write({kind:'policy',scope:obsi,name:'新版自动 ID 策略',document_json:allowDocs});
    assert.match(generated,/\/p_[0-9a-f]{32}$/);
    async function ok(page,route,body,status=200){
      const result=await api(page,route,body);
      assert.equal(result.status,status,JSON.stringify(result.data));
      return result.data;
    }
    const workspaces=new Map();
    for(const scope of [acct,obsi,sand,other]){
      const {selected}=await ok(admin,'/scoped/workspace-context',{product:'iam',scope});
      assert.equal(selected?.id,scope);
      workspaces.set(scope,selected);
    }
    const id=scope=>workspaces.get(scope).public_id;
    const arn=(scope,kind,leaf)=>'arn:acloud:iam::'+id(scope===other?other:acct)+':'+(scope===other?'':'project/'+id(scope)+'/')+kind+'/'+leaf;
    assert.equal(workspaces.get(acct).arn,'arn:acloud:iam::'+id(acct)+':account/'+id(acct));
    assert.equal(workspaces.get(obsi).arn,'arn:acloud:iam::'+id(acct)+':project/'+id(obsi));
    const item=async(scope,kind,id)=>(await ok(admin,'/scoped/catalog-item',{workspace:{scope},kind,id})).item;
    async function groupItem(scope,id){
      const {items,next_cursor}=await ok(admin,'/scoped/groups-page',{scope,limit:15,project_only:true});
      assert.equal(next_cursor,null);
      const [matching]=items.filter(row=>row.id===id);
      assert.ok(matching,id);
      return matching;
    }
    const list=async(page,scope,kind,all_projects=false)=>{
      const data=await ok(page,'/scoped/catalog-page',{workspace:{scope,all_projects},kind,limit:15});
      assert.equal(data.next_cursor,null);
      return data.items;
    };
    const targetArn=arn(obsi,'role','inspect');
    const blockedArn=arn(obsi,'role','blocked');
    const targetPolicy=arn(obsi,'policy','legacy-docs');
    const otherArn=arn(other,'role','inspect');
    const forgedArn=targetArn.replace(id(acct),id(other));
    const broad='arn:acloud:iam::'+id(acct)+':project/*/role/*';
    assert.equal((await item(obsi,'role',obsi+'/inspect')).arn,targetArn);
    const ownGroup=await groupItem(obsi,namedGroup);
    assert.equal(ownGroup.name,'观测用户组');
    assert.equal(ownGroup.id,namedGroup);
    assert.equal(ownGroup.arn,arn(obsi,'group','obsi-readers'));
    const oldArn=arn(obsi,'group','12'),newArn=arn(obsi,'group','legacy-operators');
    assert.equal((await groupItem(obsi,obsi+'/12')).arn,oldArn);
    const badCode=await api(admin,'/scoped/changes',{expected_revision:version,
      change:{kind:'edit_group',group:obsi+'/12',name:'不会修改',code:'obsi-readers'}});
    assert.equal(badCode.status,409);
    await write({kind:'edit_group',group:obsi+'/12',name:'存量运维组',code:'legacy-operators',description:'旧 ARN 兼容'});
    await write({kind:'edit_group',group:obsi+'/12',name:'存量运维组（已更新显示名）',description:'只改显示名称'});
    assert.equal((await groupItem(obsi,obsi+'/12')).arn,newArn);
    assert.match((await item(obsi,'policy',generated)).arn,/\/policy\/p_[0-9a-f]{32}$/);
    const readAsAdmin=(scope,arn)=>api(admin,'/scoped/identity/read',{scope,arn});
    assert.equal((await readAsAdmin(acct,workspaces.get(acct).arn)).status,200);
    assert.equal((await readAsAdmin(obsi,workspaces.get(obsi).arn)).status,200);
    assert.equal((await readAsAdmin('system','arn:acloud:iam:::user/'+sid)).status,200);
    assert.equal((await readAsAdmin(obsi,ownGroup.arn)).status,200);
    assert.equal((await readAsAdmin(obsi,oldArn)).data.id,obsi+'/12');
    assert.equal((await readAsAdmin(obsi,newArn)).data.id,obsi+'/12');

    await write({kind:'policy',scope:acct,id:'iam-audit',name:'项目审阅策略',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[
        {Effect:'Allow',Action:'iam:GetRole',Resource:broad},
        {Effect:'Allow',Action:'iam:GetPolicy',Resource:targetPolicy,
          Condition:{StringEquals:{'acloud:workspaceproject':id(obsi)}}},
        {Effect:'Deny',Action:'iam:GetRole',Resource:blockedArn},
      ],
    })});
    const permissionRole=await write({kind:'role',scope:acct,name:'项目审阅',reusable:true,policies:[acct+'/iam-audit']});
    await write({kind:'grant',scope:obsi,subject_kind:'user',subject:sid,role:permissionRole});
    await login(guest,'iam-auditor',pw);
    await guest.goto(new URL('/roles?'+new URLSearchParams({scope:obsi}),iam).href);
    assert.deepEqual((await list(guest,obsi,'role')).map(r=>r.arn),[targetArn]);
    assert.deepEqual((await list(guest,obsi,'policy')).map(r=>r.arn),[targetPolicy]);
    assert.deepEqual((await ok(guest,'/scoped/groups-page',{scope:obsi,limit:15})).items,[]);
    await ok(guest,'/scoped/workspace-members-page',{scope:obsi,limit:15},403);
    assert.deepEqual((await list(guest,acct,'role',true)).map(r=>[r.view,r.arn]),[[obsi,targetArn]]);
    assert.deepEqual(await list(guest,sand,'role'),[]);
    await ok(guest,'/scoped/catalog-page',{workspace:{scope:other},kind:'role',limit:15},403);
    const read=(scope,arn)=>api(guest,'/scoped/identity/read',{scope,arn});
    assert.equal((await read(obsi,targetArn)).status,200);
    assert.equal((await read(obsi,targetPolicy)).data.document,allowDocs);
    assert.equal((await read(obsi,blockedArn)).status,403);
    assert.equal((await read(obsi,forgedArn)).status,403);
    assert.equal((await read(other,otherArn)).status,403);
    assert.equal((await read(sand,arn(sand,'role','inspect'))).status,403);
    assert.equal((await read(obsi,'arn:acloud:iam:::project/'+id(obsi)+'/role/inspect')).status,400);
    assert.equal((await read(obsi,broad)).status,400);
    const escalate=await api(guest,'/scoped/changes',{expected_revision:version,change:{kind:'role_policies',role:obsi+'/inspect',policies:[]}});
    assert.equal(escalate.status,403);

    const visible=guest.getByRole('row').filter({hasText:'观测只读角色'});
    const resource=visible.getByTestId('iam-resource-name');
    assert.equal(await resource.textContent(),targetArn);
    await resource.click();
    assert.equal(await guest.getByRole('dialog').count(),0);
    await guest.screenshot({path:path.join(out,'01-IAM-按策略查看角色和资源名.png'),animations:'disabled'});
    await guest.getByRole('button',{name:'新建角色',exact:true}).waitFor();

    await write({kind:'edit_workspace',id:obsi,name:'观测平台',description:'只改显示名'});
    assert.equal((await item(obsi,'role',obsi+'/inspect')).arn,targetArn);
    await write({kind:'revoke',scope:obsi,subject_kind:'user',subject:sid,role:permissionRole});
    assert.equal((await read(obsi,targetArn)).status,403);
    assert.deepEqual(await list(guest,obsi,'role'),[]);
    const oldAllow=await write({kind:'policy',scope:obsi,name:'旧用户组权限',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:{Effect:'Allow',Action:'iam:GetGroup',Resource:oldArn},
    })});
    const namedDeny=await write({kind:'policy',scope:obsi,name:'拒绝新名',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:{Effect:'Deny',Action:'iam:GetGroup',Resource:newArn},
    })});
    const legacyRole=await write({kind:'role',scope:obsi,name:'存量组审阅角色',policies:[oldAllow]});
    await write({kind:'grant',scope:obsi,subject_kind:'user',subject:sid,role:legacyRole});
    assert.equal((await read(obsi,oldArn)).status,200);
    assert.equal((await read(obsi,newArn)).status,200);
    await write({kind:'role_policies',role:legacyRole,policies:[oldAllow,namedDeny]});
    assert.equal((await read(obsi,oldArn)).status,403);
    assert.equal((await read(obsi,newArn)).status,403);
    const complements=await write({kind:'policy',scope:obsi,name:'不能借别名绕过排除',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[oldArn,newArn].map(NotResource=>({Effect:'Allow',Action:'iam:GetGroup',NotResource})),
    })});
    await write({kind:'role_policies',role:legacyRole,policies:[complements]});
    assert.equal((await read(obsi,oldArn)).status,403);
    assert.equal((await read(obsi,newArn)).status,403);
    assert.deepEqual(errors,[]);
    console.log('IAM names: stable public numbers and old IDs, role/policy filtering, explicit Deny, exact lookup, forged owner, cross-project/account, read-only and revocation passed.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
