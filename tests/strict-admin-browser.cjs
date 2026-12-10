const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=process.env.ACLOUD_IAM_TEST;
const host=name=>{const url=new URL(home);url.hostname=name+'.acloud.example.test';return url.origin;};
const ordinary='admin';
const legacy='a/legacy';
const system='system';
const pw=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
(async()=>{
  const b=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+new URL(home).port,bypass:'localhost,127.0.0.1'}});
  try{
    async function login(name){
      const page=await b.newPage({viewport:{width:1360,height:860}});
      await page.goto(home);
      await page.getByTestId('login-username').fill(name);
      await page.getByLabel('密码',{exact:true}).fill(pw);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
      await page.goto(host('iam')+'/');
      return page;
    }
    async function api(page,url,payload){
      return page.evaluate(async({url,payload})=>{
        const r=await fetch('/api'+url,payload===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
        return {status:r.status,data:await r.json().catch(()=>null)};
      },{url,payload});
    }
    const owner=await login(ordinary);
    const root=await login('gaoyan');
    let rev=(await api(root,'/session')).data.revision;
    async function change(page,op,expected=201){
      const got=await api(page,'/scoped/changes',{expected_revision:rev,change:op});
      assert.equal(got.status,expected,JSON.stringify({op,got}));
      if(expected===201)rev=got.data.revision;
      else assert.equal((await api(root,'/session')).data.revision,rev);
      return got.data;
    }
    const project=(code)=>({kind:'project',code,account:legacy});
    const account=code=>({kind:'account',code,owner_user:'gaoyan'});
    const grant=(mode,role,scope=system)=>({kind:mode,scope,role,subject_kind:'user',subject:ordinary});
    const initial=(await api(owner,'/session')).data;
    assert.equal(initial.user.username,'admin');
    assert.equal(initial.user.platform_admin,false);
    assert.equal(initial.scopes.find(s=>s.id===legacy).can_manage,false);
    await change(owner,account('flag-bypass'),403);
    await change(owner,project('owner-bypass'),403);
    await change(root,{kind:'role',scope:system,id:'empty-admin',name:'无策略角色'});
    await change(root,grant('grant','system/empty-admin'));
    await change(owner,account('no-policy'),403);

    await change(root,grant('grant','system/builtin-account-admin',legacy));
    await change(owner,project('with-account-role'));
    assert.equal((await api(owner,'/session')).data.scopes.find(s=>s.id===legacy).can_manage,true);
    await change(root,grant('revoke','system/builtin-account-admin',legacy));
    await change(owner,project('account-role-revoked'),403);

    await change(root,grant('grant','system/platform-admin'));
    assert.equal((await api(owner,'/session')).data.user.platform_admin,true);
    await change(owner,account('with-system-role'));
    const deny=(await change(root,{kind:'policy',scope:system,name:'禁止创建账号',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Deny',Action:'iam:CreateAccount',Resource:'*'}]})})).id;
    const role=(await change(root,{kind:'role',scope:system,name:'账号创建拒绝',policies:[deny]})).id;
    await change(root,grant('grant',role));
    await change(owner,account('deny-admin'),403);
    await change(root,grant('revoke',role));
    await change(root,grant('revoke','system/platform-admin'));
    await change(owner,account('after-revoke'),403);
    assert.equal((await api(owner,'/session')).data.user.platform_admin,false);
    await owner.goto(host('account')+'/');
    await owner.getByRole('heading',{name:'没有账号管理权限'}).waitFor();
    assert.equal((await api(owner,'/account/profile')).status,403);
    await owner.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'01-admin撤销角色后无账号管理权限.png'),animations:'disabled'});
    console.log('Strict admin: username, stale flags, owner metadata and empty role do not Allow; real system/account role Allows; explicit Deny and revocation take effect in same session');
  }finally{await b.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
