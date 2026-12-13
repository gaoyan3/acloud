const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const {accountPerson}=require('./account-person-fixture.cjs');
const home=new URL(process.env.ACLOUD_IAM_TEST);
const iam=new URL(home);iam.hostname='iam.acloud.example.test';
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+home.port,bypass:'localhost,127.0.0.1'}});
  try {
    const actor=await browser.newPage(),reader=await browser.newPage();
    const api=(page,url,data)=>page.evaluate(async({url,data})=>{
      const rsp=await fetch(url,data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
      return {status:rsp.status,data:await rsp.json()};
    },{url,data});
    async function login(page,username,password){
      await page.goto(home.href);
      await page.getByTestId('login-username').fill(username);
      await page.getByLabel('密码',{exact:true}).fill(password);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
    }
    await login(actor,'gaoyan',process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    let revision=(await api(actor,'/api/session')).data.revision;
    async function change(change){
      const args={expected_revision:revision,change};
      const rsp=await (change.kind==='user'?accountPerson(actor,args):api(actor,'/api/scoped/changes',args));
      assert.equal(rsp.status,201,JSON.stringify(rsp.data));
      revision=rsp.data.revision;
      return rsp.data.id;
    }
    const account='a/group-alias-fixture',scope=account+'/example';
    await change({kind:'account',owner_user:'gaoyan',code:'group-alias-fixture',name:'组别名'});
    await change({kind:'project',account,code:'example',name:'别名项目'});
    const password=randomBytes(24).toString('base64url');
    const subject=await change({kind:'user',username:'alias-reader',name:'别名读取者',password});
    await change({kind:'add_member',username:'alias-reader',scope});
    const group=await change({kind:'group',scope,id:'legacy',name:'批量别名验证'});
    const raw=await api(actor,'/api/scoped/groups-page',{scope,limit:15});
    const oldArn=raw.data.items.find(r=>r.id===group)?.arn;
    assert.ok(oldArn);
    await change({kind:'edit_group',group,name:'批量别名验证',code:'visible-alias'});
    const current=await api(actor,'/api/scoped/groups-page',{scope,limit:15,query:'visible-alias'});
    const newArn=current.data.items.find(r=>r.id===group)?.arn;
    assert.ok(newArn&&newArn!==oldArn);
    const policy=async(name,Statement)=>change({kind:'policy',scope,name,
      document_json:JSON.stringify({Version:'2012-10-17',Statement})});
    const allow=await policy('旧 ARN 可读',{Effect:'Allow',Action:'iam:GetGroup',Resource:oldArn});
    const deny=await policy('新 ARN 拒绝',{Effect:'Deny',Action:'iam:GetGroup',Resource:newArn});
    const complements=await policy('不可通过不同拼写获取排除资源',[oldArn,newArn].map(NotResource=>
      ({Effect:'Allow',Action:'iam:GetGroup',NotResource})));
    const role=await change({kind:'role',scope,name:'组别名验证角色',policies:[allow]});
    await change({kind:'grant',scope,subject_kind:'user',subject,role});
    await login(reader,'alias-reader',password);
    await reader.goto(iam.origin+'/groups');
    const listed=async()=>{
      const rsp=await api(reader,'/api/scoped/groups-page',{scope,limit:15,query:'visible-alias',active_role:{account,role}});
      assert.equal(rsp.status,200,JSON.stringify(rsp.data));
      return rsp.data.items.some(row=>row.arn===newArn);
    };
    assert.equal(await listed(),true,'legacy Allow proves access after rename');
    await change({kind:'role_policies',role,policies:[allow,deny]});
    assert.equal(await listed(),false,'explicit Deny on any alias wins');
    await change({kind:'role_policies',role,policies:[complements]});
    assert.equal(await listed(),false,'NotResource cannot be laundered through aliases');
    console.log('IAM batched group aliases: legacy Allow, Deny precedence, and NotResource complement safety verified.');
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
