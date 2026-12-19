const {accountPerson}=require('./account-person-fixture.cjs');
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const path=require('node:path');
const http=require('node:http');
const fs=require('node:fs');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=new URL(process.env.ACLOUD_IAM_TEST);
const host=key=>{const url=new URL(home);url.hostname=key+'.acloud.example.test';return url.origin;};
const out=process.env.ACLOUD_CONSOLE_OUT;
const account='a/detail-fixture',other='a/detail-other',project=account+'/visible',hidden=account+'/hidden';
const post='/account/details-page';
const tabs={users:'用户',projects:'项目',groups:'用户组',roles:'角色',policies:'策略'};
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+home.port,bypass:'localhost,127.0.0.1'}});
  try{
    const [actor,owner,outside]=await Promise.all(Array.from({length:3},()=>browser.newPage({viewport:{width:1350,height:850}})));
    const errors=[];for(const page of [actor,owner,outside]){page.setDefaultTimeout(12000);page.on('pageerror',e=>errors.push(e.message));}
    const password=randomBytes(18).toString('base64url');
    async function login(page,user,pw){
      await page.goto(home.href);
      await page.getByTestId('login-username').fill(user);
      await page.getByLabel('密码',{exact:true}).fill(pw);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
    }
    async function api(page,url,data,status=200,intent=true){
      const response=await page.evaluate(async({url,data,intent})=>{
        const r=await fetch('/api'+url,data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json',
          ...(intent?{'X-ACloud-Intent':'account-admin'}:{})},body:JSON.stringify(data)});
        return {status:r.status,data:await r.json().catch(()=>null)};
      },{url,data,intent});
      assert.equal(response.status,status,JSON.stringify({url,data,response}));return response.data;
    }
    await login(actor,'gaoyan',process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    await actor.goto(host('iam'));
    let revision=(await api(actor,'/session')).revision;
    async function create(change){
      const request={expected_revision:revision,change};
      const response=change.kind==='user'?await accountPerson(actor,request):{status:201,data:await api(actor,'/scoped/changes',request,201)};
      assert.equal(response.status,201,JSON.stringify(response));
      revision=response.data.revision;
      return response.data.id;
    }
    for(const username of ['details-owner','details-viewer-other','details-overlap','details-project-only','details-hidden-only']){
      await create({kind:'user',username,password});
    }
    await create({kind:'account',code:'detail-fixture',name:'研发账号',owner_user:'details-owner'});
    await create({kind:'account',code:'detail-other',name:'外部账号',owner_user:'details-viewer-other'});
    // Fixtures use the same explicit session and tenant bindings as live users.
    for(const [subject,scope] of [['details-owner',account],['details-viewer-other',other]]){
      await create({kind:'grant',scope:'system',subject_kind:'user',subject,role:'system/personal-self-service'});
      await create({kind:'grant',scope,subject_kind:'user',subject,role:'system/builtin-account-admin'});
    }
    for(const [parent,code,name] of [[account,'visible','共享项目'],[account,'hidden','隐藏项目'],[other,'foreign','外部项目']]){
      await create({kind:'project',account:parent,code,name});
    }
    const foreign=other+'/foreign';
    await create({kind:'add_member',scope:project,username:'details-overlap'});
    await create({kind:'add_member',scope:account,username:'details-overlap'});
    await create({kind:'add_member',scope:project,username:'details-project-only'});
    await create({kind:'add_member',scope:hidden,username:'details-hidden-only'});
    async function policy(scope,name,statements=[{Effect:'Allow',Action:'docs:Get',Resource:'*'}],reusable=false){
      return create({kind:'policy',scope,name,document_json:JSON.stringify({Version:'2012-10-17',Statement:statements}),reusable});
    }
    for(const [scope,label] of [[account,'账号'],[project,'项目'],[hidden,'隐藏'],[foreign,'外部']]){
      await create({kind:'group',scope,code:'detail-group',name:label+'用户组'});
      const id=await policy(scope,label+'读取策略');
      await create({kind:'role',scope,name:label+'读取角色',policies:[id]});
    }
    await policy('system','系统共享策略',undefined,true);
    for(let i=0;i<17;i++)await policy(project,'分页策略-'+String(i).padStart(2,'0'));
    const hiddenArn=(await api(actor,'/scoped/projects-page',{account,query:'hidden',limit:15})).items[0].arn;
    const restriction=await policy(account,'范围保护',[{Effect:'Deny',Action:['iam:GetProject','iam:ListUsers','iam:ListGroups','iam:ListRoles','iam:ListPolicies'],Resource:hiddenArn}]);
    const role=await create({kind:'role',scope:account,name:'范围保护',policies:[restriction]});
    await create({kind:'grant',scope:account,subject_kind:'user',subject:'details-owner',role});
    await login(owner,'details-owner',password);
    await login(outside,'details-viewer-other',password);
    await owner.goto(host('account')+'/');await outside.goto(host('account')+'/');
    const q={account,limit:15};
    for(const [tab,label] of Object.entries(tabs)){
      const result=await api(owner,post,{...q,tab});
      assert.equal(result.account.id,account);
      assert(!JSON.stringify(result).includes('外部'));
      assert(!JSON.stringify(result.items).includes('系统共享策略'));
      if(tab!=='projects')assert(!JSON.stringify(result.items).includes('隐藏项目'));
      assert(!JSON.stringify(result.items).includes('隐藏用户组'));
      assert(!JSON.stringify(result.items).includes('隐藏读取'));
      if(tab==='users'){
        assert.equal(result.items.filter(x=>x.username==='details-overlap').length,1);
        assert.equal(result.items.find(x=>x.username==='details-project-only').scope_kind,'project');
        assert(!result.items.some(x=>x.username==='details-hidden-only'));
      }else if(tab==='projects'){
        assert(result.items.some(x=>x.id===project));
        assert(result.items.some(x=>x.id===hidden));
      }else{
        assert(result.items.some(x=>x.scope===account),label);
        assert(result.items.some(x=>x.scope===project),label);
        assert(result.items.every(x=>[account,project].includes(x.scope)),label);
      }
      await api(outside,post,{...q,tab},403);
    }
    const traceMode=process.env.ACLOUD_TEST_ACCOUNT_PROJECT_DEDUP;
    if(traceMode){
      const log=process.env.ACLOUD_CONSOLE_POLICY_LOG;
      const readlog=()=>fs.readFileSync(log,'utf8');
      const postProjects=options=>api(owner,post,{...q,tab:'projects',...options});
      for(let i=0;i<16;i++)await create({kind:'project',account,code:'proof-'+String(i).padStart(2,'0'),name:'项目样本 '+i});
      const trace=async options=>{
        const offset=readlog().length;
        const start=performance.now();
        const result=await postProjects(options);
        const duration=performance.now()-start;
        await new Promise(r=>setTimeout(r,25));
        const events=readlog().slice(offset).split('\n').filter(l=>l.startsWith('{')).map(JSON.parse)
          .filter(e=>e.event==='policy_decision'&&e.username==='details-owner');
        const checks=events.filter(e=>e.action==='iam:GetAccount'&&e.resource===result.account.arn);
        assert.equal(checks.length,traceMode==='before'?2:1,JSON.stringify(events));
        const actions=events.map(e=>e.action);
        assert(actions.includes('iam:ViewAccountConsole'));
        assert.equal(actions.includes('iam:GetProject'),traceMode==='before');
        if(traceMode==='before'){
          assert(actions.includes('iam:ListWorkspace')&&actions.includes('iam:ListOwnWorkspaces'));
        }else{
          assert.equal(actions.filter(a=>a==='iam:ListProjects').length,1);
          assert(!actions.includes('iam:ListWorkspace')&&!actions.includes('iam:ListOwnWorkspaces'));
        }

        return {result,ms:duration,rpc:new Set(events.map(e=>e.policy_request_id)).size,decisions:events.length};
      };
      const measures=[];
      for(let i=0;i<15;i++)measures.push(await trace({query:'研发账号'}));
      const {result:first,rpc,decisions}=measures[0];
      assert(measures.every(x=>x.rpc===rpc&&x.decisions===decisions&&JSON.stringify(x.result)===JSON.stringify(first)));
      assert.equal(first.items[0].id,account+'/default');
      assert.equal(first.items.length,15);
      assert.ok(first.next_cursor);
      const {result:second}=await trace({query:'研发账号',cursor:first.next_cursor});
      const ids=[...first.items,...second.items].map(x=>x.id);
      assert.equal(ids.length,traceMode==='before'?18:19);
      assert.equal(new Set(ids).size,ids.length);
      assert.equal(ids.includes(hidden),traceMode!=='before');
      assert([...first.items,...second.items].every(x=>x.account_name==='研发账号'&&x.parent===account));
      const timings=measures.map(x=>x.ms).sort((a,b)=>a-b);
      console.log(JSON.stringify({case:'account-project-parent-label',mode:traceMode,rpc,decisions,
        rows:ids.length,bytes:Buffer.byteLength(JSON.stringify(first)),p95_ms:+timings[Math.ceil(timings.length*.95)-1].toFixed(2)}));
    }
    // A denied child ListUsers excludes only that child, independently of GetUser.
    const person='asymmetric-scope-member';
    await create({kind:'user',username:person,password});
    const firstChild=account+'/acl-asymmetric-a',secondChild=account+'/acl-asymmetric-b';
    for(const code of ['acl-asymmetric-a','acl-asymmetric-b']){
      await create({kind:'project',account,code,name:code});
    }
    for(const scope of [firstChild,secondChild]){
      await create({kind:'add_member',scope,username:person});
    }
    const usersQ={...q,tab:'users',query:person};
    const userRow=async()=>((await api(owner,post,usersQ)).items);
    const original=(await userRow())[0];
    assert.equal(original.scope_kind,'project');
    const deniedContext=(await api(actor,'/scoped/projects-page',{account,query:'acl-asymmetric-a',limit:15})).items[0].public_id;
    const denyOneProject=await policy(account,'同一人仅在项目 A 拒绝',[{
      Effect:'Deny',Action:'iam:GetUser',Resource:original.arn,Condition:{StringEquals:{'acloud:workspaceproject':deniedContext}}
    }]);
    const asymmetric=await create({kind:'role',scope:account,name:'不跨项目合并拒绝',policies:[denyOneProject]});
    await create({kind:'grant',scope:account,subject_kind:'user',subject:'details-owner',role:asymmetric});
    assert.deepEqual((await userRow()).map(row=>[row.id,row.scope_kind]),[[original.id,'project']]);
    await create({kind:'remove_member',scope:secondChild,user:person});
    assert.deepEqual((await userRow()).map(row=>[row.id,row.scope_kind]),[[original.id,'project']]);
    const firstChildArn=(await api(actor,'/scoped/projects-page',{account,query:'acl-asymmetric-a',limit:15})).items[0].arn;
    const blockedList=await policy(account,'拒绝项目 A 枚举用户',[{Effect:'Deny',Action:'iam:ListUsers',Resource:firstChildArn}]);
    const blockedRole=await create({kind:'role',scope:account,name:'拒绝项目 A 枚举用户',policies:[blockedList]});
    await create({kind:'grant',scope:account,subject_kind:'user',subject:'details-owner',role:blockedRole});
    assert.deepEqual(await userRow(),[]);
    await create({kind:'add_member',scope:account,username:person});
    assert.deepEqual((await userRow()).map(row=>[row.id,row.scope_kind]),[[original.id,'account']]);
    console.log('Account Users: a GetUser denial does not hide a list row; the child ListUsers denial does. Direct account membership restores one account row.');
    const first=await api(owner,post,{...q,tab:'policies'});
    assert.ok(first.next_cursor);
    const second=await api(owner,post,{...q,tab:'policies',cursor:first.next_cursor});
    assert(second.items.every(x=>!first.items.some(a=>a.id===x.id)));
    const later=second.items.find(x=>x.name.startsWith('分页策略-'));
    assert.ok(later);
    assert.equal((await api(owner,post,{...q,tab:'policies',query:'分页策略-16'})).items.length,1);
    await api(owner,post,{...q,tab:'groups',cursor:first.next_cursor},400);
    await api(owner,post,{...q,tab:'policies',cursor:first.next_cursor,query:'changes'},400);
    await api(owner,post,{...q,account:other,tab:'policies'},403);
    await api(owner,post,{...q,account:project,tab:'policies'},403);
    await api(owner,post,{...q,tab:'users'},403,false);
    const observed=[];
    owner.on('request',req=>{if(req.method()==='POST'&&req.url().endsWith('/api'+post))observed.push(req.postDataJSON());});
    const accountNav=owner.getByRole('navigation',{name:'账号工作区'});
    const navLink=accountNav.getByRole('link',{name:'个人用户',exact:true});
    const active=accountNav.getByRole('link',{name:'账号管理',exact:true});
    const decoration=tag=>tag.evaluate(el=>getComputedStyle(el).textDecorationLine);
    assert.equal(await decoration(active),'none');
    assert.equal(await decoration(navLink),'none');
    await navLink.hover();
    assert.equal(await decoration(navLink),'none');
    await active.focus();
    await owner.keyboard.press('Tab');
    assert.equal(await decoration(navLink),'none');
    assert.equal(await navLink.evaluate(el=>el.matches(':focus-visible')),true);
    assert.equal(await active.getAttribute('aria-current'),'page');
    const frame=async page=>page.evaluate(()=>{
      const panel=document.querySelector('.scope-content');
      const sidebar=document.querySelector('.scope-sidebar');
      const box=panel.getBoundingClientRect();
      return [box.x,box.y,getComputedStyle(sidebar).backgroundColor];
    });
    await actor.goto(host('iam')+'/users?account=detail-fixture&project=&role=');
    await actor.getByRole('heading',{name:'用户',exact:true}).waitFor();
    assert.deepEqual(await frame(owner),await frame(actor));
    const accountTable=owner.getByRole('region',{name:'账号列表'});
    const accountRow=accountTable.getByRole('row').filter({hasText:'detail-fixture'});
    const resource=accountRow.getByTestId('account-resource-name');
    assert.match(await resource.textContent(),/^arn:acloud:/);
    await resource.click();
    assert.equal(await owner.getByRole('dialog').count(),0);
    await owner.screenshot({path:path.join(out,'account-iam-visual-list.png'),animations:'disabled'});
    const identityRoute='**/api/account/account-identity';
    const hold=()=>{let release;const ready=new Promise(resolve=>{release=resolve;});return {ready,release};};
    const hit=hold(),releaseIdentity=hold();
    const identityReplies=[];
    async function fixtureIdentity(req){
      // Fetch through the disposable HTTP gateway. APIRequestContext's
      // CONNECT tunnel is not supported by this loopback fixture.
      const u=new URL(req.url()),data=req.postDataBuffer(),sent=await req.allHeaders();
      assert.equal(u.origin,host('account'));
      assert.equal(u.pathname,'/api/account/account-identity');
      assert.equal(req.method(),'POST');
      const headers=Object.fromEntries(['accept','cookie','origin','content-type','x-acloud-intent']
        .filter(name=>sent[name]).map(name=>[name,sent[name]]));
      return new Promise((resolve,reject)=>{
        const read=http.request({host:'127.0.0.1',port:home.port,path:u.pathname,method:'POST',
          headers:{...headers,host:u.host,'content-length':data.length}},res=>{
          const chunks=[];res.on('data',chunk=>chunks.push(chunk));res.on('error',reject);
          res.on('end',()=>{try{resolve({status:res.statusCode,json:JSON.parse(Buffer.concat(chunks))});}catch(e){reject(e);}});
        });
        read.on('error',reject);read.setTimeout(5000,()=>read.destroy(new Error('Identity fixture response timed out')));
        read.end(data);
      });
    }
    const firstIdentity=async route=>{
      const response=await fixtureIdentity(route.request());
      assert.equal(response.status,200);
      identityReplies.push(response.json);
      if(identityReplies.length===1){hit.release();await releaseIdentity.ready;}
      await route.fulfill(response).catch(()=>{}); // Baseline cancels the held browser request.
    };
    await owner.route(identityRoute,firstIdentity);
    const identityRequests=[];
    const captureIdentity=req=>{if(req.url().endsWith('/api/account/account-identity'))identityRequests.push(req.postDataJSON());};
    owner.on('request',captureIdentity);
    try{
      const usersPage=owner.waitForResponse(r=>r.url().endsWith('/api'+post));
      await owner.getByRole('link',{name:'detail-fixture',exact:true}).click();
      await owner.waitForURL('**/accounts/detail/users?account=detail-fixture');
      const [,firstPageResponse]=await Promise.all([hit.ready,usersPage]);
      const firstPage=await firstPageResponse.json();
      assert.equal(firstPage.revision,identityReplies[0].revision);
      // The header name proves the faster list has updated React state
      // while the genuine same-revision identity response is still held.
      await owner.getByRole('heading',{name:'研发账号',exact:true}).waitFor();
      await owner.getByRole('region',{name:'用户列表'}).getByRole('row').filter({hasText:'details-overlap'}).waitFor();
      releaseIdentity.release();
      await owner.getByText(/负责人：.*details-owner/).waitFor();
      assert.deepEqual(identityRequests,[{account}], 'same-revision header should not be requested twice');
    }finally{
      releaseIdentity.release();
      owner.off('request',captureIdentity);
      await owner.unroute(identityRoute,firstIdentity);
    }
    console.log('Account first paint: real same-revision list before identity renders the owner with one identity HTTP request.');

    // Hold a real old identity response while a genuine new revision is
    // installed and returned by the tab. Only the follow-up can show owner.
    const staleRead=hold(),freshRead=hold(),allowTabRead=hold(),allowStale=hold(),allowFresh=hold();
    const serial=[];
    const staleIdentity=async route=>{
      const response=await fixtureIdentity(route.request());
      assert.equal(response.status,200);
      serial.push(response.json.revision);
      const first=serial.length===1;
      (first?staleRead:freshRead).release();
      await (first?allowStale:allowFresh).ready;
      await route.fulfill(response);
    };
    const delayedTab=async route=>{await allowTabRead.ready;await route.continue();};
    await owner.route(identityRoute,staleIdentity);
    await owner.route('**/api'+post,delayedTab);
    try{
      const nextUsers=owner.waitForResponse(r=>r.url().endsWith('/api'+post));
      await owner.reload();
      await staleRead.ready;
      await policy(other,'独立账号版本推进');
      allowTabRead.release();
      const nextPage=await (await nextUsers).json();
      assert.equal(nextPage.revision,revision);
      assert.ok(nextPage.revision>serial[0]);
      await owner.getByRole('region',{name:'用户列表'}).getByRole('row').filter({hasText:'details-overlap'}).waitFor();
      assert.equal(serial.length,1,'the older in-flight read must settle before a follow-up');
      allowStale.release();
      await freshRead.ready;
      assert.equal(await owner.getByText(/负责人：.*details-owner/).count(),0);
      allowFresh.release();
      await owner.getByText(/负责人：.*details-owner/).waitFor();
      assert.deepEqual(serial,[serial[0],nextPage.revision]);
    }finally{
      allowTabRead.release();allowStale.release();allowFresh.release();
      await owner.unroute('**/api'+post,delayedTab);
      await owner.unroute(identityRoute,staleIdentity);
    }
    console.log('Account first paint: an older identity is not rendered and is followed by one current-revision read.');
    if(process.env.ACLOUD_TEST_ACCOUNT_HEADER_ONLY==='1'){
      const accountArn=(await api(owner,post,{...q,tab:'users'})).account.arn;
      const id=await policy(account,'拒绝成员列表但保留账号头部',[
        {Effect:'Deny',Action:'iam:ListUsers',Resource:accountArn},
      ]);
      const reader=await create({kind:'role',scope:account,name:'仅拒绝账号成员列表',policies:[id]});
      await create({kind:'grant',scope:account,subject_kind:'user',subject:'details-owner',role:reader});
      const blockedList=owner.waitForResponse(r=>r.url().endsWith('/api'+post));
      await owner.reload();
      assert.equal((await blockedList).status(),403);
      await owner.getByText(/负责人：.*details-owner/).waitFor();
      await owner.getByRole('region',{name:'用户列表'}).locator('.ac-account-detail-error').waitFor();
      assert.equal(await owner.getByRole('region',{name:'用户列表'}).getByText('details-overlap',{exact:true}).count(),0);
      assert.deepEqual(errors,[]);
      console.log('Account first paint: account identity remains independently authorized when the member collection is denied.');
      return;
    }
    for(const [tab,label] of Object.entries(tabs)){
      await owner.getByRole('tab',{name:label,exact:true}).click();
      await owner.waitForURL('**/accounts/detail/'+tab+'?account=detail-fixture');
      await owner.getByRole('region',{name:label+'列表'}).getByRole('table').waitFor();
    }
    await owner.reload();
    await owner.getByRole('tab',{name:'策略',exact:true,selected:true}).waitFor();
    const table=owner.getByRole('region',{name:'策略列表'});
    await table.getByRole('row').filter({hasText:'分页策略-16'}).waitFor();
    await table.getByRole('combobox',{name:'每页条数'}).click();
    await owner.getByRole('option',{name:'15 条／页',exact:true}).click();
    await table.getByText('第 1 页 · 本页 15 条',{exact:true}).waitFor();
    await table.getByRole('button',{name:'下一页',exact:true}).click();
    await table.getByRole('row').filter({hasText:later.name}).waitFor();
    await table.getByRole('textbox',{name:'搜索策略'}).fill('项目读取策略');
    await table.getByRole('row').filter({hasText:'项目读取策略'}).waitFor();
    await table.getByText('第 1 页 · 本页 1 条',{exact:true}).waitFor();
    assert.ok(observed.every(x=>x.account===account));
    assert.ok(observed.some(x=>x.limit===30));
    assert.ok(observed.some(x=>x.cursor));
    await table.getByRole('textbox',{name:'搜索策略'}).clear();
    await table.getByRole('row').filter({hasText:'账号读取策略'}).waitFor();
    await owner.screenshot({path:path.join(out,'account-details-five-tabs.png'),animations:'disabled'});
    await owner.setViewportSize({width:390,height:844});
    assert.equal(await owner.evaluate(()=>document.documentElement.scrollWidth),390);
    await owner.screenshot({path:path.join(out,'account-iam-visual-mobile.png'),animations:'disabled'});
    await owner.setViewportSize({width:1350,height:850});
    await owner.getByRole('link',{name:'返回账号列表'}).click();
    await owner.getByRole('heading',{name:'账号管理',exact:true}).waitFor();
    await outside.goto(host('account')+'/accounts/detail/roles?account=detail-fixture');
    const alert=outside.getByRole('alert');
    await alert.waitFor();
    assert.equal(await outside.getByRole('heading',{name:'研发账号',exact:true}).count(),0);
    const subject='details-project-only';
    const subjectProjectRead=await policy(project,'成员的项目读取',[{Effect:'Allow',Action:'iam:GetProject',Resource:'*'}]);
    const direct=await create({kind:'role',scope:project,name:'直接授予样本',policies:[subjectProjectRead]});
    const inherited=await create({kind:'role',scope:project,name:'用户组继承样本'});
    const group=await create({kind:'group',scope:project,code:'visible-members',name:'可见项目成员组'});
    const hiddenGroup=await create({kind:'group',scope:hidden,code:'hidden-members',name:'受限项目成员组'});
    await create({kind:'add_member',scope:hidden,username:subject});
    await create({kind:'group_member',group,user:subject});
    await create({kind:'group_member',group:hiddenGroup,user:subject});
    await create({kind:'grant',scope:project,subject_kind:'group',subject:group,role:inherited});
    await create({kind:'grant',scope:project,subject_kind:'user',subject,role:direct});
    const hiddenRole=await create({kind:'role',scope:hidden,name:'受限项目角色'});
    await create({kind:'grant',scope:hidden,subject_kind:'user',subject,role:hiddenRole});
    for(let i=0;i<15;i++){
      const role=await create({kind:'role',scope:project,name:'个人角色分页-'+String(i).padStart(2,'0')});
      await create({kind:'grant',scope:project,subject_kind:'user',subject,role});
    }
    const delegateUser='details-person-observer';
    await create({kind:'user',username:delegateUser,password});
    await create({kind:'grant',scope:'system',subject_kind:'user',subject:delegateUser,role:'system/personal-self-service'});
    const observerPolicy=await policy('system','目录范围观察员',[
      {Effect:'Allow',Action:['iam:ListPersonalUsers','iam:GetUser','iam:ViewAccountConsole','iam:GetAccount','iam:GetProject',
        'iam:ViewMemberPermissions','iam:ListGroups','iam:GetGroup','iam:ListRoles','iam:GetRole'],Resource:'*'},
      {Effect:'Deny',Action:'iam:GetProject',Resource:hiddenArn}
    ]);
    const observerRole=await create({kind:'role',scope:'system',name:'目录范围观察员',policies:[observerPolicy]});
    await create({kind:'grant',scope:'system',subject_kind:'user',subject:delegateUser,role:observerRole});
    const observer=await browser.newPage({viewport:{width:1350,height:850}});
    observer.on('pageerror',e=>errors.push(e.message));observer.setDefaultTimeout(12000);
    await login(observer,delegateUser,password);
    await observer.goto(host('account')+'/users');
    const directory=await api(observer,'/account/users-page',{limit:15,query:'details-'});
    assert.ok(directory.users.some(row=>row.username===delegateUser));
    assert.ok(directory.users.some(row=>row.username===subject));
    assert.ok(directory.users.every(row=>!Object.hasOwn(row,'platform_admin')));
    await api(outside,'/account/users-page',{limit:15,query:subject},403);
    const relations='/account/user-relations-page';
    const query=(tab,extra={})=>({user:subject,tab,page:{limit:15,...extra}});
    const target=directory.users.find(row=>row.username===subject);
    const profileRoute='/account/users-page';
    const profileInput={user:target.id,limit:15};
    const profilePolicyLog=process.env.ACLOUD_CONSOLE_POLICY_LOG;
    await observer.goto(host('account')+'/users?edit='+encodeURIComponent(target.id),{waitUntil:'commit'});
    await observer.getByTestId('form-person').getByRole('textbox',{name:'英文登录名'}).waitFor();
    assert.equal(await observer.getByTestId('form-person').getByRole('textbox',{name:'英文登录名'}).inputValue(),subject);
    const offset=fs.statSync(profilePolicyLog).size;
    const editorProfile=await api(observer,profileRoute,profileInput);
    assert.deepEqual(editorProfile.users.map(row=>row.id),[target.id]);
    const evidence=fs.readFileSync(profilePolicyLog).subarray(offset).toString().split('\n')
      .filter(line=>line.startsWith('{')&&line.endsWith('}')).map(JSON.parse);
    const checks=evidence.filter(event=>event.event==='policy_decision'&&event.username===delegateUser);
    assert.deepEqual(checks.map(x=>x.action).sort(),['iam:GetUser','iam:ListPersonalUsers']);
    const ids=new Set(checks.map(x=>x.policy_request_id));
    assert.equal(ids.size,1);
    assert.equal(evidence.filter(x=>x.event==='http_request'&&x.route==='/v1/scoped/evaluate'&&x.method==='POST'
      &&ids.has(x.policy_request_id)&&x.status===200).length,1);
    const unknownProfile=await api(observer,profileRoute,{user:'no-such-detail-person',limit:15},403);
    assert.deepEqual(await api(observer,profileRoute,{user:subject,limit:15},403),unknownProfile);
    await api(observer,profileRoute,{...profileInput,query:subject},400);
    await api(observer,profileRoute,{...profileInput,after:'a',revision:0},409);
    await observer.goto(host('account')+'/users');
    const unknown=await api(observer,relations,{...query('groups'),user:'no-such-detail-person'},403);
    for(const action of ['iam:ListPersonalUsers','iam:GetUser']){
      const resource=action==='iam:GetUser'?'arn:acloud:iam:::user/'+target.id:'arn:acloud:iam:::workspace/system';
      const rule=await policy('system','入口独立拒绝 '+action,[{Effect:'Deny',Action:action,Resource:resource}]);
      const deniedRole=await create({kind:'role',scope:'system',name:'入口独立拒绝 '+action,policies:[rule]});
      const binding={role:deniedRole,scope:'system',subject_kind:'user',subject:delegateUser};
      await create({kind:'grant',...binding});
      assert.deepEqual(await api(observer,relations,query('roles'),403),unknown);
      assert.deepEqual(await api(observer,relations,query('groups'),403),unknown);
      assert.deepEqual(await api(observer,profileRoute,profileInput,403),unknownProfile);
      if(action==='iam:ListPersonalUsers')await api(observer,profileRoute,{...profileInput,query:subject},403);
      await create({kind:'revoke',...binding});
      assert.ok((await api(observer,relations,query('roles'))).items.length);
    }
    console.log('Personal editor profile: one Policy HTTP, both independent decisions, ID-only lookup, invalid-query and Deny boundaries verified.');

    const exactEditDeny=await policy('system','个人资料提交明确拒绝',[
      {Effect:'Deny',Action:'iam:UpdateUser',Resource:'arn:acloud:iam:::user/'+target.id},
    ]);
    const editDenyRole=await create({kind:'role',scope:'system',name:'个人资料提交明确拒绝',policies:[exactEditDeny]});
    const editDenyBinding={role:editDenyRole,scope:'system',subject_kind:'user',subject:delegateUser};
    await create({kind:'grant',...editDenyBinding});
    const editUrl=host('account')+'/users?edit='+encodeURIComponent(target.id);
    const editor=observer.getByTestId('form-person');
    const changePath='/api/account/changes';
    const submitted=[];
    const trackEdit=req=>{if(new URL(req.url()).pathname===changePath)submitted.push(req.postDataJSON());};
    const personalDecisions=since=>fs.readFileSync(profilePolicyLog).subarray(since).toString().split('\n')
      .filter(line=>line.startsWith('{')&&line.endsWith('}')).map(JSON.parse)
      .filter(row=>row.event==='policy_decision'&&row.username===delegateUser&&row.action==='iam:UpdateUser');
    observer.on('request',trackEdit);
    const beforeCancel=fs.statSync(profilePolicyLog).size;
    await observer.goto(editUrl);
    await editor.getByRole('textbox',{name:'姓名',exact:true}).fill('取消后不能保存');
    await editor.getByRole('link',{name:'取消',exact:true}).click();
    await observer.getByRole('heading',{name:'个人用户',exact:true}).waitFor();
    assert.deepEqual(submitted,[]);
    assert.deepEqual(personalDecisions(beforeCancel),[]);
    await observer.goto(editUrl);
    const nameField=editor.getByRole('textbox',{name:'姓名',exact:true});
    assert.equal(await nameField.inputValue(),target.name);
    await nameField.fill('明确拒绝后不能保存');
    const beforeSubmit=fs.statSync(profilePolicyLog).size;
    const attempt=observer.waitForResponse(r=>new URL(r.url()).pathname===changePath);
    await editor.getByRole('button',{name:'保存',exact:true}).click();
    assert.equal((await attempt).status(),403);
    await observer.getByTestId('personal-user-editor').locator('.arco-alert').waitFor();
    assert.equal(observer.url(),editUrl);
    assert.equal(submitted.length,1);
    assert.equal(submitted[0].change.kind,'edit_person');
    assert.equal(submitted[0].change.user,target.id);
    const writes=personalDecisions(beforeSubmit);
    assert.equal(writes.length,1);
    assert.equal(writes[0].decision,'explicit_deny');
    assert.equal(writes[0].resource,'arn:acloud:iam:::user/'+target.id);
    assert.equal(writes[0].requested_revision,revision);
    const unchanged=await api(observer,profileRoute,profileInput);
    assert.equal(unchanged.revision,revision);
    assert.equal(unchanged.users[0].name,target.name);
    observer.off('request',trackEdit);
    await create({kind:'revoke',...editDenyBinding});
    await observer.goto(host('account')+'/users');
    console.log('Personal profile edit: open and cancel do not check UpdateUser; confirmed write uses current Policy and explicit Deny leaves data unchanged.');

    const firstRoles=await api(observer,relations,query('roles'));
    assert.ok(firstRoles.next_cursor);
    const secondRoles=await api(observer,relations,query('roles',{cursor:firstRoles.next_cursor}));
    const roleRows=[...firstRoles.items,...secondRoles.items];
    assert(roleRows.some(r=>r.id===inherited&&r.source==='group'&&r.source_name==='可见项目成员组'));
    assert(roleRows.some(r=>r.id===direct&&r.source==='user'));
    assert(roleRows.every(r=>r.scope===project));
    assert.equal((await api(observer,relations,query('roles',{query:'可见项目成员组'}))).items.length,1);
    const groupsForPerson=(await api(observer,relations,query('groups'))).items;
    assert.deepEqual(groupsForPerson.map(r=>r.id),[group]);
    const sourceDenied=await policy('system','仅禁止读取角色来源组',[
      {Effect:'Deny',Action:'iam:GetGroup',Resource:groupsForPerson[0].arn}
    ]);
    const sourceDeniedRole=await create({kind:'role',scope:'system',name:'来源组可见性核对',policies:[sourceDenied]});
    const sourceDenyBinding={role:sourceDeniedRole,scope:'system',subject_kind:'user',subject:delegateUser};
    await create({kind:'grant',...sourceDenyBinding});
    assert.deepEqual((await api(observer,relations,query('roles',{query:'可见项目成员组'}))).items,[],
      'ListRoles must not disclose the name of a separately denied source group');
    assert.ok((await api(observer,relations,query('roles',{query:'直接授予样本'}))).items.some(r=>r.id===direct));
    assert.deepEqual((await api(observer,relations,query('groups'))).items.map(r=>r.id),[group]);
    await create({kind:'revoke',...sourceDenyBinding});
    assert.equal((await api(observer,relations,query('roles',{query:'可见项目成员组'}))).items.length,1);
    await api(observer,relations,query('groups',{cursor:firstRoles.next_cursor}),400);
    await api(outside,relations,query('roles'),403);
    await api(owner,relations,query('groups'),403);
    await api(observer,relations,query('roles'),403,false);
    await observer.getByRole('textbox',{name:'搜索个人用户'}).fill(subject);
    await observer.getByRole('link',{name:subject,exact:true}).click();
    await observer.waitForURL('**/users/detail/accounts?user=*');
    await observer.getByRole('heading',{name:subject,exact:true}).waitFor();
    await observer.getByRole('row').filter({hasText:'研发账号'}).getByText('仅项目',{exact:true}).waitFor();
    await observer.getByRole('tab',{name:'角色',exact:true}).click();
    await observer.waitForURL('**/users/detail/roles?user=*');
    await observer.reload();
    await observer.getByRole('tab',{name:'角色',exact:true,selected:true}).waitFor();
    await observer.getByRole('row').filter({hasText:'用户组继承样本'}).getByText('用户组：可见项目成员组',{exact:true}).waitFor();
    await observer.getByRole('row').filter({hasText:'直接授予样本'}).getByText('直接授予',{exact:true}).waitFor();
    assert.equal(await observer.getByText('受限项目角色',{exact:true}).count(),0);
    await observer.screenshot({path:path.join(out,'account-person-relations.png'),animations:'disabled'});
    await observer.getByRole('tab',{name:'用户组',exact:true}).click();
    await observer.getByRole('row').filter({hasText:'可见项目成员组'}).waitFor();
    assert.equal(await observer.getByText('受限项目成员组',{exact:true}).count(),0);
    await observer.getByRole('link',{name:'返回个人用户列表'}).click();
    await observer.getByRole('heading',{name:'个人用户',exact:true}).waitFor();
    const sourcePolicyLog=process.env.ACLOUD_CONSOLE_POLICY_LOG;
    assert.ok(sourcePolicyLog,"this regression requires the real Policy request log");
    const scaleSubject='details-group-scale';
    await create({kind:'user',username:scaleSubject,password});
    await create({kind:'add_member',scope:project,username:scaleSubject});
    const fixtures=[];
    async function addScaleGroup(i) {
      const code='scale-source-'+String(i).padStart(2,'0');
      const id=await create({kind:'group',scope:project,code,name:'规模来源 '+code});
      await create({kind:'group_member',group:id,user:scaleSubject});
      await create({kind:'grant',scope:project,subject_kind:'group',subject:id,role:inherited});
      fixtures.push({id,code});
    }
    const readScale=extra=>api(observer,relations,{user:scaleSubject,tab:'roles',page:{limit:15,...extra}});
    async function measureScale(tab,expected,extra={}) {
      await new Promise(r=>setTimeout(r,100));
      const offset=fs.statSync(sourcePolicyLog).size;
      const result=await api(observer,relations,{user:scaleSubject,tab,page:{limit:15,...extra}});
      assert.equal(result.items.length,expected);
      await new Promise(r=>setTimeout(r,100));
      const events=fs.readFileSync(sourcePolicyLog).subarray(offset).toString().split('\n')
        .filter(line=>line.startsWith('{')&&line.endsWith('}')).map(JSON.parse);
      // Other browser tabs can refresh asynchronously. Correlate the observer's
      // decisions and projection events to actual HTTP requests, not log row count.
      const actorEvents=events.filter(event=>event.username===delegateUser&&event.policy_request_id!=null);
      const requestIds=new Set(actorEvents.map(event=>event.policy_request_id));
      const wire=events.filter(event=>event.event==='http_request'&&event.route==='/v1/scoped/evaluate'
        &&event.method==='POST'&&requestIds.has(event.policy_request_id));
      assert.equal(wire.length,requestIds.size);
      const rowDecisions=actorEvents.filter(event=>event.event==='policy_decision');
      assert.equal(rowDecisions.filter(event=>['iam:getgroup','iam:getrole'].includes(event.action.toLowerCase())).length,0,
        'relationship lists must not evaluate individual group or role rows');
      assert.equal(wire.length,tab==='roles'?3:2);
      const directory=rowDecisions.filter(event=>event.action==='iam:ListPersonalUsers');
      const exact=rowDecisions.filter(event=>event.action==='iam:GetUser');
      assert.equal(directory.length,1);
      assert.equal(exact.length,1);
      assert.equal(directory[0].policy_request_id,exact[0].policy_request_id);
      assert(wire.every(event=>event.status===200));
      const projections=events.filter(event=>event.event==='group_source_projection'&&event.username===delegateUser);
      assert.equal(projections.length,tab==='roles'?1:0);
      assert(projections.every(event=>event.status===200&&event.evaluation_programs===1));
      console.log('Personal '+tab+' list: '+expected+' rows, '+wire.length+' actual Policy HTTP.');
      return {result,requests:wire.length};
    }
    await addScaleGroup(0);
    const oneSource=await measureScale('roles',1);
    const oneGroup=await measureScale('groups',1);
    assert.equal(oneSource.result.items[0].source_id,fixtures[0].id);
    assert.equal(oneSource.result.next_cursor,null);
    for(let i=1;i<16;i++)await addScaleGroup(i);
    const sixteenSources=await measureScale('roles',15);
    const sixteenGroups=await measureScale('groups',15);
    assert.ok(sixteenSources.result.next_cursor);
    assert.ok(sixteenGroups.result.next_cursor);
    const remainingRoles=await measureScale('roles',1,{cursor:sixteenSources.result.next_cursor});
    const remainingGroups=await measureScale('groups',1,{cursor:sixteenGroups.result.next_cursor});
    assert.equal(remainingRoles.result.next_cursor,null);
    assert.equal(remainingGroups.result.next_cursor,null);
    const actual=[...sixteenSources.result.items,...remainingRoles.result.items];
    assert.deepEqual(actual.map(x=>x.source_id).sort(),fixtures.map(x=>x.id).sort());
    assert.deepEqual([...sixteenGroups.result.items,...remainingGroups.result.items].map(x=>x.id).sort(),
      fixtures.map(x=>x.id).sort());
    assert.equal(sixteenSources.requests,oneSource.requests);
    assert.equal(sixteenGroups.requests,oneGroup.requests);
    const byId=new Map(fixtures.map(f=>[f.id,f]));
    const denyId=actual[3].source_id;
    const denyFixture=byId.get(denyId);
    const grouped=(await api(observer,relations,{user:scaleSubject,tab:'groups',page:{limit:30}})).items;
    const deniedGroup=grouped.find(r=>r.id===denyId);
    assert.ok(deniedGroup);
    const perSourceDeny=await policy('system','来源规模测试明确拒绝',[
      {Effect:'Deny',Action:'iam:GetGroup',Resource:deniedGroup.arn}
    ]);
    const perSourceRole=await create({kind:'role',scope:'system',name:'来源规模测试拒绝',policies:[perSourceDeny]});
    const perSourceGrant={role:perSourceRole,scope:'system',subject_kind:'user',subject:delegateUser};
    await create({kind:'grant',...perSourceGrant});
    const filtered=await readScale();
    assert.equal(filtered.items.length,15);
    assert.equal(filtered.next_cursor,null);
    assert(!filtered.items.some(r=>r.source_id===denyId));
    assert.deepEqual((await readScale({query:denyFixture.code})).items,[]);
    await create({kind:'revoke',...perSourceGrant});
    assert.equal((await readScale({query:denyFixture.code})).items[0].source_id,denyId);
    const inspectedProjectArn=(await api(actor,'/scoped/projects-page',{account,query:'visible',limit:15})).items
      .find(row=>row.id===project)?.arn;
    assert.ok(inspectedProjectArn);
    const listRoleDeny=await policy('system','来源项目角色列表拒绝',[
      {Effect:'Deny',Action:'iam:ListRoles',Resource:inspectedProjectArn},
    ]);
    const listRoleDenyRole=await create({kind:'role',scope:'system',name:'来源项目角色列表拒绝',policies:[listRoleDeny]});
    const listRoleDenyGrant={role:listRoleDenyRole,scope:'system',subject_kind:'user',subject:delegateUser};
    await create({kind:'grant',...listRoleDenyGrant});
    assert.deepEqual((await readScale()).items,[]);
    assert.deepEqual((await api(observer,relations,{user:scaleSubject,tab:'groups',page:{limit:30}})).items.map(row=>row.id).sort(),
      fixtures.map(row=>row.id).sort());
    await create({kind:'revoke',...listRoleDenyGrant});
    assert.deepEqual((await readScale()).items.map(row=>row.source_id),sixteenSources.result.items.map(row=>row.source_id));
    console.log('Matched project proof: ListRoles Deny leaves group discovery intact, and removal restores the original role page.');
    // An account-owned source can grant a project role. That source's
    // owner must not accidentally borrow the project scope's proof.
    await create({kind:'add_member',scope:account,username:scaleSubject});
    const accountSource=await create({kind:'group',scope:account,code:'scale-account-source',name:'跨范围来源'});
    await create({kind:'group_member',group:accountSource,user:scaleSubject});
    await create({kind:'grant',scope:project,subject_kind:'group',subject:accountSource,role:inherited});
    const mixed=async()=>readScale({query:'跨范围来源'});
    const mixedVisible=await mixed();
    assert.deepEqual(mixedVisible.items.map(row=>[row.source_id,row.scope]),[[accountSource,project]]);
    const mixedGroup=(await api(observer,relations,{user:scaleSubject,tab:'groups',page:{limit:30,query:'跨范围来源'}})).items[0];
    assert.equal(mixedGroup.id,accountSource);
    assert.equal(mixedGroup.scope,account);
    const crossScopePolicy=await policy('system','拒绝账号来源但保留项目范围',[
      {Effect:'Deny',Action:'iam:GetGroup',Resource:mixedGroup.arn},
    ]);
    const crossScopeRole=await create({kind:'role',scope:'system',name:'独立账号来源检查',policies:[crossScopePolicy]});
    const crossScopeBinding={role:crossScopeRole,scope:'system',subject_kind:'user',subject:delegateUser};
    await create({kind:'grant',...crossScopeBinding});
    assert.deepEqual((await mixed()).items,[]);
    assert.deepEqual((await readScale({query:denyFixture.code})).items.map(row=>row.source_id),[denyId]);
    await create({kind:'revoke',...crossScopeBinding});
    assert.deepEqual((await mixed()).items.map(row=>row.source_id),[accountSource]);
    console.log('Unmatched scope proof: account source and project grant remain independent.');

    console.log('Group source collection: 1 vs 16 inherited groups, '+oneSource.requests+' vs '+sixteenSources.requests+
      ' Policy RPCs, no named GetGroup checks; exact deny hides the row before pagination and revoke restores it.');
    console.log('Personal details: account, direct and inherited roles and groups; paged, refreshable, scope-hidden and denied cases verified.');
    if(traceMode){
      const accountArn=(await api(owner,post,{...q,tab:'projects'})).account.arn;
      const standaloneRolePolicy=await policy(account,'仅项目选择器读取',[{Effect:'Allow',Action:'iam:GetProject',Resource:'*'}]);
      const standaloneRole=await create({kind:'role',scope:account,name:'仅项目选择器读取',policies:[standaloneRolePolicy]});
      await create({kind:'grant',scope:account,subject_kind:'user',subject:'details-owner',role:standaloneRole});
      await owner.goto(host('iam')+'/users');
      const picker={account,active_role:{account,role:standaloneRole},limit:15};
      const limited=await api(owner,'/scoped/projects-page',{...picker,query:'visible'});
      assert(limited.items.some(x=>x.id===project&&x.account_name===null));
      assert.deepEqual((await api(owner,'/scoped/projects-page',{...picker,query:'研发账号'})).items,[]);
      await owner.goto(host('account')+'/');
      const denyParent=await policy(account,'精确拒绝账号元数据',[{Effect:'Deny',Action:'iam:GetAccount',Resource:accountArn}]);
      const denyParentRole=await create({kind:'role',scope:account,name:'精确拒绝账号元数据',policies:[denyParent]});
      await create({kind:'grant',scope:account,subject_kind:'user',subject:'details-owner',role:denyParentRole});
      await api(owner,post,{...q,tab:'projects'},403);
      console.log('Parent-read boundary verified: exact denial blocks Account Projects; standalone selected-role picker does not reuse the account label grant.');
    }
    if(!traceMode){
      const accountArn=(await api(owner,post,{...q,tab:'users'})).account.arn;
      await actor.goto(host('iam')+'/users');
      const projectArn=(await api(actor,'/scoped/projects-page',{account,query:'visible',limit:15})).items[0].arn;
      const denyForOwner=async(name,action,resource,scope=account)=>{
        const id=await policy(scope,name,[{Effect:'Deny',Action:action,Resource:resource}]);
        const role=await create({kind:'role',scope,name,policies:[id]});
        const binding={scope,subject_kind:'user',subject:'details-owner',role};
        await create({kind:'grant',...binding});
        return binding;
      };
      await denyForOwner('拒绝工作区目录但保留成员读取','iam:ListWorkspace','*');
      const allowed=await api(owner,post,{...q,tab:'users'});
      assert.equal(allowed.items.filter(x=>x.username==='details-overlap').length,1);
      assert(allowed.items.some(x=>x.username==='details-project-only'&&x.scope_kind==='project'));
      assert(!allowed.items.some(x=>x.username==='details-hidden-only'));
      await owner.goto(host('account')+'/accounts/detail/users?account=detail-fixture');
      const usersPanel=owner.getByRole('region',{name:'用户列表',exact:true});
      await usersPanel.getByRole('row').filter({hasText:'details-project-only'}).waitFor();
      const childDeny=await denyForOwner('拒绝列出该项目成员','iam:ListUsers',projectArn);
      const childDenied=await api(owner,post,{...q,tab:'users'});
      assert(!childDenied.items.some(x=>x.username==='details-project-only'));
      assert.equal(childDenied.items.filter(x=>x.username==='details-overlap').length,1);
      await create({kind:'revoke',...childDeny});
      assert((await api(owner,post,{...q,tab:'users'})).items.some(x=>x.username==='details-project-only'));
      await denyForOwner('拒绝个人工作区切换器','iam:ListOwnWorkspaces','*','system');
      await owner.goto(host('iam')+'/users');
      await api(owner,'/scoped/projects-page',{account,limit:15},403);
      await owner.goto(host('account')+'/accounts/detail/projects?account=detail-fixture');
      const projectsPanel=owner.getByRole('region',{name:'项目列表',exact:true});
      await projectsPanel.getByRole('row').filter({hasText:'共享项目'}).waitFor();
      await projectsPanel.getByText('隐藏项目',{exact:true}).waitFor();
      const allowedProjects=await api(owner,post,{...q,tab:'projects'});
      assert(allowedProjects.items.some(row=>row.id===project));
      assert(allowedProjects.items.some(row=>row.id===hidden));
      for(const [tab,list,get,label] of [
        ['groups','iam:ListGroups','iam:GetGroup','用户组'],
        ['roles','iam:ListRoles','iam:GetRole','角色'],
        ['policies','iam:ListPolicies','iam:GetPolicy','策略'],
      ]){
        await owner.getByRole('tab',{name:label,exact:true}).click();
        const panel=owner.getByRole('region',{name:label+'列表',exact:true});
        await panel.getByRole('row').filter({hasText:'共享项目'}).first().waitFor();
        const read=()=>api(owner,post,{...q,tab});
        const initial=await read();
        const fromProject=initial.items.find(row=>row.scope===project);
        assert(fromProject&&initial.items.some(row=>row.scope===account));
        const singleDeny=await denyForOwner('拒绝读取单条'+label,get,fromProject.arn);
        assert((await api(owner,post,{...q,tab,query:fromProject.name})).items.some(row=>row.id===fromProject.id));
        await create({kind:'revoke',...singleDeny});
        const childDeny=await denyForOwner('拒绝列出项目'+label,list,projectArn);
        const filtered=await read();
        assert(filtered.items.length>0&&filtered.items.every(row=>row.scope===account));
        await create({kind:'revoke',...childDeny});
        const listDeny=await denyForOwner('拒绝列出账号'+label,list,accountArn);
        await api(owner,post,{...q,tab},403);
        await api(owner,post,{...q,tab:'users'});
        await create({kind:'revoke',...listDeny});
        assert((await api(owner,post,{...q,tab,query:fromProject.name})).items.some(row=>row.id===fromProject.id));
      }
      console.log('Account Groups, Roles and Policies: browser tabs under workspace Deny, exact account and child list Deny, individual object Deny does not filter lists, and same-session recovery verified.');
      await owner.getByRole('tab',{name:'项目',exact:true}).click();
      const projectListDeny=await denyForOwner('拒绝账号项目列表','iam:ListProjects',accountArn);
      await api(owner,post,{...q,tab:'projects'},403);
      await api(owner,post,{...q,tab:'users'});
      await create({kind:'revoke',...projectListDeny});
      await api(owner,post,{...q,tab:'projects'});
      console.log('Account Projects tab: ListProjects alone authorizes project rows, independently of GetProject and workspace list permissions.');
      await denyForOwner('拒绝列出该账号成员','iam:ListUsers',accountArn);
      await api(owner,post,{...q,tab:'users'},403);
      console.log('Account Users tab: menu denial does not block exact reads; project ListUsers Deny removes only its rows, and account ListUsers Deny blocks the entire tab.');
    }
    // Cross the 32-event window more than once: exact project groups and
    // account-owned groups which grant into a second project share the page.
    const secondProject=account+'/acl-asymmetric-a';
    const secondRole=await create({kind:'role',scope:secondProject,name:'跨项目来源角色'});
    const expected=new Map(fixtures.map(row=>[row.id,{scope:project,role:inherited}]));
    expected.set(accountSource,{scope:project,role:inherited});
    for(let i=0;i<31;i++){
      const code='mixed-source-'+String(i).padStart(2,'0');
      const sourceScope=i%3===0?account:i%3===1?secondProject:project;
      const scope=i%3===2?project:secondProject;
      const role=scope===project?inherited:secondRole;
      const group=await create({kind:'group',scope:sourceScope,code,name:'混合来源 '+code});
      await create({kind:'group_member',group,user:scaleSubject});
      await create({kind:'grant',scope,subject_kind:'group',subject:group,role});
      expected.set(group,{scope,role});
    }
    const sorted=[...expected.keys()].sort();
    assert.equal(sorted.length,48);
    const pageTuple=page=>page.items.map(row=>[row.source_id,row.scope,row.id]);
    const tuples=ids=>ids.map(id=>[id,expected.get(id).scope,expected.get(id).role]);
    async function collectMixed(ids,{cursor,revision:required}={}){
      const counts=[];
      for(let offset=0;offset<ids.length;offset+=15){
        const page=await readScale(cursor?{cursor}:{});
        assert.equal(page.revision,required);
        assert.deepEqual(pageTuple(page),tuples(ids.slice(offset,offset+15)));
        assert.equal(Boolean(page.next_cursor),offset+15<ids.length);
        counts.push(page.items.length);
        cursor=page.next_cursor;
      }
      return counts;
    }
    const firstMixed=await readScale();
    assert.deepEqual(pageTuple(firstMixed),tuples(sorted.slice(0,15)));
    assert.deepEqual(await collectMixed(sorted,{revision}),[15,15,15,3]);
    const afterFirst=sorted.slice(15);
    const specific=afterFirst.find(id=>expected.get(id).scope===project);
    assert.ok(specific);
    const groupList=await api(observer,relations,{user:scaleSubject,tab:'groups',page:{limit:50}});
    assert.equal(groupList.items.length,48);
    const exactRow=groupList.items.find(row=>row.id===specific);
    assert.ok(exactRow?.arn);
    const secondProjectArn=(await api(actor,'/scoped/projects-page',{account,query:'acl-asymmetric-a',limit:15})).items
      .find(row=>row.id===secondProject)?.arn;
    assert.ok(secondProjectArn);
    const mixedDeny=await policy('system','混合分页拒绝',[
      {Effect:'Deny',Action:'iam:GetGroup',Resource:exactRow.arn},
      {Effect:'Deny',Action:'iam:ListRoles',Resource:secondProjectArn},
    ]);
    const mixedDenyRole=await create({kind:'role',scope:'system',name:'混合分页拒绝',policies:[mixedDeny]});
    const mixedBinding={role:mixedDenyRole,scope:'system',subject_kind:'user',subject:delegateUser};
    await create({kind:'grant',...mixedBinding});
    const readable=id=>id!==specific&&expected.get(id).scope!==secondProject;
    const reduced=sorted.filter(readable);
    assert.ok(reduced.length>15&&reduced.length<sorted.length);
    await collectMixed(reduced,{revision});
    await collectMixed(afterFirst.filter(readable),{cursor:firstMixed.next_cursor,revision});
    const stillGroups=await api(observer,relations,{user:scaleSubject,tab:'groups',page:{limit:50}});
    assert.deepEqual(stillGroups.items.map(row=>row.id).sort(),sorted);
    await create({kind:'revoke',...mixedBinding});
    assert.deepEqual(await collectMixed(afterFirst,{cursor:firstMixed.next_cursor,revision}),[15,15,3]);
    await collectMixed(sorted,{revision});
    console.log('Mixed role sources: 48 groups across account and two projects, four pages, independent source/project Deny and old-cursor recovery in the same session.');
    assert.deepEqual(errors,[]);
    console.log('Account detail: five tabs, exact requested account and authorized projects, one row per user, server cursor/search, refresh, and cross-account/hidden project denial verified.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
