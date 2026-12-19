const {accountPerson}=require('./account-person-fixture.cjs');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const path=require('node:path');
const {writeFileSync}=require('node:fs');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=process.env.ACLOUD_IAM_TEST;
const kube=new URL(home); kube.hostname='kubernetes.acloud.example.test';
const out=process.env.ACLOUD_CONSOLE_OUT;
const account='a/platform',obsi=account+'/obsi',sandbox=account+'/sandbox',other='a/delivery';
const arn=id=>'arn:acloud:kubernetes:::cluster/'+id;
const initialAdmin=process.env.ACLOUD_TEST_ACCESS_BOOTSTRAP==='1'?'admin':'gaoyan';
const accountReader=account+'/cluster-read';
const href=(scope,id='',role='')=>'/api/kubernetes/clusters'+(id?'/'+id:'')+'?'+new URLSearchParams({scope,...(role?{role}:{})});
function policy(effect,actions,resource){return JSON.stringify({
  Version:'2012-10-17',Statement:[{Effect:effect,Action:actions,Resource:resource}]
});}

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+new URL(home).port,bypass:'localhost,127.0.0.1'}});
  try{
    const admin=await browser.newPage({viewport:{width:1360,height:900}});
    const operator=await browser.newPage({viewport:{width:1360,height:900}});
    const viewer=await browser.newPage({viewport:{width:1360,height:900}});
    const guest=await browser.newPage();
    const errors=[];
    for(const page of [admin,operator,viewer,guest])page.on('pageerror',e=>errors.push(e.message));
    const pw=crypto.randomBytes(24).toString('base64url');
    async function login(page,user,password){
      await page.goto(home);
      await page.getByTestId('login-username').fill(user);
      await page.getByLabel('密码',{exact:true}).fill(password);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-kubernetes').waitFor();
    }
    async function request(page,url,method='GET',data,withIntent=true){
      return page.evaluate(async ({url,method,data,withIntent})=>{
        const res=await fetch(url,{method,headers:data===undefined?{}:{
          'Content-Type':'application/json',...(withIntent?{'X-ACloud-Intent':'cluster-mutation'}:{})
        },body:data===undefined?undefined:JSON.stringify(data)});
        return {status:res.status,data:await res.json().catch(()=>null)};
      },{url,method,data,withIntent});
    }
    await login(admin,initialAdmin,process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    let rev=(await request(admin,'/api/session')).data.revision;
    async function write(change){
      const r=await (change.kind==='user'?accountPerson(admin,{expected_revision:rev,change}):request(admin,'/api/scoped/changes','POST',{expected_revision:rev,change}));
      assert.equal(r.status,201,JSON.stringify({kind:change.kind,response:r.data}));
      rev=r.data.revision;
      return r.data.id;
    }
    for(const [code,name] of [['platform','平台账号'],['delivery','独立交付账号']])await write({kind:'account',owner_user:initialAdmin,code,name});
    for(const [code,name] of [['obsi','可观测项目'],['sandbox','演练项目']])await write({kind:'project',account,code,name});
    // Use the actual product write path and generated ARNs for exact policies.
    await admin.goto(new URL('/',kube).href);
    async function register(scope,name){
      const result=await request(admin,href(scope),'POST',{name});
      assert.equal(result.status,201,JSON.stringify({scope,name,response:result.data}));
      const {id,arn:resource,scope:owner,directory_version}=result.data;
      assert.match(id,/^c-[a-f0-9]{32}$/);
      assert.equal(resource,arn(id));
      assert.equal(owner,scope);
      assert.equal(directory_version,0);
      return id;
    }
    const alpha=await register(obsi,'观测集群');
    const beta=await register(sandbox,'演练集群');
    const gamma=await register(other,'其他账号集群');
    assert.equal(new Set([alpha,beta,gamma]).size,3);
    await admin.goto(home);
    if(process.env.ACLOUD_TEST_KUBERNETES_LIFECYCLE==='1'){
      // This project has no IAM dependencies, so a live cluster is the only blocker.
      const retire=other+'/retire';
      const createProject={kind:'project',account:other,code:'retire',name:'工作区关闭验收'};
      const removeProject={kind:'remove_workspace',id:retire};
      await write(createProject);
      await admin.goto(kube.href);
      const old=await register(retire,'删除前必须清理的集群');
      await admin.goto(home);
      const before=rev;
      const occupied=await request(admin,'/api/scoped/changes','POST',{expected_revision:rev,change:removeProject});
      assert.equal(occupied.status,409,JSON.stringify(occupied.data));
      assert.equal((await request(admin,'/api/session')).data.revision,before);
      await admin.goto(kube.href);
      const cleanup=await request(admin,href(retire,old),'DELETE',{version:0});
      assert.equal(cleanup.status,200,JSON.stringify(cleanup.data));
      await admin.goto(home);
      await write(removeProject);
      await write(createProject);
      await admin.goto(kube.href);
      const stale=await request(admin,href(retire,old),'PATCH',{version:1,name:'旧代资源不可变更'});
      assert.equal(stale.status,403,JSON.stringify(stale.data));
      const replacement=await register(retire,'新一代项目的集群');
      assert.notEqual(replacement,old);
      assert.equal((await request(admin,href(retire,replacement),'DELETE',{version:0})).status,200);
      await admin.goto(home);
      await write(removeProject);
      console.log('Kubernetes lifecycle: live cluster blocks IAM deletion, removal permits deletion, and reusing the project name does not restore authorization for an older generation.');
    }
    for(const username of ['directory-operator','directory-viewer']){
      await write({kind:'user',username,name:username,password:pw});
      await write({kind:'grant',scope:'system',subject_kind:'user',subject:username,role:'system/personal-self-service'});
    }
    await write({kind:'add_member',username:'directory-operator',scope:account});
    await write({kind:'add_member',username:'directory-viewer',scope:obsi});
    await write({kind:'group',scope:account,id:'operators',name:'平台运维组'});
    await write({kind:'group_member',group:account+'/operators',user:'directory-operator'});
    async function addRole(scope,id,name,effect,actions,resources,reusable=false){
      await write({kind:'policy',scope,id,name,document_json:policy(effect,actions,resources)});
      await write({kind:'role',scope,id,name,reusable,policies:[scope+'/'+id]});
    }
    await addRole(account,'cluster-read','账号集群只读','Allow','kubernetes:ListClusters',[arn(alpha),arn(beta),arn(gamma)],true);
    await addRole(obsi,'obsi-edit','可观测集群维护','Allow',['kubernetes:UpdateCluster','kubernetes:DeleteCluster'],arn(alpha));
    await addRole(obsi,'obsi-protect','保护观测集群','Deny','kubernetes:DeleteCluster',arn(alpha));
    await addRole(sandbox,'sandbox-delete','演练目录清理','Allow','kubernetes:DeleteCluster',arn(beta));
    const grant=(subject_kind,subject,scope,role)=>write({kind:'grant',subject_kind,subject,scope,role});
    await grant('group',account+'/operators',account,accountReader);
    await grant('user','directory-operator',obsi,obsi+'/obsi-edit');
    await grant('group',account+'/operators',obsi,obsi+'/obsi-protect');
    await grant('group',account+'/operators',sandbox,sandbox+'/sandbox-delete');
    await grant('user','directory-viewer',obsi,accountReader);
    assert.equal((await request(admin,'/api/scoped/kubernetes/authorize','POST',{})).status,404);
    await login(operator,'directory-operator',pw);
    await login(viewer,'directory-viewer',pw);
    await guest.goto(new URL('/',kube).href);
    assert.equal((await request(guest,href(account))).status,401);
    await operator.goto(new URL('/?'+new URLSearchParams({scope:account}),kube).href);
    await viewer.goto(new URL('/?'+new URLSearchParams({scope:obsi}),kube).href);
    await operator.getByTestId('directory-label').waitFor();
    await viewer.getByRole('button',{name:/^观测集群/}).waitFor();
    const op=await request(operator,href(account));
    assert.equal(op.status,200);
    assert(op.data.items.every(i=>!("can_update" in i)&&!("can_delete" in i)));
    assert.deepEqual(op.data.items.map(i=>i.id),[alpha,beta].sort());
    const ro=await request(viewer,href(obsi));
    assert.deepEqual(ro.data.items.map(i=>i.id),[alpha]);
    assert.equal((await request(viewer,href(sandbox))).status,403);
    assert.equal((await request(operator,href(other))).status,403);
    assert.equal((await request(operator,href(account,gamma),'DELETE',{version:0})).status,403);
    assert.equal((await request(operator,href(account,alpha),'DELETE',{version:0})).status,403);
    assert.equal((await request(viewer,href(obsi,alpha),'PATCH',{version:0,name:'不允许改名'})).status,403);
    assert.equal((await request(operator,href(account,alpha),'PATCH',{version:0,name:'缺少请求意图'},false)).status,403);
    assert.equal((await request(operator,href(account,'','a/platform/no-such-role'))).status,403);
    const projectWriter=obsi+'/obsi-edit';
    assert.equal((await request(operator,href(obsi,'',projectWriter))).status,200);
    assert.equal((await request(operator,href(sandbox,'',projectWriter))).status,403);
    const limited=await request(operator,href(account,'',accountReader));
    assert.deepEqual(limited.data.items.map(i=>i.id),[alpha,beta].sort());
    assert.equal((await request(operator,href(account,alpha,accountReader),'PATCH',{version:0,name:'只读角色不能改'})).status,403);

    // A visible Modify action is not an authorization result. Neither opening
    // nor cancelling the editor should call a permission-preview endpoint.
    const editorRequests=[];
    const recordEditorRequest=req=>{
      if(new URL(req.url()).pathname.startsWith('/api/'))editorRequests.push(req.method()+' '+new URL(req.url()).pathname);
    };
    const modify=operator.getByRole('button',{name:'修改 观测集群',exact:true});
    const dialog=operator.getByRole('dialog');
    operator.on('request',recordEditorRequest);
    await modify.click();
    await dialog.getByRole('textbox',{name:'集群名称'}).fill('取消时不应保存');
    await dialog.getByRole('button',{name:'取消',exact:true}).click();
    await dialog.waitFor({state:'hidden'});
    await modify.click();
    await dialog.getByRole('textbox',{name:'集群名称'}).fill('撤销后不应保存');
    await admin.goto(home);
    const editBinding={subject_kind:'user',subject:'directory-operator',scope:obsi,role:projectWriter};
    await write({kind:'revoke',...editBinding});
    assert.deepEqual(editorRequests,[],'opening/cancelling the editor must not send API requests');
    operator.off('request',recordEditorRequest);
    const deniedSave=operator.waitForResponse(r=>r.request().method()==='PATCH'&&new URL(r.url()).pathname==='/api/kubernetes/clusters/'+alpha);
    await dialog.getByRole('button',{name:'保存',exact:true}).click();
    assert.equal((await deniedSave).status(),403,'open dialog must not retain revoked write access');
    await dialog.getByRole('button',{name:'取消',exact:true}).click();
    await dialog.waitFor({state:'hidden'});
    const afterRevoke=await request(operator,href(account));
    assert.equal(afterRevoke.status,200);
    const unchanged=afterRevoke.data.items.find(i=>i.id===alpha);
    assert.equal(unchanged?.name,'观测集群','revoked save must not alter the directory');
    assert.equal(unchanged?.directory_version,0);
    await write({kind:'grant',...editBinding});
    await modify.click();
    await dialog.getByRole('textbox',{name:'集群名称'}).fill('观测集群 · 已更新');
    await dialog.getByRole('textbox',{name:'说明'}).fill('只修改目录，对真实集群没有影响');
    await dialog.getByRole('button',{name:'保存',exact:true}).click();
    await operator.getByRole('button',{name:'修改 观测集群 · 已更新',exact:true}).waitFor();
    assert.equal((await request(operator,href(account,alpha),'PATCH',{version:0,name:'旧版本不能改'})).status,409);
    await operator.screenshot({path:path.join(out,'01-Kubernetes-权限操作.png'),animations:'disabled'});
    await viewer.reload();
    await viewer.getByRole('button',{name:/^观测集群 · 已更新/}).waitFor();
    await viewer.getByRole('button',{name:'修改 观测集群 · 已更新',exact:true}).waitFor();
    await viewer.screenshot({path:path.join(out,'02-Kubernetes-项目只读.png'),animations:'disabled'});

    await operator.getByRole('button',{name:'移除 演练集群',exact:true}).click();
    await operator.getByRole('button',{name:'确定',exact:true}).click();
    await operator.getByText('已从集群目录移除',{exact:true}).waitFor();
    assert.deepEqual((await request(operator,href(account))).data.items.map(i=>i.id),[alpha]);
    assert.equal((await request(operator,href(account,beta),'DELETE',{version:1})).status,404);
    await viewer.getByRole('button',{name:'添加集群',exact:true}).waitFor({state:'hidden'});
    const registration={name:'不应保存'};
    assert.equal((await request(guest,href(obsi),'POST',registration)).status,401);
    assert.equal((await request(viewer,href(obsi),'POST',registration)).status,403);
    assert.equal((await request(viewer,href(other),'POST',registration)).status,403);
    assert.equal((await request(operator,href(account,'',accountReader),'POST',registration)).status,403);
    await addRole(account,'cluster-new-reader','新集群查看','Allow','kubernetes:ListClusters',arn('c-*'),true);
    await grant('user',initialAdmin,account,account+'/cluster-new-reader');
    await admin.goto(new URL('/?'+new URLSearchParams({scope:account}),kube).href);
    assert.equal((await request(admin,href(obsi),'POST',registration,false)).status,403);
    assert.equal((await request(admin,href(obsi),'POST',{name:'  '})).status,400);
    assert.equal((await request(admin,'/api/scoped/kubernetes/register','POST',{})).status,404);
    assert.ok([400,404].includes((await request(admin,'/api/scoped/changes','POST',{expected_revision:rev,change:{
      kind:'register_cluster',scope:obsi,name:'不应通过普通 IAM 接口登记'}})).status));
    await admin.getByRole('button',{name:'添加集群',exact:true}).click();
    const add=admin.getByRole('dialog',{name:'添加集群'});
    await add.getByRole('textbox',{name:'集群名称'}).fill('开发 K3s 集群');
    await add.getByRole('textbox',{name:'说明'}).fill('浏览器添加，默认归属内置项目');
    await admin.screenshot({path:path.join(out,'03-添加集群.png'),animations:'disabled'});
    const addedResponse=admin.waitForResponse(r=>r.request().method()==='POST'&&r.url().includes('/api/kubernetes/clusters?'));
    await add.getByRole('button',{name:'添加',exact:true}).click();
    const added=await addedResponse;
    assert.equal(added.status(),201,await added.text());
    const created=await added.json();
    assert.equal(created.scope,account+'/default');
    assert.match(created.id,/^c-[a-f0-9]{32}$/);
    assert.equal(created.arn,arn(created.id));
    await admin.getByRole('button',{name:/^开发 K3s 集群/}).waitFor();
    await admin.reload();
    await admin.getByRole('button',{name:/^开发 K3s 集群/}).waitFor();
    const defaultList=(await request(admin,href(account+'/default'))).data.items;
    assert.equal(defaultList.find(i=>i.id===created.id).description,'浏览器添加，默认归属内置项目');
    assert.equal((await request(admin,href(obsi))).data.items.some(i=>i.id===created.id),false);
    assert.equal((await request(operator,href(account))).data.items.some(i=>i.id===created.id),false);
    assert.deepEqual(errors,[]);
    writeFileSync(path.join(out,'kubernetes-directory-ids.json'),JSON.stringify({alpha,beta,gamma,created:created.id}));
    console.log('Kubernetes directory: account/group inheritance, project/user grants, explicit Deny, role narrowing, denied cross-account calls, lazy editor, same-session revoke/restore, update/soft-delete and stale overwrite all verified.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
