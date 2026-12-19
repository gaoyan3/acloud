const {urlScope}=require('./workspace-url-fixture.cjs');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const {accountPerson}=require('./account-person-fixture.cjs');

const home=process.env.ACLOUD_IAM_TEST;
const iam=new URL(home);iam.hostname='iam.acloud.example.test';
const dns=new URL(home);dns.hostname='dns.acloud.example.test';
const scope='a/infra/default',other='a/foreign/default';
const uri=(tail='',workspace=scope)=>'/api/dns/zones'+tail+'?'+new URLSearchParams({scope:workspace});

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+new URL(home).port,bypass:'localhost,127.0.0.1'}});
  try{
    const admin=await browser.newPage({viewport:{width:1380,height:860}});
    const viewer=await browser.newPage();
    const errors=[];
    for(const page of [admin,viewer]){page.setDefaultTimeout(12000);page.on('pageerror',e=>errors.push(e.message));}
    async function req(page,url,method='GET',data,intent=true){
      return page.evaluate(async({url,method,data,intent})=>{
        const r=await fetch(url,{method,headers:data===undefined?{}:{
          'Content-Type':'application/json',...(intent?{'X-ACloud-Intent':'dns-mutation'}:{}),
        },body:data===undefined?undefined:JSON.stringify(data)});
        return {status:r.status,data:await r.json().catch(()=>null)};
      },{url,method,data,intent});
    }
    async function cancelWithoutRequest(button,title){
      const requests=[];
      const track=req=>{
        const url=new URL(req.url());
        if(url.pathname.startsWith('/api/'))requests.push(req.method()+' '+url.pathname);
      };
      admin.on('request',track);
      try{
        await button.click();
        const dialog=admin.getByRole('dialog',{name:title,exact:true});
        await dialog.getByRole('button',{name:'取消',exact:true}).click();
        await dialog.waitFor({state:'hidden'});
        assert.deepEqual(requests,[],title+'：打开和取消不应请求 API');
      }finally{admin.off('request',track);}
    }
    async function login(page,user,pw){
      await page.goto(home);
      await page.getByTestId('login-username').fill(user);
      await page.getByLabel('密码',{exact:true}).fill(pw);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-iam').waitFor();
    }
    const password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
    const seeded=process.env.ACLOUD_TEST_ACCESS_BOOTSTRAP==='1';
    const adminName=seeded?'admin':'gaoyan';
    await login(admin,adminName,password);
    await admin.goto(iam.href);
    let revision=(await req(admin,'/api/session')).data.revision;
    async function write(change){
      const data={expected_revision:revision,change};
      const got=await (change.kind==='user'?accountPerson(admin,data):req(admin,'/api/scoped/changes','POST',data));
      assert.equal(got.status,201,JSON.stringify(got));
      revision=got.data.revision;
      if(change.kind==='user'){
        // Login is granted deliberately and is independent of DNS access.
        await write({kind:'grant',scope:'system',subject_kind:'user',subject:change.username,
          role:'system/personal-self-service'});
      }
    }
    await write({kind:'account',code:'infra',name:'基础设施',owner_user:adminName});
    await write({kind:'account',code:'foreign',name:'隔离账号',owner_user:adminName});
    await write({kind:'user',username:'dns-view-only',name:'普通成员',password});
    await write({kind:'add_member',scope,username:'dns-view-only'});
    await viewer.goto(dns.href);
    assert.equal((await req(viewer,uri())).status,401);
    await login(viewer,'dns-view-only',password);
    await viewer.getByTestId('home-dns').waitFor();
    await viewer.goto(dns.href);
    assert.equal((await req(viewer,uri())).status,403);
    await admin.goto(home);
    await admin.getByTestId('home-dns').waitFor();
    await admin.goto(dns.href+'?'+new URLSearchParams({scope}));
    const available=await req(admin,'/api/dns/profile?'+new URLSearchParams({scope}));
    assert.equal(available.status,200,JSON.stringify(available));
    assert.equal(available.data.current?.id,scope,JSON.stringify(available));
    await cancelWithoutRequest(admin.getByTestId('dns-zone-add'),'添加域名');
    await admin.getByTestId('dns-zone-add').click();
    await admin.getByTestId('dns-zone-name').fill('Demo.Internal.');
    await admin.getByTestId('dns-zone-description').fill('内网演示，仅写数据库');
    await admin.getByTestId('dns-zone-save').click();
    await admin.getByRole('button',{name:'查看记录 demo.internal',exact:true}).waitFor();
    const zone=(await req(admin,uri())).data.items[0];
    assert.equal(zone.name,'demo.internal');
    assert.equal(zone.scope,scope);
    assert.equal((await req(admin,uri('',other))).data.items.length,0);
    assert.equal((await req(admin,uri('/'+zone.id+'/records',other))).status,404);
    assert.equal((await req(admin,uri(),'POST',{name:'demo.internal'})).status,409);
    assert.equal((await req(admin,uri(),'POST',{name:'missing-intent.internal'},false)).status,403);
    const zonePath=uri('/'+zone.id);
    assert.equal((await req(admin,zonePath,'PATCH',{description:'已编辑说明',version:1})).status,200);
    assert.equal((await req(admin,zonePath,'PATCH',{description:'不能覆盖',version:1})).status,409);
    await cancelWithoutRequest(admin.getByRole('button',{name:'编辑域名 demo.internal',exact:true}),'编辑域名');
    await cancelWithoutRequest(admin.getByRole('button',{name:'删除域名 demo.internal',exact:true}),'删除域名');
    await admin.getByRole('button',{name:'查看记录 demo.internal',exact:true}).click();
    await cancelWithoutRequest(admin.getByTestId('dns-record-add'),'添加记录');
    await admin.getByTestId('dns-record-add').click();
    await admin.getByTestId('dns-record-name').fill('api');
    await admin.getByTestId('dns-record-value').fill('192.0.2.25');
    await admin.getByTestId('dns-record-save').click();
    await admin.getByRole('button',{name:'编辑记录 api',exact:true}).waitFor();
    await cancelWithoutRequest(admin.getByRole('button',{name:'编辑记录 api',exact:true}),'编辑记录');
    await cancelWithoutRequest(admin.getByRole('button',{name:'删除记录 api',exact:true}),'删除记录');
    console.log('DNS dialog budget: six create/edit/delete dialogs, zero API requests on open/cancel');
    const records='/'+zone.id+'/records';
    const a=(await req(admin,uri(records))).data.items[0];
    assert.equal(a.value,'192.0.2.25');
    assert.equal((await req(admin,uri(records),'POST',{name:'api',type:'A',value:'::1',ttl:300})).status,400);
    assert.equal((await req(admin,uri(records),'POST',{name:'api',type:'CNAME',value:'other.internal.',ttl:300})).status,409);
    assert.equal((await req(admin,uri(records),'POST',{name:'api',type:'A',value:'192.0.2.25',ttl:a.ttl})).status,409);
    assert.equal((await req(admin,uri(records),'POST',{name:'api',type:'A',value:'192.0.2.26',ttl:a.ttl+1})).status,409);
    assert.equal((await req(admin,zonePath,'DELETE',{version:2})).status,409);

    await admin.getByRole('button',{name:'编辑记录 api',exact:true}).click();
    await admin.getByTestId('dns-record-value').fill('192.0.2.30');
    await admin.getByTestId('dns-record-save').click();
    await admin.getByText('192.0.2.30',{exact:true}).waitFor();
    await admin.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'DNS-记录管理.png'),animations:'disabled'});
    assert.equal((await req(admin,uri(records+'/'+a.id),'DELETE',{version:1})).status,409);
    await admin.getByRole('button',{name:'删除记录 api',exact:true}).click();
    await admin.getByTestId('dns-delete-confirm').click();
    await admin.getByRole('button',{name:'编辑记录 api',exact:true}).waitFor({state:'hidden'});
    assert.equal((await req(admin,uri(records))).data.items.length,0);
    await admin.getByRole('button',{name:'返回域名列表',exact:true}).click();
    await admin.getByRole('button',{name:'删除域名 demo.internal',exact:true}).click();
    await admin.getByTestId('dns-delete-confirm').click();
    await admin.getByRole('button',{name:'查看记录 demo.internal',exact:true}).waitFor({state:'hidden'});
    const persist=await req(admin,uri(),'POST',{name:'persist.internal',description:'重启验证'});
    assert.equal(persist.status,201);
    const mx=await req(admin,uri('/'+persist.data.id+'/records'),'POST',{
      name:'@',type:'MX',value:'Mail.Persist.Internal',ttl:600,priority:10,
    });
    assert.equal(mx.status,201);
    assert.equal(mx.data.value,'mail.persist.internal.');
    assert.equal(mx.data.priority,10);
    await admin.goto(iam.href);
    revision=(await req(admin,'/api/session')).data.revision;
    if(seeded){
      await write({kind:'grant',subject_kind:'user',subject:'dns-view-only',role:'system/dns-reader',scope});
      assert.equal((await req(viewer,uri())).status,200);
      assert.equal((await req(viewer,uri('',other))).status,403);
      assert.equal((await req(viewer,uri(),'POST',{name:'read-only.internal'})).status,403);
      await viewer.goto(dns.href+'?'+new URLSearchParams({scope,role:'system/dns-reader'}));
      await viewer.getByRole('button',{name:'查看记录 persist.internal'}).waitFor();
      assert.equal(await viewer.getByTestId('dns-zone-add').isEnabled(),true);
      await write({kind:'grant',subject_kind:'user',subject:'dns-view-only',role:'system/dns-record-operator',scope});
      const persistedRecords='/'+persist.data.id+'/records';
      const draft={name:'ops',type:'A',value:'192.0.2.33',ttl:300};
      const onlyReader=uri(persistedRecords)+'&role='+encodeURIComponent('system/dns-reader');
      assert.equal((await req(viewer,onlyReader,'POST',draft)).status,403);
      const added=await req(viewer,uri(persistedRecords),'POST',draft);
      assert.equal(added.status,201);
      assert.equal((await req(viewer,uri(persistedRecords+'/'+added.data.id),'DELETE',{version:1})).status,204);
      assert.equal((await req(viewer,uri(),'POST',{name:'records-only.internal'})).status,403);
      await write({kind:'add_member',scope:'a/infra',username:'dns-view-only'});
      await write({kind:'grant',subject_kind:'user',subject:'dns-view-only',role:'system/dns-admin',scope:'a/infra'});
      assert.equal((await req(viewer,uri('','a/infra'),'POST',{name:'account-level.internal'})).status,201);
      const inherited=await req(viewer,uri(),'POST',{name:'project-level.internal'});
      assert.equal(inherited.status,201);
      assert.equal((await req(viewer,uri('/'+inherited.data.id),'DELETE',{version:1})).status,204);
      assert.equal((await req(viewer,uri('',other),'POST',{name:'cross-account.internal'})).status,403);
      // Same identity can reach the foreign project, but its DNS administrator
      // role in infra must not authorize operations there.
      await write({kind:'add_member',scope:other,username:'dns-view-only'});
      assert.equal((await req(viewer,uri('',other),'POST',{name:'cross-account.internal'})).status,403);
      const futureTarget='arn:jaco:docs:::bucket/dns-bootstrap/future';
      await write({kind:'resource',scope,id:futureTarget,name:'Future DNS action fixture',resource_type:'object'});
      await viewer.goto(iam.href);
      for(const [role,expected] of [['system/dns-admin','allow'],['system/dns-reader','implicit_deny']]){
        const result=await req(viewer,'/api/scoped/check','POST',{
          action:'dns:FixtureFutureRead',resources:[futureTarget],active_role:{account:'a/infra',role},
        });
        assert.equal(result.status,200,JSON.stringify(result));
        assert.equal(result.data.checks[0].decision,expected,JSON.stringify(result));
      }
      const forbiddenGroup=await req(viewer,'/api/scoped/changes','POST',{
        expected_revision:revision, active_role:{account:'a/infra',role:'system/dns-admin'},
        change:{kind:'group',scope,code:'dns-is-not-iam',name:'DNS only'},
      });
      assert.equal(forbiddenGroup.status,403,JSON.stringify(forbiddenGroup));
      await viewer.goto(dns.href);
      await write({kind:'policy',scope,id:'block-record-write',name:'禁止新增记录',document_json:JSON.stringify({
        Version:'2012-10-17',Statement:[{Effect:'Deny',Action:'dns:CreateRecord',Resource:'*'}],
      })});
      await write({kind:'role',scope,id:'block-record-write',name:'限制角色',policies:[scope+'/block-record-write']});
      await write({kind:'grant',subject_kind:'user',subject:'dns-view-only',role:scope+'/block-record-write',scope});
      const onlyOperator=uri(persistedRecords)+'&role='+encodeURIComponent('system/dns-record-operator');
      assert.equal((await req(viewer,onlyOperator,'POST',draft)).status,403);
      assert.equal((await req(viewer,uri(persistedRecords),'POST',draft)).status,403);
      await write({kind:'revoke',subject_kind:'user',subject:'dns-view-only',role:scope+'/block-record-write',scope});
      await write({kind:'revoke',subject_kind:'user',subject:'dns-view-only',role:'system/dns-admin',scope:'a/infra'});
      await write({kind:'remove_member',scope:'a/infra',user:'dns-view-only'});
      console.log('DNS seeded roles: reader, record operator, selected-role isolation, account inheritance and other-account denial');
    }
    if(process.env.ACLOUD_TEST_UNIFIED==='1'){
    // Same project membership; only the role policy differs.
    const names={writer:'dns-domain-editor',reader:'dns-domain-reader'};
    const loginPassword=require('node:crypto').randomBytes(24).toString('base64url');
    for(const [level,username] of Object.entries(names)){
      const label=level==='writer'?'DNS 域名编辑员':'DNS 域名只读员';
      await write({kind:'user',username,name:label,password:loginPassword});
      await write({kind:'add_member',scope,username});
      const id='dns-domain-'+level;
      const actions=level==='writer'?['dns:ListZones','dns:CreateZone','dns:UpdateZone','dns:ListRecords','dns:UpdateRecord']:['dns:ListZones'];
      await write({kind:'policy',scope,id,name:label,document_json:JSON.stringify({
        Version:'2012-10-17',Statement:[{Effect:'Allow',Action:actions,Resource:'*'}]
      })});
      await write({kind:'role',scope,id,name:label,policies:[scope+'/'+id]});
      await write({kind:'grant',subject_kind:'user',subject:username,role:scope+'/'+id,scope});
    }
    await write({kind:'grant',subject_kind:'user',subject:names.writer,role:scope+'/dns-domain-reader',scope});
    const editor=await browser.newPage({viewport:{width:1380,height:860}});
    const reader=await browser.newPage({viewport:{width:1380,height:860}});
    const url=dns.href+'?'+new URLSearchParams({scope});
    await Promise.all([login(editor,names.writer,loginPassword),login(reader,names.reader,loginPassword)]);
    await editor.goto(url);
    await reader.goto(url);
    const out=process.env.ACLOUD_CONSOLE_OUT;
    const name='dns-auth-demo.internal';
    const note='已通过 DNS 域名编辑员修改';
    const rolePicker=editor.getByTestId('role-choice');
    async function switchRole(label,id){
      await rolePicker.click();
      await editor.getByRole('option',{name:label,exact:true}).click();
      await editor.waitForURL(u=>u.searchParams.get('role')===id);
    }
    const restrictedRole=scope+'/dns-domain-reader';
    await switchRole('DNS 域名只读员',restrictedRole);
    await editor.getByRole('button',{name:'查看记录 persist.internal'}).waitFor();
    await editor.getByTestId('dns-zone-add').click();
    await editor.getByTestId('dns-zone-name').fill('selected-role-denied.internal');
    const deniedWrite=editor.waitForResponse(r=>r.url().includes('/api/dns/zones?')&&r.request().method()==='POST');
    await editor.getByTestId('dns-zone-save').click();
    const deniedResponse=await deniedWrite;
    assert.equal(deniedResponse.status(),403);
    assert.equal(new URL(deniedResponse.url()).searchParams.get('role'),restrictedRole);
    await editor.reload();
    await editor.waitForURL(u=>u.searchParams.get('role')===restrictedRole);
    await editor.getByRole('button',{name:'查看记录 persist.internal'}).waitFor();
    await switchRole('全部角色（默认）','');
    await editor.getByTestId('dns-zone-add').click();
    await editor.getByTestId('dns-zone-name').fill(name);
    await editor.getByTestId('dns-zone-description').fill('创建时的备注');
    const createResponse=editor.waitForResponse(r=>r.url().includes('/api/dns/zones?')&&r.request().method()==='POST');
    await editor.getByTestId('dns-zone-save').click();
    const created=await createResponse;
    assert.equal(created.status(),201);
    const target=await created.json();
    assert.equal(target.version,1);
    await editor.getByRole('button',{name:'编辑域名 '+name,exact:true}).waitFor();
    await editor.screenshot({path:path.join(out,'01-DNS编辑员创建域名成功.png'),animations:'disabled'});
    await editor.getByRole('button',{name:'编辑域名 '+name,exact:true}).click();
    assert.equal(await editor.getByTestId('dns-zone-name').isDisabled(),true);
    await editor.getByTestId('dns-zone-description').fill(note);
    const editResponse=editor.waitForResponse(r=>r.url().includes('/api/dns/zones/'+target.id)&&r.request().method()==='PATCH');
    await editor.getByTestId('dns-zone-save').click();
    const edited=await editResponse;
    assert.equal(edited.status(),200);
    assert.equal((await edited.json()).version,2);
    await editor.getByText(note,{exact:true}).waitFor();
    await editor.screenshot({path:path.join(out,'02-DNS编辑员修改备注成功.png'),animations:'disabled'});

    await reader.reload();
    await reader.getByRole('button',{name:'编辑域名 '+name,exact:true}).waitFor();
    assert.equal(await reader.getByTestId('dns-zone-add').isEnabled(),true);
    assert.equal(await reader.getByRole('button',{name:'编辑域名 '+name,exact:true}).isEnabled(),true);
    const deniedCreate=await req(reader,uri(),'POST',{name:'dns-unauthorized.internal',description:'此记录不应存在'});
    await reader.getByRole('button',{name:'编辑域名 '+name,exact:true}).click();
    const forbiddenEdit=reader.getByRole('dialog',{name:'编辑域名',exact:true});
    await forbiddenEdit.getByTestId('dns-zone-description').fill('此修改不应生效');
    const readOnlySave=reader.waitForResponse(r=>r.request().method()==='PATCH'&&new URL(r.url()).pathname==='/api/dns/zones/'+target.id);
    await forbiddenEdit.getByTestId('dns-zone-save').click();
    const editDenied=await readOnlySave;
    await forbiddenEdit.getByRole('alert').first().waitFor();
    const deniedEdit={status:editDenied.status(),data:await editDenied.json()};
    await forbiddenEdit.getByRole('button',{name:'取消',exact:true}).click();
    await forbiddenEdit.waitFor({state:'hidden'});
    assert.deepEqual([deniedCreate.status,deniedEdit.status],[403,403]);
    const check=await req(reader,uri());
    assert.equal(check.status,200);
    assert.equal(check.data.items.find(z=>z.id===target.id).version,2);
    assert.equal(check.data.items.find(z=>z.id===target.id).description,note);
    assert.equal(check.data.items.some(z=>z.name==='dns-unauthorized.internal'),false);
    await reader.evaluate(({deniedCreate,deniedEdit})=>{
      const box=document.createElement('aside');
      box.style.cssText='position:fixed;bottom:28px;right:28px;z-index:2147483647;max-width:510px;background:#fff;border:1px solid #d6dee9;border-left:5px solid #d04c45;border-radius:12px;box-shadow:0 8px 34px #22304026;color:#172740;padding:18px 22px;font:15px/1.7 system-ui';
      const title=document.createElement('strong');title.textContent='测试注释：DNS 后端的真实响应';box.append(title);
      for(const [name,result] of [['添加域名 · POST',deniedCreate],['修改备注 · PATCH',deniedEdit]]){
        const row=document.createElement('div');
        row.textContent=name+' → HTTP '+result.status+' · '+result.data.error;
        box.append(row);
      }
      document.body.append(box);
    },{deniedCreate,deniedEdit});
    await reader.screenshot({path:path.join(out,'03-DNS只读员查看与写入被拒绝.png'),animations:'disabled'});
    require('node:fs').writeFileSync(path.join(out,'dns-auth-results.json'),JSON.stringify({
      scope, editor:{create:created.status(),edit:edited.status()},reader:{list:check.status,create:deniedCreate.status,edit:deniedEdit.status},
      domain:check.data.items.find(z=>z.id===target.id)
    },null,2));
    const zoneList=(await req(editor,uri())).data.items;
    const exactZone=zoneList.find(z=>z.id===target.id).arn;
    const exactRecord=(await req(editor,uri('/'+persist.data.id+'/records'))).data.items[0].arn;
    assert.match(exactZone,/\/zone\/[a-f0-9]{32}$/);
    assert.match(exactRecord,/\/record\/[a-f0-9]{32}$/);
    await write({kind:'policy',scope,id:'dns-exact-object-deny',name:'只拒绝指定域名和记录',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[
        {Effect:'Deny',Action:['dns:ListZones','dns:UpdateZone'],Resource:exactZone},
        {Effect:'Deny',Action:['dns:ListRecords','dns:UpdateRecord'],Resource:exactRecord}
      ]
    })});
    await write({kind:'role',scope,id:'dns-object-deny',name:'DNS 对象拒绝',policies:[scope+'/dns-exact-object-deny']});
    await write({kind:'grant',subject_kind:'user',subject:names.writer,role:scope+'/dns-object-deny',scope});
    assert(!(await req(editor,uri())).data.items.some(z=>z.id===target.id));
    assert((await req(editor,uri())).data.items.some(z=>z.id===persist.data.id));
    if(process.env.ACLOUD_TEST_DNS_PAGING==='1'){
      const hiddenParent=await req(editor,uri('/'+target.id+'/records'));
      assert.equal(hiddenParent.status,200);
      assert.equal(hiddenParent.data.zone_name,null);
      assert.equal((await req(editor,uri('/'+persist.data.id+'/records'))).data.zone_name,'persist.internal');
    }
    assert.equal((await req(editor,uri('/'+target.id),'PATCH',{description:'禁止改这一个域名',version:2})).status,403);
    assert.equal((await req(editor,uri('/'+persist.data.id),'PATCH',{description:'同项目另一域名仍可修改',version:1})).status,200);
    assert.deepEqual((await req(editor,uri('/'+persist.data.id+'/records'))).data.items,[]);
    assert.equal((await req(editor,uri('/'+persist.data.id+'/records/'+mx.data.id),'PATCH',{
      name:'@',type:'MX',value:'changed.internal.',ttl:600,priority:10,version:1
    })).status,403);
    console.log('DNS exact ARNs: one zone and record hidden and immutable under Deny; another zone in the same project remains editable');
    await write({kind:'revoke',subject_kind:'user',subject:names.writer,role:scope+'/dns-domain-writer',scope});
    // Keep the same browser session. Neither scope membership nor a previous Allow
    // may let this user continue to write once the new MySQL revision is committed.
    const revokedCreate=await req(editor,uri(),'POST',{name:'dns-after-revoke.internal'});
    const revokedEdit=await req(editor,uri('/'+target.id),'PATCH',{description:'撤销后不应写入',version:2});
    assert.deepEqual([revokedCreate.status,revokedEdit.status],[403,403]);
    const verified=await req(reader,uri());
    assert.equal(verified.status,200);
    assert.equal(verified.data.items.find(z=>z.id===target.id).description,note);
    assert.equal(verified.data.items.some(z=>z.name==='dns-after-revoke.internal'),false);
    console.log('Unified DNS: same project, editor 201/200, reader 403/403, revoked editor 403/403 in same session; version remains 2');

    }
    if(process.env.ACLOUD_TEST_DNS_PAGING==='1'){
      // Enough hidden early rows to span a complete backend candidate batch.
      const count=37, hide=25, zoneRows=[], recordRows=[];
      const recordUrl='/'+persist.data.id+'/records';
      await admin.goto(dns.href+'?'+new URLSearchParams({scope}));
      for(let i=0;i<count;i++){
        const suffix=String(i).padStart(3,'0');
        const z=await req(admin,uri(),'POST',{name:'page-'+suffix+'.internal',description:'页测试 '+suffix});
        assert.equal(z.status,201,JSON.stringify(z));zoneRows.push(z.data);
        const a=await req(admin,uri(recordUrl),'POST',{name:'page-'+suffix,type:i===count-1?'TXT':'A',
          value:i===count-1?'Search_%_Literal':'192.0.2.5',ttl:300});
        assert.equal(a.status,201,JSON.stringify(a));recordRows.push(a.data);
      }
      const recordKeys=[...recordRows].sort((a,b)=>a.id.localeCompare(b.id));
      const base=(await req(admin,uri()+'&q=persist.internal')).data.items[0].arn.replace(/\/zone\/[^/]+$/,'');
      await admin.goto(iam.href);
      revision=(await req(admin,'/api/session')).data.revision;
      await write({kind:'policy',scope,id:'dns-page-hidden',name:'DNS 分页隐藏目标',document_json:JSON.stringify({
        Version:'2012-10-17',Statement:[
          {Effect:'Deny',Action:'dns:ListZones',Resource:zoneRows.slice(0,hide).map(z=>base+'/zone/'+z.id)},
          {Effect:'Deny',Action:'dns:ListRecords',Resource:recordKeys.slice(0,hide).map(r=>base+'/zone/'+persist.data.id+'/record/'+r.id)},
        ]
      })});
      await write({kind:'role',scope,id:'dns-page-hidden',name:'分页隐藏',policies:[scope+'/dns-page-hidden']});
      await write({kind:'grant',subject_kind:'user',subject:'dns-view-only',role:scope+'/dns-page-hidden',scope});
      const get=(page,tail,params)=>req(page,uri(tail)+'&'+new URLSearchParams(params));
      const gather=async(tail,params,size)=>{
        let after=null;const rows=[];
        for(let i=0;i<30;i++){
          const result=await get(viewer,tail,{...params,limit:size,...(after?{after}:{})});
          assert.equal(result.status,200,JSON.stringify(result));assert.ok(result.data.items.length<=size);
          rows.push(...result.data.items);
          if(!result.data.next_after)return rows;
          assert.equal(result.data.next_after,result.data.items.at(-1)[tail?'id':'name']);
          assert.notEqual(result.data.next_after,after);
          after=result.data.next_after;
        }
        assert.fail('pagination did not terminate');
      };
      await viewer.goto(dns.href+'?'+new URLSearchParams({scope}));
      await admin.goto(dns.href+'?'+new URLSearchParams({scope}));
      assert.deepEqual((await gather('',{q:'PAGE-'},3)).map(z=>z.id),zoneRows.slice(hide).map(z=>z.id));
      assert.deepEqual((await gather(recordUrl,{q:'PAGE-'},3)).map(r=>r.id),recordKeys.slice(hide).map(r=>r.id));
      assert.deepEqual((await get(admin,'',{q:'页测试 036',limit:1})).data.items.map(z=>z.id),[zoneRows.at(-1).id]);
      assert.equal((await get(admin,recordUrl,{q:'%_literal',type:'TXT',limit:1})).data.items[0].id,recordRows.at(-1).id);
      assert.deepEqual((await get(admin,recordUrl,{q:'%no-match_',type:'A',limit:1})).data.items,[]);
      assert.deepEqual((await get(viewer,'',{q:'page-000.internal',limit:1})).data.items,[]);
      assert.equal((await get(viewer,'',{limit:101})).status,400);
      assert.equal((await get(viewer,recordUrl,{after:'invalid',limit:1})).status,400);
      await admin.goto(dns.href+'?'+new URLSearchParams({scope}));
      await admin.getByRole('button',{name:'查看记录 page-000.internal',exact:true}).waitFor();
      assert.equal(await admin.getByRole('button',{name:'查看记录 page-036.internal',exact:true}).count(),0);
      const page2=admin.waitForResponse(r=>r.request().method()==='GET'&&new URL(r.url()).searchParams.has('after'));
      await admin.getByRole('button',{name:'下一页',exact:true}).click();
      assert.equal((await (await page2).json()).items.length,12);
      await admin.getByText(/第 2 页，本页 12 条/).waitFor();
      await admin.getByRole('button',{name:'上一页',exact:true}).click();
      await admin.getByRole('button',{name:'查看记录 page-000.internal',exact:true}).waitFor();
      await admin.getByLabel('搜索域名',{exact:true}).fill('页测试 036');
      await admin.getByRole('button',{name:'查看记录 page-036.internal',exact:true}).waitFor();
      await admin.getByLabel('搜索域名',{exact:true}).fill('persist.internal');
      await admin.getByRole('button',{name:'查看记录 persist.internal',exact:true}).waitFor();
      const unrelatedZoneGets=[];
      const track=r=>{if(r.method()==='GET'&&new URL(r.url()).pathname==='/api/dns/zones')unrelatedZoneGets.push(r.url());};
      admin.on('request',track);
      await admin.getByRole('button',{name:'查看记录 persist.internal',exact:true}).click();
      await admin.getByRole('button',{name:'添加记录',exact:true}).waitFor();
      await admin.getByLabel('搜索记录',{exact:true}).fill('%_literal');
      await admin.getByText('Search_%_Literal',{exact:true}).waitFor();
      assert.deepEqual(unrelatedZoneGets,[]);
      admin.off('request',track);
      await admin.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'DNS-记录后端分页.png'),animations:'disabled'});
      // Existing restart fixture expects only its own persistent demo rows.
      for(const row of zoneRows)assert.equal((await req(admin,uri('/'+row.id),'DELETE',{version:1})).status,204);
      for(const row of recordRows)assert.equal((await req(admin,uri(recordUrl+'/'+row.id),'DELETE',{version:1})).status,204);
      await admin.goto(iam.href);revision=(await req(admin,'/api/session')).data.revision;
      await write({kind:'revoke',subject_kind:'user',subject:'dns-view-only',role:scope+'/dns-page-hidden',scope});
      console.log('DNS paging: 37 zones + 37 records, 25 hidden candidates each, no hidden cursor, literal and deep search, browser next/previous, no zones fetch in record view');
    }
    if(process.env.ACLOUD_TEST_DNS_SCOPE_PAGING==='1'){
      const all=Array.from({length:18},(_,i)=>'picker-'+String(i).padStart(2,'0'));
      const deep='a/infra/'+all.at(-1), readerName='dns-scope-page-reader';
      await admin.goto(iam.href);
      revision=(await req(admin,'/api/session')).data.revision;
      for(const code of all)await write({kind:'project',account:'a/infra',code,name:'范围验收 '+code});
      await write({kind:'user',username:readerName,name:'仅一个项目',password});
      await write({kind:'add_member',scope:deep,username:readerName});
      await write({kind:'grant',subject_kind:'user',subject:readerName,role:'system/dns-reader',scope:deep});

      const get=(page,endpoint,params={})=>req(page,'/api/dns/'+endpoint+'?'+new URLSearchParams(params));
      await admin.goto(dns.href+'?'+new URLSearchParams({scope}));
      const compact=await get(admin,'profile');
      assert.equal(compact.status,200);
      assert(!('scopes' in compact.data)&&!('roles_by_account' in compact.data));
      assert.equal(compact.data.current?.is_default,true);
      assert.equal((await get(admin,'profile',{compact:true})).status,400);
      const deepCompact=await get(admin,'profile',{scope:deep});
      assert.equal(deepCompact.data.current.id,deep);
      const first=await get(admin,'scopes',{q:'范围验收',limit:12});
      assert.equal(first.status,200);assert.equal(first.data.items.length,12);assert.ok(first.data.next_cursor);
      const follow=await get(admin,'scopes',{q:'范围验收',limit:12,cursor:first.data.next_cursor});
      assert.equal(follow.status,200);assert.equal(follow.data.next_cursor,null);
      assert.deepEqual([...first.data.items,...follow.data.items].map(s=>s.id),all.map(s=>'a/infra/'+s));
      assert.equal((await get(admin,'scopes',{q:'other',limit:12,cursor:first.data.next_cursor})).status,400);
      assert.equal((await get(admin,'scopes',{limit:101})).status,400);
      assert.deepEqual((await get(admin,'scopes',{q:all.at(-1),limit:2})).data.items.map(s=>s.id),[deep]);
      const pinned=await get(admin,'scopes',{scope,role:'system/platform-admin',limit:50});
      assert.equal(pinned.status,200);assert(pinned.data.items.length>12);
      assert(pinned.data.items.every(s=>s.id==='a/infra'||s.parent==='a/infra'));
      assert.equal((await get(admin,'scopes',{scope,role:'system/platform-admin',q:'范围验收',
        cursor:first.data.next_cursor,limit:12})).status,400);

      const roleReader=await browser.newPage();
      roleReader.on('pageerror',e=>errors.push(e.message));
      await login(roleReader,readerName,password);
      await roleReader.goto(dns.href+'?'+new URLSearchParams({scope:deep,role:'system/dns-reader'}));
      assert.deepEqual((await get(roleReader,'scopes')).data.items.map(s=>s.id),[deep]);
      assert.deepEqual((await get(roleReader,'scopes',{scope:deep,role:'system/dns-reader'})).data.items.map(s=>s.id),[deep]);
      assert.equal((await get(roleReader,'profile',{scope:'a/foreign/default'})).data.current,null);
      assert.equal((await get(roleReader,'scopes',{q:'foreign'})).data.items.length,0);
      await roleReader.close();

      const directoryRequests=[];
      admin.on('request',r=>{
        const u=new URL(r.url());
        if(r.method()==='GET'&&['/api/dns/scopes','/api/dns/profile'].includes(u.pathname))directoryRequests.push(u);
      });
      await admin.goto(dns.href+'?'+new URLSearchParams({scope}));
      await admin.getByTestId('dns-zone-add').waitFor();
      assert(directoryRequests.some(u=>u.pathname==='/api/dns/profile'&&!u.searchParams.has('compact')));
      assert(!directoryRequests.some(u=>u.pathname==='/api/dns/scopes'));
      const picker=admin.getByTestId('project-switch');
      await picker.click();
      await admin.getByRole('button',{name:'项目下一页',exact:true}).waitFor();
      const search=picker.locator('input');
      const filteredPage=admin.waitForResponse(r=>new URL(r.url()).pathname==='/api/dns/scopes'&&
        new URL(r.url()).searchParams.get('kind')==='projects'&&new URL(r.url()).searchParams.get('q')==='范围验收');
      await search.fill('范围验收');
      assert.equal((await filteredPage).status(),200);
      await admin.getByRole('option',{name:/picker-00/}).waitFor();
      await admin.getByRole('button',{name:'项目下一页',exact:true}).click();
      await admin.getByRole('option',{name:/picker-17/}).waitFor();
      assert(directoryRequests.some(u=>u.pathname==='/api/dns/scopes'&&u.searchParams.has('cursor')));
      await admin.getByRole('button',{name:'项目上一页',exact:true}).click();
      await admin.getByRole('option',{name:/picker-00/}).waitFor();
      await search.fill('picker-17');
      await admin.getByRole('option',{name:/picker-17/}).waitFor();
      assert(directoryRequests.some(u=>u.pathname==='/api/dns/scopes'&&u.searchParams.get('q')==='picker-17'));
      await admin.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'DNS-范围后端分页.png'),animations:'disabled'});
      await admin.getByRole('option',{name:/picker-17/}).click();
      await admin.waitForURL(url=>urlScope(url)===deep);
      await admin.getByTestId('dns-zone-add').waitFor();
      assert(!directoryRequests.some(u=>u.pathname==='/api/dns/profile'&&u.searchParams.has('compact')));
      console.log('DNS scope picker: exact/default selection, scope and role isolation, deep search, server cursor next/previous, and no full-profile or background options request.');
      await admin.goto(iam.href);revision=(await req(admin,'/api/session')).data.revision;
    }
    await write({kind:'grant',scope,subject_kind:'user',subject:'dns-view-only',role:'system/builtin-project-admin'});
    const delegated=(await req(viewer,'/api/dns/scopes')).data;
    assert.deepEqual(delegated.items.map(s=>s.id),[scope]);
    assert.equal((await req(viewer,uri())).status,200);
    assert.equal((await req(viewer,uri('','a/infra'))).status,403);
    assert.equal((await req(viewer,uri('',other))).status,403);
    await write({kind:'set_account_access',account:'a/infra',user:'dns-view-only',disabled:true});
    assert.equal((await req(viewer,uri())).status,403);
    assert.deepEqual(errors,[]);
    console.log('DNS: browser CRUD, MySQL writes, auth and scope isolation, CNAME/TTL conflicts and stale write rejection verified.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
