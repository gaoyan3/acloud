// Real DNS buttons and real IAM Policy against isolated MySQL.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI;
const account='a/default';
const scope=account+'/dns-role-choice';
const reader='system/dns-reader', operator='system/dns-record-operator', personal='system/personal-self-service';
const username='dns-self-role-click';
const roles='/api/scoped/workspace-roles-page';

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const admin=await browser.newPage(), person=await browser.newPage({viewport:{width:1440,height:900}});
    person.setDefaultTimeout(14000);
    const req=(p,url,body,intent)=>p.request.fetch(origin+url,{method:body===undefined?'GET':'POST',data:body,
      headers:{Origin:origin,...(intent?{'X-ACloud-Intent':intent}:{})}});
    async function expect(p,url,status,body,intent){
      const result=await req(p,url,body,intent);
      assert.equal(result.status(),status,await result.text());
      return result.json();
    }
    const password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
    await expect(admin,'/api/login',200,{username:'admin',password});
    let {revision}=await expect(admin,'/api/session',200);
    async function change(value,identity=false){
      const data=await expect(admin,identity?'/api/account/changes':'/api/scoped/changes',201,
        {expected_revision:revision,change:value},identity?'account-admin':undefined);
      revision=data.revision;return data.id;
    }
    await change({kind:'project',account,code:'dns-role-choice',name:'Internal DNS Role Project'});
    await change({kind:'project',account,code:'dns-role-sibling',name:'Sibling DNS Role Project'});
    await change({kind:'user',username,password},true);
    await change({kind:'grant',scope:'system',role:'system/personal-self-service',subject_kind:'user',subject:username});
    await change({kind:'add_member',scope,username});
    await change({kind:'grant',scope,subject_kind:'user',subject:username,role:reader});
    const group=await change({kind:'group',scope,name:'授权记录维护组',code:'dns-choice-editors'});
    await change({kind:'group_member',group,user:username});
    await change({kind:'grant',scope,subject_kind:'group',subject:group,role:operator});
    const zones='/api/dns/zones?'+new URLSearchParams({scope});
    const zone=await expect(admin,zones,201,{name:'role-picker.test'},'dns-mutation');
    await expect(person,'/api/login',200,{username,password});
    const q={account,scope,limit:1};
    await expect(person,roles,403,q); // IAM catalogue context remains unavailable.
    const first=await expect(person,roles,200,{...q,product:'dns'});
    assert.ok(first.next_cursor);
    const second=await expect(person,roles,200,{...q,product:'dns',cursor:first.next_cursor});
    assert.ok(second.next_cursor);
    const third=await expect(person,roles,200,{...q,product:'dns',cursor:second.next_cursor});
    assert.equal(third.next_cursor,null);
    const options=[...first.items,...second.items,...third.items];
    assert.deepEqual(options.map(r=>r.id).sort(),[reader,operator,personal].sort());
    assert.ok(options.every(r=>Object.keys(r).sort().join(',')==='id,name'));
    await expect(person,roles,403,{...q,product:'dns',scope:account+'/dns-role-sibling'});
    await expect(person,roles,400,{...q,product:'dns',query:'different',cursor:first.next_cursor});
    const unassigned=await expect(person,roles,200,{...q,product:'dns',selected_role:'system/dns-admin'});
    assert.equal(unassigned.selected_role,null);
    const sibling=account+'/dns-role-sibling';
    await change({kind:'add_member',scope:sibling,username});
    await change({kind:'grant',scope:sibling,subject_kind:'user',subject:username,role:'system/dns-admin'});
    const siblingBindings=await expect(person,roles,200,{...q,product:'dns',scope:sibling,limit:10});
    assert.deepEqual(siblingBindings.items.map(r=>r.id).sort(),['system/dns-admin',personal].sort());
    const targetBindings=await expect(person,roles,200,{...q,product:'dns',limit:10,selected_role:'system/dns-admin'});
    assert.deepEqual(targetBindings.items.map(r=>r.id).sort(),[reader,operator,personal].sort());
    assert.equal(targetBindings.selected_role,null);

    const params=new URLSearchParams({account:'default',project:'dns-role-choice',role:''});
    const profileResponse=person.waitForResponse(r=>new URL(r.url()).pathname==='/api/dns/profile');
    await person.goto(origin+'/dns/?'+params);
    const profile=await profileResponse;
    assert.equal(profile.status(),200,await profile.text());
    assert.equal(new URL(profile.url()).searchParams.has('compact'),false);
    const workspace=await profile.json();
    assert.deepEqual(Object.keys(workspace).sort(),['authenticated','current','revision','user']);
    assert.equal(workspace.current.id,scope);
    assert.equal(workspace.current.public_id,null);
    const chooser=person.getByTestId('role-choice');
    async function select(label,id){
      await chooser.click();
      await person.getByRole('option',{name:label,exact:true}).click();
      await person.waitForURL(u=>u.searchParams.get('role')===id);
    }
    async function records(){
      await person.getByRole('button',{name:'查看记录 role-picker.test',exact:true}).click();
      await person.waitForURL(u=>u.searchParams.get('zone')===String(zone.id));
    }
    async function addRecord(status){
      await person.getByTestId('dns-record-add').click();
      await person.getByTestId('dns-record-name').fill('browser');
      await person.getByTestId('dns-record-value').fill('192.0.2.123');
      const result=person.waitForResponse(r=>r.request().method()==='POST'&&new URL(r.url()).pathname.endsWith('/records'));
      await person.getByTestId('dns-record-save').click();
      const response=await result;
      assert.equal(response.status(),status,await response.text());
      if(status===403)await person.keyboard.press('Escape');
    }
    await select(options.find(role=>role.id===personal).name,personal);
    await person.getByText('当前账号或项目没有 DNS 管理权限',{exact:true}).waitFor();
    await expect(person,zones+'&'+new URLSearchParams({role:personal}),403);
    await select('DNS 只读',reader);
    await records();
    await addRecord(403);
    await select('DNS 记录维护',operator);
    await addRecord(201);
    await person.getByRole('button',{name:'编辑记录 browser',exact:true}).waitFor();
    await person.reload();
    assert.equal(new URL(person.url()).searchParams.get('role'),operator);
    await person.getByText('192.0.2.123',{exact:true}).waitFor();

    await change({kind:'revoke',scope,subject_kind:'group',subject:group,role:operator});
    const updated=await expect(person,roles,200,{...q,product:'dns',limit:10,selected_role:operator});
    assert.equal(updated.selected_role,null);
    assert.deepEqual(updated.items.map(r=>r.id).sort(),[reader,personal].sort());
    await select('DNS 只读',reader);
    await person.getByText('192.0.2.123',{exact:true}).waitFor();
    await expect(person,roles,403,q);

    // Count both real Policy requests and their checks, not only HTTP round trips.
    for(let i=0;i<16;i++){
      const role=await change({kind:'role',scope,name:'目录计数 '+String(i).padStart(2,'0')});
      await change({kind:'grant',scope,subject_kind:'user',subject:username,role});
    }
    await person.goto('about:blank'); // No live page may emit checks for this principal.
    const log=process.env.ACLOUD_SCOPE_POLICY_LOG;
    assert.ok(log);
    async function measure(query,count){
      const start=fs.statSync(log).size;
      const page=await expect(person,roles,200,{...q,product:'dns',limit:30,query});
      assert.equal(page.items.length,count);
      let events;
      for(let i=0;i<40;i++){
        events=fs.readFileSync(log).subarray(start).toString('utf8').split('\n').flatMap(line=>{
          try{return [JSON.parse(line)];}catch{return [];}
        }).filter(row=>row.event==='policy_decision'&&row.username===username);
        if(events.length>=2)break;
        await new Promise(resolve=>setTimeout(resolve,25));
      }
      assert.deepEqual(events.map(e=>e.action).sort(),['dns:ListZones','iam:ListOwnWorkspaces']);
      assert.equal(new Set(events.map(e=>e.policy_request_id)).size,2);
    }
    await measure('目录计数 00',1);
    await measure('目录计数',16);
    console.log('DNS own role options: 1 or 16 results, exactly one collection check and one workspace entry check, zero per-role checks.');

    // Exercise keyset pages at two sizes on real DNS data. The record
    // breadcrumb needs exact parent proofs, never an authorization of each row.
    const recordsUrl=zones.replace('/zones?', '/zones/'+zone.id+'/records?');
    for(let i=0;i<15;i++){
      const suffix=String(i).padStart(2,'0');
      await expect(admin,zones,201,{name:'count-'+suffix+'.test'},'dns-mutation');
      await expect(admin,recordsUrl,201,{name:'host-'+suffix,type:'A',value:'192.0.2.123',ttl:300},'dns-mutation');
    }
    async function measuredListing(url,limit,actions){
      const offset=fs.statSync(log).size;
      const page=await expect(person,url+'&limit='+limit,200);
      assert.equal(page.items.length,limit);
      let events;
      for(let i=0;i<40;i++){
        events=fs.readFileSync(log).subarray(offset).toString('utf8').split('\n').flatMap(line=>{
          try{return [JSON.parse(line)];}catch{return [];}
        }).filter(row=>row.event==='policy_decision'&&row.username===username);
        if(events.length>=actions.length)break;
        await new Promise(resolve=>setTimeout(resolve,25));
      }
      assert.deepEqual(events.map(e=>e.action).sort(),[...actions].sort());
      assert.equal(new Set(events.map(e=>e.policy_request_id)).size,1);
      assert(events.every(e=>!e.resource.includes('/record/')));
      return page.items;
    }
    const zones1=await measuredListing(zones,1,['dns:ListZones']);
    await measuredListing(zones,16,['dns:ListZones']);
    const recordChecks=['dns:ListRecords','dns:ListRecords','dns:ListZones','dns:ListZones'];
    const records1=await measuredListing(recordsUrl,1,recordChecks);
    await measuredListing(recordsUrl,16,recordChecks);
    const narrow=async(name,statements)=>{
      const p=await change({kind:'policy',scope,name,document_json:JSON.stringify({Version:'2012-10-17',Statement:statements})});
      const r=await change({kind:'role',scope,name,policies:[p]});
      await change({kind:'grant',scope,subject_kind:'user',subject:username,role:r});
      return r;
    };
    const finite=await narrow('DNS finite exclusions',[
      {Effect:'Deny',Action:'dns:ListZones',Resource:zones1[0].arn},
      {Effect:'Deny',Action:'dns:ListRecords',Resource:records1[0].arn},
    ]);
    const remaining=await measuredListing(zones,15,['dns:ListZones']);
    assert(!remaining.some(item=>item.id===zones1[0].id));
    const remainingRecords=await measuredListing(recordsUrl,15,recordChecks);
    assert(!remainingRecords.some(item=>item.id===records1[0].id));
    await change({kind:'revoke',scope,subject_kind:'user',subject:username,role:finite});
    const exactCollection=zones1[0].arn.split('/zone/')[0];
    const uncertain=await narrow('DNS selected-role uncertain child',[
      {Effect:'Allow',Action:'dns:ListZones',Resource:exactCollection},
      {Effect:'Allow',Action:'dns:ListZones',Resource:zones1[0].arn,
        Condition:{StringEquals:{'acloud:resourcearn':'${acloud:missing-fixture-variable}'}}},
    ]);
    const allRoles=await expect(person,zones+'&limit=100',200);
    assert.equal(allRoles.items.length,16);
    assert(allRoles.items.some(item=>item.id===zones1[0].id));
    const selectedOnly=await expect(person,zones+'&limit=100&'+new URLSearchParams({role:uncertain}),200);
    assert.equal(selectedOnly.items.length,15);
    assert(!selectedOnly.items.some(item=>item.id===zones1[0].id));
    await change({kind:'revoke',scope,subject_kind:'user',subject:username,role:uncertain});
    const ambiguous=await narrow('DNS unsupported child pattern',[
      {Effect:'Deny',Action:'dns:ListZones',Resource:zones1[0].arn.replace(/[a-f0-9]{32}$/,'0*')},
    ]);
    const blocked=await expect(person,zones,403);
    assert.match(blocked.error,/DNS 列表策略/);
    await change({kind:'revoke',scope,subject_kind:'user',subject:username,role:ambiguous});
    console.log('DNS collections: 1 or 16 rows in one Policy RPC, finite deny filters precede paging; unsupported projection refuses the list.');

    const denyPolicy=await change({kind:'policy',scope,name:'DNS project list deny',document_json:JSON.stringify({
      Version:'2012-10-17',Statement:[{Effect:'Deny',Action:'dns:ListZones',Resource:'*'}]
    })});
    const denyRole=await change({kind:'role',scope,name:'DNS project deny',policies:[denyPolicy]});
    await change({kind:'grant',scope,subject_kind:'user',subject:username,role:denyRole});
    await expect(person,roles,403,{...q,product:'dns',selected_role:reader});
    await expect(person,zones,403);
    await person.goto(origin+'/dns/?'+params);
    await person.getByText('当前账号或项目没有 DNS 管理权限',{exact:true}).waitFor();
    console.log('DNS-only user: live role dropdown, read-only 403, group operator creates and persists data, revoke removes role, scope/cursor isolation and unchanged IAM catalogue access.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
