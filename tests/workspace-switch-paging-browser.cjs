const {urlScope}=require('./workspace-url-fixture.cjs');
const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const path=require('node:path');
const fs=require('node:fs');
const home=new URL(process.env.ACLOUD_IAM_TEST);
const loginName=process.env.ACLOUD_TEST_ACCESS_BOOTSTRAP==='1'?'admin':'gaoyan';
const host=product=>{const u=new URL(home);u.hostname=product+'.acloud.example.test';return u;};
const account='a/switch-fixture', projects='/api/scoped/projects-page', roles='/api/scoped/workspace-roles-page';
const projectId=n=>account+'/project-'+String(n).padStart(2,'0');
const showName=n=>'分页项目 '+String(n).padStart(2,'0');
(async()=>{
  const browser=await chromium.launch({
    executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],
    proxy:{server:'http://127.0.0.1:'+home.port,bypass:'localhost,127.0.0.1'},
  });
  try{
    const context=await browser.newContext({viewport:{width:1440,height:900}});
    const admin=await context.newPage();
    const page=await context.newPage();
    for(const p of [admin,page])p.setDefaultTimeout(20_000);
    const faults=[];
    page.on('pageerror',e=>faults.push(e.message));
    async function request(page,url,json,status=200,accountAdmin=false){
      const result=await page.evaluate(async({url,json,accountAdmin})=>{
        const r=await fetch(url,json===undefined?{}:{method:'POST',headers:{
          'Content-Type':'application/json',...(accountAdmin?{'X-ACloud-Intent':'account-admin'}:{})
        },body:JSON.stringify(json)});
        return {status:r.status,data:await r.json().catch(()=>null)};
      },{url,json,accountAdmin});
      assert.equal(result.status,status,JSON.stringify(result));
      return result.data;
    }
    await admin.goto(home.href);
    await admin.getByTestId('login-username').fill(loginName);
    await admin.getByLabel('密码',{exact:true}).fill(process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    await admin.getByTestId('login-submit').click();
    await admin.getByTestId('home-iam').waitFor();
    let rev=(await request(admin,'/api/session')).revision;
    await admin.goto(host('account').href);
    rev=(await request(admin,'/api/account/changes',{expected_revision:rev,change:{
      kind:'account',code:'switch-fixture',name:'切换分页账号',owner_user:loginName,
    }},201,true)).revision;
    await admin.goto(host('iam').href);
    async function edit(change){
      const data=await request(admin,'/api/scoped/changes',{expected_revision:rev,change},201);
      rev=data.revision;return data.id;
    }
    for(let i=0;i<13;i++)await edit({kind:'project',account,code:'project-'+String(i).padStart(2,'0'),name:showName(i)});
    const document_json=JSON.stringify({Version:'2012-10-17',Statement:[{
      Effect:'Allow',Action:['iam:ListWorkspace','iam:GetAccount','iam:GetProject','iam:GetRole','kubernetes:ListClusters'],Resource:'*',
    }]});
    const shared=await edit({kind:'policy',scope:account,name:'切换目录只读',document_json});
    for(let i=0;i<12;i++){
      const role=await edit({kind:'role',scope:account,name:'分页角色 '+String(i).padStart(2,'0'),policies:[shared]});
      await edit({kind:'grant',scope:account,subject_kind:'user',subject:loginName,role});
    }
    const projectOnly=await edit({kind:'role',scope:projectId(11),name:'单项目角色'});
    await edit({kind:'grant',scope:projectId(11),subject_kind:'user',subject:loginName,role:projectOnly});
    const pq={account,query:'分页项目',limit:10};
    const pp=await request(admin,projects,pq);
    assert.equal(pp.items.length,10);
    const moreProjects=await request(admin,projects,{...pq,cursor:pp.next_cursor});
    assert.deepEqual(moreProjects.items.map(p=>p.name),[showName(10),showName(11),showName(12)]);
    const lastProject=moreProjects.items.at(-1);
    for(const query of [lastProject.slug,lastProject.public_id]){
      assert.ok(query);
      assert.deepEqual((await request(admin,projects,{...pq,query})).items.map(x=>x.id),[lastProject.id]);
    }

    const q={account,scope:account,query:'分页角色',limit:10};
    const first=await request(admin,roles,q);
    assert.equal(first.items.length,10);
    const second=await request(admin,roles,{...q,cursor:first.next_cursor});
    assert.equal(second.items.length,2);
    const deep=second.items.at(-1);
    assert.deepEqual((await request(admin,roles,{...q,query:deep.name})).items.map(r=>r.id),[deep.id]);
    await request(admin,roles,{...q,cursor:first.next_cursor,query:'切换筛选'},400);
    await request(admin,roles,{...q,scope:'a/default'},403);
    assert.deepEqual((await request(admin,roles,{...q,query:'单项目角色',scope:projectId(11)})).items.map(r=>r.id),[projectOnly]);
    assert.deepEqual((await request(admin,roles,{...q,query:'单项目角色',scope:projectId(12)})).items,[]);

    async function nextOnScroll(endpoint,query){
      const list=page.getByRole('listbox');
      await list.waitFor();
      const overflow=await list.evaluate(el=>el.scrollHeight>el.clientHeight);
      assert.equal(overflow,true,'there must be a real scroll viewport');
      const response=page.waitForResponse(r=>new URL(r.url()).pathname===endpoint&&
        r.request().postDataJSON()?.query===query&&!!r.request().postDataJSON()?.cursor);
      await list.hover();
      await page.mouse.wheel(0,900);
      const loaded=await response;
      assert.equal(loaded.status(),200);
      await list.getByRole('option').first().waitFor();
      return list;
    }
    async function selectWithoutReloadingDirectory(endpoint,select,waitForSelection){
      const extra=[];
      const observe=req=>{
        if(new URL(req.url()).pathname===endpoint)extra.push(req.postDataJSON());
      };
      page.on('request',observe);
      try{
        await select();
        await waitForSelection();
        assert.deepEqual(extra,[],endpoint+' should not be read again when selecting a loaded option');
      }finally{page.off('request',observe);}
    }
    async function verifyProjectMenu(product){
      const url=host(product);url.searchParams.set('scope',account);
      await page.goto(url.href);
      const chooser=page.getByTestId('project-switch');
      await chooser.click();
      const search=chooser.getByPlaceholder('搜索项目名称或 ID',{exact:true});
      await search.waitFor();
      assert.equal(await search.evaluate(el=>el===document.activeElement),true);
      await search.fill('分页项目');
      assert.equal(await page.getByRole('navigation',{name:'项目分页'}).count(),0);
      await page.getByRole('option',{name:showName(0),exact:true}).waitFor();
      assert.equal(await page.getByRole('option',{name:showName(12),exact:true}).count(),0);
      const list=await nextOnScroll(projects,'分页项目');
      await list.hover();await page.mouse.wheel(0,900);
      await page.getByRole('option',{name:showName(12),exact:true}).waitFor();
      assert.equal(await page.getByText(/^已显示全部 /).count(),0);
      await list.hover();await page.mouse.wheel(0,-900);
      await page.getByRole('option',{name:showName(0),exact:true}).waitFor();
      const rendered=await list.getByRole('option').count();
      assert(rendered<14,'already loaded options should still be virtualized');
      const term=product==='iam'?lastProject.public_id:showName(12);
      const exact=page.waitForResponse(r=>new URL(r.url()).pathname===projects&&
        r.request().postDataJSON()?.query===term&&r.ok());
      await search.fill(term);
      const searchResponse=await exact;
      assert.equal(searchResponse.request().postDataJSON().omit_account_label,true,product);
      assert((await searchResponse.json()).items.every(item=>item.account_name===null),product);
      await page.getByRole('option',{name:showName(12),exact:true}).waitFor();
      assert.equal(await page.getByText(/^已显示全部 /).count(),0);
      if(product==='iam'){
        await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'iam-project-switch-search.png'),animations:'disabled'});
      }
      await selectWithoutReloadingDirectory(projects,
        ()=>page.getByRole('option',{name:showName(12),exact:true}).click(),async()=>{
          await page.waitForURL(u=>urlScope(u)===projectId(12));
          await chooser.getByText(showName(12),{exact:true}).waitFor();
        });
    }
    async function verifyRoleMenu(product){
      const url=host(product);url.searchParams.set('scope',account);
      await page.goto(url.href);
      const role=page.getByTestId('role-choice');
      try{await role.click();}catch(e){
        await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'selector-timeout-'+product+'.png'),animations:'disabled'});
        console.error('Workspace selector timeout:',product,page.url(),(await page.locator('body').innerText()).slice(0,650));
        throw e;
      }
      await role.locator('input').fill('分页角色');
      assert.equal(await page.getByRole('navigation',{name:'角色分页'}).count(),0);
      await page.getByRole('option',{name:first.items[0].name,exact:true}).waitFor();
      const list=await nextOnScroll(roles,'分页角色');
      await list.hover();await page.mouse.wheel(0,900);
      const option=page.getByRole('option',{name:deep.name,exact:true});
      await option.waitFor();
      assert.equal(await page.getByText(/^已显示全部 /).count(),0);
      await selectWithoutReloadingDirectory(roles,()=>option.click(),async()=>{
        await page.waitForURL(url=>url.searchParams.get('role')===deep.id);
        await page.getByTestId('active-role').getByText(deep.name,{exact:true}).waitFor();
      });
    }
    await verifyProjectMenu('iam');
    await verifyProjectMenu('kubernetes');
    await verifyRoleMenu('iam');
    await verifyRoleMenu('kubernetes');

    await edit({kind:'revoke',scope:account,subject_kind:'user',subject:loginName,role:deep.id});
    const after=await request(admin,roles,{...q,selected_role:deep.id});
    assert.equal(after.selected_role,null);
    assert.equal(after.items.some(r=>r.id===deep.id),false);
    await page.getByTestId('role-choice').click();
    await page.getByTestId('active-role').getByText('当前角色不可用',{exact:true}).waitFor();
    assert.equal(new URL(page.url()).searchParams.get('role'),deep.id,'revocation must not silently broaden scope');
    await page.screenshot({path:path.join(process.env.ACLOUD_CONSOLE_OUT,'workspace-selector-revoked.png'),animations:'disabled'});
    await page.getByRole('option',{name:'全部角色（默认）',exact:true}).click();
    await page.waitForURL(url=>!url.searchParams.get('role'));
    const projectDirectory='/api/scoped/project-directory-page';
    await admin.goto(host('iam').href);
    const listing=await request(admin,projectDirectory,pq);
    assert.deepEqual(listing.items.map(row=>row.id),pp.items.map(row=>row.id));
    assert.deepEqual((await request(admin,projectDirectory,{...pq,cursor:listing.next_cursor})).items.map(row=>row.id),
      moreProjects.items.map(row=>row.id));
    await request(admin,projectDirectory,{...pq,cursor:pp.next_cursor},400);
    await request(admin,projects,{...pq,cursor:listing.next_cursor},400);
    const listOnlyDoc=JSON.stringify({Version:'2012-10-17',Statement:[
      {Effect:'Allow',Action:'iam:ListProjects',Resource:'*'},
    ]});
    const listOnlyPolicy=await edit({kind:'policy',scope:account,name:'仅项目目录',document_json:listOnlyDoc});
    const listOnlyRole=await edit({kind:'role',scope:account,name:'仅项目目录',policies:[listOnlyPolicy]});
    await edit({kind:'grant',scope:account,subject_kind:'user',subject:loginName,role:listOnlyRole});
    const activeProjectList={...pq,active_role:{account,role:listOnlyRole}};
    const narrowed=await request(admin,projectDirectory,activeProjectList);
    assert.deepEqual(narrowed.items.map(row=>row.id),listing.items.map(row=>row.id));
    assert(narrowed.items.every(row=>row.account_name===null),'a list-only active role cannot show account labels');
    assert.deepEqual((await request(admin,projects,activeProjectList)).items,[]);
    const policyBudget=process.env.ACLOUD_CONSOLE_POLICY_READ_BUDGET;
    const trace=async limit=>{
      const offset=fs.statSync(policyBudget).size;
      const result=await request(admin,projectDirectory,{...pq,limit});
      assert.equal(result.items.length,limit);
      const calls=fs.readFileSync(policyBudget).subarray(offset).toString().trim().split('\n')
        .filter(Boolean).map(JSON.parse);
      assert.equal(calls.length,1,JSON.stringify(calls));
      assert.equal(calls[0].status,200);
      assert.equal(calls[0].version_matches,true);
      assert.deepEqual(calls[0].actions.slice().sort(),['iam:GetAccount','iam:ListProjects']);
      return calls[0];
    };
    const one=await trace(1),ten=await trace(10);
    assert.deepEqual(one,ten);
    console.log(JSON.stringify({project_directory_rows:[1,10],actions:ten.actions,rpc:1,version_matches:true}));
    const pickerTrace=async(q)=>{
      const offset=fs.statSync(policyBudget).size;
      const result=await request(admin,projects,q);
      const calls=fs.readFileSync(policyBudget).subarray(offset).toString().trim().split('\n')
        .filter(Boolean).map(JSON.parse);
      assert(calls.length&&calls.every(call=>call.status===200&&call.version_matches),JSON.stringify(calls));
      return {result,calls};
    };
    const fullPicker=await pickerTrace(pq);
    const slimPicker=await pickerTrace({...pq,omit_account_label:true});
    assert(fullPicker.result.items.every(row=>row.account_name==='切换分页账号'));
    assert.deepEqual(slimPicker.result,{...fullPicker.result,items:fullPicker.result.items.map(row=>({...row,account_name:null}))});
    assert.equal(slimPicker.calls.length+1,fullPicker.calls.length);
    assert(fullPicker.calls.some(call=>call.actions.includes('iam:GetAccount')));
    assert(slimPicker.calls.every(call=>!call.actions.includes('iam:GetAccount')));
    console.log(JSON.stringify({project_picker_policy_calls:[fullPicker.calls.length,slimPicker.calls.length]}));
    const permissionRole=async(name,action,resource)=>{
      const document_json=JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Deny',Action:action,Resource:resource}]});
      const policy=await edit({kind:'policy',scope:account,name,document_json});
      const role=await edit({kind:'role',scope:account,name,policies:[policy]});
      const grant={scope:account,subject_kind:'user',subject:loginName,role};
      await edit({kind:'grant',...grant});return grant;
    };
    const detailDeny=await permissionRole('禁止单个项目详情','iam:GetProject',lastProject.arn);
    const keyQuery={...pq,query:lastProject.slug};
    assert.deepEqual((await request(admin,projects,keyQuery)).items,[]);
    assert.deepEqual((await request(admin,projectDirectory,keyQuery)).items.map(row=>row.id),[lastProject.id]);
    const ui=host('iam');ui.pathname='/projects';ui.search=new URLSearchParams({account:'switch-fixture',project:'',role:''});
    const tableRead=page.waitForResponse(r=>new URL(r.url()).pathname===projectDirectory);
    await page.goto(ui.href);
    assert.equal((await tableRead).status(),200);
    await page.getByRole('table').getByText(showName(12),{exact:true}).waitFor();
    const privateLabel={...pq,query:'切换分页账号'};
    const withAccountLabel=await request(admin,projectDirectory,privateLabel);
    assert(withAccountLabel.items.length>0&&withAccountLabel.items.every(row=>row.account_name==='切换分页账号'));
    const pickerPrivate={...privateLabel,omit_account_label:true};
    const slimPrivate=await pickerTrace(pickerPrivate);
    assert(slimPrivate.result.items.length>0&&slimPrivate.result.items.every(row=>row.account_name===null));
    assert(slimPrivate.calls.some(call=>call.actions.includes('iam:GetAccount')),'private-label search still has a read gate');
    const labelDeny=await permissionRole('禁止账号显示名称','iam:GetAccount','*');
    assert.deepEqual((await request(admin,projects,pickerPrivate)).items,[]);
    assert.deepEqual((await request(admin,projects,{...pq,omit_account_label:true})).items,
      slimPicker.result.items);
    const withoutLabel=await request(admin,projectDirectory,pq);
    assert.deepEqual(withoutLabel.items.map(row=>row.id),listing.items.map(row=>row.id));
    assert(withoutLabel.items.every(row=>row.account_name===null));
    assert.deepEqual((await request(admin,projectDirectory,privateLabel)).items,[]);
    const deniedLabelNext=await request(admin,projectDirectory,{...pq,cursor:listing.next_cursor});
    assert.deepEqual(deniedLabelNext.items.map(row=>row.id),moreProjects.items.map(row=>row.id));
    assert(deniedLabelNext.items.every(row=>row.account_name===null));
    await edit({kind:'revoke',...labelDeny});
    assert.deepEqual((await request(admin,projectDirectory,privateLabel)).items,withAccountLabel.items);
    const listDeny=await permissionRole('禁止账号项目管理列表','iam:ListProjects','*');
    await request(admin,projectDirectory,pq,403);
    assert((await request(admin,projects,pq)).items.length>0);
    await edit({kind:'revoke',...listDeny});
    await edit({kind:'revoke',...detailDeny});
    assert.deepEqual((await request(admin,projectDirectory,keyQuery)).items.map(row=>row.id),[lastProject.id]);
    console.log('IAM Project Management: distinct account ListProjects, no per-project detail decision, independent switcher permission and cursor, exact denial and same-session restore.');
    assert.deepEqual(faults,[]);
    console.log('IAM and deployed Kubernetes: remote virtual scroll over project and role pages, complete server search, selected labels, no duplicate directory reads on selection, project eligibility, cursor binding, revocation and explicit reset verified.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
