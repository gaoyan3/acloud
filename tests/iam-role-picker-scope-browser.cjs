const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI;
const account='a/default', roleName='Scope picker operator';
const endpoint='/scoped/workspace-roles-page';

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,
    args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage({viewport:{width:1440,height:960}});
    page.setDefaultTimeout(12000);
    const post=(route,data)=>page.request.post(origin+'/api'+route,{data,headers:{Origin:origin}});
    assert.equal((await post('/login',{username:'admin',password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD})).status(),200);
    await page.goto(origin+'/iam/users?account=default&project=&role=');
    const admin=page.locator('.iam-members-name').getByRole('link',{name:'admin',exact:true});
    const user=new URL(await admin.getAttribute('href'),origin).searchParams.get('user');
    let rev=(await (await page.request.get(origin+'/api/session')).json()).revision;
    async function change(change){
      const r=await post('/scoped/changes',{expected_revision:rev,change});
      assert.equal(r.status(),201,await r.text());const data=await r.json();rev=data.revision;return data;
    }
    async function list(query,scope=account,other={}){
      const r=await post(endpoint,{account,scope,query,limit:10,...other});
      assert.equal(r.status(),200,await r.text());return r.json();
    }
    const {id:role}=await change({kind:'role',scope:account,name:roleName,reusable:true,policies:[]});
    const {id:accountRole}=await change({kind:'role',scope:account,name:'Scope picker reviewer',policies:[]});
    const grant=(role,scope)=>change({kind:'grant',scope,role,subject:user,subject_kind:'user'});
    await grant(accountRole,account);
    const projects=[];
    for(let i=0;i<6;i++){
      const name=i===5?'Picker Restricted fixture':'Picker Project '+i;
      const {id}=await change({kind:'project',account,code:'picker-scope-'+i,name});
      projects.push({id,name});
      await grant(role,id);
    }
    const restricted=projects.at(-1);
    const {items:[before]}=await list(roleName);
    const statement={Effect:'Deny',Action:'iam:GetRole',Resource:before.arn};
    const {id:deny}=await change({kind:'policy',scope:restricted.id,name:'Picker scoped role deny',
      document_json:JSON.stringify({Version:'2012-10-17',Statement:[statement]})});
    const {id:guard}=await change({kind:'role',scope:restricted.id,name:'Picker local guard',policies:[deny]});
    await grant(guard,restricted.id);

    const {items:[after]}=await list(roleName);
    assert.equal(after.id,role);
    assert.equal(after.grant_scope_count,5);
    assert.deepEqual(after.grant_scope_preview,projects.slice(0,3).map(p=>({...p,kind:'project'})));
    assert.deepEqual((await list('Picker Project 4')).items.map(r=>r.id),[role]);
    assert.ok(!(await list(restricted.name)).items.some(r=>r.id===role),'denied scope cannot be used as a search match');
    const {items:[only]}=await list(roleName,projects[0].id);
    assert.equal(only.id,role);
    assert.equal(only.grant_scope_preview,undefined,'no annotations in a specific project');
    const first=await list('Scope picker',account,{limit:1});
    const second=await list('Scope picker',account,{limit:1,cursor:first.next_cursor});
    assert.deepEqual(new Set([...first.items,...second.items].map(r=>r.id)),new Set([role,accountRole]));
    assert.deepEqual([...first.items,...second.items].find(r=>r.id===accountRole).grant_scope_preview,
      [{kind:'account',id:account,name:'default'}]);

    const current=()=>new URL(page.url()).pathname;
    const initial=current();
    const projectPicker=page.getByTestId('project-switch');
    await projectPicker.click();
    const projectSearch=projectPicker.getByPlaceholder('搜索项目名称或 ID');
    await projectSearch.fill(projects[4].name);
    await page.getByRole('option',{name:projects[4].name,exact:true}).waitFor();
    assert.equal(await page.getByText(/^已显示全部 /).count(),0);
    await projectSearch.fill('missing-project-fixture-7643');
    await page.getByText('没有匹配的项目',{exact:true}).waitFor();
    await page.keyboard.press('Escape');
    const chooser=page.getByTestId('role-choice');
    await chooser.click();
    const filter=chooser.locator('input');
    await filter.fill('Picker Project 4');
    const row=page.getByRole('option',{name:roleName,exact:true});
    await row.getByText('另 2 个范围',{exact:false}).waitFor();
    assert.equal(await page.getByText(/^已显示全部 /).count(),0);
    assert.match(await row.innerText(),/项目：Picker Project 4/);
    assert.match(await row.getAttribute('aria-description'),/项目：Picker Project 4/);
    const out=process.env.ACLOUD_CONSOLE_OUT;
    if(out)await page.screenshot({path:path.join(out,'iam-role-picker-grant-scopes.png')});
    await row.click();
    assert.equal(current(),initial);
    await chooser.getByText(roleName,{exact:true}).waitFor();
    assert.equal(await chooser.getByText('另 2 个范围',{exact:false}).count(),0);
    console.log('Account-wide role chooser: project/account labels, bounded preview, scope search, explicit deny, cursor and stable selection verified.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
