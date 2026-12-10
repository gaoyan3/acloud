// API + real Chromium in a disposable workspace. Same display name in two scopes.
const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI,password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
const account='a/owner-audit',project=account+'/observability';
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage({viewport:{width:1440,height:960}});
    page.setDefaultTimeout(15000);
    const post=(path,data)=>page.request.post(origin+'/api'+path,{data,headers:{Origin:origin}});
    assert.equal((await post('/login',{username:'admin',password})).status(),200);
    let revision=(await(await page.request.get(origin+'/api/session')).json()).revision;
    async function write(change){
      const res=await post('/scoped/changes',{expected_revision:revision,change});
      assert.equal(res.status(),201,await res.text());
      const j=await res.json();revision=j.revision;return j.id;
    }
    await write({kind:'account',code:'owner-audit',name:'归属验证账号',owner_user:'admin'});
    await write({kind:'project',account,code:'observability',name:'可观测平台'});
    const accountGroup=await write({kind:'group',scope:account,code:'same-name',name:'同名开发组'});
    const projectGroup=await write({kind:'group',scope:project,code:'same-name',name:'同名开发组'});
    const dir=await post('/scoped/groups-page',{scope:account,all_projects:true,limit:30});
    assert.equal(dir.status(),200,await dir.text());
    const byId=new Map((await dir.json()).items.map(x=>[x.id,x]));
    assert.deepEqual([byId.get(accountGroup).owner_name,byId.get(projectGroup).owner_name],
      ['归属验证账号','可观测平台']);
    const list=p=>origin+'/iam/groups?'+new URLSearchParams({account:'owner-audit',project:p,role:''});
    for(const search of ['', 'observability']){
      await page.goto(list(search));
      const region=page.getByRole('region',{name:'用户组列表',exact:true});
      await region.getByRole('columnheader',{name:'归属范围',exact:true}).waitFor();
      await region.getByRole('cell',{name:/项目级\s*归属验证账号 \/ 可观测平台/}).waitFor();
      if(!search){
        await region.getByRole('cell',{name:/账号级\s*归属验证账号/}).waitFor();
        assert.equal(await region.getByRole('row').filter({hasText:'同名开发组'}).count(),2);
        await region.getByRole('button',{name:'设置用户组表格列',exact:true}).click();
        assert.equal(await page.getByRole('checkbox',{name:/实际归属|归属范围/}).count(),0);
      }
    }
    console.log('Owner column shows level and full authorized account/project display names for same-name groups.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
