const assert=require('node:assert/strict');
const {createServer}=require('node:http');
const {readFile}=require('node:fs/promises');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const dist=process.env.ACLOUD_AUDIT_TEST_DIST;
const account={kind:'account',id:'a/default',name:'default'};
const project={kind:'project',id:'a/default/default',name:'默认项目',parent:account.id};
const endpoint='/api/scoped/grant-audit-page';
const activeRole='a/default/account-admin';
const roleName='Audit fixture role';
const subjectName='Audit fixture group';
const initialRow={revision:307,operation:'grant',actor_username:'admin',subject_kind:'group',
  subject:'fixture-audit-group',subject_name:subjectName,role:'fixture-audit-role',role_name:roleName,
  scope:project.id,created_at:'2026-01-01T01:00:00.000000Z'};

(async()=>{
  let server,browser;
  try{
    let origin=process.env.ACLOUD_SCOPE_UI;
    if(dist){
      server=createServer(async(req,res)=>{
        const pathname=new URL(req.url,'http://localhost').pathname;
        const asset=pathname.match(/^\/iam\/assets\/([\w.-]+\.(?:js|css))$/)?.[1];
        try{
          const content=await readFile(path.join(dist,asset?'assets/'+asset:'index.html'));
          res.writeHead(200,{'Content-Type':!asset?'text/html':asset.endsWith('.js')?'text/javascript':'text/css'}).end(content);
        }catch{res.writeHead(404).end();}
      });
      await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
      origin='http://127.0.0.1:'+server.address().port;
    }
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
    const page=await browser.newPage();
    page.setDefaultTimeout(12000);
    let row=initialRow;
    if(dist){
      await page.route('**/api/scoped/workspace-context',route=>route.fulfill({json:{
        session_view:'workspace-v1',user:{id:'fixture-user',username:'admin'},account,selected:project,
        role_account:account.id,selected_role:{id:activeRole,name:'账号管理员'}}}));
      await page.route('**'+endpoint,route=>{
        const filter=route.request().postDataJSON().filter;
        const key={role:'role',actor:'actor_username',subject:'subject'}[filter?.field];
        return route.fulfill({json:{items:!filter||row[key]===filter.value?[row]:[],next_cursor:null}});
      });
    }else{
      const post=(uri,data)=>page.request.post(origin+uri,{data,headers:{Origin:origin}});
      assert.equal((await post('/api/login',{username:'admin',password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD})).status(),200);
      let rev=(await (await page.request.get(origin+'/api/session')).json()).revision;
      async function change(change){
        const response=await post('/api/scoped/changes',{change,expected_revision:rev});
        assert.equal(response.status(),201,await response.text());
        const data=await response.json();rev=data.revision;return data.id;
      }
      const role=await change({kind:'role',scope:project.id,name:roleName,policies:[]});
      const group=await change({kind:'group',scope:project.id,code:'audit-filter-smoke',name:subjectName});
      await change({kind:'grant',scope:project.id,subject_kind:'group',subject:group,role});
      row={...initialRow,role,subject:group};
    }
    await page.goto(origin+'/iam/grants?account=default&project=default&view=audit&role='+encodeURIComponent(activeRole));
    const region=page.getByRole('region',{name:'授权变更记录',exact:true});
    const search=region.getByRole('textbox',{name:'搜索授权变更记录'});
    const waitAudit=filter=>page.waitForResponse(r=>new URL(r.url()).pathname===endpoint&&
      JSON.stringify(r.request().postDataJSON().filter)===JSON.stringify(filter));
    const operationChange=page.waitForResponse(r=>new URL(r.url()).pathname===endpoint&&
      r.request().postDataJSON()?.operation==='grant');
    await region.getByRole('combobox',{name:'筛选变更类型'}).click();
    await page.getByRole('option',{name:'新增授权',exact:true}).click();
    assert.equal((await operationChange).status(),200);
    for(const [name,field,value] of [
      ['筛选角色 '+roleName,'role',row.role],
      ['筛选授权主体 用户组 '+subjectName,'subject',row.subject],
      ['筛选操作者 admin','actor','admin'],
    ]){
      const roleRow=region.getByRole('row').filter({has:page.getByRole('button',{name:'筛选角色 '+roleName,exact:true})});
      const outcome=waitAudit({field,value});
      await roleRow.getByRole('button',{name,exact:true}).click();
      const reply=await outcome;
      assert.equal(reply.status(),200,await reply.text());
      assert.equal(reply.request().postDataJSON().scope,project.id);
      assert.equal(reply.request().postDataJSON().cursor,null);
      assert.deepEqual(reply.request().postDataJSON().active_role,{account:account.id,role:activeRole});
      assert.equal(reply.request().postDataJSON().operation,'grant');
      assert.ok((await reply.json()).items.some(item=>item.role===row.role));
      assert.equal(await search.inputValue(),value);
      await region.getByText('已筛选：',{exact:true}).waitFor();
    }
    const reset=waitAudit(null);
    await region.getByRole('button',{name:'清除搜索条件',exact:true}).click();
    assert.equal((await reset).status(),200);
    assert.equal(await search.inputValue(),'');
    assert.equal(await region.getByText('已筛选：',{exact:true}).count(),0);
    const url=new URL(page.url());
    assert.equal(url.searchParams.get('project'),'default');
    assert.equal(url.searchParams.get('view'),'audit');
    assert.equal(url.searchParams.get('role'),activeRole);
    console.log('Audit inline filters use historical IDs/login, reset cursor, and preserve exact workspace.');
  }finally{
    if(browser)await browser.close();
    if(server)server.close();
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
