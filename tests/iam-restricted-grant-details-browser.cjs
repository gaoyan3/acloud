const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI;
const scope='a/default/default',account='a/default',role='a/default/account-admin';
const restricted='/api/scoped/restricted-grants-page';
const monitored=new Set([restricted,'/api/scoped/user-permissions-page','/api/scoped/group-members-page',
  '/api/scoped/group-item','/api/scoped/grants-page','/api/scoped/catalog-relations-page']);

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage();
    page.setDefaultTimeout(12000);
    const post=(uri,data)=>page.request.post(origin+'/api'+uri,{data,headers:{Origin:origin}});
    const login=await post('/login',{username:'admin',password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD});
    assert.equal(login.status(),200,await login.text());
    const session=await (await page.request.get(origin+'/api/session')).json();
    const user=session.user.id;
    let {revision}=session;
    async function change(change){
      const response=await post('/scoped/changes',{expected_revision:revision,change});
      assert.equal(response.status(),201,await response.text());
      const payload=await response.json();
      revision=payload.revision;
      return payload.id;
    }
    const group=await change({kind:'group',scope,code:'restricted-detail-ui',name:'Restricted detail fixture group'});
    const fixtureRole=await change({kind:'role',scope,name:'Restricted detail fixture role',policies:[]});
    const url=(path,extras={},project='default')=>origin+'/iam/'+path+'?'+new URLSearchParams({account:'default',project,role,...extras});
    const seen=[];
    page.on('request',req=>{
      const path=new URL(req.url()).pathname;
      if(monitored.has(path))seen.push(path);
    });
    for(const [kind,id,path,params,defaultTab,tab,loaded] of [
      ['user',user,'users/permissions',{user},'角色','受限授权','关联角色分页'],
      ['group',group,'groups/actions',{action:'members',id:group},'用户','受限授权','组员分页'],
      ['role',fixtureRole,'roles/actions',{action:'detail',id:fixtureRole},'关联策略','受限授权',null],
    ]){
      seen.length=0;
      await page.goto(url(path,params));
      await page.getByRole('tab',{name:defaultTab,exact:true,selected:true}).waitFor();
      if(loaded)await page.getByRole('navigation',{name:loaded,exact:true}).getByText(/本页 [0-9]+ 条/).waitFor();
      else await page.getByRole('heading',{name:'Restricted detail fixture role',exact:true}).waitFor();
      assert.ok(!seen.includes(restricted),kind+' detail preloaded restricted data');
      const start=seen.length;
      const request=page.waitForResponse(r=>new URL(r.url()).pathname===restricted);
      await page.getByRole('tab',{name:tab,exact:true}).click();
      const result=await request;
      assert.equal(result.status(),200,await result.text());
      assert.deepEqual(result.request().postDataJSON(),{scope,active_role:{account,role},
        filter:{kind,id},limit:30,cursor:null});
      const region=page.getByRole('region',{name:'受限授权绑定列表',exact:true});
      await region.getByText(/本页 0 条/).waitFor();
      assert.deepEqual(seen.slice(start),[restricted]);
      assert.equal(await region.getByRole('button',{name:/撤销|新增|添加/}).count(),0);
      if(kind==='user'){
        await region.getByText(/不包含从用户组继承/).waitFor();
        const sourceStart=seen.length;
        const [inheritedReply]=await Promise.all([
          page.waitForResponse(r=>new URL(r.url()).pathname===restricted&&
            r.request().postDataJSON().filter?.kind==='inherited_user'),
          page.getByRole('button',{name:'用户组继承',exact:true}).click(),
        ]);
        assert.equal(inheritedReply.status(),200,await inheritedReply.text());
        assert.deepEqual(inheritedReply.request().postDataJSON(),{scope,active_role:{account,role},
          filter:{kind:'inherited_user',id},limit:30,cursor:null});
        await region.getByText(/当前所属用户组/).waitFor();
        await region.getByText(/本页 0 条/).waitFor();
        assert.deepEqual(seen.slice(sourceStart),[restricted]);
        seen.length=0;
        await page.reload();
        await page.getByRole('tab',{name:tab,exact:true,selected:true}).waitFor();
        await region.getByText(/本页 0 条/).waitFor();
        assert.deepEqual(seen,[restricted],'bookmark must not preload the ordinary user collections');
      }
    }
    // An account URL with a project-only view bookmark must not issue a cross-project read.
    seen.length=0;
    await page.goto(url('users/permissions',{user,view:'restricted'},''));
    await page.getByRole('tab',{name:'角色',exact:true,selected:true}).waitFor();
    assert.equal(await page.getByRole('tab',{name:'受限授权',exact:true}).count(),0);
    assert.ok(!seen.includes(restricted));
    await change({kind:'delete_group',group});
    await change({kind:'delete_role',role:fixtureRole});
    console.log('User, group and role details load one exact restricted binding query only on demand; account bookmarks cannot start it.');
  }finally{
    await browser.close();
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
