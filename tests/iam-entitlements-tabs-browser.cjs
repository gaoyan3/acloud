const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI;

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage({viewport:{width:1440,height:900}});
    const login=await page.request.post(origin+'/api/login',{data:{username:'admin',password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD},headers:{Origin:origin}});
    assert.equal(login.status(),200,await login.text());
    const endpoint='/api/scoped/entitlements-page';
    const oldEndpoint='/api/scoped/entitlements';
    const retired=await page.request.post(origin+oldEndpoint,{data:{scope:'a/default'},headers:{Origin:origin}});
    assert.equal(retired.status(),404,await retired.text());
    const requests=[];
    const choiceCalls=[];
    const choices='/api/scoped/workspace-choices-page';
    const isFilterLookup=r=>new URL(r.url()).pathname===choices&&r.postDataJSON()?.within==='a/default'
      &&typeof r.postDataJSON()?.include_ancestors==='boolean';
    const obsoleteCalls=[];
    page.on('request',r=>{
      const pathname=new URL(r.url()).pathname;
      if(pathname===endpoint)requests.push(r.postDataJSON());
      if(isFilterLookup(r))choiceCalls.push(r.postDataJSON());
      if(pathname===oldEndpoint)obsoleteCalls.push(pathname);
    });
    await page.goto(origin+'/iam/entitlements?account=default&project=&role=');
    const region=page.getByTestId('iam-entitlements');
    const tablist=region.getByRole('tablist');
    const names=['授权明细','角色与策略','策略引用'];
    await tablist.getByRole('tab',{name:names[0],exact:true}).waitFor();
    const navigation=page.getByRole('navigation',{name:'管理工作区'});
    const overview=navigation.getByRole('link',{name:'授权全览',exact:true});
    assert.equal(await overview.getAttribute('aria-current'),'page');
    const overviewIcon=overview.locator('svg');
    assert.equal(await overviewIcon.getAttribute('aria-hidden'),'true');
    assert.ok((await overviewIcon.locator('path').getAttribute('d'))?.trim(),'the overview has a visible glyph path');
    const auditIcon=navigation.getByRole('link',{name:'变更记录',exact:true}).locator('svg');
    assert.notEqual(await overviewIcon.locator('path').getAttribute('d'),await auditIcon.locator('path').getAttribute('d'));
    const links=await navigation.getByRole('link').evaluateAll(items=>items.map(item=>{
      const svg=item.querySelector('svg');
      return [item.textContent,Boolean(svg?.querySelector('path')?.getAttribute('d')?.trim()),svg?.getBoundingClientRect().width];
    }));
    assert.ok(links.every(([,hasPath,width])=>hasPath&&width===18),JSON.stringify(links));
    assert.equal(await tablist.getByRole('tab').count(),3);
    const look=await tablist.getByRole('tab').evaluateAll(tabs=>tabs.map(t=>{
      const s=getComputedStyle(t);
      return [s.backgroundColor,s.borderTopWidth,t.tagName,t.classList.contains('arco-btn')];
    }));
    assert.ok(look.every(([bg,border,tag,pill])=>bg==='rgba(0, 0, 0, 0)'&&border==='0px'&&tag!=='BUTTON'&&!pill));
    await tablist.locator('.arco-tabs-header-ink').waitFor({state:'visible'});
    const table=region.getByRole('tabpanel').locator('.iam-list-table');
    await table.getByRole('columnheader',{name:'授权对象',exact:true}).waitFor();
    await region.getByRole('tab',{name:names[1],exact:true}).focus();
    await page.keyboard.press('Enter');
    await table.getByRole('columnheader',{name:'关联策略',exact:true}).waitFor();
    await tablist.getByRole('tab',{name:names[1],selected:true}).waitFor();
    await region.getByRole('tab',{name:names[2],exact:true}).click();
    await table.getByRole('columnheader',{name:'引用角色',exact:true}).waitFor();
    assert.equal(await tablist.getByRole('tab',{name:names[2]}).getAttribute('aria-selected'),'true');
    await tablist.getByRole('tab',{name:names[0],exact:true}).click();
    await table.getByRole('columnheader',{name:'授权对象',exact:true}).waitFor();
    assert.equal(await region.getByText('这里只展示已配置的授权关系。',{exact:false}).count(),0);
    assert.deepEqual(requests.map(x=>x.tab),['grants','roles','policies','grants']);
    assert.ok(requests.every(x=>x.scope==='a/default'&&x.cursor===null));
    assert.ok(requests.every(x=>x.limit===30),'overview uses the common initial page size');
    assert.deepEqual(obsoleteCalls,[],'overview uses only the paginated endpoint');
    assert.equal(choiceCalls.length,0,'overview tab reads must not request unopened filter choices');
    const panel=region.getByRole('tabpanel');
    const scopeFilter=panel.getByRole('combobox',{name:'筛选生效范围',exact:true});
    const filterOptions=page.waitForResponse(r=>isFilterLookup(r.request()));
    await scopeFilter.click();
    const options=await filterOptions;
    assert.equal(options.status(),200);
    assert.deepEqual(choiceCalls,[{within:'a/default',include_ancestors:false,query:'',limit:15,cursor:null}]);
    const available=(await options.json()).items;
    const account=available.find(row=>row.id==='a/default');
    assert.ok(account);
    const filtered=page.waitForResponse(r=>new URL(r.url()).pathname===endpoint
      &&r.request().postDataJSON()?.filter_scope===account.id);
    await page.getByRole('option',{name:account.name,exact:true}).click();
    assert.equal((await filtered).status(),200);
    assert.equal(requests.at(-1).filter_scope,account.id);
    await panel.locator('.iam-list-toolbar.iam-list-toolbar-split').getByRole('button',{name:'刷新授权全览',exact:true}).waitFor();
    await table.getByRole('columnheader',{name:'主体资源名',exact:true}).waitFor();
    await table.getByRole('columnheader',{name:'角色资源名',exact:true}).waitFor();
    const size=panel.getByLabel('每页条数',{exact:true});
    await size.click();
    const enlarged=page.waitForResponse(r=>new URL(r.url()).pathname===endpoint&&r.request().postDataJSON().limit===50);
    await page.getByRole('option',{name:'50 条 / 页',exact:true}).click();
    assert.equal((await enlarged).status(),200);
    assert.equal(requests.at(-1).cursor,null);
    await region.getByRole('tab',{name:names[1],exact:true}).click();
    await table.getByRole('columnheader',{name:'资源名',exact:true}).waitFor();
    const relation=panel.getByRole('button',{name:/^查看(关联|更多)$/}).first();
    await relation.waitFor();
    const detailReply=page.waitForResponse(r=>new URL(r.url()).pathname===endpoint&&r.request().postDataJSON().tab==='role_policies');
    await relation.click();
    const linked=await detailReply;
    assert.equal(linked.status(),200);
    const link=linked.request().postDataJSON();
    assert.ok(link.target && link.link_view, 'the selected role and effective scope both travel with the request');
    const dialog=page.getByRole('dialog');
    await dialog.getByRole('columnheader',{name:'资源名',exact:true}).waitFor();
    await page.keyboard.press('Escape');
    await dialog.waitFor({state:'hidden'});
    await page.setViewportSize({width:390,height:844});
    for(const name of names){
      const box=await tablist.getByRole('tab',{name,exact:true}).boundingBox();
      assert.ok(box&&box.x>=0&&box.x+box.width<=391);
    }
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1),'narrow tables scroll inside their panel');
    console.log('Entitlements: standard toolbar and server page size, separate ARN columns, linked-policy dialog, keyboard tabs and narrow fit verified.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
