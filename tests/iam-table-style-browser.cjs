// Visual consistency on real test data; verify computed styles, not class names alone.
const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI,password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage({viewport:{width:1440,height:960}});
    page.setDefaultTimeout(15000);
    const post=(path,data)=>page.request.post(origin+'/api'+path,{data,headers:{Origin:origin}});
    assert.equal((await post('/login',{username:'admin',password})).status(),200);
    const revision=(await (await page.request.get(origin+'/api/session')).json()).revision;
    const seeded=await post('/scoped/changes',{expected_revision:revision,change:{
      kind:'group',scope:'a/default',code:'table-fixture',name:'统一表格验证组'
    }});
    assert.equal(seeded.status(),201,await seeded.text());
    const to=slug=>page.goto(origin+'/iam/'+slug+'?account=default&project=&role=');
    async function shape(){
      console.log("checking",new URL(page.url()).pathname);
      const table=page.locator('.iam-list-table').first();
      await table.locator('tbody tr.arco-table-tr:not(.arco-table-empty-row)').first().waitFor();
      return table.evaluate(el=>{
        const header=el.querySelector('th'),cell=el.querySelector('tbody tr.arco-table-tr:not(.arco-table-empty-row) td');
        const hs=getComputedStyle(header),cs=getComputedStyle(cell);
        return {header:hs.backgroundColor,weight:hs.fontWeight,height:Math.round(cell.getBoundingClientRect().height),
          cellInset:cs.paddingLeft,nowrap:cs.whiteSpace,radius:getComputedStyle(el).borderTopLeftRadius};
      });
    }
    await to('groups');
    const baseline=await shape();
    assert.equal(baseline.header,'rgb(245, 246, 248)');
    assert.equal(baseline.height,51);
    for(const tab of ['users','roles','policies','projects','grants','entitlements']){
      await to(tab);
      const got=await shape();
      if(tab==='entitlements'){
        // The overview puts a scope hint beneath a resource and may list
        // several related objects. Don't clip those multi-line cells.
        assert.ok(got.height>=baseline.height);
        assert.deepEqual({...got,height:baseline.height},baseline,tab);
      }else assert.deepEqual(got,baseline,tab);
    }
    await page.setViewportSize({width:1600,height:960});
    for(const [route,refresh,settings,primary] of [
      ['users','刷新用户','设置用户表格列','添加用户'],['groups','刷新用户组','设置用户组表格列','新建用户组'],
      ['roles','刷新角色','设置角色表格列','新建角色'],['policies','刷新策略','设置策略表格列','新建策略'],
      ['projects','刷新项目','设置项目表格列','新建项目'],['grants','刷新授权绑定',null,'新增授权'],
    ]){
      await to(route);
      const table=page.locator('.iam-list-table').first();
      const toolbar=page.locator('.iam-list-toolbar-split').first();
      const tools=toolbar.getByRole('group',{name:'列表操作',exact:true});
      const search=toolbar.getByRole('textbox').first();
      const title=page.locator('.iam-list-title-row');
      const divider=await title.evaluate(el=>({width:getComputedStyle(el).borderBottomWidth,right:el.getBoundingClientRect().right}));
      assert.equal(divider.width,'1px',route+' title divider');
      const refreshButton=tools.getByRole('button',{name:refresh,exact:true});
      const create=tools.getByRole('button',{name:primary,exact:true});
      await create.waitFor();
      const [t,s,r,c]=await Promise.all([table.boundingBox(),search.boundingBox(),refreshButton.boundingBox(),create.boundingBox()]);
      assert.ok(Math.abs(divider.right-t.x-t.width)<=2,route+' title divider aligned to table');
      assert.ok(s.x<r.x&&r.x<c.x&&Math.abs(t.x+t.width-c.x-c.width)<=2,route+' toolbar edge');
      assert.ok(Math.abs(r.y+r.height/2-s.y-s.height/2)<=2&&r.y+r.height/2<t.y,route+' same-row toolbar');
      if(route==='roles'){
        await table.locator('tbody tr.arco-table-tr:not(.arco-table-empty-row)').first().waitFor();
        const fits=await table.locator('.iam-list-row-actions').evaluateAll(rows=>rows.every(row=>{
          const cell=row.closest('td').getBoundingClientRect();
          return Array.from(row.children,e=>e.getBoundingClientRect()).every(e=>e.right<=cell.right-3);
        }));
        assert.ok(fits,'role row actions must fit in their column');
      }
      if(settings){
        const toggle=tools.getByRole('button',{name:settings,exact:true});
        const box=await toggle.boundingBox();
        assert.ok(r.x<box.x&&box.x<c.x,route+' tools order');
      }
    }
    await to('users');
    const userTable=page.locator('.iam-members-table');
    const userToolbar=page.locator('.iam-list-toolbar-split');
    const loginCol=userTable.getByRole('columnheader',{name:'登录名',exact:true});
    const reload=page.waitForRequest(r=>new URL(r.url()).pathname==='/api/scoped/workspace-members-page');
    await userToolbar.getByRole('button',{name:'刷新用户',exact:true}).click();
    assert.equal((await reload).postDataJSON().limit,30);
    const settings=userToolbar.getByRole('button',{name:'设置用户表格列',exact:true});
    await settings.click();
    const loginSetting=page.getByRole('checkbox',{name:'登录名',exact:true});
    await loginSetting.locator('xpath=ancestor::label').click();
    assert.equal(await loginSetting.isChecked(),false);
    await loginCol.waitFor({state:'hidden'});
    await loginSetting.locator('xpath=ancestor::label').click();
    assert.equal(await loginSetting.isChecked(),true);
    await loginCol.waitFor();
    await page.keyboard.press('Escape');
    await to('grants');
    await page.getByRole('navigation',{name:'管理工作区',exact:true}).getByRole('link',{name:'变更记录',exact:true}).click();
    await page.getByRole('navigation',{name:'管理工作区',exact:true}).getByRole('link',{name:'授权绑定',exact:true}).click();
    await page.getByRole('group',{name:'列表操作',exact:true}).getByRole('button',{name:'新增授权',exact:true}).waitFor();
    // On wide screens, extra space belongs to the ARN, not the short user name.
    for(const width of [900,1200,1600]){
      await page.setViewportSize({width,height:900});
      await to('users');
      const row=page.locator('.iam-members-table tbody tr.arco-table-tr:not(.arco-table-empty-row)').first();
      await row.waitFor();
      const bounds=await row.evaluate(el=>Array.from(el.cells,c=>{
        const r=c.getBoundingClientRect();return {left:r.left,width:r.width};
      }));
      assert.equal(bounds.length,5);
      assert.ok(bounds[1].left-bounds[0].left<=172,JSON.stringify({width,bounds}));
      assert.ok(bounds[2].width>=140,JSON.stringify({width,bounds}));
      console.log('user table column widths',width,bounds.map(b=>Math.round(b.width)));
    }
    await page.setViewportSize({width:390,height:844});
    for(const tab of ['groups','users','roles','policies','projects','grants']){
      await to(tab);
      const table=page.locator('.iam-list-table').first();
      await table.locator('tbody tr.arco-table-tr:not(.arco-table-empty-row)').first().waitFor();
      const dimensions=await table.evaluate(el=>({table:el.getBoundingClientRect().width,viewport:document.documentElement.clientWidth}));
      assert.ok(dimensions.table<=dimensions.viewport,JSON.stringify({tab,...dimensions}));
      for(const button of await page.locator('.iam-list-toolbar-split').first().getByRole('group',{name:'列表操作'}).getByRole('button').all()){
        const b=await button.boundingBox();
        assert.ok(b&&b.x>=0&&b.x+b.width<=dimensions.viewport+1,tab+' clipped mobile button');
      }
    }
    console.log('Seven IAM lists share the group table header color, row height, cell padding and whitespace; primary IAM lists fit a 390px viewport.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
