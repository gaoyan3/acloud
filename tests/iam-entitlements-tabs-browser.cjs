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
    const requests=[];
    page.on('request',r=>{if(new URL(r.url()).pathname===endpoint)requests.push(r.postDataJSON());});
    await page.goto(origin+'/iam/entitlements?account=default&project=&role=');
    const region=page.getByTestId('iam-entitlements');
    const tablist=region.getByRole('tablist');
    const names=['授权明细','角色与策略','策略引用'];
    await tablist.getByRole('tab',{name:names[0],exact:true}).waitFor();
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
    assert.deepEqual(requests.map(x=>x.tab),['grants','roles','policies','grants']);
    assert.ok(requests.every(x=>x.scope==='a/default'&&x.cursor===null));
    await page.setViewportSize({width:390,height:844});
    for(const name of names){
      const box=await tablist.getByRole('tab',{name,exact:true}).boundingBox();
      assert.ok(box&&box.x>=0&&box.x+box.width<=391);
    }
    console.log('Entitlements line tabs have no button fill; click, keyboard selection, underline, narrow viewport, and real API tab order verified.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
