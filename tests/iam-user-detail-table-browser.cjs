const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI;
const password=process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
const scope='a/default';

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage({viewport:{width:1600,height:960}});
    page.setDefaultTimeout(12000);
    const post=(path,data)=>page.request.post(origin+'/api'+path,{data,headers:{Origin:origin}});
    assert.equal((await post('/login',{username:'admin',password})).status(),200);
    const session=async()=>(await (await page.request.get(origin+'/api/session')).json());
    async function change(change){
      const req=await post('/scoped/changes',{expected_revision:(await session()).revision,change});
      assert.equal(req.status(),201,await req.text());return req.json();
    }
    const list=slug=>page.goto(origin+'/iam/'+slug+'?account=default&project=&role=');
    await list('users');
    const link=page.locator('.iam-members-name').getByRole('link',{name:'admin',exact:true});
    await link.waitFor();
    const user=new URL(await link.getAttribute('href'),origin).searchParams.get('user');
    assert.ok(user);
    const group=await change({kind:'group',scope,code:'detail-table-fixture',name:'Detail table fixture'});
    await change({kind:'group_member',group:group.id,user});
    const table=locator=>locator.locator('.iam-list-table');
    async function shape(locator){
      const tr=locator.locator('tbody tr.arco-table-tr:not(.arco-table-empty-row)').first();
      await tr.waitFor();
      return locator.evaluate(el=>{
        const h=getComputedStyle(el.querySelector('th'));
        const td=el.querySelector('tbody tr.arco-table-tr:not(.arco-table-empty-row) td');
        const s=getComputedStyle(td);
        return [h.backgroundColor,h.fontWeight,Math.round(td.getBoundingClientRect().height),s.paddingLeft,s.whiteSpace,getComputedStyle(el).borderTopLeftRadius];
      });
    }
    await list('groups');
    const baseline=await shape(table(page).first());
    await list('users');
    const endpoint='/api/scoped/user-permissions-page';
    const reads=[];
    page.on('request',r=>{if(new URL(r.url()).pathname===endpoint)reads.push(r.postDataJSON());});
    await page.locator('.iam-members-name').getByRole('link',{name:'admin',exact:true}).click();
    const region=page.getByTestId('permission-summary');
    for(const [kind,tab,pagerName,searchName] of [
      ['roles','角色','关联角色分页','搜索角色授权'],
      ['groups','用户组','所属用户组分页','搜索所属用户组'],
    ]){
      await region.getByRole('tab',{name:tab,exact:true}).click();
      const panel=region.getByRole('tabpanel');
      assert.deepEqual(await shape(table(panel)),baseline,tab);
      const pager=panel.getByRole('navigation',{name:pagerName});
      const search=panel.getByRole('textbox',{name:searchName});
      const controls=panel.getByRole('group',{name:'列表操作'});
      const refresh=controls.getByRole('button',{name:/^刷新/});
      await pager.getByText('30 条 / 页',{exact:true}).waitFor();
      assert.equal(reads.find(r=>r.collection===kind).limit,30);
      const [a,b,t]=await Promise.all([search.boundingBox(),refresh.boundingBox(),table(panel).boundingBox()]);
      assert.ok(a.x<b.x&&Math.abs(a.y+a.height/2-b.y-b.height/2)<4&&b.y+b.height<t.y,tab+' balanced toolbar');
      assert.equal(await panel.locator('h2').evaluate(h=>getComputedStyle(h).borderBottomWidth),'1px');
      await pager.getByText('30 条 / 页',{exact:true}).click();
      const changed=page.waitForRequest(r=>new URL(r.url()).pathname===endpoint&&r.postDataJSON().limit===15);
      await page.getByRole('option',{name:'15 条 / 页',exact:true}).click();
      assert.equal((await changed).postDataJSON().collection,kind);
      await search.fill('zzz-no-visible-match');
      await panel.getByText(kind==='roles'?'当前范围没有匹配的角色授权':'当前范围没有匹配的用户组').waitFor();
      assert.equal(await pager.getByRole('button',{name:'下一页'}).isDisabled(),true);
      await search.fill('');
      await shape(table(panel));
    }
    await page.setViewportSize({width:390,height:844});
    for(const tab of ['角色','用户组']){
      await region.getByRole('tab',{name:tab,exact:true}).click();
      const panel=region.getByRole('tabpanel');
      const t=await table(panel).boundingBox();
      const pager=panel.getByRole('navigation',{name:/分页/});
      const p=await pager.boundingBox();
      assert.ok(t.x>=0&&t.x+t.width<=391&&p.x+p.width<=391,tab+' mobile list stays inside viewport');
    }
    console.log('User-detail roles and groups match the group list table; 30-row default, backend page-size changes, empty and narrow states verified.');
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
