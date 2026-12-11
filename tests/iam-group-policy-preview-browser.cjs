const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    const page=await browser.newPage({viewport:{width:1440,height:960}});
    page.setDefaultTimeout(14000);
    const origin=process.env.ACLOUD_SCOPE_UI,account='a/default',project=account+'/default';
    const post=(route,data)=>page.request.post(origin+'/api'+route,{data,headers:{Origin:origin}});
    assert.equal((await post('/login',{username:'admin',password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD})).status(),200);
    async function change(change){
      const {revision}=await (await page.request.get(origin+'/api/session')).json();
      const response=await post('/scoped/changes',{change,expected_revision:revision});
      assert.equal(response.status(),201,await response.text());
      return (await response.json()).id;
    }
    const title='Same group preview policy',roleName='Group role preview fixture';
    const doc=Action=>JSON.stringify({Version:'2012-10-17',Statement:[{Effect:'Allow',Action,Resource:'*'}]});
    const projectPolicy=await change({kind:'policy',scope:project,name:title,document_json:doc('dns:ListRecords')});
    const sharedPolicy=await change({kind:'policy',scope:account,name:title,reusable:true,document_json:doc('dns:ListZones')});
    const role=await change({kind:'role',scope:project,name:roleName,policies:[projectPolicy,sharedPolicy]});
    const group=await change({kind:'group',scope:project,name:'Group preview policy fixture',code:'preview-policy-fixture'});
    await change({kind:'grant',scope:project,subject_kind:'group',subject:group,role});
    const writes=[];
    page.on('request',r=>{if(new URL(r.url()).pathname==='/api/scoped/changes')writes.push(r.postDataJSON());});
    await page.goto(origin+'/iam/groups?account=default&project=default&role=');
    await page.getByRole('link',{name:'preview-policy-fixture',exact:true}).click();
    await page.getByRole('tab',{name:'权限',exact:true}).click();
    await page.getByRole('button',{name:'展开策略 '+roleName,exact:true}).click();
    const preview=page.getByRole('region',{name:'角色关联策略 '+roleName,exact:true});
    const selection=preview.getByRole('combobox',{name:'选择要预览的策略',exact:true});
    const response=await post('/scoped/catalog-page',{workspace:{scope:project,all_projects:false},kind:'policy',linked_role:role,limit:30});
    assert.equal(response.status(),200,await response.text());
    const {items}=await response.json();
    assert.deepEqual(new Set(items.map(p=>p.id)),new Set([projectPolicy,sharedPolicy]));
    assert.ok(items.every(p=>p.name===title&&p.arn));
    assert.notEqual(items[0].arn,items[1].arn);
    for(const [id,ownAction,otherAction] of [[projectPolicy,'dns:ListRecords','dns:ListZones'],[sharedPolicy,'dns:ListZones','dns:ListRecords']]){
      const item=items.find(p=>p.id===id);
      await selection.click();
      const options=page.getByRole('option');
      await options.first().waitFor();
      const labels=await options.allTextContents();
      assert.equal(labels.length,2);
      assert.ok(labels.every(label=>label.includes(title)));
      assert.equal(new Set(labels).size,2,JSON.stringify(labels));
      await options.filter({hasText:item.arn}).click();
      await preview.getByLabel('当前策略资源名').getByText(item.arn,{exact:true}).waitFor();
      await preview.getByText(ownAction,{exact:false}).first().waitFor();
      assert.equal(await preview.getByText(otherAction,{exact:false}).count(),0);
    }
    assert.deepEqual(writes,[]);
    console.log('Group permission preview distinguishes same-named account and project policies; each document matches its ID and preview performs no writes.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exit(1);});
