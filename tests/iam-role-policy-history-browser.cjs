const assert=require("node:assert/strict");
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||"playwright-core");

const origin=process.env.ACLOUD_SCOPE_UI;
const account="a/default", project=account+"/default";
const reader="system/builtin-account-reader";
const endpoint="/api/scoped/role-policy-audit-page";
const name="Policy history fixture";
const sameName="Same-name audit policy";

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:["--no-sandbox","--disable-dev-shm-usage"]});
  try{
    const page=await browser.newPage();
    page.setDefaultTimeout(12000);
    const post=(route,data)=>page.request.post(origin+"/api"+route,{data,headers:{Origin:origin}});
    const login=await post("/login",{username:"admin",password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD});
    assert.equal(login.status(),200,await login.text());
    const session=await (await page.request.get(origin+"/api/session")).json();
    let revision=session.revision;
    const change=async change=>{
      const r=await post("/scoped/changes",{expected_revision:revision,change});
      assert.equal(r.status(),201,await r.text());
      const data=await r.json();revision=data.revision;return data;
    };
    await change({kind:"grant",scope:account,subject_kind:"user",subject:"admin",role:reader});
    const document_json=JSON.stringify({Version:"2012-10-17",Statement:[{Effect:"Allow",Action:"docs:Get",Resource:"*"}]});
    const policy=async (scope,reusable=false)=>(await change({kind:"policy",scope,name:sameName,reusable,document_json})).id;
    const first=await policy(project);
    const second=await policy(project);
    const parent=await policy(account,true);
    const role=(await change({kind:"role",scope:project,name,policies:[first,second]})).id;
    const createdRevision=revision;
    const emptyRole=(await change({kind:"role",scope:project,name:"Empty history fixture",policies:[]})).id;
    const delta=(attach,detach)=>change({kind:"role_policy_delta",role,attach,detach});
    for(let i=0;i<30;i++){
      await delta(i%2===0?[]:[second],i%2===0?[second]:[]);
    }
    await delta([parent],[]);
    const exact=await post("/scoped/catalog-page",{workspace:{scope:project},kind:"policy",linked_role:role,limit:15});
    assert.equal(exact.status(),200,await exact.text());
    const current=(await exact.json()).items;
    const arnA=current.find(p=>p.id===first).arn;
    const arnB=current.find(p=>p.id===second).arn;
    assert.notEqual(arnA,arnB);
    const requests=[],writes=[];
    page.on("request",r=>{
      const path=new URL(r.url()).pathname;
      if(path===endpoint)requests.push(r.postDataJSON());
      if(path==="/api/scoped/changes")writes.push(r.postDataJSON());
    });
    const roleUrl=(id=role,choice="",tab=false)=>origin+"/iam/roles/actions?"+new URLSearchParams({
      account:"default",project:"",role:choice,action:"detail",id,resource_view:project,
      ...(tab?{detail_tab:"policy_history"}:{}),
    });
    const responseFor=()=>page.waitForResponse(r=>new URL(r.url()).pathname===endpoint);
    await page.goto(roleUrl());
    await page.getByRole("heading",{name,exact:true}).waitFor();
    const tab=page.getByRole("tab",{name:"策略变更记录",exact:true});
    const region=page.getByRole("region",{name:"策略变更记录",exact:true});
    await page.getByRole("tab",{name:"关联用户组",exact:true}).click();
    await page.getByRole("region",{name:"关联用户组列表",exact:true}).waitFor();
    assert.equal(requests.length,0,"other role tabs must not fetch history");
    await page.getByRole("tab",{name:"关联策略",exact:true}).click();
    await page.getByRole("region",{name:"关联策略列表",exact:true}).getByText(sameName).first().waitFor();
    assert.equal(requests.length,0);
    const firstReply=responseFor();
    await tab.click();
    const firstPage=await firstReply;
    assert.equal(firstPage.status(),200,await firstPage.text());
    assert.deepEqual(requests[0],{scope:project,role,active_role:null,limit:30,cursor:null});
    assert.equal(new URL(page.url()).searchParams.get("detail_tab"),"policy_history");
    assert.equal(new URL(page.url()).searchParams.get("project"),"","opening history must not change workspace selection");
    await region.getByText("部分引用未显示",{exact:true}).waitFor();
    assert.equal(await region.getByText(parent,{exact:true}).count(),0);
    const next=responseFor();
    await region.getByRole("button",{name:"下一页",exact:true}).click();
    const nextPage=await next;
    assert.equal(nextPage.status(),200,await nextPage.text());
    const rows=(await nextPage.json()).items;
    assert.equal(rows.at(-1).revision,createdRevision);
    const created=region.getByRole("row").filter({hasText:"创建角色"});
    await created.getByText(arnA,{exact:true}).waitFor();
    await created.getByText(arnB,{exact:true}).waitFor();
    assert.equal(await created.getByRole("button").count(),0,"historical refs are plain text");

    // A lighter page still uses the real server's cursor, restarting at page 1.
    const size=region.getByLabel("策略变更记录每页条数",{exact:true});
    await size.click();
    assert.equal(await page.getByRole("option",{name:"50 条 / 页",exact:true}).count(),0);
    const smaller=responseFor();
    await page.getByRole("option",{name:"15 条 / 页",exact:true}).click();
    const smallPage=await smaller;
    assert.equal(smallPage.status(),200);
    const smallItems=(await smallPage.json()).items;
    assert.equal(smallItems.length,15);
    assert.deepEqual(requests.at(-1),{scope:project,role,active_role:null,limit:15,cursor:null});
    const smallNext=responseFor();
    await region.getByRole("button",{name:"下一页",exact:true}).click();
    const smallLater=await smallNext;
    assert.equal(smallLater.status(),200);
    assert.equal(requests.at(-1).limit,15);
    assert.ok(requests.at(-1).cursor);
    const laterItems=(await smallLater.json()).items;
    assert.equal(laterItems.length,15);
    assert.ok(laterItems[0].revision<smallItems.at(-1).revision);
    const resizedRefresh=responseFor();
    await region.getByRole("button",{name:"刷新策略变更记录",exact:true}).click();
    assert.equal((await resizedRefresh).status(),200);
    assert.deepEqual(requests.at(-1),{scope:project,role,active_role:null,limit:15,cursor:null});

    const filter=region.getByLabel("筛选策略变更类型",{exact:true});
    const pickOperation=async label=>{
      const changed=responseFor();
      await filter.click();
      await page.getByRole("option",{name:label,exact:true}).click();
      const response=await changed;
      assert.equal(response.status(),200,await response.text());
      return response.json();
    };
    const creates=await pickOperation("创建角色");
    assert.deepEqual(requests.at(-1),{scope:project,role,active_role:null,limit:15,cursor:null,operation:"role"});
    assert.deepEqual(creates.items.map(x=>x.revision),[createdRevision],"server finds the older creation before slicing");
    assert.equal(creates.next_cursor,null);
    const edits=await pickOperation("更新关联策略");
    assert.equal(requests.at(-1).operation,"role_policies");
    assert.deepEqual(edits.items.map(x=>x.operation),Array(15).fill("role_policies"));
    assert.ok(edits.next_cursor);
    const continued=responseFor();
    await region.getByRole("button",{name:"下一页",exact:true}).click();
    const secondEditPage=await continued;
    assert.equal(secondEditPage.status(),200);
    const nextEdits=(await secondEditPage.json()).items;
    assert.deepEqual(nextEdits.map(x=>x.operation),Array(15).fill("role_policies"));
    assert.ok(nextEdits[0].revision<edits.items.at(-1).revision);
    const mismatch=await post("/scoped/role-policy-audit-page",{scope:project,role,limit:15,
      cursor:edits.next_cursor,operation:"role"});
    assert.equal(mismatch.status(),400);
    const clear=await pickOperation("全部变更");
    assert.deepEqual(requests.at(-1),{scope:project,role,active_role:null,limit:15,cursor:null});
    assert.equal(clear.items[0].revision,smallItems[0].revision);
    const requestCount=requests.length;
    await page.goBack();
    await page.getByRole("tab",{name:"关联策略",exact:true,selected:true}).waitFor();
    assert.equal(await tab.getAttribute("aria-selected"),"false");
    assert.equal(requests.length,requestCount);
    const forward=responseFor();
    await page.goForward();
    assert.equal((await forward).status(),200);
    assert.equal(requests.at(-1).cursor,null,"re-opening history starts at first page");

    const denied=responseFor();
    await page.goto(roleUrl(role,reader,true));
    assert.equal((await denied).status(),403);
    assert.deepEqual(requests.at(-1).active_role,{account,role:reader});
    await region.getByText("当前角色没有查看此角色策略变更记录的权限。",{exact:true}).waitFor();
    assert.equal(await region.getByText(arnB,{exact:true}).count(),0);
    const deniedFilter=await post("/scoped/role-policy-audit-page",{scope:project,role,limit:15,
      active_role:{account,role:reader},operation:"role"});
    assert.equal(deniedFilter.status(),403);
    const noChanges=responseFor();
    await page.goto(roleUrl(emptyRole,"",true));
    assert.equal((await noChanges).status(),200);
    await region.getByText("暂无策略变更记录。",{exact:true}).waitFor();
    await pickOperation("创建角色");
    await region.getByText("没有匹配的策略变更记录。",{exact:true}).waitFor();
    const beforeRollback=responseFor();
    await page.goto(roleUrl(role,"",true));
    assert.equal((await beforeRollback).status(),200);
    await pickOperation("更新关联策略");
    const legacyRow=creates.items[0];
    await page.route("**"+endpoint,route=>route.request().postDataJSON().operation
      ?route.fulfill({status:400,json:{error:"无效字段或 JSON"}})
      :route.fulfill({json:{available:true,items:[legacyRow],next_cursor:null}}));
    const rollbackStart=requests.length;
    await region.getByRole("button",{name:"刷新策略变更记录",exact:true}).click();
    // The empty placeholder is visible during refresh; wait for the
    // rendered row, not the placeholder, before checking the fallback.
    await region.getByRole("row").filter({hasText:"创建角色"}).getByText(arnA,{exact:true}).waitFor();
    assert.equal(await filter.count(),0,"a server without filter support keeps unfiltered history");
    assert.deepEqual(requests.slice(rollbackStart),[
      {scope:project,role,active_role:null,limit:30,cursor:null,operation:"role_policies"},
      {scope:project,role,active_role:null,limit:30,cursor:null},
    ],"the browser drops the filter and retries the first page once after a backend rollback");
    await page.unroute("**"+endpoint);
    await page.route("**"+endpoint,route=>route.fulfill({json:{available:false,items:[],next_cursor:null}}));
    await region.getByRole("button",{name:"刷新策略变更记录",exact:true}).click();
    await region.getByText("当前 IAM 数据库未启用策略变更明细。",{exact:true}).waitFor();
    assert.equal(await region.getByText("暂无策略变更记录。",{exact:true}).count(),0);
    assert.deepEqual(writes,[],"reading history never writes");
    console.log("Role policy history: server operation filters, exact owner, filter-bound pages, capability fallback, natural 403, distinct legacy/empty states, no writes.");
  }finally{
    await browser.close();
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
