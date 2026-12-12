const assert=require("node:assert/strict");
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||"playwright-core");
const origin=process.env.ACLOUD_SCOPE_UI;

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:["--no-sandbox","--disable-dev-shm-usage"]});
  try{
    const page=await browser.newPage({viewport:{width:1440,height:900}});
    page.setDefaultTimeout(10000);
    const login=await page.request.post(origin+"/api/login",{headers:{Origin:origin},
      data:{username:"admin",password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD}});
    assert.equal(login.status(),200);
    const {revision}=await (await page.request.get(origin+"/api/session")).json();
    const group=await page.request.post(origin+"/api/scoped/changes",{headers:{Origin:origin},
      data:{expected_revision:revision,change:{kind:"group",scope:"a/default",code:"inline-arn-fixture",name:"Inline ARN fixture"}}});
    assert.equal(group.status(),201,await group.text());
    const check=async testId=>{
      const items=page.getByTestId(testId);
      const first=items.first();
      await first.waitFor();
      assert.match(await first.textContent(),/^arn:acloud:/);
      assert.ok(await items.evaluateAll(nodes=>nodes.every(el=>
        el.tagName==="CODE"&&!el.closest("button,a,[role=button],[role=link]")&&el.textContent===el.title)));
      const url=page.url();
      await first.click();
      assert.equal(page.url(),url);
      assert.equal(await page.getByRole("dialog").count(),0);
      assert.equal(await page.getByRole("button",{name:/查看资源名|复制 ARN/}).count(),0);
      assert.equal(await page.getByRole("textbox",{name:"资源名 ARN"}).count(),0);
    };
    for(const section of ["policies","roles","groups","projects","users"]){
      await page.goto(origin+"/iam/"+section+"?account=default&project=&role=");
      if(section==="groups"){
        await page.getByRole("button",{name:"设置用户组表格列"}).click();
        await page.locator(".iam-group-column-settings").getByText("资源名",{exact:true}).click();
        await page.keyboard.press("Escape");
      }
      await check("iam-resource-name");
      console.log("Checked "+section+" ARN cells.");
    }
    if(process.env.ACLOUD_TEST_ACCOUNT_WEB==="1"){
      await page.goto(origin+"/account/");
      await check("account-resource-name");
      const details=page.getByRole("link",{name:"default",exact:true});
      await details.click();
      await page.waitForURL("**/accounts/detail/**");
    }
    console.log("ARNs are selectable code text; clicking opens no dialog and does not change the URL.");
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
