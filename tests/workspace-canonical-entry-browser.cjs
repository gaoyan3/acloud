// Real server/Policy fixture: canonicalizing a server-selected default is
// not a second navigation, but a refresh or role change must reauthorize.
const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const origin=process.env.ACLOUD_SCOPE_UI;
const specs=[
  {product:'dns',context:'/api/dns/profile',list:'/api/dns/zones'},
  {product:'kubernetes',context:'/api/scoped/workspace-context',list:'/api/kubernetes/clusters'},
];
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,args:['--no-sandbox','--disable-dev-shm-usage']});
  try{
    for(const {product,context,list} of specs){
      const page=await browser.newPage({viewport:{width:1440,height:900}});
      page.setDefaultTimeout(14000);
      const login=await page.request.post(origin+'/api/login',{
        headers:{Origin:origin},data:{username:'admin',password:process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD},
      });
      assert.equal(login.status(),200);
      const calls=[];
      page.on('request',req=>{
        const url=new URL(req.url());
        if(url.origin===origin&&(url.pathname===context||url.pathname===list))
          calls.push({path:url.pathname,scope:req.postDataJSON()?.scope??url.searchParams.get('scope'),
            role:req.postDataJSON()?.role??url.searchParams.get('role')});
      });
      const responseFor=path=>page.waitForResponse(r=>new URL(r.url()).pathname===path&&r.status()===200);
      function check(mark,scope,current,role=null){
        assert.deepEqual(calls.slice(mark),[{path:context,scope,role},{path:list,scope:current,role}]);
      }

      const initial=responseFor(list);
      await page.goto(origin+'/'+product+'/');
      await initial;
      await page.waitForURL(url=>url.searchParams.has('account'));
      await page.getByTestId('person-menu').waitFor();
      check(0,null,calls[1]?.scope);
      const activeScope=calls[1].scope;
      assert.match(activeScope,/^a\/default(?:\/default)?$/);

      let mark=calls.length;
      const reload=responseFor(list);
      await page.reload();
      await reload;
      await page.getByTestId('person-menu').waitFor();
      check(mark,activeScope,activeScope);

      await page.getByTestId('role-choice').click();
      const role=page.getByRole('option').filter({hasText:'管理员'}).first();
      await role.waitFor();
      mark=calls.length;
      const switched=responseFor(list);
      await role.click();
      await switched;
      await page.waitForURL(url=>!!url.searchParams.get('role'));
      const selected=new URL(page.url()).searchParams.get('role');
      check(mark,activeScope,activeScope,selected);
      console.log(product+': one context and one data read on initial entry, reload and explicit role switch.');
      await page.close();
    }
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1});
