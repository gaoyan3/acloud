const assert=require('node:assert/strict');
const {createServer}=require('node:http');
const {readFile}=require('node:fs/promises');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const dist=process.env.ACLOUD_AUDIT_TEST_DIST;
const account={kind:'account',id:'a/default',name:'default'};
const project={kind:'project',id:'a/default/default',name:'默认项目',parent:account.id};
const endpoint='/api/scoped/grant-audit-page';
const restrictedEndpoint='/api/scoped/restricted-grant-audit-page';
const restrictedBindingsEndpoint='/api/scoped/restricted-grants-page';
const bindingsEndpoint='/api/scoped/grants-page';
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
    const post=(uri,data)=>page.request.post(origin+uri,{data,headers:{Origin:origin}});
    let row=initialRow;
    let auditEvents=[row];
    if(dist){
      await page.route('**/api/scoped/workspace-context',route=>route.fulfill({json:{
        revision:307,session_view:'workspace-v1',user:{id:'fixture-user',username:'admin'},account,selected:project,
        role_account:account.id,selected_role:route.request().postDataJSON().role?{id:activeRole,name:'账号管理员'}:null}}));
      await page.route('**'+restrictedEndpoint,route=>{
        const {scope,cursor}=route.request().postDataJSON();
        if(scope!==project.id||cursor==='deny-page')return route.fulfill({status:403,json:{error:'denied'}});
        const items=[{revision:308,operation:'remove_member',actor:'operator-id',
          subject_kind:'user',subject:'first-user-id',role:'reader-id',service:'dns',
          resource_type:'zone',mode:'selected',resource_count:2,created_at:initialRow.created_at,scope}];
        return route.fulfill({json:{revision:308,items,next_cursor:'deny-page'}});
      });
      await page.route('**'+bindingsEndpoint,route=>route.fulfill({json:{revision:307,items:[],next_cursor:null}}));
      await page.route('**'+restrictedBindingsEndpoint,route=>{
        const {scope,cursor}=route.request().postDataJSON();
        if(cursor==='old-revision')return route.fulfill({status:409,json:{error:'stale cursor'}});
        return route.fulfill({json:{revision:307,next_cursor:'old-revision',items:[{
          scope,subject_kind:'group',subject:'restricted-fixture-group',role:'restricted-reader',
          service:'dns',resource_type:'zone',mode:'include',resource_count:3,
        }]}});
      });
      await page.route('**'+endpoint,route=>{
        const {scope,filter,operation}=route.request().postDataJSON();
        const keys=filter?.field==='actor'?['actor_username']:
          filter?.match_kind==='id'?[filter.field]:filter?.match_kind==='arn'?[filter.field+'_arn']:
          filter?[filter.field,filter.field+'_name',filter.field+'_arn']:[];
        const items=auditEvents.filter(event=>event.scope===scope&&(!operation||event.operation===operation)
          &&(!filter||keys.some(key=>event[key]===filter.value)));
        return route.fulfill({json:{items,next_cursor:null}});
      });
    }else{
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
      row={...initialRow,role,subject:group,revision:rev};
    }
    const bindingReads=[];
    page.on('request',req=>{
      const uri=new URL(req.url()).pathname;
      if(uri===bindingsEndpoint||uri===restrictedBindingsEndpoint)bindingReads.push(uri);
    });
    await page.goto(origin+'/iam/grants?account=default&project=default&role='+encodeURIComponent(activeRole));
    const nav=page.getByRole('navigation',{name:'管理工作区',exact:true});
    const bindingLink=nav.getByRole('link',{name:'授权绑定',exact:true});
    const auditLink=nav.getByRole('link',{name:'变更记录',exact:true});
    await bindingLink.waitFor();
    const accessGroup=nav.locator('.scope-nav-group').filter({has:page.getByText('访问控制',{exact:true})});
    const queryGroup=nav.locator('.scope-nav-group').filter({has:page.getByText('授权查询',{exact:true})});
    assert.deepEqual(await accessGroup.getByRole('link').allTextContents(),['策略','授权绑定']);
    assert.deepEqual(await queryGroup.getByRole('link').allTextContents(),['授权全览','变更记录']);
    assert.equal(await bindingLink.getAttribute('aria-current'),'page');
    assert.equal(await page.getByRole('button',{name:'查看变更记录',exact:true}).count(),0);
    if(!dist){
      const bindings=page.getByRole('region',{name:'授权绑定列表',exact:true});
      const response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/grants-page'
        &&r.request().postDataJSON()?.query===roleName);
      await bindings.getByRole('textbox',{name:'搜索授权绑定',exact:true}).fill(roleName);
      await bindings.getByRole('button',{name:'搜索',exact:true}).click();
      const list=await response;
      assert.equal(list.status(),200,await list.text());
      assert.deepEqual(list.request().postDataJSON().active_role,{account:account.id,role:activeRole});
      assert.ok((await list.json()).items.some(item=>item.role===row.role&&item.scope===project.id));
      await bindings.getByRole('row').filter({hasText:roleName}).waitFor();
    }
    const ordinaryTab=page.getByRole('tab',{name:'普通授权',exact:true});
    assert.equal(await ordinaryTab.getAttribute('aria-selected'),'true');
    assert.ok(!bindingReads.includes(restrictedBindingsEndpoint),'ordinary tab must not preload restricted bindings');
    const beforeRestricted=bindingReads.length;
    const restrictedRead=page.waitForResponse(r=>new URL(r.url()).pathname===restrictedBindingsEndpoint);
    await page.getByRole('tab',{name:'受限授权',exact:true}).click();
    const read=await restrictedRead;
    assert.equal(read.status(),200,await read.text());
    const body=read.request().postDataJSON();
    assert.deepEqual(body,{scope:project.id,active_role:{account:account.id,role:activeRole},filter:null,limit:30,cursor:null});
    const restrictedBindings=page.getByRole('region',{name:'受限授权绑定列表'});
    await restrictedBindings.getByText(/本页 [0-9]+ 条/).waitFor();
    assert.deepEqual(bindingReads.slice(beforeRestricted),[restrictedBindingsEndpoint]);
    assert.equal(await page.getByRole('button',{name:'新增授权',exact:true}).count(),0);
    if(dist){
      await restrictedBindings.getByText('指定资源 · 3 项',{exact:true}).waitFor();
      await restrictedBindings.getByRole('button',{name:'下一页',exact:true}).click();
      await restrictedBindings.getByText('授权数据已更新，请刷新后从第一页查看。',{exact:true}).waitFor();
      assert.equal(await restrictedBindings.getByText('restricted-fixture-group',{exact:true}).count(),0);
      const fresh=page.waitForResponse(r=>new URL(r.url()).pathname===restrictedBindingsEndpoint&&
        r.request().postDataJSON().cursor===null);
      await restrictedBindings.getByRole('button',{name:'返回第一页',exact:true}).click();
      assert.equal((await fresh).status(),200);
      await restrictedBindings.getByText('用户组授权',{exact:true}).waitFor();
    }
    const beforeOrdinary=bindingReads.length;
    const ordinaryRead=page.waitForResponse(r=>new URL(r.url()).pathname===bindingsEndpoint);
    await ordinaryTab.click();
    assert.equal((await ordinaryRead).status(),200);
    assert.deepEqual(bindingReads.slice(beforeOrdinary),[bindingsEndpoint]);
    if(!dist)assert.equal(await page.getByRole('textbox',{name:'搜索授权绑定'}).inputValue(),roleName);
    console.log('Restricted binding tab reads only on demand, uses the exact project and selected role, and keeps ordinary list state.');
    const requested=[];
    page.on('request',req=>requested.push(new URL(req.url()).pathname));
    const firstPage=page.waitForResponse(r=>new URL(r.url()).pathname===endpoint);
    await auditLink.click();
    assert.equal((await firstPage).status(),200);
    assert.equal(await auditLink.getAttribute('aria-current'),'page');
    assert.equal(await bindingLink.getAttribute('aria-current'),null);
    assert.equal(await page.getByRole('button',{name:'返回授权绑定',exact:true}).count(),0);
    assert.ok(!requested.some(url=>url.startsWith('/api/scoped/catalog/')),'history menu never opens a workspace catalogue');
    const bookmark=page.url();
    await page.reload();
    await auditLink.waitFor();
    assert.equal(await auditLink.getAttribute('aria-current'),'page');
    assert.equal(page.url(),bookmark);
    const region=page.getByRole('region',{name:'授权变更记录',exact:true});
    {
      await region.getByRole('row').filter({hasText:roleName}).waitFor();
      assert.equal(requested.filter(v=>v===restrictedEndpoint).length,0,'default view must not prefetch restricted history');
      const start=requested.length;
      const first=page.waitForResponse(r=>new URL(r.url()).pathname===restrictedEndpoint);
      await page.getByRole('tab',{name:'受限授权撤权',exact:true}).click();
      const outcome=await first;
      assert.deepEqual(outcome.request().postDataJSON(),
        {scope:project.id,active_role:{account:account.id,role:activeRole},limit:30,cursor:null});
      assert.equal(outcome.status(),200,await outcome.text());
      const restricted=page.getByRole('region',{name:'受限授权撤权记录',exact:true});
      await restricted.getByText(/本页 [0-9]+ 条/).waitFor();
      assert.deepEqual(requested.slice(start).filter(v=>[endpoint,restrictedEndpoint].includes(v)),[restrictedEndpoint]);
      if(dist){
        await restricted.getByText('dns / zone · 2 项',{exact:true}).waitFor();
        const next=page.waitForResponse(r=>new URL(r.url()).pathname===restrictedEndpoint&&r.request().postDataJSON().cursor==='deny-page');
        await restricted.getByRole('button',{name:'下一页',exact:true}).click();
        assert.equal((await next).status(),403);
        await restricted.getByText('当前角色没有查看此范围授权记录的权限。',{exact:true}).waitFor();
        assert.equal(await restricted.getByText('first-user-id',{exact:false}).count(),0,'must clear prior rows after denial');
      }
      const backStart=requested.length;
      await page.getByRole('tab',{name:'授权记录',exact:true}).click();
      await region.getByRole('row').filter({hasText:roleName}).waitFor();
      assert.deepEqual(requested.slice(backStart).filter(v=>[endpoint,restrictedEndpoint].includes(v)),[endpoint]);
    }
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
      const outcome=waitAudit({field,value,...(field!=='actor'?{match_kind:'id'}:{})});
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
    // A later rename changes the live binding, not the event already recorded.
    const currentRoleName=dist?roleName:'Renamed audit fixture role';
    const currentSubjectName=dist?subjectName:'Renamed audit fixture group';
    if(!dist){
      let revision=(await (await page.request.get(origin+'/api/session')).json()).revision;
      for(const change of [
        {kind:'edit_role',role:row.role,name:currentRoleName,description:''},
        {kind:'edit_group',group:row.subject,name:currentSubjectName,description:''},
      ]){
        const renamed=await post('/api/scoped/changes',{expected_revision:revision,change});
        assert.equal(renamed.status(),201,await renamed.text());
        revision=(await renamed.json()).revision;
      }
    }
    // Exercise the ordinary (not wildcard) binding's revoke from the main list.
    // This is a distinct synthetic grant in the real MySQL-backed test as well.
    if(dist){
      let present=true;
      await page.route('**/api/scoped/grants-page',route=>route.fulfill({json:{revision:307,items:present?[{
        kind:'group',subject:row.subject,subject_name:subjectName,role:row.role,role_name:roleName,
        scope:project.id,scope_name:project.name,scope_kind:'project',
      }]:[],next_cursor:null}}));
      await page.route('**/api/scoped/changes',route=>{
        present=false;
        auditEvents=[{...row,revision:308,operation:'revoke'},row];
        return route.fulfill({status:201,json:{revision:308}});
      });
    }
    const writes=[];
    page.on('request',req=>{
      if(new URL(req.url()).pathname==='/api/scoped/changes')writes.push(req.postDataJSON());
    });
    // The backend does not expose generic revoke while narrowed to one role.
    await page.goto(origin+'/iam/grants?account=default&project=default&role=');
    assert.equal(new URL(page.url()).searchParams.get('project'),'default');
    const list=page.getByRole('region',{name:'授权绑定列表',exact:true});
    const revoke=list.getByRole('button',{name:'撤销 '+currentSubjectName+' 的 '+currentRoleName,exact:true});
    const confirmation=page.getByText('撤销用户组「'+currentSubjectName+'」在「'+project.name+'」的角色「'+currentRoleName+'」授权？',{exact:true});
    await revoke.click();
    await confirmation.waitFor();
    assert.equal(writes.length,0);
    await page.keyboard.press('Escape');
    await confirmation.waitFor({state:'hidden'});
    assert.equal(writes.length,0);
    await revoke.click();
    await confirmation.waitFor();
    const changeResponse=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/changes');
    const refreshed=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/grants-page');
    await page.getByRole('button',{name:'确定',exact:true}).click();
    const result=await changeResponse;
    assert.equal(result.status(),201,await result.text());
    const refreshedList=await refreshed;
    assert.equal(refreshedList.status(),200,await refreshedList.text());
    assert.ok(!(await refreshedList.json()).items.some(item=>item.role===row.role&&item.subject===row.subject));
    await revoke.waitFor({state:'hidden'});
    assert.equal(writes.length,1);
    assert.deepEqual(writes[0].change,{kind:'revoke',scope:project.id,subject_kind:'group',subject:row.subject,role:row.role});
    assert.equal(writes[0].active_role,undefined);
    assert.ok(Number.isSafeInteger(writes[0].expected_revision));
    console.log('Ordinary grant revoke waits for confirmation, Escape cancels without a write, and confirm revokes only the displayed binding.');

    const revokeRevision=(await result.json()).revision;
    const historyQuery={scope:project.id,limit:10,filter:{field:'role',value:row.role}};
    const readHistory=async q=>{
      const reply=await post(endpoint,q);
      assert.equal(reply.status(),200,await reply.text());
      return (await reply.json()).items;
    };
    const assertHistory=events=>{
      assert.deepEqual(events.map(({operation,revision,scope,subject_kind,subject,subject_name,role,role_name})=>
        ({operation,revision,scope,subject_kind,subject,subject_name,role,role_name})),
      ['revoke','grant'].map((operation,index)=>({operation,revision:index?row.revision:revokeRevision,
        scope:project.id,subject_kind:'group',subject:row.subject,subject_name:index?subjectName:currentSubjectName,role:row.role,
        role_name:index?roleName:currentRoleName})));
    };
    if(!dist){
      const before=await readHistory(historyQuery);
      assertHistory(before);
      for(const [field,oldName,newName] of [
        ['role',roleName,currentRoleName],['subject',subjectName,currentSubjectName],
      ]){
        assert.deepEqual(await readHistory({...historyQuery,filter:{field,value:oldName}}),[before[1]]);
        assert.deepEqual(await readHistory({...historyQuery,filter:{field,value:newName}}),[before[0]]);
      }
      let revision=revokeRevision;
      // These are disposable objects created by this test, with no other links.
      for(const change of [{kind:'delete_role',role:row.role},{kind:'delete_group',group:row.subject}]){
        const deleted=await post('/api/scoped/changes',{expected_revision:revision,change});
        assert.equal(deleted.status(),201,await deleted.text());
        revision=(await deleted.json()).revision;
      }
      assert.deepEqual(await readHistory(historyQuery),before,'deleting objects must not rewrite audit records');
      assert.deepEqual(await readHistory({...historyQuery,scope:account.id}),[],'project history must not roll up to its account');
    }
    await page.goto(origin+'/iam/grants?account=default&project=default&view=audit&role=');
    const revokeRow=region.getByRole('row').filter({has:page.getByText('撤销授权',{exact:true})})
      .filter({has:page.getByRole('button',{name:'筛选角色 '+currentRoleName,exact:true})});
    const historyResponse=waitAudit({...historyQuery.filter,match_kind:'id'});
    await revokeRow.getByRole('button',{name:'筛选角色 '+currentRoleName,exact:true}).click();
    const history=await historyResponse;
    assert.equal(history.status(),200,await history.text());
    assertHistory((await history.json()).items);
    console.log('The revocation and original grant remain independently filterable in the exact project history.');
    if(!dist){
      const originalGrant=region.getByRole('row').filter({
        has:page.getByRole('button',{name:'筛选角色 '+roleName,exact:true}),
      });
      await originalGrant.getByRole('button',{name:'筛选授权主体 用户组 '+subjectName,exact:true}).waitFor();
      await revokeRow.getByRole('button',{name:'筛选授权主体 用户组 '+currentSubjectName,exact:true}).waitFor();
      console.log('Audit retains event-time role and group names through rename and deletion; stable IDs find both events.');
      let latest=(await (await page.request.get(origin+'/api/session')).json()).revision;
      async function addNameTwin(change){
        const response=await post('/api/scoped/changes',{expected_revision:latest,change});
        assert.equal(response.status(),201,await response.text());
        const result=await response.json();latest=result.revision;return result.id;
      }
      const twinRole=await addNameTwin({kind:'role',scope:project.id,name:roleName,policies:[]});
      const twinGroup=await addNameTwin({kind:'group',scope:project.id,code:'audit-filter-name-twin',name:subjectName});
      await addNameTwin({kind:'grant',scope:project.id,subject_kind:'group',subject:twinGroup,role:twinRole});
      const twins=await readHistory({scope:project.id,limit:10,filter:{field:'role',value:roleName}});
      assert.deepEqual(twins.map(item=>[item.role,item.subject]),[[twinRole,twinGroup],[row.role,row.subject]]);
      assert.ok(twins.every(item=>item.role_arn&&item.subject_arn));
      await page.goto(origin+'/iam/grants?account=default&project=default&view=audit&role=');
      for(const [field,name,fieldId,fieldArn] of [
        ['role','筛选角色 '+roleName,'role','role_arn'],
        ['subject','筛选授权主体 用户组 '+subjectName,'subject','subject_arn'],
      ]){
        const buttons=region.getByRole('button',{name,exact:true});
        for(const [index,item] of twins.entries()){
          const button=buttons.nth(index);
          await button.waitFor();
          const description='资源名：'+item[fieldArn]+' · ID：'+item[fieldId];
          assert.equal(await button.getAttribute('aria-description'),description);
          assert.ok((await button.getAttribute('title')).endsWith(description));
        }
        const filtered=waitAudit({field,value:twins[1][fieldId],match_kind:'id'});
        await buttons.nth(1).focus();
        await page.keyboard.press('Enter');
        const response=await filtered;
        assert.equal(response.status(),200,await response.text());
        assert.deepEqual((await response.json()).items.map(item=>item[fieldId]),[twins[1][fieldId],twins[1][fieldId]]);
        const cleared=waitAudit(null);
        await region.getByRole('button',{name:'清除搜索条件',exact:true}).click();
        assert.equal((await cleared).status(),200);
      }
      console.log('Same-name historical role and group cells disclose the recorded ARN/ID and keyboard filtering still targets one ID.');
      // A literal entered into the search field still matches the recorded
      // name, ID or ARN. A clicked identity cannot pick up a namesake ID.
      const mixedRole=await addNameTwin({kind:'role',scope:project.id,name:row.role,policies:[]});
      const mixedGroup=await addNameTwin({kind:'group',scope:project.id,code:'audit-id-as-name',name:row.subject});
      await addNameTwin({kind:'grant',scope:project.id,subject_kind:'group',subject:mixedGroup,role:mixedRole});
      await page.goto(origin+'/iam/grants?account=default&project=default&view=audit&role=');
      const event=region.getByRole('row').filter({has:page.getByRole('button',{name:'筛选角色 '+currentRoleName,exact:true})});
      for(const [field,name,original,collision] of [
        ['role','筛选角色 '+currentRoleName,row.role,mixedRole],
        ['subject','筛选授权主体 用户组 '+currentSubjectName,row.subject,mixedGroup],
      ]){
        const direct={field,value:original,match_kind:'id'};
        const clicked=waitAudit(direct);
        await event.getByRole('button',{name,exact:true}).click();
        const response=await clicked;
        assert.equal(response.status(),200,await response.text());
        assert.deepEqual((await response.json()).items.map(item=>item[field]),[original,original]);
        const exactPage=await post(endpoint,{scope:project.id,limit:1,filter:direct});
        assert.equal(exactPage.status(),200,await exactPage.text());
        const cursor=(await exactPage.json()).next_cursor;
        assert.ok(cursor);
        const manual={field,value:original};
        assert.equal((await post(endpoint,{scope:project.id,limit:1,filter:manual,cursor})).status(),400);
        assert.deepEqual((await readHistory({scope:project.id,limit:1,filter:direct,cursor})).map(item=>item[field]),[original]);
        const typed=waitAudit(manual);
        await search.press('Enter');
        const typedResponse=await typed;
        assert.equal(typedResponse.status(),200,await typedResponse.text());
        assert.deepEqual((await typedResponse.json()).items.map(item=>item[field]),[collision,original,original]);
        const cleared=waitAudit(null);
        await region.getByRole('button',{name:'清除搜索条件',exact:true}).click();
        assert.equal((await cleared).status(),200);
      }
      console.log('Exact identity filters distinguish a recorded ID from display names; manual search and scoped cursor behavior are unchanged.');
    }
    // A revoke can commit while its response is lost. Never retry the write
    // to discover whether it succeeded; reload the list at the same scope.
    const uncertainRoleName='Lost-response fixture role';
    let uncertainRole='lost-response-role', uncertainGroup='lost-response-group', revision=900;
    let actualCommit=null, attempts=0, failRead=false, readFailures=0;
    if(!dist){
      const setup=async change=>{
        const r=await post('/api/scoped/changes',{expected_revision:revision,change});
        assert.equal(r.status(),201,await r.text());
        const body=await r.json();revision=body.revision;return body.id;
      };
      revision=(await (await page.request.get(origin+'/api/session')).json()).revision;
      uncertainRole=await setup({kind:'role',scope:project.id,name:uncertainRoleName,policies:[]});
      uncertainGroup=await setup({kind:'group',scope:project.id,code:'lost-response-group',name:'Lost-response group'});
      await setup({kind:'grant',scope:project.id,subject_kind:'group',subject:uncertainGroup,role:uncertainRole});
    }
    const uncertainChange={kind:'revoke',scope:project.id,subject_kind:'group',subject:uncertainGroup,role:uncertainRole};
    const uncertainEndpoint='**/api/scoped/grants-page';
    await page.unroute(uncertainEndpoint);
    await page.route(uncertainEndpoint,route=>{
      const q=route.request().postDataJSON();
      assert.equal(q.scope,project.id);
      assert.equal(q.active_role,undefined);
      if(failRead){
        failRead=false;readFailures++;
        return route.fulfill({status:503,json:{error:'fixture list read unavailable'}});
      }
      if(!dist)return route.continue();
      return route.fulfill({json:{revision:actualCommit??revision,next_cursor:null,items:actualCommit?[]:[{
        kind:'group',scope:project.id,scope_name:project.name,scope_kind:'project',
        subject:uncertainGroup,subject_name:'Lost-response group',role:uncertainRole,role_name:uncertainRoleName,
      }] }});
    });
    await page.unroute('**/api/scoped/changes');
    await page.route('**/api/scoped/changes',async route=>{
      attempts++;
      const body=route.request().postDataJSON();
      assert.deepEqual(body,{expected_revision:revision,change:uncertainChange});
      if(!dist){
        const committed=await route.fetch({maxRetries:0});
        assert.equal(committed.status(),201,await committed.text());
        actualCommit=(await committed.json()).revision;
      }else actualCommit=revision+1;
      await route.abort('connectionreset');
    });
    await page.goto(origin+'/iam/grants?account=default&project=default&role=');
    const uncertainButton=list.getByRole('button',{name:'撤销 Lost-response group 的 '+uncertainRoleName,exact:true});
    const initialUrl=page.url();
    await uncertainButton.click();
    await page.getByRole('button',{name:'确定',exact:true}).click();
    const unknown=list.getByText(/提交结果未知/);
    await unknown.waitFor();
    assert.equal(await uncertainButton.isDisabled(),true,'the stale list must not allow retrying a revoke');
    const switchRead=page.waitForResponse(r=>new URL(r.url()).pathname===restrictedBindingsEndpoint);
    await page.getByRole('tab',{name:'受限授权',exact:true}).click();
    assert.equal((await switchRead).status(),200);
    const ordinaryReload=page.waitForResponse(r=>new URL(r.url()).pathname===bindingsEndpoint);
    await page.getByRole('tab',{name:'普通授权',exact:true}).click();
    assert.equal((await ordinaryReload).status(),200);
    await unknown.waitFor();
    assert.equal(attempts,1,'changing tabs must not resend or dismiss an uncertain revoke');
    failRead=true;
    await list.getByRole('button',{name:'刷新并核对授权',exact:true}).click();
    await list.getByText('fixture list read unavailable',{exact:true}).waitFor();
    await unknown.waitFor();
    assert.equal(readFailures,1);
    assert.equal(attempts,1);
    const recovered=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scoped/grants-page'&&r.status()===200);
    await list.getByRole('button',{name:'刷新并核对授权',exact:true}).click();
    const recoveredRows=(await (await recovered).json()).items;
    assert.ok(!recoveredRows.some(item=>item.role===uncertainRole&&item.subject===uncertainGroup));
    await unknown.waitFor({state:'hidden'});
    await uncertainButton.waitFor({state:'hidden'});
    assert.equal(attempts,1,'recovery only reads');
    assert.equal(page.url(),initialUrl);
    if(!dist){
      const records=await readHistory({...historyQuery,filter:{field:'role',value:uncertainRole}});
      assert.deepEqual(records.map(item=>[item.operation,item.scope,item.subject]),[
        ['revoke',project.id,uncertainGroup],['grant',project.id,uncertainGroup],
      ]);
      assert.equal(records[0].revision,actualCommit);
    }
    console.log('Lost revoke reply: unknown result blocks resubmission, failed reads keep the warning, and successful reload confirms the exact scope without retrying the write.');



  }finally{
    if(browser)await browser.close();
    if(server)server.close();
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
