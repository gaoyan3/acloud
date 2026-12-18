const {accountPerson}=require('./account-person-fixture.cjs');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const home=process.env.ACLOUD_IAM_TEST;
const url=new URL(home);url.hostname='kubernetes.acloud.example.test';
const out=process.env.ACLOUD_CONSOLE_OUT;
const account='a/platform',obsi=account+'/obsi',lab=account+'/lab',other='a/foreign';
const alpha='inventory-obsi',beta='inventory-lab',gamma='inventory-foreign';
const cluster=id=>'arn:acloud:kubernetes:::cluster/'+id;
const route=(scope,what='clusters',params={})=>'/api/kubernetes/'+what+'?'+new URLSearchParams({scope,...params});
const go=(productPath,scope,extra={})=>url.origin+productPath+'?'+new URLSearchParams({scope,...extra});
const body=(...Statement)=>JSON.stringify({Version:'2012-10-17',Statement});

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE||undefined,
    args:['--no-sandbox','--disable-dev-shm-usage'],proxy:{server:'http://127.0.0.1:'+new URL(home).port,bypass:'localhost,127.0.0.1'}});
  try{
    const admin=await browser.newPage({viewport:{width:1380,height:900}});
    const ops=await browser.newPage({viewport:{width:1380,height:900}});
    const reader=await browser.newPage({viewport:{width:1380,height:900}});
    const errors=[];
    for(const p of [admin,ops,reader]){p.setDefaultTimeout(12000);p.on('pageerror',e=>errors.push(e.message));}
    const password=crypto.randomBytes(24).toString('base64url');
    async function login(page,user,pw){
      await page.goto(home);
      await page.getByTestId('login-username').fill(user);
      await page.getByLabel('密码',{exact:true}).fill(pw);
      await page.getByTestId('login-submit').click();
      await page.getByTestId('home-kubernetes').waitFor();
    }
    async function req(page,path,method='GET',data,intent='node-scheduling'){
      return page.evaluate(async({path,method,data,intent})=>{
        const response=await fetch(path,{method,headers:data===undefined?{}:{
          'Content-Type':'application/json',...(intent?{'X-ACloud-Intent':intent}:{})
        },body:data===undefined?undefined:JSON.stringify(data)});
        return {status:response.status,data:await response.json().catch(()=>null)};
      },{path,method,data,intent});
    }
    const initialAdmin=process.env.ACLOUD_TEST_ACCESS_BOOTSTRAP==='1'?'admin':'gaoyan';
    await login(admin,initialAdmin,process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD);
    let rev=(await req(admin,'/api/session')).data.revision;
    async function write(change){
      const r=await (change.kind==='user'?accountPerson(admin,{expected_revision:rev,change}):req(admin,'/api/scoped/changes','POST',{expected_revision:rev,change}));
      assert.equal(r.status,201,JSON.stringify({kind:change.kind,data:r.data}));
      rev=r.data.revision;return r.data.id;
    }
    for(const username of ['inventory-operator','inventory-reader']){
      await write({kind:'user',username,password});
      await write({kind:'grant',scope:'system',subject_kind:'user',subject:username,role:'system/personal-self-service'});
    }
    await write({kind:'add_member',username:'inventory-operator',scope:account});
    await write({kind:'add_member',username:'inventory-reader',scope:obsi});
    await write({kind:'group',scope:account,id:'ops',name:'平台集群组'});
    await write({kind:'group_member',group:account+'/ops',user:'inventory-operator'});
    async function role(scope,id,statements,reusable=false){
      await write({kind:'policy',scope,id,name:id,document_json:body(...statements)});
      await write({kind:'role',scope,id,name:id,reusable,policies:[scope+'/'+id]});
      return scope+'/'+id;
    }
    const browse=await role(account,'browse',[
      {Effect:'Allow',Action:'kubernetes:ListClusters',Resource:cluster('*')},
      {Effect:'Allow',Action:'kubernetes:ListNodes',Resource:cluster('*/node/*')},
      {Effect:'Allow',Action:'kubernetes:ListPods',Resource:cluster('*/namespace/*/pod/*')},
    ],true);
    const scheduling=await role(obsi,'scheduling',[
      {Effect:'Allow',Action:['kubernetes:CordonNode','kubernetes:UncordonNode'],Resource:cluster(alpha+'/node/*')},
      {Effect:'Deny',Action:'kubernetes:CordonNode',Resource:cluster(alpha+'/node/protected-1')},
    ]);
    const protect=await role(obsi,'protect',[
      {Effect:'Deny',Action:'kubernetes:ListPods',Resource:cluster(alpha+'/namespace/secret-ns/pod/*')},
    ]);
    const podium=await role(obsi,'namespace-read',[
      {Effect:'Allow',Action:'kubernetes:ListPods',Resource:cluster(alpha+'/namespace/monitoring/pod/*')},
    ]);
    const grant=(subject_kind,subject,scope,r)=>write({kind:'grant',subject_kind,subject,scope,role:r});
    await grant('group',account+'/ops',account,browse);
    await grant('user','inventory-operator',obsi,scheduling);
    await grant('group',account+'/ops',obsi,protect);
    await grant('user','inventory-reader',obsi,podium);

    await login(ops,'inventory-operator',password);
    await login(reader,'inventory-reader',password);
    await ops.goto(go('/',account));
    await ops.getByRole('heading',{name:'全部集群',exact:true}).waitFor();
    const header=ops.locator('.ac-console-header');
    const position=await header.boundingBox();
    const sidebar=await ops.locator('.kw-rail').boundingBox();
    assert(position.y<=1&&position.width>=1370&&sidebar.y>=position.y+position.height-1);
    assert.equal(await header.getByTestId('person-menu').count(),1);
    assert.equal(await header.getByTestId('product-menu').count(),1);
    assert.deepEqual((await req(ops,route(account,'clusters',{q:'inventory-'}))).data.items.map(i=>i.id),[beta,alpha]);
    await ops.getByRole('link',{name:'节点',exact:true}).click();
    await ops.getByRole('button',{name:'禁止调度 worker-1',exact:true}).waitFor();
    const nodes=await req(ops,route(account,'nodes'));
    assert(!nodes.data.items.some(r=>r.cluster===gamma));
    assert.deepEqual(nodes.data.items.filter(r=>r.cluster===alpha||r.cluster===beta).map(r=>r.id),
      ['lab-1','protected-1','worker-1']);
    assert(nodes.data.items.every(r=>!('can_cordon' in r)&&!('can_uncordon' in r)));
    const typed=await req(ops,route(account,'nodes',{cluster:alpha}));
    assert.deepEqual(typed.data.items.map(r=>r.id),['protected-1','worker-1']);
    assert.equal((await req(ops,route(other,'nodes'))).status,403);
    assert.equal((await req(ops,route(account,'nodes',{cluster:gamma}))).data.items.length,0);
    assert.equal((await req(ops,route(account,'nodes/'+alpha+'/protected-1'),'PATCH',{version:0,unschedulable:true})).status,403);
    assert.equal((await req(ops,route(account,'nodes/'+beta+'/lab-1'),'PATCH',{version:0,unschedulable:true})).status,403);
    assert.equal((await req(ops,route(account,'nodes/'+alpha+'/worker-1',{role:browse}),'PATCH',{version:0,unschedulable:true})).status,403);
    assert.equal((await req(ops,route(account,'nodes/'+alpha+'/worker-1'),'PATCH',{version:0,unschedulable:true},'')).status,403);
    await ops.getByRole('button',{name:'禁止调度 worker-1',exact:true}).click();
    await ops.getByRole('button',{name:'确定',exact:true}).click();
    await ops.getByRole('button',{name:'恢复调度 worker-1',exact:true}).waitFor();
    assert.equal((await req(ops,route(account,'nodes/'+alpha+'/worker-1'),'PATCH',{version:0,unschedulable:false})).status,409);
    await ops.screenshot({path:path.join(out,'01-Kubernetes-节点权限与调度标记.png'),animations:'disabled'});
    await ops.getByRole('button',{name:'恢复调度 worker-1',exact:true}).click();
    await ops.getByRole('button',{name:'确定',exact:true}).click();
    await ops.getByRole('button',{name:'禁止调度 worker-1',exact:true}).waitFor();

    await ops.getByRole('link',{name:'Pod',exact:true}).click();
    const board=ops.getByTestId('pod-board');
    await board.getByText('prometheus-0',{exact:true}).waitFor();
    await board.getByText('demo-0',{exact:true}).waitFor();
    assert.equal(await board.getByText('vault-0',{exact:true}).count(),0);
    const pods=(await req(ops,route(account,'pods'))).data.items;
    assert(!pods.some(r=>r.cluster===gamma));
    assert.deepEqual(pods.filter(r=>r.cluster===alpha||r.cluster===beta).map(r=>r.name),['demo-0','prometheus-0']);
    assert.equal((await req(ops,route(account,'pods',{cluster:alpha,namespace:'secret-ns'}))).data.items.length,0);
    assert.equal((await req(ops,route(account,'pods',{namespace:'monitoring/../../'}))).status,400);
    const namespace=board.getByRole('textbox',{name:'命名空间'});
    await namespace.fill('monitoring');
    const response=ops.waitForResponse(r=>{
      const u=new URL(r.url());return u.pathname==='/api/kubernetes/pods'&&u.searchParams.get('namespace')==='monitoring';
    });
    await namespace.press('Enter');
    assert.equal((await response).status(),200);
    await board.getByText('prometheus-0',{exact:true}).waitFor();
    await board.getByText('demo-0',{exact:true}).waitFor({state:'hidden'});
    await ops.screenshot({path:path.join(out,'02-Kubernetes-Pod按命名空间筛选.png'),animations:'disabled'});

    await reader.goto(go('/pods',obsi,{cluster:alpha,namespace:'monitoring'}));
    await reader.getByTestId('pod-board').getByText('prometheus-0',{exact:true}).waitFor();
    assert.deepEqual((await req(reader,route(obsi,'pods',{cluster:alpha}))).data.items.map(r=>r.name),['prometheus-0']);
    assert.deepEqual((await req(reader,route(obsi,'nodes'))).data.items,[]);
    assert.equal((await req(reader,route(lab,'pods'))).status,403);
    assert.equal((await req(reader,route(obsi,'nodes/'+alpha+'/worker-1'),'PATCH',{version:2,unschedulable:true})).status,403);
    const bench=process.env.ACLOUD_TEST_KUBERNETES_PAGING_BENCH;
    if(bench==='before'||bench==='after'){
      const benchId='paging-kube-bench';
      for(const list of ['nodes','pods']){
        const samples=[];
        const target=route(account,list,{cluster:benchId});
        for(let i=0;i<8;i++){
          const r=await ops.evaluate(async uri=>{
            const started=performance.now();
            const response=await fetch(uri);
            const result=await response.text();
            return {status:response.status,ms:performance.now()-started,bytes:new TextEncoder().encode(result).byteLength,
              count:JSON.parse(result).items.length};
          },target);
          assert.equal(r.status,200);
          assert.equal(r.count,bench==='before'?1600:20);
          if(i>0)samples.push(r);
        }
        samples.sort((a,b)=>a.ms-b.ms);
        const median=samples[3];
        console.log(`BENCH ${bench} ${list}: ${median.count} rows; ${median.bytes} B; P50 ${median.ms.toFixed(1)} ms; 7 post-warm-up local HTTP samples.`);
      }
    }
    if(process.env.ACLOUD_TEST_KUBERNETES_PAGING==='1'){
      const pagingCluster='paging-kube-00';
      const hidden=await role(obsi,'hide-pagination-fixtures',[
        {Effect:'Deny',Action:'kubernetes:ListNodes',Resource:cluster(pagingCluster+'/node/a-hidden-*')},
        {Effect:'Deny',Action:'kubernetes:ListPods',Resource:cluster(pagingCluster+'/namespace/a-hidden/pod/*')},
        {Effect:'Deny',Action:'kubernetes:ListClusters',Resource:cluster('paging-kube-12')},
      ]);
      await grant('user','inventory-operator',obsi,hidden);
      const policyLog=process.env.ACLOUD_CONSOLE_POLICY_LOG;
      assert.ok(policyLog);
      async function measured(what,params){
        const offset=fs.statSync(policyLog).size;
        const page=await req(ops,route(account,what,params));
        let requests=[];
        for(let i=0;i<40;i++){
          requests=fs.readFileSync(policyLog).subarray(offset).toString('utf8').split('\n').flatMap(line=>{
            try{return [JSON.parse(line)];}catch{return [];}
          }).filter(row=>row.event==='http_request'&&row.route==='/v1/scoped/evaluate');
          if(requests.length)break;
          await new Promise(resolve=>setTimeout(resolve,25));
        }
        assert.equal(page.status,200,JSON.stringify(page.data));
        assert.equal(requests.length,1,`Policy request count for ${what} ${JSON.stringify(params)}`);
        assert.equal(requests[0].status,200);
        return page;
      }
      for(const [family,search] of [
        ['clusters',{q:'paging test'}],
        ['nodes',{cluster:pagingCluster}],
        ['pods',{cluster:pagingCluster}],
      ]){
        for(const limit of [1,16]){
          const result=await measured(family,{...search,limit});
          assert.equal(result.data.items.length,limit);
        }
      }
      console.log('Kubernetes clusters, nodes and pods: exactly one real Policy RPC for 1 or 16 visible rows.');
      async function collect(what,params,expect){
        let after=null, rows=[],firstMs=0,firstBytes=0,pages=0;
        do{
          const start=performance.now();
          const r=await req(ops,route(account,what,{...params,limit:5,...(after?{after}:{})}));
          assert.equal(r.status,200,JSON.stringify(r.data));
          assert(r.data.items.length<=5);
          if(!pages){firstMs=performance.now()-start;firstBytes=Buffer.byteLength(JSON.stringify(r.data));}
          rows.push(...r.data.items.map(row=>row.id));
          after=r.data.next_cursor;
          if(after)assert(after.endsWith(r.data.items.at(-1).id));
          assert(++pages<20);
        }while(after);
        assert.deepEqual(rows,expect);
        console.log(`POC ${what}: ${rows.length} authorized rows in ${pages} pages; first page ${firstBytes} B, ${firstMs.toFixed(1)} ms browser-observed.`);
      }
      const seq=(prefix,width=4)=>Array.from({length:24},(_,n)=>prefix+String(n).padStart(width,'0'));
      await collect('clusters',{q:'paging test'},seq('paging-kube-',2).filter(id=>!id.endsWith('-12')));
      await collect('nodes',{cluster:pagingCluster},seq('page-node-'));
      await collect('pods',{cluster:pagingCluster},seq('page-pod-'));
      await collect('pods',{cluster:pagingCluster,namespace:'paged',q:'PAGE-pod-0023'},['page-pod-0023']);
      assert.equal((await req(ops,route(account,'nodes',{cluster:pagingCluster,after:'inventory-lab/lab-1'}))).status,400);
      assert.equal((await req(ops,route(account,'clusters',{limit:101}))).status,400);
      await ops.goto(go('/',account));
      const table=ops.getByTestId('cluster-board');
      const search=table.getByRole('textbox',{name:'搜索集群'});
      await search.fill('Paging Test');await search.press('Enter');
      await table.getByText('Paging Test 00',{exact:true}).waitFor();
      assert.equal(await table.getByText('Paging Test 23',{exact:true}).count(),0);
      assert.equal(await table.getByText('Paging Test 12',{exact:true}).count(),0);
      const next=ops.waitForResponse(r=>{
        const u=new URL(r.url());return u.pathname==='/api/kubernetes/clusters'&&u.searchParams.has('after');
      });
      await table.getByRole('button',{name:'下一页',exact:true}).click();
      assert.equal((await next).status(),200);
      await table.getByText('Paging Test 23',{exact:true}).waitFor();
      await table.getByRole('button',{name:'上一页',exact:true}).click();
      await table.getByText('Paging Test 00',{exact:true}).waitFor();
      await ops.screenshot({path:path.join(out,'03-Kubernetes-后端分页与精确搜索.png'),animations:'disabled'});
      await ops.getByRole('link',{name:'节点',exact:true}).click();
      const nodeBoard=ops.getByTestId('node-board');
      const filter=nodeBoard.getByRole('textbox',{name:'输入集群 ID'});
      await filter.fill(pagingCluster);await filter.press('Enter');
      await nodeBoard.getByText('page-node-0000',{exact:true}).waitFor();
      await nodeBoard.getByRole('button',{name:'下一页',exact:true}).click();
      await nodeBoard.getByText('page-node-0023',{exact:true}).waitFor();
      await ops.getByRole('link',{name:'Pod',exact:true}).click();
      const podBoard=ops.getByTestId('pod-board');
      const podSearch=podBoard.getByRole('textbox',{name:'搜索Pod'});
      await podSearch.fill('PAGE-POD-0023');await podSearch.press('Enter');
      await podBoard.getByText('page-pod-0023',{exact:true}).waitFor();
      assert.equal(await podBoard.getByText('page-pod-0000',{exact:true}).count(),0);
    }
    await reader.setViewportSize({width:390,height:844});
    const phoneHeader=reader.locator('.ac-console-header');
    const mobile=await phoneHeader.boundingBox();
    assert(mobile.y<=1&&mobile.width>=385);
    const person=await phoneHeader.getByTestId('person-menu').boundingBox();
    assert(person.x>=0&&person.x+person.width<=390);
    assert(await reader.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    assert.deepEqual(errors,[]);
    console.log('Inventory: scoped clusters, nodes and namespace-filtered Pods; direct/group delegation, explicit Deny, stale writes and scheduling permission separation passed.');
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
