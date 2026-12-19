//! Exercise the real IAM read handler and two independent Policy processes with
//! the same sessions across scope changes. Mutation helpers only run in-process.
use super::*;
use std::{
    ffi::OsString,
    net::SocketAddr,
    process::{Child,Command,Stdio},
    sync::atomic::{AtomicBool,AtomicUsize,Ordering},
};

const PROJECT:&str="a/demo/prod";
const OWNER:&str="1234567890123456";

struct Policy(Child);
impl Drop for Policy {
    fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}
}

fn launch_policy(addr:SocketAddr,upstream:&str,cache:OsString,sync:&str,check:&str)->Result<Policy,String>{
    Command::new(std::env::var_os("ACLOUD_TEST_GRANT_POLICY_BINARY").ok_or("missing Policy fixture binary")?)
        .args(["scoped-policy",&addr.to_string(),upstream]).arg(cache)
        .env("ACLOUD_SCOPED_SYNC_TOKEN",sync).env("ACLOUD_SCOPED_CHECK_TOKEN",check)
        .env("ACLOUD_POLICY_DECISION_LOG","0").stdout(Stdio::null()).spawn()
        .map(Policy).map_err(|e|e.to_string())
}

async fn ready_revision(http:&reqwest::Client,origin:&str)->Option<u64>{
    let reply=http.get(format!("{origin}/ready")).send().await.ok()?;
    reply.json::<Value>().await.ok()?["revision"].as_u64()
}

async fn wait_revision(http:&reqwest::Client,origin:&str,revision:u64)->Result<(),String>{
    let deadline=tokio::time::Instant::now()+Duration::from_secs(12);
    loop{
        if ready_revision(http,origin).await==Some(revision){return Ok(());}
        if tokio::time::Instant::now()>=deadline{return Err(format!("Policy did not publish revision {revision}"));}
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

async fn wait_listener(http:&reqwest::Client,origin:&str)->Result<(),String>{
    let deadline=tokio::time::Instant::now()+Duration::from_secs(8);
    loop{
        if http.get(format!("{origin}/ready")).send().await.is_ok(){return Ok(());}
        if tokio::time::Instant::now()>=deadline{return Err("Policy listener never started".into());}
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

fn cache_copy(path:&OsString,label:&str)->OsString{
    let mut named=path.clone();
    named.push(label);
    named
}

// Test-only network switch: forward the real evaluator request and its
// revision headers to one of two fixed loopback processes.
async fn evaluate_via(http:reqwest::Client,endpoint:String,req:axum::extract::Request)->Response{
    let (parts,body)=req.into_parts();
    let mut headers=parts.headers;
    for header in [header::HOST,header::CONNECTION,header::CONTENT_LENGTH,header::TRANSFER_ENCODING]{
        headers.remove(header);
    }
    let Ok(body)=to_bytes(body,1024*1024).await else{return StatusCode::BAD_REQUEST.into_response();};
    let Ok(reply)=http.post(endpoint).headers(headers).body(body).send().await else{
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let status=reply.status();
    let mut headers=reply.headers().clone();
    for header in [header::CONNECTION,header::CONTENT_LENGTH,header::TRANSFER_ENCODING]{headers.remove(header);}
    match reply.bytes().await{
        Ok(body)=>(status,headers,body).into_response(),
        Err(_)=>StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

fn secret()->String{URL_SAFE_NO_PAD.encode(random::<32>().unwrap())}

struct SessionClient {
    http:reqwest::Client,
    origin:String,
    service:String,
    cookie:String,
}
impl SessionClient {
    async fn collection(&self)->Result<(StatusCode,Value),String>{
        let params=json!({"protocol":"dns-collection-v2","scope":PROJECT,
            "role":"reader","action":"dns:ListZones","collection":true});
        let response=self.http.post(format!("{}/api/scoped/dns/authorize",self.origin))
            .header(header::COOKIE,&self.cookie).bearer_auth(&self.service).json(&params)
            .send().await.map_err(|e|e.to_string())?;
        let status=response.status();
        let body:Value=response.json().await.map_err(|e|e.to_string())?;
        Ok((status,body))
    }

    async fn check(&self,revision:u64,ids:Option<&[&str]>)->Result<(),String>{
        let (status,body)=self.collection().await?;
        assert_eq!(status,StatusCode::OK,"{body}");
        assert_eq!(body["revision"],revision);
        assert_eq!(body["owner"],OWNER);
        let expected=ids.map_or_else(||json!({"kind":"all"}),
            |ids|json!({"kind":"only","ids":ids}));
        assert_eq!(body["allowed"],expected);
        let session:Value=self.http.get(format!("{}/api/session",self.origin))
            .header(header::COOKIE,&self.cookie).send().await.map_err(|e|e.to_string())?
            .json().await.map_err(|e|e.to_string())?;
        assert_eq!(session["authenticated"],true);
        assert_eq!(session["revision"],revision);
        Ok(())
    }

    async fn probe_cutover(&self,revision:u64,ids:&[&str])->Result<(),String>{
        let (status,body)=self.collection().await?;
        if status==StatusCode::SERVICE_UNAVAILABLE {
            assert!(body.get("allowed").is_none());
        }else{
            assert_eq!(status,StatusCode::OK,"{body}");
            assert_eq!(body["revision"],revision);
            assert_eq!(body["allowed"],json!({"kind":"only","ids":ids}));
        }
        Ok(())
    }

    async fn zone_reply(&self,id:&str)->Result<(StatusCode,Value),String>{
        let body=json!({"protocol":"dns-target-v1","scope":PROJECT,"role":"reader",
            "action":"dns:ListRecords","target":{"kind":"zone","id":id}});
        let response=self.http.post(format!("{}/api/scoped/dns/authorize",self.origin))
            .header(header::COOKIE,&self.cookie).bearer_auth(&self.service).json(&body)
            .send().await.map_err(|e|e.to_string())?;
        let status=response.status();
        let reply=response.json().await.map_err(|e|e.to_string())?;
        Ok((status,reply))
    }

    async fn unavailable(&self,id:&str)->Result<(),String>{
        for (status,reply) in [self.collection().await?,self.zone_reply(id).await?]{
            assert_eq!(status,StatusCode::SERVICE_UNAVAILABLE,"{reply}");
            for key in ["allowed","owner","revision","items"]{assert!(reply.get(key).is_none(),"{reply}");}
        }
        Ok(())
    }

    async fn zone(&self,id:&str,revision:u64,allowed:bool)->Result<(),String>{
        let (status,result)=self.zone_reply(id).await?;
        assert_eq!(status,if allowed{StatusCode::OK}else{StatusCode::FORBIDDEN},"{result}");
        if allowed{assert_eq!(result["revision"],revision);}
        Ok(())
    }

}

fn target(scope:&str,subject_kind:&str,subject:&str,revision:u64,ids:Vec<String>,role:&str)->Request{
    Request {expected_revision:revision,subject_kind:subject_kind.into(),subject:subject.into(),
        scope:scope.into(),role:"reader".into(),ids,
        active_role:Some(ActiveRole{account:"a/demo".into(),role:role.into()})}
}

pub(super) async fn verify(db:&Db)->Result<(),String>{
    // The enclosing disposable MySQL lifecycle test guards connection
    // parameters before calling this helper. No fixture data escapes it.
    db.committed(||->Result<(),String>{
        db.exec("INSERT INTO scoped_user VALUES ('alice','Alice'),('bob','Bob'),('carol','Carol')")?;
        db.exec("INSERT INTO scoped_member VALUES ('alice','a/demo/prod'),('carol','a/demo/prod'),('bob','a/demo')")?;
        db.exec("INSERT INTO scoped_group_member VALUES ('dev','carol')")?;
        db.exec("INSERT INTO scoped_role VALUES ('personal','system','Personal',0)")?;
        db.exec("INSERT INTO scoped_grant VALUES ('user','alice','personal','system'),('user','carol','personal','system')")?;
        for (role,scope,actions) in [
            ("personal","system",json!(["iam:GetOwnSession"])),
            ("reader",PROJECT,json!(["dns:ListZones","dns:ListRecords"])),
            ("replace-operator","a/demo",json!(["iam:GrantRole","iam:RevokeRole","dns:ListZones"])),
            ("expand-operator","a/demo",json!(["iam:GrantRole","iam:RevokeRole"])),
        ]{
            let document=json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                "Action":actions,"Resource":"*"}]}).to_string();
            db.exec(&format!("INSERT INTO scoped_policy VALUES ({},{},{},0,{})",
                bin(role),bin(scope),bin(role),bin(&document)))?;
            db.exec(&format!("INSERT INTO scoped_role_policy VALUES ({0},{0})",bin(role)))?;
        }
        Ok(())
    })?;
    let iam=tokio::net::TcpListener::bind("127.0.0.1:0").await.map_err(|e|e.to_string())?;
    let origin=format!("http://{}",iam.local_addr().map_err(|e|e.to_string())?);
    let proxy=tokio::net::TcpListener::bind("127.0.0.1:0").await.map_err(|e|e.to_string())?;
    let proxy_origin=format!("http://{}",proxy.local_addr().map_err(|e|e.to_string())?);
    let edge_ports=[std::net::TcpListener::bind("127.0.0.1:0").map_err(|e|e.to_string())?,
        std::net::TcpListener::bind("127.0.0.1:0").map_err(|e|e.to_string())?];
    let edge_a=edge_ports[0].local_addr().map_err(|e|e.to_string())?;
    let edge_b=edge_ports[1].local_addr().map_err(|e|e.to_string())?;
    drop(edge_ports);
    let origin_a=format!("http://{edge_a}");
    let origin_b=format!("http://{edge_b}");
    let selected=Arc::new(AtomicUsize::new(0));
    let which=selected.clone();
    let http=reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(8)).build().map_err(|e|e.to_string())?;
    let forward=http.clone();
    let proxy_app=Router::new().route("/v1/scoped/evaluate",axum::routing::post(move|req:axum::extract::Request|{
        let addr=[edge_a,edge_b][which.load(Ordering::SeqCst)];
        evaluate_via(forward.clone(),format!("http://{addr}/v1/scoped/evaluate"),req)
    }));
    let switch=tokio::spawn(async move{axum::serve(proxy,proxy_app).await});
    let (check,sync,service)=(secret(),secret(),secret());
    let remote=Remote::from_origin(&proxy_origin,check.clone())?;
    let mut registry=json!({"actions":{}});
    register_dns_actions(&mut registry)?;
    default_roles::registry(&mut registry).map_err(|e|e.to_string())?;
    let view=load(db,&registry,&remote,None)?;
    let (published,_)=tokio::sync::watch::channel(view.revision);
    let (dns,dns_server)=tests::dns_fixture().await;
    let mut auth=HashMap::new();
    let session=|auth:&mut HashMap<[u8;32],Session>,user:&str|{
        let raw=secret();
        auth.insert(digest(&raw),Session{user:user.into(),expires:Instant::now()+Duration::from_secs(240)});
        SessionClient{http:http.clone(),origin:origin.clone(),service:service.clone(),cookie:format!("{COOKIE}={raw}")}
    };
    let alice=session(&mut auth,"alice");
    let carol=session(&mut auth,"carol");
    let app=Arc::new(App {actions:resource_catalog::actions(&registry),db:Config::load()?,registry,
        live:ArcSwap::from_pointee(view),publisher:Mutex::new(()),origin:origin.clone(),
        host:String::new(),dev_console:true,sync_token:Some(sync.clone()),
        identity:account_product::IdentityClient::inactive_fixture(),lifecycle:dns,
        dns_iam_token:service,kube_iam_token:secret(),remote,published,role_policy_audit:false,
        group_role_batch:false,auth:Mutex::new(auth),fails:Mutex::new((Instant::now(),0)),
        passwords:tokio::sync::Semaphore::new(4),snapshot_refresh:None,shared_sessions:None,password_reset:None,
        readiness_slots:Arc::new(tokio::sync::Semaphore::new(2))});
    let router=Router::new().fallback(handler).with_state(app.clone());
    let server=tokio::spawn(async move{axum::serve(iam,router).await});
    let peer=tokio::net::TcpListener::bind("127.0.0.1:0").await.map_err(|e|e.to_string())?;
    let peer_origin=format!("http://{}",peer.local_addr().map_err(|e|e.to_string())?);
    let pause=Arc::new(AtomicBool::new(false));
    let gate=pause.clone();
    let peer_app=Router::new().fallback(handler).with_state(app.clone())
        .layer(axum::middleware::from_fn(move|req:axum::extract::Request,next:axum::middleware::Next|{
            let gate=gate.clone();
            async move{
                if gate.load(Ordering::SeqCst){return StatusCode::SERVICE_UNAVAILABLE.into_response();}
                let reply=next.run(req).await;
                // Also hold a long poll that was already in flight when paused.
                if gate.load(Ordering::SeqCst){StatusCode::SERVICE_UNAVAILABLE.into_response()}else{reply}
            }
        }));
    let gated=tokio::spawn(async move{axum::serve(peer,peer_app).await});
    let cache=std::env::var_os("ACLOUD_TEST_GRANT_POLICY_CACHE").ok_or("missing disposable Policy cache")?;
    let _primary=launch_policy(edge_a,&origin,cache.clone(),&sync,&check)?;
    let peer_cache=cache_copy(&cache,"-warm");
    let mut secondary=launch_policy(edge_b,&peer_origin,peer_cache.clone(),&sync,&check)?;
    wait_revision(&http,&origin_a,21).await?;
    wait_revision(&http,&origin_b,21).await?;
    selected.store(1,Ordering::SeqCst);
    alice.check(21,None).await?;
    selected.store(0,Ordering::SeqCst);
    pause.store(true,Ordering::SeqCst);
    let expected=|rev|wait_revision(&http,&origin_a,rev);
    alice.check(21,None).await?;
    carol.check(21,None).await?;
    let (z10,z11,z12)=(format!("{:032x}",10),format!("{:032x}",11),format!("{:032x}",12));
    let ids=vec![z10.clone(),z11.clone()];
    let narrow=|g:&Graph,k:&str,u:&str,rev|prepare_narrow(g,"bob",
        target(PROJECT,k,u,rev,ids.clone(),"replace-operator")).map_err(|e|e.1.to_string());
    let proof=narrow(&app.live.load(),"user","alice",21)?.verify(&app.live.load(),&app.lifecycle).await
        .map_err(|e|e.1.to_string())?;
    let a=app.clone();
    let (rev,alice_grant)=tokio::task::spawn_blocking(move||proof.publish(&a).map_err(|e|e.1.to_string()))
        .await.map_err(|e|e.to_string())??;
    assert_eq!(rev,22);
    alice.probe_cutover(rev,&[&z10,&z11]).await?;
    expected(rev).await?;
    alice.check(rev,Some(&[&z10,&z11])).await?;
    alice.zone(&z12,rev,false).await?;
    carol.check(rev,None).await?;
    assert_eq!(ready_revision(&http,&origin_b).await,Some(21));
    selected.store(1,Ordering::SeqCst);
    alice.unavailable(&z10).await?;
    // Warm restarts can restore the old SQLite snapshot but must reject
    // requests already fenced to the new revision.
    drop(secondary);
    secondary=launch_policy(edge_b,&peer_origin,peer_cache,&sync,&check)?;
    wait_revision(&http,&origin_b,21).await?;
    alice.unavailable(&z10).await?;
    // A cold process has no snapshot at all and must likewise fail closed.
    drop(secondary);
    secondary=launch_policy(edge_b,&peer_origin,cache_copy(&cache,"-cold"),&sync,&check)?;
    wait_listener(&http,&origin_b).await?;
    assert_eq!(ready_revision(&http,&origin_b).await,None);
    alice.unavailable(&z10).await?;
    selected.store(0,Ordering::SeqCst);
    alice.check(rev,Some(&[&z10,&z11])).await?;
    pause.store(false,Ordering::SeqCst);
    wait_revision(&http,&origin_b,rev).await?;
    selected.store(1,Ordering::SeqCst);
    alice.check(rev,Some(&[&z10,&z11])).await?;
    alice.zone(&z12,rev,false).await?;
    selected.store(0,Ordering::SeqCst);

    let proof=narrow(&app.live.load(),"group","dev",22)?.verify(&app.live.load(),&app.lifecycle).await
        .map_err(|e|e.1.to_string())?;
    let a=app.clone();
    let (rev,group_grant)=tokio::task::spawn_blocking(move||proof.publish(&a).map_err(|e|e.1.to_string()))
        .await.map_err(|e|e.to_string())??;
    assert_eq!(rev,23);
    carol.probe_cutover(rev,&[&z10,&z11]).await?;
    expected(rev).await?;
    carol.check(rev,Some(&[&z10,&z11])).await?;
    carol.zone(&z12,rev,false).await?;

    dns_server.abort();
    let expand=|g:&Graph,k:&str,u:&str,id:&str,rev|prepare_expand(g,"bob",
        target(PROJECT,k,u,rev,Vec::new(),"expand-operator"),id).map_err(|e|e.1.to_string());
    let aborted=expand(&app.live.load(),"user","alice",&alice_grant,23)?;
    let a=app.clone();
    let denied=tokio::task::spawn_blocking(move||commit_and_publish(&a,|db,g|{
        aborted.stage(db,g)?;
        // Inject an invalid stored policy to exercise rollback on Graph rebuild,
        // rather than returning a fabricated error before the compiler runs.
        db.exec("UPDATE scoped_policy SET doc='not JSON' WHERE id='reader'")?;
        Ok((24,String::new()))
    }).err().map(|e|e.0)).await.map_err(|e|e.to_string())?;
    assert_eq!(denied,Some(StatusCode::BAD_REQUEST));
    assert_eq!(revision(db,false)?,23);
    assert_eq!(*app.published.borrow(),23);
    assert!(db.one("SELECT 1 FROM scoped_limited_grant_replacement WHERE revision=24")?.is_none());
    alice.check(23,Some(&[&z10,&z11])).await?;

    for (k,u,id,rev) in [("user","alice",alice_grant,23),("group","dev",group_grant,24)]{
        let proof=expand(&app.live.load(),k,u,&id,rev)?;
        let a=app.clone();
        let (next,_)=tokio::task::spawn_blocking(move||proof.publish(&a).map_err(|e|e.1.to_string()))
            .await.map_err(|e|e.to_string())??;
        assert_eq!(next,rev+1);
        expected(next).await?;
        alice.check(next,None).await?;
        alice.zone(&z12,next,true).await?;
        if k=="user"{carol.check(next,Some(&[&z10,&z11])).await?;}else{
            carol.check(next,None).await?;
            carol.zone(&z12,next,true).await?;
        }
    }
    let (dns,proof_server)=tests::dns_fixture().await;
    let proof=narrow(&app.live.load(),"group","dev",25)?.verify(&app.live.load(),&dns).await
        .map_err(|e|e.1.to_string())?;
    let a=app.clone();
    let (rev,grant_id)=tokio::task::spawn_blocking(move||proof.publish(&a).map_err(|e|e.1.to_string()))
        .await.map_err(|e|e.to_string())??;
    assert_eq!(rev,26);
    expected(rev).await?;
    wait_revision(&http,&origin_b,rev).await?;
    selected.store(1,Ordering::SeqCst);
    carol.check(rev,Some(&[&z10,&z11])).await?;
    carol.zone(&z10,rev,true).await?;
    selected.store(0,Ordering::SeqCst);
    pause.store(true,Ordering::SeqCst);
    let revoke=dns_grant_revoke::Request{expected_revision:26,scope:PROJECT.into(),
        subject_kind:"group".into(),subject:"dev".into(),role:"reader".into(),grant_id,
        active_role:Some(ActiveRole{account:"a/demo".into(),role:"expand-operator".into()})};
    let a=app.clone();
    let (next,_)=tokio::task::spawn_blocking(move||commit_and_publish(&a,|db,g|{
        Ok((revoke.stage(db,g,"bob")?,String::new()))
    }).map_err(|e|e.1.to_string())).await.map_err(|e|e.to_string())??;
    assert_eq!(next,27);
    expected(next).await?;
    for index in [1,0]{
        selected.store(index,Ordering::SeqCst);
        // Losing the selected role can deny locally before reaching Policy.
        // Neither a denied nor a temporarily unavailable replica may return old data.
        for (status,reply) in [carol.collection().await?,carol.zone_reply(&z10).await?]{
            assert!(matches!(status,StatusCode::FORBIDDEN|StatusCode::SERVICE_UNAVAILABLE),"{reply}");
            assert!(reply.get("allowed").is_none()&&reply.get("owner").is_none());
        }
    }
    assert_eq!(ready_revision(&http,&origin_b).await,Some(26));
    pause.store(false,Ordering::SeqCst);
    wait_revision(&http,&origin_b,27).await?;
    selected.store(1,Ordering::SeqCst);
    carol.zone(&z10,27,false).await?;
    alice.check(27,None).await?;
    drop(secondary);
    server.abort();
    switch.abort();
    gated.abort();
    proof_server.abort();
    Ok(())
}
