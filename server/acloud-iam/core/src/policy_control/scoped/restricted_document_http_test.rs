//! Loopback test adapter only. No production route or persisted document binding.
use super::*;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::DirBuilderExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

const PROJECT: &str = "a/demo/prod";
const OWNER: &str = "1234567890123456";
const OTHER: &str = "a/demo/other";
const OTHER_OWNER: &str = "1234567890123457";

fn canonical(bucket: u128, place: &str) -> String {
    format!("arn:jaco:docs:::bucket/{place}-{bucket:032x}/report")
}

fn graph(revision: u64, in_group: bool) -> Graph {
    let mut g=tests::fixture();
    g.revision=revision;
    g.scopes.insert(OTHER.into(),Scope{id:OTHER.into(),parent:"a/demo".into(),name:"Other".into(),
        kind:"project".into(),slug:"other".into(),description:String::new(),public_id:Some(OTHER_OWNER.into())});
    g.members.get_mut("alice").unwrap().insert(OTHER.into(),false);
    let mut index=Index::default();
    for (id,kind,subject,role,namespace,targets) in [
        (1,"user","alice","document-reader",TargetKind::DocsBucket,vec![10,12]),
        (2,"group","dev","document-reader",TargetKind::DocsBucket,vec![11]),
        (3,"group","dev","document-deny",TargetKind::DocsBucket,vec![12]),
        (4,"user","alice","writer",TargetKind::DnsZone,vec![13]),
    ] {
        index.header(id,(kind.into(),subject.into()),PROJECT.into(),role.into(),namespace).unwrap();
        for target in targets { index.resource(id,target).unwrap(); }
    }
    g.limited=index.finish().unwrap();
    if !in_group { g.user_groups.remove("alice"); }
    for (n,place,owner) in [(10,"prod",PROJECT),(11,"prod",PROJECT),(12,"prod",PROJECT),
                            (13,"prod",PROJECT),(10,"other",OTHER)] {
        let arn=canonical(n,place);
        g.resources.insert(arn.clone(),Resource{id:arn,owner:owner.into(),name:"report".into(),
            resource_type:"object".into()});
    }
    g
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    scope: String,
    project: String,
    bucket: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    user: String,
    active_role: Option<ActiveRole>,
    action: String,
    resources: Vec<String>,
    revision_floor: u64,
    target: Target,
}

struct Adapter {
    graph: arc_swap::ArcSwap<Graph>,
    secret: String,
    ready: AtomicBool,
}

fn evaluate(adapter:&Adapter, q:Query)->R<Value> {
    let unavailable=||Fault(StatusCode::SERVICE_UNAVAILABLE,"fixture authority not current");
    if !adapter.ready.load(Ordering::Acquire) {return Err(unavailable());}
    let g=adapter.graph.load_full();
    if q.revision_floor!=g.revision {return Err(unavailable());}
    let [arn]=q.resources.as_slice() else{return Err(bad("requires one fixture document"));};
    if q.action!="docs:Get" || !g.registry_action(&q.action) {return Err(bad("unexpected fixture action"));}
    let target=q.target;
    let scope=g.scopes.get(&target.scope)
        .filter(|s|s.kind=="project"&&s.public_id.as_deref()==Some(target.project.as_str()))
        .ok_or_else(unavailable)?;
    let bucket=id(&target.bucket).map_err(|_|unavailable())?;
    // Resolve the claimed document by its trusted registry row. The ARN
    // chosen by the document service must still denote the exact bucket.
    let resource=g.resources.get(arn).filter(|r|r.owner==scope.id&&r.resource_type=="object"
        &&r.id==canonical(bucket,&scope.slug)).ok_or_else(unavailable)?;
    if !g.access(&q.user,&scope.id) {return Err(forbidden());}
    if let Some(role)=q.active_role.as_ref(){
        let allowed=g.account_of(&scope.id)==Some(role.account.as_str())
            &&(g.selected_at(&q.user,role,&scope.id).is_ok()
                ||g.limited.grants(&g,&q.user,&scope.id,TargetKind::DocsBucket).any(|(r,_)|r==role.role));
        if !allowed {return Err(forbidden());}
    }
    let extra=g.limited.matches(&g,&q.user,&scope.id,TargetKind::DocsBucket,bucket);
    let result=evaluate_target(&g,&q.user,&[(&q.action,resource)],q.active_role.as_ref(),&extra)?;
    let [decision]=result.as_slice() else{return Err(unavailable());};
    if !adapter.ready.load(Ordering::Acquire)||adapter.graph.load().revision!=g.revision {
        return Err(unavailable());
    }
    Ok(json!({"revision":g.revision,"user":q.user,"active_role":q.active_role.as_ref().map(|r|r.role.as_str()),
        "checks":[{"resource":arn,"scope":resource.owner,"project":target.project,
            "bucket":target.bucket,"decision":decision}]}))
}

async fn handle(State(adapter):State<Arc<Adapter>>,req:Request)->Response {
    async fn run(adapter:Arc<Adapter>,req:Request)->R<Response>{
        if req.method()!=Method::POST || req.uri().path()!="/test/restricted-document-check"
            || req.uri().query().is_some(){return Err(not_found());}
        if req.headers().get_all(header::AUTHORIZATION).iter().count()!=1
            || !crate::authentic(req.headers(),&adapter.secret){
            return Err(Fault(StatusCode::UNAUTHORIZED,"fixture credential required"));
        }
        let q=body(req).await?;
        Ok(Json(evaluate(&adapter,q)?).into_response())
    }
    run(adapter,req).await.unwrap_or_else(IntoResponse::into_response)
}

struct Temp(std::path::PathBuf);
impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
struct Process(Child);
impl Drop for Process{fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}

#[test]
#[ignore = "spawns disposable loopback HTTP processes; requires python3"]
fn restricted_document_http_isolated_product() {
    let listener=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let upstream=listener.local_addr().unwrap();
    let token=||format!("{:032x}",u128::from_be_bytes(random::<16>().unwrap()));
    let adapter=Arc::new(Adapter{graph:arc_swap::ArcSwap::from_pointee(graph(7,true)),
        secret:token()+&token(),ready:AtomicBool::new(true)});
    let (stop,quit)=tokio::sync::oneshot::channel::<()>();
    let server=std::thread::spawn({
        let adapter=adapter.clone();
        move||tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async move{
            axum::serve(tokio::net::TcpListener::from_std(listener).unwrap(),
                Router::new().fallback(handle).with_state(adapter))
                .with_graceful_shutdown(async move{let _=quit.await;}).await.unwrap();
        })
    });
    let path=Temp(std::env::temp_dir().join(format!("acloud-restricted-doc-{}",token())));
    std::fs::DirBuilder::new().mode(0o700).create(&path.0).unwrap();
    let revision=path.0.join("revision");
    let set_revision=|n:u64|{
        let pending=path.0.join("next");
        std::fs::write(&pending,n.to_string()).unwrap();
        std::fs::rename(pending,&revision).unwrap();
    };
    set_revision(7);
    let all=token();
    let selected=token();
    let config=path.0.join("fixture.json");
    let record=|id:u128,bucket:u128,place:&str,scope:&str,project:&str,content:&str|
        json!({"id":format!("{id:032x}"),"bucket":format!("{bucket:032x}"),
            "arn":canonical(id,place),"scope":scope,"project":project,"content":content});
    let mismatch_owner="1234567890123458";
    std::fs::write(&config,json!({
        "protocol":"restricted-doc-fixture-v1","revision_file":revision,"review_port":upstream.port(),
        "review_token":adapter.secret,
        "sessions":{(all.clone()):{"user":"alice"},
            (selected.clone()):{"user":"alice","active_role":{"account":"a/demo","role":"document-reader"}}},
        "documents":[record(10,10,"prod",PROJECT,OWNER,"direct"),
                     record(11,11,"prod",PROJECT,OWNER,"group"),
                     record(12,12,"prod",PROJECT,OWNER,"after deny"),
                     record(13,13,"prod",PROJECT,OWNER,"DNS only"),
                     record(10,10,"other",OTHER,OTHER_OWNER,"different project"),
                     record(10,10,"prod",PROJECT,mismatch_owner,"wrong generation")]
    }).to_string()).unwrap();
    let script=std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/document_store_review_server.py");
    let mut process=Process(Command::new("python3").arg("-B").arg(script)
        .arg("0").arg(config).stdout(Stdio::piped()).spawn().unwrap());
    let mut port=String::new();
    BufReader::new(process.0.stdout.take().unwrap()).read_line(&mut port).unwrap();
    let port:u16=port.trim().parse().expect("isolated document process did not start");
    let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let client=reqwest::Client::builder().no_proxy()
        .redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(4)).build().unwrap();
    let check=|project:&str,id:u128,session:&str,status:u16,content:Option<&str>|{
        runtime.block_on(async{
            let reply=client.get(format!("http://127.0.0.1:{port}/documents/{project}/{id:032x}"))
                .bearer_auth(session).send().await.unwrap();
            assert_eq!(reply.status().as_u16(),status,"project {project}, document {id}");
            let value:Value=reply.json().await.unwrap();
            if let Some(text)=content {assert_eq!(value,json!({"content":text}));}
            else {assert!(value.get("content").is_none());}
        });
    };
    check(OWNER,10,&all,200,Some("direct"));
    check(OWNER,11,&all,200,Some("group"));
    check(OWNER,12,&selected,403,None);
    check(OWNER,13,&all,403,None);
    check(OTHER_OWNER,10,&all,403,None);
    check(mismatch_owner,10,&all,503,None);
    set_revision(8);
    check(OWNER,11,&all,503,None);
    adapter.graph.store(Arc::new(graph(8,false)));
    check(OWNER,11,&all,403,None);
    check(OWNER,10,&selected,200,Some("direct"));
    check(OWNER,12,&selected,200,Some("after deny"));
    adapter.ready.store(false,Ordering::Release);
    check(OWNER,10,&all,503,None);
    let _=stop.send(());
    server.join().unwrap();
}
