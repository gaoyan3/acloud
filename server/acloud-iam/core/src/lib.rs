#[cfg(any(feature = "scoped-policy", test))]
mod kube_names;

mod aws;
mod cow_map;
mod identity;
#[cfg(feature = "control")]
mod policy_control;
#[cfg(feature = "control")]
mod password_hash;
#[cfg(feature="control")]
pub mod mysql_storage {
    pub use super::policy_control::{bin,number,utf8,Config,Db};
}
mod engine;
mod iam_http;
pub mod http_access;
pub mod startup;
#[cfg(feature="scoped-policy")]
mod scoped_policy;
mod sqlite_store;
mod iam_runtime;
mod iam_syntax;
mod iam_template;
use arc_swap::ArcSwap;
use axum::{
    body::to_bytes,
    extract::{Request as HttpRequest, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use engine::{Decision, Request, Snapshot, Verdict};
use serde_json::json;
use std::{
    env,
    fs::File,
    io::{self, BufReader},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

struct App {
    snapshot: ArcSwap<Snapshot>,
    bundle: PathBuf,
    check_token: String,
    admin_token: Option<String>,
    reload: Arc<Semaphore>,
}
fn authentic(h: &HeaderMap, secret: &str) -> bool {
    h.get(header::AUTHORIZATION)
        .and_then(|s| s.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|s| bool::from(s.as_bytes().ct_eq(secret.as_bytes())))
}
fn error(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"error":msg}))).into_response()
}
fn policy(path: &Path) -> Result<Snapshot, String> {
    Snapshot::load(BufReader::new(File::open(path).map_err(|e| e.to_string())?))
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn reply(v: Verdict) -> Response {
    let status = match v.decision {
        Decision::Allow | Decision::Deny => StatusCode::OK,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    };
    (status, Json(v)).into_response()
}
async fn check(State(s): State<Arc<App>>, req: HttpRequest) -> Response {
    if !authentic(req.headers(), &s.check_token) {
        return error(
            StatusCode::UNAUTHORIZED,
            "trusted gateway credential required",
        );
    }
    let payload = match to_bytes(req.into_body(), usize::MAX).await {
        Ok(x) => x,
        Err(_) => return error(StatusCode::BAD_REQUEST, "unreadable request body"),
    };
    let mut q: Request = match serde_json::from_slice(&payload) {
        Ok(q) => q,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid request schema"),
    };
    let snapshot = s.snapshot.load_full();
    if let Err(e) = snapshot.validate(&mut q) {
        return error(StatusCode::BAD_REQUEST, &e);
    }
    let p = snapshot.prepare(&q);
    let v = p.evaluate(&q, now());
    if v.revision != s.snapshot.load().revision() {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "policy changed during evaluation",
        );
    }
    reply(v)
}
async fn ready(State(s): State<Arc<App>>) -> Json<serde_json::Value> {
    let snap = s.snapshot.load();
    Json(json!({"revision":snap.revision(),"statements":snap.len()}))
}
async fn reload(State(s): State<Arc<App>>, h: HeaderMap) -> Response {
    if !s.admin_token.as_ref().is_some_and(|t| authentic(&h, t)) {
        return error(StatusCode::UNAUTHORIZED, "admin credential required");
    }
    let Ok(slot) = Arc::clone(&s.reload).try_acquire_owned() else {
        return error(StatusCode::CONFLICT, "reload already running");
    };
    let state = Arc::clone(&s);
    match tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let next = match policy(&state.bundle) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("reload rejected: {e}");
                return error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "policy bundle failed validation",
                );
            }
        };
        if next.revision() <= state.snapshot.load().revision() {
            return error(StatusCode::CONFLICT, "revision must increase");
        }
        let revision = next.revision();
        let statements = next.len();
        state.snapshot.store(Arc::new(next));
        Json(json!({"revision":revision,"statements":statements})).into_response()
    })
    .await
    {
        Ok(x) => x,
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "reload worker failed"),
    }
}
fn setting(name: &str, default: usize, min: usize, max: usize) -> Result<usize, String> {
    let n = match env::var(name) {
        Ok(s) => s.parse().map_err(|_| format!("invalid {name}"))?,
        Err(_) => default,
    };
    if !(min..=max).contains(&n) {
        return Err(format!("invalid {name}: expected {min}..={max}"));
    }
    Ok(n)
}
fn token(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .filter(|s| s.len() >= 24 && s.len() <= 512 && s.bytes().all(|b| b.is_ascii_graphic()))
}
pub fn run_cli(args: Vec<String>) -> Result<(), String> {
    match args.as_slice(){
        #[cfg(feature="control")]
        [cmd] if cmd=="hash-password"=>password_hash::stdin_hash(),
        [cmd, kind, format, file] if cmd=="iam-format" => {
            let kind=iam_syntax::Kind::parse(kind)?;
            let bytes=std::fs::read(file).map_err(|e|e.to_string())?;
            let doc=match format.as_str(){
                "json"=>iam_syntax::parse(&bytes,kind,false)?,
                "rfc3986"=>iam_syntax::parse(&bytes,kind,true)?,
                "iam-api-json"=>iam_syntax::parse_api_json(&bytes,kind)?,
                _=>return Err("format: json|rfc3986|iam-api-json".into())
            };
            for statement in &doc.statements {
                for (op,keys) in &statement.conditions{
                    for (key,value) in keys{
                        aws::Clause::compile_document(op,key.clone(),value.clone(),doc.modern())?;
                    }
                }
            }
            println!("{}",serde_json::to_string_pretty(&doc).map_err(|e|e.to_string())?);Ok(())
        },
        [cmd, file] if cmd=="iam-validate"=>{
            let s=iam_http::load(Path::new(file))?;
            println!("revision={} statements={}",s.revision(),s.len());Ok(())
        },
        [cmd] if cmd=="iam-action-impact"=>{
            use std::io::Read;
            const MAX_BYTES: u64 = 32 * 1024 * 1024;
            let mut bytes = Vec::new();
            io::stdin().lock().take(MAX_BYTES + 1).read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            if bytes.len() as u64 > MAX_BYTES {
                return Err("action review input too large".into());
            }
            let input: iam_runtime::ActionImpactInput = serde_json::from_slice(&bytes)
                .map_err(|_| "invalid action review input")?;
            println!("{}", iam_runtime::action_impact(input)?);
            Ok(())
        },
        [cmd, file] if cmd=="iam-check"=>{
            let s=iam_http::load(Path::new(file))?;
            let mut q:iam_runtime::Request=serde_json::from_reader(io::stdin().lock()).map_err(|e|e.to_string())?;
            if q.revision_floor.is_some_and(|n|n>s.revision()){
                println!("{}",json!({"decision":"stale","revision":s.revision()}));return Ok(());
            }
            let verdict=s.prepare(&mut q)?.evaluate();
            println!("{}",serde_json::to_string(&verdict).map_err(|e|e.to_string())?);Ok(())
        },
        [cmd,file] if cmd=="iam-explain"=>{
            use std::io::Write;
            let s=iam_http::load(Path::new(file))?;
            let mut q:iam_runtime::Request=serde_json::from_reader(io::stdin().lock()).map_err(|e|e.to_string())?;
            if q.revision_floor.is_some_and(|n|n>s.revision()){return Err("stale policy snapshot".into());}
            let p=s.prepare(&mut q)?;
            let mut out=io::stdout().lock();
            let mut emit=|v:serde_json::Value|writeln!(out,"{v}").is_ok();
            if emit(json!({"record":"decision","diagnostic_only":true,"verdict":p.evaluate()})){
                if let Some((m,u))=p.trace_all(None,&mut emit){
                    emit(json!({"record":"complete","revision":s.revision(),"matching_rules":m,"uncertain_denies":u}));
                }
            }
            Ok(())
        },
        #[cfg(feature="scoped-policy")]
        [cmd, addr, upstream, cache] if cmd=="scoped-policy"=>scoped_policy::serve(addr,upstream,cache),
        [cmd, file, addr] if cmd=="iam-serve"=>iam_http::serve(file,addr),
        [cmd, file, addr] if cmd=="iam-serve-sqlite"=>iam_http::serve_sqlite(file,addr,None),
        [cmd, file, addr, seed] if cmd=="iam-serve-sqlite"=>iam_http::serve_sqlite(file,addr,Some(seed)),
        [cmd, file, addr] if cmd=="iam-serve-synced-sqlite"=>iam_http::serve_synced_sqlite(file,addr,None),
        [cmd, file, addr, seed] if cmd=="iam-serve-synced-sqlite"=>iam_http::serve_synced_sqlite(file,addr,Some(seed)),
        [cmd, file, addr] if cmd=="iam-serve-async-sqlite"=>iam_http::serve_async_sqlite(file,addr,None),
        [cmd, file, addr, seed] if cmd=="iam-serve-async-sqlite"=>iam_http::serve_async_sqlite(file,addr,Some(seed)),
        #[cfg(feature="control")]
        [cmd, addr, registry] if cmd=="scoped-console"=>policy_control::scoped::serve_console(addr,registry),
        #[cfg(feature="control")]
        [cmd, addr, iam] if cmd=="kubernetes-console"=>policy_control::kubernetes::serve(addr,iam),
        #[cfg(feature="control")]
        [cmd, addr, iam] if cmd=="account-console"=>policy_control::accounts::serve(addr,iam),
        #[cfg(feature="control")]
        [cmd, addr, origin, registry] if cmd=="scoped-review"=>policy_control::scoped::serve(addr,origin,registry),
        #[cfg(feature="control")]
        [cmd, addr, upstream, cache] if cmd=="scoped-edge-review"=>policy_control::scoped::serve_edge(addr,upstream,cache),
        #[cfg(feature="control")]
        [cmd, addr] if cmd=="policy-control"=>policy_control::serve(addr),

        [cmd,file] if cmd=="validate"=>{
            let s=policy(Path::new(file))?;
            println!("revision={} statements={}",s.revision(),s.len());Ok(())
        }
        [cmd,file] if cmd=="check"=>{
            let s=policy(Path::new(file))?;
            let mut q:Request=serde_json::from_reader(io::stdin().lock()).map_err(|e|e.to_string())?;
            s.validate(&mut q)?;
            println!("{}",serde_json::to_string(&s.prepare(&q).evaluate(&q,now())).map_err(|e|e.to_string())?);
            Ok(())
        }
        [cmd, file, count] if cmd == "profile" => {
            let s=policy(Path::new(file))?;
            let n:usize=count.parse().map_err(|_|"invalid sample count")?;
            if !(1..=2000).contains(&n){return Err("samples must be 1..=2000".into());}
            let mut q:Request=serde_json::from_reader(io::stdin().lock()).map_err(|e|e.to_string())?;
            s.validate(&mut q)?;
            let t=now();
            let mut times=Vec::with_capacity(n);
            let mut sample=s.prepare(&q).evaluate(&q,t);
            for _ in 0..n{
                let before=Instant::now();
                let q=std::hint::black_box(&q);
                sample=std::hint::black_box(s.prepare(q).evaluate(q,t));
                times.push(before.elapsed().as_secs_f64()*1000.0);
            }
            times.sort_unstable_by(f64::total_cmp);
            println!("{}",json!({"profile":"offline exact","samples":n,
              "p50_ms":times[n.div_ceil(2)-1],"p99_ms":times[(n*99).div_ceil(100)-1],"verdict":sample}));
            Ok(())
        }
        [cmd,file,addr] if cmd=="serve"=>{
            let addr:SocketAddr=addr.parse().map_err(|_|"invalid loopback address")?;
            if !addr.ip().is_loopback(){return Err("listen address must be loopback; put a trusted internal gateway with limits in front".into());}
            let cores=std::thread::available_parallelism().map(|n|n.get()).unwrap_or(2);
            let workers=setting("IAM_WORKERS",cores.clamp(2,16),1,64)?;
            let check_token=token("IAM_CHECK_TOKEN").ok_or("IAM_CHECK_TOKEN must be 24–512 printable non-space ASCII characters")?;
            let admin_token=match env::var("IAM_ADMIN_TOKEN"){
                Ok(_) => Some(token("IAM_ADMIN_TOKEN").ok_or("invalid IAM_ADMIN_TOKEN")?),
                Err(_) => None,
            };
            if admin_token.as_ref()==Some(&check_token){return Err("admin and check tokens must differ".into());}
            let bundle=PathBuf::from(file);
            let snapshot=policy(&bundle)?;
            let app=Arc::new(App{snapshot:ArcSwap::from_pointee(snapshot),bundle,check_token,admin_token,
                reload:Arc::new(Semaphore::new(1))});
            let rt=tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(workers)
                .max_blocking_threads(1).build().map_err(|e|e.to_string())?;
            rt.block_on(async {
                let listener=tokio::net::TcpListener::bind(addr).await.map_err(|e|e.to_string())?;
                eprintln!("ready on {addr}, workers={workers}");
                axum::serve(listener,Router::new().route("/ready",get(ready)).route("/v1/check",post(check))
                    .route("/admin/reload",post(reload)).with_state(app)).await.map_err(|e|e.to_string())
            })
        }
        _=>Err("usage: iam-gateway iam-format <kind> <json|rfc3986|iam-api-json> <document> | iam-validate <bundle> | iam-check <bundle> <request.json | iam-explain <bundle> <request.json | iam-action-impact <input.json | iam-serve <bundle> <address> | iam-serve-sqlite <db> <address> [seed-bundle] | iam-serve-synced-sqlite <db> <address> [seed-bundle] | iam-serve-async-sqlite <db> <address> [seed-bundle] | policy-control <loopback:port> | validate <policy.jsonl> | check <policy.jsonl> <request.json | profile <policy.jsonl> <samples> <request.json | serve <policy.jsonl> <loopback:port>".into()),
    }
}

pub use sqlite_store::{open_edge_state,stage_edge_state};
