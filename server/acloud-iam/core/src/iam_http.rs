use crate::{
    authentic, error,
    http_access::{access as log_access, AccessLog, DecisionCounts, Route},
    iam_runtime::{Decision, LiveSnapshot, Request, Snapshot, Verdict},
    sqlite_store::{Apply, Store, StoreError, Update},
    setting, token,
};
use arc_swap::ArcSwap;
use axum::{
    body::to_bytes,
    extract::{Request as HttpRequest, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::json;
use std::{
    fs::File,
    io::BufReader,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

pub fn load(path: &Path) -> Result<Snapshot, String> {
    Snapshot::load(BufReader::new(File::open(path).map_err(|e| e.to_string())?))
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum AuthorizationMode {
    Legacy,
    Async,
    Strict,
}
impl AuthorizationMode {
    fn name(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Async => "async",
            Self::Strict => "strict",
        }
    }
    fn requires_floor(self) -> bool { self == Self::Strict }
    fn check_latest_on_completion(self) -> bool { self != Self::Async }
}
struct StateData {
    snapshot: ArcSwap<LiveSnapshot>,
    db: Option<Mutex<Store>>,
    retire: Option<mpsc::Sender<Arc<LiveSnapshot>>>,
    path: PathBuf,
    access: String,
    admin: Option<String>,
    explain_token: Option<String>,
    explain_worker: Arc<Semaphore>,
    reload: Arc<Semaphore>,
    diagnostic_body_timeout: Duration,
    authorization_mode: AuthorizationMode,
    require_local_identity: bool,
}
// Keep an owner after the swap. ArcSwap pays any outstanding reader
// debts before returning the retired Arc. As no new reader can obtain it,
// strong_count == 1 means only this reclaimer can destroy the old root.
fn reclaimer()->Result<mpsc::Sender<Arc<LiveSnapshot>>,String>{
    let (send,receive)=mpsc::channel::<Arc<LiveSnapshot>>();
    std::thread::Builder::new().name("iam-retire".into()).spawn(move || {
        let period=Duration::from_millis(5);
        let mut pending=Vec::new();
        let mut tick=Instant::now();
        loop {
            let waited=period.saturating_sub(tick.elapsed());
            match receive.recv_timeout(waited){
                Ok(root)=>pending.push(root),
                Err(mpsc::RecvTimeoutError::Timeout)=>{},
                Err(mpsc::RecvTimeoutError::Disconnected)=>break,
            }
            if tick.elapsed()>=period {
                pending.retain(|root|Arc::strong_count(root)>1);
                tick=Instant::now();
            }
        }
    }).map_err(|e|e.to_string())?;
    Ok(send)
}
impl StateData {
    fn publish_sqlite(&self,next:LiveSnapshot){
        let retired=self.snapshot.swap(Arc::new(next));
        // This only runs on the publisher, never on an authorization worker.
        let _=self.retire.as_ref().expect("SQLite reclaimer").send(retired);
    }
}
fn crossed_publication(mode: AuthorizationMode, active: &ArcSwap<LiveSnapshot>, revision: u64) -> bool {
    mode.check_latest_on_completion() && revision != active.load().revision()
}
pub(crate) fn decision_counts(revision:u64, decisions:impl IntoIterator<Item=Decision>) -> DecisionCounts {
    let mut counts=DecisionCounts{revision:Some(revision),..Default::default()};
    for decision in decisions {
        match decision {
            Decision::Allow=>counts.allow+=1,
            Decision::ExplicitDeny=>counts.explicit_deny+=1,
            Decision::ImplicitDeny=>counts.implicit_deny+=1,
            Decision::Indeterminate=>counts.indeterminate+=1,
            Decision::Stale=>counts.stale+=1,
            Decision::Cancelled=>counts.cancelled+=1,
        }
    }
    counts
}

fn outcome(v: Verdict) -> Response {
    let status = match v.decision {
        Decision::Allow | Decision::ExplicitDeny | Decision::ImplicitDeny => StatusCode::OK,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    };
    let counts=decision_counts(v.revision,[v.decision]);
    let mut response=(status, Json(v)).into_response();
    response.extensions_mut().insert(counts);
    response
}
async fn check(State(s): State<Arc<StateData>>, q: HttpRequest) -> Response {
    checked::<true, false, false>(s, q, true, true, true, false).await
}
async fn check_user(State(s): State<Arc<StateData>>, q: HttpRequest) -> Response {
    checked::<true, false, false>(s, q, true, true, true, true).await
}
async fn profile_user(State(s): State<Arc<StateData>>, q: HttpRequest) -> Response {
    checked::<true, true, false>(s, q, true, true, true, true).await
}
fn resolve_user(s:&StateData,snap:&LiveSnapshot,q:&mut Request,local:bool)->Option<Response>{
    if !local && !s.require_local_identity{return None;}
    match snap.resolve_local_user(q){
        Ok(true)=>None,
        Ok(false)=>Some(outcome(Verdict{decision:Decision::ImplicitDeny,revision:snap.revision(),
            candidates:0,evaluated:0,work:Default::default(),index_ns:0})),
        Err(e)=>Some(error(StatusCode::BAD_REQUEST,&e)),
    }
}
async fn check_reference(State(s): State<Arc<StateData>>, q: HttpRequest) -> Response {
    checked::<true, false, false>(s, q, false, false, true, false).await
}
struct WorkCancellation(Arc<AtomicBool>);
impl Drop for WorkCancellation {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}
fn fence(s: &StateData, snap: &LiveSnapshot, q: &Request) -> Option<Response> {
    if s.authorization_mode.requires_floor() && q.revision_floor.is_none_or(|n| n == 0) {
        return Some(error(StatusCode::PRECONDITION_REQUIRED, "trusted revision_floor required"));
    }
    stale(snap, q)
}
fn stale(s: &LiveSnapshot, q: &Request) -> Option<Response> {
    q.revision_floor.is_some_and(|n| n > s.revision()).then(|| {
        outcome(Verdict {
            decision: Decision::Stale,
            revision: s.revision(),
            candidates: 0,
            evaluated: 0,
            work: Default::default(),
            index_ns: 0,
        })
    })
}
async fn single_profile(State(s): State<Arc<StateData>>, q: HttpRequest) -> Response {
    let indexed = !q.headers().contains_key("x-bench-reference");
    if q.headers().contains_key("x-bench-cooperative") {
        checked::<true, true, true>(s, q, indexed, true, true, false).await
    } else if q.headers().contains_key("x-bench-baseline") {
        checked::<false, true, false>(s, q, indexed, true, true, false).await
    } else {
        checked::<true, true, false>(s, q, indexed, true, true, false).await
    }
}
// Both comparison routes use identical serialization and transport. Bench only.
async fn numeric_ab(State(s): State<Arc<StateData>>, q: HttpRequest) -> Response {
    let numeric = !q.headers().contains_key("x-bench-numeric-off");
    checked::<true, false, false>(s, q, true, numeric, true, false).await
}
async fn bitmap_ab(State(s): State<Arc<StateData>>, q: HttpRequest) -> Response {
    let bitmap = !q.headers().contains_key("x-bench-bitmap-off");
    checked::<true, false, false>(s, q, true, true, bitmap, false).await
}
async fn single_baseline(State(s): State<Arc<StateData>>, q: HttpRequest) -> Response {
    checked::<false, false, false>(s, q, true, true, true, false).await
}
async fn checked<const TUNED: bool, const PROFILE: bool, const COOPERATIVE: bool>(
    s: Arc<StateData>,
    q: HttpRequest,
    indexed: bool,
    numeric: bool,
    bitmap: bool,
    local: bool,
) -> Response {
    let start = || PROFILE.then(Instant::now);
    let elapsed = |t: Option<Instant>| t.map_or(0, |t| t.elapsed().as_nanos());
    let t = start();
    if !authentic(q.headers(), &s.access) {
        return error(
            StatusCode::UNAUTHORIZED,
            "trusted gateway credential required",
        );
    }
    let auth_ns = elapsed(t);
    let t = start();
    // Only trusted loopback callers may submit checks. The outer transport owns capacity policy.
    let body = match to_bytes(q.into_body(), usize::MAX).await {
        Ok(b) => b,
        Err(_) => return error(StatusCode::BAD_REQUEST, "unreadable request body"),
    };
    let body_ns = elapsed(t);
    let t = start();
    let mut q: Request = match serde_json::from_slice(&body) {
        Ok(q) => q,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid IAM request"),
    };
    let parse_ns = elapsed(t);
    let t = start();
    let snap = s.snapshot.load_full();
    if let Some(v) = fence(&s, &snap, &q) {
        return v;
    }
    let snapshot_ns = elapsed(t);
    let t = start();
    if let Some(v)=resolve_user(&s,&snap,&mut q,local){return v;}
    let mut index_ns = 0;
    let plan = match snap.prepare_inner::<TUNED, PROFILE>(
        &mut q,
        true,
        indexed,
        numeric,
        bitmap,
        &mut index_ns,
    ) {
        Ok(p) => p,
        Err(e) => return error(StatusCode::BAD_REQUEST, &e),
    };
    let prep_ns = elapsed(t);
    let t = start();
    let verdict = if COOPERATIVE {
        plan.evaluate_cooperatively().await
    } else {
        plan.evaluate()
    };
    if crossed_publication(s.authorization_mode, &s.snapshot, verdict.revision) {
        // Legacy/strict fail closed during publication. Async completes with
        // the same verified snapshot it pinned before evaluation.
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "policy changed during evaluation",
        );
    }
    index_ns += verdict.index_ns;
    let eval_and_revision_ns = elapsed(t).saturating_sub(verdict.index_ns);
    let t = start();
    let mut response = outcome(verdict);
    if PROFILE {
        let serialize_ns = elapsed(t);
        let v = format!("{auth_ns},{body_ns},{parse_ns},{snapshot_ns},{prep_ns},{index_ns},{eval_and_revision_ns},{serialize_ns}");
        response.headers_mut().insert(
            "x-bench-single-ns",
            v.parse().expect("numeric timing header"),
        );
    }
    response
}

async fn explain(State(s): State<Arc<StateData>>, http: HttpRequest) -> Response {
    let Some(secret) = s.explain_token.as_deref() else {
        return error(StatusCode::NOT_FOUND, "explanation disabled");
    };
    if !authentic(http.headers(), secret) {
        return error(StatusCode::UNAUTHORIZED, "explanation credential required");
    }
    let body = match tokio::time::timeout(
        s.diagnostic_body_timeout,
        to_bytes(http.into_body(), 64 * 1024),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => return error(StatusCode::PAYLOAD_TOO_LARGE, "invalid or oversized body"),
        Err(_) => return error(StatusCode::REQUEST_TIMEOUT, "body deadline exceeded"),
    };
    let mut q: Request = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid IAM request"),
    };
    // Optional diagnostic lane only. A second stream does not wait here.
    let Ok(slot) = Arc::clone(&s.explain_worker).try_acquire_owned() else {
        return error(StatusCode::CONFLICT, "explanation already running");
    };
    let snap = s.snapshot.load_full();
    if let Some(v) = fence(&s, &snap, &q) {
        return v;
    }
    if let Some(v)=resolve_user(&s,&snap,&mut q,false){return v;}
    if let Err(e) = snap.prepare(&mut q) {
        return error(StatusCode::BAD_REQUEST, &e);
    }
    let cancel = WorkCancellation(Arc::new(AtomicBool::new(false)));
    let worker_flag = Arc::clone(&cancel.0);
    // Chunk backpressure only: this is not a cap on the number of
    // matching statements or queued authorization requests.
    let (tx, rx) = tokio::sync::mpsc::channel::<axum::body::Bytes>(16);
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let Ok(plan) = snap.prepare(&mut q) else {
            let _ = tx.blocking_send(axum::body::Bytes::from_static(
                b"{\"record\":\"error\",\"error\":\"request validation changed\"}\n",
            ));
            return;
        };
        let emit = |v: serde_json::Value| {
            let mut b = serde_json::to_vec(&v).expect("normalized trace JSON");
            b.push(b'\n');
            tx.blocking_send(axum::body::Bytes::from(b)).is_ok()
        };
        let verdict = plan.evaluate_with_cancel(Some(&worker_flag));
        if s.authorization_mode.requires_floor() && verdict.revision != s.snapshot.load().revision() {
            emit(json!({"record":"error","error":"policy changed during evaluation"}));
            return;
        }
        if verdict.decision == Decision::Cancelled
            || !emit(json!({"record":"decision","diagnostic_only":true,"verdict":verdict}))
        {
            return;
        }
        if let Some((matched, uncertain)) = plan.trace_all(Some(&worker_flag), &emit) {
            emit(
                json!({"record":"complete","revision":verdict.revision,"matching_rules":matched,"uncertain_denies":uncertain}),
            );
        }
    });
    let stream = futures_util::stream::unfold((rx, cancel), |(mut rx, cancel)| async move {
        rx.recv()
            .await
            .map(|b| (Ok::<_, std::convert::Infallible>(b), (rx, cancel)))
    });
    (
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "application/x-ndjson"),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

// Private pilot instrumentation, not enabled on the regular server. Each
// sample compares the same snapshot and request, alternating evaluation order.
async fn phases(State(s): State<Arc<StateData>>, http: HttpRequest) -> Response {
    if !authentic(http.headers(), &s.access) {
        return error(
            StatusCode::UNAUTHORIZED,
            "trusted gateway credential required",
        );
    }
    let reverse = http.headers().contains_key("x-bench-reverse");
    let body = match tokio::time::timeout(
        Duration::from_millis(500),
        to_bytes(http.into_body(), 64 * 1024),
    )
    .await
    {
        Ok(Ok(b)) => b,
        _ => return error(StatusCode::BAD_REQUEST, "invalid profile body"),
    };
    let t = Instant::now();
    let mut q: Request = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid profile request"),
    };
    let parse_ns = t.elapsed().as_nanos();
    let snap = s.snapshot.load_full();
    if let Some(v) = fence(&s, &snap, &q) {
        return v;
    }
    if let Some(v)=resolve_user(&s,&snap,&mut q,false){return v;}
    let mut sample = |paired: bool| -> Result<_, String> {
        let t = Instant::now();
        let plan = snap.prepare_mode(&mut q, paired)?;
        let plan_ns = t.elapsed().as_nanos();
        let t = Instant::now();
        let verdict = plan.evaluate();
        let eval_ns = t.elapsed().as_nanos();
        Ok((verdict, plan_ns, eval_ns))
    };
    let (p, r) = if reverse {
        let r = sample(false);
        (sample(true), r)
    } else {
        (sample(true), sample(false))
    };
    if crossed_publication(s.authorization_mode, &s.snapshot, snap.revision()) {
        return error(StatusCode::SERVICE_UNAVAILABLE, "policy changed during evaluation");
    }
    match (p, r) {
        (Ok((a, ap, ae)), Ok((b, bp, be))) => (
            StatusCode::OK,
            Json(json!({
                "parse_ns":parse_ns,"pair":{"verdict":a,"plan_ns":ap,"eval_ns":ae},
                "resource_only":{"verdict":b,"plan_ns":bp,"eval_ns":be},
            })),
        )
            .into_response(),
        (Err(e), _) | (_, Err(e)) => error(StatusCode::BAD_REQUEST, &e),
    }
}
async fn ready(State(s): State<Arc<StateData>>) -> Json<serde_json::Value> {
    let x = s.snapshot.load();
    let [users,groups,roles]=x.identity.counts();
    Json(json!({"identity":{"users":users,"groups":groups,"roles":roles},
        "mode":if s.db.is_some(){"sqlite"}else{"aws"},"revision":x.revision(),"statements":x.len(),
        "requires_revision_floor":s.authorization_mode.requires_floor(),
        "authorization_mode":s.authorization_mode.name()}))
}
async fn reload(State(s): State<Arc<StateData>>, h: HeaderMap) -> Response {
    if s.db.is_some() {return error(StatusCode::METHOD_NOT_ALLOWED,"SQLite mode uses /admin/update and /admin/compact");}
    if !s.admin.as_ref().is_some_and(|x| authentic(&h, x)) {
        return error(StatusCode::UNAUTHORIZED, "admin credential required");
    }
    let Ok(slot) = Arc::clone(&s.reload).try_acquire_owned() else {
        return error(StatusCode::CONFLICT, "reload already running");
    };
    match tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let next = match load(&s.path) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("reload rejected: {e}");
                return error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "IAM bundle did not validate",
                );
            }
        };
        let revision = next.revision();
        let statements = next.len();
        if revision <= s.snapshot.load().revision() {
            return error(StatusCode::CONFLICT, "revision must increase");
        }
        s.snapshot.store(Arc::new(LiveSnapshot::from_base(next)));
        Json(json!({"revision":revision,"statements":statements})).into_response()
    })
    .await
    {
        Ok(v) => v,
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "reload worker failed"),
    }
}
async fn update(State(s): State<Arc<StateData>>, req: HttpRequest) -> Response {
    if !s.admin.as_ref().is_some_and(|t| authentic(req.headers(),t)) {
        return error(StatusCode::UNAUTHORIZED,"admin credential required");
    }
    if s.db.is_none(){return error(StatusCode::METHOD_NOT_ALLOWED,"SQLite mode required");}
    let bytes=match to_bytes(req.into_body(),usize::MAX).await {
        Ok(b)=>b,Err(_)=>return error(StatusCode::BAD_REQUEST,"invalid update body"),
    };
    let q:Update=match serde_json::from_slice(&bytes){Ok(v)=>v,Err(_)=>return error(StatusCode::BAD_REQUEST,"invalid update request")};
    match tokio::task::spawn_blocking(move || {
        let Ok(mut store)=s.db.as_ref().unwrap().lock() else {return error(StatusCode::SERVICE_UNAVAILABLE,"publisher unavailable");};
        let head=s.snapshot.load_full();
        match store.apply(&head,q) {
            Ok(Apply::New{next,compile_us,commit_us,pages_rebuilt,bindings_compiled})=>{
                let revision=next.revision();
                // Process-crash injection only when explicitly enabled.
                if std::env::var("IAM_TEST_CRASH_AFTER_SQLITE_COMMIT").as_deref()==Ok("1") {std::process::exit(66);}
                let publishing=Instant::now();
                s.publish_sqlite(next);
                Json(json!({"revision":revision,"active_revision":revision,"replayed":false,
                    "compile_us":compile_us,"pages_touched":pages_rebuilt,"bindings_compiled":bindings_compiled,"transaction_us":commit_us,"publish_us":publishing.elapsed().as_micros()})).into_response()
            },
            Ok(Apply::Replay(revision))=>Json(json!({"revision":revision,"active_revision":head.revision(),"replayed":true})).into_response(),
            Err(StoreError::Invalid(e))=>error(StatusCode::UNPROCESSABLE_ENTITY,&e),
            Err(StoreError::Conflict(e))=>error(StatusCode::CONFLICT,&e),
            Err(StoreError::Unavailable(e))=>{eprintln!("SQLite policy update: {e}");error(StatusCode::SERVICE_UNAVAILABLE,"SQLite update unavailable")},
        }
    }).await {
        Ok(r)=>r,Err(_)=>error(StatusCode::SERVICE_UNAVAILABLE,"publisher failed")
    }
}
async fn compact(State(s): State<Arc<StateData>>, h:HeaderMap)->Response {
    if !s.admin.as_ref().is_some_and(|t|authentic(&h,t)){return error(StatusCode::UNAUTHORIZED,"admin credential required");}
    if s.db.is_none(){return error(StatusCode::METHOD_NOT_ALLOWED,"SQLite mode required");}
    match tokio::task::spawn_blocking(move || {
        // Hold the same publisher lock through rebuilding and swapping.
        // Thus a same-revision compaction cannot overwrite a newer update.
        // Authorization never uses this lock.
        let Ok(mut store)=s.db.as_ref().unwrap().lock() else {return error(StatusCode::SERVICE_UNAVAILABLE,"publisher unavailable");};
        let head=s.snapshot.load_full();
        match store.compact(&head){
            Ok(next)=>{
                let revision=next.revision();let statements=next.len();
                s.publish_sqlite(next);
                Json(json!({"revision":revision,"statements":statements})).into_response()
            },
            Err(e)=>{eprintln!("SQLite compaction: {e}");error(StatusCode::SERVICE_UNAVAILABLE,"compaction failed")}
        }
    }).await{
        Ok(r)=>r,Err(_)=>error(StatusCode::SERVICE_UNAVAILABLE,"publisher failed")
    }
}
pub fn serve_sqlite(db:&str,addr:&str,seed:Option<&str>)->Result<(),String> {
    start(db,addr,Some(seed.map(Path::new)),AuthorizationMode::Legacy)
}
pub fn serve_async_sqlite(db:&str,addr:&str,seed:Option<&str>)->Result<(),String> {
    start(db,addr,Some(seed.map(Path::new)),AuthorizationMode::Async)
}
pub fn serve_synced_sqlite(db:&str,addr:&str,seed:Option<&str>)->Result<(),String> {
    start(db,addr,Some(seed.map(Path::new)),AuthorizationMode::Strict)
}
pub fn serve(file: &str, addr: &str) -> Result<(), String> {
    start(file,addr,None,AuthorizationMode::Legacy)
}
fn access_route(path:&str)->Route {
    match path{
        "/ready"=>Route::quiet("/ready"),
        "/v1/iam/check"=>Route::named("/v1/iam/check"),
        "/v1/iam/check-user"=>Route::named("/v1/iam/check-user"),
        "/v1/iam/explain"=>Route::named("/v1/iam/explain"),
        "/admin/reload"=>Route::named("/admin/reload"),
        "/admin/update"=>Route::named("/admin/update"),
        "/admin/compact"=>Route::named("/admin/compact"),
        "/v1/iam/profile"=>Route::named("/v1/iam/profile"),
        "/v1/iam/single-profile"=>Route::named("/v1/iam/single-profile"),
        "/v1/iam/single-profile-user"=>Route::named("/v1/iam/single-profile-user"),
        "/v1/iam/single-baseline"=>Route::named("/v1/iam/single-baseline"),
        "/v1/iam/numeric-ab"=>Route::named("/v1/iam/numeric-ab"),
        "/v1/iam/bitmap-ab"=>Route::named("/v1/iam/bitmap-ab"),
        "/v1/iam/check-reference"=>Route::named("/v1/iam/check-reference"),
        _=>Route::unmatched(),
    }
}
fn start(file:&str,addr:&str,sqlite:Option<Option<&Path>>,command_mode:AuthorizationMode)->Result<(),String>{
    let addr: SocketAddr = addr.parse().map_err(|_| "invalid socket address")?;
    if !addr.ip().is_loopback() {
        return Err("bind to loopback behind a trusted internal gateway".into());
    }
    let authorization_mode = if command_mode == AuthorizationMode::Legacy
        && std::env::var("POLICY_REQUIRE_REVISION_FLOOR").as_deref() == Ok("1")
    { AuthorizationMode::Strict } else { command_mode };
    let cores = std::thread::available_parallelism()
        .map(|v| v.get())
        .unwrap_or(2);
    let workers = setting("IAM_WORKERS", cores.clamp(2, 16), 1, 64)?;
    let access = token("IAM_CHECK_TOKEN").ok_or("valid IAM_CHECK_TOKEN required")?;
    let admin = match std::env::var("IAM_ADMIN_TOKEN") {
        Ok(_) => Some(token("IAM_ADMIN_TOKEN").ok_or("invalid IAM_ADMIN_TOKEN")?),
        Err(_) => None,
    };
    if command_mode != AuthorizationMode::Legacy && admin.is_none() {
        return Err("synchronized SQLite needs a local IAM_ADMIN_TOKEN".into());
    }
    if admin.as_ref() == Some(&access) {
        return Err("admin and decision credentials must differ".into());
    }
    let explain_token = match std::env::var("IAM_EXPLAIN_TOKEN") {
        Ok(_) => Some(token("IAM_EXPLAIN_TOKEN").ok_or("invalid IAM_EXPLAIN_TOKEN")?),
        Err(_) => None,
    };
    if explain_token
        .as_ref()
        .is_some_and(|t| t == &access || admin.as_ref() == Some(t))
    {
        return Err("explanation credential must differ from check and admin credentials".into());
    }
    let path = PathBuf::from(file);
    let (db,snap)=if let Some(seed)=sqlite {
        let (db,snap)=Store::open(&path,seed)?;
        (Some(Mutex::new(db)),snap)
    } else {(None,LiveSnapshot::from_base(load(&path)?))};
    let s = Arc::new(StateData {
        snapshot: ArcSwap::from_pointee(snap),
        retire:db.as_ref().map(|_|reclaimer()).transpose()?,
        db,
        path,
        access,
        admin,
        explain_token,
        explain_worker: Arc::new(Semaphore::new(1)),
        reload: Arc::new(Semaphore::new(1)),
        authorization_mode,
        require_local_identity:std::env::var("IAM_REQUIRE_LOCAL_IDENTITY").as_deref()==Ok("1"),
        diagnostic_body_timeout: Duration::from_millis(setting(
            "IAM_BODY_TIMEOUT_MS",
            500,
            1,
            60_000,
        )? as u64),
    });
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(workers)
        .max_blocking_threads(2)
        .build()
        .map_err(|e| e.to_string())?
        .block_on(async {
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| e.to_string())?;
            eprintln!("IAM mode listening {addr}");
            let mut router = Router::new()
                .route("/ready", get(ready))
                .route("/v1/iam/check", post(check))
                .route("/v1/iam/check-user", post(check_user))
                .route("/v1/iam/explain", post(explain))
                .route("/admin/reload", post(reload))
                .route("/admin/update",post(update))
                .route("/admin/compact",post(compact));
            if std::env::var("IAM_BENCH_PHASES").as_deref() == Ok("1") {
                router = router
                    .route("/v1/iam/profile", post(phases))
                    .route("/v1/iam/single-profile", post(single_profile))
                    .route("/v1/iam/single-profile-user", post(profile_user))
                    .route("/v1/iam/single-baseline", post(single_baseline))
                    .route("/v1/iam/numeric-ab", post(numeric_ab))
                    .route("/v1/iam/bitmap-ab", post(bitmap_ab))
                    .route("/v1/iam/check-reference", post(check_reference));
            }
            let router=router.with_state(s).layer(axum::middleware::from_fn_with_state(
                AccessLog::new("acloud-iam-policy",access_route),log_access));
            axum::serve(listener, router)
                .await
                .map_err(|e| e.to_string())
        })
}

#[cfg(test)]
mod retirement_tests{
    use super::*;
    fn root(rev:u64)->LiveSnapshot{
        let bundle=format!(r#"{{"revision":{rev},"actions":{{"docs:Get":{{"resource_types":{{"object":"*"}}}}}}}}"#);
        LiveSnapshot::from_base(Snapshot::load(std::io::Cursor::new(bundle)).unwrap())
    }
    #[test]
    fn only_async_finishes_on_its_pinned_revision_after_a_swap() {
        let slot = ArcSwap::from_pointee(root(1));
        let pin = slot.load_full();
        slot.store(Arc::new(root(2)));
        assert_eq!(pin.revision(), 1);
        assert!(!crossed_publication(AuthorizationMode::Async, &slot, pin.revision()));
        assert!(crossed_publication(AuthorizationMode::Strict, &slot, pin.revision()));
        assert!(crossed_publication(AuthorizationMode::Legacy, &slot, pin.revision()));
        assert!(!crossed_publication(AuthorizationMode::Strict, &slot, 2));
    }
    #[test]
    fn pinned_root_survives_swap_and_is_reclaimed_later(){
        let reclaim=reclaimer().unwrap();
        let slot=ArcSwap::from_pointee(root(1));
        let pin=slot.load();
        let old=slot.swap(Arc::new(root(2)));
        let weak=Arc::downgrade(&old);
        reclaim.send(old).ok().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        // Reclaimer still holds one owner, in addition to the pinned reader.
        assert_eq!(weak.strong_count(),2);
        assert_eq!(pin.revision(),1);
        assert_eq!(slot.load().revision(),2);
        drop(pin);
        let until=Instant::now()+Duration::from_secs(2);
        while weak.strong_count()>0 && Instant::now()<until {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(weak.strong_count(),0);
    }
}
