use reqwest::{Client, Response, StatusCode, Url};
use serde::Deserialize;
use serde_json::{json, value::RawValue};
use std::{
    env,
    fs::File,
    io::{BufWriter,Write},
    net::SocketAddr,
    path::Path,
    time::Duration,
};
use tokio::{
    process::{Child, Command},
    time::{sleep, Instant},
};
type R<T> = Result<T, Fault>;
#[derive(Debug)]
enum Fault {
    Retry(&'static str),
    Fatal(&'static str),
}
fn fatal(s: &'static str) -> Fault {
    Fault::Fatal(s)
}
fn retry(s: &'static str) -> Fault {
    Fault::Retry(s)
}
fn token(key: &str) -> Result<String, String> {
    env::var(key)
        .ok()
        .filter(|v| (24..=512).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or_else(|| format!("invalid {key}"))
}
fn ident(key: &str, max: usize) -> Result<String, String> {
    env::var(key)
        .ok()
        .filter(|v| {
            !v.is_empty()
                && v.len() <= max
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
        .ok_or_else(|| format!("invalid {key}"))
}
fn make_client() -> Result<Client, String> {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(4))
        .build()
        .map_err(|_| "cannot initialize HTTP client".into())
}
#[derive(Clone)]
struct Endpoint {
    client: Client,
    base: Url,
    token: String,
}
impl Endpoint {
    async fn request(&self, path: &str, body: Option<Vec<u8>>, seconds: u64) -> R<Response> {
        let url = self
            .base
            .join(path)
            .map_err(|_| fatal("invalid protocol path"))?;
        let mut r = if let Some(b) = body {
            self.client
                .post(url)
                .header("content-type", "application/json")
                .body(b)
        } else {
            self.client.get(url)
        };
        r = r
            .bearer_auth(&self.token)
            .header("accept-encoding", "identity")
            .timeout(Duration::from_secs(seconds));
        r.send().await.map_err(|_| retry("transport unavailable"))
    }
}
fn status(r: &Response, allowed: &[u16]) -> R<()> {
    let c = r.status();
    if allowed.contains(&c.as_u16()) {
        Ok(())
    } else if c.is_server_error() || c == StatusCode::TOO_MANY_REQUESTS {
        Err(retry("service unavailable"))
    } else {
        Err(fatal("protocol request refused"))
    }
}
async fn bounded(mut r: Response, max: usize) -> R<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = r
        .chunk()
        .await
        .map_err(|_| retry("incomplete HTTP response"))?
    {
        if chunk.len() > max.saturating_sub(out.len()) {
            return Err(fatal("protocol envelope too large"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
#[derive(Deserialize)]
struct Head {
    cluster_id: String,
    revision: u64,
}
#[derive(Deserialize)]
struct Event {
    cluster_id: String,
    revision: u64,
    update: Box<RawValue>,
}
#[derive(Deserialize)]
struct Update {
    expected_revision: u64,
}
#[derive(Deserialize)]
struct Ready {
    revision: u64,
    mode: String,
    authorization_mode: String,
    requires_revision_floor: bool,
}
#[derive(Deserialize)]
struct Applied {
    revision: u64,
    active_revision: u64,
}
fn wire<T: serde::de::DeserializeOwned>(b: &[u8]) -> R<T> {
    serde_json::from_slice(b).map_err(|_| fatal("invalid protocol JSON"))
}
#[derive(Clone)]
struct Control {
    http: Endpoint,
    cluster: String,
    node: String,
}
impl Control {
    async fn head(&self) -> R<u64> {
        let r = self.http.request("/v1/head", None, 6).await?;
        status(&r, &[200])?;
        let v: Head = wire(&bounded(r, 64 * 1024).await?)?;
        if v.cluster_id != self.cluster || v.revision == 0 {
            return Err(fatal("unexpected control cluster or head"));
        }
        Ok(v.revision)
    }
    async fn event(&self, rev: u64, pending: bool) -> R<Option<Event>> {
        let wait = if pending { 1000 } else { 20000 };
        let res = self
            .http
            .request(&format!("/v1/events?after={rev}&wait_ms={wait}"), None, 28)
            .await?;
        if res.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        status(&res, &[200])?;
        let e: Event = wire(&bounded(res, 8 * 1024 * 1024).await?)?;
        let u: Update = wire(e.update.get().as_bytes())?;
        if e.cluster_id != self.cluster
            || Some(e.revision) != rev.checked_add(1)
            || u.expected_revision != rev
        {
            return Err(fatal("event lineage or sequence mismatch"));
        }
        Ok(Some(e))
    }
    async fn bootstrap(&self, dir:&Path, destination:&Path) -> R<u64>{
        let head=self.head().await?;
        let mut res=self.http.request("/v1/bootstrap",None,600).await?;
        status(&res,&[200])?;
        let unique=|key:&str|{
            let mut headers=res.headers().get_all(key).iter();
            let first=headers.next()?.to_str().ok()?;
            headers.next().is_none().then_some(first)
        };
        if unique("x-policy-cluster-id")!=Some(self.cluster.as_str()){return Err(fatal("bootstrap cluster mismatch"));}
        let seed_revision=unique("x-policy-seed-revision").and_then(|v|v.parse::<u64>().ok())
            .filter(|v|*v>0&&*v<=head).ok_or_else(||fatal("bootstrap seed revision mismatch"))?;
        let stage=tempfile::Builder::new().prefix(".policy-bootstrap-").tempdir_in(dir)
            .map_err(|_|fatal("cannot create private SQLite staging directory"))?;
        let seed=stage.path().join("seed.jsonl");
        let mut bundle=BufWriter::new(File::create(&seed).map_err(|_|fatal("cannot create bootstrap seed file"))?);
        while let Some(chunk)=res.chunk().await.map_err(|_|retry("incomplete bootstrap stream"))?{
            bundle.write_all(&chunk).map_err(|_|fatal("cannot write bootstrap seed"))?;
        }
        bundle.flush().map_err(|_|fatal("cannot flush bootstrap seed"))?;
        drop(bundle);
        let spool=stage.path().join("events.bin");
        let mut events=BufWriter::new(File::create(&spool).map_err(|_|fatal("cannot create bootstrap event log"))?);
        let mut cursor=seed_revision;
        while cursor<head{
            let e=self.event(cursor,true).await?.ok_or_else(||retry("bootstrap is still catching up"))?;
            let raw=e.update.get().as_bytes();
            let len=u32::try_from(raw.len()).map_err(|_|fatal("bootstrap update too large"))?;
            events.write_all(&len.to_be_bytes()).and_then(|_|events.write_all(raw))
                .map_err(|_|fatal("cannot write bootstrap event log"))?;
            cursor=e.revision;
        }
        events.flush().map_err(|_|fatal("cannot flush bootstrap event log"))?;
        drop(events);
        let cluster=self.cluster.clone();
        let dest=destination.to_path_buf();
        tokio::task::spawn_blocking(move||->R<()>{
            let db=stage.path().join("staged.sqlite");
            acloud_iam_core::stage_edge_state(&db,&cluster,&seed,seed_revision,&spool,head)
                .map_err(|error|{
                    eprintln!("policy bootstrap validation: {error}");
                    fatal("cannot build validated local SQLite")
                })?;
            // An atomic, no-clobber publish on the same volume. No partly
            // built file is ever visible at the configured cache path.
            std::fs::hard_link(&db,&dest).map_err(|_|fatal("cannot publish SQLite cache; refusing to replace a file"))?;
            File::open(dest.parent().ok_or_else(||fatal("SQLite directory is missing"))?)
                .and_then(|f|f.sync_all()).map_err(|_|fatal("cannot sync SQLite cache directory"))?;
            Ok(())
        }).await.map_err(|_|fatal("SQLite bootstrap worker stopped"))??;
        Ok(head)
    }
    async fn report(&self, path: &str, rev: u64) -> R<()> {
        let body = json!({"cluster_id":self.cluster,"node_id":self.node,"revision":rev})
            .to_string()
            .into_bytes();
        let r = self.http.request(path, Some(body), 2).await?;
        status(&r, &[200, 204])
    }
}
#[derive(Clone)]
struct Worker {
    http: Endpoint,
    mode: String,
}
impl Worker {
    async fn revision(&self) -> R<u64> {
        let r = self.http.request("/ready", None, 2).await?;
        status(&r, &[200])?;
        let v: Ready = wire(&bounded(r, 64 * 1024).await?)?;
        if v.mode != "sqlite"
            || v.authorization_mode != self.mode
            || v.requires_revision_floor != (self.mode == "strict")
            || v.revision == 0
        {
            return Err(fatal("worker readiness mode mismatch"));
        }
        Ok(v.revision)
    }
    async fn apply(&self, e: Event) -> R<u64> {
        let r = self
            .http
            .request(
                "/admin/update",
                Some(e.update.get().as_bytes().to_vec()),
                180,
            )
            .await?;
        if r.status() == StatusCode::CONFLICT {
            return Err(retry("worker cursor changed"));
        }
        status(&r, &[200])?;
        let v: Applied = wire(&bounded(r, 64 * 1024).await?)?;
        if v.revision != e.revision || v.active_revision != e.revision {
            return Err(fatal("worker publication confirmation mismatch"));
        }
        Ok(v.revision)
    }
}
async fn backoff(n: u32) {
    sleep(Duration::from_millis((250u64 << n.min(5)).min(8000))).await;
}
async fn sync(control: &Control, worker: &Worker, mut rev: u64) -> R<()> {
    let mut failures = 0u32;
    'reconcile: loop {
        let r = async {
            let local = worker.revision().await?;
            if local < rev {
                return Err(fatal("worker revision regressed"));
            }
            rev = local;
            if control.head().await? < rev {
                return Err(fatal("authoritative head regressed"));
            }
            Ok(())
        }
        .await;
        match r {
            Ok(()) => (),
            Err(Fault::Retry(m)) => {
                if failures % 10 == 0 {
                    eprintln!("edge retry: {m}");
                }
                backoff(failures).await;
                failures = failures.saturating_add(1);
                continue;
            }
            Err(e) => return Err(e),
        }
        let mut pending = true;
        loop {
            if pending {
                pending = control.report("/v1/ack", rev).await.is_err();
            }
            let next = async {
                match control.event(rev, pending).await? {
                    Some(e) => worker.apply(e).await.map(Some),
                    None => Ok(None),
                }
            }
            .await;
            match next {
                Ok(value) => {
                    if let Some(v) = value {
                        rev = v;
                        pending = true;
                    }
                    failures = 0;
                }
                Err(Fault::Retry(m)) => {
                    if failures % 10 == 0 {
                        eprintln!("edge retry: {m}");
                    }
                    backoff(failures).await;
                    failures = failures.saturating_add(1);
                    continue 'reconcile;
                }
                Err(e) => return Err(e),
            }
        }
    }
}
fn child(path: &Path, bind: &str, mode: &str) -> Result<Child, String> {
    let mut c = Command::new(env::current_exe().map_err(|_| "cannot find current binary")?);
    c.arg(if mode == "strict" {
        "iam-serve-synced-sqlite"
    } else {
        "iam-serve-async-sqlite"
    })
    .arg(path)
    .arg(bind)
    .env_remove("POLICY_SYNC_TOKEN")
    .kill_on_drop(true);
    #[cfg(target_os = "linux")]
    unsafe {
        let parent = std::process::id() as libc::pid_t;
        c.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 || libc::getppid() != parent
            {
                return Err(std::io::Error::other(
                    "cannot bind worker lifetime to supervisor",
                ));
            }
            Ok(())
        });
    }
    c.spawn()
        .map_err(|_| "could not start policy worker".into())
}
async fn shutdown() {
    use tokio::signal::unix::{signal, SignalKind};
    if let Ok(mut sig) = signal(SignalKind::terminate()) {
        tokio::select! {_ = sig.recv()=>{},_ = tokio::signal::ctrl_c()=>{}}
    } else {
        let _ = tokio::signal::ctrl_c().await;
    }
}
async fn serve(path: &str, bind: &str) -> Result<(), String> {
    let address: SocketAddr = bind.parse().map_err(|_| "invalid worker bind")?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err("worker requires literal loopback and nonzero port".into());
    }
    let mode = env::var("POLICY_AUTH_MODE").unwrap_or_else(|_| "async".into());
    if !["async", "strict"].contains(&mode.as_str()) {
        return Err("invalid POLICY_AUTH_MODE".into());
    }
    let cluster = ident("POLICY_CLUSTER_ID", 128)?;
    let node = ident("POLICY_NODE_ID", 128)?;
    let auth = token("POLICY_SYNC_TOKEN")?;
    let admin = token("IAM_ADMIN_TOKEN")?;
    let check = token("IAM_CHECK_TOKEN")?;
    if auth == admin
        || auth == check
        || admin == check
        || env::var("IAM_EXPLAIN_TOKEN").ok().as_ref() == Some(&auth)
    {
        return Err("worker credentials must be distinct".into());
    }
    let raw_control = env::var("POLICY_CONTROL_URL").map_err(|_| "missing POLICY_CONTROL_URL")?;
    let control = Url::parse(&raw_control).map_err(|_| "invalid POLICY_CONTROL_URL")?;
    let origin = control.origin().ascii_serialization();
    if control.scheme() != "http"
        || control.host().is_none()
        || !control.username().is_empty()
        || control.password().is_some()
        || control.path() != "/"
        || control.query().is_some()
        || control.fragment().is_some()
        || (raw_control != origin && raw_control.strip_suffix('/') != Some(origin.as_str()))
    {
        return Err("Control URL must be a bare internal HTTP origin".into());
    }
    let hb = env::var("POLICY_HEARTBEAT_INTERVAL_S")
        .unwrap_or_else(|_| "2".into())
        .parse::<f64>()
        .map_err(|_| "invalid heartbeat interval")?;
    if !(0.2..=60.).contains(&hb) {
        return Err("invalid heartbeat interval".into());
    }
    let controller = Control {
        http: Endpoint {
            client: make_client()?,
            base: control,
            token: auth,
        },
        cluster,
        node,
    };
    let worker = Worker {
        http: Endpoint {
            client: make_client()?,
            base: Url::parse(&format!("http://{address}")).unwrap(),
            token: admin,
        },
        mode,
    };
    let path = if Path::new(path).is_absolute() {
        Path::new(path).to_path_buf()
    } else {
        env::current_dir()
            .map_err(|_| "cannot resolve relative database path")?
            .join(path)
    };
    let parent = path
        .parent()
        .ok_or("database path must have a parent")?
        .canonicalize()
        .map_err(|_| "database directory must already exist")?;
    let db = parent.join(path.file_name().ok_or("invalid database filename")?);
    let (_owner, present) = acloud_iam_core::open_edge_state(&db,&controller.cluster)?;
    if !present {
        let mut failures=0u32;
        loop {
            match controller.bootstrap(&parent,&db).await {
                Ok(n)=>{eprintln!("new local SQLite initialized at policy revision {n}");break;}
                Err(Fault::Retry(m))=>{
                    if failures%10==0{eprintln!("waiting for initial policy snapshot: {m}");}
                    backoff(failures).await;
                    failures=failures.saturating_add(1);
                }
                Err(Fault::Fatal(m))=>return Err(m.into()),
            }
        }
    }
    let mut child = child(&db, bind, &worker.mode)?;
    let ready_deadline = Instant::now() + Duration::from_secs(600);
    let rev = loop {
        tokio::select! {
            _ = child.wait()=>return Err("policy worker exited before readiness".into()),
            observed = worker.revision()=>match observed {
                Ok(n)=>break n,
                Err(Fault::Retry(_)) if Instant::now()<ready_deadline=>(),
                Err(Fault::Retry(_))=>return Err("worker readiness deadline expired".into()),
                Err(Fault::Fatal(m))=>return Err(m.into()),
            }
        }
        sleep(Duration::from_millis(200)).await;
    };
    eprintln!(
        "{} running policy revision {} ({})",
        controller.node, rev, worker.mode
    );
    let heartbeat = tokio::spawn({
        let controller = controller.clone();
        let worker = worker.clone();
        async move {
            loop {
                if let Ok(rev) = worker.revision().await {
                    let _ = controller.report("/v1/node-status", rev).await;
                }
                sleep(Duration::from_secs_f64(hb)).await;
            }
        }
    });
    let out = tokio::select! {
        status=child.wait()=>Err(format!("policy worker exited: {status:?}")),
        result=sync(&controller,&worker,rev)=>match result{Ok(())=>Ok(()),Err(Fault::Retry(m)|Fault::Fatal(m))=>Err(m.into())},
    };
    heartbeat.abort();
    out
}
pub fn run(path: &str, bind: &str) -> Result<(), String> {
    // The worker has a separate runtime/process. Update traffic never occupies
    // the supervisor's auth request workers because it has none.
    unsafe {
        libc::umask(0o077);
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .map_err(|e| e.to_string())?
        .block_on(async {
            tokio::select! { n=serve(path,bind)=>n,_=shutdown()=>Ok(()) }
        })
}
