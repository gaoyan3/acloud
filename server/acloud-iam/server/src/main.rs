// This standalone portal does not link the policy evaluator.
#[path = "../../core/src/http_access.rs"]
mod http_access;
#[path = "../../core/src/startup.rs"]
mod startup;
use http_access::{access, AccessLog, Route};
use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{SecondsFormat, Utc};
use reqwest::{Client, Url};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    env,
    error::Error,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
mod directory;
mod password;
use directory::{Access, Account, Directory};
const AUTHORITY_HEADER: &str = "x-acloud-expected-authority";
const COOKIE: &str = "policy_portal_session";
const WRITE_MAX: usize = 4 * 1024 * 1024;
const REPLY_MAX: usize = 16 * 1024 * 1024;
const LOGIN_WINDOW: Duration = Duration::from_secs(60);
const SESSION_LIMIT: usize = 1000;
type DigestKey = [u8; 32];

struct Config {
    bind: SocketAddr,
    upstream: Option<Url>,
    directory: Option<Directory>,
    token: String,
    timeout: Duration,
    lifetime: Duration,
    password: String,
}
fn number(key: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    match env::var(key) {
        Err(env::VarError::NotPresent) => Ok(default),
        Ok(v) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => v
            .parse()
            .ok()
            .filter(|n| (min..=max).contains(n))
            .ok_or_else(|| format!("invalid {key}")),
        _ => Err(format!("invalid {key}")),
    }
}
fn origin(v: &str, key: &str) -> Result<Url, String> {
    let u = Url::parse(v).map_err(|_| format!("invalid {key}"))?;
    let o = u.origin().ascii_serialization();
    if u.scheme() != "http"
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || (v != o && v.strip_suffix('/') != Some(o.as_str()))
    {
        return Err(format!(
            "{key} must be a bare internal HTTP origin"
        ));
    }
    Ok(u)
}
// The web proxy preserves Host. Do not trust client-supplied forwarding headers.
#[cfg(test)]
fn same_request_origin(headers: &HeaderMap) -> bool { allowed_origin(headers, None) }
fn allowed_origin(headers: &HeaderMap, expected: Option<&Url>) -> bool {
    let scheme=expected.map(Url::scheme).unwrap_or("http");
    let mut hosts = headers.get_all(header::HOST).iter();
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let (Some(host), Some(origin)) = (
        hosts.next().and_then(|v| v.to_str().ok()),
        origins.next().and_then(|v| v.to_str().ok()),
    ) else {
        return false;
    };
    if hosts.next().is_some()
        || origins.next().is_some()
        || host.is_empty()
        || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b))
    {
        return false;
    }
    Url::parse(&format!("{scheme}://{host}"))
        .ok()
        .filter(|url| url.host().is_some())
        .is_some_and(|url| url.origin().ascii_serialization() == origin &&
            expected.is_none_or(|e| e.origin().ascii_serialization()==origin))
}
fn validate_password(password: &str, lab: bool) -> Result<(), String> {
    let minimum = if lab { 12 } else { 16 };
    if !(minimum..=1024).contains(&password.len()) {
        return Err(format!("PORTAL_PASSWORD must be {minimum}..=1024 UTF-8 bytes"));
    }
    Ok(())
}

impl Config {
    fn load() -> Result<Self, String> {
        let directory = match env::var("PORTAL_DIRECTORY_FILE") {
            Ok(path) => Some(Directory::load(&path)?),
            Err(env::VarError::NotPresent) => None,
            Err(_) => return Err("invalid PORTAL_DIRECTORY_FILE".into()),
        };
        let (pass, token, upstream) = if directory.is_some() {
            (String::new(), String::new(), None)
        } else {
            let pass = env::var("PORTAL_PASSWORD").unwrap_or_default();
            validate_password(&pass, env::var("PORTAL_ALLOW_SHORT_LAB_PASSWORD").as_deref() == Ok("1"))?;
            let token = env::var("POLICY_ADMIN_TOKEN").unwrap_or_default();
            if !(24..=512).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) || token == pass {
                return Err("POLICY_ADMIN_TOKEN must be distinct (24..=512 visible ASCII characters)".into());
            }
            let upstream = origin(&env::var("POLICY_CONTROL_URL").unwrap_or_else(|_| "http://127.0.0.1:7700".into()), "POLICY_CONTROL_URL")?;
            (pass, token, Some(upstream))
        };
        let host: IpAddr = env::var("PORTAL_HOST")
            .unwrap_or_else(|_| "127.0.0.1".into())
            .parse()
            .map_err(|_| "PORTAL_HOST must be an IP address")?;
        let port = number("PORTAL_PORT", 8091, 1, 65535)? as u16;
        Ok(Self {
            bind: (host, port).into(),
            upstream,
            directory,
            token,
            timeout: Duration::from_millis(number(
                "PORTAL_UPSTREAM_TIMEOUT_MS",
                5000,
                500,
                60_000,
            )?),
            lifetime: Duration::from_secs(number("PORTAL_SESSION_SECONDS", 28800, 30, 86400)?),
            password: pass,
        })
    }
}
fn client() -> Result<Client, String> {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(4))
        .build()
        .map_err(|_| "failed to initialize upstream client".into())
}
struct App {
    cfg: Config,
    http: Client,
    auth: Mutex<Auth>,
    pass_hash: DigestKey,
    password_workers: Arc<tokio::sync::Semaphore>,
}
#[derive(Default)]
struct Auth {
    sessions: HashMap<DigestKey, Session>,
    attempts: HashMap<IpAddr, (Instant, u8)>,
}
#[derive(Clone)]
struct Session {
    person: Option<String>,
    until: Instant,
    expires_at: String,
}
fn hash(s: &str) -> DigestKey {
    Sha256::digest(s.as_bytes()).into()
}
fn err(code: u16, msg: &str) -> Response {
    (
        StatusCode::from_u16(code).unwrap(),
        Json(json!({"error":msg})),
    )
        .into_response()
}
fn add(res: &mut Response, k: &'static str, v: &str) {
    res.headers_mut()
        .insert(k, HeaderValue::from_str(v).expect("safe response value"));
}
fn protect(res: &mut Response) {
    for (k, v) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
    ] {
        add(res, k, v);
    }
}
fn cookie(cfg: &Config, token: &str) -> String {
    format!(
        "{COOKIE}={token}; Path=/api; Max-Age={}; HttpOnly; SameSite=Strict{}",
        if token.is_empty() {
            0
        } else {
            cfg.lifetime.as_secs()
        },
        if cfg.directory.as_ref().is_some_and(|d| d.public_origin.scheme()=="https") { "; Secure" } else { "" },
    )
}
fn key(h: &HeaderMap) -> Option<DigestKey> {
    let mut token = None;
    for header in h.get_all(header::COOKIE).iter() {
        for pair in header.to_str().ok()?.split(';') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.trim() == COOKIE {
                    if token.is_some() {
                        return None;
                    }
                    let v = v.trim();
                    if v.len() != 43
                        || !v
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                    {
                        return None;
                    }
                    token = Some(v);
                }
            }
        }
    }
    token.map(hash)
}
fn active(a: &mut Auth, k: Option<DigestKey>, now: Instant) -> Option<Session> {
    let k = k?;
    if a.sessions.get(&k).is_some_and(|s| s.until <= now) {
        a.sessions.remove(&k);
    }
    a.sessions.get(&k).cloned()
}
fn rate(a: &mut Auth, peer: IpAddr, now: Instant) -> Option<Response> {
    a.attempts.retain(|_, e| e.0 > now);
    let (deadline, n) = a.attempts.get(&peer)?;
    if *n < 8 {
        return None;
    }
    let mut res = err(429, "too many invalid logins; try again shortly");
    add(
        &mut res,
        "retry-after",
        &deadline
            .saturating_duration_since(now)
            .as_secs()
            .saturating_add(1)
            .to_string(),
    );
    Some(res)
}
fn is_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}
fn json_type(h: &HeaderMap) -> bool {
    h.get(header::CONTENT_TYPE)
        .and_then(|x| x.to_str().ok())
        .and_then(|s| s.split(';').next())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
}
async fn input(req: Request, max: usize) -> Result<(Bytes, Value), Response> {
    if !json_type(req.headers()) || req.headers().contains_key(header::CONTENT_ENCODING) {
        return Err(err(
            415,
            "Content-Type must be application/json; compressed requests are not accepted",
        ));
    }
    let b =
        match tokio::time::timeout(Duration::from_secs(15), to_bytes(req.into_body(), max)).await {
            Err(_) => return Err(err(408, "request body timeout")),
            Ok(Err(e))
                if e.source()
                    .is_some_and(|x| x.is::<http_body_util::LengthLimitError>()) =>
            {
                return Err(err(413, "request body too large"))
            }
            Ok(Err(_)) => return Err(err(400, "unreadable request body")),
            Ok(Ok(b)) => b,
        };
    let value: Value = serde_json::from_slice(&b).map_err(|_| err(400, "malformed JSON body"))?;
    if !value.is_object() {
        return Err(err(400, "body must be a JSON object"));
    }
    Ok((b, value))
}
fn valid_form(raw: &str) -> bool {
    let mut b = Vec::with_capacity(raw.len());
    let mut it = raw.bytes();
    while let Some(c) = it.next() {
        if c != b'%' {
            b.push(c);
            continue;
        }
        match (
            it.next().and_then(|x| (x as char).to_digit(16)),
            it.next().and_then(|x| (x as char).to_digit(16)),
        ) {
            (Some(a), Some(d)) => b.push((a * 16 + d) as u8),
            _ => return false,
        }
    }
    std::str::from_utf8(&b).is_ok()
}
fn filter_query(raw: &str, identity: bool) -> Result<String, Response> {
    if !valid_form(raw) {
        return Err(err(400, "invalid query encoding"));
    }
    let mut found = HashSet::new();
    let mut output = url::form_urlencoded::Serializer::new(String::new());
    let mut have_kind = false;
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        if !found.insert(k.to_string()) || !matches!(k.as_ref(), "after" | "id" | "limit" | "kind" | "summary")
        {
            return Err(err(400, "invalid or repeated query parameter"));
        }
        match k.as_ref() {
            "kind" if identity && matches!(v.as_ref(), "user" | "group" | "role") => {
                have_kind = true
            }
            "kind" => return Err(err(400, "kind must be user, group or role")),
            "summary" if !identity || v!="1" => return Err(err(400, "invalid summary option")),
            "limit"
                if v.is_empty()
                    || v.len() > 3
                    || !v.bytes().all(|b| b.is_ascii_digit())
                    || !v.parse::<u16>().is_ok_and(|n| (1..=100).contains(&n)) =>
            {
                return Err(err(400, "limit must be between 1 and 100"))
            }
            "id" | "after" if !is_id(&v) => return Err(err(400, "invalid query parameter value")),
            _ => (),
        }
        output.append_pair(&k, &v);
    }
    if (found.contains("kind") && !identity) || (identity && !have_kind) {
        return Err(err(400, "kind must be user, group or role"));
    }
    if found.contains("id") && found.contains("after") {
        return Err(err(400, "id and after cannot be combined"));
    }
    Ok(output.finish())
}
fn uncertain(code: u16, id: Option<&str>) -> Response {
    match id{
        Some(id)=>(StatusCode::from_u16(code).unwrap(),Json(json!({
            "error":"Publication outcome is unknown; retry the exact same operation ID and request","outcome_unknown":true,"operation_id":id
        }))).into_response(),
        None=>err(code,"Policy Control is temporarily unavailable"),
    }
}
fn session_value(cfg: &Config, session: Option<&Session>) -> Value {
    let Some(d)=&cfg.directory else {
        return session.map(|s|json!({"authenticated":true,"expires_at":s.expires_at})).unwrap_or_else(||json!({"authenticated":false}));
    };
    if let Some((s,(person,accounts)))=session.and_then(|s|d.profile(s.person.as_deref()?).map(|p|(s,p))) {
        json!({"authenticated":true,"mode":"directory","expires_at":s.expires_at,"user":person,"accounts":accounts})
    } else {
        json!({"authenticated":false,"mode":"directory","local_login":d.lab,"password_login":d.password_login_enabled(),"login_path":d.broker.as_ref().map(|b|b.login_path.as_str())})
    }
}
fn issue_session(cfg:&Config,state:&mut Auth,previous:Option<DigestKey>,now:Instant,person:Option<String>)->Response{
    let mut random=[0u8;32];
    if getrandom::getrandom(&mut random).is_err(){return err(500,"session creation failed");}
    let token=URL_SAFE_NO_PAD.encode(random);
    let session=Session{person,until:now+cfg.lifetime,expires_at:(Utc::now()+chrono::Duration::from_std(cfg.lifetime).unwrap()).to_rfc3339_opts(SecondsFormat::Millis,true)};
    if let Some(k)=previous{state.sessions.remove(&k);}
    state.sessions.retain(|_,s|s.until>now);
    if state.sessions.len()>=SESSION_LIMIT {
        return err(503,"console session capacity reached");
    }
    let mut out=Json(session_value(cfg,Some(&session))).into_response();
    state.sessions.insert(hash(&token),session);
    add(&mut out,"set-cookie",&cookie(cfg,&token));
    out
}
async fn broker_exchange(a:&App,req:Request)->Response{
    let Some(d)=&a.cfg.directory else{return err(404,"SSO exchange is not enabled");};
    let Some(b)=&d.broker else{return err(404,"SSO exchange is not enabled");};
    let mut h=req.headers().get_all(header::AUTHORIZATION).iter();
    let good=h.next().and_then(|v|v.to_str().ok()).and_then(|v|v.strip_prefix("Bearer "))
        .filter(|v|v.len()<=512).is_some_and(|v|bool::from(hash(v).ct_eq(&hash(&b.token))))&&h.next().is_none();
    if !good {return err(401,"identity broker credential required");}
    if req.method()!=Method::POST || req.uri().query().is_some(){return err(405,"SSO exchange requires POST");}
    let prev=key(req.headers());
    let (_,payload)=match input(req,8192).await{Ok(v)=>v,Err(e)=>return e};
    let Some(person)=d.federated(&payload) else{return err(403,"SSO identity is not provisioned");};
    issue_session(&a.cfg,&mut a.auth.lock().unwrap(),prev,Instant::now(),Some(person))
}
async fn verify_account(a:&App,account:&Account)->bool {
    let mut head=account.upstream.clone();
    head.set_path("/v1/head");
    tokio::time::timeout(a.cfg.timeout,async{
        let mut r=a.http.get(head).bearer_auth(&account.token).header(AUTHORITY_HEADER,&account.cluster).send().await.ok()?;
        if !r.status().is_success() || r.headers().get("x-acloud-authority")?.to_str().ok()!=Some(account.cluster.as_str()){return None;}
        let mut bytes=Vec::new();
        while let Some(chunk)=r.chunk().await.ok()? {
            if chunk.len()>8192usize.saturating_sub(bytes.len()){return None;}
            bytes.extend_from_slice(&chunk);
        }
        let data:Value=serde_json::from_slice(&bytes).ok()?;
        (data["cluster_id"].as_str()==Some(account.cluster.as_str())).then_some(())
    }).await.ok().flatten().is_some()
}
async fn proxy(a: &App, account: Option<&Account>, path: &str, query: &str, body: Option<(Bytes, &str)>) -> Response {
    let (mut target,token) = match account {
        Some(v) => {
            if !verify_account(a,v).await{return err(502,"target account authority is unavailable or mismatched");}
            (v.upstream.clone(),v.token.as_str())
        }
        None => match &a.cfg.upstream {
            Some(v)=>(v.clone(),a.cfg.token.as_str()),
            None=>return err(403,"account context required"),
        },
    };
    target.set_path(&format!("/v1{path}"));
    if !query.is_empty() {
        target.set_query(Some(query));
    }
    let id = body.as_ref().map(|(_, x)| *x);
    let mut r = match body {
        Some((b, _)) => a
            .http
            .post(target)
            .header(header::CONTENT_TYPE, "application/json")
            .body(b),
        None => a.http.get(target),
    };
    r = r
        .bearer_auth(token)
        .header(header::ACCEPT, "application/json")
        .header(header::CACHE_CONTROL, "no-cache");
    if let Some(v)=account{r=r.header(AUTHORITY_HEADER,&v.cluster);}
    let data = tokio::time::timeout(a.cfg.timeout, async {
        let mut r = r.send().await?;
        if account.is_some_and(|v|r.headers().get("x-acloud-authority").and_then(|h|h.to_str().ok())!=Some(v.cluster.as_str())){
            return Ok::<_, reqwest::Error>(None);
        }
        let code = r.status().as_u16();
        let mime = json_type(r.headers());
        let mut b = Vec::new();
        while let Some(chunk) = r.chunk().await? {
            if chunk.len() > REPLY_MAX.saturating_sub(b.len()) {
                return Ok::<_, reqwest::Error>(None);
            }
            b.extend_from_slice(&chunk);
        }
        Ok(Some((code, mime, b)))
    })
    .await;
    let (code, mime, b) = match data {
        Err(_) => return uncertain(504, id),
        Ok(Ok(Some(t))) => t,
        _ => return uncertain(502, id),
    };
    if matches!(code, 400 | 404 | 409 | 413 | 422) {
        let msg = serde_json::from_slice::<Value>(&b)
            .ok()
            .and_then(|v| {
                v["error"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "Policy Control rejected the operation".into())
            .replace(token, "[redacted]");
        let msg=if a.cfg.password.is_empty(){msg}else{msg.replace(&a.cfg.password,"[redacted]")};
        return err(code, &msg.chars().take(1024).collect::<String>());
    }
    if code != 200 || !mime {
        return uncertain(502, id);
    }
    // Never round IAM numeric constants or reserialize a successful control reply.
    let mut r = Response::new(Body::from(b));
    add(&mut r, "content-type", "application/json; charset=utf-8");
    r
}
async fn core(a: &App, peer: IpAddr, req: Request) -> Response {
    let raw = req.uri().path().to_owned();
    if raw=="/internal/sso/exchange" {return broker_exchange(a,req).await;}
    // Project console routes are closed by default: never forward them to an account-only API.
    if let Some((account, tail)) = raw.strip_prefix("/api/accounts/").and_then(|s| s.split_once('/')) {
        if let Some(project) = tail.strip_prefix("projects/") {
            let Some((project, "overview")) = project.split_once('/') else { return err(404, "unknown project route"); };
            if !directory::slug(account) || !directory::slug(project) || req.uri().query().is_some() {
                return err(404, "unknown project route");
            }
            if req.method() != Method::GET {
                let mut r = err(405, "method not allowed");
                add(&mut r, "allow", "GET");
                return r;
            }
            let Some(d) = &a.cfg.directory else { return err(404, "unknown project route"); };
            let Some(session) = active(&mut a.auth.lock().unwrap(), key(req.headers()), Instant::now()) else {
                return err(401, "sign in to the Policy Console");
            };
            return match session.person.as_deref().and_then(|person| d.project(person, account, project)) {
                Some(project) => Json(project).into_response(),
                None => err(403, "no access to this project"),
            };
        }
    }
    let (account_id,path)=if let Some(tail)=raw.strip_prefix("/api/accounts/"){
        let Some((id,sub))=tail.split_once('/') else{return err(404,"unknown account route");};
        if !directory::slug(id) || a.cfg.directory.is_none() {return err(404,"unknown account route");}
        (Some(id),format!("/api/{sub}"))
    } else {(None,raw.clone())};
    let query = req.uri().query().map(str::to_owned);
    let rel = path.strip_prefix("/api/releases/").is_some_and(|s| {
        !s.is_empty()
            && s.len() <= 19
            && !s.starts_with('0')
            && s.bytes().all(|b| b.is_ascii_digit())
    });
    let route = path.as_str();
    let relations = route == "/api/relations";
    let fleet_page=route=="/api/nodes"||rel;
    let catalog = matches!(route, "/api/policies" | "/api/identities");
    if !catalog
        && !relations
        && !rel
        && !matches!(
            route,
            "/api/health"
                | "/api/login"
                | "/api/session"
                | "/api/me"
                | "/api/me/accounts"
                | "/api/logout"
                | "/api/head"
                | "/api/nodes"
                | "/api/changes"
        )
    {
        return err(404, "unknown portal route");
    }
    if query.is_some() && !catalog && !relations && !fleet_page {
        return err(400, "unexpected query parameters");
    }
    let global=matches!(route,"/api/health"|"/api/login"|"/api/session"|"/api/me"|"/api/me/accounts"|"/api/logout");
    if account_id.is_some() && global {return err(404,"unknown account route");}
    if a.cfg.directory.is_some() && !global && account_id.is_none(){return err(403,"account context required");}
    let want = if matches!(route, "/api/login" | "/api/logout" | "/api/changes") {
        Method::POST
    } else {
        Method::GET
    };
    if req.method() != want {
        let mut r = err(405, "method not allowed");
        add(&mut r, "allow", want.as_str());
        return r;
    }
    if want == Method::POST && !allowed_origin(req.headers(),a.cfg.directory.as_ref().map(|d|&d.public_origin)) {
        return err(403, "request origin is not allowed");
    }
    let k = key(req.headers());
    let session = active(&mut a.auth.lock().unwrap(), k, Instant::now());
    match route {
        "/api/health" => return Json(json!({"status":"ok"})).into_response(),
        "/api/session" => return Json(session_value(&a.cfg, session.as_ref())).into_response(),
        "/api/me"|"/api/me/accounts" => {
            let Some(s)=session.as_ref() else{return err(401,"sign in to the Policy Console");};
            let Some((user,accounts))=a.cfg.directory.as_ref().and_then(|d|d.profile(s.person.as_deref()?)) else {
                return err(404,"named account directory is not enabled");
            };
            return Json(if route=="/api/me" {json!({"user":user})} else {json!({"accounts":accounts})}).into_response();
        }
        "/api/logout" => {
            if let Some(k) = k {
                a.auth.lock().unwrap().sessions.remove(&k);
            }
            let mut out = StatusCode::NO_CONTENT.into_response();
            add(&mut out, "set-cookie", &cookie(&a.cfg, ""));
            return out;
        }
        "/api/login" => {
            if let Some(r) = rate(&mut a.auth.lock().unwrap(), peer, Instant::now()) {
                return r;
            }
            let (_, v) = match input(req, 8192).await {
                Ok(x) => x,
                Err(e) => return e,
            };
            let person = if let Some(d) = &a.cfg.directory {
                if let Some((id, hash, password)) = d.password_challenge(&v) {
                    if let Some(r) = rate(&mut a.auth.lock().unwrap(), peer, Instant::now()) {
                        return r;
                    }
                    let Ok(permit) = a.password_workers.clone().try_acquire_owned() else {
                        return err(429, "too many login attempts; retry shortly");
                    };
                    match tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        if password::verify(&hash, &password) { id } else { None }
                    }).await {
                        Ok(id) => id,
                        Err(_) => return err(503, "password verification unavailable"),
                    }
                } else { d.lab_login(&v) }
            } else { None };
            let now = Instant::now();
            let mut state = a.auth.lock().unwrap();
            if let Some(r) = rate(&mut state, peer, now) {
                return r;
            }
            let valid=if a.cfg.directory.is_some(){person.is_some()}else{
                v.as_object().is_some_and(|m|m.len()==1)&&v["password"].as_str().is_some_and(|p|p.len()<=1024&&bool::from(hash(p).ct_eq(&a.pass_hash)))
            };
            if !valid {
                if state.attempts.len() >= 4096 && !state.attempts.contains_key(&peer) {
                    if let Some(p) = state.attempts.iter().min_by_key(|x| x.1 .0).map(|x| *x.0) {
                        state.attempts.remove(&p);
                    }
                }
                let n = &mut state
                    .attempts
                    .entry(peer)
                    .or_insert((now + LOGIN_WINDOW, 0))
                    .1;
                *n = n.saturating_add(1);
                return err(401, if a.cfg.directory.is_some(){"invalid named login credentials"}else{"invalid password"});
            }
            state.attempts.remove(&peer);
            return issue_session(&a.cfg,&mut state,k,now,person);
        }
        _ => (),
    }
    let Some(session)=session else{return err(401,"sign in to the Policy Console");};
    let account=match (&a.cfg.directory,account_id) {
        (Some(d),Some(id))=>{
            let Some((account,role))=session.person.as_deref().and_then(|person|d.access(person,id)) else {
                return err(403,"no access to this account");
            };
            if route=="/api/changes" && role!=Access::Admin{return err(403,"account is read-only for this user");}
            Some(account)
        }
        (None,None)=>None,
        _=>return err(403,"account context required"),
    };
    let sub = &path[4..];
    if route == "/api/changes" {
        let (b, v) = match input(req, WRITE_MAX).await {
            Ok(x) => x,
            Err(e) => return e,
        };
        let op = match v["operation_id"].as_str().filter(|x| is_id(x)) {
            Some(v) => v,
            None => {
                return err(
                    400,
                    "operation_id and a positive safe-integer expected_revision are required",
                )
            }
        };
        // Parse as a JSON number, not a string, and do not overwrite a stale revision.
        if !v["expected_revision"]
            .as_u64()
            .is_some_and(|v| (1..=9_007_199_254_740_991).contains(&v))
        {
            return err(
                400,
                "operation_id and a positive safe-integer expected_revision are required",
            );
        }
        if active(&mut a.auth.lock().unwrap(), k, Instant::now()).is_none() {
            return err(401, "sign in to the Policy Console");
        }
        let out=proxy(a,account,sub,"",Some((b,op))).await;
        if let (Some(person),Some(account))=(session.person.as_deref(),account_id){
            eprintln!("{}",json!({"event":"account_publication_attempt","person":person,"account":account,"role":"admin","operation_id":op,"status":out.status().as_u16()}));
        }
        return out;
    }
    let q = if relations {
        let query = query.as_deref().unwrap_or("");
        if query.len() > 4096 || !valid_form(query) { return err(400, "invalid relationship query encoding"); }
        query.to_owned()
    } else if fleet_page {
        let raw=query.as_deref().unwrap_or("");
        if raw.len()>1024||!valid_form(raw)||url::form_urlencoded::parse(raw.as_bytes()).any(|(key,_)|
            !matches!(key.as_ref(),"after"|"limit")){return err(400,"invalid fleet pagination");}
        match filter_query(raw,false){
            Ok(q)=>q,Err(error)=>return error,
        }
    } else if catalog {
        match filter_query(query.as_deref().unwrap_or(""), route == "/api/identities") {
            Ok(q) => q,
            Err(e) => return e,
        }
    } else {
        String::new()
    };
    proxy(a, account, sub, &q, None).await
}
async fn handler(
    State(a): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let mut response = core(&a, peer.ip(), req).await;
    protect(&mut response);
    response
}
fn portal_log_route(path: &str) -> Route {
    let quiet = &[
        "/api/health",
        "/api/session"
    ];
    if let Some(&route) = quiet.iter().find(|&&route| path == route) {
        return Route::quiet(route);
    }
    if let Some((account, tail)) = path.strip_prefix("/api/accounts/").and_then(|s| s.split_once('/')) {
        if account.is_empty() {
            return Route::unmatched();
        }
        return match tail {
            "head" => Route::named("/api/accounts/{account}/head"),
            "nodes" => Route::named("/api/accounts/{account}/nodes"),
            "changes" => Route::named("/api/accounts/{account}/changes"),
            "relations" => Route::named("/api/accounts/{account}/relations"),
            "policies" => Route::named("/api/accounts/{account}/policies"),
            "identities" => Route::named("/api/accounts/{account}/identities"),
            _ if tail.strip_prefix("releases/").is_some_and(|n| n.parse::<u64>().is_ok()) =>
                Route::named("/api/accounts/{account}/releases/{revision}"),
            _ if tail.strip_prefix("projects/").and_then(|s| s.split_once('/')).is_some_and(|(id, rest)| !id.is_empty() && rest == "overview") =>
                Route::named("/api/accounts/{account}/projects/{project}/overview"),
            _ => Route::unmatched(),
        };
    }
    if path.strip_prefix("/api/releases/").is_some_and(|n| n.parse::<u64>().is_ok()) {
        return Route::named("/api/releases/{revision}");
    }
    let routes = &[
        "/api/login",
        "/api/me",
        "/api/me/accounts",
        "/api/logout",
        "/api/head",
        "/api/nodes",
        "/api/changes",
        "/api/relations",
        "/api/policies",
        "/api/identities"
    ];
    routes.iter().find(|&&route| path == route).map_or(Route::unmatched(), |route| Route::named(route))
}

async fn run() -> Result<(), String> {
    let mut startup = startup::Startup::new("acloud-iam-portal");
    startup.phase("config");
    let cfg = Config::load()?;
    let bind = cfg.bind;
    let a = Arc::new(App {
        pass_hash: hash(&cfg.password),
        cfg,
        http: client()?,
        auth: Mutex::new(Auth::default()),
        password_workers: Arc::new(tokio::sync::Semaphore::new(4)),
    });
    startup.phase("listener");
    let l = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|_| "could not bind acloud IAM portal server")?;
    startup.listening(bind);
    axum::serve(
        l,
        Router::new()
            .fallback(handler)
            .layer(axum::middleware::from_fn_with_state(AccessLog::new("acloud-iam-server", portal_log_route), access))
            .with_state(a)
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|_| "portal listener failed".into())
}
#[tokio::main]
async fn main() {
    let result = match std::env::args().nth(1).as_deref() {
        None => run().await,
        Some("hash-password") if std::env::args().len() == 2 => password::stdin_hash(),
        _ => Err("usage: acloud-iam-server [hash-password]".into()),
    };
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_lab_password_does_not_change_default_validation() {
        let example = "a-lab-passwd";
        assert!(validate_password(example, false).is_err());
        assert!(validate_password(example, true).is_ok());
        assert!(validate_password("too-short", true).is_err());
    }

    #[test]
    fn origins_allow_only_bare_internal_http() {
        for input in [
            "https://acloud-iam-api.acloud.svc",
            "http://user@acloud-iam-api.acloud.svc",
            "http://@acloud-iam-api.acloud.svc",
            "http://acloud-iam-api.acloud.svc/v1",
            "http://acloud-iam-api.acloud.svc/?q=1",
            "http://acloud-iam-api.acloud.svc/#a",
        ] {
            assert!(origin(input, "upstream").is_err(), "{input}");
        }
        for input in [
            "http://acloud-iam-api.acloud.svc",
            "http://127.0.0.1:7700",
            "http://[::1]:7700",
        ] {
            assert!(origin(input, "upstream").is_ok(), "{input}");
        }
    }
    #[test]
    fn post_origin_tracks_the_http_host_and_port() {
        let mut h = HeaderMap::new();
        for (host, origin, expected) in [
            ("192.0.2.199:8090", "http://192.0.2.199:8090", true),
            ("acloud.svc.dev.k8s.example.test", "http://acloud.svc.dev.k8s.example.test", true),
            ("ACLoud.internal:80", "http://acloud.internal", true),
            ("[::1]:8090", "http://[::1]:8090", true),
            ("192.0.2.199:8090", "http://192.0.2.199", false),
            ("192.0.2.199:8090", "https://192.0.2.199:8090", false),
            ("192.0.2.199:8090", "http://other.internal", false),
            ("192.0.2.199:8090", "null", false),
            ("192.0.2.199:8090/", "http://192.0.2.199:8090", false),
        ] {
            h.insert(header::HOST, HeaderValue::from_str(host).unwrap());
            h.insert(header::ORIGIN, HeaderValue::from_str(origin).unwrap());
            h.insert("x-forwarded-host", HeaderValue::from_static("other.internal"));
            assert_eq!(same_request_origin(&h), expected, "{host} / {origin}");
        }
        h.insert(header::HOST, HeaderValue::from_static("host.internal"));
        h.remove(header::ORIGIN);
        assert!(!same_request_origin(&h));
        h.append(header::ORIGIN, HeaderValue::from_static("http://host.internal"));
        assert!(same_request_origin(&h));
        h.append(header::ORIGIN, HeaderValue::from_static("http://host.internal"));
        assert!(!same_request_origin(&h));
        h.insert(header::ORIGIN, HeaderValue::from_static("http://host.internal"));
        h.append(header::HOST, HeaderValue::from_static("host.internal"));
        assert!(!same_request_origin(&h));
    }

    #[test]
    fn catalog_query_is_canonical_and_rejects_ambiguity() {
        assert_eq!(
            filter_query("kind=role&id=hello+%2B", true).unwrap(),
            "kind=role&id=hello+%2B"
        );
        for input in [
            "kind=role&id=%FF",
            "kind=role&id=%G0",
            "kind=role&id=a&%69d=b",
            "kind=role&id=a&after=b",
            "kind=role&limit=0",
            "kind=tenant",
        ] {
            assert!(filter_query(input, true).is_err(), "{input}");
        }
        assert!(filter_query("kind=role", false).is_err());
    }
    #[test]
    fn duplicate_session_cookie_is_rejected_even_across_header_lines() {
        let mut h = HeaderMap::new();
        let v = format!("{COOKIE}={}", "X".repeat(43));
        h.append(header::COOKIE, HeaderValue::from_str(&v).unwrap());
        assert!(key(&h).is_some());
        h.append(header::COOKIE, HeaderValue::from_str(&v).unwrap());
        assert!(key(&h).is_none());
    }
}
