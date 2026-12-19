//! Account identity authority and product BFF. IAM owns authorization and sessions.
mod credentials;
use super::Config;
use crate::http_access::{access, AccessLog, Route};
use axum::{
    body::to_bytes,extract::{Request,State},http::{header,StatusCode},
    response::{IntoResponse,Response},routing::{get,post},Json,Router,
};
use serde_json::json;
use std::{net::SocketAddr,sync::Arc,time::Duration};

struct App{
    iam:reqwest::Url,
    http:reqwest::Client,
    db:Config,
    iam_token:String,
    db_work:Arc<tokio::sync::Semaphore>,
    db_health:std::sync::atomic::AtomicU8,
}
fn error(status:StatusCode,message:&'static str)->Response{
    (status,[(header::CACHE_CONTROL,"no-store")],Json(json!({"error":message}))).into_response()
}
async fn forward(State(s):State<Arc<App>>,req:Request)->Response{
    let (parts,body)=req.into_parts();
    if parts.uri.query().is_some(){return error(StatusCode::BAD_REQUEST,"账号管理接口不接受查询参数");}
    let target=match parts.uri.path(){
        "/api/account/users-page"=>"api/scoped/account-admin/users-page",
        "/api/account/summary"=>"api/scoped/account-admin/summary",
        "/api/account/details-page"=>"api/scoped/account-admin/details-page",
        "/api/account/account-identity"=>"api/scoped/account-admin/account-identity",
        "/api/account/accounts-page"=>"api/scoped/account-admin/accounts-page",
        "/api/account/owner-options-page"=>"api/scoped/account-admin/owner-options-page",
        "/api/account/user-relations-page"=>"api/scoped/account-admin/user-relations-page",
        "/api/account/system-role-options-page"=>"api/scoped/account-admin/system-role-options-page",
        "/api/account/system-role-members-page"=>"api/scoped/account-admin/system-role-members-page",
        "/api/account/system-role-directory-page"=>"api/scoped/account-admin/system-role-directory-page",
        "/api/account/user-accounts-page"=>"api/scoped/account-admin/user-accounts-page",
        "/api/account/changes"=>"api/scoped/account-admin/changes",
        _=>return error(StatusCode::NOT_FOUND,"接口不存在"),
    };
    let cookies:Vec<_>=parts.headers.get_all(header::COOKIE).iter().collect();
    let [cookie]=cookies.as_slice() else{return error(StatusCode::UNAUTHORIZED,"请先登录");};
    let Ok(url)=s.iam.join(target) else{return error(StatusCode::SERVICE_UNAVAILABLE,"账号管理暂不可用");};
    let mut upstream=s.http.request(parts.method.clone(),url).header(header::COOKIE,(*cookie).clone());
    if parts.method==axum::http::Method::POST{
        if parts.headers.get("x-acloud-intent").and_then(|h|h.to_str().ok())!=Some("account-admin"){
            return error(StatusCode::FORBIDDEN,"缺少账号变更请求标识");
        }
        if !parts.headers.get(header::CONTENT_TYPE).and_then(|h|h.to_str().ok()).is_some_and(|v|v.split(';').next()==Some("application/json")){
            return error(StatusCode::BAD_REQUEST,"需要 application/json");
        }
        let Ok(data)=to_bytes(body,32*1024).await else{return error(StatusCode::BAD_REQUEST,"请求体无效");};
        upstream=upstream.header(header::CONTENT_TYPE,"application/json").body(data);
    }
    let response=match upstream.send().await{
        Ok(r)=>r,
        Err(_)=>return error(StatusCode::BAD_GATEWAY,"身份服务暂不可用；若刚提交变更，请刷新确认结果"),
    };
    let status=response.status();
    let Ok(body)=response.bytes().await else{return error(StatusCode::BAD_GATEWAY,"读取身份服务响应失败");};
    (status,[(header::CACHE_CONTROL,"no-store"),(header::CONTENT_TYPE,"application/json")],body).into_response()
}
fn account_log_route(path: &str) -> Route {
    let quiet = &[
        "/api/account/health"
    ];
    if let Some(&route) = quiet.iter().find(|&&route| path == route) {
        return Route::quiet(route);
    }
    let routes = &[
        "/api/account/summary",
        "/api/account/accounts-page",
        "/api/account/details-page",
        "/api/account/account-identity",
        "/api/account/owner-options-page",
        "/api/account/user-accounts-page",
        "/api/account/user-relations-page",
        "/api/account/system-role-options-page",
        "/api/account/system-role-members-page",
        "/api/account/system-role-directory-page",
        "/api/account/users-page",
        "/api/account/changes",
        "/internal/account/verify-password",
        "/internal/account/create-identity",
        "/internal/account/update-identity",
        "/internal/account/reset-password"
    ];
    routes.iter().find(|&&route| path == route).map_or(Route::unmatched(), |route| Route::named(route))
}

pub(crate) fn serve(addr:&str,iam:&str)->Result<(),String>{
    let mut startup=crate::startup::Startup::new("acloud-account-server");
    startup.phase("config");
    let addr:SocketAddr=addr.parse().map_err(|_|"invalid account listen address")?;
    let iam=reqwest::Url::parse(iam).map_err(|_|"invalid IAM origin")?;
    if iam.scheme()!="http"||iam.host_str().is_none()||iam.path()!="/"||!iam.username().is_empty()
        ||iam.password().is_some()||iam.query().is_some()||iam.fragment().is_some(){
        return Err("IAM service must be a bare HTTP origin".into());
    }
    let http=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(12)).build().map_err(|e|e.to_string())?;
    startup.phase("mysql_config");
    let db=Config::load()?;
    startup.phase("service_credentials");
    let iam_token=crate::scoped_policy::service_token("ACLOUD_ACCOUNT_IAM_TOKEN")?;
    let reset=match std::env::var("ACLOUD_ACCOUNT_PASSWORD_RESET").as_deref(){
        Ok("1")=>true,
        Ok("0")|Err(std::env::VarError::NotPresent)=>false,
        _=>return Err("ACLOUD_ACCOUNT_PASSWORD_RESET must be 0 or 1".into()),
    };
    startup.phase("routes_and_runtime");
    let mut router=Router::new();
    if reset{
        router=router.route("/internal/account/reset-password",post(credentials::reset_password));
    }
    let app=router.route("/api/account/health",get(credentials::health))
        .route("/internal/account/verify-password",post(credentials::verify))
        .route("/internal/account/create-identity",post(credentials::create))
        .route("/internal/account/update-identity",post(credentials::update))
        .route("/api/account/summary",get(forward))
        .route("/api/account/accounts-page",post(forward))
        .route("/api/account/details-page",post(forward))
        .route("/api/account/account-identity",post(forward))
        .route("/api/account/owner-options-page",post(forward))
        .route("/api/account/user-accounts-page",post(forward))
        .route("/api/account/user-relations-page",post(forward))
        .route("/api/account/system-role-options-page",post(forward))
        .route("/api/account/system-role-members-page",post(forward))
        .route("/api/account/system-role-directory-page",post(forward))
        .route("/api/account/users-page",post(forward))
        .route("/api/account/changes",post(forward))
        .layer(axum::middleware::from_fn_with_state(AccessLog::new("acloud-account-server", account_log_route), access))
        .with_state(Arc::new(App{iam,http,db,iam_token,db_work:Arc::new(tokio::sync::Semaphore::new(8)),db_health:Default::default()}));
    tokio::runtime::Runtime::new().map_err(|e|e.to_string())?.block_on(async{
        startup.phase("listener");
        let listener=tokio::net::TcpListener::bind(addr).await.map_err(|e|e.to_string())?;
        startup.listening(addr);
        axum::serve(listener,app).await.map_err(|e|e.to_string())
    })
}
