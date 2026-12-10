//! Kubernetes directory service. No connection to managed Kubernetes APIs.
use crate::http_access::{access, AccessLog, Route};
mod inventory;
mod lifecycle;
mod paging;
use paging::{Page,parsed_workspace};
use super::{bin,number,utf8,Config,Db};
use axum::{
    body::to_bytes, extract::{Path,Request,State},
    http::{header,HeaderMap,Method,StatusCode,Uri},
    response::{IntoResponse,Response}, routing::{get,post}, Json, Router,
};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use std::{collections::BTreeMap,net::SocketAddr,sync::Arc,time::Duration};

const ARN_PREFIX:&str="arn:acloud:kubernetes:::cluster/";
const INTENT:&str="x-acloud-intent";
#[derive(Debug)]struct Error(StatusCode,&'static str);
type R<T>=Result<T,Error>;
impl From<String> for Error {fn from(_:String)->Self{unavailable()}}
impl IntoResponse for Error {
    fn into_response(self)->Response{reply(self.0,json!({"error":self.1}))}
}
fn bad(message:&'static str)->Error{Error(StatusCode::BAD_REQUEST,message)}
fn forbidden()->Error{Error(StatusCode::FORBIDDEN,"没有该集群的操作权限")}
fn conflict()->Error{Error(StatusCode::CONFLICT,"权限或目录记录已变更，请刷新后重试")}
fn unavailable()->Error{Error(StatusCode::SERVICE_UNAVAILABLE,"无法确认集群权限或目录状态")}
fn reply(status:StatusCode,data:Value)->Response{
    (status,[(header::CACHE_CONTROL,"no-store")],Json(data)).into_response()
}

struct App { config:Config, iam:reqwest::Url, http:reqwest::Client, iam_token:String, lifecycle_token:String }
use super::scoped::ClusterQuery as Workspace;
fn workspace(uri:&Uri)->R<Workspace>{
    let w=super::scoped::cluster_query(uri).map_err(|_|bad("无效的账号或项目"))?;
    if !w.scope.starts_with("a/")||w.scope.len()>140||w.role.as_ref().is_some_and(|r|r.len()>200){
        return Err(bad("请选择账号或项目"));
    }
    Ok(w)
}
#[derive(Deserialize)]struct Authorization{revision:u64,items:Vec<Permission>,actor:String}
#[derive(Deserialize)]struct Permission{arn:String,scope:String,scope_owner:String,list:bool,update:bool,delete:bool}
#[derive(Clone,Serialize)]
struct Target{arn:String,scope:String,scope_owner:String}
impl Target {
    fn matches(&self,scope:&str,owner:&str)->bool{self.scope==scope&&self.scope_owner==owner}
    fn with_arn(self,arn:String)->Self{Self{arn,..self}}
}
enum AuditAction {Create,Update,Delete}
fn audit_cluster(db:&Db,target:&Target,action:AuditAction,actor:&str,version:u64,revision:u64)->R<()>{
    let action=match action{AuditAction::Create=>"create",AuditAction::Update=>"update",AuditAction::Delete=>"delete"};
    // An audit write failure rolls back the corresponding directory write.
    db.exec(&format!("INSERT INTO kubernetes_cluster_audit
        (cluster_arn,scope,scope_owner,`action`,actor,directory_version,iam_revision)
        VALUES ({},{},{},{},{},{version},{revision})",bin(&target.arn),bin(&target.scope),
        bin(&target.scope_owner),bin(action),bin(actor)))?;
    Ok(())
}
fn directory_target(db:&Db,arn:&str)->R<Option<Target>>{
    db.one(&format!("SELECT scope,scope_owner FROM kubernetes_cluster_directory WHERE arn={}",bin(arn)))?
        .map(|row|->R<Target>{
            let [scope,owner]:[Vec<u8>;2]=row.try_into().map_err(|_|unavailable())?;
            Ok(Target{arn:arn.to_owned(),scope:utf8(&scope)?.to_owned(),scope_owner:utf8(&owner)?.to_owned()})
        }).transpose()
}
async fn find_target(app:&App,arn:&str)->R<Option<Target>>{
    let config=app.config.clone();
    let arn=arn.to_owned();
    tokio::task::spawn_blocking(move||directory_target(&Db::open(&config)?,&arn))
        .await.map_err(|_|unavailable())?
}
fn cookie(headers:&HeaderMap)->R<&axum::http::HeaderValue>{
    let mut cookies=headers.get_all(header::COOKIE).iter();
    let first=cookies.next().ok_or(Error(StatusCode::UNAUTHORIZED,"请先登录"))?;
    if cookies.next().is_some(){return Err(Error(StatusCode::UNAUTHORIZED,"请先登录"));}
    Ok(first)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mutation{version:u64,name:Option<String>,description:Option<String>}
struct Row {target:Target,name:String,description:String,version:u64}

fn cluster_id_valid(id:&str)->bool{
    !id.is_empty()&&id.len()<=128&&id.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-'||b==b'_')
}
fn read_rows(db:&Db,workspace:&str,after:Option<&str>,search:Option<&str>,batch:usize)->R<Vec<Row>>{
    let scope=bin(workspace);
    let after=after.map_or_else(String::new,|arn|format!(" AND d.arn>{}",bin(arn)));
    let search=paging::search_sql(search,&["d.arn","d.name","d.description"]);
    let query=format!("SELECT d.arn,d.scope,d.scope_owner,d.name,d.description,d.version
        FROM kubernetes_cluster_directory d
        WHERE d.deleted=0 AND (d.scope={scope} OR d.account={scope}){after}{search}
        ORDER BY d.arn LIMIT {batch}");
    let mut rows=db.rows(&query)?;
    let mut out=Vec::new();
    while let Some(r)=rows.next()?{
        let [arn,scope,scope_owner,name,description,version]:[Vec<u8>;6]=r.try_into().map_err(|_|unavailable())?;
        let target=Target{arn:utf8(&arn)?.to_owned(),scope:utf8(&scope)?.to_owned(),scope_owner:utf8(&scope_owner)?.to_owned()};
        out.push(Row{target,name:utf8(&name)?.to_owned(),description:utf8(&description)?.to_owned(),version:number(&version)?});
    }
    Ok(out)
}
async fn authorize(app:&App,headers:&HeaderMap,w:&Workspace,resources:&[Target])->R<Authorization>{
    let resp=app.http.post(app.iam.clone()).bearer_auth(&app.iam_token).header(header::COOKIE,cookie(headers)?.clone())
        .json(&json!({"scope":w.scope,"role":w.role,"resources":resources})).send().await.map_err(|_|unavailable())?;
    match resp.status(){
        StatusCode::OK=>resp.json().await.map_err(|_|unavailable()),
        StatusCode::UNAUTHORIZED=>Err(Error(StatusCode::UNAUTHORIZED,"请先登录")),
        StatusCode::FORBIDDEN=>Err(forbidden()),
        _=>Err(unavailable()),
    }
}

async fn list(State(app):State<Arc<App>>,uri:Uri,headers:HeaderMap)->R<Response>{
    let mut fields=paging::params(&uri,&["scope","role","limit","after","q"])?;
    let w=parsed_workspace(&mut fields)?;
    let page=Page::take(&mut fields,cluster_id_valid)?;
    let mut advanced=None;
    let result=list_attempt(&app,&headers,&w,&page,None,&mut advanced).await;
    match (result,advanced){
        (Err(Error(StatusCode::CONFLICT,_)),Some(observed))=>
            list_attempt(&app,&headers,&w,&page,Some(observed),&mut None).await,
        (value,_)=>value,
    }
}
fn list_revision_advance(first:&Authorization,latest:&Authorization)->Option<(u64,String)>{
    (latest.revision>first.revision&&latest.actor==first.actor).then(||(latest.revision,latest.actor.clone()))
}
async fn list_attempt(app:&App,headers:&HeaderMap,w:&Workspace,page:&Page,
    floor:Option<(u64,String)>,advanced:&mut Option<(u64,String)>)->R<Response>{
    let allowed=authorize(app,headers,w,&[]).await?;
    let revision=allowed.revision;
    // Restart the whole read from its original cursor, never transfer
    // provisional rows to a different revision or authenticated actor.
    if floor.as_ref().is_some_and(|(min,actor)|revision<*min||allowed.actor!=*actor){return Err(conflict());}
    let mut after=page.after.as_ref().map(|id|format!("{ARN_PREFIX}{id}"));
    let mut items=Vec::with_capacity(page.limit+1);
    let batch=page.batch();
    loop{
        let config=app.config.clone();
        let scope=w.scope.clone();
        let seek=after.clone();
        let search=page.search.clone();
        let rows=tokio::task::spawn_blocking(move||read_rows(&Db::open(&config)?,&scope,seek.as_deref(),search.as_deref(),batch))
            .await.map_err(|_|unavailable())??;
        if rows.is_empty(){break;}
        let targets:Vec<_>=rows.iter().filter(|r|r.target.arn.strip_prefix(ARN_PREFIX).is_some_and(cluster_id_valid)).map(|r|r.target.clone()).collect();
        let permissions:BTreeMap<_,_>=if targets.is_empty(){BTreeMap::new()}else{
            let checked=authorize(app,headers,w,&targets).await?;
            if checked.revision!=revision||checked.actor!=allowed.actor{
                *advanced=list_revision_advance(&allowed,&checked);
                return Err(conflict());
            }
            checked.items.into_iter().map(|p|(p.arn.clone(),p)).collect()
        };
        let count=rows.len();
        for r in rows{
            after=Some(r.target.arn.clone());
            let Some(id)=r.target.arn.strip_prefix(ARN_PREFIX).filter(|id|cluster_id_valid(id)) else{continue;};
            if let Some(p)=permissions.get(&r.target.arn).filter(|p|p.list&&r.target.matches(&p.scope,&p.scope_owner)){
                items.push(json!({"id":id,"name":r.name,"scope":r.target.scope,"description":r.description,
                    "provider":null,"region":null,"status":"unknown","version":null,"nodes":null,"directory_version":r.version,
                    "can_update":p.update,"can_delete":p.delete}));
                if items.len()>page.limit{break;}
            }
        }
        if items.len()>page.limit||count<batch{break;}
    }
    let next_cursor=if items.len()>page.limit{
        items.pop();
        items.last().and_then(|r|r["id"].as_str())
    }else{None};
    Ok(reply(StatusCode::OK,json!({"items":items,"next_cursor":next_cursor,"source":"directory","revision":revision})))
}
fn valid_text(s:&str,limit:usize,allow_empty:bool)->bool{
    (allow_empty||!s.trim().is_empty())&&s.chars().count()<=limit&&!s.chars().any(char::is_control)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {name:String, #[serde(default)] description:String}

async fn create(State(app):State<Arc<App>>,req:Request)->R<Response>{
    let w=workspace(req.uri())?;
    if req.headers().get(INTENT).and_then(|v|v.to_str().ok())!=Some("cluster-mutation"){
        return Err(forbidden());
    }
    if !req.headers().get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok()).is_some_and(|v|v.split(';').next()==Some("application/json")){
        return Err(bad("需要 application/json"));
    }
    let headers=req.headers().clone();
    let bytes=to_bytes(req.into_body(),16*1024).await.map_err(|_|bad("请求体无效"))?;
    let data:Registration=serde_json::from_slice(&bytes).map_err(|_|bad("请求字段无效"))?;
    if !valid_text(&data.name,128,false)||!valid_text(&data.description,500,true){
        return Err(bad("请提供有效的集群名称与说明"));
    }
    let url=app.iam.join("register").map_err(|_|unavailable())?;
    let response=app.http.post(url).bearer_auth(&app.iam_token).header(header::COOKIE,cookie(&headers)?.clone())
        .json(&json!({"scope":w.scope,"role":w.role})).send().await.map_err(|_|unavailable())?;
    #[derive(Deserialize)]
    struct Admission{actor:String,revision:u64,scope:String,scope_owner:String,account:String}
    let grant:Admission=match response.status(){
        StatusCode::OK|StatusCode::CREATED=>response.json().await.map_err(|_|unavailable())?,
        StatusCode::UNAUTHORIZED=>return Err(Error(StatusCode::UNAUTHORIZED,"请先登录")),
        StatusCode::FORBIDDEN=>return Err(forbidden()),
        StatusCode::CONFLICT=>return Err(conflict()),
        StatusCode::BAD_REQUEST=>return Err(bad("请检查归属范围、名称和说明")),
        _=>return Err(unavailable()),
    };
    if grant.scope!=w.scope||!lifecycle::valid_scope_owner(&grant.scope,&grant.scope_owner)
        ||lifecycle::account_path(&grant.scope)!=Some(grant.account.as_str()){return Err(unavailable());}
    let (revision,scope)=(grant.revision,grant.scope.clone());
    let config=app.config.clone();
    let id=tokio::task::spawn_blocking(move||->R<String>{
        let db=Db::open(&config)?;
        db.committed(||->R<String>{
            lifecycle::require_open(&db,&grant.scope,&grant.scope_owner)?;
            let mut random=[0;16];
            getrandom::getrandom(&mut random).map_err(|_|unavailable())?;
            let id=format!("c-{:032x}",u128::from_be_bytes(random));
            let target=Target{arn:format!("{ARN_PREFIX}{id}"),scope:grant.scope,scope_owner:grant.scope_owner};
            db.exec(&format!("INSERT INTO kubernetes_cluster_directory(arn,account,scope,scope_owner,name,description,version,deleted,updated_by)
                VALUES ({},{},{},{},{},{},0,FALSE,{})",bin(&target.arn),bin(&grant.account),bin(&target.scope),bin(&target.scope_owner),
                bin(data.name.trim()),bin(data.description.trim()),bin(&grant.actor)))?;
            audit_cluster(&db,&target,AuditAction::Create,&grant.actor,0,grant.revision)?;
            Ok(id)
        })
    }).await.map_err(|_|unavailable())??;
    Ok(reply(StatusCode::CREATED,json!({"id":id,"arn":format!("{ARN_PREFIX}{id}"),"scope":scope,
        "revision":revision,"directory_version":0})))
}
async fn mutate(State(app):State<Arc<App>>,Path(id):Path<String>,req:Request)->R<Response>{
    let w=workspace(req.uri())?;
    if !cluster_id_valid(&id){return Err(bad("无效的集群标识"));}
    if req.headers().get(INTENT).and_then(|v|v.to_str().ok())!=Some("cluster-mutation"){
        return Err(forbidden());
    }
    if !req.headers().get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok()).is_some_and(|v|v.split(';').next()==Some("application/json")){
        return Err(bad("需要 application/json"));
    }
    let deleting=req.method()==Method::DELETE;
    let headers=req.headers().clone();
    let body=to_bytes(req.into_body(),16*1024).await.map_err(|_|bad("请求体无效"))?;
    let input:Mutation=serde_json::from_slice(&body).map_err(|_|bad("请求字段无效"))?;
    let supplied=input.name.is_some()||input.description.is_some();
    if deleting==supplied || !input.name.as_deref().is_none_or(|s|valid_text(s,128,false))
        || !input.description.as_deref().is_none_or(|s|valid_text(s,500,true)){
        return Err(bad("请提供有效的集群名称与说明"));
    }
    cookie(&headers)?;
    let arn=format!("{ARN_PREFIX}{id}");
    let Some(target)=find_target(&app,&arn).await? else{
        authorize(&app,&headers,&w,&[]).await?;
        return Err(forbidden());
    };
    let grant=authorize(&app,&headers,&w,std::slice::from_ref(&target)).await?;
    if !grant.items.iter().any(|p|p.arn==arn&&target.matches(&p.scope,&p.scope_owner)
        &&if deleting{p.delete}else{p.update}){return Err(forbidden());}
    let config=app.config.clone();
    let rev=tokio::task::spawn_blocking(move||->R<u64>{
        let db=Db::open(&config)?;
        db.committed(||->R<u64>{
            lifecycle::require_open(&db,&target.scope,&target.scope_owner)?;
            let old=db.one(&format!("SELECT version,deleted,name,description,scope,scope_owner
                FROM kubernetes_cluster_directory WHERE arn={} FOR UPDATE",bin(&arn)))?.ok_or_else(conflict)?;
            let [version,deleted,previous_name,previous_description,scope,scope_owner]:[Vec<u8>;6]=old.try_into().map_err(|_|unavailable())?;
            if !target.matches(utf8(&scope)?,utf8(&scope_owner)?){return Err(conflict());}
            if number(&deleted)?!=0{return Err(Error(StatusCode::NOT_FOUND,"目录记录已移除"));}
            let version=number(&version)?;
            if input.version!=version{return Err(conflict());}
            let next=version.checked_add(1).ok_or_else(conflict)?;
            let name=input.name.as_deref().unwrap_or(utf8(&previous_name)?).trim();
            let description=input.description.as_deref().unwrap_or(utf8(&previous_description)?).trim();
            db.exec(&format!("UPDATE kubernetes_cluster_directory SET name={},description={},version={next},
                deleted={},updated_by={} WHERE arn={}",bin(name),bin(description),u8::from(deleting),bin(&grant.actor),bin(&arn)))?;
            audit_cluster(&db,&target,if deleting{AuditAction::Delete}else{AuditAction::Update},&grant.actor,next,grant.revision)?;
            Ok(next)
        })
    }).await.map_err(|_|unavailable())??;
    Ok(reply(StatusCode::OK,json!({"id":id,"directory_version":rev,"deleted":deleting})))
}
fn kubernetes_log_route(path: &str) -> Route {
    let quiet = &[
        "/api/kubernetes/health"
    ];
    if let Some(&route) = quiet.iter().find(|&&route| path == route) {
        return Route::quiet(route);
    }
    if let Some(suffix) = path.strip_prefix("/api/kubernetes/") {
        let mut parts = suffix.split('/');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some("clusters"), Some(id), None, None) if !id.is_empty() =>
                return Route::named("/api/kubernetes/clusters/{id}"),
            (Some("nodes"), Some(cluster), Some(id), None) if !cluster.is_empty() && !id.is_empty() =>
                return Route::named("/api/kubernetes/nodes/{cluster}/{id}"),
            _ => {}
        }
    }
    let routes = &[
        "/api/kubernetes/clusters",
        "/api/kubernetes/nodes",
        "/api/kubernetes/pods",
        "/internal/kubernetes/workspace-lifecycle",
    ];
    routes.iter().find(|&&route| path == route).map_or(Route::unmatched(), |route| Route::named(route))
}

pub(crate) fn serve(addr:&str,iam:&str)->Result<(),String>{
    let mut startup=crate::startup::Startup::new("acloud-kubernetes-server");
    startup.phase("config");
    let addr:SocketAddr=addr.parse().map_err(|_|"invalid Kubernetes listen address")?;
    let iam=reqwest::Url::parse(iam).map_err(|_|"invalid IAM origin")?;
    if iam.scheme()!="http"||iam.host_str().is_none()||iam.path()!="/"||!iam.username().is_empty()
        ||iam.password().is_some()||iam.query().is_some()||iam.fragment().is_some(){return Err("IAM service must be a bare HTTP origin".into());}
    let iam=iam.join("api/scoped/kubernetes/authorize").map_err(|_|"invalid IAM authorization URL")?;
    startup.phase("mysql_config");
    let config=Config::load()?;
    startup.phase("mysql_connect");
    let db=Db::open(&config)?;
    startup.phase("mysql_schema");
    for table in ["kubernetes_cluster_directory","kubernetes_cluster_audit","kubernetes_node_inventory","kubernetes_pod_inventory",
        "kubernetes_node_scheduling_audit","kubernetes_scope_lifecycle","kubernetes_scope_cancellation"]{
        db.one(&format!("SELECT 1 FROM {table} LIMIT 0")).map_err(|e|format!("{e}; run tools/sql/acloud-kubernetes/ddl.sql"))?;
    }
    db.one("SELECT account,scope,scope_owner FROM kubernetes_cluster_directory LIMIT 0")
        .map_err(|e|format!("{e}; run tools/sql/acloud-kubernetes/ddl.sql on a fresh database"))?;
    startup.phase("service_credentials");
    let iam_token=crate::scoped_policy::service_token("ACLOUD_KUBE_IAM_TOKEN")?;
    let lifecycle_token=crate::scoped_policy::service_token("ACLOUD_KUBE_LIFECYCLE_TOKEN")?;
    if iam_token==lifecycle_token{return Err("Kubernetes IAM and lifecycle credentials must differ".into());}
    drop(db);
    let http=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5)).build().map_err(|e|e.to_string())?;
    startup.phase("routes_and_runtime");
    let app=Router::new().route("/api/kubernetes/health",get(||async{reply(StatusCode::OK,json!({"status":"ok"}))}))
        .route("/api/kubernetes/clusters",get(list).post(create))
        .route("/api/kubernetes/clusters/{id}",axum::routing::patch(mutate).delete(mutate))
        .route("/api/kubernetes/nodes",get(inventory::nodes))
        .route("/api/kubernetes/nodes/{cluster}/{id}",axum::routing::patch(inventory::scheduling))
        .route("/api/kubernetes/pods",get(inventory::pods))
        .route("/internal/kubernetes/workspace-lifecycle",post(lifecycle::handle))
        .layer(axum::middleware::from_fn_with_state(AccessLog::new("acloud-kubernetes-server", kubernetes_log_route), access))
        .with_state(Arc::new(App{config,iam,http,iam_token,lifecycle_token}));
    tokio::runtime::Runtime::new().map_err(|e|e.to_string())?.block_on(async{
        startup.phase("listener");
        let listener=tokio::net::TcpListener::bind(addr).await.map_err(|e|e.to_string())?;
        startup.listening(addr);
        axum::serve(listener,app).await.map_err(|e|e.to_string())
    })
}


#[test]
fn cluster_list_restart_requires_newer_revision_and_same_actor(){
    let authorization=|revision,actor:&str|Authorization{revision,actor:actor.into(),items:vec![]};
    let first=authorization(2,"original");
    assert_eq!(list_revision_advance(&first,&authorization(3,"original")),Some((3,"original".into())));
    assert_eq!(list_revision_advance(&first,&authorization(3,"other")),None);
    assert_eq!(list_revision_advance(&first,&authorization(1,"original")),None);
    assert_eq!(list_revision_advance(&first,&authorization(2,"original")),None);
}
