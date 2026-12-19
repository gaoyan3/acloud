//! Management-only DNS catalog. No DNS listener or provider integration.
use acloud_iam_core::http_access::{access, AccessLog, Route};
mod grant_targets;
mod lifecycle;
mod records;
#[cfg(test)]
mod scope_tests;

use acloud_iam_core::mysql_storage::{bin, number, utf8, Config, Db};
use axum::{
    body::to_bytes,
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use records::{description, normalize, zone_name, Record, RecordInput};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{net::SocketAddr, sync::Arc, time::Duration};

#[derive(Debug)]
struct Fault(StatusCode, &'static str);
type R<T> = Result<T, Fault>;
impl From<String> for Fault {
    fn from(_: String) -> Self { Fault(StatusCode::SERVICE_UNAVAILABLE, "DNS 数据暂不可用，请先刷新确认结果") }
}
impl IntoResponse for Fault {
    fn into_response(self) -> Response { reply(self.0, json!({"error":self.1})) }
}
fn bad(reason: &'static str) -> Fault { Fault(StatusCode::BAD_REQUEST, reason) }
fn no_access() -> Fault { Fault(StatusCode::FORBIDDEN, "当前账号或项目没有 DNS 管理权限") }
fn missing() -> Fault { Fault(StatusCode::NOT_FOUND, "域名或记录不存在") }
fn conflict(reason: &'static str) -> Fault { Fault(StatusCode::CONFLICT, reason) }
fn reply(code: StatusCode, data: Value) -> Response {
    (code, [(header::CACHE_CONTROL,"no-store")], Json(data)).into_response()
}

struct App { db: Config, iam: reqwest::Url, http: reqwest::Client, record_page_index:bool, lifecycle_token:String, iam_token:String }
async fn iam_check(app:&App,headers:&HeaderMap,mut check:Value)->R<Value>{
    check["protocol"]=json!(if check["collection"]==true{COLLECTION_PROTOCOL}else{"dns-target-v1"});
    let mut cookies=headers.get_all(header::COOKIE).iter();
    let unauth=||Fault(StatusCode::UNAUTHORIZED,"请先登录 ACloud");
    let cookie=cookies.next().ok_or_else(unauth)?;
    if cookies.next().is_some(){return Err(unauth());}
    let directory=check["directory"].is_object();
    let collection=check["collection"]==true;
    let response=app.http.post(app.iam.clone()).bearer_auth(&app.iam_token).header(header::COOKIE,cookie.clone())
        .json(&check).send().await.map_err(|e|e.to_string())?;
    match response.status(){
        StatusCode::UNAUTHORIZED=>return Err(unauth()),
        StatusCode::FORBIDDEN=>return Err(no_access()),
        StatusCode::UNPROCESSABLE_ENTITY if collection=>
            return Err(Fault(StatusCode::FORBIDDEN,"当前 DNS 列表策略含无法安全分页的资源条件，请检查授权规则")),
        StatusCode::BAD_REQUEST if directory=>return Err(bad("DNS 范围目录参数无效")),
        code if code.is_success()=>{},
        _=>return Err("IAM DNS authorization unavailable".to_owned().into()),
    }
    response.json().await.map_err(|e|e.to_string().into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileQuery { scope:Option<String>, role:Option<String> }

async fn profile(State(app):State<Arc<App>>,Query(q):Query<ProfileQuery>,headers:HeaderMap)->R<Response>{
    let value=iam_check(&app,&headers,json!({"scope":q.scope,"role":q.role,"directory":{"mode":"profile"}})).await?;
    Ok(reply(StatusCode::OK,value))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeListQuery {
    scope:Option<String>, role:Option<String>, q:Option<String>,cursor:Option<String>,limit:Option<usize>,kind:Option<String>,
}

async fn scope_options(State(app):State<Arc<App>>,Query(q):Query<ScopeListQuery>,headers:HeaderMap)->R<Response>{
    let mut directory=json!({"mode":"options","q":q.q,"cursor":q.cursor,"limit":q.limit.unwrap_or(12)});
    if let Some(kind)=q.kind{directory["kind"]=json!(kind);}
    let value=iam_check(&app,&headers,json!({"scope":q.scope,"role":q.role,"directory":directory})).await?;
    Ok(reply(StatusCode::OK,value))
}

#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields)]
struct Workspace { scope:String, role:Option<String> }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ZoneInput {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: String,
    version: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Version { version: u64 }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordChange {
    name: String,
    #[serde(rename="type")]
    kind: String,
    value: String,
    ttl: u32,
    priority: Option<u16>,
    version: Option<u64>,
}
impl RecordChange {
    fn into_input(self)->RecordInput {
        RecordInput{name:self.name,kind:self.kind,value:self.value,ttl:self.ttl,priority:self.priority}
    }
}
fn record_id()->R<String>{
    let mut buf=[0;16];
    getrandom::getrandom(&mut buf).map_err(|e|e.to_string())?;
    Ok(format!("{:032x}",u128::from_be_bytes(buf)))
}
fn valid_id(id:&str)->bool{id.len()==32&&id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
async fn mut_body<T:serde::de::DeserializeOwned>(req:Request)->R<T>{
    let headers=req.headers();
    if headers.get("x-acloud-intent").and_then(|v|v.to_str().ok())!=Some("dns-mutation"){return Err(no_access());}
    if headers.get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok()).and_then(|s|s.split(';').next())!=Some("application/json"){
        return Err(bad("需要 application/json"));
    }
    let bytes=to_bytes(req.into_body(),16*1024).await.map_err(|_|bad("请求体无效"))?;
    serde_json::from_slice(&bytes).map_err(|_|bad("字段或 JSON 无效"))
}
async fn in_workspace<T:Send+'static>(
    app:&App, headers:&HeaderMap, w:Workspace, action:&'static str, target:Option<Value>,
    op:impl FnOnce(&Db,&str,&str)->R<T>+Send+'static,
)->R<(u64,T)>{
    let (owner,revision)=authorize_workspace(app,headers,&w,action,target).await?;
    in_dns_transaction(app,move|db| {
        lifecycle::require_open(db,&w.scope,&owner)?;
        db.one("SELECT id FROM acloud_dns_catalog_lock WHERE id=1 FOR UPDATE")?
            .ok_or_else(||Fault(StatusCode::SERVICE_UNAVAILABLE,"DNS 目录尚未就绪"))?;
        op(db,&w.scope,&owner).map(|data|(revision,data))
    }).await
}
async fn authorize_workspace(
    app:&App,headers:&HeaderMap,w:&Workspace,action:&'static str,target:Option<Value>,
)->R<(String,u64)>{
    let auth=iam_check(app,headers,json!({"scope":w.scope,"role":w.role,"action":action,"target":target})).await?;
    let owner=auth["owner"].as_str().filter(|s|lifecycle::owner_id(s))
        .ok_or_else(no_access)?.to_owned();
    let revision=auth["revision"].as_u64().ok_or_else(||"invalid IAM revision".to_owned())?;
    Ok((owner,revision))
}
async fn in_dns_transaction<T:Send+'static>(
    app:&App,op:impl FnOnce(&Db)->R<T>+Send+'static,
)->R<T>{
    let config=app.db.clone();
    tokio::task::spawn_blocking(move||->R<T>{
        let db=Db::open(&config)?;
        db.committed(||op(&db))
    }).await.map_err(|e|e.to_string())?
}

fn row_iter(db:&Db,query:&str,parse:impl Fn(&[Vec<u8>])->R<Value>)->R<Vec<Value>>{
    let mut cursor=db.rows(query)?;
    let mut items=Vec::new();
    while let Some(row)=cursor.next()?{items.push(parse(&row)?);}
    Ok(items)
}
fn zone_view(r:&[Vec<u8>])->R<Value>{
    let [id,name,scope,description,version]=r else{return Err("unexpected zone row".to_owned().into());};
    Ok(json!({"id":utf8(id)?,"name":utf8(name)?,"scope":utf8(scope)?,
        "description":utf8(description)?,"version":number(version)?}))
}
fn record_view(r:&[Vec<u8>])->R<Value>{
    let [id,name,kind,value,ttl,priority,version]=r else{return Err("unexpected record row".to_owned().into());};
    Ok(json!({"id":utf8(id)?,"name":utf8(name)?,"type":utf8(kind)?,"value":utf8(value)?,"ttl":number(ttl)?,
        "priority":if kind==b"MX"{Some(number(priority)?)}else{None},"version":number(version)?}))
}
fn scoped_zone(db:&Db,id:&str,scope:&str,owner:&str)->R<Vec<Vec<u8>>>{
    if !valid_id(id){return Err(missing());}
    db.one(&format!("SELECT id,name,scope,description,version FROM acloud_dns_zone WHERE id={} AND scope={} AND owner_id={}",
        bin(id),bin(scope),bin(owner)))?.ok_or_else(missing)
}
fn check_version(expected:u64, actual:&[u8])->R<u64>{
    if expected!=number(actual)?{return Err(conflict("记录已被修改，请刷新后重试"));}
    expected.checked_add(1).ok_or_else(||conflict("记录版本无法继续增加"))
}

fn zone_target(id:&str)->Value{json!({"kind":"zone","id":id})}
fn record_target(zone:&str,id:&str)->Value{json!({"kind":"record","zone":zone,"id":id})}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    scope:String,
    role:Option<String>,
    limit:Option<usize>,
    after:Option<String>,
    q:Option<String>,
    #[serde(rename="type")]
    kind:Option<String>,
}

enum Collection { Zones, Records(String) }
impl Collection {
    fn action(&self)->&'static str{
        match self { Self::Zones=>"dns:ListZones", Self::Records(_)=>"dns:ListRecords" }
    }
    fn parent(&self)->Option<Value>{
        match self { Self::Zones=>None, Self::Records(zone)=>Some(zone_target(zone)) }
    }
    fn key(&self)->&'static str{
        match self { Self::Zones=>"name", Self::Records(_)=>"id" }
    }
    fn valid_cursor(&self,key:&str)->bool{
        match self {Self::Zones=>zone_name(key).is_ok_and(|name|name==key),Self::Records(_)=>valid_id(key)}
    }
}

// Search is literal (including percent and underscore), case-insensitive and
// accent-sensitive. The text is escaped as a binary literal, not concatenated raw.
fn search_columns(text:&str,columns:&[&str])->String{
    if text.is_empty(){return String::new();}
    let term=bin(text);
    format!(" AND ({})",columns.iter().map(|column|format!(
        "LOCATE(CONVERT({term} USING utf8mb4) COLLATE utf8mb4_0900_as_ci,CONVERT({column} USING utf8mb4))>0"
    )).collect::<Vec<_>>().join(" OR "))
}
#[derive(Deserialize)]
#[serde(tag="kind",content="ids",rename_all="snake_case",deny_unknown_fields)]
enum RowDenials {Disjoint,Finite(Vec<String>),Whole}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag="kind",rename_all="snake_case")]
enum RowAccess {All{},Only{ids:Vec<String>}}
const COLLECTION_PROTOCOL:&str="dns-collection-v2";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectionPlan {protocol:String,allowed:RowAccess,revision:u64,owner:String,root:String,denied:RowDenials,zone_name_allowed:bool}
impl CollectionPlan {
    fn check(&self,workspace:&Workspace,collection:&Collection)->R<()>{
        let valid=self.root.strip_prefix("arn:acloud:dns::").and_then(|arn|arn.split_once(":scope/"))
            .is_some_and(|(account,tail)|{
                if account.len()!=12||!account.bytes().all(|b|b.is_ascii_digit()) {return false;}
                let kind=match workspace.scope.split('/').count(){
                    2 if self.owner==account=>"account",
                    3 if self.owner.len()==16=>"project",
                    _=>return false,
                };
                let expected=match collection{
                    Collection::Zones=>format!("{kind}/{}",self.owner),
                    Collection::Records(zone)=>format!("{kind}/{}/zone/{zone}",self.owner),
                };
                tail==expected
            });
        let denials_valid=match &self.denied{
            RowDenials::Finite(ids)=>!ids.is_empty()&&ids.len()<=1024&&ids.iter().all(|id|valid_id(id)),
            _=>true,
        };
        let allows_valid=match &self.allowed{
            RowAccess::All{}=>true,
            RowAccess::Only{ids}=>matches!(collection,Collection::Zones)
                && !ids.is_empty()&&ids.len()<=1024&&ids.iter().all(|id|valid_id(id))
                && ids.windows(2).all(|pair|pair[0]<pair[1]),
        };
        if self.protocol!=COLLECTION_PROTOCOL||!allows_valid||self.revision==0||!lifecycle::owner_id(&self.owner)||!valid||!denials_valid{
            return Err("invalid IAM DNS collection plan".to_owned().into());
        }
        Ok(())
    }
}
fn batch_query(collection:&Collection, scope:&str, owner:&str, after:Option<&str>, q:&str, kind:Option<&str>, chunk:usize,record_page_index:bool,plan:&CollectionPlan)->String{
    let key=collection.key();
    let after=after.map(|value|format!(" AND {key}>{}",bin(value))).unwrap_or_default();
    let (items,search)=match collection{
        Collection::Zones=>{
            // Seek the bounded primary key set before sorting by name. A scope
            // index scan may otherwise visit the entire project for a sparse page.
            let (hint,filter)=match &plan.allowed{
                RowAccess::All{}=>("",String::new()),
                RowAccess::Only{ids}=>(" FORCE INDEX (PRIMARY)",format!(" AND id IN ({})",
                    ids.iter().map(|id|bin(id)).collect::<Vec<_>>().join(","))),
            };
            (format!("SELECT id,name,scope,description,version FROM acloud_dns_zone{hint} WHERE scope={} AND owner_id={}{filter}",
                bin(scope),bin(owner)),search_columns(q,&["name","description"]))
        },
        Collection::Records(zone)=>{
            let kind=kind.map(|value|format!(" AND kind={}",bin(value))).unwrap_or_default();
            // A primary-key scan can burn work on other zones when this
            // zone is small. Use the compound range when provisioned.
            let hint=if record_page_index{" FORCE INDEX (zone_record_page)"}else{""};
            (format!("{SELECT_RECORD}{hint} WHERE zone_id={}{kind}",bin(zone)),search_columns(q,&["name","kind","value"]))
        }
    };
    let exclusions=match &plan.denied{
        RowDenials::Disjoint=>String::new(),
        RowDenials::Whole=>" AND 1=0".to_owned(),
        RowDenials::Finite(ids)=>format!(" AND id NOT IN ({})",ids.iter().map(|id|bin(id)).collect::<Vec<_>>().join(",")),
    };
    format!("{items}{after}{search}{exclusions} ORDER BY {key} LIMIT {chunk}")
}

async fn list_collection(app:&App,headers:&HeaderMap,q:ListQuery,collection:Collection)->R<Response>{
    let limit=q.limit.unwrap_or(12);
    if !(1..=100).contains(&limit){return Err(bad("每页条数必须是 1 至 100"));}
    let term=q.q.as_deref().unwrap_or("").trim();
    if term.chars().count()>100||term.chars().any(char::is_control){return Err(bad("搜索内容无效"));}
    if let Some(key)=q.after.as_deref(){
        if !collection.valid_cursor(key){return Err(bad("分页游标无效"));}
    }
    let kind=q.kind.as_deref();
    if kind.is_some_and(|value|matches!(collection,Collection::Zones)
        ||!matches!(value,"A"|"AAAA"|"CNAME"|"TXT"|"MX"|"NS")){
        return Err(bad("解析记录类型无效"));
    }
    let w=Workspace{scope:q.scope.clone(),role:q.role.clone()};
    let value=iam_check(app,headers,json!({"scope":w.scope,"role":w.role,
        "action":collection.action(),"target":collection.parent(),"collection":true})).await?;
    let plan:CollectionPlan=serde_json::from_value(value).map_err(|_|"invalid IAM DNS collection response".to_owned())?;
    plan.check(&w,&collection)?;
    let query=batch_query(&collection,&w.scope,&plan.owner,q.after.as_deref(),term,kind,
        limit+1,app.record_page_index,&plan);
    let key=collection.key();
    let (mut items,zone_name)=in_dns_transaction(app,move|db|{
        let is_records=matches!(&collection,Collection::Records(_));
        let zone_name=if let Collection::Records(zone)=&collection{
            let row=scoped_zone(db,zone,&w.scope,&plan.owner)?;
            if plan.zone_name_allowed{Some(utf8(&row[1])?.to_owned())}else{None}
        }else{None};
        let mut items=row_iter(db,&query,if is_records{record_view}else{zone_view})?;
        let segment=if is_records{"record"}else{"zone"};
        for row in &mut items{
            let id=row["id"].as_str().filter(|id|valid_id(id))
                .ok_or_else(||"DNS row ID outside collection contract".to_owned())?;
            row["arn"]=json!(format!("{}/{segment}/{id}",plan.root));
        }
        Ok((items,zone_name))
    }).await?;
    let next_after=if items.len()>limit {
        items.pop();
        items.last().and_then(|row|row[key].as_str()).map(str::to_owned)
    }else{None};
    Ok(reply(StatusCode::OK,json!({"items":items,"next_after":next_after,"zone_name":zone_name})))
}
async fn list_zones(State(app):State<Arc<App>>,Query(q):Query<ListQuery>,headers:HeaderMap)->R<Response>{
    list_collection(&app,&headers,q,Collection::Zones).await
}
async fn list_records(State(app):State<Arc<App>>,Path(zone):Path<String>,Query(q):Query<ListQuery>,headers:HeaderMap)->R<Response>{
    if !valid_id(&zone){return Err(missing());}
    list_collection(&app,&headers,q,Collection::Records(zone)).await
}
async fn zones(State(app):State<Arc<App>>,Query(w):Query<Workspace>,req:Request)->R<Response>{
    let headers=req.headers().clone();
    let input:ZoneInput=mut_body(req).await?;
    let name=zone_name(input.name.as_deref().ok_or_else(||bad("请填写域名"))?).map_err(bad)?;
    let note=description(&input.description).map_err(bad)?.to_owned();
    if input.version.is_some(){return Err(bad("新建域名不应指定版本"));}
    let (_,zone)=in_workspace(&app,&headers,w,"dns:CreateZone",Some(json!({"kind":"zone_name","name":name})),move|db,scope,owner|{
        if db.one(&format!("SELECT 1 FROM acloud_dns_zone WHERE name={}",bin(&name)))?.is_some(){
            return Err(conflict("该域名已存在"));
        }
        let id=record_id()?;
        db.exec(&format!("INSERT INTO acloud_dns_zone VALUES ({},{},{},{},{},1)",
            bin(&id),bin(&name),bin(scope),bin(owner),bin(&note)))?;
        Ok(json!({"id":id,"name":name,"scope":scope,"description":note,"version":1}))
    }).await?;
    Ok(reply(StatusCode::CREATED,zone))
}

async fn zone(State(app):State<Arc<App>>,Path(id):Path<String>,Query(w):Query<Workspace>,req:Request)->R<Response>{
    let headers=req.headers().clone();
    if !valid_id(&id){return Err(missing());}
    let deleting=req.method()==Method::DELETE;
    if deleting{
        let input:Version=mut_body(req).await?;
        in_workspace(&app,&headers,w,"dns:DeleteZone",Some(zone_target(&id)),move|db,scope,owner|{
            let row=scoped_zone(db,&id,scope,owner)?;
            check_version(input.version,&row[4])?;
            if db.one(&format!("SELECT 1 FROM acloud_dns_record WHERE zone_id={} LIMIT 1",bin(&id)))?.is_some(){
                return Err(conflict("请先清空域名下的记录"));
            }
            db.exec(&format!("DELETE FROM acloud_dns_zone WHERE id={}",bin(&id)))?;
            Ok(())
        }).await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let input:ZoneInput=mut_body(req).await?;
    if input.name.is_some(){return Err(bad("域名创建后不能改名"));}
    let version=input.version.ok_or_else(||bad("缺少版本"))?;
    let note=description(&input.description).map_err(bad)?.to_owned();
    let (_,result)=in_workspace(&app,&headers,w,"dns:UpdateZone",Some(zone_target(&id)),move|db,scope,owner|{
        let row=scoped_zone(db,&id,scope,owner)?;
        let next=check_version(version,&row[4])?;
        db.exec(&format!("UPDATE acloud_dns_zone SET description={},version={next} WHERE id={}",bin(&note),bin(&id)))?;
        Ok(json!({"id":id,"name":utf8(&row[1])?,"scope":scope,"description":note,"version":next}))
    }).await?;
    Ok(reply(StatusCode::OK,result))
}

fn validate_rrset(db:&Db,zone:&str,id:&str,r:&Record)->R<()>{
    let mut rows=db.rows(&format!(
        "SELECT kind,value,ttl,priority FROM acloud_dns_record WHERE zone_id={} AND name={} AND id<>{}",
        bin(zone),bin(&r.name),bin(id)))?;
    while let Some(row)=rows.next()?{
        let [kind,value,ttl,priority]:[Vec<u8>;4]=row.try_into().map_err(|_|"invalid RRset row".to_owned())?;
        if kind==b"CNAME"||r.kind=="CNAME"{return Err(conflict("同一主机的 CNAME 不能与其他记录并存，也只能有一条"));}
        if kind==r.kind.as_bytes(){
            if value==r.value.as_bytes()&&number(&priority)?==u64::from(r.priority){return Err(conflict("这条解析记录已存在"));}
            if number(&ttl)?!=u64::from(r.ttl){return Err(conflict("同一主机、同一类型的记录必须使用相同 TTL"));}
        }
    }
    Ok(())
}
fn record_json(id:&str,r:&Record,version:u64)->Value{
    json!({"id":id,"name":r.name,"type":r.kind,"value":r.value,"ttl":r.ttl,
        "priority":(r.kind=="MX").then_some(r.priority),"version":version})
}
const SELECT_RECORD:&str="SELECT id,name,kind,value,ttl,priority,version FROM acloud_dns_record";
async fn records(State(app):State<Arc<App>>,Path(zone):Path<String>,Query(w):Query<Workspace>,req:Request)->R<Response>{
    if !valid_id(&zone){return Err(missing());}
    let headers=req.headers().clone();
    let input:RecordChange=mut_body(req).await?;
    if input.version.is_some(){return Err(bad("新建记录不应指定版本"));}
    let (_,item)=in_workspace(&app,&headers,w,"dns:CreateRecord",Some(zone_target(&zone)),move|db,scope,owner|{
        let entry=scoped_zone(db,&zone,scope,owner)?;
        let r=normalize(utf8(&entry[1])?,input.into_input()).map_err(bad)?;
        let id=record_id()?;
        validate_rrset(db,&zone,&id,&r)?;
        db.exec(&format!("INSERT INTO acloud_dns_record VALUES ({},{},{},{},{},{},{},1)",
            bin(&id),bin(&zone),bin(&r.name),bin(&r.kind),bin(&r.value),r.ttl,r.priority))?;
        Ok(record_json(&id,&r,1))
    }).await?;
    Ok(reply(StatusCode::CREATED,item))
}
async fn record(State(app):State<Arc<App>>,Path((zone,id)):Path<(String,String)>,Query(w):Query<Workspace>,req:Request)->R<Response>{
    if !valid_id(&zone)||!valid_id(&id){return Err(missing());}
    let headers=req.headers().clone();
    let deleting=req.method()==Method::DELETE;
    if deleting{
        let input:Version=mut_body(req).await?;
        in_workspace(&app,&headers,w,"dns:DeleteRecord",Some(record_target(&zone,&id)),move|db,scope,owner|{
            scoped_zone(db,&zone,scope,owner)?;
            let where_=format!("zone_id={} AND id={}",bin(&zone),bin(&id));
            let row=db.one(&format!("SELECT version FROM acloud_dns_record WHERE {where_}"))?.ok_or_else(missing)?;
            check_version(input.version,&row[0])?;
            db.exec(&format!("DELETE FROM acloud_dns_record WHERE {where_}"))?;
            Ok(())
        }).await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let input:RecordChange=mut_body(req).await?;
    let version=input.version.ok_or_else(||bad("缺少版本"))?;
    let (_,item)=in_workspace(&app,&headers,w,"dns:UpdateRecord",Some(record_target(&zone,&id)),move|db,scope,owner|{
        let entry=scoped_zone(db,&zone,scope,owner)?;
        let where_=format!("zone_id={} AND id={}",bin(&zone),bin(&id));
        let row=db.one(&format!("SELECT version FROM acloud_dns_record WHERE {where_}"))?.ok_or_else(missing)?;
        let next=check_version(version,&row[0])?;
        let r=normalize(utf8(&entry[1])?,input.into_input()).map_err(bad)?;
        validate_rrset(db,&zone,&id,&r)?;
        db.exec(&format!("UPDATE acloud_dns_record SET name={},kind={},value={},ttl={},priority={},version={next} WHERE {where_}",
            bin(&r.name),bin(&r.kind),bin(&r.value),r.ttl,r.priority))?;
        Ok(record_json(&id,&r,next))
    }).await?;
    Ok(reply(StatusCode::OK,item))
}

fn dns_log_route(path: &str) -> Route {
    let quiet = &[
        "/api/dns/health"
    ];
    if let Some(&route) = quiet.iter().find(|&&route| path == route) {
        return Route::quiet(route);
    }
    if let Some(suffix) = path.strip_prefix("/api/dns/zones/") {
        let mut parts = suffix.split('/');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(zone), None, None, None) if !zone.is_empty() => return Route::named("/api/dns/zones/{id}"),
            (Some(zone), Some("records"), None, None) if !zone.is_empty() => return Route::named("/api/dns/zones/{zone}/records"),
            (Some(zone), Some("records"), Some(id), None) if !zone.is_empty() && !id.is_empty() => return Route::named("/api/dns/zones/{zone}/records/{id}"),
            _ => {}
        }
    }
    let routes = &[
        "/api/dns/profile",
        "/api/dns/scopes",
        "/api/dns/zones",
        lifecycle::PATH,
        grant_targets::PATH,
        grant_targets::NAMES_PATH,
    ];
    routes.iter().find(|&&route| path == route).map_or(Route::unmatched(), |route| Route::named(route))
}

fn main()->Result<(),Box<dyn std::error::Error>>{
    let mut startup=acloud_iam_core::startup::Startup::new("acloud-dns-server");
    startup.phase("config");
    let listen:SocketAddr=std::env::var("ACLOUD_DNS_LISTEN").unwrap_or_else(|_|"127.0.0.1:8095".into()).parse()?;
    let iam=reqwest::Url::parse(&std::env::var("ACLOUD_DNS_IAM_ORIGIN")?)?;
    if iam.scheme()!="http"||iam.host_str().is_none()||iam.path()!="/"||!iam.username().is_empty()
        ||iam.password().is_some()||iam.query().is_some()||iam.fragment().is_some(){
        return Err("ACLOUD_DNS_IAM_ORIGIN must be a bare internal HTTP origin".into());
    }
    let iam=iam.join("api/scoped/dns/authorize")?;
    let lifecycle_token=lifecycle::load_token("ACLOUD_DNS_LIFECYCLE_TOKEN")?;
    let iam_token=lifecycle::load_token("ACLOUD_DNS_IAM_TOKEN")?;
    if lifecycle_token==iam_token{return Err("DNS lifecycle and IAM tokens must differ".into());}
    startup.phase("mysql_config");
    let config=Config::load()?;
    startup.phase("mysql_connect");
    let db=Db::open(&config)?;
    startup.phase("mysql_schema");
    if db.one("SELECT id FROM acloud_dns_catalog_lock WHERE id=1")?.is_none(){
        return Err("DNS catalog not initialized; initialize tools/sql/acloud-dns/ddl.sql".into());
    }
    for table in ["acloud_dns_zone","acloud_dns_record","acloud_dns_scope_gate","acloud_dns_scope_cancel"]{
        db.one(&format!("SELECT 1 FROM {table} LIMIT 0"))?;
    }
    let record_page_index=db.one("SELECT 1 FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name='acloud_dns_record' AND index_name='zone_record_page' AND is_visible='YES' LIMIT 1")?.is_some();
    if !record_page_index{
        eprintln!("DNS record keyset index missing; fresh databases initialized with tools/sql/acloud-dns/ddl.sql include it");
    }
    drop(db);
    let http=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(5)).build()?;
    startup.phase("routes_and_runtime");
    let app=Router::new()
        .route("/api/dns/health",get(||async{reply(StatusCode::OK,json!({"status":"ok","mode":"database-only"}))}))
        .route(lifecycle::PATH,axum::routing::post(lifecycle::handle))
        .route(grant_targets::PATH,axum::routing::post(grant_targets::handle))
        .route(grant_targets::NAMES_PATH,axum::routing::post(grant_targets::names))
        .route("/api/dns/profile",get(profile))
        .route("/api/dns/scopes",get(scope_options))
        .route("/api/dns/zones",get(list_zones).post(zones))
        .route("/api/dns/zones/{id}",axum::routing::patch(zone).delete(zone))
        .route("/api/dns/zones/{zone}/records",get(list_records).post(records))
        .route("/api/dns/zones/{zone}/records/{id}",axum::routing::patch(record).delete(record))
        .layer(axum::middleware::from_fn_with_state(AccessLog::new("acloud-dns-server", dns_log_route), access))
        .with_state(Arc::new(App{db:config,iam,http,record_page_index,lifecycle_token,iam_token}));
    tokio::runtime::Runtime::new()?.block_on(async {
        startup.phase("listener");
        let listener=tokio::net::TcpListener::bind(listen).await?;
        startup.listening(listen);
        axum::serve(listener,app).await
    })?;
    Ok(())
}
