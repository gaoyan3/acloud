//! Management-only DNS catalog. No DNS listener or provider integration.
use acloud_iam_core::http_access::{access, AccessLog, Route};
mod lifecycle;
mod records;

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
    check["protocol"]=json!("dns-target-v1");
    let mut cookies=headers.get_all(header::COOKIE).iter();
    let unauth=||Fault(StatusCode::UNAUTHORIZED,"请先登录 ACloud");
    let cookie=cookies.next().ok_or_else(unauth)?;
    if cookies.next().is_some(){return Err(unauth());}
    let directory=check["directory"].is_object();
    let response=app.http.post(app.iam.clone()).bearer_auth(&app.iam_token).header(header::COOKIE,cookie.clone())
        .json(&check).send().await.map_err(|e|e.to_string())?;
    match response.status(){
        StatusCode::UNAUTHORIZED=>return Err(unauth()),
        StatusCode::FORBIDDEN=>return Err(no_access()),
        StatusCode::BAD_REQUEST if directory=>return Err(bad("DNS 范围目录参数无效")),
        code if code.is_success()=>{},
        _=>return Err("IAM DNS authorization unavailable".to_owned().into()),
    }
    response.json().await.map_err(|e|e.to_string().into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileQuery { scope:Option<String>, role:Option<String>, #[serde(default)] compact:bool }

async fn profile(State(app):State<Arc<App>>,Query(q):Query<ProfileQuery>,headers:HeaderMap)->R<Response>{
    let mut request=json!({"scope":q.scope,"role":q.role});
    if q.compact {request["directory"]=json!({"mode":"profile"});}
    let value=iam_check(&app,&headers,request).await?;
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
    fn target(&self,id:&str)->Value{
        match self { Self::Zones=>zone_target(id), Self::Records(zone)=>record_target(zone,id) }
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
fn batch_query(collection:&Collection, scope:&str, owner:&str, after:Option<&str>, q:&str, kind:Option<&str>, chunk:usize,record_page_index:bool)->String{
    let key=collection.key();
    let after=after.map(|value|format!(" AND {key}>{}",bin(value))).unwrap_or_default();
    let (items,search)=match collection{
        Collection::Zones=>(format!("SELECT id,name,scope,description,version FROM acloud_dns_zone WHERE scope={} AND owner_id={}",
            bin(scope),bin(owner)),search_columns(q,&["name","description"])),
        Collection::Records(zone)=>{
            let kind=kind.map(|value|format!(" AND kind={}",bin(value))).unwrap_or_default();
            // A primary-key scan can burn work on other zones when this
            // zone is small. Use the compound range when provisioned.
            let hint=if record_page_index{" FORCE INDEX (zone_record_page)"}else{""};
            (format!("{SELECT_RECORD}{hint} WHERE zone_id={}{kind}",bin(zone)),search_columns(q,&["name","kind","value"]))
        }
    };
    format!("{items}{after}{search} ORDER BY {key} LIMIT {chunk}")
}

fn list_revision_advance(value:&Value,owner:&str,revision:u64)->Option<(u64,String)>{
    if value["owner"].as_str()!=Some(owner){return None;}
    value["revision"].as_u64().filter(|&next|next>revision).map(|next|(next,owner.to_owned()))
}
async fn list_collection(app:&App,headers:&HeaderMap,q:ListQuery,collection:Collection)->R<Response>{
    let mut advanced=None;
    let result=list_collection_attempt(app,headers,&q,&collection,None,&mut advanced).await;
    match (result,advanced){
        (Err(Fault(StatusCode::CONFLICT,_)),Some(observed))=>
            list_collection_attempt(app,headers,&q,&collection,Some(observed),&mut None).await,
        (value,_)=>value,
    }
}
async fn list_collection_attempt(app:&App,headers:&HeaderMap,q:&ListQuery,collection:&Collection,
    floor:Option<(u64,String)>,advanced:&mut Option<(u64,String)>)->R<Response>{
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
    let parent=collection.parent();
    let action=collection.action();
    let (owner,revision)=authorize_workspace(app,headers,&w,action,parent.clone()).await?;
    // Start from the original cursor. Discard all provisional rows and
    // require the same owner generation at or above the observed revision.
    if floor.as_ref().is_some_and(|(min,expected)|revision<*min||owner!=*expected){
        return Err(conflict("账号权限已变更，请刷新后重试"));
    }
    // The record-list permission alone does not grant visibility into the
    // parent zone's metadata. The old breadcrumb found it through ListZones.
    let visible_zone=if let Some(zone)=&parent{
        let result=iam_check(app,headers,json!({"scope":w.scope,"role":w.role,
            "action":"dns:ListZones","targets":[zone]})).await;
        match result {
            Ok(value) if value["revision"].as_u64()==Some(revision)&&value["owner"].as_str()==Some(owner.as_str())=>
                value["items"][0]["allow"].as_bool().ok_or_else(||"invalid DNS parent decision".to_owned())?,
            Ok(value)=>{
                *advanced=list_revision_advance(&value,&owner,revision);
                return Err(conflict("账号权限已变更，请刷新后重试"));
            }
            Err(Fault(StatusCode::FORBIDDEN,_))=>false,
            Err(other)=>return Err(other),
        }
    }else{false};
    let mut zone_name=None;
    let mut after=q.after.clone();
    let mut items=Vec::with_capacity(limit+1);
    // Bound each SQL result and the associated IAM batch. Advance through raw
    // keys internally to find enough authorized matches, but never disclose
    // raw counts or a denied row as the public continuation cursor.
    let chunk=(limit+1).max(24);
    loop{
        let query=batch_query(collection,&w.scope,&owner,after.as_deref(),term,kind,chunk,app.record_page_index);
        let source=match collection{
            Collection::Zones=>None,
            Collection::Records(zone)=>Some((zone.clone(),w.scope.clone(),owner.clone())),
        };
        let (rows,parent_name)=in_dns_transaction(app,move|db|{
            let parent=source.as_ref().map(|(zone,scope,owner)|scoped_zone(db,zone,scope,owner)).transpose()?;
            let name=if visible_zone{parent.as_ref().map(|row|utf8(&row[1]).map(str::to_owned)).transpose()?}else{None};
            let parse=if source.is_some(){record_view}else{zone_view};
            Ok((row_iter(db,&query,parse)?,name))
        }).await?;
        zone_name=zone_name.or(parent_name);
        if rows.is_empty(){break;}
        after=Some(rows.last().and_then(|row|row[collection.key()].as_str())
            .ok_or_else(||"DNS row has no ordering key".to_owned())?.to_owned());
        let targets=rows.iter().map(|row|row["id"].as_str().map(|id|collection.target(id))
            .ok_or_else(||"DNS row has no ID".to_owned())).collect::<Result<Vec<_>,_>>()?;
        let verdict=iam_check(app,headers,json!({"scope":w.scope,"role":w.role,"action":action,"target":parent,"targets":targets})).await?;
        if verdict["revision"].as_u64()!=Some(revision)||verdict["owner"].as_str()!=Some(owner.as_str()){
            *advanced=list_revision_advance(&verdict,&owner,revision);
            return Err(conflict("账号权限已变更，请刷新后重试"));
        }
        let decisions=verdict["items"].as_array().filter(|items|items.len()==rows.len()).ok_or_else(||"invalid DNS decision list".to_owned())?;
        let exhausted=rows.len()<chunk;
        for (mut row,decision) in rows.into_iter().zip(decisions){
            if decision["allow"].as_bool().ok_or_else(||"invalid DNS decision".to_owned())?{
                let arn=decision["arn"].as_str().ok_or_else(||"DNS decision missing ARN".to_owned())?;
                row["arn"]=json!(arn);
                items.push(row);
                if items.len()>limit{break;}
            }
        }
        if exhausted||items.len()>limit{break;}
    }
    let next_after=if items.len()>limit {
        items.pop();
        items.last().and_then(|row|row[collection.key()].as_str()).map(str::to_owned)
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
        lifecycle::PATH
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


#[test]
fn dns_list_restart_requires_newer_revision_and_same_owner(){
    assert_eq!(list_revision_advance(&json!({"owner":"old","revision":3}),"old",2),Some((3,"old".into())));
    assert_eq!(list_revision_advance(&json!({"owner":"recreated","revision":3}),"old",2),None);
    assert_eq!(list_revision_advance(&json!({"owner":"old","revision":1}),"old",2),None);
    assert_eq!(list_revision_advance(&json!({"owner":"old","revision":2}),"old",2),None);
}
