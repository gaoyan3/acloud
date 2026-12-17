//! MySQL-authoritative control plane: durable changes are the ordered event log.
use crate::http_access::{access, AccessLog, Route};
pub(crate) mod scoped;
pub(crate) mod kubernetes;
use crate::kube_names;
pub(crate) mod accounts;
mod resource_name;
use crate::{authentic, error, iam_runtime::Snapshot, iam_syntax::Kind, identity::{self, CheckedChange, IdentityChange, IdentityKind}, setting, token};
use axum::{
    body::{to_bytes, Body, Bytes}, extract::{Path as RoutePath, Request, State},
    http::{header, HeaderMap, StatusCode}, response::{IntoResponse, Response},
    routing::{get, post}, Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, value::RawValue};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    env, ffi::{c_char, c_int, c_uint, c_ulong, c_void, CStr, CString},
    io::Cursor,
    net::{SocketAddr, ToSocketAddrs},
    ptr::{self, NonNull}, sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Arc, OnceLock},
    time::Duration,
};
use tokio::{sync::{mpsc, watch}, time::{self, Instant}};

#[repr(C)] struct Mysql { _opaque:[u8;0] }
#[repr(C)] struct MysqlRes { _opaque:[u8;0] }
#[cfg_attr(target_os="linux",link(name="libmariadb.so.3",kind="dylib",modifiers="+verbatim"))]
#[cfg_attr(not(target_os="linux"),link(name="mariadb"))]
extern "C" {
    fn mysql_server_init(argc:c_int,argv:*mut *mut c_char,groups:*mut *mut c_char)->c_int;
    fn mysql_init(db:*mut Mysql)->*mut Mysql;
    fn mysql_thread_end();
    fn mysql_options(db:*mut Mysql,option:c_int,arg:*const c_void)->c_int;
    fn mysql_real_connect(db:*mut Mysql,host:*const c_char,user:*const c_char,password:*const c_char,
        database:*const c_char,port:c_uint,socket:*const c_char,flags:c_ulong)->*mut Mysql;
    fn mysql_close(db:*mut Mysql);
    fn mysql_errno(db:*mut Mysql)->c_uint;
    fn mysql_error(db:*mut Mysql)->*const c_char;
    fn mysql_real_query(db:*mut Mysql,query:*const c_char,len:c_ulong)->c_int;
    fn mysql_use_result(db:*mut Mysql)->*mut MysqlRes;
    fn mysql_store_result(db:*mut Mysql)->*mut MysqlRes;
    fn mysql_num_fields(rs:*mut MysqlRes)->c_uint;
    fn mysql_fetch_row(rs:*mut MysqlRes)->*mut *mut c_char;
    fn mysql_fetch_lengths(rs:*mut MysqlRes)->*mut c_ulong;
    fn mysql_free_result(rs:*mut MysqlRes);
}
pub struct Db(NonNull<Mysql>);
impl Drop for Db { fn drop(&mut self) {unsafe{mysql_close(self.0.as_ptr());}} }
struct MysqlThread;
impl Drop for MysqlThread { fn drop(&mut self) {unsafe{mysql_thread_end();}} }
thread_local! { static MYSQL_THREAD:MysqlThread = MysqlThread; }
pub struct Rows<'a>{db:&'a Db,p:NonNull<MysqlRes>}
impl Drop for Rows<'_>{fn drop(&mut self){unsafe{mysql_free_result(self.p.as_ptr());}}}

#[derive(Clone)]
pub struct Config {host:CString,port:u16,user:CString,password:CString,database:CString,socket:Option<CString>}
impl Config {
    pub fn load()->Result<Self,String>{
        let req=|k:&str|env::var(k).ok().filter(|x|!x.is_empty()).ok_or_else(||format!("{k} is required"));
        let c=|s:String|CString::new(s).map_err(|_|"invalid database option".to_owned());
        let port=env::var("POLICY_MYSQL_PORT").unwrap_or_else(|_|"3306".into()).parse::<u16>()
            .map_err(|_|"invalid POLICY_MYSQL_PORT")?;
        let host=env::var("POLICY_MYSQL_HOST").unwrap_or_else(|_|"127.0.0.1".into());
        let socket=env::var("POLICY_MYSQL_SOCKET").ok().map(c).transpose()?;
        // MariaDB Connector/C selects Unix socket transport for localhost.
        let host=if socket.is_some(){"localhost".to_owned()}else{host};
        Ok(Self{host:c(host)?,port,user:c(req("POLICY_MYSQL_USER")?)?,
            password:c(env::var("POLICY_MYSQL_PASSWORD").unwrap_or_default())?,database:c(req("POLICY_MYSQL_DB")?)?,socket})
    }
}
impl Db{
    pub fn open(c:&Config)->Result<Self,String>{Self::open_session(c,30,true)}
    fn open_session(c:&Config, read_timeout:u32, select_database:bool)->Result<Self,String>{
        static INIT:OnceLock<bool>=OnceLock::new();
        if !*INIT.get_or_init(||unsafe{mysql_server_init(0,ptr::null_mut(),ptr::null_mut())==0}){
            return Err("database client initialization failed".into());
        }
        MYSQL_THREAD.with(|_|{});
        let db=Self(NonNull::new(unsafe{mysql_init(ptr::null_mut())}).ok_or("database handle allocation failed")?);
        // Enum values from Connector/C mysql.h: connect/read/write timeout.
        for (k,secs) in [(0,5u32),(11,read_timeout),(12,30u32)] {
            if unsafe{mysql_options(db.0.as_ptr(),k,(&secs as *const c_uint).cast())}!=0 {
                return Err(db.err());
            }
        }
        let p=unsafe{mysql_real_connect(db.0.as_ptr(),c.host.as_ptr(),c.user.as_ptr(),c.password.as_ptr(),
            if select_database{c.database.as_ptr()}else{ptr::null()},c.port.into(),c.socket.as_ref().map_or(ptr::null(),|s|s.as_ptr()),0)};
        if p.is_null(){return Err(db.err());}
        Ok(db)
    }
    fn err(&self)->String{
        let p=unsafe{mysql_error(self.0.as_ptr())};
        if p.is_null(){"database error".into()}else{unsafe{CStr::from_ptr(p)}.to_string_lossy().into_owned()}
    }
    pub fn exec(&self,sql:&str)->Result<(),String>{
        if unsafe{mysql_real_query(self.0.as_ptr(),sql.as_ptr().cast(),sql.len() as c_ulong)}==0{Ok(())}else{Err(self.err())}
    }
    pub fn rows(&self,sql:&str)->Result<Rows<'_>,String>{
        self.exec(sql)?;
        let p=unsafe{mysql_store_result(self.0.as_ptr())};
        Ok(Rows{db:self,p:NonNull::new(p).ok_or_else(||self.err())?})
    }
    // Only for a large read that owns this connection until the Rows guard
    // is dropped. mysql_free_result also drains an unfinished result before
    // the caller can issue another statement or roll back.
    fn streaming_rows(&self,sql:&str)->Result<Rows<'_>,String>{
        self.exec(sql)?;
        let p=unsafe{mysql_use_result(self.0.as_ptr())};
        Ok(Rows{db:self,p:NonNull::new(p).ok_or_else(||self.err())?})
    }
    pub fn one(&self,sql:&str)->Result<Option<Vec<Vec<u8>>>,String>{self.rows(sql)?.next()}
    fn read_only<T>(&self,f:impl FnOnce()->Result<T,String>)->Result<T,String>{
        self.exec("START TRANSACTION READ ONLY, WITH CONSISTENT SNAPSHOT")?;
        let value=f();
        let end=self.exec("ROLLBACK");
        value.and_then(|v|end.map(|()|v))
    }
    pub fn committed<T,E:From<String>>(&self,f:impl FnOnce()->Result<T,E>)->Result<T,E>{
        self.exec("START TRANSACTION")?;
        match f(){
            Ok(x)=>match self.exec("COMMIT"){
                Ok(())=>Ok(x),
                Err(e)=>{let _=self.exec("ROLLBACK");Err(e.into())}
            },
            Err(e)=>{let _=self.exec("ROLLBACK");Err(e)}
        }
    }
}
impl Rows<'_>{
    // Copy each policy column directly into its final UTF-8 buffer. MariaDB
    // owns the input row; no borrowed column escapes this function.
    fn next_utf8<const N:usize>(&mut self)->Result<Option<[String;N]>,String>{
        let row=unsafe{mysql_fetch_row(self.p.as_ptr())};
        if row.is_null(){
            return if unsafe{mysql_errno(self.db.0.as_ptr())}==0{Ok(None)}else{Err(self.db.err())};
        }
        if unsafe{mysql_num_fields(self.p.as_ptr())} as usize!=N{return Err("policy row shape".into());}
        let len=unsafe{mysql_fetch_lengths(self.p.as_ptr())};
        if len.is_null(){return Err("database row has no column lengths".into());}
        let mut columns=std::array::from_fn(|_|String::new());
        for (i,dst) in columns.iter_mut().enumerate(){
            let data=unsafe{*row.add(i)};
            if data.is_null(){return Err("unexpected NULL in policy database".into());}
            let n=unsafe{*len.add(i)} as usize;
            *dst=utf8(unsafe{std::slice::from_raw_parts(data.cast::<u8>(),n)})?.to_owned();
        }
        Ok(Some(columns))
    }

    pub fn next(&mut self)->Result<Option<Vec<Vec<u8>>>,String>{
        let row=unsafe{mysql_fetch_row(self.p.as_ptr())};
        if row.is_null(){
            return if unsafe{mysql_errno(self.db.0.as_ptr())}==0{Ok(None)}else{Err(self.db.err())};
        }
        let len=unsafe{mysql_fetch_lengths(self.p.as_ptr())};
        let fields=unsafe{mysql_num_fields(self.p.as_ptr())} as usize;
        if len.is_null(){return Err("database row has no column lengths".into());}
        let mut result=Vec::with_capacity(fields);
        for i in 0..fields {
            let data=unsafe{*row.add(i)};
            let n=unsafe{*len.add(i)} as usize;
            if data.is_null(){return Err("unexpected NULL in policy database".into());}
            result.push(unsafe{std::slice::from_raw_parts(data.cast::<u8>(),n)}.to_vec());
        }
        Ok(Some(result))
    }
}
// Binary literals are connection-character-set and sql_mode independent.
// No user input ever appears in a SQL identifier or unencoded SQL string.
pub fn bin(v:impl AsRef<[u8]>)->String{
    const DIGITS:&[u8]=b"0123456789abcdef";
    let b=v.as_ref();
    let mut out=String::with_capacity(2*b.len()+3);
    out.push_str("X'");
    for &x in b{out.push(DIGITS[(x>>4) as usize] as char);out.push(DIGITS[(x&15) as usize] as char);}
    out.push('\'');
    out
}
pub fn utf8(b:&[u8])->Result<&str,String>{std::str::from_utf8(b).map_err(|_|"invalid UTF-8 from database".into())}
pub fn number(b:&[u8])->Result<u64,String>{utf8(b)?.parse().map_err(|_|"invalid revision from database".into())}
fn valid_id(s:&str)->bool{!s.is_empty()&&s.len()<=256&&!s.chars().any(char::is_control)}
fn valid_label(s:&str)->bool{!s.is_empty()&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'))}
fn release_targets(input:&str)->Result<BTreeSet<String>,String>{
    let mut nodes=BTreeSet::new();
    if input.trim().is_empty(){return Ok(nodes);}
    for raw in input.split(','){
        let node=raw.trim();
        if !valid_label(node){return Err("invalid node identifier in POLICY_TARGET_NODES".into());}
        if !nodes.insert(node.to_owned()){return Err("duplicate node identifier in POLICY_TARGET_NODES".into());}
    }
    Ok(nodes)
}
// Current JSON is doubled as a hex literal in the connector path. This is an
// HTTP per-operation byte limit, not a limit on total policies or stream length.
const BODY_LIMIT:usize=4*1024*1024;
const MAX_REVISION:u64=i64::MAX as u64;

fn binding_sql(id:&str,kind:&str,scope:&str,policy:&RawValue)->String{
    format!("({},{},{},{})",bin(id),bin(kind),bin(scope),bin(policy.get()))
}
fn put_binding(db:&Db,values:&str)->Result<(),String>{
    db.exec(&format!("INSERT INTO policy_bindings(binding_id,kind,scope,policy) VALUES {values}"))
}
fn head(db:&Db,lock:bool)->Result<(String,u64,u64),String>{
    let suffix=if lock{" FOR UPDATE"}else{""};
    let row=db.one(&format!("SELECT cluster_id,seed_revision,revision,@@global.read_only,@@global.super_read_only FROM policy_authority WHERE singleton=1{suffix}"))?
        .ok_or("policy authority not initialized")?;
    if row[3]!=b"0"||row[4]!=b"0"{return Err("policy authority was routed to a read-only database".into());}
    Ok((utf8(&row[0])?.into(),number(&row[1])?,number(&row[2])?))
}
fn read_header(db:&Db)->Result<Vec<u8>,String>{
    let mut row=db.one("SELECT seed_header FROM policy_authority WHERE singleton=1")?.ok_or("policy header missing")?;
    Ok(row.remove(0))
}
fn open_authority(db:&Db,cluster:&str)->Result<(Snapshot,u64),String>{
    db.read_only(||{
        let (stored,_,rev)=head(db,false).map_err(|e|format!("{e}; initialize via tools/sql/acloud-iam/ddl.sql and init.sql"))?;
        if stored!=cluster{return Err("POLICY_CLUSTER_ID differs from durable MySQL authority".into());}
        let header=Snapshot::load(Cursor::new(read_header(db)?))?;
        if db.one("SELECT 1 FROM policy_seed_chunks WHERE seq=0")?.is_none(){
            return Err("policy seed chunks missing; initialize via tools/sql/acloud-iam/init.sql".into());
        }
        Ok((header,rev))
    })
}

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    operation_id:String,
    expected_revision:u64,
    #[serde(default)]
    changes:Vec<Change>,
    // Preserve canonical bytes of old events for idempotent replay across upgrades.
    #[serde(default,skip_serializing_if="Vec::is_empty")]
    identity_changes:Vec<IdentityChange>,
}
#[derive(Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
enum Op{Put,Delete}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {op:Op,id:String,#[serde(skip_serializing_if="Option::is_none")]kind:Option<String>,
    #[serde(skip_serializing_if="Option::is_none")]scope:Option<String>,
    #[serde(skip_serializing_if="Option::is_none")]policy:Option<Box<RawValue>>}
#[derive(Debug)]
enum Fault{Invalid(String),Conflict(String),Unavailable(String)}
impl From<String> for Fault{fn from(e:String)->Self{Self::Unavailable(e)}}
impl From<&str> for Fault{fn from(e:&str)->Self{Self::Unavailable(e.into())}}
impl IntoResponse for Fault{
    fn into_response(self)->Response{match self{
        Self::Invalid(e)=>error(StatusCode::UNPROCESSABLE_ENTITY,&e),
        Self::Conflict(e)=>error(StatusCode::CONFLICT,&e),
        Self::Unavailable(e)=>{eprintln!("policy control: {e}");error(StatusCode::SERVICE_UNAVAILABLE,"policy authority unavailable")},
    }}
}
fn validate(update:&Update,registry:&Snapshot)->Result<Vec<CheckedChange>,Fault>{
    if !valid_id(&update.operation_id)||(update.changes.is_empty()&&update.identity_changes.is_empty()){
        return Err(Fault::Invalid("operation_id and at least one policy or identity change are required".into()));
    }
    let mut ids=HashSet::new();
    for v in &update.changes{
        if !valid_id(&v.id)||!ids.insert(&v.id){return Err(Fault::Invalid("duplicate or invalid binding ID".into()));}
        match (v.op,&v.kind,&v.scope,&v.policy){
            (Op::Put,Some(kind),Some(scope),Some(policy))=>{
                // Exactly the same syntax, condition and Resource compilation as the data plane.
                #[derive(Serialize)]
                struct Binding<'a>{kind:&'a str,scope:&'a str,policy:&'a RawValue}
                let line=serde_json::to_vec(&Binding{kind,scope,policy}).map_err(|e|Fault::Invalid(e.to_string()))?;
                registry.load_page(Cursor::new(line),1).map_err(Fault::Invalid)?;
            },
            (Op::Delete,None,None,None)=>{},
            (Op::Delete,_,_,_)=>return Err(Fault::Invalid("delete accepts only op and id".into())),
            _=>return Err(Fault::Invalid("put requires kind, scope and policy".into())),
        }
    }
    identity::validate(&update.identity_changes).map_err(Fault::Invalid)
}
fn identity_deleted(db:&Db,kind:IdentityKind,id:&str)->Result<Option<bool>,Fault>{
    let row=db.one(&format!("SELECT is_deleted FROM policy_identity_records WHERE entity_kind={} AND entity_id={}",bin(kind.as_str()),bin(id)))?;
    match row.as_ref().map(|r|r[0].as_slice()){
        None=>Ok(None),
        Some(b"0")=>Ok(Some(false)),
        Some(b"1")=>Ok(Some(true)),
        _=>Err(Fault::Unavailable("invalid identity record state".into())),
    }
}
fn apply_identity(db:&Db,revision:u64,changes:&[CheckedChange])->Result<(),Fault>{
    let mut references=BTreeSet::new();
    for change in changes{
        let kind=change.kind.as_str();
        let id=&change.id;
        let k=bin(kind);
        let i=bin(id);
        match (&change.record,identity_deleted(db,change.kind,id)?){
            (None,Some(false))=>db.exec(&format!("UPDATE policy_identity_records SET is_deleted=1,record_doc=X'',revision={revision} WHERE entity_kind={k} AND entity_id={i}"))?,
            (None,_)=>return Err(Fault::Invalid(format!("unknown or deleted {kind} ID {id}"))),
            (Some(_),Some(true))=>return Err(Fault::Invalid(format!("deleted {kind} ID {id} cannot be reused"))),
            (Some(record),_)=>{
                let encoded=serde_json::to_vec(record).map_err(|e|Fault::Invalid(e.to_string()))?;
                let value=bin(encoded);
                db.exec(&format!("INSERT INTO policy_identity_records(entity_kind,entity_id,is_deleted,record_doc,revision) VALUES({k},{i},0,{value},{revision}) ON DUPLICATE KEY UPDATE record_doc={value},revision={revision}"))?;
                references.extend(record.references());
            }
        }
    }
    // Validate associations after staging the whole batch so reordering the
    // request doesn't change whether a valid group/role can be referenced.
    // Older references to IDs just deleted aren't traversed or revived.
    for (kind,id) in references{
        if identity_deleted(db,kind,id)?!=Some(false){
            return Err(Fault::Invalid(format!("unknown or deleted referenced {} ID {id}",kind.as_str())));
        }
    }
    Ok(())
}
fn apply(db:&Db,update:&Update,identities:&[CheckedChange],cluster:&str,min_observed:u64,targets:&BTreeSet<String>)->Result<(u64,bool),Fault>{
    let operation=bin(&update.operation_id);
    let canonical=serde_json::to_vec(update).map_err(|e|Fault::Invalid(e.to_string()))?;
    db.committed(||{
        let (c,_,current)=head(db,true)?;
        if c!=cluster{return Err(Fault::Unavailable("authority changed while running".into()));}
        if current<min_observed{return Err(Fault::Unavailable("authority head regressed while running".into()));}
        let prev=db.one(&format!("SELECT revision,update_doc FROM policy_events WHERE operation_id={operation}"))?;
        if let Some(row)=prev{
            if row[1]!=canonical{return Err(Fault::Conflict("operation_id already used with different content".into()));}
            return Ok((number(&row[0])?,true));
        }
        if current!=update.expected_revision{return Err(Fault::Conflict(format!("expected_revision differs from committed revision {current}")));}
        let next=current.checked_add(1).filter(|r|*r<=MAX_REVISION).ok_or_else(||Fault::Conflict("revision exhausted".into()))?;
        let mut constrained=BTreeSet::<(&str,&str)>::new();
        for v in &update.changes{
            let id=bin(&v.id);
            if v.op==Op::Delete && db.one(&format!("SELECT binding_id FROM policy_bindings WHERE binding_id={id}"))?.is_none(){
                return Err(Fault::Invalid(format!("unknown binding ID {}",v.id)));
            }
            db.exec(&format!("DELETE FROM policy_bindings WHERE binding_id={id}"))?;
            db.exec(&format!("DELETE FROM policy_binding_publications WHERE binding_id={id}"))?;
            if v.op==Op::Put{
                let (kind,scope,policy)=(v.kind.as_deref().unwrap(),v.scope.as_deref().unwrap(),v.policy.as_deref().unwrap());
                match Kind::parse(kind).map_err(Fault::Invalid)?{
                    Kind::Endpoint|Kind::GatewayEndpoint=>{constrained.insert(("endpoint",scope));},
                    Kind::ScopeDown=>{constrained.insert(("scope_down",scope));},
                    _=>{},
                }
                put_binding(db,&binding_sql(&v.id,kind,scope,policy))?;
                db.exec(&format!("INSERT INTO policy_binding_publications(binding_id,revision) VALUES({id},{next})"))?;
            }
        }
        for (kind,scope) in constrained{
            let key=bin(scope);
            let predicate=if kind=="endpoint"{"kind IN ('endpoint','gateway_endpoint')"}else{"kind='scope_down'"};
            let row=db.one(&format!("SELECT COUNT(*) FROM policy_bindings WHERE {predicate} AND scope={key}"))?
                .ok_or("failed to count restricted scope")?;
            if number(&row[0])?>1{return Err(Fault::Invalid("restricted policy scope must have at most one document".into()));}
        }
        apply_identity(db,next,identities)?;
        db.exec(&format!("INSERT INTO policy_publication_times(revision,committed_at) VALUES({next},UTC_TIMESTAMP(6))"))?;
        db.exec(&format!("INSERT INTO policy_events(revision,operation_id,update_doc) VALUES({next},{operation},{})",bin(canonical)))?;
        // Freeze this deployment list with the event. Replay takes the earlier
        // return and never changes these rows, even after a reconfiguration.
        if !targets.is_empty(){
            let rows=targets.iter().map(|node|format!("({next},{})",bin(node))).collect::<Vec<_>>().join(",");
            db.exec(&format!("INSERT INTO policy_release_targets(revision,node_id) VALUES {rows}"))?;
        }
        db.exec(&format!("UPDATE policy_authority SET revision={next} WHERE singleton=1"))?;
        Ok((next,false))
    })
}

struct Control { db:Config,registry:Snapshot,cluster:String,admin:String,sync:String,head_token:Option<String>,targets:BTreeSet<String>,node_stale_secs:usize,wake:watch::Sender<u64>, notify: NotifyStatus }
fn private(status:StatusCode,body:impl IntoResponse)->Response{
    (status,[(header::CACHE_CONTROL,"no-store")],body).into_response()
}
fn denied()->Response{error(StatusCode::UNAUTHORIZED,"control-plane credential required")}
// Bind account-scoped portal calls to this authority, before any handler
// can publish. Legacy replication and direct admin requests stay unchanged.
async fn account_authority(State(s):State<Arc<Control>>,request:Request,next:axum::middleware::Next)->Response{
    let mut expected=request.headers().get_all("x-acloud-expected-authority").iter();
    let Some(value)=expected.next() else{return next.run(request).await;};
    if expected.next().is_some() || value.to_str().ok()!=Some(s.cluster.as_str()){
        return error(StatusCode::CONFLICT,"account authority mismatch");
    }
    let Ok(value)=axum::http::HeaderValue::from_str(&s.cluster) else{
        return error(StatusCode::SERVICE_UNAVAILABLE,"invalid authority identity");
    };
    let mut response=next.run(request).await;
    if response.status()!=StatusCode::UNAUTHORIZED{
        response.headers_mut().insert("x-acloud-authority",value);
    }
    response
}

async fn db_job<T:Send+'static>(s:Arc<Control>,f:impl FnOnce(&Control,&Db)->Result<T,Fault>+Send+'static)->Result<T,Fault>{
    tokio::task::spawn_blocking(move||{let db=Db::open(&s.db)?;f(&s,&db)}).await
        .map_err(|_|Fault::Unavailable("control-plane worker stopped".into()))?
}
fn note_head(s:&Control,revision:u64){
    s.wake.send_if_modified(|old|if revision>*old{*old=revision;true}else{false});
}
fn verified_head(s:&Control,db:&Db)->Result<(u64,u64),Fault>{
    verified_head_with_lock(s, db, false)
}
fn verified_head_with_lock(s:&Control,db:&Db,lock:bool)->Result<(u64,u64),Fault>{
    let observed=*s.wake.borrow();
    let (c,min,head)=head(db,lock)?;
    if c!=s.cluster {return Err(Fault::Unavailable("authority changed while running".into()));}
    if head<observed {return Err(Fault::Unavailable("authority head regressed while running".into()));}
    note_head(s,head);
    Ok((min,head))
}
async fn on_head(State(s):State<Arc<Control>>,h:HeaderMap)->Response{
    if !authentic(&h,&s.sync)&&!authentic(&h,&s.admin)&&!s.head_token.as_ref().is_some_and(|t|authentic(&h,t)){return denied();}
    match db_job(s,|s,db|Ok((s.cluster.clone(),verified_head(s,db)?.1))).await{
        Ok((cluster_id,revision))=>private(StatusCode::OK,Json(json!({ "cluster_id":cluster_id,"revision":revision }))),
        Err(e)=>e.into_response(),
    }
}
// Admin-only, keyset-paginated catalogs for the management layer. These
// endpoints read control-plane state; authorization never uses them.
#[derive(Debug, PartialEq, Eq)]
struct CatalogQuery {
    kind:Option<IdentityKind>,
    id:Option<String>,
    after:Option<String>,
    limit:usize,
    summary:bool,
}
fn decode_query_value(s:&str)->Option<String>{
    fn hex(c:u8)->Option<u8>{ match c { b'0'..=b'9'=>Some(c-b'0'),b'a'..=b'f'=>Some(c-b'a'+10),b'A'..=b'F'=>Some(c-b'A'+10),_=>None } }
    let mut bytes=s.bytes();
    let mut out=Vec::with_capacity(s.len());
    while let Some(c)=bytes.next(){
        out.push(match c{
            b'%'=> (hex(bytes.next()?)?<<4)|hex(bytes.next()?)?,
            b'+'=>b' ',
            v=>v,
        });
    }
    String::from_utf8(out).ok()
}
fn catalog_query(query:Option<&str>, identity:bool)->Option<CatalogQuery>{
    let mut out=CatalogQuery{kind:None,id:None,after:None,limit:50,summary:false};
    let mut seen=HashSet::new();
    for p in query.unwrap_or("").split('&').filter(|p|!p.is_empty()){
        let (key,val)=p.split_once('=')?;
        if !seen.insert(key){return None;}
        let value=decode_query_value(val)?;
        match key{
            "kind" if identity=>out.kind=Some(IdentityKind::parse(&value).ok()?),
            "summary" if identity&&value=="1"=>out.summary=true,
            "id" if valid_id(&value)=>out.id=Some(value),
            "after" if valid_id(&value)=>out.after=Some(value),
            "limit" if !value.is_empty()&&value.bytes().all(|b|b.is_ascii_digit())=>{
                out.limit=value.parse().ok()?;
                if !(1..=100).contains(&out.limit){return None;}
            }
            _=>return None,
        }
    }
    if identity!=out.kind.is_some() || (out.id.is_some()&&out.after.is_some()) || (out.summary && (out.kind!=Some(IdentityKind::User) || out.id.is_some())){None}else{Some(out)}
}
async fn catalog(s:Arc<Control>,request:Request,identity:bool)->Response{
    if !authentic(request.headers(),&s.admin){return denied();}
    let Some(q)=catalog_query(request.uri().query(),identity) else {
        return error(StatusCode::BAD_REQUEST,"invalid catalog query: use id or after, limit 1–100, and kind for identities");
    };
    match db_job(s,move|s,db|{
        // The reported revision and catalog rows must be from the same MVCC
        // snapshot, even if the deployment changes its default isolation.
        db.exec("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")?;
        db.committed(||{
            let (_,revision)=verified_head(s,db)?;
            let id_column=if identity{"entity_id"}else{"binding_id"};
            let mut bounds=if let Some(kind)=q.kind {
                vec![format!("entity_kind={} AND is_deleted=0",bin(kind.as_str()))]
            }else{Vec::new()};
            let details=q.id.is_some();
            if let Some(id)=q.id{bounds.push(format!("{id_column}={}",bin(id)));}
            if let Some(after)=q.after{bounds.push(format!("{id_column}>{}",bin(after)));}
            let where_clause=if bounds.is_empty(){String::new()}else{format!(" WHERE {}",bounds.join(" AND "))};
            let want=if details{1}else{q.limit+1};
            let select=match (identity,details || q.summary){
                (true,true)=>"entity_id,entity_kind,record_doc FROM policy_identity_records",
                (true,false)=>"entity_id,entity_kind FROM policy_identity_records",
                (false,true)=>"binding_id,kind,scope,policy FROM policy_bindings",
                (false,false)=>"binding_id,kind,scope FROM policy_bindings",
            };
            let mut rows=db.rows(&format!("SELECT {select}{where_clause} ORDER BY {id_column} LIMIT {want}"))?;
            let mut items=Vec::new();
            let mut next_cursor=None;
            let mut last_id=String::new();
            while let Some(row)=rows.next()?{
                if items.len()==q.limit&&!details {next_cursor=Some(last_id);break;}
                let id=utf8(&row[0])?;
                let kind=utf8(&row[1])?;
                let item=if identity{
                    if details{
                        let mut record:BTreeMap<String,Box<RawValue>>=serde_json::from_slice(&row[2]).map_err(|_|"corrupt stored identity")?;
                        let value=record.remove(kind).filter(|_|record.is_empty()).ok_or("stored identity kind mismatch")?;
                        json!({"id":id,"kind":kind,"value":value})
                    }else if q.summary{
                        let record:serde_json::Value=serde_json::from_slice(&row[2]).map_err(|_|"corrupt stored user")?;
                        let user=record.get("user").ok_or("stored identity kind mismatch")?;
                        let groups=user.get("groups").and_then(|v|v.as_array());
                        let roles=user.get("roles").and_then(|v|v.as_array());
                        json!({"id":id,"kind":kind,"summary":{
                            "account":user["account"],"enabled":user["enabled"].as_bool().unwrap_or(true),
                            "groups":groups.map(|a|a.iter().take(6).collect::<Vec<_>>()).unwrap_or_default(),
                            "group_count":groups.map_or(0,Vec::len),"direct_roles":roles.map_or(0,Vec::len)}})
                    }else{json!({"id":id,"kind":kind})}
                }else{
                    let scope=utf8(&row[2])?;
                    if details{
                        let raw=utf8(&row[3])?;
                        serde_json::from_str::<&RawValue>(raw).map_err(|_|"corrupt stored policy")?;
                        json!({"id":id,"kind":kind,"scope":scope,"policy_json":raw})
                    }else{
                        json!({"id":id,"kind":kind,"scope":scope})
                    }
                };
                last_id=id.to_owned();
                items.push(item);
            }
            Ok(json!({"revision":revision,"next_cursor":next_cursor,"items":items}))
        })
    }).await{
        Ok(body)=>private(StatusCode::OK,Json(body)),
        Err(e)=>e.into_response(),
    }
}
async fn on_policies(State(s):State<Arc<Control>>,request:Request)->Response{catalog(s,request,false).await}
// Admin read model. Identifiers are encoded as binary literals; SQL paths and
// branches are closed over this enum-like view list, never client strings.
#[derive(Debug)]
struct RelationQuery { view:String, id:Option<String>, after:Option<String>, limit:usize }
fn relation_query(raw:Option<&str>)->Option<RelationQuery>{
    let mut out=RelationQuery{view:String::new(),id:None,after:None,limit:30};
    let mut seen=HashSet::new();
    for part in raw?.split('&'){
        let (key,val)=part.split_once('=')?;
        if !seen.insert(key){return None;}
        let v=decode_query_value(val)?;
        match key{
            "view" if matches!(v.as_str(),"grants"|"user-grants"|"group-grants"|"group-users"|"role-users"|"role-groups"|"role-policies")=>out.view=v,
            "id" if valid_id(&v)=>out.id=Some(v),
            "after" if !v.is_empty()&&v.len()<=2300&&v.bytes().all(|b|b.is_ascii_hexdigit()||b==b':')=>out.after=Some(v),
            "limit" if !v.is_empty()&&v.bytes().all(|b|b.is_ascii_digit())=>{out.limit=v.parse().ok()?;if !(1..=100).contains(&out.limit){return None;}},
            _=>return None,
        }
    }
    (!out.view.is_empty()&&(out.view=="grants")==out.id.is_none()).then_some(out)
}
fn related_entities(db:&Db,q:&RelationQuery,id:&str)->Result<Vec<serde_json::Value>,Fault>{
    let (from,condition)=match q.view.as_str(){
        "group-users"=>("policy_identity_records AS i",format!(
            "i.entity_kind='user' AND i.is_deleted=0 AND EXISTS (SELECT 1 FROM policy_identity_records AS g WHERE g.entity_kind='group' AND g.is_deleted=0 AND g.entity_id={id}) AND JSON_CONTAINS(CAST(CONVERT(i.record_doc USING utf8mb4) AS JSON), JSON_QUOTE(CONVERT({id} USING utf8mb4)), '$.user.groups')")),
        "role-groups"=>("policy_identity_records AS i",format!(
            "i.entity_kind='group' AND i.is_deleted=0 AND EXISTS (SELECT 1 FROM policy_identity_records AS r WHERE r.entity_kind='role' AND r.is_deleted=0 AND r.entity_id={id}) AND JSON_CONTAINS(CAST(CONVERT(i.record_doc USING utf8mb4) AS JSON),JSON_QUOTE(CONVERT({id} USING utf8mb4)), '$.group.roles')")),
        "role-users"=>("policy_identity_records AS i",format!(
            "i.entity_kind='user' AND i.is_deleted=0 AND EXISTS (SELECT 1 FROM policy_identity_records AS r WHERE r.entity_kind='role' AND r.is_deleted=0 AND r.entity_id={id}) AND (JSON_CONTAINS(CAST(CONVERT(i.record_doc USING utf8mb4) AS JSON),JSON_QUOTE(CONVERT({id} USING utf8mb4)), '$.user.roles') OR EXISTS (SELECT 1 FROM JSON_TABLE(CAST(CONVERT(i.record_doc USING utf8mb4) AS JSON),'$.user.groups[*]' COLUMNS (group_id VARCHAR(256) PATH '$')) AS m JOIN policy_identity_records AS g ON g.entity_kind='group' AND g.is_deleted=0 AND g.entity_id=CAST(m.group_id AS BINARY) WHERE JSON_CONTAINS(CAST(CONVERT(g.record_doc USING utf8mb4) AS JSON),JSON_QUOTE(CONVERT({id} USING utf8mb4)), '$.group.roles')))")),
        "role-policies"=>("policy_bindings AS i",format!(
            "i.kind='identity' AND EXISTS (SELECT 1 FROM policy_identity_records AS r WHERE r.entity_kind='role' AND r.is_deleted=0 AND r.entity_id={id} AND JSON_CONTAINS(CAST(CONVERT(r.record_doc USING utf8mb4) AS JSON),JSON_QUOTE(CONVERT(i.scope USING utf8mb4)), '$.role.policy_scopes'))")),
        _=>unreachable!(),
    };
    let (column,scope)=if q.view=="role-policies"{("binding_id","i.scope")}else{("entity_id","''")};
    let after=q.after.as_ref().map(|s|format!(" AND HEX(i.{column})>{}",bin(s))).unwrap_or_default();
    let mut rows=db.rows(&format!("SELECT HEX(i.{column}),i.{column},{scope} FROM {from} WHERE {condition}{after} ORDER BY i.{column} LIMIT {}",q.limit+1))?;
    let mut items=Vec::new();
    while let Some(r)=rows.next()?{
        items.push(json!({"cursor":utf8(&r[0])?,"id":utf8(&r[1])?,"scope":utf8(&r[2])?}));
    }
    Ok(items)
}
fn grant_rows(db:&Db,q:&RelationQuery,id:&str)->Result<Vec<serde_json::Value>,Fault>{
    let user_filter=match q.view.as_str(){"user-grants"=>format!("AND entity_id={id}"),"group-grants"=>"AND FALSE".into(),_=>String::new()};
    let group_filter=match q.view.as_str(){"group-grants"=>format!("AND g.entity_id={id}"),"user-grants"=>"AND FALSE".into(),_=>String::new()};
    let after=q.after.as_ref().map(|s|format!("WHERE cursor_key>{}",bin(s))).unwrap_or_default();
    let mut rows=db.rows(&format!(r#"
WITH users AS (
    SELECT entity_id,record_doc,revision,
      COALESCE(JSON_UNQUOTE(JSON_EXTRACT(CONVERT(record_doc USING utf8mb4),'$.user.enabled')),'true') <> 'false' AS active
    FROM policy_identity_records WHERE entity_kind='user' AND is_deleted=0 {user_filter}
),
group_roles AS (
    SELECT g.entity_id,g.revision,CAST(j.role_id AS BINARY) AS role_id
    FROM policy_identity_records AS g
    JOIN JSON_TABLE(CAST(CONVERT(g.record_doc USING utf8mb4) AS JSON),'$.group.roles[*]' COLUMNS (role_id VARCHAR(256) PATH '$')) AS j ON TRUE
    WHERE g.entity_kind='group' AND g.is_deleted=0
),
paths AS (
    SELECT 'user' AS subject_kind,u.entity_id AS subject_id,CAST(j.role_id AS BINARY) AS role_id,
      CAST('' AS BINARY) AS via_group,u.active,u.revision
    FROM users AS u
    JOIN JSON_TABLE(CAST(CONVERT(u.record_doc USING utf8mb4) AS JSON),'$.user.roles[*]' COLUMNS (role_id VARCHAR(256) PATH '$')) AS j ON TRUE
    UNION ALL
    SELECT 'user',u.entity_id,g.role_id,g.entity_id,u.active,GREATEST(u.revision,g.revision)
    FROM users AS u
    JOIN JSON_TABLE(CAST(CONVERT(u.record_doc USING utf8mb4) AS JSON),'$.user.groups[*]' COLUMNS (group_id VARCHAR(256) PATH '$')) AS m ON TRUE
    JOIN group_roles AS g ON g.entity_id=CAST(m.group_id AS BINARY)
    UNION ALL
    SELECT 'group',g.entity_id,g.role_id,CAST('' AS BINARY),TRUE,g.revision
    FROM group_roles AS g WHERE TRUE {group_filter}
),
bindings AS (
    SELECT CONCAT(HEX(x.subject_kind),':',HEX(x.subject_id),':',HEX(x.role_id),':',HEX(x.via_group),':',HEX(p.binding_id)) AS cursor_key,
      x.subject_kind,x.subject_id,x.role_id,x.via_group,p.binding_id,p.scope,x.active,
      GREATEST(x.revision,r.revision,COALESCE(b.revision,0)) AS revision
    FROM paths AS x
    JOIN policy_identity_records AS r ON r.entity_kind='role' AND r.is_deleted=0 AND r.entity_id=x.role_id
    JOIN JSON_TABLE(CAST(CONVERT(r.record_doc USING utf8mb4) AS JSON),'$.role.policy_scopes[*]' COLUMNS (scope_id VARCHAR(4096) PATH '$')) AS rs ON TRUE
    JOIN policy_bindings AS p ON p.kind='identity' AND p.scope=CAST(rs.scope_id AS BINARY)
    LEFT JOIN policy_binding_publications AS b ON b.binding_id=p.binding_id
)
SELECT x.cursor_key,x.subject_kind,x.subject_id,x.role_id,x.via_group,x.binding_id,x.scope,x.active,x.revision,
    COALESCE(DATE_FORMAT(t.committed_at,'%Y-%m-%dT%H:%i:%s.%fZ'),'')
FROM bindings AS x LEFT JOIN policy_publication_times AS t ON t.revision=x.revision
{after} ORDER BY x.cursor_key LIMIT {}"#,q.limit+1))?;
    let mut items=Vec::new();
    while let Some(r)=rows.next()?{
        let group=utf8(&r[4])?;
        let time=utf8(&r[9])?;
        items.push(json!({"cursor":utf8(&r[0])?,"subject_kind":utf8(&r[1])?,"subject_id":utf8(&r[2])?,"role_id":utf8(&r[3])?,
            "via_group":(!group.is_empty()).then_some(group),"policy_id":utf8(&r[5])?,"scope":utf8(&r[6])?,
            "enabled":number(&r[7])?!=0,"updated_revision":number(&r[8])?,"updated_at":(!time.is_empty()).then_some(time)}));
    }
    Ok(items)
}
async fn on_relations(State(s):State<Arc<Control>>,request:Request)->Response{
    if !authentic(request.headers(),&s.admin){return denied();}
    let Some(q)=relation_query(request.uri().query()) else{return error(StatusCode::BAD_REQUEST,"invalid relationship query");};
    match db_job(s,move|s,db|{
        db.exec("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")?;
        db.committed(||{
            let (_,revision)=verified_head(s,db)?;
            let id=bin(q.id.as_deref().unwrap_or(""));
            let mut items=if matches!(q.view.as_str(),"grants"|"user-grants"|"group-grants"){grant_rows(db,&q,&id)?}
                else{related_entities(db,&q,&id)?};
            let next_cursor=if items.len()>q.limit{items.pop();items.last().and_then(|x|x["cursor"].as_str()).map(str::to_owned)}else{None};
            Ok(json!({"revision":revision,"items":items,"next_cursor":next_cursor}))
        })
    }).await{
        Ok(v)=>private(StatusCode::OK,Json(v)),
        Err(e)=>e.into_response(),
    }
}

async fn on_identities(State(s):State<Arc<Control>>,request:Request)->Response{catalog(s,request,true).await}

async fn on_changes(State(s):State<Arc<Control>>,request:Request)->Response{
    if !authentic(request.headers(),&s.admin){return denied();}
    let body=match time::timeout(Duration::from_secs(30),to_bytes(request.into_body(),BODY_LIMIT)).await{
        Ok(Ok(b))=>b,
        Ok(Err(_))=>return error(StatusCode::PAYLOAD_TOO_LARGE,"control-plane update body exceeds maximum"),
        Err(_)=>return error(StatusCode::REQUEST_TIMEOUT,"request body timeout"),
    };
    let u:Update=match serde_json::from_slice(&body){
        Ok(v)=>v,Err(_)=>return error(StatusCode::BAD_REQUEST,"invalid update JSON"),
    };
    match db_job(s,move|s,db|{
        let identities=validate(&u,&s.registry)?;
        let observed=*s.wake.borrow();
        let (revision,replayed)=apply(db,&u,&identities,&s.cluster,observed,&s.targets)?;
        note_head(s,revision);
        Ok((revision,replayed))
    }).await{
        Ok((revision,replayed))=>private(StatusCode::OK,Json(json!({"revision":revision,"replayed":replayed}))),
        Err(e)=>e.into_response(),
    }
}

fn follow(query:&str)->Option<(u64,u64)>{
    let (mut after,mut wait)=(None,None);
    for pair in query.split('&'){
        let (key,n)=pair.split_once('=')?;
        if n.is_empty()||!n.bytes().all(|b|b.is_ascii_digit()){return None;}
        let value=n.parse::<u64>().ok()?;
        match key{
            "after" if after.is_none()=>after=Some(value),
            "wait_ms" if wait.is_none()=>wait=Some(value),
            _=>return None,
        }
    }
    Some((after?,wait.unwrap_or(0)))
}
async fn on_events(State(s):State<Arc<Control>>,request:Request)->Response{
    if !authentic(request.headers(),&s.sync){return denied();}
    let Some((after,wait_ms))=request.uri().query().and_then(follow)else{
        return error(StatusCode::BAD_REQUEST,"invalid policy stream cursor");
    };
    let deadline=Instant::now()+Duration::from_millis(wait_ms.min(30_000));
    let mut signal=s.wake.subscribe();
    loop{
        match db_job(s.clone(),move|s,db|{
            let (seed,latest)=verified_head(s,db)?;
            if after>latest{return Err(Fault::Conflict("replica cursor exceeds authority head".into()));}
            if after<seed{return Err(Fault::Conflict("replica cursor precedes bootstrap seed".into()));}
            if after==latest{return Ok(None);}
            let revision=after+1;
            let mut row=db.one(&format!("SELECT update_doc FROM policy_events WHERE revision={revision}"))?
                .ok_or("authoritative event stream has a gap")?;
            let update:Box<RawValue>=serde_json::from_slice(&row.remove(0)).map_err(|_|"corrupt event JSON".to_owned())?;
            Ok(Some(json!({"cluster_id":s.cluster,"revision":revision,"update":update})))
        }).await{
            Err(e)=>return e.into_response(),
            Ok(Some(v))=>return private(StatusCode::OK,Json(v)),
            Ok(None)=>{},
        }
        let remaining=deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero(){return private(StatusCode::NO_CONTENT,());}
        // A single primary watcher serves all long polls in this replica.
        // Every returned event is still read from MySQL, not the notification.
        if *signal.borrow_and_update()>after { continue; }
        let _=time::timeout(remaining,signal.changed()).await;
    }
}

async fn on_bootstrap(State(s):State<Arc<Control>>,h:HeaderMap)->Response{
    if !authentic(&h,&s.sync){return denied();}
    let (send,recv)=mpsc::channel::<Result<Bytes,std::io::Error>>(2);
    let (started,ready)=tokio::sync::oneshot::channel();
    let cluster=s.cluster.clone();
    tokio::task::spawn_blocking(move||{
        let open=Db::open(&s.db).and_then(|db|{
            let (c,seed,_)=head(&db,false)?;
            if c==s.cluster{Ok((seed,db))}else{Err("authority changed while running".into())}
        });
        let (seed,db)=match open{
            Ok(v)=>v,Err(e)=>{let _=started.send(Err(e));return;}
        };
        if started.send(Ok(seed)).is_err(){return;}
        let fetch=||->Result<(),String>{
            // Bounded cursor paging means a disconnected client never drains
            // an arbitrarily large MySQL result or holds a transaction open.
            let mut cursor=0u64;
            loop{
                let mut rows=db.rows(&format!("SELECT seq,chunk FROM policy_seed_chunks WHERE seq>={cursor} ORDER BY seq LIMIT 8"))?;
                let mut page=0;
                while let Some(mut row)=rows.next()?{
                    let seq=number(&row[0])?;
                    if cursor!=seq{return Err("bootstrap seed chunk gaps".into());}
                    cursor=cursor.checked_add(1).ok_or("bootstrap cursor overflow")?;
                    if send.blocking_send(Ok(Bytes::from(row.swap_remove(1)))).is_err(){return Ok(());}
                    page+=1;
                }
                if page<8{
                    if cursor==0{return Err("missing bootstrap seed".into());}
                    return Ok(());
                }
            }
        };
        if let Err(e)=fetch(){
            eprintln!("policy bootstrap stream failed: {e}");
            let _=send.blocking_send(Err(std::io::Error::other("bootstrap stream failed")));
        }
    });
    match ready.await{
        Ok(Ok(seed))=>{
            let stream=futures_util::stream::unfold(recv,|mut rx|async move{rx.recv().await.map(|x|(x,rx))});
            (StatusCode::OK,[(header::CACHE_CONTROL,"no-store"),(header::CONTENT_TYPE,"application/x-ndjson")],
                [("x-policy-cluster-id",cluster),("x-policy-seed-revision",seed.to_string())],Body::from_stream(stream)).into_response()
        },
        Ok(Err(e))=>Fault::Unavailable(e).into_response(),
        Err(_)=>Fault::Unavailable("bootstrap worker stopped".into()).into_response(),
    }
}
#[derive(Deserialize)] #[serde(deny_unknown_fields)]
struct Ack {cluster_id:String,node_id:String,revision:u64}
async fn on_ack(State(s):State<Arc<Control>>,request:Request)->Response{
    if !authentic(request.headers(),&s.sync){return denied();}
    let b=match time::timeout(Duration::from_secs(5),to_bytes(request.into_body(),4096)).await{
        Ok(Ok(v))=>v,_=>return error(StatusCode::BAD_REQUEST,"invalid acknowledgement body"),
    };
    let q:Ack=match serde_json::from_slice(&b){Ok(v)=>v,Err(_)=>return error(StatusCode::BAD_REQUEST,"invalid acknowledgement JSON")};
    if q.cluster_id!=s.cluster||!valid_label(&q.node_id){return Fault::Invalid("invalid authority or node identifier".into()).into_response();}
    match db_job(s,move|s,db|{
        let (seed,head)=verified_head(s,db)?;
        let rev=q.revision;
        if rev<seed||rev>head{return Err(Fault::Conflict("acknowledged revision outside durable log".into()));}
        db.exec(&format!("INSERT INTO policy_nodes(node_id,revision) VALUES({},{rev}) ON DUPLICATE KEY UPDATE revision=GREATEST(policy_nodes.revision,{rev}), observed_at=CURRENT_TIMESTAMP(6)",bin(q.node_id)))?;
        Ok(())
    }).await{
        Ok(())=>private(StatusCode::NO_CONTENT,()),
        Err(e)=>e.into_response(),
    }
}
async fn on_node_status(State(s):State<Arc<Control>>,request:Request)->Response{
    if !authentic(request.headers(),&s.sync){return denied();}
    let b=match time::timeout(Duration::from_secs(5),to_bytes(request.into_body(),4096)).await{
        Ok(Ok(v))=>v,_=>return error(StatusCode::BAD_REQUEST,"invalid node-status body"),
    };
    let q:Ack=match serde_json::from_slice(&b){Ok(v)=>v,Err(_)=>return error(StatusCode::BAD_REQUEST,"invalid node-status JSON")};
    if q.cluster_id!=s.cluster||!valid_label(&q.node_id){return Fault::Invalid("invalid authority or node identifier".into()).into_response();}
    match db_job(s,move|s,db|{
        let (seed,head)=verified_head(s,db)?;
        let rev=q.revision;
        if rev<seed||rev>head{return Err(Fault::Conflict("observed revision outside durable log".into()));}
        // Unlike historical ACKs, a fresh report may be lower following a
        // node reset. The authenticated publisher serializes its own reports.
        db.exec(&format!("INSERT INTO policy_node_observations(node_id,observed_revision) VALUES({},{rev}) ON DUPLICATE KEY UPDATE observed_revision={rev}, last_seen_at=CURRENT_TIMESTAMP(6)",bin(q.node_id)))?;
        Ok(())
    }).await{
        Ok(())=>private(StatusCode::NO_CONTENT,()),
        Err(e)=>e.into_response(),
    }
}

#[derive(Serialize)]
struct NodeObservation{
    last_reported_revision:Option<u64>,
    last_seen_at:Option<String>,
    sync_status:&'static str,
}
fn sync_status(reported:Option<u64>,fresh:bool,required:u64)->&'static str{
    match (reported,fresh){
        (Some(v),true) if v>=required=>"in_sync",
        (Some(_),true)=>"behind",
        _=>"unknown",
    }
}
impl NodeObservation{
    fn unknown()->Self{Self{last_reported_revision:None,last_seen_at:None,sync_status:"unknown"}}
}
fn observation_columns(stale_secs:usize)->String{
    // All age tests use the MySQL clock. Unix timestamp subtraction avoids
    // session time zone / DST ambiguity; clock regression is not fresh.
    format!("COALESCE(o.observed_revision,0), 
      COALESCE(CAST(UNIX_TIMESTAMP(o.last_seen_at)*1000000 AS UNSIGNED),0),
      COALESCE(UNIX_TIMESTAMP(CURRENT_TIMESTAMP(6))-UNIX_TIMESTAMP(o.last_seen_at) BETWEEN 0 AND {stale_secs},0)")
}
fn observation(row:&[Vec<u8>],required:u64)->Result<NodeObservation,String>{
    let revision=number(&row[0])?;
    if revision==0{return Ok(NodeObservation::unknown());}
    let micros=i64::try_from(number(&row[1])?).map_err(|_|"invalid heartbeat timestamp")?;
    let at=chrono::DateTime::from_timestamp_micros(micros).ok_or("invalid heartbeat timestamp")?;
    let fresh=number(&row[2])?==1;
    Ok(NodeObservation{last_reported_revision:Some(revision),
        last_seen_at:Some(at.to_rfc3339_opts(chrono::SecondsFormat::Micros,true)),
        sync_status:sync_status(Some(revision),fresh,required)})
}
#[derive(Serialize)]
struct FleetNode{
    node_id:String,last_ack_revision:Option<u64>,acknowledged_at:Option<String>,
    #[serde(flatten)] observation:NodeObservation,
}
fn node_page_query(query:Option<&str>)->Option<(String,usize)>{
    let q=catalog_query(query,false)?;
    if q.id.is_some()||q.after.as_ref().is_some_and(|id|!valid_label(id)){return None;}
    Some((q.after.unwrap_or_default(),q.limit))
}
async fn on_nodes(State(s):State<Arc<Control>>,request:Request)->Response{
    if !authentic(request.headers(),&s.admin){return denied();}
    let Some((after,limit))=node_page_query(request.uri().query()) else{
        return error(StatusCode::BAD_REQUEST,"invalid node page: use after and limit 1–100");
    };
    match db_job(s,move|s,db|{
        let (_,revision)=verified_head(s,db)?;
        let columns=observation_columns(s.node_stale_secs);
        let cursor=bin(&after);
        let want=limit+1;
        // Each branch does a primary-key seek and returns at most lookahead.
        // A union of their first n can contain the global first n even when
        // the same IDs appear in both streams.
        let mut rows=db.rows(&format!("SELECT ids.node_id, COALESCE(n.revision,0),COALESCE(CAST(n.observed_at AS CHAR),''),{columns}
            FROM ((SELECT node_id FROM policy_nodes WHERE node_id>{cursor} ORDER BY node_id LIMIT {want})
                UNION (SELECT node_id FROM policy_node_observations WHERE node_id>{cursor} ORDER BY node_id LIMIT {want})) AS ids
            LEFT JOIN policy_nodes n ON ids.node_id=n.node_id
            LEFT JOIN policy_node_observations o ON ids.node_id=o.node_id
            ORDER BY ids.node_id LIMIT {want}"))?;
        let mut nodes=BTreeMap::new();
        for id in s.targets.range::<str,_>((std::ops::Bound::Excluded(after.as_str()),std::ops::Bound::Unbounded)).take(want){
            nodes.insert(id.clone(),FleetNode{node_id:id.clone(),last_ack_revision:None,acknowledged_at:None,observation:NodeObservation::unknown()});
        }
        while let Some(r)=rows.next()?{
            let id=utf8(&r[0])?.to_owned();
            let ack=number(&r[1])?;
            let ack_at=if r[2].is_empty(){None}else{Some(utf8(&r[2])?.to_owned())};
            nodes.insert(id.clone(),FleetNode{node_id:id,last_ack_revision:(ack!=0).then_some(ack),
                acknowledged_at:ack_at,observation:observation(&r[3..],revision)?});
        }
        let more=nodes.len()>limit;
        let nodes:Vec<_>=nodes.into_values().take(limit).collect();
        let next=if more{nodes.last().map(|node|node.node_id.as_str())}else{None};
        Ok(json!({"cluster_id":s.cluster,"revision":revision,"nodes":nodes,"next_cursor":next,
            "heartbeat_stale_after_seconds":s.node_stale_secs,
            "note":"acknowledgements and heartbeat reports are observations, not serving leases"}))
    }).await{
        Ok(v)=>private(StatusCode::OK,Json(v)),
        Err(e)=>e.into_response(),
    }
}

fn release_status(target_count:usize,applied_count:usize)->&'static str{
    if target_count==0{"untracked"}else if target_count==applied_count{"applied"}else{"pending"}
}
#[derive(Serialize)]
struct ReleaseTarget{node_id:String,last_ack_revision:Option<u64>,#[serde(flatten)] observation:NodeObservation}
#[derive(Serialize)]
struct ReleaseStatus{
    cluster_id:String,revision:u64,operation_id:String,status:&'static str,
    target_count:usize,applied_count:usize,targets:Vec<ReleaseTarget>,next_cursor:Option<String>,
}
async fn on_release(State(s):State<Arc<Control>>,RoutePath(revision):RoutePath<u64>,request:Request)->Response{
    if !authentic(request.headers(),&s.admin){return denied();}
    let Some((after,limit))=node_page_query(request.uri().query()) else{
        return error(StatusCode::BAD_REQUEST,"invalid release target page: use after and limit 1–100");
    };
    match db_job(s,move|s,db|{
        db.exec("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")?;
        db.committed(||{
            verified_head(s,db)?;
            let Some(event)=db.one(&format!("SELECT operation_id FROM policy_events WHERE revision={revision}"))?
                else{return Ok(None);};
            let operation_id=utf8(&event[0])?.to_owned();
            // Exact applied totals describe release state, not pagination.
            // Keep them stable on every page and read them in one snapshot.
            let totals=db.one(&format!("SELECT COUNT(*),COUNT(CASE WHEN n.revision>=t.revision THEN 1 END)
                FROM policy_release_targets t LEFT JOIN policy_nodes n ON n.node_id=t.node_id WHERE t.revision={revision}"))?
                .ok_or("release target summary missing")?;
            let target_count=usize::try_from(number(&totals[0])?).map_err(|_|"release target count out of range")?;
            let applied_count=usize::try_from(number(&totals[1])?).map_err(|_|"release applied count out of range")?;
            let columns=observation_columns(s.node_stale_secs);
            let mut rows=db.rows(&format!("SELECT t.node_id,COALESCE(n.revision,0),{columns}
                FROM policy_release_targets t
                LEFT JOIN policy_nodes n ON n.node_id=t.node_id
                LEFT JOIN policy_node_observations o ON o.node_id=t.node_id
                WHERE t.revision={revision} AND t.node_id>{} ORDER BY t.node_id LIMIT {}",bin(&after),limit+1))?;
            let mut targets=Vec::with_capacity(limit);
            let mut next_cursor=None;
            while let Some(row)=rows.next()?{
                if targets.len()==limit{
                    next_cursor=targets.last().map(|node:&ReleaseTarget|node.node_id.clone());
                    break;
                }
                let ack=number(&row[1])?;
                targets.push(ReleaseTarget{node_id:utf8(&row[0])?.to_owned(),last_ack_revision:(ack!=0).then_some(ack),
                    observation:observation(&row[2..],revision)?});
            }
            Ok(Some(ReleaseStatus{cluster_id:s.cluster.clone(),revision,operation_id,
                status:release_status(target_count,applied_count),target_count,applied_count,targets,next_cursor}))
        })
    }).await{
        Ok(Some(v))=>private(StatusCode::OK,Json(v)),
        Ok(None)=>private(StatusCode::NOT_FOUND,Json(json!({"error":"release revision not found"}))),
        Err(e)=>e.into_response(),
    }
}

// Each control replica has one independent, blocking replication connection.
#[repr(C)] struct RawBinlog { _opaque:[u8;0] }
extern "C" {
    fn policy_binlog_open(db:*mut Mysql,file:*const c_char,len:usize,pos:c_ulong,id:c_uint)->*mut RawBinlog;
    fn policy_binlog_next(s:*mut RawBinlog,database:*const c_char,len:usize)->c_int;
    fn policy_binlog_error(s:*mut RawBinlog)->*const c_char;
    fn policy_binlog_close(s:*mut RawBinlog);
}
struct Binlog<'a>(NonNull<RawBinlog>, &'a Db);
impl Drop for Binlog<'_>{
    fn drop(&mut self){unsafe{policy_binlog_close(self.0.as_ptr());}}
}
impl<'a> Binlog<'a>{
    fn open(db:&'a Db,file:&[u8],pos:u64,id:u32)->Result<Self,String>{
        if !(4..=u32::MAX as u64).contains(&pos){return Err("binlog position outside COM_BINLOG_DUMP range; rotate the source binlog".into());}
        let file=CString::new(file).map_err(|_|"invalid binlog file")?;
        let p=unsafe{policy_binlog_open(db.0.as_ptr(),file.as_ptr(),file.as_bytes().len(),pos as c_ulong,id)};
        Ok(Self(NonNull::new(p).ok_or_else(||format!("open binlog: {}",db.err()))?,db))
    }
    fn next(&mut self,database:&CStr)->Result<bool,String>{
        match unsafe{policy_binlog_next(self.0.as_ptr(),database.as_ptr(),database.to_bytes().len())}{
            0=>Ok(false),1=>Ok(true),-2=>Err("unsupported compressed transaction or incident on MySQL stream".into()),
            _=>{
                let p=unsafe{policy_binlog_error(self.0.as_ptr())};
                let detail=if p.is_null(){String::new()}else{unsafe{CStr::from_ptr(p)}.to_string_lossy().into_owned()};
                Err(format!("binlog stream ended: {detail}; {}", self.1.err()))
            }
        }
    }
}
enum NotifyMode{Binlog{db:Config,id:u32},Poll}
impl NotifyMode{
    fn load(db:&Config)->Result<Self,String>{
        match env::var("POLICY_CONTROL_NOTIFY").as_deref().unwrap_or("binlog"){
            "poll"=>Ok(Self::Poll),
            "binlog"=>{
                let id=env::var("POLICY_BINLOG_SERVER_ID").ok().and_then(|s|s.parse::<u32>().ok())
                    .filter(|id|*id>0).ok_or("POLICY_BINLOG_SERVER_ID must be a unique nonzero u32")?;
                let user=env::var("POLICY_BINLOG_USER").ok().filter(|u|!u.is_empty()).ok_or("POLICY_BINLOG_USER is required")?;
                let password=env::var("POLICY_BINLOG_PASSWORD").ok().filter(|p|!p.is_empty()).ok_or("POLICY_BINLOG_PASSWORD is required")?;
                let mut db=db.clone();
                let user=CString::new(user).map_err(|_|"invalid binlog username")?;
                let lab_shared=env::var("POLICY_BINLOG_ALLOW_SHARED_USER").as_deref()==Ok("1");
                if user==db.user && !lab_shared{return Err("use a separate, replication-only MySQL user".into());}
                db.user=user;
                db.password=CString::new(password).map_err(|_|"invalid binlog password")?;
                Ok(Self::Binlog{db,id})
            }
            _=>Err("POLICY_CONTROL_NOTIFY must be binlog or poll".into()),
        }
    }
}
struct NotifyStatus{
    mode:&'static str, connected:AtomicBool, sessions:AtomicU64, policy_commits:AtomicU64,
}
impl NotifyStatus{
    fn new(mode:&NotifyMode)->Self{Self{
        mode:if matches!(mode,NotifyMode::Poll){"poll"}else{"binlog"},
        connected:AtomicBool::new(false),sessions:AtomicU64::new(0),policy_commits:AtomicU64::new(0)
    }}
}
async fn on_sync_status(State(s):State<Arc<Control>>,h:HeaderMap)->Response{
    if !authentic(&h,&s.sync)&&!authentic(&h,&s.admin){return denied();}
    private(StatusCode::OK,Json(json!({
        "mode":s.notify.mode,
        "stream_connected":s.notify.connected.load(Ordering::Acquire),
        "stream_sessions":s.notify.sessions.load(Ordering::Relaxed),
        "policy_commit_notifications":s.notify.policy_commits.load(Ordering::Relaxed),
        "observed_revision":*s.wake.borrow()
    })))
}
fn check_binlog_source(db:&Db)->Result<(),String>{
    let row=db.one("SELECT @@global.log_bin,@@global.binlog_format,@@global.binlog_transaction_compression,@@global.read_only,@@global.super_read_only")?
        .ok_or("missing binlog settings")?;
    if row != [b"1".as_slice(),b"ROW",b"0",b"0",b"0"]{
        return Err("binlog requires a writable MySQL primary with log_bin=ON, binlog_format=ROW and binlog_transaction_compression=OFF".into());
    }
    Ok(())
}
fn fault_text(err:Fault)->String{
    match err {Fault::Invalid(s)|Fault::Conflict(s)|Fault::Unavailable(s)=>s}
}
fn source_uuid(db:&Db)->Result<Vec<u8>,String>{
    db.one("SELECT @@server_uuid")?.and_then(|mut row|row.pop()).ok_or("missing MySQL server UUID".into())
}
fn follow_binlog(owner:&std::sync::Weak<Control>, config:&Config, id:u32)->Result<(),String>{
    let feed=Db::open_session(config,5,false)?;
    check_binlog_source(&feed)?;
    let row=feed.one("SHOW BINARY LOG STATUS")?.ok_or("no live binlog")?;
    if row.len()<2{return Err("invalid binlog status".into());}
    let pos=number(&row[1])?;
    // Take the cursor FIRST, then reconcile. Anything committed after the cursor
    // is also covered by the stream, including a write in this setup window.
    let s=owner.upgrade().ok_or("control stopped")?;
    let reader=Db::open(&s.db)?;
    if source_uuid(&feed)?!=source_uuid(&reader)?{return Err("binlog and authority reads reached different MySQL servers".into());}
    verified_head_with_lock(&s,&reader,true).map_err(fault_text)?;
    feed.exec("SET @master_heartbeat_period=1000000000, @master_binlog_checksum=@@global.binlog_checksum")?;
    let mut stream=Binlog::open(&feed,&row[0],pos,id)?;
    drop(s);
    let mut ready=false;
    loop {
        let policy_commit=stream.next(&config.database)?;
        let Some(s)=owner.upgrade()else{return Ok(());};
        if !ready{
            s.notify.sessions.fetch_add(1,Ordering::Relaxed);
            s.notify.connected.store(true,Ordering::Release);
            ready=true;
        }
        if policy_commit {
            // A locking read cannot race ahead of the transaction making the
            // revision visible in InnoDB after writing its binlog commit record.
            verified_head_with_lock(&s,&reader,true).map_err(fault_text)?;
            s.notify.policy_commits.fetch_add(1,Ordering::Relaxed);
        }
    }
}
fn start_binlog(s:&Arc<Control>,conf:Config,id:u32)->Result<(),String>{
    let owner=Arc::downgrade(s);
    std::thread::Builder::new().name("policy-binlog".into()).spawn(move||{
        let mut backoff=Duration::from_millis(50);
        loop{
            let err=follow_binlog(&owner,&conf,id);
            let Some(s)=owner.upgrade()else{break;};
            if s.notify.connected.swap(false,Ordering::AcqRel){backoff=Duration::from_millis(50);}
            if let Err(e)=err{eprintln!("policy binlog reconnecting: {e}");}
            drop(s);
            std::thread::sleep(backoff);
            backoff=(backoff*2).min(Duration::from_secs(2));
        }
    }).map(|_|()).map_err(|e|e.to_string())
}

fn control_log_route(path: &str) -> Route {
    let quiet = &[
        "/v1/head",
        "/v1/events",
        "/v1/ack",
        "/v1/node-status"
    ];
    if let Some(&route) = quiet.iter().find(|&&route| path == route) {
        return Route::quiet(route);
    }
    if path.strip_prefix("/v1/releases/").is_some_and(|id| !id.is_empty() && !id.contains('/')) {
        return Route::named("/v1/releases/{revision}");
    }
    let routes = &[
        "/v1/bootstrap",
        "/v1/sync-status",
        "/v1/changes",
        "/v1/nodes",
        "/v1/policies",
        "/v1/identities",
        "/v1/relations"
    ];
    routes.iter().find(|&&route| path == route).map_or(Route::unmatched(), |route| Route::named(route))
}

pub(crate) fn serve(addr:&str)->Result<(),String>{
    let mut startup=crate::startup::Startup::new("acloud-iam-api");
    startup.phase("config");
    let address:SocketAddr=addr.to_socket_addrs().map_err(|_|"invalid control-plane address")?
        .find(|a|a.ip().is_loopback()).ok_or("control plane listener must be loopback; use a trusted internal proxy for remote traffic")?;
    let cluster=env::var("POLICY_CLUSTER_ID").ok().filter(|s|valid_label(s)).ok_or("invalid POLICY_CLUSTER_ID")?;
    let admin=token("POLICY_ADMIN_TOKEN").ok_or("invalid POLICY_ADMIN_TOKEN")?;
    let sync=token("POLICY_SYNC_TOKEN").ok_or("invalid POLICY_SYNC_TOKEN")?;
    if sync==admin{return Err("control-plane administrator and replication tokens must differ".into());}
    let head_token=if env::var_os("POLICY_HEAD_TOKEN").is_some(){
        let t=token("POLICY_HEAD_TOKEN").ok_or("invalid POLICY_HEAD_TOKEN")?;
        if t==sync||t==admin{return Err("head-only credential must differ from admin and replication credentials".into());}
        Some(t)
    }else{None};
    let targets=match env::var_os("POLICY_TARGET_NODES"){
        Some(raw)=>release_targets(raw.to_str().ok_or("POLICY_TARGET_NODES must be valid UTF-8")?)?,
        None=>BTreeSet::new(),
    };
    let node_stale_secs=setting("POLICY_NODE_STALE_SECONDS",6,1,86_400)?;
    startup.phase("mysql_config");
    let db=Config::load()?;
    let notify=NotifyMode::load(&db)?;
    startup.phase("mysql_connect");
    let c=Db::open(&db)?;
    startup.phase("policy_authority");
    if matches!(notify, NotifyMode::Binlog{..}) { check_binlog_source(&c)?; }
    let (registry,rev)=open_authority(&c,&cluster)?;
    drop(c);
    let (wake,_)=watch::channel(rev);
    let s=Arc::new(Control{db,registry,cluster,admin,sync,head_token,targets,node_stale_secs,wake,notify:NotifyStatus::new(&notify)});
    startup.phase("runtime");
    let workers=setting("POLICY_CONTROL_WORKERS",4,1,64)?;
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(workers as usize)
        .max_blocking_threads(64).build().map_err(|e|e.to_string())?.block_on(async {
            startup.phase("listener");
            let listener=tokio::net::TcpListener::bind(address).await.map_err(|e|e.to_string())?;
            startup.phase("notification_worker");
            match notify {
                NotifyMode::Binlog{db, id}=>start_binlog(&s, db, id)?,
                // Explicit migration/rollback mode, never an automatic fallback.
                NotifyMode::Poll=>{
                    let watch=Arc::downgrade(&s);
                    tokio::spawn(async move {
                        loop {
                            time::sleep(Duration::from_millis(500)).await;
                            let Some(s)=watch.upgrade() else {break;};
                            let _=db_job(s,|s,db|verified_head(s,db)).await;
                        }
                    });
                }
            }
            startup.listening(address);
            let router=Router::new().route("/v1/head",get(on_head)).route("/v1/bootstrap",get(on_bootstrap))
                .route("/v1/sync-status",get(on_sync_status)).route("/v1/events",get(on_events)).route("/v1/changes",post(on_changes))
                .route("/v1/ack",post(on_ack)).route("/v1/node-status",post(on_node_status)).route("/v1/nodes",get(on_nodes))
                .route("/v1/releases/{revision}",get(on_release)).route("/v1/policies",get(on_policies))
                .route("/v1/identities",get(on_identities)).route("/v1/relations",get(on_relations))
                .layer(axum::middleware::from_fn_with_state(s.clone(),account_authority))
                .layer(axum::middleware::from_fn_with_state(AccessLog::new("acloud-iam-api", control_log_route), access))
                .with_state(s);
            axum::serve(listener,router).await.map_err(|e|e.to_string())
        })
}

#[cfg(test)] mod tests{
    use super::*;
    #[test] fn safe_catalog_queries(){
        let q=catalog_query(Some("kind=user&limit=3&after=arn%3Aaws%3Aiam%3A%3A111111111111%3Auser%2Falice"),true).unwrap();
        assert_eq!(q.after.as_deref(),Some("arn:aws:iam::111111111111:user/alice"));
        assert_eq!(q.kind,Some(IdentityKind::User));
        assert_eq!(q.limit,3);
        assert_eq!(catalog_query(Some("id=%E4%BE%8B+%2B"),false).unwrap().id.as_deref(),Some("例 +"));
        for query in ["id=x&after=y","id=x&limit=0","limit=101","id=x&id=y","after=%FF","id=%00","after=%3","unknown=1","kind=user"] {
            assert!(catalog_query(Some(query),false).is_none(),"{query}");
        }
        assert!(catalog_query(None,true).is_none());
        assert!(catalog_query(Some("kind=service"),true).is_none());
    }
    #[test] fn sql_payloads_are_binary_encoded(){
        assert_eq!(bin(b"\0'\\\xff"),"X'00275cff'");
        assert_eq!(bin(""),"X''");
        assert!(valid_label("edge-1.dev"));
        assert!(!valid_label("edge\r\n1"));
        assert_eq!(follow("after=9&wait_ms=20000"),Some((9,20000)));
        assert_eq!(follow("after=9&after=8"),None);
        assert_eq!(follow("after=%39"),None);
        assert_eq!(follow("after=9"),Some((9,0)));
    }
    #[test] fn release_target_config_and_status(){
        assert_eq!(release_targets("  ").unwrap(),BTreeSet::new());
        assert_eq!(release_targets(" b, a ").unwrap(),BTreeSet::from(["a".to_owned(),"b".to_owned()]));
        assert!(release_targets("a, b, a").is_err());
        assert!(release_targets("a, ,b").is_err());
        assert!(release_targets("a,").is_err());
        assert!(release_targets("a, b/c").is_err());
        assert_eq!(release_status(0,0),"untracked");
        assert_eq!(release_status(2,0),"pending");
        assert_eq!(release_status(2,1),"pending");
        assert_eq!(release_status(2,2),"applied");
    }
    #[test] fn observation_reports_live_and_retains_expired_samples(){
        assert_eq!(sync_status(None,true,5),"unknown");
        assert_eq!(sync_status(Some(6),true,5),"in_sync");
        assert_eq!(sync_status(Some(5),true,5),"in_sync");
        assert_eq!(sync_status(Some(4),true,5),"behind");
        assert_eq!(sync_status(Some(6),false,5),"unknown");
        let row=|r:&str,t:&str,f:&str|vec![r.as_bytes().to_vec(),t.as_bytes().to_vec(),f.as_bytes().to_vec()];
        let recent=observation(&row("5","1234567","1"),5).unwrap();
        assert_eq!(recent.last_seen_at.as_deref(),Some("1970-01-01T00:00:01.234567Z"));
        let aged=observation(&row("5","1234567","0"),5).unwrap();
        assert_eq!(aged.last_reported_revision,Some(5));
        assert_eq!(aged.sync_status,"unknown");
    }
    #[test] fn identity_and_old_policy_events_are_compatible(){
        let h=br#"{"revision":1,"actions":{"docs:Get":{"resource_types":{"object":"*"},"required_types":["object"]}}}"#;
        let registry=Snapshot::load(Cursor::new(h)).unwrap();
        let original=br#"{"operation_id":"old","expected_revision":1,"changes":[{"op":"delete","id":"old-policy"}]}"#;
        let p:Update=serde_json::from_slice(original).unwrap();
        assert_eq!(serde_json::to_vec(&p).unwrap(),original);
        assert!(validate(&p,&registry).unwrap().is_empty());
        let users=br#"{"operation_id":"new","expected_revision":2,"identity_changes":[{"op":"put","kind":"user","id":"arn:aws:iam::111111111111:user/alice","value":{"account":"111111111111","groups":["dev"]}},{"op":"put","kind":"group","id":"dev","value":{"roles":[]}}]}"#;
        let u:Update=serde_json::from_slice(users).unwrap();
        assert_eq!(validate(&u,&registry).unwrap().len(),2);
        assert!(u.changes.is_empty());
        let empty:Update=serde_json::from_str(r#"{"operation_id":"empty","expected_revision":2}"#).unwrap();
        assert!(matches!(validate(&empty,&registry),Err(Fault::Invalid(_))));
    }
    #[test] fn publication_uses_runtime_validation(){
        let h=br#"{"revision":1,"actions":{"docs:Get":{"resource_types":{"object":"*"},"required_types":["object"]}}}"#;
        let registry=Snapshot::load(Cursor::new(h)).unwrap();
        let valid=json!({"operation_id":"put","expected_revision":1,"changes":[{"id":"z","op":"put","kind":"identity","scope":"s","policy":
            {"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"docs:Get","Resource":"*"}}}]});
        let mut invalid=valid.clone();
        invalid["changes"][0]["policy"]["Statement"]["Condition"]=json!({"not-an-operator":{"x":"test"}});
        assert!(validate(&serde_json::from_value(valid).unwrap(),&registry).is_ok());
        assert!(matches!(validate(&serde_json::from_value(invalid).unwrap(),&registry),Err(Fault::Invalid(_))));
        let duplicate=br#"{"operation_id":"x","expected_revision":1,"changes":[{"id":"z","op":"put","kind":"identity","scope":"s","policy":{
            "Version":"2012-10-17","Statement":{"Effect":"Allow","Effect":"Deny","Action":"docs:Get","Resource":"*"}}}]}"#;
        assert!(matches!(validate(&serde_json::from_slice(duplicate).unwrap(),&registry),Err(Fault::Invalid(_))));
    }
}
