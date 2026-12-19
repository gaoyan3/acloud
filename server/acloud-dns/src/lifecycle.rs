//! IAM may seal an empty workspace before deleting it. The gate and the DNS
//! mutation it protects are on one local transaction, never a peer database.
use crate::{bad, conflict, in_dns_transaction, reply, App, Fault, R};
use acloud_iam_core::mysql_storage::{bin, Db};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, HeaderMap, StatusCode},
    response::Response,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use subtle::ConstantTimeEq;

pub(crate) const PATH: &str = "/internal/dns/workspace-lifecycle";

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct ScopeKey {
    scope:String,
    owner:String,
}

#[derive(Deserialize)]
#[serde(rename_all="snake_case")]
enum Operation {
    Seal,
    Reopen,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LifecycleRequest {
    operation:Operation,
    operation_id:String,
    scopes:Vec<ScopeKey>,
}

pub(crate) fn owner_id(owner:&str)->bool {
    matches!(owner.len(),12|16|18)
        && !owner.starts_with('0')
        && owner.bytes().all(|b|b.is_ascii_digit())
}

pub(crate) fn scope_key(scope:&str,owner:&str)->bool {
    let slug=|s:&str| !s.is_empty() && s.len()<=48
        && s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-'||b==b'_');
    let mut parts=scope.split('/');
    if parts.next()!=Some("a")||!parts.next().is_some_and(slug){return false;}
    if !owner_id(owner){return false;}
    match parts.next(){
        None=>owner.len()==12,
        Some(project)=>slug(project)&&matches!(owner.len(),16|18)&&parts.next().is_none(),
    }
}

fn parse(body:&[u8])->R<LifecycleRequest>{
    let mut request:LifecycleRequest=serde_json::from_slice(body).map_err(|_|bad("工作区生命周期请求无效"))?;
    let id=&request.operation_id;
    if !(1..=128).contains(&id.len())
        ||!id.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')
        ||!(1..=2).contains(&request.scopes.len())
        ||request.scopes.iter().any(|s|!scope_key(&s.scope,&s.owner)){
        return Err(bad("工作区生命周期请求无效"));
    }
    request.scopes.sort_unstable();
    if request.scopes.len()==2 {
        let (a,b)=(&request.scopes[0],&request.scopes[1]);
        if a.scope==b.scope||a.owner==b.owner{return Err(bad("工作区生命周期请求无效"));}
    }
    Ok(request)
}

pub(crate) fn load_token(key:&str)->Result<String,String>{
    std::env::var(key).ok()
        .filter(|s|(32..=256).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_graphic()))
        .ok_or_else(||format!("invalid or missing {key}"))
}

pub(crate) fn authorized(headers:&HeaderMap, token:&str)->bool{
    let mut credentials=headers.get_all(header::AUTHORIZATION).iter();
    let received=credentials.next().and_then(|s|s.to_str().ok()).and_then(|s|s.strip_prefix("Bearer "));
    credentials.next().is_none()
        && received.is_some_and(|s|bool::from(s.as_bytes().ct_eq(token.as_bytes())))
}

fn lock_scope(db:&Db,scope:&str,owner:&str)->R<Vec<u8>>{
    let (scope,owner)=(bin(scope),bin(owner));
    db.exec(&format!("INSERT INTO acloud_dns_scope_gate(scope,owner_id) VALUES ({scope},{owner}) ON DUPLICATE KEY UPDATE scope=scope"))?;
    let row=db.one(&format!("SELECT sealed_operation FROM acloud_dns_scope_gate WHERE scope={scope} AND owner_id={owner} FOR UPDATE"))?
        .ok_or_else(||"DNS workspace gate missing".to_owned())?;
    row.into_iter().next().ok_or_else(||"invalid DNS workspace gate row".to_owned().into())
}

pub(crate) fn require_open(db:&Db,scope:&str,owner:&str)->R<()> {
    if !scope_key(scope,owner){return Err(bad("DNS 工作区无效"));}
    if !lock_scope(db,scope,owner)?.is_empty(){return Err(conflict("工作区已关闭，不能修改 DNS"));}
    Ok(())
}

enum Outcome {
    Sealed,
    Occupied,
    Open,
    Conflict,
    Cancelled,
}

fn transition(db:&Db,req:&LifecycleRequest)->R<Outcome>{
    let mut states=Vec::with_capacity(req.scopes.len());
    for key in &req.scopes {
        states.push(lock_scope(db,&key.scope,&key.owner)?);
    }
    let id=req.operation_id.as_bytes();
    let operation=bin(id);
    if matches!(req.operation,Operation::Reopen){
        let mut other_seal=false;
        for (key,state) in req.scopes.iter().zip(states){
            let (scope,owner)=(bin(&key.scope),bin(&key.owner));
            // A cancellation can arrive before a timed-out seal request.
            // Persist its tombstone while holding the same scope lock, and
            // never clear a different operation's seal.
            db.exec(&format!("INSERT INTO acloud_dns_scope_cancel(scope,owner_id,operation_id) VALUES ({scope},{owner},{operation}) ON DUPLICATE KEY UPDATE operation_id=operation_id"))?;
            if state.as_slice()==id {
                db.exec(&format!("UPDATE acloud_dns_scope_gate SET sealed_operation=X'' WHERE scope={scope} AND owner_id={owner}"))?;
            } else if !state.is_empty(){
                other_seal=true;
            }
        }
        return Ok(if other_seal{Outcome::Conflict}else{Outcome::Open});
    }

    for key in &req.scopes{
        let (scope,owner)=(bin(&key.scope),bin(&key.owner));
        if db.one(&format!("SELECT 1 FROM acloud_dns_scope_cancel WHERE scope={scope} AND owner_id={owner} AND operation_id={operation}"))?.is_some(){
            return Ok(Outcome::Cancelled);
        }
    }
    if states.iter().any(|s|!s.is_empty()&&s.as_slice()!=id){return Ok(Outcome::Conflict);}
    for key in &req.scopes{
        let (scope,owner)=(bin(&key.scope),bin(&key.owner));
        if db.one(&format!("SELECT id FROM acloud_dns_zone WHERE scope={scope} AND owner_id={owner} LIMIT 1"))?.is_some(){
            return Ok(Outcome::Occupied);
        }
    }
    for key in &req.scopes{
        let (scope,owner)=(bin(&key.scope),bin(&key.owner));
        db.exec(&format!("UPDATE acloud_dns_scope_gate SET sealed_operation={operation} WHERE scope={scope} AND owner_id={owner}"))?;
    }
    Ok(Outcome::Sealed)
}

pub(crate) async fn handle(State(app):State<Arc<App>>,req:Request)->R<Response>{
    if !authorized(req.headers(),&app.lifecycle_token){
        return Err(Fault(StatusCode::UNAUTHORIZED,"需要 IAM 服务凭据"));
    }
    if req.headers().get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok()).and_then(|s|s.split(';').next())!=Some("application/json"){
        return Err(bad("需要 application/json"));
    }
    let bytes=to_bytes(req.into_body(),4096).await.map_err(|_|bad("请求体无效"))?;
    let request=parse(&bytes)?;
    let outcome=in_dns_transaction(&app,move|db|transition(db,&request)).await?;
    let (code,status)=match outcome {
        Outcome::Sealed=>(StatusCode::OK,"sealed"),
        Outcome::Occupied=>(StatusCode::CONFLICT,"occupied"),
        Outcome::Open=>(StatusCode::OK,"open"),
        Outcome::Conflict=>(StatusCode::CONFLICT,"conflict"),
        Outcome::Cancelled=>(StatusCode::CONFLICT,"cancelled"),
    };
    Ok(reply(code,json!({"status":status})))
}

#[cfg(test)]
mod tests{
    use super::*;

    #[test]
    fn accepts_canonical_keys_in_any_order(){
        let request=parse(br#"{"operation":"seal","operation_id":"delete-7","scopes":[{"scope":"a/lab/default","owner":"1234567890123456"},{"scope":"a/lab","owner":"123456789012"}]}"#).unwrap();
        assert_eq!(request.scopes[0].scope,"a/lab");
        assert_eq!(request.scopes[1].scope,"a/lab/default");
    }

    #[test]
    fn rejects_invalid_scope_owner_or_operation(){
        assert!(!scope_key("a/lab","1234567890123456"));
        assert!(!scope_key("a/lab/default","123456789012"));
        assert!(!scope_key("a/lab/default/","1234567890123456"));
        assert!(!scope_key("a/Lab","123456789012"));
        assert!(parse(br#"{"operation":"seal","operation_id":"x.y","scopes":[{"scope":"a/lab","owner":"123456789012"}]}"#).is_err());
        assert!(parse(br#"{"operation":"seal","operation_id":"x","scopes":[{"scope":"a/lab","owner":"123456789012"},{"scope":"a/lab","owner":"223456789012"}]}"#).is_err());
    }
}
