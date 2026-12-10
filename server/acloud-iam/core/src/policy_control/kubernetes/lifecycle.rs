//! Product-local workspace generation fence used by every inventory mutation.
use super::{bad,bin,conflict,number,reply,unavailable,utf8,App,Db,R};
use axum::{body::to_bytes,extract::{Request,State},http::{header,StatusCode},response::Response};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

#[derive(Clone,Debug,Deserialize,PartialEq,Eq,PartialOrd,Ord)]
#[serde(deny_unknown_fields)]
struct WorkspaceGeneration {scope:String,owner:String}
#[derive(Deserialize)]
#[serde(rename_all="snake_case")]
enum Operation {Seal,Reopen}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestBody {operation:Operation,operation_id:String,scopes:Vec<WorkspaceGeneration>}

// A slug/path alone is not an identity: scope recreation gets a new owner ID.
pub(super) fn valid_scope_owner(scope:&str,owner:&str)->bool{
    let parts:Vec<_>=scope.split('/').collect();
    let name=|s:&str|!s.is_empty()&&s.bytes().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||matches!(c,b'_'|b'-'));
    scope.len()<=140&&owner.bytes().next().is_some_and(|c|c.is_ascii_digit()&&c!=b'0')
        &&owner.bytes().all(|c|c.is_ascii_digit())
        &&match parts.as_slice(){
            ["a",account]=>name(account)&&owner.len()==12,
            ["a",account,project]=>name(account)&&name(project)&&matches!(owner.len(),16|18),
            _=>false,
        }
}
pub(super) fn account_path(scope:&str)->Option<&str>{
    let mut values=scope.match_indices('/');
    values.next()?;
    Some(values.next().map_or(scope,|(i,_)|&scope[..i]))
}
fn lock(db:&Db,scope:&str,owner:&str)->R<(bool,Option<String>)>{
    let (scope,owner)=(bin(scope),bin(owner));
    db.exec(&format!("INSERT INTO kubernetes_scope_lifecycle(scope,owner) VALUES ({scope},{owner}) ON DUPLICATE KEY UPDATE scope=scope"))?;
    let row=db.one(&format!("SELECT sealed,COALESCE(operation_id,'') FROM kubernetes_scope_lifecycle
        WHERE scope={scope} AND owner={owner} FOR UPDATE"))?.ok_or_else(unavailable)?;
    let [sealed,operation]:[Vec<u8>;2]=row.try_into().map_err(|_|unavailable())?;
    let operation=utf8(&operation)?;
    Ok((number(&sealed)?!=0,(!operation.is_empty()).then(||operation.to_owned())))
}
// Mutations lock the workspace first, then the cluster and any node row.
pub(super) fn require_open(db:&Db,scope:&str,owner:&str)->R<()>{
    if !valid_scope_owner(scope,owner){return Err(unavailable());}
    if lock(db,scope,owner)?.0{return Err(conflict());}
    Ok(())
}
fn transition(db:&Db,request:RequestBody)->R<(StatusCode,&'static str)>{
    #[derive(Debug)]
    enum Stop{Service(super::Error),Occupied,Conflict,Cancelled}
    impl From<String> for Stop {fn from(error:String)->Self{Self::Service(error.into())}}
    impl From<super::Error> for Stop {fn from(error:super::Error)->Self{Self::Service(error)}}
    let result=db.committed(||->Result<(StatusCode,&'static str),Stop>{
        let mut slots=Vec::new();
        for row in request.scopes{
            let (sealed,op)=lock(db,&row.scope,&row.owner)?;
            slots.push((row,sealed,op));
        }
        let op=bin(&request.operation_id);
        // Occupancy/conflict exits roll the whole multi-scope operation back.
        for (row,sealed,prior) in &slots{
            if !matches!(request.operation,Operation::Seal){continue;}
            let (scope,owner)=(bin(&row.scope),bin(&row.owner));
            if db.one(&format!("SELECT 1 FROM kubernetes_scope_cancellation
                WHERE scope={scope} AND owner={owner} AND operation_id={op}"))?.is_some(){return Err(Stop::Cancelled);}
            if *sealed&&prior.as_deref()!=Some(request.operation_id.as_str()){return Err(Stop::Conflict);}
            if db.one(&format!("SELECT 1 FROM kubernetes_cluster_directory
                WHERE scope={scope} AND scope_owner={owner} AND deleted=0 LIMIT 1"))?.is_some(){return Err(Stop::Occupied);}
        }
        let mut other_seal=false;
        for (row,sealed,prior) in slots{
            let (scope,owner)=(bin(&row.scope),bin(&row.owner));
            match request.operation {
                Operation::Seal=>db.exec(&format!("UPDATE kubernetes_scope_lifecycle SET sealed=1,operation_id={op}
                    WHERE scope={scope} AND owner={owner}"))?,
                Operation::Reopen=>{
                    // Write cancellation even if Seal has not arrived, but
                    // never clear a seal owned by another attempt.
                    db.exec(&format!("INSERT INTO kubernetes_scope_cancellation(scope,owner,operation_id)
                        VALUES ({scope},{owner},{op}) ON DUPLICATE KEY UPDATE operation_id=operation_id"))?;
                    if prior.as_deref()==Some(request.operation_id.as_str()){
                        db.exec(&format!("UPDATE kubernetes_scope_lifecycle SET sealed=0,operation_id=NULL
                            WHERE scope={scope} AND owner={owner}"))?;
                    }else if sealed{other_seal=true;}
                }
            }
        }
        Ok(match request.operation{
            Operation::Seal=>(StatusCode::OK,"sealed"),
            Operation::Reopen if other_seal=>(StatusCode::CONFLICT,"conflict"),
            Operation::Reopen=>(StatusCode::OK,"open"),
        })
    });
    match result{
        Ok(status)=>Ok(status),
        Err(Stop::Occupied)=>Ok((StatusCode::CONFLICT,"occupied")),
        Err(Stop::Conflict)=>Ok((StatusCode::CONFLICT,"conflict")),
        Err(Stop::Cancelled)=>Ok((StatusCode::CONFLICT,"cancelled")),
        Err(Stop::Service(error))=>Err(error),
    }
}
pub(super) async fn handle(State(app):State<Arc<App>>,request:Request)->R<Response>{
    let headers=request.headers();
    if headers.get_all(header::AUTHORIZATION).iter().count()!=1||!crate::authentic(headers,&app.lifecycle_token){
        return Ok(reply(StatusCode::UNAUTHORIZED,json!({"error":"invalid service credential"})));
    }
    if headers.get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok()).and_then(|v|v.split(';').next())!=Some("application/json"){
        return Err(bad("需要 application/json"));
    }
    let raw=to_bytes(request.into_body(),4096).await.map_err(|_|bad("请求体无效"))?;
    let mut body:RequestBody=serde_json::from_slice(&raw).map_err(|_|bad("工作区更新请求无效"))?;
    if !(1..=128).contains(&body.operation_id.len())
        ||!body.operation_id.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'_'|b'-'))
        ||!(1..=2).contains(&body.scopes.len())
        ||body.scopes.iter().any(|row|!valid_scope_owner(&row.scope,&row.owner)){
        return Err(bad("工作区更新字段无效"));
    }
    body.scopes.sort_unstable();
    if body.scopes.windows(2).any(|w|w[0].scope==w[1].scope){return Err(bad("工作区重复"));}
    let config=app.config.clone();
    let (code,status)=tokio::task::spawn_blocking(move||transition(&Db::open(&config)?,body))
        .await.map_err(|_|unavailable())??;
    Ok(reply(code,json!({"status":status})))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn workspace_generations_and_account_paths_are_exact(){
        assert!(valid_scope_owner("a/test","100000000000"));
        assert!(valid_scope_owner("a/test/default","1000000000000000"));
        assert!(!valid_scope_owner("a/test/default","100000000000"));
        assert!(!valid_scope_owner("a/test/default","0000000000000000"));
        assert!(!valid_scope_owner("a/test/default/nested","1000000000000000"));
        assert!(!valid_scope_owner("a/test//","1000000000000000"));
        assert_eq!(account_path("a/test/default"),Some("a/test"));
        assert_eq!(account_path("a/test"),Some("a/test"));
    }
}
