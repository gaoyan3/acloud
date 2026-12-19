//! Account owns passwords. IAM receives only the stable identity ID.
use super::{error, App};
use crate::policy_control::{
    bin,
    scoped::{name, slug},
    utf8, Db,
};
use argon2::{
    password_hash::{PasswordHash, PasswordVerifier},
    Argon2,
};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;
use std::sync::Arc;

const MAX_BODY: usize = 16 * 1024;
// An unrelated random fixture PHC equalizes unknown-user verification work.
const DUMMY_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$nqbCVUyVJFD98u7iIOejuw$Va+Ebeo8cfLDMTARJqqnQ9ARomyKwlX7ACNf7xnKhPI";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    username: String,
    password: String,
}

fn unavailable() -> Response {
    error(StatusCode::SERVICE_UNAVAILABLE, "身份数据库暂不可用")
}

fn unauthorized() -> Response {
    error(StatusCode::UNAUTHORIZED, "用户名或密码错误")
}

fn identity(status: StatusCode, id: String) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(json!({"id":id}))).into_response()
}

fn password_matches(password: &str, phc: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|hash| {
        Argon2::default().verify_password(password.as_bytes(), &hash).is_ok()
    })
}

async fn internal_body<T: DeserializeOwned>(app: &App, req: Request) -> Result<T, Response> {
    let headers = req.headers();
    if headers.get_all(header::AUTHORIZATION).iter().count() != 1
        || !crate::authentic(headers, &app.iam_token)
    {
        return Err(error(StatusCode::FORBIDDEN, "需要 IAM 服务身份"));
    }
    if req.uri().query().is_some()
        || headers.get_all(header::CONTENT_TYPE).iter().count() != 1
        || !headers
            .get(header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            .is_some_and(|v| v.split(';').next() == Some("application/json"))
    {
        return Err(error(StatusCode::BAD_REQUEST, "需要 application/json"));
    }
    let bytes = to_bytes(req.into_body(), MAX_BODY)
        .await
        .map_err(|_| error(StatusCode::BAD_REQUEST, "请求体无效"))?;
    serde_json::from_slice(&bytes).map_err(|_| error(StatusCode::BAD_REQUEST, "请求体无效"))
}

pub(super) async fn verify(State(app): State<Arc<App>>, req: Request) -> Response {
    let input: Login = match internal_body(&app, req).await {
        Ok(input) => input,
        Err(response) => return response,
    };
    if !slug(&input.username) || input.password.len() > 1024 {
        return unauthorized();
    }
    let Ok(permit) = app.db_work.clone().try_acquire_owned() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "登录暂时繁忙");
    };
    match tokio::task::spawn_blocking(move || {
        // Preserve the bound if an HTTP caller drops or times out.
        let _permit = permit;
        let row = {
            let db = Db::open(&app.db)?;
            db.one(&format!(
                "SELECT u.id,u.password_hash FROM scoped_user_login l \
                 JOIN scoped_user u ON u.id=l.user_id WHERE l.username={}",
                bin(&input.username)
            ))?
        };
        let hash = row.as_ref().map(|r| utf8(&r[1])).transpose()?.unwrap_or(DUMMY_HASH);
        if password_matches(&input.password, hash) {
            return row.map(|r| utf8(&r[0]).map(str::to_owned)).transpose();
        }
        Ok(None)
    }).await {
        Ok(Ok(Some(id))) => identity(StatusCode::OK, id),
        Ok(Ok(None)) => unauthorized(),
        // A backend error can contain values from the query. Do not log it.
        Ok(Err(_)) | Err(_) => unavailable(),
    }
}

pub(super) async fn health(State(app): State<Arc<App>>) -> Response {
    let Ok(permit) = app.db_work.clone().try_acquire_owned() else {
        return unavailable();
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let status = match Db::open(&app.db) {
            Err(_) => 2,
            Ok(db) => match db.one(
            "SELECT u.id,u.name,u.password_hash,l.username,d.description,d.email,d.phone FROM scoped_user u \
             JOIN scoped_user_login l ON l.user_id=u.id \
             LEFT JOIN scoped_person_details d ON d.user_id=u.id LIMIT 0",
            ) {
                Ok(_) => 1,
                Err(_) => 3,
            },
        };
        let prior = app.db_health.swap(status, std::sync::atomic::Ordering::Relaxed);
        if prior != status {
            let (phase, state) = match status {
                1 => ("mysql_health","ok"),
                2 => ("mysql_connect","failed"),
                _ => ("mysql_schema","failed"),
            };
            eprintln!("{}", json!({"event":"dependency_health","service":"acloud-account-server",
                                  "phase":phase,"status":state}));
        }
        status == 1
    }).await {
        Ok(true) => Json(json!({"status":"ok"})).into_response(),
        Ok(false) | Err(_) => unavailable(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewIdentity {
    id: String,
    username: String,
    display_name: String,
    password: String,
    description: String,
    email: String,
    phone: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityUpdate {
    id: String,
    display_name: String,
    description: String,
    email: String,
    phone: String,
}

struct Profile<'a> {
    display_name: &'a str,
    description: &'a str,
    email: &'a str,
    phone: &'a str,
}

impl<'a> Profile<'a> {
    fn validate(display_name: &'a str, description: &'a str, email: &'a str, phone: &'a str) -> Option<Self> {
        let (display_name, email, phone) = (display_name.trim(), email.trim(), phone.trim());
        if !name(display_name)
            || description.chars().count() > 500
            || description.chars().any(|c| c.is_control() && c != '\n' && c != '\r')
            || (!email.is_empty()
                && (email.len() > 254
                    || email.chars().any(|c| c.is_whitespace() || c.is_control())
                    || !email.split_once('@').is_some_and(|(local, host)|
                        !local.is_empty() && !host.is_empty() && !host.contains('@'))))
            || (!phone.is_empty()
                && (phone.len() > 40
                    || !phone.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'+' | b' ' | b'-' | b'(' | b')'))
                    || !phone.bytes().any(|b| b.is_ascii_digit())))
        {
            return None;
        }
        Some(Self { display_name, description: description.trim(), email, phone })
    }

    fn save(&self, db: &Db, id: &str) -> Result<(), String> {
        let (id, description, email, phone) = (bin(id), bin(self.description), bin(self.email), bin(self.phone));
        db.exec(&format!(
            "INSERT INTO scoped_person_details (user_id,description,email,phone) VALUES ({id},{description},{email},{phone}) \
             ON DUPLICATE KEY UPDATE description={description},email={email},phone={phone}"
        ))
    }
}

enum WriteResult {
    Created(String),
    Existing(String),
    Conflict,
    Missing,
    Invalid,
}

fn write_reply(result: Result<Result<WriteResult, String>, tokio::task::JoinError>) -> Response {
    match result {
        Ok(Ok(WriteResult::Created(id))) => identity(StatusCode::CREATED, id),
        Ok(Ok(WriteResult::Existing(id))) => identity(StatusCode::OK, id),
        Ok(Ok(WriteResult::Conflict)) => error(StatusCode::CONFLICT, "身份已存在，数据不一致"),
        Ok(Ok(WriteResult::Missing)) => error(StatusCode::NOT_FOUND, "身份不存在"),
        Ok(Ok(WriteResult::Invalid)) => error(StatusCode::BAD_REQUEST, "身份资料无效"),
        Ok(Err(_)) | Err(_) => unavailable(),
    }
}

fn check_replay(db: &Db, input: &NewIdentity, profile: &Profile<'_>) -> Result<Option<WriteResult>, String> {
    if let Some(row) = db.one(&format!(
        "SELECT u.id,u.name,u.password_hash,COALESCE(d.description,''),COALESCE(d.email,''),COALESCE(d.phone,'') \
         FROM scoped_user_login l JOIN scoped_user u ON u.id=l.user_id \
         LEFT JOIN scoped_person_details d ON d.user_id=u.id WHERE l.username={}",
        bin(&input.username)
    ))? {
        if row[0] != input.id.as_bytes()
            && db.one(&format!("SELECT id FROM scoped_user WHERE id={}", bin(&input.id)))?.is_some()
        {
            return Ok(Some(WriteResult::Conflict));
        }
        let same_profile = row[1] == profile.display_name.as_bytes()
            && row[3] == profile.description.as_bytes()
            && row[4] == profile.email.as_bytes()
            && row[5] == profile.phone.as_bytes();
        if same_profile && password_matches(&input.password, utf8(&row[2])?) {
            return Ok(Some(WriteResult::Existing(utf8(&row[0])?.to_owned())));
        }
        return Ok(Some(WriteResult::Conflict));
    }
    if db.one(&format!("SELECT id FROM scoped_user WHERE id={}", bin(&input.id)))?.is_some() {
        return Ok(Some(WriteResult::Conflict));
    }
    Ok(None)
}

pub(super) async fn create(State(app): State<Arc<App>>, req: Request) -> Response {
    let input: NewIdentity = match internal_body(&app, req).await {
        Ok(input) => input,
        Err(response) => return response,
    };
    let Ok(permit) = app.db_work.clone().try_acquire_owned() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "身份服务暂时繁忙");
    };
    write_reply(tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let Some(profile) = Profile::validate(&input.display_name, &input.description, &input.email, &input.phone)
        else { return Ok(WriteResult::Invalid) };
        if !slug(&input.id) || !slug(&input.username)
            || input.password.trim().is_empty() || input.password.len() > 1024
        {
            return Ok(WriteResult::Invalid);
        }
        let db = Db::open(&app.db)?;
        if let Some(result) = check_replay(&db, &input, &profile)? {
            return Ok(result);
        }
        let hash = crate::password_hash::encode(&input.password)?;
        // Unique keys serialize concurrent writes. Do not take a locking read
        // on the username table; its runtime grants intentionally forbid UPDATE.
        let attempt = db.committed(|| {
            if let Some(result) = check_replay(&db, &input, &profile)? {
                return Ok(result);
            }
            let id = bin(&input.id);
            db.exec(&format!(
                "INSERT INTO scoped_user (id,name,password_hash) VALUES ({id},{},{})",
                bin(profile.display_name), bin(hash)
            ))?;
            db.exec(&format!(
                "INSERT INTO scoped_user_login (user_id,username) VALUES ({id},{})", bin(&input.username)
            ))?;
            profile.save(&db, &input.id)?;
            Ok(WriteResult::Created(input.id.clone()))
        });
        match attempt {
            Ok(result) => Ok(result),
            // A concurrent uniqueness claim can win after our snapshot read.
            // Only return an existing identity after exact replay validation.
            Err(e) => check_replay(&db, &input, &profile)?.ok_or(e),
        }
    }).await)
}

pub(super) async fn update(State(app): State<Arc<App>>, req: Request) -> Response {
    let input: IdentityUpdate = match internal_body(&app, req).await {
        Ok(input) => input,
        Err(response) => return response,
    };
    let Ok(permit) = app.db_work.clone().try_acquire_owned() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "身份服务暂时繁忙");
    };
    write_reply(tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let Some(profile) = Profile::validate(&input.display_name, &input.description, &input.email, &input.phone)
        else { return Ok(WriteResult::Invalid) };
        if !slug(&input.id) {
            return Ok(WriteResult::Invalid);
        }
        let db = Db::open(&app.db)?;
        db.committed(|| {
            let id = bin(&input.id);
            if db.one(&format!("SELECT id FROM scoped_user WHERE id={id} FOR UPDATE"))?.is_none() {
                return Ok(WriteResult::Missing);
            }
            db.exec(&format!("UPDATE scoped_user SET name={} WHERE id={id}", bin(profile.display_name)))?;
            profile.save(&db, &input.id)?;
            Ok(WriteResult::Existing(input.id.clone()))
        })
    }).await)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordReset {
    id:String,
    operation_id:String,
    password:String,
}

impl PasswordReset {
    fn valid(&self)->bool{
        slug(&self.id)&&self.operation_id.len()==32
            &&self.operation_id.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))
            &&self.password.len()<=1024&&!self.password.trim().is_empty()
            &&self.password.chars().take(12).count()==12
    }
}

enum ResetResult { Created, Replay, Missing, Conflict }

pub(super) async fn reset_password(State(app):State<Arc<App>>,req:Request)->Response{
    // This internal step intentionally does not manage IAM sessions. An IAM
    // orchestrator must hold login and revoke old sessions before invoking it.
    let input:PasswordReset=match internal_body(&app,req).await{
        Ok(input)=>input,
        Err(reply)=>return reply,
    };
    if !input.valid(){return error(StatusCode::BAD_REQUEST,"密码重置请求无效");}
    let Ok(permit)=app.db_work.clone().try_acquire_owned() else{
        return error(StatusCode::TOO_MANY_REQUESTS,"身份服务暂时繁忙");
    };
    let outcome=tokio::task::spawn_blocking(move||->Result<(ResetResult,String,String),String>{
        let _permit=permit;
        let db=Db::open_session(&app.db,3,true)?;
        let user=bin(&input.id);
        let op=bin(&input.operation_id);
        let result=db.committed(||->Result<ResetResult,String>{
            // Serializes credential mutation for this user. A loser racing a
            // globally duplicate operation ID rolls back on the unique key.
            let Some(row)=db.one(&format!("SELECT password_hash FROM scoped_user WHERE id={user} FOR UPDATE"))?
                else{return Ok(ResetResult::Missing);};
            let current=utf8(&row[0])?;
            if let Some(receipt)=db.one(&format!(
                "SELECT user_id FROM scoped_password_reset_receipt WHERE operation_id={op}"))?{
                if receipt[0]!=input.id.as_bytes(){return Ok(ResetResult::Conflict);}
                let latest=db.one(&format!("SELECT operation_id FROM scoped_password_reset_receipt
                    WHERE user_id={user} ORDER BY receipt_order DESC LIMIT 1"))?;
                return Ok(if latest.is_some_and(|row|row[0]==input.operation_id.as_bytes())
                    &&password_matches(&input.password,current){
                    ResetResult::Replay
                }else{ResetResult::Conflict});
            }
            if password_matches(&input.password,current){return Ok(ResetResult::Conflict);}
            let hash=crate::password_hash::encode(&input.password)?;
            db.exec(&format!("UPDATE scoped_user SET password_hash={} WHERE id={user}",bin(hash)))?;
            db.exec(&format!("INSERT INTO scoped_password_reset_receipt(operation_id,user_id,committed_at)
                VALUES({op},{user},UTC_TIMESTAMP(6))"))?;
            Ok(ResetResult::Created)
        })?;
        Ok((result,input.id,input.operation_id))
    }).await;
    match outcome{
        Ok(Ok((result @ (ResetResult::Created|ResetResult::Replay),id,operation_id)))=>{
            let status=if matches!(result,ResetResult::Created){StatusCode::CREATED}else{StatusCode::OK};
            (status,[(header::CACHE_CONTROL,"no-store")],Json(json!({"id":id,"operation_id":operation_id}))).into_response()
        }
        Ok(Ok((ResetResult::Missing,_,_)))=>error(StatusCode::NOT_FOUND,"身份不存在"),
        Ok(Ok((ResetResult::Conflict,_,_)))=>error(StatusCode::CONFLICT,"密码重置操作冲突"),
        Ok(Err(_))|Err(_)=>unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_is_normalized_and_checked_before_storage() {
        let p = Profile::validate(" 示例用户 ", " 示例说明 ", " person@example.test ", " +1-555 ")
            .expect("valid profile");
        assert_eq!((p.display_name, p.description, p.email, p.phone),
                   ("示例用户", "示例说明", "person@example.test", "+1-555"));
        assert!(Profile::validate("示例用户", "", "not-an-email", "").is_none());
        assert!(Profile::validate("示例用户", "", "", "()+").is_none());
        assert!(Profile::validate("", "", "", "").is_none());
    }

    #[test]
    fn identity_requests_cannot_override_roles_or_supply_password_hashes() {
        let mut request = json!({
            "id": "u_fixture", "username": "fixture", "display_name": "Fixture",
            "password": "not-a-real-secret", "description": "", "email": "", "phone": ""
        });
        assert!(serde_json::from_value::<NewIdentity>(request.clone()).is_ok());
        request["platform_admin"] = json!(true);
        assert!(serde_json::from_value::<NewIdentity>(request.clone()).is_err());
        request.as_object_mut().unwrap().remove("platform_admin");
        request["password_hash"] = json!("pretend-hash");
        assert!(serde_json::from_value::<NewIdentity>(request).is_err());

        let update = json!({
            "id": "u_fixture", "display_name": "Fixture", "description": "",
            "email": "", "phone": "", "password": "not-a-real-secret"
        });
        assert!(serde_json::from_value::<IdentityUpdate>(update).is_err());
    }
}
