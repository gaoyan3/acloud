//! Verify DNS ownership for the trusted IAM control plane. This is a
//! read-only existence proof; IAM independently authorizes the grant.
use crate::{bad, in_dns_transaction, missing, reply, valid_id, App, Fault, R};
use acloud_iam_core::mysql_storage::{bin, Db};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, StatusCode},
    response::Response,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

pub(crate) const PATH: &str = "/internal/dns/grant-targets";
const MAX_ZONES: usize = 128;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Targets {
    scope: String,
    owner: String,
    ids: Vec<String>,
}

fn parse(body: &[u8]) -> R<Targets> {
    let invalid = || bad("DNS 授权范围参数无效");
    let mut targets: Targets = serde_json::from_slice(body).map_err(|_| invalid())?;
    if !matches!(targets.owner.len(), 16 | 18)
        || !crate::lifecycle::scope_key(&targets.scope, &targets.owner)
        || !(1..=MAX_ZONES).contains(&targets.ids.len())
        || targets.ids.iter().any(|id| !valid_id(id))
    {
        return Err(invalid());
    }
    targets.ids.sort_unstable();
    if targets.ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(invalid());
    }
    Ok(targets)
}

fn project_zones_exist(db: &Db, targets: &Targets) -> R<bool> {
    let ids = targets.ids.iter().map(|id| bin(id)).collect::<Vec<_>>().join(",");
    let mut records = db.rows(&format!(
        "SELECT id FROM acloud_dns_zone WHERE scope={} AND owner_id={} AND id IN ({ids}) ORDER BY id",
        bin(&targets.scope), bin(&targets.owner),
    ))?;
    for expected in &targets.ids {
        let Some(row) = records.next()? else { return Ok(false) };
        if row.len() != 1 || row[0] != expected.as_bytes() {
            return Ok(false);
        }
    }
    Ok(records.next()?.is_none())
}

pub(crate) async fn handle(State(app): State<Arc<App>>, req: Request) -> R<Response> {
    if !crate::lifecycle::authorized(req.headers(), &app.lifecycle_token) {
        return Err(Fault(StatusCode::UNAUTHORIZED, "需要 IAM 服务凭据"));
    }
    if req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next()) != Some("application/json")
    {
        return Err(bad("需要 application/json"));
    }
    let bytes = to_bytes(req.into_body(), 8192).await.map_err(|_| bad("请求体无效"))?;
    let targets = parse(&bytes)?;
    if !in_dns_transaction(&app, move |db| project_zones_exist(db, &targets)).await? {
        // Do not reveal which ID does not exist or belongs elsewhere.
        return Err(missing());
    }
    Ok(reply(StatusCode::OK, json!({"status":"verified"})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(owner: &str, ids: Vec<String>) -> Vec<u8> {
        serde_json::to_vec(&json!({"scope":"a/demo/prod","owner":owner,"ids":ids})).unwrap()
    }

    #[test]
    fn ownership_input_requires_a_project_generation_and_unique_ids() {
        let owner = "1234567890123456";
        let id = |n| format!("{n:032x}");
        let accepted = parse(&request(owner, vec![id(2), id(1)])).unwrap();
        assert_eq!(accepted.ids, [id(1), id(2)]);
        assert!(parse(&request(owner, (0..128).map(id).collect())).is_ok());
        for invalid in [vec![], vec![id(1), id(1)], vec!["noncanonical".into()], (0..129).map(id).collect()] {
            assert!(parse(&request(owner, invalid)).is_err());
        }
        assert!(parse(&request("123456789012", vec![id(1)])).is_err());
    }
}
