//! Committed role-to-policy link deltas; not subject-to-role grant history.
use super::*;

pub(super) fn available(db: &Db) -> Result<bool, String> {
    let exists = db.one("SELECT 1 FROM information_schema.tables
        WHERE table_schema=DATABASE() AND table_name='scoped_role_policy_audit' LIMIT 1")?.is_some();
    if exists {
        db.one("SELECT revision,scope_id,role_id,role_arn,attached,detached
                FROM scoped_role_policy_audit LIMIT 0")?;
    }
    Ok(exists)
}

fn policy_refs<'a>(view: &Graph, ids: impl Iterator<Item = &'a String>) -> R<Vec<Value>> {
    ids.map(|id| {
        let (policy, _) = view.policies.get(id).ok_or_else(conflict)?;
        Ok(json!({"id":id,"arn":view.entry_arn(IamKind::Policy,policy)}))
    }).collect()
}

/// Call inside the same transaction as the link write and generic audit row.
/// Derive changes from persisted graphs rather than user-supplied payloads.
pub(super) fn record(db: &Db, before: &Graph, after: &Graph, role_id: &str) -> R<()> {
    let empty = BTreeSet::new();
    let old = before.role_policies.get(role_id).unwrap_or(&empty);
    let new = after.role_policies.get(role_id).unwrap_or(&empty);
    if old == new { return Ok(()); }

    let role = after.roles.get(role_id).ok_or_else(conflict)?;
    let role_arn = after.entry_arn(IamKind::Role, role).unwrap_or_default();
    let attached = json!(policy_refs(after, new.difference(old))?).to_string();
    let detached = json!(policy_refs(before, old.difference(new))?).to_string();
    db.exec(&format!(
        "INSERT INTO scoped_role_policy_audit (revision,scope_id,role_id,role_arn,attached,detached)
         VALUES ({},{},{},{},CONVERT({} USING utf8mb4),CONVERT({} USING utf8mb4))",
        after.revision, bin(&role.owner), bin(role_id), bin(role_arn), bin(attached), bin(detached)))?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    scope: String,
    role: String,
    active_role: Option<ActiveRole>,
    limit: usize,
    cursor: Option<String>,
    operation: Option<Operation>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Operation { Role, RolePolicies }

impl Operation {
    fn sql(self) -> &'static str {
        match self {
            Self::Role => " AND a.operation='role'",
            Self::RolePolicies => " AND a.operation='role_policies'",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PolicyRef {
    id: String,
    arn: Option<String>,
}

fn invalid_stored_event() -> Fault {
    Fault(StatusCode::SERVICE_UNAVAILABLE, "角色策略变更记录暂不可用")
}

fn scoped_refs(raw: &str, owner: &str, role_name: IamName<'_>) -> R<(Vec<PolicyRef>, bool)> {
    let refs: Vec<PolicyRef> = serde_json::from_str(raw).map_err(|_|invalid_stored_event())?;
    let mut omitted = false;
    let mut visible = Vec::new();
    for row in refs {
        let visible_scope = row.arn.as_deref().and_then(IamName::parse).is_some_and(|name|
            name.kind == IamKind::Policy && name.account == role_name.account &&
            name.project == role_name.project &&
            row.id.strip_prefix(owner).and_then(|path|path.strip_prefix('/')) == Some(name.id));
        if visible_scope && visible.len() < 100 {
            visible.push(row);
        } else {
            omitted = true;
        }
    }
    Ok((visible, omitted))
}

fn cursor_key(actor: &str, query: &Query, arn: &str) -> String {
    let mut context = vec![json!("role-policy-audit"),json!(actor),json!(query.scope),json!(query.role),json!(arn),
        json!(query.active_role.as_ref().map(|r|[&r.account,&r.role]))];
    // Preserve existing unfiltered continuations while separating filtered ones.
    if let Some(operation) = query.operation { context.push(json!(operation)); }
    crate::scoped_policy::fingerprint(json!(context).to_string().as_bytes())
}

pub(super) fn read(s: &App, actor: &str, q: Query) -> R<Value> {
    if !(1..=30).contains(&q.limit) { return Err(bad("每页数量必须为 1 到 30")); }
    let g = s.live.load_full();
    let role = g.roles.get(&q.role).filter(|r|r.owner == q.scope && g.access(actor, &r.owner))
        .ok_or_else(forbidden)?;
    let active = q.active_role.as_ref();
    if let Some(active) = active { g.selected_at(actor, active, &role.owner)?; }
    let arn = g.entry_arn(IamKind::Role, role).ok_or_else(forbidden)?;
    let role_name = IamName::parse(&arn).ok_or_else(forbidden)?;
    let role_target = Resource { id: arn.clone(), owner:q.scope.clone(), name:String::new(), resource_type:"role".into() };
    let history_target = Resource { resource_type:"iam-target".into(), ..role_target.clone() };
    let decisions = evaluate_scoped_many(&g, actor, &[
        ("iam:GetRole", &role_target), ("iam:ListRolePolicyAudit", &history_target)
    ], active)?;
    if decisions.contains(&Decision::Indeterminate) {
        return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定"));
    }
    if decisions.as_slice() != [Decision::Allow, Decision::Allow] { return Err(forbidden()); }

    let key = cursor_key(actor, &q, &arn);
    let before = q.cursor.as_deref().map(|value|grant_audit::decode_cursor(value,&key)).transpose()?;
    let db = Db::open(&s.db)?;
    let (stored_revision, mut rows) = db.read_only(|| {
        let current = revision(&db,false)?;
        let mut rows = Vec::new();
        if current == g.revision && s.role_policy_audit {
            let upper = before.map(|value|format!(" AND d.revision<{value}")).unwrap_or_default();
            let operation = q.operation.map(Operation::sql).unwrap_or_default();
            each(&db, &format!(
                "SELECT d.revision,a.actor,a.operation,CAST(UNIX_TIMESTAMP(a.created_at)*1000 AS UNSIGNED),d.attached,d.detached
                 FROM scoped_role_policy_audit d JOIN scoped_audit a ON a.revision=d.revision
                 WHERE d.scope_id={} AND d.role_id={} AND d.role_arn={}{upper}{operation}
                 ORDER BY d.revision DESC LIMIT {}",bin(&q.scope),bin(&q.role),bin(&arn),q.limit+1),
                 |row| {
                     let row: [String;6] = row.try_into().map_err(|_|"role policy audit row shape")?;
                     rows.push(row);
                     Ok(())
                 })?;
        }
        Ok((current, rows))
    })?;
    if stored_revision != g.revision || s.live.load().revision != g.revision { return Err(conflict()); }
    let more = rows.len() > q.limit;
    if more { rows.pop(); }
    let mut items = Vec::with_capacity(rows.len());
    let mut last = None;
    for [revision,actor,operation,created_at_ms,attached,detached] in rows {
        let revision = revision.parse::<u64>().map_err(|_|invalid_stored_event())?;
        let created_at_ms = created_at_ms.parse::<u64>().map_err(|_|invalid_stored_event())?;
        let (attached, a_omitted) = scoped_refs(&attached,&q.scope,role_name)?;
        let (detached, d_omitted) = scoped_refs(&detached,&q.scope,role_name)?;
        items.push(json!({"revision":revision,"actor":actor,"operation":operation,"created_at_ms":created_at_ms,
            "attached":attached,"detached":detached,"details_omitted":a_omitted||d_omitted}));
        last = Some(revision);
    }
    if s.live.load().revision != g.revision { return Err(conflict()); }
    let next_cursor = if more { last.map(|rev|URL_SAFE_NO_PAD.encode(json!([key,rev]).to_string())) } else { None };
    Ok(json!({"revision":g.revision,"available":s.role_policy_audit,"operation_filter_supported":true,"role":q.role,"role_arn":arn,
        "scope":q.scope,"items":items,"next_cursor":next_cursor}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_cursor_stays_compatible_and_is_bound_to_operation() {
        let mut query: Query = serde_json::from_value(json!({
            "scope":"a/default","role":"a/default/reader","limit":30,
        })).unwrap();
        let actor = "fixture-user";
        let arn = "arn:acloud:iam::100000000000:role/reader";
        let old_key = crate::scoped_policy::fingerprint(
            json!(["role-policy-audit",actor,"a/default","a/default/reader",arn,null])
                .to_string().as_bytes());
        assert_eq!(cursor_key(actor, &query, arn), old_key);
        let cursor = URL_SAFE_NO_PAD.encode(json!([old_key,42]).to_string());
        assert_eq!(grant_audit::decode_cursor(&cursor,&old_key).ok(), Some(42));

        query.operation = Some(Operation::Role);
        let creation_key = cursor_key(actor,&query,arn);
        assert!(grant_audit::decode_cursor(&cursor,&creation_key).is_err());
        let creation_cursor = URL_SAFE_NO_PAD.encode(json!([creation_key,42]).to_string());
        query.operation = Some(Operation::RolePolicies);
        assert!(grant_audit::decode_cursor(&creation_cursor,&cursor_key(actor,&query,arn)).is_err());
    }
}
