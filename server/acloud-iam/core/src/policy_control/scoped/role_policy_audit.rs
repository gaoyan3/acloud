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
