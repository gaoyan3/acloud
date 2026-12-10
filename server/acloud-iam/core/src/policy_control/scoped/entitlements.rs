//! Administrative projection of configured IAM relationships. This is not a
//! permission evaluator: policy conditions, explicit denies and prerequisites
//! are still applied when a concrete request is checked.
pub(super) mod page;

use super::{forbidden, ActiveRole, Entry, Graph, IamKind, R};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    scope: String,
    #[serde(default)]
    active_role: Option<ActiveRole>,
}

#[derive(Clone, Serialize)]
struct ScopeView<'a> {
    id: &'a str,
    kind: &'a str,
    name: &'a str,
    label: String,
}

#[derive(Clone, Serialize)]
struct NamedEntry<'a> {
    id: &'a str,
    name: &'a str,
    arn: Option<String>,
    scope: ScopeView<'a>,
}

#[derive(Serialize)]
struct Subject<'a> {
    kind: &'a str,
    id: &'a str,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    arn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<ScopeView<'a>>,
}

#[derive(Clone, Serialize)]
struct RoleDetails<'a> {
    #[serde(flatten)]
    role: NamedEntry<'a>,
    policies: Vec<NamedEntry<'a>>,
}

#[derive(Serialize)]
struct RoleSummary<'a> {
    #[serde(flatten)]
    details: RoleDetails<'a>,
    grant_count: usize,
}

#[derive(Serialize)]
struct PolicySummary<'a> {
    #[serde(flatten)]
    policy: NamedEntry<'a>,
    roles: Vec<NamedEntry<'a>>,
}

#[derive(Serialize)]
struct GrantView<'a> {
    scope: ScopeView<'a>,
    subject: Subject<'a>,
    role: RoleDetails<'a>,
}

fn scope_view<'a>(g: &'a Graph, id: &str) -> Option<ScopeView<'a>> {
    let scope = g.scopes.get(id)?;
    let label = match scope.kind.as_str() {
        "system" => "系统".into(),
        "project" => format!("{} / {}", g.scopes.get(&scope.parent)?.name, scope.name),
        _ => scope.name.clone(),
    };
    Some(ScopeView { id: &scope.id, kind: &scope.kind, name: &scope.name, label })
}

fn named_entry<'a>(g: &'a Graph, kind: IamKind, entry: &'a Entry) -> Option<NamedEntry<'a>> {
    Some(NamedEntry {
        id: &entry.id,
        name: &entry.name,
        arn: g.entry_arn(kind, entry),
        scope: scope_view(g, &entry.owner)?,
    })
}

fn role_details<'a>(g: &'a Graph, actor: &str, view: &str, entry: &'a Entry) -> Option<RoleDetails<'a>> {
    if !g.iam_entry_read(actor, view, None, IamKind::Role, entry) {
        return None;
    }
    let role = named_entry(g, IamKind::Role, entry)?;
    let policies = g.role_policies.get(&entry.id).into_iter().flatten()
        .filter_map(|id| g.policies.get(id).map(|(policy, _)| policy))
        .filter(|policy| g.iam_entry_read(actor, view, None, IamKind::Policy, policy))
        .filter_map(|policy| named_entry(g, IamKind::Policy, policy))
        .collect();
    Some(RoleDetails { role, policies })
}

fn subject_view<'a>(g: &'a Graph, actor: &str, view: &str, kind: &'a str, id: &'a str) -> Option<Subject<'a>> {
    match kind {
        "user" => {
            let user = g.users.get(id)?;
            let arn = g.user_arn(id);
            g.iam_read(actor, view, None, IamKind::User, arn.as_deref()).then_some(Subject {
                kind, id, name: &user.name, username: Some(&user.username), arn, scope: None,
            })
        }
        "group" => {
            let group = g.groups.get(id)?;
            let arn = g.entry_arn(IamKind::Group, group);
            if !g.iam_read(actor, &group.owner, None, IamKind::Group, arn.as_deref()) {
                return None;
            }
            Some(Subject {
                kind, id, name: &group.name, username: None, arn,
                scope: Some(scope_view(g, &group.owner)?),
            })
        }
        _ => None,
    }
}

pub(super) fn view(g: &Graph, actor: &str, q: Query) -> R<Value> {
    // A selected role never inherits the actor's administrative powers.
    if q.active_role.is_some() || !g.manages(actor, &q.scope) {
        return Err(forbidden());
    }
    super::default_roles::require(g, actor, &q.scope, "iam:ViewEntitlements", None, None)?;
    let scope = scope_view(g, &q.scope).ok_or_else(forbidden)?;
    let covered: BTreeSet<_> = g.scopes.keys().map(String::as_str)
        .filter(|id| (*id == scope.id || (scope.kind != "project" && g.contains(scope.id, id)))
            && g.manages(actor, id) && super::default_roles::require(g, actor, id, "iam:ViewEntitlements", None, None).is_ok())
        .collect();

    let entry_view = |entry: &Entry| if covered.contains(entry.owner.as_str()) {
        // For objects in the selected subtree, evaluate read rights in the
        // object's actual scope; never use a descendant to bypass a deny.
        entry.owner.as_str().to_owned()
    } else {
        scope.id.to_owned()
    };
    let mut role_catalog: BTreeMap<&str, RoleDetails<'_>> = g.roles.values()
        .filter_map(|role| role_details(g, actor, &entry_view(role), role).map(|data| (role.id.as_str(), data)))
        .collect();

    let mut grants = Vec::new();
    let mut counts = BTreeMap::<&str, usize>::new();
    let mut role_cache = BTreeMap::<(&str, &str), Option<RoleDetails<'_>>>::new();
    for ((kind, subject), links) in &g.grants {
        for (role_id, target) in links {
            if !covered.contains(target.as_str()) {
                continue;
            }
            let Some(role) = g.roles.get(role_id) else { continue; };
            let Some(target_scope) = scope_view(g, target) else { continue; };
            let details = role_cache.entry((role_id, target))
                .or_insert_with(|| role_details(g, actor, target, role));
            let Some(details) = details else { continue; };
            let Some(subject) = subject_view(g, actor, target, kind, subject) else { continue; };
            // A role may be referenced from a descendant while its own
            // definition lives outside this view (e.g. a system template).
            role_catalog.entry(role_id).or_insert_with(|| details.clone());
            *counts.entry(role_id).or_default() += 1;
            grants.push(GrantView {scope: target_scope, subject, role: details.clone()});
        }
    }
    grants.sort_unstable_by(|a,b| {
        (a.scope.id, a.subject.kind, a.subject.name, a.subject.id, a.role.role.id)
            .cmp(&(b.scope.id, b.subject.kind, b.subject.name, b.subject.id, b.role.role.id))
    });

    let mut policy_catalog: BTreeMap<&str, PolicySummary<'_>> = g.policies.values()
        .filter(|(policy, _)| g.iam_entry_read(actor, &entry_view(policy), None, IamKind::Policy, policy))
        .filter_map(|(policy, _)| named_entry(g, IamKind::Policy, policy).map(|data| (policy.id.as_str(),
            PolicySummary {policy:data, roles:Vec::new()})))
        .collect();
    for role in role_catalog.values() {
        for policy in &role.policies {
            policy_catalog.entry(policy.id)
                .or_insert_with(|| PolicySummary {policy:policy.clone(), roles:Vec::new()})
                .roles.push(role.role.clone());
        }
    }
    let roles: Vec<_> = role_catalog.into_iter().map(|(id, details)| {
        RoleSummary {details, grant_count:counts.get(id).copied().unwrap_or(0)}
    }).collect();
    let policies: Vec<_> = policy_catalog.into_values().collect();
    Ok(json!({
        "revision": g.revision, "scope": scope,
        "grants": grants, "roles": roles, "policies": policies,
    }))
}
