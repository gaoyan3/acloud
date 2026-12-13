//! Administrative projection of configured IAM relationships. This is not a
//! permission evaluator: policy conditions, explicit denies and prerequisites
//! are still applied when a concrete request is checked.
pub(super) mod page;

use super::{Entry, Graph, IamKind};
use serde::Serialize;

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
