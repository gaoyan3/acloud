//! Canonical ARN projection for Kubernetes collection policies.
//! A selector is proven against the entire directory grammar, not against
//! a list of rows. Unsupported selectors cannot be ignored by callers.
use super::{cluster_id, item_id, namespace, CLUSTER_PREFIX};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Family {
    Cluster,
    Node,
    Pod,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Field<'a> {
    Exact(&'a str),
    Prefix(&'a str),
}
#[cfg(test)]
impl Field<'_> {
    fn matches(self, value: &str) -> bool {
        match self {
            Self::Exact(s) => value == s,
            Self::Prefix(s) => value.starts_with(s),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Selector<'a> {
    Empty,
    Fields {
        cluster: Option<Field<'a>>,
        namespace: Option<Field<'a>>,
        item: Option<Field<'a>>,
    },
    Unsupported,
}

fn field<'a>(token: &'a str, valid: fn(&str) -> bool) -> Option<Option<Field<'a>>> {
    if token == "*" {
        Some(None)
    } else {
        valid(token).then_some(Some(Field::Exact(token)))
    }
}

// A final star has no path delimiter to cross. The product also
// validates canonical IDs before considering them members of the family.
fn last<'a>(token: &'a str, valid: fn(&str) -> bool) -> Option<Option<Field<'a>>> {
    if let Some(prefix) = token.strip_suffix('*').filter(|prefix| !prefix.is_empty()) {
        if !prefix.contains(['*', '?', '$']) && (valid(prefix) || valid(&format!("{prefix}a"))) {
            return Some(Some(Field::Prefix(prefix)));
        }
    }
    field(token, valid)
}

fn shape<'a>(family: Family, parts: &[&'a str]) -> Option<Selector<'a>> {
    let (cluster, namespace, item) = match (family, parts) {
        (Family::Cluster, [cluster]) => (last(cluster, cluster_id)?, None, None),
        (Family::Node | Family::Pod, [cluster, "*"]) => (field(cluster, cluster_id)?, None, None),
        (Family::Node, [cluster, "node", id]) => {
            (field(cluster, cluster_id)?, None, last(id, item_id)?)
        }
        (Family::Pod, [cluster, "namespace", ns, "pod", id]) => (
            field(cluster, cluster_id)?,
            field(ns, namespace)?,
            last(id, item_id)?,
        ),
        _ => return None,
    };
    Some(Selector::Fields { cluster, namespace, item })
}

pub(crate) fn project<'a>(family: Family, pattern: &'a str) -> Selector<'a> {
    if pattern == "*" {
        return Selector::Fields { cluster: None, namespace: None, item: None };
    }
    let anchor = &pattern[..pattern.find(['*', '?', '$']).unwrap_or(pattern.len())];
    if !CLUSTER_PREFIX.starts_with(anchor) && !anchor.starts_with(CLUSTER_PREFIX) {
        return Selector::Empty;
    }
    let Some(suffix) = pattern.strip_prefix(CLUSTER_PREFIX) else {
        return Selector::Unsupported;
    };
    if suffix == "*" {
        return Selector::Fields { cluster: None, namespace: None, item: None };
    }
    let parts: Vec<_> = suffix.split('/').collect();
    if let Some(exact_shape) = shape(family, &parts) {
        return exact_shape;
    }
    if !suffix.contains(['*', '?', '$']) {
        return Selector::Empty;
    }
    Selector::Unsupported
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iam_runtime::test_resource_glob;

    #[test]
    fn admits_documented_shapes_and_does_not_guess_on_overlap() {
        let prefix = CLUSTER_PREFIX;
        for (family, pattern, expect) in [
            (Family::Cluster, format!("{prefix}inventory-obsi"), Selector::Fields { cluster: Some(Field::Exact("inventory-obsi")), namespace: None, item: None }),
            (Family::Node, format!("{prefix}*/node/*"), Selector::Fields { cluster: None, namespace: None, item: None }),
            (Family::Pod, format!("{prefix}inventory-obsi/namespace/secret-ns/pod/*"), Selector::Fields { cluster: Some(Field::Exact("inventory-obsi")), namespace: Some(Field::Exact("secret-ns")), item: None }),
            (Family::Pod, format!("{prefix}*/node/*"), Selector::Unsupported),
            (Family::Node, format!("{prefix}dev*/node/*"), Selector::Unsupported),
            (Family::Cluster, "arn:acloud:dns:::zone/*".into(), Selector::Empty),
        ] {
            assert_eq!(project(family, &pattern), expect, "{pattern}");
        }
    }

    #[test]
    fn supported_query_shapes_agree_with_policy_globs() {
        let patterns = [
            "*".to_owned(),
            format!("{CLUSTER_PREFIX}*"),
            format!("{CLUSTER_PREFIX}dev"),
            format!("{CLUSTER_PREFIX}dev/*"),
            format!("{CLUSTER_PREFIX}*/node/*"),
            format!("{CLUSTER_PREFIX}dev/node/n-1"),
            format!("{CLUSTER_PREFIX}dev/node/n-*"),
            format!("{CLUSTER_PREFIX}dev*"),
            format!("{CLUSTER_PREFIX}*/namespace/*/pod/*"),
            format!("{CLUSTER_PREFIX}*/namespace/node/pod/*"),
            format!("{CLUSTER_PREFIX}dev/namespace/secret-ns/pod/p-2"),
            format!("{CLUSTER_PREFIX}dev*/node/*"),
            format!("{CLUSTER_PREFIX}dev/namespace/${{acloud:username}}/pod/*"),
            "arn:acloud:dns:::zone/*".into(),
        ];
        for (family, cluster, namespace, item) in [Family::Cluster, Family::Node, Family::Pod]
            .into_iter()
            .flat_map(|family| ["dev", "dev2", "prod"].map(|cluster| (family, cluster)))
            .flat_map(|(family, cluster)| ["node", "pod", "secret-ns", "public"].map(|ns| (family, cluster, ns)))
            .flat_map(|(family, cluster, ns)| ["n-1", "p-2", "pod"].map(|item| (family, cluster, ns, item)))
        {
            let arn = match family {
                Family::Cluster => format!("{CLUSTER_PREFIX}{cluster}"),
                Family::Node => super::super::node_arn(cluster, item),
                Family::Pod => super::super::pod_arn(cluster, namespace, item),
            };
            for pattern in &patterns {
                let expected = match project(family, pattern) {
                    Selector::Empty => false,
                    Selector::Unsupported => continue,
                    Selector::Fields { cluster: c, namespace: n, item: i } => {
                        c.is_none_or(|v| v.matches(cluster))
                            && n.is_none_or(|v| v.matches(namespace))
                            && i.is_none_or(|v| v.matches(item))
                    }
                };
                assert_eq!(test_resource_glob(pattern, &arn), Some(expected), "{pattern} / {arn}");
            }
        }
    }
}
