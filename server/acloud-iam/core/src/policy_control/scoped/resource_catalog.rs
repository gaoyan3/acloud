//! Exact workspace ownership. Never enumerate descendants through an account grant.
use super::*;
type Ids = Vec<Arc<str>>;

#[derive(Default)]
pub(super) struct Index {
    by_owner: BTreeMap<String, Ids>,
    by_owner_type: BTreeMap<String, BTreeMap<String, Ids>>,
}

pub(super) fn index(resources: &BTreeMap<String, Resource>) -> Index {
    let mut out = Index::default();
    for (id, r) in resources {
        let id: Arc<str> = Arc::from(id.as_str());
        out.by_owner.entry(r.owner.clone()).or_default().push(id.clone());
        out.by_owner_type.entry(r.owner.clone()).or_default()
            .entry(r.resource_type.clone()).or_default().push(id);
    }
    out
}

impl Index {
    fn ids(&self, scope: &str, resource_type: Option<&str>) -> &[Arc<str>] {
        match resource_type {
            Some(ty) => self.by_owner_type.get(scope).and_then(|types| types.get(ty)),
            None => self.by_owner.get(scope),
        }
        .map(Vec::as_slice)
        .unwrap_or_default()
    }
}
pub(super) struct Actions {
    ids: Ids,
    by_type: BTreeMap<String, Ids>,
    rows: BTreeMap<String, Value>,
    digest: String,
}
pub(super) fn actions(registry: &Value) -> Actions {
    let mut rows = BTreeMap::new();
    let mut by_type: BTreeMap<String, Ids> = BTreeMap::new();
    let mut ids = Vec::new();
    for (id, a) in registry["actions"]
        .as_object()
        .expect("validated action registry")
    {
        rows.insert(id.clone(),json!({"id":id,"resource_types":a["resource_types"],"required_types":a["required_types"]}));
        let id: Arc<str> = Arc::from(id.as_str());
        if let Some(types) = a["resource_types"].as_object() {
            for ty in types.keys() {
                by_type.entry(ty.clone()).or_default().push(id.clone());
            }
        }
        ids.push(id);
    }
    ids.sort_unstable();
    for ids in by_type.values_mut() {
        ids.sort_unstable();
    }
    let digest = crate::scoped_policy::fingerprint(&serde_json::to_vec(&rows).unwrap());
    Actions { ids, by_type, rows, digest }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    scope: String,
    kind: String,
    active_role: Option<ActiveRole>,
    #[serde(default)]
    prefix: String,
    resource_type: Option<String>,
    limit: usize,
    cursor: Option<String>,
}
pub(super) fn page(g: &Graph, actions: &Actions, actor: &str, q: Query) -> R<Value> {
    let permission = match q.kind.as_str() {
        "resources" => "iam:ListResources",
        "actions" => "iam:ListActions",
        _ => return Err(bad("未知目录类型")),
    };
    default_roles::require(g, actor, &q.scope, permission, None, q.active_role.as_ref())?;
    if !(1..=100).contains(&q.limit) || q.prefix.len() > 600 {
        return Err(bad("无效的分页或前缀"));
    }
    if q.resource_type.as_ref().is_some_and(|ty| {
        !(1..=48).contains(&ty.len())
            || !ty.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    }) {
        return Err(bad("无效的资源类型"));
    }
    let ids = if q.kind == "resources" {
        g.resource_index.ids(&q.scope, q.resource_type.as_deref())
    } else {
        match q.resource_type.as_deref() {
            Some(ty) => actions.by_type.get(ty).map(Vec::as_slice).unwrap_or_default(),
            None => actions.ids.as_slice(),
        }
    };
    let role = q.active_role.as_ref().map(|a| (&a.account, &a.role));
    let context = json!([
        g.revision,
        actions.digest,
        actor,
        role,
        q.scope,
        q.kind,
        q.prefix,
        q.resource_type,
        q.limit
    ]);
    let digest = crate::scoped_policy::fingerprint(&serde_json::to_vec(&context).unwrap());
    let first = ids.partition_point(|id| id.as_ref() < q.prefix.as_str());
    let start = if let Some(cursor) = q.cursor {
        let invalid = || bad("目录或查询已变化，请从首页重新加载");
        let (tag, n) = cursor.split_once('.').ok_or_else(invalid)?;
        let offset = n.parse::<usize>().map_err(|_| invalid())?;
        if tag != digest
            || offset <= first
            || offset >= ids.len()
            || !ids[offset].starts_with(&q.prefix)
        {
            return Err(invalid());
        }
        offset
    } else {
        first
    };
    let mut iter = ids[start..]
        .iter()
        .take_while(|id| id.starts_with(&q.prefix));
    let items: Vec<Value> = iter
        .by_ref()
        .take(q.limit)
        .map(|id| {
            let id = id.as_ref();
            if q.kind == "actions" {
                actions.rows[id].clone()
            } else {
                let r = &g.resources[id];
                json!({"id":id,"name":r.name,"scope":r.owner,"resource_type":r.resource_type})
            }
        })
        .collect();
    let next = iter
        .next()
        .map(|_| format!("{}.{}", digest, start + items.len()));
    Ok(json!({"revision":g.revision,"items":items,"next":next}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ItemQuery {
    scope: String,
    id: String,
    active_role: Option<ActiveRole>,
}

pub(super) fn item(g: &Graph, actor: &str, q: ItemQuery) -> R<Value> {
    if q.id.is_empty() || q.id.len() > 600 {
        return Err(bad("无效的资源名"));
    }
    let resource = g.resources.get(&q.id)
        .filter(|r| r.owner == q.scope)
        .ok_or_else(not_found)?;
    // GetResource is a workspace-scoped IAM action; the product ARN
    // identifies the exact entry, not an iam:GetResource Policy resource type.
    default_roles::require(
        g, actor, &resource.owner, "iam:GetResource", None, q.active_role.as_ref(),
    ).map_err(|error| match error.0 {
        StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => not_found(),
        _ => error,
    })?;
    Ok(json!({"revision":g.revision,"item":{
        "id":resource.id,"scope":resource.owner,"resource_type":resource.resource_type,
        "name":resource.name,
    }}))
}
#[cfg(test)]
mod tests {
    use super::*;
    const S: &str = "a/work";
    fn fixture() -> (Graph, Actions) {
        let mut w:Wire=serde_json::from_value(json!({
 "revision":19,"registry":{"actions":{
    "docs:Get":{"resource_types":{"object":"arn:acloud:docs:::bucket/*"},"required_types":["object"]},
    "docs:List":{"resource_types":{"bucket":"arn:acloud:docs:::bucket/*"},"required_types":["bucket"]},
    "docs:Put":{"resource_types":{"bucket":"arn:acloud:docs:::bucket/*","object":"arn:acloud:docs:::bucket/*"},"required_types":["bucket"]}
 }},
 "scopes":{"system":{"id":"system","parent":"","kind":"system","name":"root","slug":"system"},
 (S):{"id":S,"parent":"system","kind":"account","slug":"work","name":"work","public_id":"123456789012"},
 "a/work/prod":{"id":"a/work/prod","parent":S,"kind":"project","slug":"prod","name":"prod","public_id":"1234567890123456"}},
 "users":{"admin":false,"alice":false},"members":{"alice":{(S):false}},
 "groups":{},"user_groups":{},"resources":{},"roles":{},"policies":{},"role_policies":{},
 "grants":[{"kind":"user","subject":"admin","role":"operator","scope":"system"},{"kind":"user","subject":"alice","role":"reader","scope":S}]
})).unwrap();
        default_roles::registry(&mut w.registry).unwrap();
        for (name, owner, ty) in [
            ("aa", S, "object"), ("ab", "a/work/prod", "object"), ("ac", S, "object"),
            ("b", S, "bucket"), ("cb", "a/work/prod", "bucket"),
        ] {
            let id = format!("arn:acloud:docs:::bucket/{name}");
            w.resources.insert(
                id.clone(),
                Resource {
                    id,
                    owner: owner.into(),
                    name: name.into(),
                    resource_type: ty.into(),
                },
            );
        }
        for (id, permissions) in [
            ("operator", json!(["iam:ListResources", "iam:ListActions", "iam:GetResource"])),
            ("reader", json!("iam:ListResources")),
        ] {
            let entry = Entry {
                id: id.into(),
                owner: "system".into(),
                name: id.into(),
                reusable: true,
            };
            w.roles.insert(id.into(), entry.clone());
            w.policies.insert(id.into(),(entry,json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":permissions,"Resource":"*"}]}).to_string()));
            w.role_policies
                .insert(id.into(), BTreeSet::from([id.into()]));
        }
        let a = actions(&w.registry);
        let mut g = w.compile().unwrap();
        g.resource_index = index(&g.resources);
        (g, a)
    }
    fn query() -> Query {
        Query {
            scope: S.into(),
            kind: "resources".into(),
            prefix: "arn:acloud:docs:::bucket/a".into(),
            resource_type: None,
            limit: 1,
            cursor: None,
            active_role: None,
        }
    }
    #[test]
    fn exact_owner_and_stable_pages() {
        let (mut g, a) = fixture();
        let first = page(&g, &a, "admin", query()).unwrap();
        assert_eq!(first["items"][0]["name"], "aa");
        let next = || Query {
            cursor: Some(first["next"].as_str().unwrap().into()),
            ..query()
        };
        let second = page(&g, &a, "admin", next()).unwrap();
        assert_eq!(second["items"][0]["name"], "ac");
        assert!(second["next"].is_null());
        assert!(page(
            &g,
            &a,
            "admin",
            Query {
                prefix: String::new(),
                ..next()
            }
        )
        .is_err());
        assert!(page(&g, &a, "alice", next()).is_err());
        g.revision += 1;
        assert!(page(&g, &a, "admin", next()).is_err());
    }
    #[test]
    fn type_filter_is_exact_scoped_and_bound_to_the_cursor() {
        let (g, a) = fixture();
        let q = || Query { resource_type: Some("object".into()), prefix: String::new(), ..query() };
        let first = page(&g, &a, "admin", q()).unwrap();
        assert_eq!(first["items"][0]["name"], "aa");
        let next = || Query { cursor: first["next"].as_str().map(str::to_owned), ..q() };
        let second = page(&g, &a, "admin", next()).unwrap();
        assert_eq!(second["items"][0]["name"], "ac");
        assert!(second["next"].is_null());
        assert!(page(&g, &a, "admin", Query { resource_type: Some("bucket".into()), ..next() }).is_err());
        let project = page(&g, &a, "admin", Query { scope: "a/work/prod".into(), ..q() }).unwrap();
        assert_eq!(project["items"][0]["name"], "ab");
        assert!(project["next"].is_null());
        let absent = page(&g, &a, "admin", Query { resource_type: Some("missing".into()), ..q() }).unwrap();
        assert_eq!(absent["items"], json!([]));
        assert!(page(&g, &a, "admin", Query { resource_type: Some("obj*".into()), ..q() }).is_err());
    }
    #[test]
    fn actions_filter_matches_required_and_optional_resource_types_before_paging() {
        let (g, a) = fixture();
        let q = || Query {
            kind: "actions".into(), prefix: "docs:".into(),
            resource_type: Some("object".into()), ..query()
        };
        let first = page(&g, &a, "admin", q()).unwrap();
        assert_eq!(first["items"][0]["id"], "docs:Get");
        let next = || Query { cursor: first["next"].as_str().map(str::to_owned), ..q() };
        let second = page(&g, &a, "admin", next()).unwrap();
        assert_eq!(second["items"][0]["id"], "docs:Put");
        assert_eq!(second["items"][0]["required_types"], json!(["bucket"]));
        assert!(second["next"].is_null());
        assert!(page(&g, &a, "admin", Query { resource_type: Some("bucket".into()), ..next() }).is_err());
        let absent = page(&g, &a, "admin", Query { resource_type: Some("missing".into()), ..q() }).unwrap();
        assert_eq!(absent["items"], json!([]));
        assert!(matches!(page(&g, &a, "alice", q()), Err(Fault(StatusCode::FORBIDDEN, _))));
    }
    #[test]
    fn details_recheck_exact_resource_scope_and_do_not_leak_to_list_only_users() {
        let (mut g, _) = fixture();
        let q = |scope: &str, suffix: &str| ItemQuery {
            scope: scope.into(), id: format!("arn:acloud:docs:::bucket/{suffix}"),
            active_role: None,
        };
        assert_eq!(item(&g, "admin", q(S, "aa")).unwrap()["item"]["name"], "aa");
        assert_eq!(item(&g, "admin", q("a/work/prod", "ab")).unwrap()["item"]["scope"], "a/work/prod");
        for denied in [item(&g, "alice", q(S, "aa")), item(&g, "admin", q(S, "ab")),
                       item(&g, "admin", q(S, "not-registered"))] {
            assert!(matches!(denied, Err(Fault(StatusCode::NOT_FOUND, _))));
        }
        let selected = ItemQuery {
            active_role: Some(ActiveRole { account: S.into(), role: "missing".into() }),
            ..q(S, "aa")
        };
        assert!(matches!(item(&g, "admin", selected), Err(Fault(StatusCode::NOT_FOUND, _))));
        g.grants.remove(&("user".into(), "admin".into()));
        assert!(matches!(item(&g, "admin", q(S, "aa")), Err(Fault(StatusCode::NOT_FOUND, _))));
    }
    #[test]
    fn separate_permissions_and_bounds() {
        let (g, a) = fixture();
        let q = || Query {
            kind: "actions".into(),
            prefix: "docs:".into(),
            ..query()
        };
        assert!(page(&g, &a, "alice", query()).is_ok());
        assert!(matches!(
            page(&g, &a, "alice", q()),
            Err(Fault(StatusCode::FORBIDDEN, _))
        ));
        assert_eq!(
            page(&g, &a, "admin", q()).unwrap()["items"][0]["required_types"][0],
            "object"
        );
        assert!(page(
            &g,
            &a,
            "admin",
            Query {
                limit: 101,
                ..query()
            }
        )
        .is_err());
        assert!(page(
            &g,
            &a,
            "admin",
            Query {
                active_role: Some(ActiveRole {
                    account: S.into(),
                    role: "missing".into()
                }),
                ..query()
            }
        )
        .is_err());
    }
}
