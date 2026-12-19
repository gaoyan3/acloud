//! Exact workspace ownership. Never enumerate descendants through an account grant.
use super::*;
pub(super) type Index = BTreeMap<String, Vec<String>>;
pub(super) fn index(resources: &BTreeMap<String, Resource>) -> Index {
    let mut by_owner = Index::new();
    for (id, r) in resources {
        by_owner
            .entry(r.owner.clone())
            .or_default()
            .push(id.clone());
    }
    by_owner
}
pub(super) struct Actions {
    ids: Vec<String>,
    rows: BTreeMap<String, Value>,
    digest: String,
}
pub(super) fn actions(registry: &Value) -> Actions {
    let mut rows = BTreeMap::new();
    for (id, a) in registry["actions"]
        .as_object()
        .expect("validated action registry")
    {
        rows.insert(id.clone(),json!({"id":id,"resource_types":a["resource_types"],"required_types":a["required_types"]}));
    }
    let ids = rows.keys().cloned().collect();
    let digest = crate::scoped_policy::fingerprint(&serde_json::to_vec(&rows).unwrap());
    Actions { ids, rows, digest }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    scope: String,
    kind: String,
    active_role: Option<ActiveRole>,
    #[serde(default)]
    prefix: String,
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
    let ids: &[String] = if q.kind == "resources" {
        g.resource_index
            .get(&q.scope)
            .map(Vec::as_slice)
            .unwrap_or_default()
    } else {
        &actions.ids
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
        q.limit
    ]);
    let digest = crate::scoped_policy::fingerprint(&serde_json::to_vec(&context).unwrap());
    let first = ids.partition_point(|id| id < &q.prefix);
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
#[cfg(test)]
mod tests {
    use super::*;
    const S: &str = "a/work";
    fn fixture() -> (Graph, Actions) {
        let mut w:Wire=serde_json::from_value(json!({
 "revision":19,"registry":{"actions":{"docs:Get":{"resource_types":{"object":"arn:acloud:docs:::bucket/*"},"required_types":["object"]}}},
 "scopes":{"system":{"id":"system","parent":"","kind":"system","name":"root","slug":"system"},
 (S):{"id":S,"parent":"system","kind":"account","slug":"work","name":"work","public_id":"123456789012"},
 "a/work/prod":{"id":"a/work/prod","parent":S,"kind":"project","slug":"prod","name":"prod","public_id":"1234567890123456"}},
 "users":{"admin":false,"alice":false},"members":{"alice":{(S):false}},
 "groups":{},"user_groups":{},"resources":{},"roles":{},"policies":{},"role_policies":{},
 "grants":[{"kind":"user","subject":"admin","role":"operator","scope":"system"},{"kind":"user","subject":"alice","role":"reader","scope":S}]
})).unwrap();
        default_roles::registry(&mut w.registry).unwrap();
        for (name, owner) in [("aa", S), ("ab", "a/work/prod"), ("ac", S), ("b", S)] {
            let id = format!("arn:acloud:docs:::bucket/{name}");
            w.resources.insert(
                id.clone(),
                Resource {
                    id,
                    owner: owner.into(),
                    name: name.into(),
                    resource_type: "object".into(),
                },
            );
        }
        for (id, permissions) in [
            ("operator", json!(["iam:ListResources", "iam:ListActions"])),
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
