//! Read-only diagnostics for one registered resource on one graph revision.
//! Individual policy verdicts are evidence, never the aggregate decision.
use super::*;

const LIMIT: usize = 128;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    user: Option<String>,
    action: String,
    resource: String,
}

fn unavailable() -> Fault {
    Fault(StatusCode::SERVICE_UNAVAILABLE, POLICY_UNAVAILABLE)
}
fn capacity() -> Fault {
    Fault(
        StatusCode::UNPROCESSABLE_ENTITY,
        "授权关系过多，无法完整解释。请使用普通权限检查。",
    )
}

pub(super) fn run(g: &Graph, viewer: &str, q: Query) -> R<Value> {
    // System-level diagnostic privilege includes binding and policy labels,
    // never policy documents or the contents of the requested resource.
    default_roles::require(g, viewer, "system", "iam:ExplainAccess", None, None)?;
    let actor = g.user_id(q.user.as_deref().unwrap_or(viewer));
    if actor == Some(viewer) {
        default_roles::require_self(g, viewer, "iam:SimulateOwnAccess")?;
    } else {
        default_roles::require(g, viewer, "system", "iam:SimulateUserAccess", None, None)?;
    }
    let actor = actor.ok_or_else(not_found)?;
    let resource = g
        .resources
        .get(&q.resource)
        .filter(|r| g.access(viewer, &r.owner))
        .ok_or_else(not_found)?;
    default_roles::require(g, viewer, &resource.owner, "iam:GetResource", None, None).map_err(
        |e| {
            if e.0 == StatusCode::FORBIDDEN {
                not_found()
            } else {
                e
            }
        },
    )?;
    if !g.registry_action(&q.action) {
        return Err(bad("动作不在服务目录中"));
    }
    let mut sources = Vec::new();
    let mut links = 0;
    let ids = g.resolve_with_sources(actor, resource, None, |role, scope, group, wildcard| {
        if sources.len() > LIMIT || links > LIMIT {
            return;
        }
        let policies = g
            .linked_policy_ids(role)
            .take(LIMIT + 1 - links)
            .collect::<Vec<_>>();
        links += policies.len();
        sources.push(json!({
            "role":role.id,"role_name":role.name,"scope":scope,"all_projects":wildcard,
            "group":group,"group_name":group.and_then(|id|g.groups.get(id)).map(|e|&e.name),
            "policies":policies
        }));
    });
    if sources.len() > LIMIT || links > LIMIT || ids.len() > LIMIT {
        return Err(capacity());
    }
    let mut checks = vec![attachment_input(g, actor, &q.action, resource, &ids)];
    if ids.len() > 1 {
        checks.extend(
            ids.iter()
                .map(|id| attachment_input(g, actor, &q.action, resource, &[*id])),
        );
    }
    if serde_json::to_vec(&checks)
        .map_err(|_| unavailable())?
        .len()
        > 480 * 1024
    {
        return Err(capacity());
    }
    let expected = checks.len();
    let decisions =
        g.evaluate_logged(checks, g.decision_log(viewer, None, &"a".repeat(expected)))?;
    if decisions.len() != expected {
        return Err(unavailable());
    }
    let decision = decisions[0];
    let reason = match decision {
        Decision::Allow => "allowed",
        Decision::ExplicitDeny => "explicit_deny",
        Decision::ImplicitDeny if !g.access(actor, &resource.owner) => "no_workspace_access",
        Decision::ImplicitDeny if sources.is_empty() => "no_binding",
        Decision::ImplicitDeny if ids.is_empty() => "no_policy",
        Decision::ImplicitDeny => "no_matching_allow",
        _ => return Err(unavailable()),
    };
    let policies = ids
        .iter()
        .enumerate()
        .map(|(i, id)| {
            json!({
                "id":id,"name":g.policies[*id].0.name,
                "decision":if ids.len()==1{decision}else{decisions[i+1]}
            })
        })
        .collect::<Vec<_>>();
    Ok(
        json!({"revision":g.revision,"user":actor,"action":q.action,"resource":resource.id,
        "scope":resource.owner,"decision":decision,"reason":reason,"sources":sources,"policies":policies}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    const ACCOUNT: &str = "a/work";
    const PROJECT: &str = "a/work/prod";
    const ARN: &str = "arn:acloud:docs:::bucket/report";
    fn graph() -> Graph {
        let mut w:Wire=serde_json::from_value(json!({
            "revision":19,"registry":{"actions":{"docs:Get":{"resource_types":{"object":"arn:acloud:docs:::bucket/*"},"required_types":["object"]}}},
            "scopes":{
                "system":{"id":"system","parent":"","kind":"system","name":"root","slug":"system"},
                (ACCOUNT):{"id":ACCOUNT,"parent":"system","kind":"account","slug":"work","name":"work","public_id":"123456789012"},
                (PROJECT):{"id":PROJECT,"parent":ACCOUNT,"kind":"project","slug":"prod","name":"prod","public_id":"1234567890123456"}
            },
            "users":{"admin":false,"alice":false,"bob":false},"members":{"alice":{(ACCOUNT):false}},
            "groups":{"team":{"id":"team","owner":ACCOUNT,"name":"Team","reusable":false}},
            "user_groups":{"alice":["team"]},
            "resources":{(ARN):{"id":ARN,"owner":PROJECT,"name":"report","resource_type":"object"}},
            "roles":{},"policies":{},"role_policies":{},"grants":[
                {"kind":"user","subject":"admin","role":"operator","scope":"system"},
                {"kind":"user","subject":"alice","role":"reader","scope":PROJECT},
                {"kind":"group","subject":"team","role":"reader","scope":ACCOUNT}
            ],
            "all_projects":[{"kind":"group","subject":"team","role":"protect","scope":ACCOUNT}]
        })).unwrap();
        default_roles::registry(&mut w.registry).unwrap();
        for (id, effect, actions) in [
            (
                "no-resource",
                "Allow",
                json!(["iam:ExplainAccess", "iam:SimulateUserAccess"]),
            ),
            (
                "no-delegation",
                "Allow",
                json!([
                    "iam:ExplainAccess",
                    "iam:SimulateOwnAccess",
                    "iam:GetResource"
                ]),
            ),
            (
                "operator",
                "Allow",
                json!([
                    "iam:ExplainAccess",
                    "iam:SimulateUserAccess",
                    "iam:SimulateOwnAccess",
                    "iam:GetResource"
                ]),
            ),
            (
                "simulator",
                "Allow",
                json!(["iam:SimulateUserAccess", "iam:GetResource"]),
            ),
            ("reader", "Allow", json!("docs:Get")),
            ("protect", "Deny", json!("docs:Get")),
        ] {
            let entry = Entry {
                id: id.into(),
                owner: "system".into(),
                name: id.into(),
                reusable: true,
            };
            let doc = json!({"Version":"2012-10-17","Statement":[{"Effect":effect,"Action":actions,"Resource":"*"}]});
            w.roles.insert(id.into(), entry.clone());
            w.policies.insert(id.into(), (entry, doc.to_string()));
            w.role_policies
                .insert(id.into(), BTreeSet::from([id.into()]));
        }
        w.compile().unwrap()
    }
    fn query(user: &str) -> Query {
        Query {
            user: Some(user.into()),
            action: "docs:Get".into(),
            resource: ARN.into(),
        }
    }
    #[test]
    fn provenance_keeps_both_paths_and_deduplicates_verdicts() {
        let mut g = graph();
        let result = run(&g, "admin", query("alice")).map_err(|e| e.1).unwrap();
        let check = simulate(
            &g,
            "admin",
            Check {
                user: Some("alice".into()),
                resources: vec![ARN.into()],
                action: "docs:Get".into(),
                active_role: None,
                revision_floor: None,
            },
        )
        .map_err(|e| e.1)
        .unwrap();
        assert_eq!(result["decision"], check["checks"][0]["decision"]);
        assert_eq!(result["decision"], "explicit_deny");
        assert_eq!(result["revision"], 19);
        assert_eq!(result["policies"].as_array().unwrap().len(), 2);
        let sources = result["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 3);
        assert!(sources
            .iter()
            .any(|s| s["group"] == "team" && s["all_projects"] == true && s["role"] == "protect"));
        assert!(sources
            .iter()
            .any(|s| s["group"].is_null() && s["scope"] == PROJECT));
        assert!(!result.to_string().contains("Statement"));
        g.user_groups.remove("alice");
        let result = run(&g, "admin", query("alice")).map_err(|e| e.1).unwrap();
        assert_eq!(result["decision"], "allow");
        assert_eq!(result["sources"].as_array().unwrap().len(), 1);
    }
    #[test]
    fn no_resource_or_identity_oracle_for_simulation_only() {
        let mut g = graph();
        g.grants.insert(
            ("user".into(), "admin".into()),
            vec![("simulator".into(), "system".into())],
        );
        for user in ["alice", "missing"] {
            assert!(matches!(
                run(&g, "admin", query(user)),
                Err(Fault(StatusCode::FORBIDDEN, _))
            ));
        }
        assert!(serde_json::from_value::<Query>(
            json!({"resource":ARN,"action":"docs:Get","owner":"system"})
        )
        .is_err());
    }
    #[test]
    fn separates_membership_binding_and_policy_failures() {
        let mut g = graph();
        let reason =
            |g: &Graph| run(g, "admin", query("bob")).map_err(|e| e.1).unwrap()["reason"].clone();
        assert_eq!(reason(&g), "no_workspace_access");
        g.members
            .insert("bob".into(), BTreeMap::from([(PROJECT.into(), false)]));
        assert_eq!(reason(&g), "no_binding");
        g.grants.insert(
            ("user".into(), "bob".into()),
            vec![("reader".into(), PROJECT.into())],
        );
        g.role_policies.remove("reader");
        assert_eq!(reason(&g), "no_policy");
    }
    #[test]
    fn diagnostic_limits_never_return_partial_evidence() {
        let mut g = graph();
        for i in 0..=LIMIT {
            let role = format!("role-{i}");
            let mut entry = g.roles["reader"].clone();
            entry.id = role.clone();
            g.roles.insert(role.clone(), entry);
            g.role_policies
                .insert(role.clone(), BTreeSet::from(["reader".into()]));
            g.grants
                .get_mut(&("user".into(), "alice".into()))
                .unwrap()
                .push((role, PROJECT.into()));
        }
        assert!(matches!(
            run(&g, "admin", query("alice")),
            Err(Fault(StatusCode::UNPROCESSABLE_ENTITY, _))
        ));
    }
    #[test]
    fn resource_visibility_and_simulation_are_separate_gates() {
        let mut g = graph();
        g.grants.insert(
            ("user".into(), "admin".into()),
            vec![("no-resource".into(), "system".into())],
        );
        assert!(matches!(
            run(&g, "admin", query("alice")),
            Err(Fault(StatusCode::NOT_FOUND, _))
        ));
        g.grants.insert(
            ("user".into(), "admin".into()),
            vec![("no-delegation".into(), "system".into())],
        );
        assert!(matches!(
            run(&g, "admin", query("alice")),
            Err(Fault(StatusCode::FORBIDDEN, _))
        ));
        let mut q = query("admin");
        q.user = None;
        let own = run(&g, "admin", q).map_err(|e| e.1).unwrap();
        assert_eq!(own["reason"], "no_matching_allow");
    }
}
