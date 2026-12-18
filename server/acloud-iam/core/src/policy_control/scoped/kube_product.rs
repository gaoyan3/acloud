//! Policy admission for Kubernetes-owned resources. The authenticated product
//! attests existence; IAM owns scope identity, membership and all decisions.
use super::{
    default_roles, evaluate_scoped_many, forbidden, kube_names, ActiveRole, Fault, Graph, Resource,
    Scope, R,
};
use crate::iam_runtime::Decision;
use axum::http::{header, HeaderMap, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const CLUSTER_ACTIONS: &[&str] = &[
    "kubernetes:ListClusters",
    "kubernetes:UpdateCluster",
    "kubernetes:DeleteCluster",
];

/// Additional service authentication, never a substitute for a user session.
pub(super) fn require_service(headers: &HeaderMap, expected: &str) -> R<()> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let actual = values
        .next()
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.strip_prefix("Bearer "));
    if let Some(actual) = actual.filter(|actual| {
        (32..=256).contains(&actual.len()) && actual.bytes().all(|byte| byte.is_ascii_graphic())
    }) {
        if values.next().is_none()
            && (32..=256).contains(&expected.len())
            && bool::from(Sha256::digest(actual).ct_eq(&Sha256::digest(expected)))
        {
            return Ok(());
        }
    }
    Err(Fault(StatusCode::UNAUTHORIZED, "需要受信服务凭据"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestedResource {
    arn: String,
    scope: String,
    scope_owner: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClusterAuthorize {
    operation: kube_names::ClusterOperation,
    scope: String,
    role: Option<String>,
    resources: Vec<AttestedResource>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InventoryAuthorize {
    operation: kube_names::NodeOperation,
    scope: String,
    role: Option<String>,
    kind: kube_names::Kind,
    resources: Vec<AttestedResource>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Register {
    scope: String,
    role: Option<String>,
}

struct Workspace<'a> {
    scope: &'a Scope,
    account: &'a str,
    selected: Option<ActiveRole>,
}

fn workspace<'a>(
    graph: &'a Graph,
    actor: &str,
    requested: &str,
    role: Option<String>,
) -> R<Workspace<'a>> {
    let scope = graph
        .scopes
        .get(requested)
        .filter(|scope| match scope.kind.as_str() {
            "account" => graph.account_visible(actor, &scope.id),
            "project" => graph.access(actor, &scope.id),
            _ => false,
        })
        .ok_or_else(forbidden)?;
    let account = graph.account_of(&scope.id).ok_or_else(forbidden)?;
    let selected = role.map(|role| ActiveRole {
        account: account.to_owned(),
        role,
    });
    if let Some(role) = &selected {
        graph.selected_at(actor, role, &scope.id)?;
    }
    Ok(Workspace { scope, account, selected })
}

fn matches_scope(actual: &Scope, workspace: &Workspace<'_>, immutable_id: &str) -> bool {
    actual.public_id.as_deref() == Some(immutable_id)
        && (actual.id == workspace.scope.id
            || (workspace.scope.kind == "account"
                && actual.kind == "project"
                && actual.parent == workspace.account))
}

fn in_workspace(
    graph: &Graph,
    actor: &str,
    workspace: &Workspace<'_>,
    attested: &AttestedResource,
) -> bool {
    graph.scopes.get(&attested.scope).is_some_and(|actual| {
        matches_scope(actual, workspace, &attested.scope_owner)
            && graph.access(actor, &actual.id)
            && workspace
                .selected
                .as_ref()
                .is_none_or(|role| graph.selected_at(actor, role, &actual.id).is_ok())
    })
}

fn cluster_arn(arn: &str) -> bool {
    arn.strip_prefix(kube_names::CLUSTER_PREFIX)
        .is_some_and(kube_names::cluster_id)
}

// A system binding makes a scope eligible for evaluation, not visible.
// A non-member needs either an actual listable resource or a Policy-backed
// workspace read, even when the product supplied no rows.
fn require_visible_workspace(
    graph: &Graph,
    actor: &str,
    workspace: &Workspace<'_>,
    rows: &[[bool; 3]],
) -> R<()> {
    let scope = workspace.scope;
    let member = if scope.kind == "account" {
        graph.has_account_membership(actor, workspace.account)
            && !graph.account_disabled(actor, workspace.account)
    } else {
        graph.tenant_binding_recipient(actor, &scope.id)
    };
    if member || rows.iter().any(|bits| bits[0]) {
        return Ok(());
    }
    let kind = if scope.kind == "account" { super::IamKind::Account } else { super::IamKind::Project };
    if graph.iam_read_checked(
        actor, &scope.id, workspace.selected.as_ref(), kind, graph.scope_arn(scope).as_deref(),
    )? {
        return Ok(());
    }
    Err(forbidden())
}

fn flags(
    graph: &Graph,
    actor: &str,
    workspace: &Workspace<'_>,
    attestations: &[AttestedResource],
    arn_is_valid: impl Fn(&str) -> bool,
    resource_type: &str,
    actions: [Option<&str>; 3],
) -> R<Vec<[bool; 3]>> {
    // Lists are authorized using the collection projection before any rows
    // are read. This endpoint is for exactly one mutation target, or for
    // checking admission without a target when the product cannot find it.
    let target = match attestations {
        [] => None,
        [record] if arn_is_valid(&record.arn) => Some(record),
        [_] => return Err(super::bad("无效的 Kubernetes 资源名")),
        _ => return Err(super::bad("Kubernetes 精确授权只接受一个资源")),
    };
    if actions.iter().flatten().any(|action| !graph.registry_action(action)) {
        return Err(Fault(
            StatusCode::SERVICE_UNAVAILABLE,
            "Kubernetes 授权动作尚未配置",
        ));
    }
    let Some(record) = target.filter(|record| in_workspace(graph, actor, workspace, record)) else {
        // Missing or out-of-scope targets still validate the Policy revision.
        graph.evaluate_batch(vec![])?;
        return Ok(vec![[false; 3]; attestations.len()]);
    };
    let resource = Resource {
        id: record.arn.clone(),
        owner: record.scope.clone(),
        name: String::new(),
        resource_type: resource_type.to_owned(),
    };
    let requests: Vec<_> = actions.iter().flatten().map(|action| (*action, &resource)).collect();
    let decisions = evaluate_scoped_many(graph, actor, &requests, workspace.selected.as_ref())?;
    if decisions.len() != requests.len() || decisions.contains(&Decision::Indeterminate) {
        return Err(Fault(
            StatusCode::SERVICE_UNAVAILABLE,
            "无法确认 Kubernetes 资源访问权限",
        ));
    }
    let mut permission = [false; 3];
    for (flag, decision) in permission.iter_mut().zip(actions).filter_map(|(flag, action)| action.map(|_| flag)).zip(decisions) {
        *flag = decision == Decision::Allow;
    }
    Ok(vec![permission])
}

// The list witness still protects workspace visibility. Do not evaluate the
// other write in the same family when the product submits a specific mutation.
fn operation_actions(actions: &[&'static str], requested: usize) -> [Option<&'static str>; 3] {
    std::array::from_fn(|i| if i == 0 || i == requested { actions.get(i).copied() } else { None })
}

pub(super) fn authorize(graph: &Graph, actor: &str, q: ClusterAuthorize) -> R<Value> {
    use kube_names::ClusterOperation::{Delete, Update};
    let actions = operation_actions(CLUSTER_ACTIONS, match q.operation {
        Update => 1,
        Delete => 2,
    });
    let workspace = workspace(graph, actor, &q.scope, q.role)?;
    let permissions = flags(
        graph, actor, &workspace, &q.resources, cluster_arn, "cluster", actions,
    )?;
    require_visible_workspace(graph, actor, &workspace, &permissions)?;
    let items: Vec<_> = q.resources.into_iter().zip(permissions).map(|(record, bits)| {
        json!({
            "arn": record.arn, "scope": record.scope, "scope_owner": record.scope_owner,
            "list": bits[0], "update": bits[1], "delete": bits[2],
        })
    }).collect();
    Ok(json!({"actor": actor, "revision": graph.revision, "items": items}))
}

pub(super) fn inventory(graph: &Graph, actor: &str, q: InventoryAuthorize) -> R<Value> {
    use kube_names::NodeOperation::{Cordon, Uncordon};
    if q.kind != kube_names::Kind::Node {
        return Err(super::bad("只有节点支持调度变更"));
    }
    let actions = operation_actions(q.kind.actions(), match q.operation {
        Cordon => 1,
        Uncordon => 2,
    });
    let workspace = workspace(graph, actor, &q.scope, q.role)?;
    let permissions = flags(
        graph, actor, &workspace, &q.resources, |arn| kube_names::cluster_of(arn, q.kind).is_some(),
        q.kind.segment(), actions,
    )?;
    require_visible_workspace(graph, actor, &workspace, &permissions)?;
    let items: Vec<_> = q.resources.into_iter().zip(permissions).map(|(record, bits)| {
        json!({
            "arn": record.arn, "scope": record.scope, "scope_owner": record.scope_owner,
            "list": bits[0], "cordon": bits[1], "uncordon": bits[2],
        })
    }).collect();
    Ok(json!({"actor": actor, "revision": graph.revision, "items": items}))
}

pub(super) fn register(graph: &Graph, actor: &str, q: Register) -> R<Value> {
    let workspace = workspace(graph, actor, &q.scope, q.role)?;
    default_roles::require(
        graph,
        actor,
        &workspace.scope.id,
        "kubernetes:RegisterCluster",
        None,
        workspace.selected.as_ref(),
    )?;
    let owner = workspace.scope.public_id.as_deref().ok_or(Fault(
        StatusCode::SERVICE_UNAVAILABLE,
        "Kubernetes 工作区缺少不可变标识",
    ))?;
    Ok(json!({
        "actor": actor, "revision": graph.revision, "scope": workspace.scope.id,
        "scope_owner": owner, "account": workspace.account,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_exactly_one_matching_bearer_header() {
        let key = "test-token-0123456789-0123456789-ab";
        let mut headers = HeaderMap::new();
        assert!(require_service(&headers, key).is_err());
        let bearer = format!("Bearer {key}").parse().unwrap();
        headers.insert(header::AUTHORIZATION, bearer);
        assert!(require_service(&headers, key).is_ok());
        let different = "test-token-0123456789-0123456789-ac";
        assert!(require_service(&headers, different).is_err());
        headers.append(header::AUTHORIZATION, "Bearer duplicate".parse().unwrap());
        assert!(require_service(&headers, key).is_err());
    }

    #[test]
    fn rejects_reused_slugs_and_other_projects_in_an_exact_project_view() {
        let scope = |id: &str, parent: &str, kind: &str, public: &str| Scope {
            id: id.into(),
            parent: parent.into(),
            kind: kind.into(),
            slug: id.rsplit('/').next().unwrap().into(),
            name: String::new(),
            description: String::new(),
            public_id: Some(public.into()),
        };
        let account = scope("a/team", "system", "account", "123456789012");
        let left = scope("a/team/dev", "a/team", "project", "1234567890123456");
        let right = scope("a/team/prod", "a/team", "project", "1234567890123457");
        let foreign = scope("a/neighbour/dev", "a/neighbour", "project", "1234567890123458");
        let account_view = Workspace { scope: &account, account: &account.id, selected: None };
        let project_view = Workspace { scope: &left, account: &account.id, selected: None };
        assert!(matches_scope(&left, &account_view, "1234567890123456"));
        assert!(matches_scope(&right, &account_view, "1234567890123457"));
        assert!(!matches_scope(&left, &account_view, "1111111111111111"));
        assert!(!matches_scope(&foreign, &account_view, "1234567890123458"));
        assert!(matches_scope(&left, &project_view, "1234567890123456"));
        assert!(!matches_scope(&right, &project_view, "1234567890123457"));
        assert!(!matches_scope(&account, &project_view, "123456789012"));
    }

    #[test]
    fn compact_inventory_slots_reconstruct_original_policy_checks() {
        use crate::iam_runtime::kube_collection_projection::MAX_CHECKS;
        let scope = |id:&str,parent:&str,kind:&str,public:Option<&str>| json!({
            "id":id,"parent":parent,"kind":kind,"slug":id.rsplit('/').next().unwrap(),
            "name":id,"public_id":public
        });
        let registry:serde_json::Map<String,Value>=CLUSTER_ACTIONS.iter().map(|action|(
            (*action).to_owned(),json!({"resource_types":{"cluster":"arn:acloud:kubernetes:::cluster/*"},
                "required_types":["cluster"]})
        )).collect();
        let wire:super::super::Wire=serde_json::from_value(json!({
            "revision":5,"registry":{"actions":registry},
            "scopes":{
                "system":scope("system","","system",None),
                "a":scope("a","system","account",Some("123456789012")),
                "b":scope("b","system","account",Some("123456789013")),
                "a/dev":scope("a/dev","a","project",Some("1234567890123456")),
                "a/prod":scope("a/prod","a","project",Some("1234567890123457")),
                "b/dev":scope("b/dev","b","project",Some("1234567890123458"))
            },
            "users":{},"members":{},"policies":{},"roles":{},"role_policies":{},
            "resources":{},"groups":{},"user_groups":{},"grants":[]
        })).unwrap();
        let graph=wire.compile().unwrap();
        let actor="fixture-user";
        let (arn,resource_type,_)=DirectoryKind::Node.descriptor();
        let actions=kube_names::Kind::Node.actions();
        // Include a non-project input and distinguish same-action checks by
        // basis, attachment membership and the server-resolved tenant.
        let checks=[("a/prod",b'a',0,&["p1","p2"][..]),
            ("a",b'a',0,&["p1","p2"][..]),("a/dev",b'a',0,&["p1","p2"][..]),
            ("a/dev",b's',0,&["p1","p2"][..]),("a/dev",b'a',1,&["p1","p2"][..]),
            ("b/dev",b'a',0,&["p1","p2"][..]),("a/dev",b'a',0,&["p1"][..])];
        for count in [0,checks.len(),MAX_CHECKS+1]{
            let mut expected=vec![];
            let requests=checks.iter().chain(checks.iter().filter(|(owner,_,_,_)|
                *owner!="a").cycle()).take(count).map(|(owner,basis,action,ids)|{
                expected.push((*basis,super::super::attachment_input(&graph,actor,actions[*action],
                    &Resource{id:arn.clone(),owner:(*owner).into(),name:String::new(),resource_type:resource_type.into()},ids)));
                CollectionCheck{action:actions[*action],owner:&graph.scopes[*owner],policy_ids:(*ids).into(),basis:*basis}
            }).collect();
            let (programs,bases,domains,slots)=compact_collection_requests(&graph,actor,&arn,resource_type,requests).unwrap();
            if count<=MAX_CHECKS {
                assert!(domains.is_empty()&&slots.is_empty());
                assert_eq!(bases.bytes().zip(programs).collect::<Vec<_>>(),expected);
                continue;
            }
            assert_eq!(domains.len(),1);
            assert_eq!(programs.len(),6);
            assert_eq!(slots.len(),expected.len());
            for ((program,member),(basis,request)) in slots.into_iter().zip(expected) {
                let mut expanded=programs[program].clone();
                if let Some(member)=member {
                    expanded["checks"][0]["attributes"]["acloud:workspaceproject"]=json!(domains[&program][member]);
                }
                assert_eq!(bases.as_bytes()[program],basis);
                assert_eq!(expanded,request);
            }
        }
    }

    #[test]
    fn typed_batch_preserves_exact_policy_deny_and_generation() {
        let scope = |id: &str, parent: &str, kind: &str, public: Option<&str>| json!({
            "id":id, "parent":parent, "kind":kind, "slug":id.rsplit('/').next().unwrap(),
            "name":id, "public_id":public,
        });
        let account = "a/team";
        let project = "a/team/dev";
        let foreign = "a/neighbour";
        let peer = "a/team/peer";
        let valid = "arn:acloud:kubernetes:::cluster/guarded";
        let other = "arn:acloud:kubernetes:::cluster/other";
        let stale = "arn:acloud:kubernetes:::cluster/stale";
        let cross = "arn:acloud:kubernetes:::cluster/cross";
        let entry = |id: &str, owner: &str| json!({
            "id":id, "owner":owner, "name":id, "reusable":false,
        });
        let document = |effect: &str, actions: &[&str], resource: &str| json!({
            "Version":"2012-10-17", "Statement":[{"Effect":effect,"Action":actions,"Resource":resource}],
        }).to_string();
        let registry: serde_json::Map<String, Value> = CLUSTER_ACTIONS.iter().map(|action| (
            (*action).to_owned(),
            json!({"resource_types":{"cluster":"arn:acloud:kubernetes:::cluster/*"},
                "required_types":["cluster"]}),
        )).collect();
        let wire: super::super::Wire = serde_json::from_value(json!({
            "revision":5,"registry":{"actions":registry},
            "scopes":{
                "system":scope("system","","system",None),
                (account):scope(account,"system","account",Some("123456789012")),
                (project):scope(project,account,"project",Some("1234567890123456")),
                (peer):scope(peer,account,"project",Some("1234567890123459")),
                (foreign):scope(foreign,"system","account",Some("123456789013")),
            },
            "users":{"fixture-user":false},
            "members":{"fixture-user":{(account):false,(foreign):false}},
            "policies":{
                "p-allow":[entry("p-allow",account),document("Allow",CLUSTER_ACTIONS,"arn:acloud:kubernetes:::cluster/*")],
                "p-deny":[entry("p-deny",project),document("Deny",&["kubernetes:DeleteCluster"],valid)],
            },
            "roles":{"r-allow":entry("r-allow",account),"r-deny":entry("r-deny",project),
                "r-wildcard":{"id":"r-wildcard","owner":account,"name":"Wildcard","reusable":true}},
            "all_projects":[{"kind":"user","subject":"fixture-user","role":"r-wildcard","scope":account}],
            "role_policies":{"r-allow":["p-allow"],"r-deny":["p-deny"]},
            "resources":{},"groups":{},"user_groups":{},
            "grants":[
                {"kind":"user","subject":"fixture-user","role":"r-allow","scope":account},
                {"kind":"user","subject":"fixture-user","role":"r-deny","scope":project}
            ],
        })).unwrap();
        let mut graph = wire.compile().unwrap();
        let targets = [
            json!({"arn":valid,"scope":project,"scope_owner":"1234567890123456"}),
            json!({"arn":other,"scope":project,"scope_owner":"1234567890123456"}),
            json!({"arn":stale,"scope":project,"scope_owner":"1234567890123458"}),
            json!({"arn":cross,"scope":foreign,"scope_owner":"123456789013"}),
        ];
        let request = |resources: &[Value]| json!({
            "scope":account, "role":"r-allow", "operation":"delete", "resources":resources,
        });
        let mut missing = request(&[]);
        missing.as_object_mut().unwrap().remove("operation");
        assert!(serde_json::from_value::<ClusterAuthorize>(missing).is_err());
        let q = serde_json::from_value(request(&targets[..2])).unwrap();
        assert_eq!(authorize(&graph,"fixture-user",q).unwrap_err().0,StatusCode::BAD_REQUEST);
        let mut node_request=request(&targets[..2]);
        node_request["kind"]=json!("node");
        node_request["operation"]=json!("cordon");
        let node=serde_json::from_value(node_request).unwrap();
        assert_eq!(inventory(&graph,"fixture-user",node).unwrap_err().0,StatusCode::BAD_REQUEST);
        let results: Vec<_> = targets.iter().map(|target| {
            let q=serde_json::from_value(request(std::slice::from_ref(target))).unwrap();
            let result=authorize(&graph,"fixture-user",q).unwrap();
            assert_eq!(result["revision"],5);
            assert_eq!(result["items"].as_array().unwrap().len(),1);
            result["items"][0].clone()
        }).collect();
        for (target, operation, expected) in [
            (&targets[1], "update", (true, false)),
            (&targets[1], "delete", (false, true)),
            (&targets[0], "delete", (false, false)),
            (&targets[2], "update", (false, false)),
            (&targets[3], "update", (false, false)),
        ] {
            let mut input = request(std::slice::from_ref(target));
            input["operation"] = json!(operation);
            let result = authorize(&graph, "fixture-user", serde_json::from_value(input).unwrap()).unwrap();
            assert_eq!(result["revision"], 5);
            assert_eq!(result["items"][0]["update"], expected.0);
            assert_eq!(result["items"][0]["delete"], expected.1);
        }
        let node = kube_names::Kind::Node.actions();
        assert_eq!(operation_actions(node, 1), [Some(node[0]), Some(node[1]), None]);
        assert_eq!(operation_actions(node, 2), [Some(node[0]), None, Some(node[2])]);
        let mut pod = request(&[]);
        pod["kind"] = json!("pod");
        pod["operation"] = json!("cordon");
        assert_eq!(
            inventory(&graph, "fixture-user", serde_json::from_value(pod).unwrap()).unwrap_err().0,
            StatusCode::BAD_REQUEST,
        );
        // The selected broad allow cannot suppress an applicable exact deny.
        assert_eq!(results[0]["list"],true);
        assert_eq!(results[0]["delete"],false);
        assert_eq!(results[1]["delete"],true);
        for excluded in &results[2..] {
            assert_eq!(excluded["list"],false);
            assert_eq!(excluded["update"],false);
            assert_eq!(excluded["delete"],false);
        }
        let verify=|graph:&Graph,role:&str,expected:[bool;4]|{
            let actor="fixture-user";
            let active=ActiveRole{account:account.into(),role:role.into()};
            let cached=std::cell::OnceCell::new();
            let loads=std::cell::Cell::new(0);
            for (owner,wanted) in [account,project,peer,foreign].into_iter().zip(expected){
                let old=graph.selected_at(actor,&active,owner).is_ok();
                let once=graph.selected_at_with_bindings(actor,&active,owner,|permits|
                    cached.get_or_init(||{
                        loads.set(loads.get()+1);
                        graph.account_roles(actor,account)
                    }).get(role).is_some_and(permits)).is_ok();
                assert_eq!((old,once),(wanted,wanted),"{role} at {owner}");
            }
            assert_eq!(loads.get(),1);
        };
        verify(&graph,"r-allow",[true,true,true,false]);
        verify(&graph,"r-deny",[true,true,false,false]);
        verify(&graph,"r-wildcard",[false,true,true,false]);
        graph.disabled_accounts.entry("fixture-user".into()).or_default().insert(account.into());
        verify(&graph,"r-allow",[false,false,false,false]);
        verify(&graph,"r-wildcard",[false,false,false,false]);
    }

    #[test]
    fn strict_cluster_arn_is_not_an_inventory_arn() {
        assert!(cluster_arn("arn:acloud:kubernetes:::cluster/c-0123"));
        assert!(!cluster_arn("arn:acloud:kubernetes:::cluster/*"));
        assert!(!cluster_arn("arn:acloud:kubernetes:::cluster/c-a/node/n"));
        assert!(!cluster_arn("arn:aws:kubernetes:::cluster/c-a"));
    }
}

// The product presents no inventory IDs here. Scope selection is structural;
// the Policy service compiles only what the authenticated user can list.
#[derive(Clone,Copy,Deserialize)]
#[serde(rename_all="snake_case")]
enum DirectoryKind { Cluster, Node, Pod }

impl DirectoryKind {
    fn descriptor(self)->(String,&'static str,&'static[&'static str]){
        match self {
            Self::Cluster=>(format!("{}fixture",kube_names::CLUSTER_PREFIX),"cluster",&["kubernetes:ListClusters"]),
            Self::Node=>(kube_names::node_arn("fixture","fixture"),"node",&["kubernetes:ListNodes"]),
            Self::Pod=>(kube_names::pod_arn("fixture","fixture","fixture"),"pod",kube_names::Kind::Pod.actions()),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryOwner { scope:String, scope_owner:String }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CollectionQuery {
    scope:String,
    role:Option<String>,
    kind:DirectoryKind,
    cluster_hint:Option<AttestedResource>,
    inventory_owners:Option<Vec<InventoryOwner>>,
}

fn collection_unavailable()->Fault {
    Fault(StatusCode::SERVICE_UNAVAILABLE,"无法确认 Kubernetes 列表授权范围")
}

type CollectionSlots=(Vec<Value>,String,std::collections::BTreeMap<usize,Vec<String>>,Vec<(usize,Option<usize>)>);

struct CollectionCheck<'a> {
    action:&'static str,
    owner:&'a Scope,
    policy_ids:std::rc::Rc<[&'a str]>,
    basis:u8,
}

fn compact_collection_requests(
    graph:&Graph,actor:&str,arn:&str,resource_type:&str,requests:Vec<CollectionCheck<'_>>,
)->R<CollectionSlots>{
    use crate::iam_runtime::kube_collection_projection::{MAX_CHECKS,MAX_DOMAIN_SLOTS,valid_project_domain};
    use std::collections::BTreeMap;
    let input=|request:&CollectionCheck<'_>|super::attachment_input(graph,actor,request.action,
        &Resource{id:arn.into(),owner:request.owner.id.clone(),name:String::new(),resource_type:resource_type.into()},
        &request.policy_ids);
    // Cluster and node listings previously reached the compact path after
    // roughly MAX_CHECKS/3 owners with one role basis. Keep that crossover
    // after removing the two write projections, so a list-only request
    // does not send the same project program hundreds of times.
    let direct_checks=if matches!(resource_type,"cluster"|"node"){MAX_CHECKS/3}else{MAX_CHECKS};
    if requests.len()<=direct_checks {
        let bases=requests.iter().map(|r|char::from(r.basis)).collect();
        return Ok((requests.iter().map(input).collect(),bases,Default::default(),vec![]));
    }
    if requests.len()>MAX_DOMAIN_SLOTS{return Err(collection_unavailable());}
    // Actor and resource descriptor are constant for this collection.
    // Partition by all remaining attachment-input fields except project ID.
    // The original wire builder renders representatives; Policy alone proves
    // whether a program can be evaluated across its exact project domain.
    type Key<'a>=(u8,&'static str,Option<&'a str>,std::rc::Rc<[&'a str]>);
    let mut buckets:BTreeMap<Key<'_>,BTreeMap<&str,Vec<usize>>>=BTreeMap::new();
    let mut programs=vec![];
    let mut program_bases=String::new();
    let mut slots=vec![(usize::MAX,None);requests.len()];
    for (i,request) in requests.iter().enumerate(){
        let project=request.owner.public_id.as_deref().filter(|_|request.owner.kind=="project");
        if let Some(project)=project {
            let account=graph.account_of(&request.owner.id).and_then(|id|graph.scopes[id].public_id.as_deref());
            buckets.entry((request.basis,request.action,account,request.policy_ids.clone()))
                .or_default().entry(project).or_default().push(i);
        } else {
            slots[i]=(programs.len(),None);
            programs.push(input(request));
            program_bases.push(char::from(request.basis));
        }
    }
    let mut domains=BTreeMap::new();
    for ((basis,_,_,_),owners) in buckets{
        let index=programs.len();
        let first=owners.values().next().and_then(|v|v.first()).ok_or_else(collection_unavailable)?;
        let ids=owners.keys().map(|id|(*id).to_owned()).collect::<Vec<_>>();
        let grouped=ids.len()>1;
        if grouped&&!valid_project_domain(&ids){return Err(collection_unavailable());}
        programs.push(input(&requests[*first]));
        program_bases.push(char::from(basis));
        for (i,positions) in owners.into_values().enumerate(){
            for position in positions{slots[position]=(index,grouped.then_some(i));}
        }
        if grouped{domains.insert(index,ids);}
    }
    if programs.len()>MAX_CHECKS||slots.iter().any(|(i,_)|*i>=programs.len()){return Err(collection_unavailable());}
    Ok((programs,program_bases,domains,slots))
}

pub(super) fn collection(graph:&Graph,actor:&str,q:CollectionQuery)->R<Value> {
    let workspace=workspace(graph,actor,&q.scope,q.role)?;
    let scope=workspace.scope;
    let member=if scope.kind=="account" {
        graph.has_account_membership(actor,workspace.account)&&!graph.account_disabled(actor,workspace.account)
    } else {
        graph.tenant_binding_recipient(actor,&scope.id)
    };
    let mut admission=Vec::new();
    if !member {
        // The former empty-directory admission used the canonical GetAccount/
        // GetProject check (one ARN; no alias). Preserve its two policy bases.
        let kind=if scope.kind=="account"{super::IamKind::Account}else{super::IamKind::Project};
        let action=kind.action();
        if !graph.access(actor,&scope.id)||!graph.registry_action(action){return Err(forbidden());}
        let target=Resource{id:graph.scope_arn(scope).ok_or_else(forbidden)?,owner:scope.id.clone(),
            name:String::new(),resource_type:kind.segment().into()};
        let all=graph.resolve(actor,&target,None);
        if all.is_empty(){return Err(forbidden());}
        admission.push(super::attachment_input(graph,actor,action,&target,&all));
        if let Some(role)=workspace.selected.as_ref(){
            let selection=graph.resolve(actor,&target,Some(role));
            if selection.is_empty(){return Err(forbidden());}
            if selection!=all{admission.push(super::attachment_input(graph,actor,action,&target,&selection));}
        }
    }

    let (arn,resource_type,actions)=q.kind.descriptor();
    if actions.iter().any(|action|!graph.registry_action(action)){return Err(collection_unavailable());}
    let mut requests=Vec::new();
    let mut ranges=Vec::new();
    // Include descendants only for an account directory, and bind every
    // predicate to the exact immutable ID as well as its friendly scope ID.
    // A hint only prunes the same scope set used for the account directory.
    // IAM rechecks its canonical owner; admission, role selection, Policy
    // evaluation and the product SQL's owner fence still apply.
    let exact_owner=q.cluster_hint.as_ref()
        .filter(|hint| scope.kind=="account" && !matches!(q.kind,DirectoryKind::Cluster) && cluster_arn(&hint.arn))
        .and_then(|hint| graph.scopes.get(&hint.scope)
            .filter(|actual| matches_scope(actual,&workspace,&hint.scope_owner)));
    let scoped_owners=q.inventory_owners.as_ref().filter(|owners|
        q.cluster_hint.is_none() && scope.kind=="account" && !matches!(q.kind,DirectoryKind::Cluster)
        && owners.len()<=crate::iam_runtime::kube_collection_projection::MAX_CHECKS).map(|owners|{
        // Distinct directory owners are only candidates. Recheck each
        // generation and membership before building any SQL permission.
        owners.iter().filter_map(|hint| graph.scopes.get(&hint.scope)
            .filter(|actual| matches_scope(actual,&workspace,&hint.scope_owner))
            .map(|actual| (&actual.id,actual)))
            .collect::<std::collections::BTreeMap<_,_>>()
    });
    let project_prefix=format!("{}/",scope.id);
    let projects=graph.scopes.range(project_prefix.clone()..)
        .take_while(|(id,_)|exact_owner.is_none()&&scoped_owners.is_none()&&scope.kind=="account"&&id.starts_with(&project_prefix))
        .map(|(_,candidate)|candidate)
        .filter(|candidate|candidate.kind=="project"&&candidate.parent==scope.id);
    let owners=scoped_owners.as_ref().into_iter().flat_map(|map|map.values().copied());
    let fallback=std::iter::once(exact_owner.unwrap_or(scope)).filter(|_|scoped_owners.is_none());
    // All owners in this request use the same actor, selected role and
    // immutable graph. Reuse only the account's binding set; each project
    // still checks its own ancestry, wildcard applicability and Policy input.
    let selected_bindings=std::cell::OnceCell::new();
    for owner in fallback.chain(projects).chain(owners) {
        if !graph.access(actor,&owner.id)||workspace.selected.as_ref().is_some_and(|role|
            graph.selected_at_with_bindings(actor,role,&owner.id,|permits|
                selected_bindings.get_or_init(||graph.account_roles(actor,&role.account))
                    .get(role.role.as_str()).is_some_and(permits)
            ).is_err()){
            continue;
        }
        let scope_owner=owner.public_id.as_deref().ok_or_else(collection_unavailable)?;
        let target=Resource{id:arn.clone(),owner:owner.id.clone(),name:String::new(),resource_type:resource_type.into()};
        let all=graph.resolve(actor,&target,None);
        if all.is_empty(){continue;}
        let narrowed=workspace.selected.as_ref().map(|role|graph.resolve(actor,&target,Some(role)));
        if narrowed.as_ref().is_some_and(Vec::is_empty){continue;}
        let narrowed=narrowed.filter(|selected|selected!=&all)
            .map(std::rc::Rc::<[&str]>::from);
        let all=std::rc::Rc::<[&str]>::from(all);
        let mut indices=Vec::with_capacity(actions.len());
        for &action in actions {
            let begin=requests.len();
            requests.push(CollectionCheck{action,owner,policy_ids:all.clone(),basis:b'a'});
            if let Some(selected)=&narrowed {
                requests.push(CollectionCheck{action,owner,policy_ids:selected.clone(),basis:b's'});
            }
            indices.push(begin..requests.len());
            if requests.len()>crate::iam_runtime::kube_collection_projection::MAX_DOMAIN_SLOTS{return Err(collection_unavailable());}
        }
        ranges.push((owner.id.as_str(),scope_owner,indices));
    }
    // Even an empty access set must prove the installed Policy revision.
    let (programs,bases,domains,slots)=compact_collection_requests(graph,actor,&arn,resource_type,requests)?;
    let (plans,admitted)=graph.kube_collection_plans(programs,admission,domains,slots,
        graph.decision_log(actor,workspace.selected.as_ref(),&bases))?;
    for result in admitted {
        match result {
            Decision::Allow=>{},
            Decision::ImplicitDeny|Decision::ExplicitDeny=>return Err(forbidden()),
            _=>return Err(collection_unavailable()),
        }
    }
    let mut owners=Vec::new();
    for (scope,scope_owner,indices) in ranges {
        let mut action_plans=Vec::new();
        for range in indices {
            let groups=plans.get(range).ok_or_else(collection_unavailable)?;
            if groups.iter().any(Option::is_none){return Err(collection_unavailable());}
            action_plans.push(groups.iter().map(Option::as_ref).collect::<Option<Vec<_>>>());
        }
        owners.push(json!({"scope":scope,"scope_owner":scope_owner,"actions":action_plans}));
    }
    Ok(json!({"actor":actor,"revision":graph.revision,"owners":owners}))
}
