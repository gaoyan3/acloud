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
    scope: String,
    role: Option<String>,
    resources: Vec<AttestedResource>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InventoryAuthorize {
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
    actions: &[&str],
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
    if actions.iter().any(|action| !graph.registry_action(action)) {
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
    let requests: Vec<_> = actions.iter().map(|action| (*action, &resource)).collect();
    let decisions = evaluate_scoped_many(graph, actor, &requests, workspace.selected.as_ref())?;
    if decisions.len() != actions.len() || decisions.contains(&Decision::Indeterminate) {
        return Err(Fault(
            StatusCode::SERVICE_UNAVAILABLE,
            "无法确认 Kubernetes 资源访问权限",
        ));
    }
    let mut permission = [false; 3];
    for (flag, decision) in permission.iter_mut().zip(decisions) {
        *flag = decision == Decision::Allow;
    }
    Ok(vec![permission])
}

pub(super) fn authorize(graph: &Graph, actor: &str, q: ClusterAuthorize) -> R<Value> {
    let workspace = workspace(graph, actor, &q.scope, q.role)?;
    let permissions = flags(
        graph, actor, &workspace, &q.resources, cluster_arn, "cluster", CLUSTER_ACTIONS,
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
    let workspace = workspace(graph, actor, &q.scope, q.role)?;
    let permissions = flags(
        graph, actor, &workspace, &q.resources, |arn| kube_names::cluster_of(arn, q.kind).is_some(),
        q.kind.segment(), q.kind.actions(),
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
    fn typed_batch_preserves_exact_policy_deny_and_generation() {
        let scope = |id: &str, parent: &str, kind: &str, public: Option<&str>| json!({
            "id":id, "parent":parent, "kind":kind, "slug":id.rsplit('/').next().unwrap(),
            "name":id, "public_id":public,
        });
        let account = "a/team";
        let project = "a/team/dev";
        let foreign = "a/neighbour";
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
                (foreign):scope(foreign,"system","account",Some("123456789013")),
            },
            "users":{"fixture-user":false},
            "members":{"fixture-user":{(account):false,(foreign):false}},
            "policies":{
                "p-allow":[entry("p-allow",account),document("Allow",CLUSTER_ACTIONS,"arn:acloud:kubernetes:::cluster/*")],
                "p-deny":[entry("p-deny",project),document("Deny",&["kubernetes:DeleteCluster"],valid)],
            },
            "roles":{"r-allow":entry("r-allow",account),"r-deny":entry("r-deny",project)},
            "role_policies":{"r-allow":["p-allow"],"r-deny":["p-deny"]},
            "resources":{},"groups":{},"user_groups":{},
            "grants":[
                {"kind":"user","subject":"fixture-user","role":"r-allow","scope":account},
                {"kind":"user","subject":"fixture-user","role":"r-deny","scope":project}
            ],
        })).unwrap();
        let graph = wire.compile().unwrap();
        let targets = [
            json!({"arn":valid,"scope":project,"scope_owner":"1234567890123456"}),
            json!({"arn":other,"scope":project,"scope_owner":"1234567890123456"}),
            json!({"arn":stale,"scope":project,"scope_owner":"1234567890123458"}),
            json!({"arn":cross,"scope":foreign,"scope_owner":"123456789013"}),
        ];
        let request = |resources: &[Value]| json!({
            "scope":account, "role":"r-allow", "resources":resources,
        });
        let q = serde_json::from_value(request(&targets[..2])).unwrap();
        assert_eq!(authorize(&graph,"fixture-user",q).unwrap_err().0,StatusCode::BAD_REQUEST);
        let mut node_request=request(&targets[..2]);
        node_request["kind"]=json!("node");
        let node=serde_json::from_value(node_request).unwrap();
        assert_eq!(inventory(&graph,"fixture-user",node).unwrap_err().0,StatusCode::BAD_REQUEST);
        let results: Vec<_> = targets.iter().map(|target| {
            let q=serde_json::from_value(request(std::slice::from_ref(target))).unwrap();
            let result=authorize(&graph,"fixture-user",q).unwrap();
            assert_eq!(result["revision"],5);
            assert_eq!(result["items"].as_array().unwrap().len(),1);
            result["items"][0].clone()
        }).collect();
        // The selected broad allow cannot suppress an applicable exact deny.
        assert_eq!(results[0]["list"],true);
        assert_eq!(results[0]["delete"],false);
        assert_eq!(results[1]["delete"],true);
        for excluded in &results[2..] {
            assert_eq!(excluded["list"],false);
            assert_eq!(excluded["update"],false);
            assert_eq!(excluded["delete"],false);
        }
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
// the Policy service compiles what the authenticated user can see or operate on.
#[derive(Clone,Copy,Deserialize)]
#[serde(rename_all="snake_case")]
enum DirectoryKind { Cluster, Node, Pod }

impl DirectoryKind {
    fn descriptor(self)->(String,&'static str,&'static[&'static str]){
        match self {
            Self::Cluster=>(format!("{}fixture",kube_names::CLUSTER_PREFIX),"cluster",CLUSTER_ACTIONS),
            Self::Node=>(kube_names::node_arn("fixture","fixture"),"node",kube_names::Kind::Node.actions()),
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

fn compact_collection_requests(requests:Vec<Value>,bases:String)->R<CollectionSlots>{
    use crate::iam_runtime::kube_collection_projection::{MAX_CHECKS,MAX_DOMAIN_SLOTS,valid_project_domain};
    if requests.len()<=MAX_CHECKS{return Ok((requests,bases,Default::default(),vec![]));}
    if requests.len()>MAX_DOMAIN_SLOTS||requests.len()!=bases.len(){return Err(collection_unavailable());}
    // Candidates must be identical except for one trusted project
    // attribute. Policy, not this grouping, decides if they can share.
    type Entries=std::collections::BTreeMap<String,Vec<usize>>;
    let mut buckets=std::collections::BTreeMap::<(u8,String),Entries>::new();
    let mut programs=vec![];
    let mut program_bases=String::new();
    let mut slots=vec![(usize::MAX,None);requests.len()];
    let key="acloud:workspaceproject";
    for (i,(mut request,basis)) in requests.into_iter().zip(bases.bytes()).enumerate(){
        let project=request.get_mut("checks").and_then(Value::as_array_mut)
            .filter(|tuples|tuples.len()==1).and_then(|tuples|tuples[0].get_mut("attributes"))
            .and_then(Value::as_object_mut).and_then(|attrs|attrs.remove(key));
        match project {
            Some(Value::String(owner))=>{
                let shape=serde_json::to_string(&request).map_err(|_|collection_unavailable())?;
                buckets.entry((basis,shape)).or_default().entry(owner).or_default().push(i);
            },
            Some(_)=>return Err(collection_unavailable()),
            None=>{
                slots[i]=(programs.len(),None);
                programs.push(request);
                program_bases.push(char::from(basis));
            },
        }
    }
    let mut domains=std::collections::BTreeMap::new();
    for ((basis,shape),owners) in buckets{
        let index=programs.len();
        let ids=owners.keys().cloned().collect::<Vec<_>>();
        let first=ids.first().ok_or_else(collection_unavailable)?;
        let mut representative:Value=serde_json::from_str(&shape).map_err(|_|collection_unavailable())?;
        representative["checks"][0]["attributes"][key]=json!(first);
        let grouped=ids.len()>1;
        if grouped&&!valid_project_domain(&ids){return Err(collection_unavailable());}
        for (i,positions) in owners.into_values().enumerate(){
            for position in positions{slots[position]=(index,grouped.then_some(i));}
        }
        programs.push(representative);
        program_bases.push(char::from(basis));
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
    let mut bases=String::new();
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
    for owner in fallback.chain(projects).chain(owners) {
        if !graph.access(actor,&owner.id)||workspace.selected.as_ref().is_some_and(|role|
            graph.selected_at(actor,role,&owner.id).is_err()){
            continue;
        }
        let scope_owner=owner.public_id.as_deref().ok_or_else(collection_unavailable)?;
        let target=Resource{id:arn.clone(),owner:owner.id.clone(),name:String::new(),resource_type:resource_type.into()};
        let all=graph.resolve(actor,&target,None);
        if all.is_empty(){continue;}
        let narrowed=workspace.selected.as_ref().map(|role|graph.resolve(actor,&target,Some(role)));
        if narrowed.as_ref().is_some_and(Vec::is_empty){continue;}
        let mut indices=Vec::with_capacity(actions.len());
        for action in actions {
            let begin=requests.len();
            requests.push(super::attachment_input(graph,actor,action,&target,&all));
            bases.push('a');
            if let Some(selected)=narrowed.as_ref().filter(|selected|**selected!=all) {
                requests.push(super::attachment_input(graph,actor,action,&target,selected));
                bases.push('s');
            }
            indices.push(begin..requests.len());
            if requests.len()>crate::iam_runtime::kube_collection_projection::MAX_DOMAIN_SLOTS{return Err(collection_unavailable());}
        }
        ranges.push((owner.id.as_str(),scope_owner,indices));
    }
    // Even an empty access set must prove the installed Policy revision.
    let (programs,bases,domains,slots)=compact_collection_requests(requests,bases)?;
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
        for (i,range) in indices.into_iter().enumerate() {
            let groups=plans.get(range).ok_or_else(collection_unavailable)?;
            if i==0&&groups.iter().any(Option::is_none){return Err(collection_unavailable());}
            // Unsupported write hints must not be displayed as allowed.
            // The exact operation still independently checks Policy.
            action_plans.push(groups.iter().map(Option::as_ref).collect::<Option<Vec<_>>>());
        }
        owners.push(json!({"scope":scope,"scope_owner":scope_owner,"actions":action_plans}));
    }
    Ok(json!({"actor":actor,"revision":graph.revision,"owners":owners}))
}
