//! Scoped IAM console and isolated local review modes, separate from the /v1 publisher.
mod read_batch;
mod account_product;
mod kube_product;
mod workspace_lifecycle;
use crate::http_access::{access, AccessLog, Route};
mod entitlements;
mod explain;
mod resource_catalog;
mod dns_management_page;
mod data_scope;
mod dns_scope_plan;
mod group_members_page;
mod default_roles;
mod workspace_members;
mod account_detail;
mod account_user_relations;
mod relation_authority;
mod account_collection;
mod account_paging;
mod catalog_page;
mod grant_options_page;
mod grant_page;
mod grant_audit;
#[allow(dead_code)] // Restricted creation is not dispatched by any public or internal route.
mod dns_grant_create;
#[allow(dead_code)] // Restricted revocation is not routed until lifecycle acceptance.
mod dns_grant_revoke;
mod restricted_grant_page;
mod snapshot_refresh;
mod shared_sessions;
mod password_reset;
mod readiness;
mod role_policy_audit;
mod project_wildcard;
mod project_page;
mod workspace_project_authority;
mod group_page;
mod user_permission_page;
mod workspace_accounts;
mod workspace_roles;
mod workspace_context;
mod workspace_choices;
use super::{bin, number, utf8, Config, Db, kube_names, resource_name::{Kind as IamKind, Name as IamName}};
use crate::iam_runtime::{Decision, Request as EvalRequest, Snapshot as PolicySnapshot};
use crate::scoped_policy::{encode_validated_bundle,DecisionLogContext,Remote,RemoteError};
use arc_swap::ArcSwap;
use axum::{
    body::to_bytes, extract::{Request, State}, http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response}, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap}, io::{BufRead, BufReader, Cursor},
    net::SocketAddr, sync::{Arc, Mutex}, time::{Duration, Instant},
};

#[derive(Debug)]
pub(super) struct Fault(StatusCode, &'static str);
type R<T> = Result<T, Fault>;
const POLICY_UNAVAILABLE:&str="Policy 边缘未确认当前权限版本";
// Internal classifier. Preserve the existing public 503 body for all callers.
const POLICY_EDGE_ADVANCED:&str="Policy edge advanced";
impl From<String> for Fault {
    fn from(_: String) -> Self { Self(StatusCode::SERVICE_UNAVAILABLE, "数据暂不可用") }
}
impl IntoResponse for Fault {
    fn into_response(self) -> Response {
        let message=if self.1==POLICY_EDGE_ADVANCED{POLICY_UNAVAILABLE}else{self.1};
        (self.0, Json(json!({"error":message}))).into_response()
    }
}
fn bad(s: &'static str) -> Fault { Fault(StatusCode::BAD_REQUEST, s) }
fn forbidden() -> Fault { Fault(StatusCode::FORBIDDEN, "没有此作用域的权限") }
fn not_found() -> Fault { Fault(StatusCode::NOT_FOUND, "记录不存在") }
fn conflict() -> Fault { Fault(StatusCode::CONFLICT, "标识或关系已存在，或版本已变化") }

// Match the policy engine's embedded account owner check for native 12-digit
// ACloud ARNs. Scope ownership and memberships are still enforced separately.
fn scoped_eval_account(arn:&str)->&str{
    arn.strip_prefix("arn:acloud:")
        .and_then(|s|s.splitn(4,':').nth(2))
        .filter(|id|id.len()==12&&id.bytes().all(|b|b.is_ascii_digit()))
        .unwrap_or("111111111111")
}

const DEFAULT_PROJECT: &str = "default";

#[derive(Clone, Serialize, Deserialize)]
struct Scope {
    id: String, parent: String, kind: String, slug: String, name: String,
    #[serde(default)] description: String,
    #[serde(default)] public_id: Option<String>,
}
impl Scope {
    fn is_default_project(&self)->bool {self.kind=="project"&&self.slug==DEFAULT_PROJECT}
}
#[derive(Default,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct PersonDetails {
    #[serde(default)] description:String,
    #[serde(default)] email:String,
    #[serde(default)] phone:String,
}
struct User { username: String, name: String }
#[derive(Clone, Serialize, Deserialize)]
struct Entry { id: String, owner: String, name: String, reusable: bool }
#[derive(Clone, Serialize, Deserialize)]
struct Resource { id: String, owner: String, name: String, resource_type: String }
#[derive(Serialize, Deserialize)]
struct Grant { kind: String, subject: String, role: String, scope: String }
#[derive(Serialize)]
struct Ownership<'a> {
    level: &'a str,
    scope_id: &'a str,
    account_id: Option<&'a str>,
    project_id: Option<&'a str>,
}
struct Graph {
    revision: u64,
    descriptions: BTreeMap<(String,String),String>,
    scopes: BTreeMap<String, Scope>, users: BTreeMap<String, User>,
    login_ids: BTreeMap<String,String>,
    signin_blocked:BTreeSet<String>,
    account_owners: BTreeMap<String,String>,
    account_catalog_ids: BTreeSet<String>,
    group_codes: BTreeMap<String,String>,
    group_created: BTreeMap<String,String>,
    not_resource_allows: BTreeSet<String>,
    workspace_metadata_policies: BTreeMap<String,(bool,bool)>,
    groups_by_code: BTreeMap<String,String>,
    disabled_accounts: BTreeMap<String,BTreeSet<String>>,
    personal_details: BTreeMap<String,PersonDetails>,
    members: BTreeMap<String, BTreeMap<String,bool>>,
    policies: BTreeMap<String,(Entry,String)>, roles: BTreeMap<String,Entry>,
    role_policies: BTreeMap<String,BTreeSet<String>>,
    resources: BTreeMap<String,Resource>, groups: BTreeMap<String,Entry>,
    user_groups: BTreeMap<String,BTreeSet<String>>,
    members_by_group: BTreeMap<String,BTreeSet<String>>,
    group_member_added: BTreeMap<(String,String),String>,
    grants: BTreeMap<(String,String),Vec<(String,String)>>,
    limited: data_scope::Index,
    project_wildcards: project_wildcard::Bindings,
    wildcard_order: BTreeMap<String,Vec<(String,String,String)>>,
    entitlements_index: entitlements::page::Index,
    grant_order: BTreeMap<String, Vec<(String,String,String)>>,
    workspace_member_index: workspace_members::Index,
    evaluator: Evaluator,
    resource_index: resource_catalog::Index,
    catalog_index: catalog_page::Index,
}
tokio::task_local! { static POLICY_ENTRY_SERVICE: &'static str; }

fn policy_entry_service(path:&str)->&'static str {
    if path.starts_with("/api/scoped/account-admin/")||matches!(path,password_reset::INTERNAL_ROUTE|password_reset::STATUS_ROUTE) {"acloud-account-server"}
    else if path.starts_with("/api/scoped/dns/") {"acloud-dns-server"}
    else if path.starts_with("/api/scoped/kubernetes/")||path.starts_with("/api/kubernetes/")
        {"acloud-kubernetes-server"}
    else {"acloud-iam-server"}
}

fn blocking_with_policy_entry<R:Send+'static>(run:impl FnOnce()->R+Send+'static)->tokio::task::JoinHandle<R>{
    let entry=POLICY_ENTRY_SERVICE.try_with(|service|*service).ok();
    tokio::task::spawn_blocking(move||match entry {
        Some(service)=>POLICY_ENTRY_SERVICE.sync_scope(service,run),
        None=>run(),
    })
}

use crate::iam_runtime::dns_collection_projection::{self,Coverage as DnsCoverage};
enum Evaluator{
    Remote{client:Remote, hash:String,bundle:axum::body::Bytes,actions:BTreeSet<String>},
    Review(PolicySnapshot),
}
impl Graph {
    fn evaluate_batch(&self,checks:Vec<Value>)->R<Vec<Decision>>{
        self.evaluate_logged(checks,DecisionLogContext::default())
    }
    fn dns_collection_decisions(&self,checks:Vec<Value>,projects:&[usize],log:DecisionLogContext<'_>)
        ->R<(Vec<Decision>,BTreeMap<usize,DnsCoverage>)>{
        match &self.evaluator{
            Evaluator::Remote{client,hash,..}=>{
                client.decide_dns(self.revision,hash,checks,projects,log)
                    .map_err(|error|Fault(StatusCode::SERVICE_UNAVAILABLE,match error{
                        RemoteError::Unavailable=>POLICY_UNAVAILABLE,
                        RemoteError::EdgeAdvanced=>POLICY_EDGE_ADVANCED,
                    }))
            },
            Evaluator::Review(snapshot)=>{
                let mut decisions=Vec::with_capacity(checks.len());
                let mut projections=BTreeMap::new();
                for (i,check) in checks.into_iter().enumerate(){
                    let mut req:EvalRequest=serde_json::from_value(check).map_err(|_|bad("鉴权输入无效"))?;
                    let plan=snapshot.prepare(&mut req).map_err(|_|bad("资源不符合该动作的资源类型"))?;
                    decisions.push(plan.evaluate().decision);
                    if projects.contains(&i){projections.insert(i,dns_collection_projection::deny_plan(&plan));}
                }
                Ok((decisions,projections))
            },
        }
    }
    fn workspace_project_plans(&self,checks:Vec<Value>,log:DecisionLogContext<'_>)
        ->R<Vec<Option<crate::iam_runtime::workspace_project_projection::Plan>>>{
        self.workspace_project_domain_plans(checks,BTreeMap::new(),log)
    }
    fn workspace_project_domain_plans(&self,checks:Vec<Value>,domains:BTreeMap<usize,Vec<String>>,log:DecisionLogContext<'_>)
        ->R<Vec<Option<crate::iam_runtime::workspace_project_projection::Plan>>>{
        match &self.evaluator{
            Evaluator::Remote{client,hash,..}=>client.workspace_projects(self.revision,hash,checks,domains,log)
                .map_err(|error|Fault(StatusCode::SERVICE_UNAVAILABLE,match error{
                    RemoteError::Unavailable=>POLICY_UNAVAILABLE,
                    RemoteError::EdgeAdvanced=>POLICY_EDGE_ADVANCED,
                })),
            Evaluator::Review(_)=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_UNAVAILABLE)),
        }
    }
    fn group_source_plans(&self,checks:Vec<Value>,domains:BTreeMap<usize,Vec<String>>,log:DecisionLogContext<'_>)
        ->R<Vec<Option<crate::iam_runtime::group_source_projection::DecisionNode>>>{
        match &self.evaluator{
            Evaluator::Remote{client,hash,..}=>client.group_sources(self.revision,hash,checks,domains,log)
                .map_err(|error|Fault(StatusCode::SERVICE_UNAVAILABLE,match error{
                    RemoteError::Unavailable=>POLICY_UNAVAILABLE,
                    RemoteError::EdgeAdvanced=>POLICY_EDGE_ADVANCED,
                })),
            Evaluator::Review(_)=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_UNAVAILABLE)),
        }
    }
    fn account_collection_plans(&self,checks:Vec<Value>,admission:Vec<Value>,domains:BTreeMap<usize,Vec<String>>,log:DecisionLogContext<'_>)
        ->R<(Vec<Option<crate::iam_runtime::account_collection_projection::AccountProof>>,Vec<Decision>)>{
        match &self.evaluator{
            Evaluator::Remote{client,hash,..}=>client.account_collections(self.revision,hash,checks,admission,domains,log)
                .map_err(|error|Fault(StatusCode::SERVICE_UNAVAILABLE,match error{
                    RemoteError::Unavailable=>POLICY_UNAVAILABLE,
                    RemoteError::EdgeAdvanced=>POLICY_EDGE_ADVANCED,
                })),
            Evaluator::Review(_)=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_UNAVAILABLE)),
        }
    }
    fn kube_collection_plans(&self,checks:Vec<Value>,admission:Vec<Value>,
        domains:BTreeMap<usize,Vec<String>>,slots:Vec<(usize,Option<usize>)>,log:DecisionLogContext<'_>)
        ->R<(Vec<Option<crate::iam_runtime::kube_collection_projection::Collection>>,Vec<Decision>)>{
        match &self.evaluator {
            Evaluator::Remote{client,hash,..}=>client.kube_collections(self.revision,hash,checks,admission,domains,slots,log)
                .map_err(|error|Fault(StatusCode::SERVICE_UNAVAILABLE,match error{
                    RemoteError::Unavailable=>POLICY_UNAVAILABLE,
                    RemoteError::EdgeAdvanced=>POLICY_EDGE_ADVANCED,
                })),
            Evaluator::Review(_)=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_UNAVAILABLE)),
        }
    }
    fn decision_log<'a>(&'a self, requester:&'a str, selected:Option<&'a ActiveRole>, bases:&'a str)->DecisionLogContext<'a>{
        DecisionLogContext{entry_service:POLICY_ENTRY_SERVICE.try_with(|service|*service).ok(),
            requester:Some(requester),username:self.users.get(requester).map(|u|u.username.as_str()),
            selected_role:selected.map(|r|r.role.as_str()),bases:Some(bases)}
    }
    fn evaluate_logged(&self,checks:Vec<Value>,log:DecisionLogContext<'_>)->R<Vec<Decision>>{
        match &self.evaluator{
            Evaluator::Remote{client,hash,..}=>client.decide(self.revision,hash,checks,log)
                .map_err(|error|Fault(StatusCode::SERVICE_UNAVAILABLE,match error{
                    RemoteError::Unavailable=>POLICY_UNAVAILABLE,
                    RemoteError::EdgeAdvanced=>POLICY_EDGE_ADVANCED,
                })),
            Evaluator::Review(snapshot)=>checks.into_iter().map(|value|{
                let mut req:EvalRequest=serde_json::from_value(value).map_err(|_|bad("鉴权输入无效"))?;
                Ok(snapshot.prepare(&mut req).map_err(|_|bad("资源不符合该动作的资源类型"))?.evaluate().decision)
            }).collect(),
        }
    }
}
impl Graph {
    // Legacy users already have id == username. New users have separate keys.
    fn user_id<'a>(&'a self, value:&str)->Option<&'a str>{
        self.users.get_key_value(value).map(|(id,_)|id.as_str())
            .or_else(||self.login_ids.get(value).map(String::as_str))
    }
    fn ancestry<'a>(&'a self, scope: &str) -> Vec<&'a str> {
        let mut result=Vec::new();
        let mut node=self.scopes.get(scope);
        while let Some(s)=node {
            result.push(s.id.as_str());
            node=self.scopes.get(&s.parent);
        }
        result
    }
    fn contains(&self, ancestor:&str, child:&str)->bool {
        self.ancestry(child).contains(&ancestor)
    }
    fn account_disabled(&self,user:&str,scope:&str)->bool{
        let Some(accounts)=self.disabled_accounts.get(user) else{return false;};
        self.scopes.get(scope).is_some_and(|s|match s.kind.as_str(){
            "account"=>accounts.contains(&s.id),"project"=>accounts.contains(&s.parent),_=>false,
        })
    }
    fn has_account_membership(&self,user:&str,account:&str)->bool{
        self.members.get(user).is_some_and(|m|m.keys().any(|id|
            id==account||self.scopes.get(id).is_some_and(|p|p.kind=="project"&&p.parent==account)))
    }
    fn scoped_membership(&self,user:&str,scope:&str)->(bool,bool){
        let Some(membership)=self.members.get(user) else{return (false,false);};
        let direct=membership.contains_key(scope);
        let inherited=self.scopes.get(scope).is_some_and(|s|s.kind=="project"&&membership.contains_key(&s.parent));
        (direct,inherited)
    }
    fn has_direct_role(&self,user:&str,role:&str,scope:&str)->bool{
        self.grants.get(&("user".into(),user.into())).into_iter().flatten().any(|(r,s)|r==role&&s==scope)
    }
    fn system_principal(&self,user:&str)->bool{
        self.grants.get(&("user".into(),user.into())).into_iter().flatten().any(|(role,scope)|
            scope=="system"&&self.roles.get(role).is_some_and(|entry|self.can_reference(entry,scope))
            &&self.role_policies.get(role).is_some_and(|policies|!policies.is_empty()))
    }
    fn workspace_member(&self,user:&str,scope:&str)->bool{
        self.members.get(user).is_some_and(|members|self.ancestry(scope).iter().any(|id|members.contains_key(*id)))
    }
    // Tenant bindings require membership independently of the recipient's
    // system permissions. Policy still authorizes the actor for each change.
    fn tenant_binding_recipient(&self,user:&str,scope:&str)->bool{
        self.workspace_member(user,scope)&&!self.account_disabled(user,scope)
    }
    fn access(&self, user:&str, scope:&str)->bool {
        self.access_with_principal(user,scope,||self.system_principal(user))
    }
    fn access_with_principal(&self,user:&str,scope:&str,system_principal:impl FnOnce()->bool)->bool{
        if !self.users.contains_key(user)||!self.scopes.contains_key(scope)||self.account_disabled(user,scope){return false;}
        system_principal()||self.workspace_member(user,scope)
    }
    // Relation reads are authorized against the viewer separately. Suspending
    // an account revokes its use, but does not delete the subject's membership
    // or the role and group bindings a permitted operator needs to inspect.
    fn member_scope_for_inspection(&self,viewer:&str,subject:&str,scope:&str)->bool{
        if scope=="system"{return self.access(subject,scope);}
        self.workspace_member(subject,scope)&&(viewer!=subject||!self.account_disabled(subject,scope))
    }
    fn account_visible(&self, user:&str, account:&str)->bool {
        self.scopes.get(account).is_some_and(|s|s.kind=="account")
            && !self.account_disabled(user,account)
            && (self.access(user,account)||self.has_account_membership(user,account))
    }
    fn account_of(&self, scope:&str)->Option<&str>{
        self.ancestry(scope).into_iter().find(|id|self.scopes[*id].kind=="account")
    }
    fn ownership(&self, id:&str)->Option<Ownership<'_>> {
        let scope=self.scopes.get(id)?;
        Some(Ownership {
            level:&scope.kind, scope_id:&scope.id,
            account_id:self.account_of(id),
            project_id:(scope.kind=="project").then_some(scope.id.as_str()),
        })
    }
    fn scope_arn(&self, scope:&Scope)->Option<String>{
        let id=scope.public_id.as_deref()?;
        let (account,kind)=match scope.kind.as_str(){
            "account"=>(id,IamKind::Account),
            "project"=>(self.scopes.get(&scope.parent)?.public_id.as_deref()?,IamKind::Project),
            _=>return None,
        };
        IamName{account:Some(account),project:None,kind,id}.render()
    }
    fn user_arn(&self,id:&str)->Option<String>{
        IamName{account:None,project:None,kind:IamKind::User,id}.render()
    }
    fn entry_arn_leaf(&self,kind:IamKind,e:&Entry,code:Option<&str>)->Option<String>{
        let owner=self.scopes.get(&e.owner)?;
        let account=if owner.kind=="system"{None}else{
            Some(self.scopes.get(self.account_of(&owner.id)?)?.public_id.as_deref()?)
        };
        let project=if owner.kind=="project"{Some(owner.public_id.as_deref()?)}else{None};
        let id=if let Some(code)=code{code}else{e.id.strip_prefix(&format!("{}/",owner.id))?};
        IamName{account,project,kind,id}.render()
    }
    fn entry_arn(&self,kind:IamKind,e:&Entry)->Option<String>{
        let code=if kind==IamKind::Group{self.group_codes.get(&e.id).map(String::as_str)}else{None};
        self.entry_arn_leaf(kind,e,code)
    }
    fn iam_entry_refs_read_checked(&self,actor:&str,view:&str,active:Option<&ActiveRole>,kind:IamKind,e:&Entry)->R<bool>{
        let primary=self.entry_arn(kind,e);
        let legacy=if kind==IamKind::Group&&self.group_codes.contains_key(&e.id){self.entry_arn_leaf(kind,e,None)}else{None};
        self.iam_read_aliases_checked(actor,view,active,kind,
            [primary.as_deref(),legacy.as_deref().filter(|alias|Some(*alias)!=primary.as_deref())])
    }
    fn iam_read_checked(&self,actor:&str,view:&str,active:Option<&ActiveRole>,kind:IamKind,arn:Option<&str>)->R<bool>{
        self.iam_read_aliases_checked(actor,view,active,kind,[arn,None])
    }
    fn iam_read_aliases_checked(&self,actor:&str,view:&str,active:Option<&ActiveRole>,kind:IamKind,arns:[Option<&str>;2])->R<bool>{
        if !self.access(actor,view)||arns[0].is_none(){return Ok(false);}
        let action=kind.action();
        let check=|arn:&str,selection:Option<&ActiveRole>,without_complements:bool|->R<Decision>{
            let target=Resource{id:arn.to_owned(),owner:view.to_owned(),name:String::new(),resource_type:kind.segment().to_owned()};
            let mut attachments=self.resolve(actor,&target,selection);
            if without_complements{attachments.retain(|id|!self.not_resource_allows.contains(*id));}
            if attachments.is_empty()||!self.registry_action(action){return Ok(Decision::ImplicitDeny);}
            // Scope membership and ownership are checked above. Reuse the
            // scoped console's IAM-engine identity domain, not AWS tenancy.
            let engine_account=scoped_eval_account(arn);
            let owner=self.ownership(view);
            let acct=owner.as_ref().and_then(|s|s.account_id).and_then(|id|self.scopes[id].public_id.as_deref());
            let proj=owner.as_ref().and_then(|s|s.project_id).and_then(|id|self.scopes[id].public_id.as_deref());
            let mut attributes=json!({"acloud:resourcearn":arn});
            if let Some(v)=acct{attributes["acloud:workspaceaccount"]=json!(v);}
            if let Some(v)=proj{attributes["acloud:workspaceproject"]=json!(v);}
            let input=json!({"action":action,
                "caller":{"kind":"user","id":format!("arn:aws:iam::{engine_account}:user/{actor}"),
                    "account":engine_account,"identity_scopes":attachments},
                "checks":[{"action":action,"resource":arn,"resource_type":kind.segment(),
                    "resource_account":engine_account,"attributes":attributes}]});
            self.evaluate_logged(vec![input],self.decision_log(actor,active,if selection.is_some(){"s"}else{"a"})).map(|v|v[0])
        };
        let check_aliases=|selection:Option<&ActiveRole>|->R<Decision>{
            let mut outcome=Decision::ImplicitDeny;
            for arn in arns.into_iter().flatten(){
                match check(arn,selection,false)?{
                    Decision::ExplicitDeny=>return Ok(Decision::ExplicitDeny),
                    Decision::Indeterminate|Decision::Stale|Decision::Cancelled=>outcome=Decision::Indeterminate,
                    Decision::Allow if outcome==Decision::ImplicitDeny=>outcome=Decision::Allow,
                    _=>{}
                }
            }
            // A complement Allow must not gain access through a second spelling
            // of an excluded resource. Require a positive proof from another policy
            // after checking ALL originals for explicit denies.
            if outcome==Decision::Allow&&arns[1].is_some(){
                let target=Resource{id:String::new(),owner:view.to_owned(),name:String::new(),resource_type:kind.segment().to_owned()};
                if self.resolve(actor,&target,selection).iter().any(|id|self.not_resource_allows.contains(*id))
                {
                    for arn in arns.into_iter().flatten(){
                        if check(arn,selection,true)?==Decision::Allow{return Ok(Decision::Allow);}
                    }
                    return Ok(Decision::ImplicitDeny);
                }
            }
            Ok(outcome)
        };
        let decision=match (check_aliases(None)?,active){
            (Decision::Allow,Some(role))=>check_aliases(Some(role))?,
            (decision,_)=>decision,
        };
        if decision==Decision::Indeterminate{
            return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定"));
        }
        Ok(decision==Decision::Allow)
    }
    fn bindings(&self,user:&str)->impl Iterator<Item=(&str,&str)>+'_ {
        self.bindings_in(user, |_| true)
    }

    fn bindings_in<'a,F:Fn(&str)->bool>(&'a self,user:&str,within:F)->impl Iterator<Item=(&'a str,&'a str)>+use<'a,F> {
        self.binding_sources_in(user,within).map(|(role,scope,_)|(role,scope))
    }

    fn binding_sources_in<'a,F:Fn(&str)->bool>(&'a self,user:&str,within:F)
        ->impl Iterator<Item=(&'a str,&'a str,Option<&'a str>)>+use<'a,F>{
        let recipient=user.to_owned();
        let user=recipient.clone();
        std::iter::once(("user",user.clone())).chain(self.user_groups.get(&user).into_iter()
            .flatten().filter(move|g|self.groups.get(*g).is_some_and(|g|self.tenant_binding_recipient(&user,&g.owner)))
            .map(|g|("group",g.clone())))
            .flat_map(move|(kind,id)|self.grants.get_key_value(&(kind.into(),id)).into_iter()
                .flat_map(move|((_,subject),rows)|rows.iter().map(move|(role,scope)|
                    (role,scope,(kind=="group").then_some(subject.as_str())))))
            .filter_map({
                let mut last_tenant_scope = None;
                move |(role, scope, group)| {
                    if !within(scope)||!self.roles.get(role).is_some_and(|entry| self.can_reference(entry, scope)) {
                        return None;
                    }
                    if scope != "system" {
                        // Bindings commonly share a tenant scope. The recipient
                        // and grant graph stay fixed for this iterator.
                        let eligible = match last_tenant_scope {
                            Some((previous, eligible)) if previous == scope.as_str() => eligible,
                            _ => {
                                let eligible = self.tenant_binding_recipient(&recipient, scope);
                                last_tenant_scope = Some((scope.as_str(), eligible));
                                eligible
                            }
                        };
                        if !eligible { return None; }
                    }
                    Some((role.as_str(), scope.as_str(),group))
                }
            })
    }
    fn role_bindings(&self,user:&str,account:&Scope,id:&str)->BTreeSet<&str>{
        if !self.account_visible(user,&account.id){return BTreeSet::new();}
        self.bindings(user).filter_map(|(role,scope)|
            (role==id&&(scope=="system"||self.account_of(scope)==Some(account.id.as_str()))&&self.access(user,scope))
                .then_some(scope)).collect()
    }
    fn account_roles(&self, user:&str, account:&str)->BTreeMap<&str,BTreeSet<&str>> {
        let mut result=BTreeMap::<&str,BTreeSet<&str>>::new();
        if !self.account_visible(user,account){return result;}
        for (role,scope) in self.bindings(user){
            if (scope=="system"||self.account_of(scope)==Some(account))&&self.access(user,scope)&&self.roles.contains_key(role){
                result.entry(role).or_default().insert(scope);
            }
        }
        result
    }
    fn selected(&self,user:&str,selection:&ActiveRole)->R<()> {
        if self.account_roles(user,&selection.account).contains_key(selection.role.as_str())
            ||project_wildcard::roles_for_account(self,user,&selection.account).any(|id|id==selection.role){Ok(())}
        else{Err(Fault(StatusCode::FORBIDDEN,"该角色未授权、已撤销，或不属于当前账号"))}
    }
    fn selected_at(&self,user:&str,active:&ActiveRole,scope:&str)->R<()> {
        self.selected_at_with_bindings(user,active,scope,|permits|
            self.account_roles(user,&active.account).get(active.role.as_str()).is_some_and(permits))
    }
    fn selected_at_with_bindings(
        &self,user:&str,active:&ActiveRole,scope:&str,
        bound_role:impl FnOnce(&dyn Fn(&BTreeSet<&str>)->bool)->bool,
    )->R<()> {
        if self.scopes.get(scope).is_some_and(|p|p.kind=="project"&&p.parent==active.account
            &&self.access(user,scope)&&project_wildcard::roles(self,user,p).any(|id|id==active.role)){
            return Ok(());
        }
        if self.account_of(scope)==Some(active.account.as_str())&&bound_role(&|bindings|
            self.scopes[scope].kind=="account"||self.ancestry(scope).iter().any(|s|bindings.contains(s))){
            Ok(())
        }else{Err(Fault(StatusCode::FORBIDDEN,"角色在此账号或项目不可用"))}
    }
    fn can_reference(&self, e:&Entry, scope:&str)->bool {
        e.owner==scope || (e.reusable && self.contains(&e.owner,scope))
    }
    fn linked_policy_ids<'a>(&'a self,role:&'a Entry)->impl Iterator<Item=&'a str>+'a{
        self.role_policies.get(&role.id).into_iter().flatten().filter(|id|
            self.policies.get(*id).is_some_and(|(policy,_)|self.can_reference(policy,&role.owner)))
            .map(String::as_str)
    }
    fn own_session_policies(&self,user:&str,resource:&Resource)->Vec<&str>{
        // The caller constructs the resource from the authenticated user.
        // A direct role bound at system scope can describe self-service without
        // making the user a workspace member or changing normal role selection.
        self.resolve(user,resource,None)
    }
    fn resolve(&self,user:&str,resource:&Resource, selection:Option<&ActiveRole>)->Vec<&str> {
        self.resolve_with_sources(user,resource,selection,|_,_,_,_|{})
    }
    // The diagnostic path observes the same eligible bindings as enforcement.
    fn resolve_with_sources(&self,user:&str,resource:&Resource,selection:Option<&ActiveRole>,
        mut visit:impl FnMut(&Entry,&str,Option<&str>,bool))->Vec<&str>{
        if !self.access(user,&resource.owner) {return vec![];}
        if selection.is_some_and(|s|self.account_of(&resource.owner)!=Some(s.account.as_str())){return vec![];}
        let ancestors=self.ancestry(&resource.owner);
        // The owner just passed access(). Cache only that same graph lookup
        // for each ancestor inside this resolution, never a Policy verdict.
        // Normal system/account/project chains fit without heap allocation.
        let mut ancestor_access=[Some(true),None,None];
        let mut scopes=BTreeSet::new();
        for (role,scope,group) in self.binding_sources_in(user,|scope|ancestors.contains(&scope)) {
            if selection.is_some_and(|s|s.role!=role){continue;}
            let Some(index)=ancestors.iter().position(|id|*id==scope) else{continue;};
            let allowed=match ancestor_access.get_mut(index){
                Some(cached)=>*cached.get_or_insert_with(||self.access(user,scope)),
                None=>self.access(user,scope),
            };
            if allowed {
                if let Some(entry)=self.roles.get(role){
                    visit(entry,scope,group,false);
                    scopes.extend(self.linked_policy_ids(entry));
                }
            }
        }
        // Only real project resources may inherit the wildcard. Account
        // resources and other accounts never see these attachments.
        if let Some(project)=self.scopes.get(&resource.owner).filter(|s|s.kind=="project"){
            for (role,group) in project_wildcard::sources(self,user,&project.parent){
                if selection.is_some_and(|s|s.role!=role){continue;}
                if let Some(entry)=self.roles.get(role){
                    visit(entry,&project.parent,group,true);
                    scopes.extend(self.linked_policy_ids(entry));
                }
            }
        }
        scopes.into_iter().collect()
    }
}

fn each(db:&Db, query:&str, mut f: impl FnMut(Vec<String>)->Result<(),String>)->Result<(),String> {
    let mut rows=db.rows(query)?;
    while let Some(row)=rows.next()? {
        f(row.iter().map(|v|utf8(v).map(str::to_owned)).collect::<Result<_,_>>()?)?;
    }
    Ok(())
}
fn revision(db:&Db,lock:bool)->Result<u64,String>{
    let sql=if lock {"SELECT revision FROM scoped_revision WHERE id=1 FOR UPDATE"} else {"SELECT revision FROM scoped_revision WHERE id=1"};
    let r=db.one(sql)?.ok_or("missing scoped revision")?;
    number(&r[0])
}
fn verify_schema(db:&Db)->Result<(),String>{
    if db.one("SELECT 1 FROM scoped_scope s LEFT JOIN scoped_workspace_number n ON n.scope_id=s.id
        WHERE s.kind IN ('account','project') AND n.public_id IS NULL LIMIT 1")?.is_some() {
        return Err("legacy account or project ID missing: check tools/sql/acloud-iam/admin.sql and workspace identity data".into());
    }
    if db.one("SELECT 1 FROM scoped_scope a LEFT JOIN scoped_scope p ON p.parent_id=a.id AND p.slug='default'
        WHERE a.kind='account' AND p.id IS NULL LIMIT 1")?.is_some(){
        return Err("legacy default project missing: check tools/sql/acloud-iam/admin.sql and workspace identity data".into());
    }
    db.one("SELECT operation_id FROM scoped_workspace_delete_journal LIMIT 0")
        .map_err(|_|"workspace delete journal missing: run tools/sql/acloud-iam/ddl.sql manually")?;
    db.one("SELECT revision FROM scoped_role_grant_audit LIMIT 0")
        .map_err(|_|"role grant audit table missing: run tools/sql/acloud-iam/ddl.sql manually")?;
    Ok(())
}
fn has_group_created(db:&Db)->Result<bool,String>{
    Ok(db.one("SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='scoped_group_created' LIMIT 1")?.is_some())
}
fn has_group_member_added(db:&Db)->Result<bool,String>{
    Ok(db.one("SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='scoped_group_member_added' LIMIT 1")?.is_some())
}
fn load(db:&Db, head:&Value, remote:&Remote, previous:Option<&Graph>)->Result<Graph,String>{
    let revision=revision(db,false)?;
    let mut scopes=BTreeMap::new();
    each(db,"SELECT s.id,COALESCE(s.parent_id,''),s.kind,s.slug,s.name,COALESCE(m.description,''),COALESCE(n.public_id,'') FROM scoped_scope s LEFT JOIN scoped_scope_metadata m ON m.scope_id=s.id LEFT JOIN scoped_workspace_number n ON n.scope_id=s.id",|r|{
        let [id,parent,kind,slug,name,description,number]:[String;7]=r.try_into().map_err(|_|"scope row shape")?;
        scopes.insert(id.clone(),Scope{id,parent,kind,slug,name,description,public_id:(!number.is_empty()).then_some(number)}); Ok(())
    })?;
    let mut users=BTreeMap::new();
    let mut login_ids=BTreeMap::new();
    each(db,"SELECT u.id,COALESCE(l.username,u.id),u.name FROM scoped_user u LEFT JOIN scoped_user_login l ON l.user_id=u.id",|r|{
        let [id,username,name]:[String;3]=r.try_into().map_err(|_|"user row shape")?;
        if login_ids.insert(username.clone(),id.clone()).is_some(){return Err("duplicate username".into());}
        users.insert(id,User{username,name});Ok(())
    })?;
    let mut members=BTreeMap::<String,BTreeMap<String,bool>>::new();
    // Membership records scope only; roles and policies grant authority.
    each(db,"SELECT user_id,scope_id FROM scoped_member",|r|{
        let [u,s]:[String;2]=r.try_into().map_err(|_|"member row shape")?;
        members.entry(u).or_default().insert(s,false);Ok(())
    })?;
    let mut account_owners=BTreeMap::new();
    each(db,"SELECT account_id,user_id FROM scoped_account_owner",|r|{
        let [account,user]:[String;2]=r.try_into().map_err(|_|"account owner row shape")?;
        if !scopes.get(&account).is_some_and(|s|s.kind=="account")
            ||!members.get(&user).is_some_and(|m|m.contains_key(&account)){
            return Err("inconsistent account owner membership".into());
        }
        account_owners.insert(account,user);Ok(())
    })?;
    let mut signin_blocked=BTreeSet::new();
    // Manual sign-in blocks and unfinished password resets both deny login.
    // Keep their storage independent so enabling login cannot end a reset.
    each(db,"SELECT user_id FROM scoped_person_signin_block
        UNION ALL SELECT user_id FROM scoped_person_reset_hold",|r|{
        let [user]:[String;1]=r.try_into().map_err(|_|"signin block row shape")?;
        if !users.contains_key(&user){return Err("unknown blocked identity".into());}
        signin_blocked.insert(user);Ok(())
    }).map_err(|_|"sign-in block or reset hold schema missing or invalid: apply IAM ddl.sql first".to_owned())?;
    let mut disabled_accounts=BTreeMap::<String,BTreeSet<String>>::new();
    each(db,"SELECT user_id,account_id FROM scoped_account_suspension",|r|{
        let [user,account]:[String;2]=r.try_into().map_err(|_|"suspension row shape")?;
        disabled_accounts.entry(user).or_default().insert(account);Ok(())
    })?;
    let mut personal_details=BTreeMap::new();
    each(db,"SELECT user_id,description,email,phone FROM scoped_person_details",|r|{
        let [id,description,email,phone]:[String;4]=r.try_into().map_err(|_|"person details row shape")?;
        personal_details.insert(id,PersonDetails{description,email,phone});Ok(())
    })?;
    let mut policies=BTreeMap::new();
    let mut not_resource_allows=BTreeSet::new();
    let mut workspace_metadata_policies=BTreeMap::new();
    {
        // Finish (or drop) this result before doing more work on the same
        // transaction. The loop only decodes rows and builds local indexes.
        let mut rows=db.streaming_rows("SELECT id,owner,name,reusable,doc FROM scoped_policy")?;
        while let Some([id,owner,name,reusable,doc])=rows.next_utf8::<5>()?{
            let body=serde_json::from_str::<Value>(&doc).map_err(|e|e.to_string())?;
            let statements=&body["Statement"];
            let complement=|s:&Value|s["Effect"]=="Allow"&&s.get("NotResource").is_some();
            if statements.as_array().map_or_else(||complement(statements),|items|items.iter().any(complement)){
                not_resource_allows.insert(id.clone());
            }
            let metadata=workspace_context::metadata_candidates(statements);
            if metadata!=(false,false){workspace_metadata_policies.insert(id.clone(),metadata);}
            policies.insert(id.clone(),(Entry{id,owner,name,reusable:reusable=="1"},doc));
        }
    }
    let read_entries=|query:&str|->Result<BTreeMap<String,Entry>,String>{
        let mut result=BTreeMap::new();
        each(db,query,|r|{
            let [id,owner,name,reusable]:[String;4]=r.try_into().map_err(|_|"catalog row shape")?;
            result.insert(id.clone(),Entry{id,owner,name,reusable:reusable=="1"});Ok(())
        })?;
        Ok(result)
    };
    let roles=read_entries("SELECT id,owner,name,reusable FROM scoped_role")?;
    let groups=read_entries("SELECT id,owner,name,0 FROM scoped_group")?;
    let mut group_created=BTreeMap::new();
    if has_group_created(db)?{
        each(db,"SELECT group_id,created_at FROM scoped_group_created",|r|{
            let [id,date]:[String;2]=r.try_into().map_err(|_|"group creation row shape")?;
            group_created.insert(id,date);Ok(())
        })?;
    }
    let mut group_codes=BTreeMap::new();
    let mut groups_by_code=BTreeMap::new();
    each(db,"SELECT group_id,owner,code FROM scoped_group_code",|r|{
        let [id,owner,code]:[String;3]=r.try_into().map_err(|_|"group code row shape")?;
        let key=id_in(&owner,&code);
        if !valid_group_code(&code)||!groups.get(&id).is_some_and(|group|group.owner==owner)
            ||(key!=id&&groups.contains_key(&key))||groups_by_code.insert(key,id.clone()).is_some(){
            return Err("invalid group code or conflicting old group ID".into());
        }
        group_codes.insert(id,code);Ok(())
    })?;
    let mut descriptions=BTreeMap::new();
    each(db,"SELECT 'role',role_id,description FROM scoped_role_description UNION ALL SELECT 'group',group_id,description FROM scoped_group_description UNION ALL SELECT 'policy',policy_id,description FROM scoped_policy_description",|r|{
        let [kind,id,description]=r.try_into().map_err(|_|"description row shape")?;
        descriptions.insert((kind,id),description);Ok(())
    })?;
    let mut role_policies=BTreeMap::<String,BTreeSet<String>>::new();
    each(db,"SELECT role_id,policy_id FROM scoped_role_policy",|r|{
        let [role,policy]=r.try_into().map_err(|_|"role link row shape")?;
        role_policies.entry(role).or_default().insert(policy);Ok(())
    })?;
    let mut user_groups=BTreeMap::<String,BTreeSet<String>>::new();
    let mut members_by_group=BTreeMap::<String,BTreeSet<String>>::new();
    each(db,"SELECT user_id,group_id FROM scoped_group_member",|r|{
        let [u,g]=r.try_into().map_err(|_|"group link row shape")?;
        members_by_group.entry(g.clone()).or_default().insert(u.clone());
        user_groups.entry(u).or_default().insert(g);Ok(())
    })?;
    let mut group_member_added=BTreeMap::new();
    if has_group_member_added(db)?{
        each(db,"SELECT group_id,user_id,added_at FROM scoped_group_member_added",|r|{
            let [group,user,date]:[String;3]=r.try_into().map_err(|_|"group member date row shape")?;
            group_member_added.insert((group,user),date);Ok(())
        })?;
    }
    let mut resources=BTreeMap::new();
    each(db,"SELECT id,owner,name,resource_type FROM scoped_resource",|r|{
        let [id,owner,name,resource_type]=r.try_into().map_err(|_|"resource row shape")?;
        resources.insert(id.clone(),Resource{id,owner,name,resource_type});Ok(())
    })?;
    let mut grants=BTreeMap::<(String,String),Vec<(String,String)>>::new();
    each(db,"SELECT subject_kind,subject_id,role_id,scope_id FROM scoped_grant",|r|{
        let [kind,subject,role,scope]=r.try_into().map_err(|_|"grant row shape")?;
        grants.entry((kind,subject)).or_default().push((role,scope));Ok(())
    })?;
    let project_wildcards=project_wildcard::load(db,&scopes,&roles,&groups,&users)?;
    let wildcard_order=project_wildcard::index(&project_wildcards);
    // Validate and encode the current ordered rows without copying every document.
    let bundle=encode_validated_bundle(revision,head,&policies,
        |id| previous.and_then(|p|p.policies.get(id)).map(|(_,old)|old.as_str()))?;
    let hash=crate::scoped_policy::fingerprint(&bundle);
    let actions=head["actions"].as_object().ok_or("missing action registry")?.keys().map(|key|key.to_ascii_lowercase()).collect();
    let evaluator=Evaluator::Remote{client:remote.clone(),hash,bundle:bundle.into(),actions};
    for roles in grants.values_mut(){roles.sort_unstable();}
    let mut grant_order=BTreeMap::<String,Vec<(String,String,String)>>::new();
    for ((kind,subject),rows) in &grants{
        for (role,scope) in rows{
            grant_order.entry(scope.clone()).or_default().push((kind.clone(),subject.clone(),role.clone()));
        }
    }
    for rows in grant_order.values_mut(){rows.sort_unstable();}
    let entitlements_index=entitlements::page::Index::build(&grant_order,&wildcard_order,&role_policies);
    let catalog_index=catalog_page::Index::build(&scopes,&roles,&policies,&groups);
    let account_catalog_ids=scopes.values().filter(|scope|scope.kind=="account").map(|scope|scope.id.clone()).collect();
    let workspace_member_index=workspace_members::Index::new(&scopes,&members,&disabled_accounts,&users);
    let mut graph=Graph{limited:Default::default(),resource_index:resource_catalog::index(&resources),catalog_index,revision,descriptions,scopes,users,login_ids,signin_blocked,account_owners,account_catalog_ids,group_codes,group_created,groups_by_code,not_resource_allows,workspace_metadata_policies,disabled_accounts,personal_details,members,policies,roles,role_policies,resources,groups,user_groups,members_by_group,group_member_added,grants,project_wildcards,wildcard_order,grant_order,entitlements_index,workspace_member_index,evaluator};
    graph.limited=data_scope::load(db,&graph)?;
    Ok(graph)
}

pub(super) fn slug(s:&str)->bool {!s.is_empty()&&s.len()<=48&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-'||b==b'_')}
pub(super) fn name(s:&str)->bool {!s.trim().is_empty()&&s.chars().count()<=128&&!s.chars().any(char::is_control)}
fn random<const N:usize>()->Result<[u8;N],String>{
    let mut r=[0;N];getrandom::getrandom(&mut r).map_err(|e|e.to_string())?;Ok(r)
}
#[derive(Deserialize)]
#[serde(tag="kind",rename_all="snake_case",deny_unknown_fields)]
enum GrantTarget { Account, Projects { ids: Vec<String> }, AllProjects }

const MAX_GROUP_GRANT_ROLES:usize=20;

fn group_grant_scopes<'a>(g:&Graph,actor:&str,account:&'a str,target:&'a GrantTarget,roles:&[String])->R<Vec<&'a str>>{
    if !(2..=MAX_GROUP_GRANT_ROLES).contains(&roles.len())||
        roles.iter().collect::<BTreeSet<_>>().len()!=roles.len(){
        return Err(bad("请选择 2 至 20 个不同的角色"));
    }
    match target {
        GrantTarget::AllProjects=>return Err(bad("请选择账号或指定项目")),
        GrantTarget::Projects{ids} if ids.len()>50=>return Err(bad("一次最多选择 50 个项目")),
        _=>{}
    }
    grant_scopes(g,actor,account,target)
}

fn grant_scopes<'a>(g:&Graph,actor:&str,account:&'a str,target:&'a GrantTarget)->R<Vec<&'a str>>{
    if !g.scopes.get(account).is_some_and(|s|s.kind=="account"){return Err(forbidden());}
    match target {
        GrantTarget::Account|GrantTarget::AllProjects=>{
            allowed(g,actor,account)?;
            Ok(vec![account])
        }
        GrantTarget::Projects{ids}=>{
            let unique:BTreeSet<_>=ids.iter().map(String::as_str).collect();
            if unique.is_empty()||unique.len()!=ids.len(){return Err(bad("请选择至少一个不重复的项目"));}
            for id in &unique{
                if !g.scopes.get(*id).is_some_and(|s|s.kind=="project"&&s.parent==account)||!g.access(actor,id){
                    return Err(forbidden());
                }
            }
            Ok(unique.into_iter().collect())
        }
    }
}

fn grant_subject<'a>(g:&'a Graph,actor:&str,subject_kind:&str,subject:&str,role:&str,scope:&str)->R<&'a str>{
    allowed(g,actor,scope)?;
    if subject_kind=="group"&&scope=="system"{
        return Err(bad("系统授权需要个人身份"));
    }
    let e=g.roles.get(role).ok_or_else(not_found)?;
    if !g.can_reference(e,scope){return Err(forbidden());}
    let subject=match subject_kind{
        "user"=>g.user_id(subject).filter(|id|scope=="system"||g.tenant_binding_recipient(id,scope)).ok_or_else(forbidden)?,
        "group"=>g.groups.get(subject).filter(|e|g.access(actor,&e.owner)&&g.contains(&e.owner,scope))
            .map(|e|e.id.as_str()).ok_or_else(forbidden)?,
        _=>return Err(forbidden()),
    };
    Ok(subject)
}

fn checked_grant<'a>(g:&'a Graph,actor:&str,subject_kind:&str,subject:&str,role:&str,scope:&str)->R<&'a str>{
    let subject=grant_subject(g,actor,subject_kind,subject,role,scope)?;
    if g.limited.contains(subject_kind,subject,scope,role) || g.grants.get(&(subject_kind.to_owned(),subject.to_owned())).into_iter().flatten().any(|(r,s)|r==role&&s==scope){
        return Err(conflict());
    }
    Ok(subject)
}
fn add_grant(db:&Db,kind:&str,subject:&str,role:&str,scope:&str)->R<()>{
    db.exec(&format!("INSERT INTO scoped_grant VALUES ({},{},{},{})",bin(kind),bin(subject),bin(role),bin(scope)))?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(tag="kind",rename_all="snake_case",deny_unknown_fields)]
enum Change {
    Account { #[serde(alias="code")] id:String, #[serde(default)] name:String, #[serde(default)] description:String, owner_user:Option<String> },
    Project { account:String, #[serde(alias="code")] id:String, #[serde(default)] name:String, #[serde(default)] description:String },
    EditWorkspace { id:String, name:String, #[serde(default)] description:String },
    RemoveWorkspace { id:String },
    User { id:Option<String>, username:Option<String>, #[serde(default)] name:String, password:String, #[serde(default)] scope:Option<String>, #[serde(default)] details:PersonDetails },
    EditPerson { user:String, name:String, details:PersonDetails },
    SetPersonalSignIn { user:String, disabled:bool },
    AddMember { username:String, scope:String },
    RemoveMember { user:String, scope:String },
    SetAccountAccess { account:String, user:String, disabled:bool },
    RemoveAccountAccess { account:String, user:String },
    Policy { scope:String, id:Option<String>, code:Option<String>, name:String, #[serde(default)] description:String, #[serde(default)] reusable:bool, document_json:String },
    EditPolicy { policy:String, name:String, description:String, document_json:String },
    DeletePolicy { policy:String },
    EditRole { role:String, name:String, description:String },
    Role { scope:String, id:Option<String>, name:String, #[serde(default)] description:String, #[serde(default)] reusable:bool, #[serde(default)] policies:Vec<String> },
    DeleteRole { role:String },
    RolePolicies { role:String, policies:Vec<String> },
    RolePolicyDelta { role:String, attach:Vec<String>, detach:Vec<String> },
    Group { scope:String, id:Option<String>, code:Option<String>, name:String, #[serde(default)] description:String },
    EditGroup { group:String, name:String, #[serde(default)] description:String, code:Option<String> },
    DeleteGroup { group:String },
    GroupMember { group:String, user:String },
    GroupMembers { group:String, users:Vec<String> },
    RemoveGroupMember { group:String, user:String },
    RemoveGroupMembers { group:String, users:Vec<String> },
    Grant { subject_kind:String, subject:String, role:String, scope:String },
    GrantTargets { account:String, target:GrantTarget, subject_kind:String, subject:String, role:String },
    GroupRoleGrants { account:String, target:GrantTarget, group:String, roles:Vec<String> },
    RevokeAllProjects { account:String, subject_kind:String, subject:String, role:String },
    Revoke { subject_kind:String, subject:String, role:String, scope:String },
    ReplaceSystemRoleMember { role:String, previous:String, next:String },
    Resource { scope:String, id:String, name:String, resource_type:String },
    MoveResource { id:String, scope:String },
}
fn labeled(id:&str,label:&str)->R<()> {
    if slug(id)&&name(label){Ok(())}else{Err(bad("ID 用小写字母、数字、- 或 _，名称不能为空"))}
}
// A missing Policy decision is not a denial. For existential admission a
// verified Allow is sufficient, but if none exists an unresolved check must
// propagate instead of returning a misleading 403.
fn account_console_witness(results:impl IntoIterator<Item=R<()>>)->R<()>{
    let mut incomplete=None;
    for result in results{
        match result{
            Ok(())=>return Ok(()),
            Err(Fault(StatusCode::FORBIDDEN,_))=>(),
            Err(fault)=>{if incomplete.is_none(){incomplete=Some(fault);}},
        }
    }
    Err(incomplete.unwrap_or_else(forbidden))
}
fn require_account_admin(g:&Graph,actor:&str)->R<()>{
    // A system admission Allow is already sufficient. Check it first so
    // system-only delegations do not visit every account before admission.
    let eligible=g.scopes.get("system").into_iter().chain(
        g.account_catalog_ids.iter().filter_map(|id|g.scopes.get(id)));
    account_console_witness(eligible.map(|s|default_roles::require(g,actor,&s.id,"iam:ViewAccountConsole",None,None)))
}
#[test]
fn account_console_admission_distinguishes_denial_and_incomplete_policy(){
    let stale=||Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 边缘未确认当前权限版本");
    assert!(account_console_witness([Err(forbidden()),Err(stale()),Ok(())]).is_ok());
    assert_eq!(account_console_witness([Err(forbidden()),Err(stale())]).unwrap_err().0,StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(account_console_witness([Err(forbidden()),Err(forbidden())]).unwrap_err().0,StatusCode::FORBIDDEN);
}
fn account_person_row(g:&Graph,id:&str,u:&User)->Value{
    json!({"id":id,"username":u.username,"name":u.name,
           "details":g.personal_details.get(id)})
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountUsersPage {
    #[serde(default)] query:String,
    user:Option<String>,
    limit:usize,
    after:Option<String>,
    revision:Option<u64>,
}
fn account_users_page(g:&Graph,actor:&str,q:AccountUsersPage)->R<Value>{
    use std::ops::Bound::{Excluded,Unbounded};
    let validation=(||{
        if !matches!(q.limit,15|30|50)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
        if q.after.as_deref().is_some_and(|name|!slug(name))||q.after.is_some()!=q.revision.is_some(){
            return Err(bad("分页位置无效"));
        }
        if q.revision.is_some_and(|rev|rev!=g.revision){return Err(conflict());}
        if q.user.is_some()&&(!q.query.is_empty()||q.after.is_some()){
            return Err(bad("个人用户查询不能与列表筛选同时使用"));
        }
        Ok(())
    })();
    if let (Ok(()),Some(id))=(&validation,q.user.as_deref()){
        // Editing accepts the immutable row ID only. Do not resolve a login alias.
        let subject=g.users.get_key_value(id).map(|(key,_)|key.as_str());
        let (id,user)=account_paging::visible_person_id(g,actor,subject)?;
        return Ok(json!({"revision":g.revision,"users":[account_person_row(g,id,user)],"next_after":null}));
    }
    // Invalid queries still require admission before returning validation details.
    default_roles::require(g,actor,"system","iam:ListPersonalUsers",None,None)?;
    validation?;
    let query=q.query.trim().to_lowercase();
    let after=q.after.as_deref().unwrap_or("");
    let mut users=Vec::with_capacity(q.limit);
    let mut last_visible=None;
    let mut next=None;
    // The exact ListPersonalUsers decision above covers this directory page.
    // Single-user reads use the separate GetUser check.
    let candidates=g.login_ids.range::<str,_>((Excluded(after),Unbounded)).filter_map(|(login,id)|{
        let u=&g.users[id];
        if !query.is_empty()&&!login.to_lowercase().contains(&query)&&!u.name.to_lowercase().contains(&query){return None;}
        Some((login,id,u))
    });
    for (login,id,u) in candidates{
        if users.len()==q.limit{next=last_visible;break;}
        users.push(account_person_row(g,id,u));
        last_visible=Some(login);
    }
    Ok(json!({"revision":g.revision,"users":users,"next_after":next}))
}
fn account_admin_change(g:&Graph,actor:&str,change:&Change)->R<()>{
    require_account_admin(g,actor)?;
    let target=match change{
        Change::Account{..}|Change::User{scope:None,..}|Change::EditPerson{..}|Change::SetPersonalSignIn{..}=>"system",
        Change::Grant{subject_kind,role,scope,..}|Change::Revoke{subject_kind,role,scope,..}
            if subject_kind=="user"&&scope=="system"&&g.roles.get(role).is_some_and(|r|r.owner=="system")=>"system",
        Change::ReplaceSystemRoleMember{role,..} if g.roles.get(role).is_some_and(|r|r.owner=="system")=>"system",
        Change::EditWorkspace{id,..}|Change::RemoveWorkspace{id}=>{
            g.scopes.get(id).filter(|s|s.kind=="account").map(|s|s.id.as_str())
                .ok_or_else(||bad("项目请在 IAM 中管理"))?
        }
        _=>return Err(bad("账号服务只接受账号变更，项目请在 IAM 中管理")),
    };
    if g.access(actor,target){Ok(())}else{Err(forbidden())}
}
fn allowed(g:&Graph, actor:&str, scope:&str)->R<()> {
    if !g.scopes.contains_key(scope){return Err(not_found());}
    if !g.access(actor,scope){return Err(forbidden());} Ok(())
}
fn validate_role_policy_delta(g:&Graph,role:&str,attach:&[String],detach:&[String])->R<()>{
    let links=g.role_policies.get(role);
    if attach.iter().any(|p|links.is_some_and(|ids|ids.contains(p)))||
        detach.iter().any(|p|links.is_none_or(|ids|!ids.contains(p))){
        return Err(conflict());
    }
    Ok(())
}
fn preview_role_policy_delta(g:&Graph,actor:&str,q:Mutation)->R<Value>{
    let Change::RolePolicyDelta{role,attach,detach}=&q.change else{
        return Err(bad("只支持预检角色策略关联变更"));
    };
    if q.expected_revision!=g.revision{return Err(conflict());}
    default_roles::authorize_change(g,actor,&q.change,q.active_role.as_ref())?;
    let entry=g.roles.get(role).ok_or_else(not_found)?;
    allowed(g,actor,&entry.owner)?;
    validate_role_policy_delta(g,role,attach,detach)?;
    let policy_rows=|ids:&[String]|->R<Vec<Value>>{
        ids.iter().map(|id|{
            let (policy,_)=g.policies.get(id).ok_or_else(not_found)?;
            Ok(json!({"id":policy.id,"name":policy.name,"arn":g.entry_arn(IamKind::Policy,policy)}))
        }).collect()
    };
    // Include only requested policies that passed the same resource checks as the write.
    // Do not expose an attachment inventory or the identities that inherited this role.
    Ok(json!({"revision":g.revision,
        "role":{"id":role,"name":entry.name,"arn":g.entry_arn(IamKind::Role,entry),"scope":entry.owner},
        "attach":policy_rows(attach)?,"detach":policy_rows(detach)?}))
}
fn absent(exists:bool)->R<()> { if exists {Err(conflict())}else{Ok(())} }
fn id_in(scope:&str,id:&str)->String { format!("{scope}/{id}") }
fn named_policy_id(g:&Graph,scope:&str,code:&str)->R<String>{
    let id=id_in(scope,code);
    if id.len()>200{return Err(bad("策略英文标识或归属范围过长"));}
    // The mutation runs under the revision transaction lock. Check the
    // same owning scope so case-only duplicates cannot become ARN aliases.
    if g.catalog_index.policies_in(scope).is_some_and(|ids|ids.iter().any(|other|other.eq_ignore_ascii_case(&id))){
        return Err(Fault(StatusCode::CONFLICT,"该归属范围内的策略英文标识已被使用"));
    }
    Ok(id)
}
fn valid_group_code(code:&str)->bool{
    slug(code)&&code.as_bytes()[0].is_ascii_lowercase()
        &&!(code.len()==34&&code.starts_with("g_")&&code[2..].bytes().all(|b|b.is_ascii_hexdigit()))
}
fn available_group_code(g:&Graph,owner:&str,code:&str,group:Option<&str>)->R<()>{
    if !valid_group_code(code){return Err(bad("英文组名以小写字母开头，只能用小写字母、数字、-、_，最多 48 字符"));}
    let key=id_in(owner,code);
    if g.groups.get(&key).is_some_and(|e|Some(e.id.as_str())!=group)||g.groups_by_code.contains_key(&key){
        return Err(Fault(StatusCode::CONFLICT,"该范围内的英文组名已被使用"));
    }
    Ok(())
}
fn role_policy_links(g:&Graph, scope:&str, policies:Vec<String>)->R<BTreeSet<String>>{
    let links:BTreeSet<_>=policies.into_iter().collect();
    if links.iter().any(|id|!g.policies.get(id).is_some_and(|(p,_)|g.can_reference(p,scope))){
        return Err(forbidden());
    }
    Ok(links)
}
fn allocate_identity_id(mut key:impl FnMut(&str)->String, exists:impl Fn(&str)->bool)->R<String>{
    // Keep allocation under the existing transaction/graph revision lock.
    for _ in 0..16 {
        let token=format!("{:032x}",u128::from_be_bytes(random()?));
        let candidate=key(&token);
        if !exists(&candidate){return Ok(candidate);}
    }
    Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"暂时无法生成唯一 ID，请重试"))
}
fn checked_description(description:&str)->R<&str> {
    if description.chars().count()>500 || description.chars().any(|c| c.is_control() && c!='\n' && c!='\r'){
        return Err(bad("说明最多 500 个字符，不能包含控制字符"));
    }
    Ok(description.trim())
}
fn allocate_workspace_number(db:&Db, kind:&str)->Result<String,String>{
    let lower=match kind {"account"=>10_u64.pow(11),"project"=>10_u64.pow(15),_=>return Err("invalid workspace level for numeric ID".into())};
    let span=9*lower;
    let bound=u64::MAX-u64::MAX%span;
    for _ in 0..64 {
        let raw=u64::from_le_bytes(random()?);
        if raw>=bound{continue;}
        let number=(lower+raw%span).to_string();
        if matches!(number.as_str(),"100000000000"|"1000000000000000"){continue;}
        if db.one(&format!("SELECT 1 FROM scoped_workspace_number WHERE public_id={}",bin(&number)))?.is_some(){continue;}
        return Ok(number);
    }
    Err("unable to allocate a unique workspace ID".into())
}
fn save_workspace_number(db:&Db,key:&str,number:&str)->Result<(),String>{
    db.exec(&format!("INSERT INTO scoped_workspace_number(public_id,scope_id) VALUES ({},{})",bin(number),bin(key)))
}
fn save_description(db:&Db, key:&str, description:&str)->R<()> {
    if description.chars().count()>500 || description.chars().any(|c| c.is_control() && c!='\n' && c!='\r'){
        return Err(bad("说明最多 500 个字符"));
    }
    db.exec(&format!("INSERT INTO scoped_scope_metadata (scope_id,description) VALUES ({},{}) ON DUPLICATE KEY UPDATE description={}",
        bin(key),bin(description.trim()),bin(description.trim())))?;
    Ok(())
}
fn save_person_details(db:&Db,id:&str,details:&PersonDetails)->R<()>{
    let description=checked_description(&details.description)?;
    let email=details.email.trim();
    let phone=details.phone.trim();
    if !email.is_empty()&&(email.len()>254||email.chars().any(|c|c.is_whitespace()||c.is_control())
        ||!email.split_once('@').is_some_and(|(name,host)|!name.is_empty()&&!host.is_empty()&&!host.contains('@'))){
        return Err(bad("邮箱格式无效"));
    }
    if !phone.is_empty()&&(phone.len()>40||!phone.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'+'|b' '|b'-'|b'('|b')'))
        ||!phone.bytes().any(|b|b.is_ascii_digit())){
        return Err(bad("手机号格式无效"));
    }
    let (d,e,p)=(bin(description),bin(email),bin(phone));
    db.exec(&format!("INSERT INTO scoped_person_details VALUES ({},{d},{e},{p}) ON DUPLICATE KEY UPDATE description={d},email={e},phone={p}",bin(id)))?;
    Ok(())
}
fn account_member<'a>(g:&'a Graph,actor:&str,account:&str,user:&str)->R<&'a str>{
    allowed(g,actor,account)?;
    if g.scopes[account].kind!="account"{return Err(bad("请选择账号而非项目"));}
    let user=g.user_id(user).ok_or_else(not_found)?;
    if !g.has_account_membership(user,account)&&!g.account_disabled(user,account){return Err(not_found());}
    Ok(user)
}
// Call with the revision row locked. Both scope and numeric ID are part of
// the account transaction; existing default projects are adopted in place.
fn insert_default_project(db:&Db,account:&str)->Result<(),String>{
    let key=id_in(account,DEFAULT_PROJECT);
    db.exec(&format!("INSERT INTO scoped_scope VALUES ({},{},'project',{},'默认项目')",
        bin(&key),bin(account),bin(DEFAULT_PROJECT)))?;
    save_workspace_number(db,&key,&allocate_workspace_number(db,"project")?)
}
fn role_bound(g:&Graph,role:&str)->bool{
    g.entitlements_index.subjects_of(role).is_some()
        ||project_wildcard::uses_role(g,role)||g.limited.uses_role(role)
}
fn group_bound(g:&Graph,group:&str)->bool{
    let key=("group".into(),group.to_owned());
    g.grants.get(&key).is_some_and(|rows|!rows.is_empty())
        ||g.project_wildcards.contains_key(&key)||g.limited.has_subject("group",group)
}
fn restricted_member_exit<'a>(
    g: &'a Graph, actor: &str, q: &Mutation,
) -> R<Option<(&'a str, Vec<data_scope::RemovedBinding<'a>>)>> {
    use data_scope::MembershipExit::{AccountTree,Exact};
    let (subject,scope,mode)=match &q.change {
        Change::RemoveMember{user,scope}=>(user,scope,Exact),
        Change::RemoveAccountAccess{user,account}=>(user,account,AccountTree),
        _=>return Ok(None),
    };
    let Some(subject)=g.user_id(subject) else { return Ok(None); };
    if !g.limited.has_subject("user",subject){
        return Ok(None);
    }
    // Avoid changing the existing Policy path when none of this user's
    // restricted grants are removed by the requested membership change.
    if g.limited.member_exit(g,subject,scope,mode)?.is_empty(){
        return Ok(None);
    }
    let rows=default_roles::authorize_restricted_member_exit(
        g,actor,subject,scope,q.active_role.as_ref(),mode,q.expected_revision,
    )?;
    Ok(Some((subject,rows)))
}
fn occupied_workspace(g:&Graph,id:&str,except_child:Option<&str>,except_member:Option<&str>)->bool{
    g.scopes.values().any(|s|s.parent==id&&Some(s.id.as_str())!=except_child)
        ||g.members.iter().any(|(user,m)|Some(user.as_str())!=except_member&&m.contains_key(id))
        ||g.policies.values().any(|(p,_)|p.owner==id)
        ||g.roles.values().any(|r|r.owner==id)
        ||g.groups.values().any(|r|r.owner==id)
        ||g.resources.values().any(|r|r.owner==id)
        ||g.grants.values().any(|rows|rows.iter().any(|(_,scope)|scope==id))
        ||g.project_wildcards.values().any(|rows|rows.iter().any(|(account,_)|account==id))
        ||g.limited.uses_scope(id)
}
fn write(
    app:&App, db:&Db, g:&Graph, actor:&str, change:Change, active:Option<&ActiveRole>
)->R<(&'static str,String)> {
    let (op,target)=match change {
        Change::Account{id,name,description,owner_user}=>{
            allowed(g,actor,"system")?;
            if !slug(&id)||!id.as_bytes()[0].is_ascii_lowercase(){return Err(bad("账号英文名用小写字母开头，可包含数字、- 或 _"));}
            let name=if name.trim().is_empty(){id.as_str()}else{name.trim()};
            labeled(&id,name)?;
            let key=format!("a/{id}");absent(g.scopes.contains_key(&key))?;
            let owner=owner_user.as_deref().and_then(|id|g.user_id(id))
                .ok_or_else(||bad("请选择已有用户作为账号负责人"))?;
            let number=allocate_workspace_number(db,"account")?;
            db.exec(&format!("INSERT INTO scoped_scope VALUES ({},'system','account',{},{})",bin(&key),bin(&id),bin(name)))?;
            save_workspace_number(db,&key,&number)?;
            save_description(db,&key,&description)?;
            insert_default_project(db,&key)?;
            // Ownership is directory data, not a grant. An authorized
            // operator assigns any effective privileges through IAM separately.
            db.exec(&format!("INSERT INTO scoped_member (user_id,scope_id) VALUES ({},{})",bin(owner),bin(&key)))?;
            db.exec(&format!("INSERT INTO scoped_account_owner VALUES ({},{})",bin(&key),bin(owner)))?;
            ("account",key)
        }
        Change::Project{account,id,name,description}=>{
            allowed(g,actor,&account)?;
            if g.scopes[&account].kind!="account"{return Err(bad("项目必须属于账号"));}
            if id==DEFAULT_PROJECT{return Err(Fault(StatusCode::CONFLICT,"default 是账号内置项目，不能手动创建"));}
            if !slug(&id)||!id.as_bytes()[0].is_ascii_lowercase(){return Err(bad("项目英文名用小写字母开头，可包含数字、- 或 _"));}
            let name=if name.trim().is_empty(){id.as_str()}else{name.trim()};
            labeled(&id,name)?;
            let key=id_in(&account,&id);absent(g.scopes.contains_key(&key))?;
            let number=allocate_workspace_number(db,"project")?;
            db.exec(&format!("INSERT INTO scoped_scope VALUES ({},{},'project',{},{})",bin(&key),bin(account),bin(&id),bin(name)))?;
            save_workspace_number(db,&key,&number)?;
            save_description(db,&key,&description)?;
            ("project",key)
        }
        Change::EditWorkspace{id,name,description}=>{
            let scope=g.scopes.get(&id).ok_or_else(not_found)?;
            allowed(g,actor,&id)?;
            if scope.kind=="system"{return Err(bad("不能编辑系统工作区"));}
            if scope.is_default_project(){return Err(Fault(StatusCode::CONFLICT,"默认项目不能修改"));}
            if !self::name(&name){return Err(bad("名称不能为空或超过 128 个字符"));}
            db.exec(&format!("UPDATE scoped_scope SET name={} WHERE id={}",bin(name.trim()),bin(&id)))?;
            save_description(db,&id,&description)?;
            ("edit_workspace",id)
        }
        Change::RemoveWorkspace{id}=>{
            let scope=g.scopes.get(&id).ok_or_else(not_found)?;
            if scope.kind=="system"{return Err(bad("不能删除系统工作区"));}
            allowed(g,actor,if scope.kind=="project"{&id}else{&scope.parent})?;
            if scope.is_default_project(){return Err(Fault(StatusCode::CONFLICT,"默认项目不能单独删除"));}
            // Preserve deletion of an otherwise empty account. Its built-in
            // project may only be removed in this same transaction, and only
            // when neither the account nor the project has dependencies.
            let default_child=g.scopes.values().find(|p|p.parent==id&&p.is_default_project());
            let child_id=default_child.map(|p|p.id.as_str());
            let owner=g.account_owners.get(&id).map(String::as_str);
            if occupied_workspace(g,&id,child_id,owner)||child_id.is_some_and(|p|occupied_workspace(g,p,None,None)){
                app.lifecycle.cancel_if_pending(&app.db,g,&id,child_id)?;
                return Err(Fault(StatusCode::CONFLICT,"仍有项目、成员、策略、角色、授权或资源，不能删除工作区"));
            }
            app.lifecycle.seal_for_delete(&app.db,g,&id,child_id)?;
            if let Some(p)=child_id{db.exec(&format!("DELETE FROM scoped_scope WHERE id={}",bin(p)))?;}
            if let Some(owner)=owner{
                db.exec(&format!("DELETE FROM scoped_grant WHERE subject_kind='user' AND subject_id={} AND scope_id={}",bin(owner),bin(&id)))?;
                db.exec(&format!("DELETE FROM scoped_member WHERE user_id={} AND scope_id={}",bin(owner),bin(&id)))?;
            }
            db.exec(&format!("DELETE FROM scoped_scope WHERE id={}",bin(&id)))?;
            ("remove_workspace",id)
        }
        Change::User{id,username,name,password:p,scope,details}=>{
            allowed(g,actor,"system")?;
            let (username,legacy)=match (username,id){
                (Some(username),None)=>(username,false),
                (None,Some(id))=>(id,true), // Older callers used the login name as their key.
                _=>return Err(bad("请填写登录名")),
            };
            if !slug(&username){return Err(bad("登录名只能用小写字母、数字、- 或 _，最多 48 个字符"));}
            let label=if name.trim().is_empty(){username.as_str()}else{name.trim()};
            if !self::name(label){return Err(bad("显示名称无效"));}
            if g.user_id(&username).is_some(){return Err(Fault(StatusCode::CONFLICT,"登录名已存在"));}
            let id=if legacy{username.clone()}else{
                allocate_identity_id(|token|format!("u_{token}"),|id|id==username||g.user_id(id).is_some())?
            };
            if let Some(scope)=&scope {
                let target=g.scopes.get(scope).ok_or_else(not_found)?;
                if !matches!(target.kind.as_str(),"account"|"project"){return Err(bad("请选择要加入的账号或项目"));}
                allowed(g,actor,scope)?;
            }
            if p.trim().is_empty()||p.len()>1024{return Err(bad("个人密码无效"));}
            let id=app.identity.create(&id,&username,&p,label,&details)?;
            db.exec(&format!("INSERT INTO scoped_user (id,name) VALUES ({},{})",bin(&id),bin(label)))?;
            db.exec(&format!("INSERT INTO scoped_user_login VALUES ({},{})",bin(&id),bin(&username)))?;
            save_person_details(db,&id,&details)?;
            if let Some(scope)=scope {
                db.exec(&format!("INSERT INTO scoped_member (user_id,scope_id) VALUES ({},{})",bin(&id),bin(&scope)))?;
                ("user_with_membership",format!("{scope}:{id}"))
            }else{("user",id)}
        }
        Change::EditPerson{user, name, details}=>{
            allowed(g,actor,"system")?;
            let id=g.user_id(&user).ok_or_else(not_found)?;
            if !self::name(&name){return Err(bad("请输入有效的姓名"));}
            app.identity.update(id,&name,&details)?;
            save_person_details(db,id,&details)?;
            db.exec(&format!("UPDATE scoped_user SET name={} WHERE id={}",bin(name.trim()),bin(id)))?;
            ("edit_person",id.to_owned())
        }
        Change::SetPersonalSignIn{user,disabled}=>{
            allowed(g,actor,"system")?;
            if app.shared_sessions.is_none(){
                return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"全局登录管理需要启用共享会话"));
            }
            if !g.users.contains_key(&user){return Err(not_found());}
            shared_sessions::set_signin(db,&user,disabled)?;
            (if disabled{"disable_person_signin"}else{"enable_person_signin"},user)
        }
        Change::SetAccountAccess{account,user,disabled}=>{
            let user=account_member(g,actor,&account,&user)?;
            let (u,a)=(bin(user),bin(&account));
            if disabled{
                db.exec(&format!("INSERT IGNORE INTO scoped_account_suspension VALUES ({u},{a})"))?;
            }else{
                db.exec(&format!("DELETE FROM scoped_account_suspension WHERE user_id={u} AND account_id={a}"))?;
            }
            (if disabled{"disable_account_access"}else{"enable_account_access"},format!("{account}:{user}"))
        }
        Change::RemoveAccountAccess{account,user}=>{
            let user=account_member(g,actor,&account,&user)?;
            // The owner record requires an account membership. Suspending access
            // is independent of ownership, but deleting that membership is not.
            if g.account_owners.get(&account).is_some_and(|owner|owner==user){
                return Err(Fault(StatusCode::CONFLICT,"请先转移账号归属，再移除此成员"));
            }
            let (u,a)=(bin(user),bin(&account));
            let scope_ids=format!("SELECT id FROM scoped_scope WHERE id={a} OR parent_id={a}");
            project_wildcard::remove_user(db,g,user,&account)?;
            db.exec(&format!("DELETE FROM scoped_grant WHERE subject_kind='user' AND subject_id={u} AND scope_id IN ({scope_ids})"))?;
            db.exec(&format!("DELETE gm FROM scoped_group_member gm JOIN scoped_group g ON g.id=gm.group_id WHERE gm.user_id={u} AND g.owner IN ({scope_ids})"))?;
            db.exec(&format!("DELETE FROM scoped_member WHERE user_id={u} AND scope_id IN ({scope_ids})"))?;
            db.exec(&format!("DELETE FROM scoped_invitation WHERE user_id={u} AND scope_id IN ({scope_ids})"))?;
            db.exec(&format!("DELETE FROM scoped_account_suspension WHERE user_id={u} AND account_id={a}"))?;
            ("remove_account_access",format!("{account}:{user}"))
        }
        Change::AddMember{username,scope}=>{
            allowed(g,actor,&scope)?;
            if !matches!(g.scopes[&scope].kind.as_str(),"account"|"project"){return Err(bad("请选择要加入的账号或项目"));}
            let user=g.login_ids.get(username.trim()).ok_or_else(||bad("请选择已有的个人用户名"))?;
            if g.account_disabled(user,&scope){return Err(Fault(StatusCode::CONFLICT,"用户在该账号下已禁用，请先恢复访问"));}
            if g.workspace_member(user,&scope){return Err(Fault(StatusCode::CONFLICT,"该用户已是此范围的成员"));}
            let (q_scope,q_user)=(bin(&scope),bin(user));
            db.exec(&format!("INSERT INTO scoped_member (user_id,scope_id) VALUES ({q_user},{q_scope})"))?;
            // Membership enables scoped grants but is not itself a grant.
            // Retire any historical pending row for this exact user and workspace.
            db.exec(&format!("DELETE FROM scoped_invitation WHERE scope_id={q_scope} AND user_id={q_user}"))?;
            ("add_member",format!("{scope}:{user}"))
        }
        Change::RemoveMember{user,scope}=>{
            allowed(g,actor,&scope)?;
            let user=g.user_id(&user).ok_or_else(not_found)?;
            g.members.get(user).and_then(|m|m.get(&scope)).ok_or_else(not_found)?;
            if g.account_owners.get(&scope).is_some_and(|owner|owner==user){
                return Err(Fault(StatusCode::CONFLICT,"不能移除账号负责人"));
            }
            // Remove explicit user grants defined in this scope alongside membership.
            if g.scopes[&scope].kind=="account"{project_wildcard::remove_user(db,g,user,&scope)?;}
            db.exec(&format!("DELETE FROM scoped_grant WHERE subject_kind='user' AND subject_id={} AND scope_id={}",bin(&user),bin(&scope)))?;
            db.exec(&format!("DELETE gm FROM scoped_group_member gm JOIN scoped_group g ON gm.group_id=g.id WHERE gm.user_id={} AND g.owner={}",bin(&user),bin(&scope)))?;
            db.exec(&format!("DELETE FROM scoped_member WHERE user_id={} AND scope_id={}",bin(&user),bin(&scope)))?;
            ("remove_member",format!("{scope}:{user}"))
        }
        Change::Policy{scope,id,code,name,description,reusable,document_json:doc}=>{
            allowed(g,actor,&scope)?;
            if !self::name(&name){return Err(bad("请输入有效的策略名称"));}
            let description=checked_description(&description)?;
            if id.is_some()&&code.is_some(){return Err(bad("不能同时指定策略英文标识和 ID"));}
            let id=if let Some(code)=code{
                if !super::resource_name::policy_code(&code)||code.get(..2).is_some_and(|x|x.eq_ignore_ascii_case("p_"))
                    &&code.len()==34&&code[2..].bytes().all(|x|x.is_ascii_hexdigit()){
                    return Err(bad("英文标识以字母开头，只能使用字母、数字、点、下划线或连字符，最多 64 字符，且不能使用系统保留的 ID 格式"));
                }
                named_policy_id(g,&scope,&code)?
            }else if let Some(id)=id{
                labeled(&id,&name)?;
                named_policy_id(g,&scope,&id)?
            }else{allocate_identity_id(|token|id_in(&scope,&format!("p_{token}")),|id|g.policies.contains_key(id))?};
            crate::iam_syntax::parse(doc.as_bytes(),crate::iam_syntax::Kind::Identity,false)
                .map_err(|_|bad("无效的 IAM 身份策略 JSON"))?;
            db.exec(&format!("INSERT INTO scoped_policy VALUES ({},{},{},{},{})",bin(&id),bin(scope),bin(name),u8::from(reusable),bin(doc)))?;
            if !description.is_empty(){
                db.exec(&format!("INSERT INTO scoped_policy_description VALUES ({},{})",bin(&id),bin(description)))?;
            }
            ("policy",id)
        }
        Change::EditPolicy{policy,name,description,document_json:doc}=>{
            let (entry,_)=g.policies.get(&policy).ok_or_else(not_found)?;
            allowed(g,actor,&entry.owner)?;
            if !self::name(&name){return Err(bad("请输入有效的策略名称"));}
            let note=bin(checked_description(&description)?);
            crate::iam_syntax::parse(doc.as_bytes(),crate::iam_syntax::Kind::Identity,false)
                .map_err(|_|bad("无效的 IAM 身份策略 JSON"))?;
            let id=bin(&policy);
            db.exec(&format!("UPDATE scoped_policy SET name={},doc={} WHERE id={id}",bin(name.trim()),bin(doc)))?;
            db.exec(&format!("INSERT INTO scoped_policy_description VALUES ({id},{note}) ON DUPLICATE KEY UPDATE description={note}"))?;
            ("edit_policy",policy)
        }
        Change::DeletePolicy{policy}=>{
            let (entry,_)=g.policies.get(&policy).ok_or_else(not_found)?;
            allowed(g,actor,&entry.owner)?;
            if g.entitlements_index.roles_of(&policy).is_some(){
                return Err(Fault(StatusCode::CONFLICT,"策略仍关联角色，请先解除关联"));
            }
            db.exec(&format!("DELETE FROM scoped_policy WHERE id={}",bin(&policy)))?;
            ("delete_policy",policy)
        }
        Change::EditRole{role,name,description}=>{
            let entry=g.roles.get(&role).ok_or_else(not_found)?;
            allowed(g,actor,&entry.owner)?;
            if !self::name(&name){return Err(bad("请输入有效的角色名称"));}
            let note=bin(checked_description(&description)?);
            let id=bin(&role);
            db.exec(&format!("UPDATE scoped_role SET name={} WHERE id={id}",bin(name.trim())))?;
            db.exec(&format!("INSERT INTO scoped_role_description VALUES ({id},{note}) ON DUPLICATE KEY UPDATE description={note}"))?;
            ("edit_role",role)
        }
        Change::Role{scope,id,name,description,reusable,policies}=>{
            allowed(g,actor,&scope)?;
            if !self::name(&name){return Err(bad("请输入有效的角色名称"));}
            let description=checked_description(&description)?;
            let id=if let Some(id)=id{
                labeled(&id,&name)?;
                let id=id_in(&scope,&id);absent(g.roles.contains_key(&id))?;id
            }else{allocate_identity_id(|token|id_in(&scope,&format!("r_{token}")),|id|g.roles.contains_key(id))?};
            let links=role_policy_links(g,&scope,policies)?;
            db.exec(&format!("INSERT INTO scoped_role VALUES ({},{},{},{})",bin(&id),bin(scope),bin(name),u8::from(reusable)))?;
            if !description.is_empty(){db.exec(&format!("INSERT INTO scoped_role_description VALUES ({},{})",bin(&id),bin(description)))?;}
            for p in links {db.exec(&format!("INSERT INTO scoped_role_policy VALUES ({},{})",bin(&id),bin(p)))?;}
            ("role",id)
        }
        Change::DeleteRole{role}=>{
            let entry=g.roles.get(&role).ok_or_else(not_found)?;
            allowed(g,actor,&entry.owner)?;
            // The complete, revision-fenced graph includes bindings the actor cannot list.
            if role_bound(g,&role){
                return Err(Fault(StatusCode::CONFLICT,"角色仍绑定用户或用户组，请先撤销授权"));
            }
            if g.role_policies.get(&role).is_some_and(|ids|!ids.is_empty()){
                return Err(Fault(StatusCode::CONFLICT,"角色仍关联策略，请先解除关联"));
            }
            db.exec(&format!("DELETE FROM scoped_role WHERE id={}",bin(&role)))?;
            ("delete_role",role)
        }
        Change::RolePolicies{role,policies}=>{
            let entry=g.roles.get(&role).ok_or_else(not_found)?;
            // Authorize against the stored owner, never the caller's selected workspace.
            allowed(g,actor,&entry.owner)?;
            let links=role_policy_links(g,&entry.owner,policies)?;
            let empty=BTreeSet::new();
            let previous=g.role_policies.get(&role).unwrap_or(&empty);
            for id in previous.difference(&links){
                db.exec(&format!("DELETE FROM scoped_role_policy WHERE role_id={} AND policy_id={}",bin(&role),bin(id)))?;
            }
            for id in links.difference(previous){
                db.exec(&format!("INSERT INTO scoped_role_policy VALUES ({},{})",bin(&role),bin(id)))?;
            }
            ("role_policies",role)
        }
        Change::RolePolicyDelta{role,attach,detach}=>{
            let entry=g.roles.get(&role).ok_or_else(not_found)?;
            allowed(g,actor,&entry.owner)?;
            validate_role_policy_delta(g,&role,&attach,&detach)?;
            for policy in &detach {
                db.exec(&format!("DELETE FROM scoped_role_policy WHERE role_id={} AND policy_id={}",bin(&role),bin(policy)))?;
            }
            for policy in &attach {
                db.exec(&format!("INSERT INTO scoped_role_policy VALUES ({},{})",bin(&role),bin(policy)))?;
            }
            ("role_policies",role)
        }
        Change::Group{scope,id,code,name,description}=>{
            if !self::name(&name){return Err(bad("请输入有效的用户组名称"));}
            let description=checked_description(&description)?;
            let id=match (id,code.as_deref()){
                (Some(id),None)=>{
                    labeled(&id,&name)?;
                    let id=id_in(&scope,&id);
                    absent(g.groups.contains_key(&id)||g.groups_by_code.contains_key(&id))?;
                    id
                }
                (None,Some(code))=>{
                    available_group_code(g,&scope,code,None)?;
                    id_in(&scope,code)
                }
                _=>return Err(bad("请填写唯一英文组名")),
            };
            db.exec(&format!("INSERT INTO scoped_group VALUES ({},{},{})",bin(&id),bin(&scope),bin(name)))?;
            if has_group_created(db)?{
                db.exec(&format!("INSERT INTO scoped_group_created (group_id) VALUES ({})",bin(&id)))?;
            }
            if let Some(code)=code{
                db.exec(&format!("INSERT INTO scoped_group_code VALUES ({},{},{})",bin(&id),bin(&scope),bin(code)))?;
            }
            if !description.is_empty(){db.exec(&format!("INSERT INTO scoped_group_description VALUES ({},{})",bin(&id),bin(description)))?;}
            ("group",id)
        }
        Change::EditGroup{group,name,description,code}=>{
            let entry=g.groups.get(&group).ok_or_else(not_found)?;
            allowed(g,actor,&entry.owner)?;
            if !self::name(&name){return Err(bad("请输入有效的用户组名称"));}
            let description=checked_description(&description)?;
            if let Some(code)=code{
                if g.group_codes.contains_key(&group){return Err(Fault(StatusCode::CONFLICT,"英文组名已固定，不能修改"));}
                available_group_code(g,&entry.owner,&code,Some(&group))?;
                db.exec(&format!("INSERT INTO scoped_group_code VALUES ({},{},{})",bin(&group),bin(&entry.owner),bin(code)))?;
            }
            db.exec(&format!("UPDATE scoped_group SET name={} WHERE id={}",bin(name.trim()),bin(&group)))?;
            let note=bin(description);
            db.exec(&format!("INSERT INTO scoped_group_description VALUES ({},{note}) ON DUPLICATE KEY UPDATE description={note}",bin(&group)))?;
            ("edit_group",group)
        }
        Change::DeleteGroup{group}=>{
            let entry=g.groups.get(&group).ok_or_else(not_found)?;
            allowed(g,actor,&entry.owner)?;
            if g.members_by_group.get(&group).is_some_and(|ids|!ids.is_empty()){
                return Err(Fault(StatusCode::CONFLICT,"用户组仍有成员，请先移除成员"));
            }
            if group_bound(g,&group){
                return Err(Fault(StatusCode::CONFLICT,"用户组仍绑定角色，请先撤销授权"));
            }
            db.exec(&format!("DELETE FROM scoped_group WHERE id={}",bin(&group)))?;
            ("delete_group",group)
        }
        Change::RemoveGroupMembers{group,users}=>{
            let entry=g.groups.get(&group).ok_or_else(not_found)?;
            allowed(g,actor,&entry.owner)?;
            if !(1..=200).contains(&users.len()){return Err(bad("请选择 1 至 200 名用户"));}
            if users.iter().collect::<BTreeSet<_>>().len()!=users.len(){return Err(bad("用户重复"));}
            let existing=g.members_by_group.get(&group).ok_or_else(not_found)?;
            if users.iter().any(|id|!existing.contains(id)){return Err(not_found());}
            // IAM Policy has already authorized RemoveGroupMember on this
            // exact group. Existing membership is the boundary for these IDs;
            // an independent GetUser decision must not change the mutation.
            let ids=users.iter().map(bin).collect::<Vec<_>>().join(",");
            db.exec(&format!("DELETE FROM scoped_group_member WHERE group_id={} AND user_id IN ({ids})",bin(&group)))?;
            ("remove_group_members",format!("{group}:{}",users.len()))
        }
        Change::RemoveGroupMember{group,user}=>{
            let entry=g.groups.get(&group).ok_or_else(not_found)?;
            allowed(g,actor,&entry.owner)?;
            let user=g.user_id(&user).ok_or_else(not_found)?;
            if g.members_by_group.get(&group).is_none_or(|ids|!ids.contains(user)){return Err(not_found());}
            db.exec(&format!("DELETE FROM scoped_group_member WHERE group_id={} AND user_id={}",bin(&group),bin(user)))?;
            ("remove_group_member",format!("{group}:{user}"))
        }
        Change::GroupMembers{group,users}=>{
            let e=g.groups.get(&group).ok_or_else(not_found)?;
            allowed(g,actor,&e.owner)?;
            if !(1..=200).contains(&users.len()){return Err(bad("请选择 1 至 200 名用户"));}
            let unique=users.iter().collect::<BTreeSet<_>>();
            if unique.len()!=users.len(){return Err(bad("用户重复"));}
            // Validate the entire request before writing any binding.
            if users.iter().any(|id|!g.users.contains_key(id)||!g.tenant_binding_recipient(id,&e.owner)){return Err(forbidden());}
            if g.members_by_group.get(&group).is_some_and(|existing|users.iter().any(|id|existing.contains(id))){
                return Err(Fault(StatusCode::CONFLICT,"部分用户已在此组，请刷新后重试"));
            }
            let target=bin(&group);
            let rows=users.iter().map(|id|format!("({target},{})",bin(id))).collect::<Vec<_>>().join(",");
            db.exec(&format!("INSERT INTO scoped_group_member (group_id,user_id) VALUES {rows}"))?;
            if has_group_member_added(db)?{
                db.exec(&format!("INSERT INTO scoped_group_member_added (group_id,user_id) VALUES {rows}"))?;
            }
            ("group_members",format!("{group}:{}",users.len()))
        }
        Change::GroupMember{group,user}=>{
            let e=g.groups.get(&group).ok_or_else(not_found)?;allowed(g,actor,&e.owner)?;
            let user=g.user_id(&user).filter(|id|g.tenant_binding_recipient(id,&e.owner)).ok_or_else(forbidden)?;
            db.exec(&format!("INSERT IGNORE INTO scoped_group_member VALUES ({},{})",bin(&group),bin(user)))?;
            if g.members_by_group.get(&group).is_none_or(|ids|!ids.contains(user))&&has_group_member_added(db)?{
                db.exec(&format!("INSERT INTO scoped_group_member_added (group_id,user_id) VALUES ({},{})",bin(&group),bin(user)))?;
            }
            ("group_member",format!("{group}:{user}"))
        }
        Change::Grant{subject_kind,subject,role,scope}=>{
            let subject=checked_grant(g,actor,&subject_kind,&subject,&role,&scope)?;
            add_grant(db,&subject_kind,subject,&role,&scope)?;
            grant_audit::record(db,g,actor,grant_audit::Operation::Grant,&subject_kind,subject,&role,&[&scope])?;
            ("grant",format!("{scope}:{subject}:{role}"))
        }
        Change::GrantTargets{account,target:GrantTarget::AllProjects,subject_kind,subject,role}=>{
            let canonical=project_wildcard::add(db,g,actor,&account,&subject_kind,&subject,&role,active)?;
            ("grant_all_projects",format!("{account}:{subject_kind}:{canonical}:{role}"))
        }
        Change::RevokeAllProjects{account,subject_kind,subject,role}=>{
            let canonical=project_wildcard::remove(db,g,actor,&account,&subject_kind,&subject,&role)?;
            ("revoke_all_projects",format!("{account}:{subject_kind}:{canonical}:{role}"))
        }
        Change::GrantTargets{account,target,subject_kind,subject,role}=>{
            let scopes=grant_scopes(g,actor,&account,&target)?;
            let entry=g.roles.get(&role).ok_or_else(not_found)?;
            if !scopes.iter().all(|scope|g.can_reference(entry,scope)){return Err(forbidden());}
            if subject_kind=="group"{
                let group=g.groups.get(&subject).ok_or_else(forbidden)?;
                if !grant_options_page::submitted_group_readable(g,actor,active,&scopes,group)?{
                    return Err(forbidden());
                }
            }
            let canonical=checked_grant(g,actor,&subject_kind,&subject,&role,scopes[0])?;
            for scope in &scopes[1..]{checked_grant(g,actor,&subject_kind,canonical,&role,scope)?;}
            // No write until every requested target passes. Each resulting row is independently revocable.
            for scope in &scopes{add_grant(db,&subject_kind,canonical,&role,scope)?;}
            grant_audit::record(db,g,actor,grant_audit::Operation::Grant,&subject_kind,canonical,&role,&scopes)?;
            let next=g.revision.checked_add(1).ok_or_else(conflict)?;
            let details=json!({"account":account,"scopes":scopes,"subject_kind":subject_kind,"subject":canonical,"role":role});
            db.exec(&format!("INSERT INTO scoped_grant_batch_log VALUES ({next},CONVERT({} USING utf8mb4))",bin(details.to_string())))?;
            ("grant_targets",format!("{account}:{subject_kind}:{canonical}:{role}:{}",scopes.len()))
        }
        Change::GroupRoleGrants{account,target,group,roles}=>{
            if !app.group_role_batch{
                return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"当前 IAM 数据库未启用批量角色授权"));
            }
            let scopes=group_grant_scopes(g,actor,&account,&target,&roles)?;
            for role in &roles{
                for scope in &scopes{checked_grant(g,actor,"group",&group,role,scope)?;}
            }
            let group_value=bin(&group);
            let mut rows=Vec::with_capacity(roles.len()*scopes.len());
            for role in &roles{
                for scope in &scopes{
                    rows.push(format!("('group',{group_value},{},{})",bin(role),bin(*scope)));
                }
            }
            for rows in rows.chunks(64){
                db.exec(&format!("INSERT INTO scoped_grant VALUES {}",rows.join(",")))?;
            }
            grant_audit::record_group_batch(db,g,actor,&group,&roles,&scopes)?;
            let next=g.revision.checked_add(1).ok_or_else(conflict)?;
            let details=json!({"account":account,"scopes":scopes,"subject_kind":"group","subject":group,"roles":roles});
            db.exec(&format!("INSERT INTO scoped_grant_batch_log VALUES ({next},CONVERT({} USING utf8mb4))",bin(details.to_string())))?;
            ("group_role_grants",format!("{account}:{group}:{}:{}",roles.len(),scopes.len()))
        }
        Change::Revoke{subject_kind,subject,role,scope}=>{
            allowed(g,actor,&scope)?;
            let subject=if subject_kind=="user"{g.user_id(&subject).ok_or_else(not_found)?.to_owned()}else{subject};
            if !g.grants.get(&(subject_kind.clone(),subject.clone())).into_iter().flatten().any(|(r,s)|r==&role&&s==&scope){return Err(not_found());}
            db.exec(&format!("DELETE FROM scoped_grant WHERE subject_kind={} AND subject_id={} AND role_id={} AND scope_id={}",bin(&subject_kind),bin(&subject),bin(&role),bin(&scope)))?;
            grant_audit::record(db,g,actor,grant_audit::Operation::Revoke,&subject_kind,&subject,&role,&[&scope])?;
            ("revoke",format!("{scope}:{subject}:{role}"))
        }
        Change::ReplaceSystemRoleMember{role,previous,next}=>{
            let scope="system";
            let entry=g.roles.get(&role).filter(|r|r.owner==scope).ok_or_else(forbidden)?;
            let prior=g.user_id(&previous).filter(|id|g.has_direct_role(id,&entry.id,scope)).ok_or_else(not_found)?;
            let next=checked_grant(g,actor,"user",&next,&role,scope)?;
            add_grant(db,"user",next,&role,scope)?;
            db.exec(&format!("DELETE FROM scoped_grant WHERE subject_kind='user' AND subject_id={} AND role_id={} AND scope_id='system'",bin(prior),bin(&role)))?;
            ("replace_system_role_member",format!("{scope}:{role}:{prior}:{next}"))
        }
        Change::Resource{scope,id,name,resource_type}=>{
            allowed(g,actor,&scope)?;
            if id.starts_with("arn:acloud:iam:"){return Err(bad("IAM 资源名由平台自动生成"));}
            if !id.starts_with("arn:")||id.len()>600||!id.bytes().all(|b|b.is_ascii_graphic())||id.contains(['*','?'])||!slug(&resource_type)||!self::name(&name){
                return Err(bad("资源需使用精确 ARN、有效名称和资源类型"));
            }
            absent(g.resources.contains_key(&id))?;
            db.exec(&format!("INSERT INTO scoped_resource VALUES ({},{},{},{})",bin(&id),bin(scope),bin(name),bin(resource_type)))?;
            ("resource",id)
        }
        Change::MoveResource{id,scope}=>{
            let current=g.resources.get(&id).ok_or_else(not_found)?;
            allowed(g,actor,&current.owner)?;allowed(g,actor,&scope)?;
            let account_of=|s:&str|g.ancestry(s).into_iter().find(|id|g.scopes[*id].kind=="account");
            if account_of(&current.owner)!=account_of(&scope){return Err(bad("不能跨账号移动资源"));}
            db.exec(&format!("UPDATE scoped_resource SET owner={} WHERE id={}",bin(scope),bin(&id)))?;
            ("move_resource",id)
        }
    };
    Ok((op,target))
}

struct Session { user:String, expires:Instant }

fn local_console_host(origin:&str)->Result<String,String>{
    let bad_origin=||"review origin must be a bare canonical http://<loopback or .localhost>:<port>".to_owned();
    let url=reqwest::Url::parse(origin).map_err(|_|bad_origin())?;
    if url.scheme()!="http" || !url.username().is_empty() || url.password().is_some()
        || url.path()!="/" || url.query().is_some() || url.fragment().is_some() {return Err(bad_origin());}
    let host=url.host_str().ok_or_else(bad_origin)?;
    let local=host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>()
        .is_ok_and(|ip|ip.is_loopback()) || host=="localhost" || host.strip_suffix(".localhost").is_some_and(|name|
            !name.is_empty()&&name.split('.').all(|label|!label.is_empty()&&!label.starts_with('-')&&!label.ends_with('-')&&
                label.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')));
    let port=url.port().filter(|p|*p!=0).ok_or_else(bad_origin)?;
    let authority=format!("{host}:{port}");
    if !local||origin!=format!("http://{authority}") {return Err(bad_origin());}
    Ok(authority)
}
struct App {
    actions:resource_catalog::Actions,
    db:Config, registry:Value, live:ArcSwap<Graph>, publisher:Mutex<()>,
    origin:String, host:String, dev_console:bool, sync_token:Option<String>,
    identity:account_product::IdentityClient, lifecycle:workspace_lifecycle::Lifecycle,
    dns_iam_token:String, kube_iam_token:String,
    remote:Remote, published:tokio::sync::watch::Sender<u64>, role_policy_audit:bool, group_role_batch:bool,
    auth:Mutex<HashMap<[u8;32],Session>>, fails:Mutex<(Instant,usize)>,
    passwords:tokio::sync::Semaphore, snapshot_refresh:Option<snapshot_refresh::Refresh>,
    shared_sessions:Option<shared_sessions::Store>, password_reset:Option<password_reset::Service>, readiness_slots:Arc<tokio::sync::Semaphore>,
}
fn digest(s:&str)->[u8;32]{Sha256::digest(s.as_bytes()).into()}
const COOKIE:&str="acloud_scope_review";
fn token(h:&HeaderMap)->Option<[u8;32]>{
    let mut values=h.get_all(header::COOKIE).iter().filter_map(|x|x.to_str().ok())
        .flat_map(|h|h.split(';')).filter_map(|c|c.trim().strip_prefix("acloud_scope_review="));
    let v=values.next()?;
    (values.next().is_none()&&v.len()==43&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')).then(||digest(v))
}
fn one_header(h:&HeaderMap,name:header::HeaderName,expected:&str)->bool{
    let mut rows=h.get_all(name).iter();
    rows.next().and_then(|h|h.to_str().ok())==Some(expected)&&rows.next().is_none()
}
fn cookie(value:&str,ttl:u32,secure:bool)->String{
    format!("{COOKIE}={value}; Path=/api; Max-Age={ttl}; HttpOnly; SameSite=Strict{}",if secure{"; Secure"}else{""})
}
// The internal development console does not gate requests on browser headers.
// Use the browser's HTTPS origin only to keep the Secure flag on its cookie.
fn dev_secure_cookie(headers:&HeaderMap)->bool{
    headers.get(header::ORIGIN).and_then(|value|value.to_str().ok())
        .and_then(|value|reqwest::Url::parse(value).ok()).is_some_and(|url|url.scheme()=="https")
}
fn browser_request(s:&App,headers:&HeaderMap,mutation:bool)->R<bool>{
    if s.dev_console{return Ok(mutation&&dev_secure_cookie(headers));}
    if !mutation||(one_header(headers,header::ORIGIN,&s.origin)&&one_header(headers,header::HOST,&s.host)){
        Ok(false)
    }else{Err(Fault(StatusCode::FORBIDDEN,"request origin is not allowed"))}
}
async fn body<T:serde::de::DeserializeOwned>(req:Request)->R<T>{
    if !req.headers().get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok()).is_some_and(|v|v.split(';').next()==Some("application/json")){
        return Err(bad("需要 application/json"));
    }
    let b=to_bytes(req.into_body(),256*1024).await.map_err(|_|bad("请求体过大或无效"))?;
    serde_json::from_slice(&b).map_err(|_|bad("无效字段或 JSON"))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {username:String,password:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActiveRole { account:String, role:String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Check{user:Option<String>,action:String,resources:Vec<String>,revision_floor:Option<u64>,active_role:Option<ActiveRole>}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mutation {expected_revision:u64, change:Change, active_role:Option<ActiveRole>}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityRead {scope:String,arn:String,active_role:Option<ActiveRole>}
fn identity_read(g:&Graph,actor:&str,q:IdentityRead)->R<Value>{
    let parsed=IamName::parse(&q.arn).ok_or_else(||bad("资源名格式无效"))?;
    let view=q.scope.as_str();
    if !g.access(actor,view){return Err(forbidden());}
    if let Some(role)=&q.active_role{
        g.selected_at(actor,role,view)?;
    }
    let active=q.active_role.as_ref();
    let denied=||forbidden();
    let account=parsed.account.and_then(|number|g.scopes.values().find(|s|s.kind=="account"&&s.public_id.as_deref()==Some(number)));
    let project_number=parsed.project.or_else(||(parsed.kind==IamKind::Project).then_some(parsed.id));
    let project=project_number.and_then(|number|account.and_then(|a|g.scopes.values()
        .find(|s|s.kind=="project"&&s.parent==a.id&&s.public_id.as_deref()==Some(number))));
    if parsed.account.is_some()&&account.is_none()||project_number.is_some()&&project.is_none(){return Err(denied());}
    let action=parsed.kind;
    if matches!(action,IamKind::Project|IamKind::Account){
        let entry=if action==IamKind::Project{project}else{account};
        let entry=entry.filter(|e|e.id==view).ok_or_else(denied)?;
        if !g.iam_read_checked(actor,view,active,action,Some(&q.arn))?{return Err(denied());}
        return Ok(json!({"arn":q.arn,"id":entry.id,"public_id":entry.public_id,"name":entry.name,"description":entry.description,"ownership":g.ownership(&entry.id)}));
    }
    if action==IamKind::User{
        // The system directory contains global users. Tenant lookups additionally
        // require the target to be a member of the requested workspace.
        let user=g.users.get(parsed.id).filter(|_|view=="system"||{
                let (direct,inherited)=g.scoped_membership(parsed.id,view);
                direct||inherited
            }).ok_or_else(denied)?;
        if !g.iam_read_checked(actor,view,active,action,Some(&q.arn))?{return Err(denied());}
        return Ok(json!({"arn":q.arn,"id":parsed.id,"name":user.name,"username":user.username}));
    }
    let owner=project.or(account).map_or("system",|s|s.id.as_str());
    let key=id_in(owner,parsed.id);
    let (entry,document)=match action{
        IamKind::Role=>(g.roles.get(&key),None),
        IamKind::Group=>(g.groups.get(&key).or_else(||g.groups_by_code.get(&key).and_then(|id|g.groups.get(id))),None),
        IamKind::Policy=>(g.policies.get(&key).map(|(p,_)|p),g.policies.get(&key).map(|(_,d)|d)),
        _=>return Err(denied()),
    };
    let entry=entry.filter(|e|e.owner==owner&&g.can_reference(e,view)).ok_or_else(denied)?;
    if !g.iam_entry_refs_read_checked(actor,view,active,action,entry)?{return Err(denied());}
    // An exact identity read never expands a relationship collection.
    // Role policy links have a separate bounded ListPolicies endpoint.
    Ok(json!({"arn":q.arn,"id":entry.id,"name":entry.name,"ownership":g.ownership(&entry.owner),
        "document":document}))
}
fn attachment_input(g:&Graph,actor:&str,action:&str,resource:&Resource,scopes:&[&str])->Value{
    let account=scoped_eval_account(&resource.id);
        let mut attributes=json!({"acloud:resourcearn":resource.id});
        if let Some(id)=g.account_of(&resource.owner).and_then(|id|g.scopes[id].public_id.as_ref()){
            attributes["acloud:workspaceaccount"]=json!(id);
        }
        if let Some(id)=g.scopes.get(&resource.owner).filter(|s|s.kind=="project").and_then(|s|s.public_id.as_ref()){
            attributes["acloud:workspaceproject"]=json!(id);
        }
        json!({"action":action,
            "caller":{"kind":"user","id":format!("arn:aws:iam::{account}:user/{actor}"),"account":account,"identity_scopes":scopes},
            "checks":[{"action":action,"resource":resource.id,"resource_type":resource.resource_type,"resource_account":account,"attributes":attributes}]})
}
fn evaluate_attachments(g:&Graph,actor:&str,action:&str,resource:&Resource,scopes:&[&str])->R<Decision>{
    g.evaluate_logged(vec![attachment_input(g,actor,action,resource,scopes)],g.decision_log(actor,None,"a")).map(|v|v[0])
}

fn evaluate_scoped_many(g:&Graph,actor:&str,requests:&[(&str,&Resource)],selection:Option<&ActiveRole>)->R<Vec<Decision>>{
    evaluate_scoped_many_as(g,actor,actor,requests,selection)
}
fn evaluate_scoped_many_as(g:&Graph,requester:&str,actor:&str,requests:&[(&str,&Resource)],selection:Option<&ActiveRole>)->R<Vec<Decision>>{
    let mut out=Vec::with_capacity(requests.len());
    for chunk in requests.chunks(128){
        let mut checks=Vec::new();
        let mut narrow=Vec::new();
        let mut bases=String::with_capacity(chunk.len()*2);
        for (action,resource) in chunk {
            let all=g.resolve(actor,resource,None);
            checks.push(attachment_input(g,actor,action,resource,&all));bases.push('a');
            let selected=selection.map(|role|g.resolve(actor,resource,Some(role))).filter(|v|v!=&all);
            narrow.push(selected.is_some());
            if let Some(selected)=selected{checks.push(attachment_input(g,actor,action,resource,&selected));bases.push('s');}
        }
        let mut decisions=g.evaluate_logged(checks,g.decision_log(requester,selection,&bases))?.into_iter();
        for narrowed in narrow{
            let all=decisions.next().ok_or_else(||Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"))?;
            let selected=if narrowed{decisions.next()}else{None};
            out.push(if all==Decision::Allow{selected.unwrap_or(all)}else{all});
        }
    }
    Ok(out)
}
fn evaluate_scoped_resource(g:&Graph,actor:&str,action:&str,resource:&Resource,selection:Option<&ActiveRole>)->R<Decision>{
    evaluate_scoped_many(g,actor,&[(action,resource)],selection).map(|v|v[0])
}

fn simulate(g:&Graph,viewer:&str,q:Check)->R<Value>{
    let requested=q.user.as_deref().unwrap_or(viewer);
    let actor=g.user_id(requested);
    if actor!=Some(viewer){default_roles::require(g,viewer,"system","iam:SimulateUserAccess",None,None)?;}
    let actor=actor.ok_or_else(not_found)?;
    if q.resources.is_empty()||q.resources.len()>256{return Err(bad("填写 1 到 256 个资源作为本次预览输入"));}
    if q.revision_floor.is_some_and(|r|r>g.revision){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"请求版本尚未生效"));}
    if !g.registry_action(&q.action){return Err(bad("动作不在本地服务目录中"));}
    if let Some(sel)=&q.active_role {g.selected(actor,sel)?;}
    let visible:Vec<_>=q.resources.iter().map(|id|g.resources.get(id).filter(|r|g.access(viewer,&r.owner))).collect();
    let requests:Vec<_>=visible.iter().flatten().map(|r|(q.action.as_str(),*r)).collect();
    let mut decisions=evaluate_scoped_many_as(g,viewer,actor,&requests,q.active_role.as_ref())?.into_iter();
    let checks:Vec<_>=q.resources.iter().zip(visible).map(|(id,resource)|{
        let decision=if resource.is_some(){decisions.next().unwrap_or(Decision::Indeterminate)}else{Decision::ImplicitDeny};
        json!({"resource":id,"scope":resource.map(|r|r.owner.as_str()),"decision":decision})
    }).collect();
    Ok(json!({"revision":g.revision,"user":actor,"active_role":q.active_role.as_ref().map(|s|s.role.as_str()),"checks":checks}))
}
// Simulation permission authorizes a verdict, not metadata about a resource.
// The browser projects scope separately; edge and product authorization keep
// their internal response contract.
fn simulate_for_browser(g:&Graph,viewer:&str,q:Check)->R<Value>{
    let active=q.active_role.as_ref().map(|role|ActiveRole{account:role.account.clone(),role:role.role.clone()});
    let mut result=simulate(g,viewer,q)?;
    let checks=result["checks"].as_array_mut()
        .ok_or_else(||Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"))?;
    let scopes:BTreeSet<String>=checks.iter().filter_map(|row|row["scope"].as_str().map(str::to_owned)).collect();
    let views:Vec<_>=scopes.iter().filter_map(|id|g.scopes.get(id)).filter(|scope|
        active.as_ref().is_none_or(|role|g.selected_at(viewer,role,&scope.id).is_ok())
    ).collect();
    let requests:Vec<_>=views.iter().map(|scope|read_batch::Check::workspace(g,scope,"iam:GetResource")).collect();
    let verdicts=read_batch::visibility(g,viewer,active.as_ref(),&requests.iter().collect::<Vec<_>>())?;
    let readable:BTreeSet<_>=views.iter().zip(verdicts).filter_map(|(scope,verdict)|
        (verdict==Decision::Allow).then_some(scope.id.as_str())).collect();
    for row in checks{
        if row["scope"].as_str().is_some_and(|id|!readable.contains(id)){row["scope"]=Value::Null;}
    }
    Ok(result)
}
impl Graph {
    fn registry_action(&self, action:&str)->bool {
        match &self.evaluator{
            Evaluator::Remote{actions,..}=>actions.contains(&action.to_ascii_lowercase()),
            Evaluator::Review(engine)=>engine.has_review_action(action),
        }
    }
}

const DNS_ACTIONS:[&str;8]=["dns:ListZones","dns:CreateZone","dns:UpdateZone","dns:DeleteZone",
    "dns:ListRecords","dns:CreateRecord","dns:UpdateRecord","dns:DeleteRecord"];

fn register_dns_actions(registry:&mut Value)->Result<(),String>{
    let actions=registry["actions"].as_object_mut().ok_or("missing action registry")?;
    for action in DNS_ACTIONS {
        actions.insert(action.into(),json!({"resource_types":{"dns-scope":"arn:acloud:dns::*:scope/*"},"required_types":["dns-scope"]}));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsCheck { protocol:String, role:Option<String>, scope:Option<String>, action:Option<String>,
    target:Option<DnsTarget>, #[serde(default)] collection:bool, directory:Option<dns_management_page::Request> }
#[derive(Deserialize)]
#[serde(tag="kind",rename_all="snake_case",deny_unknown_fields)]
enum DnsTarget { Zone { id:String }, ZoneName { name:String }, Record { zone:String,id:String } }
impl DnsTarget {
    fn path(&self,action:&str)->R<String>{
        let valid_id=|id:&str|id.len()==32&&id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b));
        match self{
            Self::Zone{id} if valid_id(id)&&matches!(action,"dns:ListZones"|"dns:UpdateZone"|"dns:DeleteZone"|"dns:ListRecords"|"dns:CreateRecord")=>
                Ok(format!("zone/{id}")),
            Self::ZoneName{name} if action=="dns:CreateZone"&&name.len()<=253&&!name.is_empty()
                &&name.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||matches!(b,b'.'|b'-'))=>
                Ok(format!("zone-name/{name}")),
            Self::Record{zone,id} if valid_id(zone)&&valid_id(id)&&matches!(action,"dns:ListRecords"|"dns:UpdateRecord"|"dns:DeleteRecord")=>
                Ok(format!("zone/{zone}/record/{id}")),
            _=>Err(bad("无效的 DNS 策略资源")),
        }
    }
}

fn dns_resource(g:&Graph,actor:&str,scope:&Scope,selection:Option<&ActiveRole>)->Option<Resource>{
    if !g.access(actor,&scope.id)||selection.is_some_and(|sel|g.selected_at(actor,sel,&scope.id).is_err()){
        return None;
    }
    let account=g.account_of(&scope.id)?;
    let account_id=g.scopes[account].public_id.as_deref()?;
    let scope_id=scope.public_id.as_deref()?;
    Some(Resource{id:format!("arn:acloud:dns::{account_id}:scope/{}/{scope_id}",scope.kind),
        owner:scope.id.clone(),name:String::new(),resource_type:"dns-scope".into()})
}
// Navigation only. Collection plans and concrete operations always
// evaluate their own resource, even after an accepted workspace check.
fn dns_navigation_allowed(g:&Graph,actor:&str,scope:&Scope,selection:Option<&ActiveRole>)->R<bool>{
    if let Some(resource)=dns_resource(g,actor,scope,selection){
        let outcome=evaluate_scoped_resource(g,actor,"dns:ListZones",&resource,selection)?;
        if default_roles::check_outcome(&[outcome])?{return Ok(true);}
        if outcome==Decision::ExplicitDeny{return Ok(false);}
    }
    dns_scope_plan::restricted_entry(g,actor,scope,selection)
}

// A write names exactly one target. A record still inherits applicable DNS
// permissions from its zone and workspace; all contexts use one Policy RPC.
fn scoped_dns_target(g:&Graph,actor:&str,scope:&Scope,selection:Option<&ActiveRole>,action:&str,
    target:&DnsTarget)->R<Decision>{
    let path=target.path(action)?;
    let extra=data_scope::target_roles(g,actor,scope,target)?;
    let selected_by_zone=selection.is_some_and(|s|scope.parent==s.account&&extra.contains(s.role.as_str()));
    let base=dns_resource(g,actor,scope,selection.filter(|_|!selected_by_zone)).ok_or_else(forbidden)?;
    let exact=Resource{id:format!("{}/{path}",base.id),..base.clone()};
    let parent=match target {
        DnsTarget::Record{zone,..}=>Some(Resource{id:format!("{}/zone/{zone}",base.id),..base.clone()}),
        _=>None,
    };
    let mut requests=vec![(action,&base)];
    if let Some(parent)=parent.as_ref(){requests.push((action,parent));}
    requests.push((action,&exact));
    let decisions=if extra.is_empty(){
        evaluate_scoped_many(g,actor,&requests,selection)?
    }else{
        data_scope::evaluate_target(g,actor,&requests,selection,&extra)?
    };
    if decisions.len()!=requests.len(){return Ok(Decision::Indeterminate);}
    Ok(combine_dns_allow(decisions))
}

fn combine_dns_allow(decisions:impl IntoIterator<Item=Decision>)->Decision{
    let mut allow=false;
    let mut uncertain=false;
    for d in decisions{
        match d{
            Decision::ExplicitDeny=>return Decision::ExplicitDeny,
            Decision::Allow=>allow=true,
            Decision::ImplicitDeny=>{},
            _=>uncertain=true,
        }
    }
    if uncertain {Decision::Indeterminate} else if allow {Decision::Allow} else {Decision::ImplicitDeny}
}

fn dns_list_collection(g:&Graph,actor:&str,base:&Resource,selection:Option<&ActiveRole>,action:&str,target:Option<DnsTarget>,extra:&BTreeSet<&str>)->R<(DnsCoverage,String,bool)>{
    let zone=match (action,target){
        ("dns:ListZones",None)=>None,
        ("dns:ListRecords",Some(target @ DnsTarget::Zone{..}))=>
            Some(Resource{id:format!("{}/{}",base.id,target.path(action)?),..base.clone()}),
        _=>return Err(bad("无效的 DNS 列表归属")),
    };
    let mut gates=vec![(action,base)];
    let project=if let Some(zone)=&zone{
        gates.push((action,zone));
        gates.extend([("dns:ListZones",base),("dns:ListZones",zone)]);
        1
    }else{0};
    let (all,narrow)=data_scope::policy_sets(g,actor,base,selection,extra);
    let mut checks=vec![];
    let mut bases=String::new();
    let mut indexes=vec![];
    for (action,resource) in gates {
        let i=checks.len();
        checks.push(attachment_input(g,actor,action,resource,&all));bases.push('a');
        let narrower=narrow.as_ref()
            .map(|ids|{
                let i=checks.len();
                checks.push(attachment_input(g,actor,action,resource,ids));bases.push('s');
                i
            });
        indexes.push((i,narrower));
    }
    // Project both policy bases. Although selected attachments are a subset,
    // an Allow may be indeterminate under the selected role and determinate
    // when another role's definite Allow is present.
    let (all,selected)=indexes[project];
    let project_checks=std::iter::once(all).chain(selected).collect::<Vec<_>>();
    let (decisions,projections)=g.dns_collection_decisions(checks,&project_checks,g.decision_log(actor,selection,&bases))?;
    let get=|(i,narrower):(usize,Option<usize>)|{
        let all=decisions[i];
        if all==Decision::Allow{narrower.map_or(all,|i|decisions[i])}else{all}
    };
    let admission=combine_dns_allow(indexes.iter().take(project+1).copied().map(get));
    if !default_roles::check_outcome(&[admission])?{return Err(forbidden());}
    let permitted_zone=if zone.is_some(){
        default_roles::check_outcome(&[get(indexes[2])])?
            &&default_roles::check_outcome(&[combine_dns_allow([get(indexes[2]),get(indexes[3])])])?
    }else{false};
    let mut heads=BTreeSet::new();
    let mut unsupported=false;
    let mut whole=false;
    for i in project_checks {
        match projections.get(&i).ok_or(Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_UNAVAILABLE))?{
            DnsCoverage::Whole=>whole=true,
            DnsCoverage::Unsupported=>unsupported=true,
            DnsCoverage::Finite(ids)=>heads.extend(ids.iter().cloned()),
            DnsCoverage::Disjoint=>{},
        }
    }
    let projection=if whole{DnsCoverage::Whole}
        else if unsupported||heads.len()>1024{return Err(Fault(StatusCode::UNPROCESSABLE_ENTITY,"当前 DNS 列表策略不能安全生成过滤范围"));}
        else if heads.is_empty(){DnsCoverage::Disjoint}else{DnsCoverage::Finite(heads)};
    Ok((projection,zone.map_or_else(||base.id.clone(),|r|r.id),permitted_zone))
}

fn dns_check(g:&Graph,actor:&str,q:DnsCheck)->R<Value>{
    let v2=q.protocol==dns_scope_plan::PROTOCOL&&q.collection;
    if !v2&&q.protocol!="dns-target-v1"{return Err(bad("不兼容的 DNS 鉴权协议"));}
    match (&q.scope,&q.action){
        (Some(scope),Some(a))=>{
            if !DNS_ACTIONS.contains(&a.as_str()){return Err(bad("无效的 DNS 动作"));}
            let view=g.scopes.get(scope).ok_or_else(forbidden)?;
            let account=g.account_of(scope).ok_or_else(forbidden)?;
            let active=q.role.map(|role|ActiveRole{account:account.to_owned(),role});
            if q.collection{
                dns_scope_plan::plan(g,actor,view,active.as_ref(),a,q.target,v2)
            }else if let Some(target)=q.target{
                if scoped_dns_target(g,actor,view,active.as_ref(),a,&target)?!=Decision::Allow{return Err(forbidden());}
                Ok(json!({"revision":g.revision,"owner":view.public_id}))
            }else{
                if a!="dns:ListZones"{return Err(bad("DNS 操作缺少资源目标"));}
                if !dns_navigation_allowed(g,actor,view,active.as_ref())? {return Err(forbidden());}
                Ok(json!({"revision":g.revision,"owner":view.public_id}))
            }
        },
        _=>Err(bad("DNS 请求缺少权限范围")),
    }
}

pub(super) struct ClusterQuery {pub(super) scope:String, pub(super) role:Option<String>}
pub(super) fn cluster_query(uri:&axum::http::Uri)->R<ClusterQuery>{
    let invalid=||bad("无效的工作区");
    let raw=uri.query().ok_or_else(invalid)?;
    if raw.len()>2048 || raw.contains('#') || !raw.split('&').all(|part|part.split_once('=')
        .is_some_and(|(name,value)| matches!(name,"scope"|"role")&&!value.is_empty())){
        return Err(invalid());
    }
    let parsed=reqwest::Url::parse(&format!("http://localhost/?{raw}")).map_err(|_|invalid())?;
    let (mut scope,mut role)=(None,None);
    for (key,value) in parsed.query_pairs() {
        if value.is_empty() || !value.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||matches!(b,b'/'|b'_'|b'-')) {
            return Err(invalid());
        }
        match key.as_ref(){
            "scope" if scope.is_none()=>scope=Some(value.into_owned()),
            "role" if role.is_none()=>role=Some(value.into_owned()),
            _=>return Err(invalid()),
        }
    }
    Ok(ClusterQuery{scope:scope.ok_or_else(invalid)?,role})
}
// Home is only a launcher. Keep the existing session permission and cookie
// contract, but do not expand any workspace, membership or role collection.
fn signed_out_session()->Value{
    json!({"authenticated":false,"mode":"scoped-db","password_login":true})
}
fn home_session(view:&Graph,actor:&str)->R<Value>{
    default_roles::require_self(view,actor,"iam:GetOwnSession")?;
    home_session_payload(view,actor)
}
// Only for callers that have already checked GetOwnSession on this graph.
fn home_session_payload(view:&Graph,actor:&str)->R<Value>{
    let user=view.users.get(actor).ok_or(Fault(StatusCode::UNAUTHORIZED,"会话无效或已过期"))?;
    Ok(json!({"authenticated":true,"mode":"scoped-db","session_view":"home-v1","revision":view.revision,
        "user":{"id":actor,"username":user.username,"display_name":user.name}}))
}
fn role_picker_read<G,T>(load:impl Fn()->G,revision:impl Fn(&G)->u64,
                           evaluate:impl Fn(&G)->R<T>)->R<T>{
    let first=load();
    let failed=match evaluate(&first){
        Err(error @ Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_EDGE_ADVANCED))=>error,
        result=>return result,
    };
    let fresh=load();
    if revision(&fresh)<=revision(&first){return Err(failed);}
    // Restart everything, including selected role, buffered rows and cursor.
    // Only this read-only handler retries; never replay a write.
    evaluate(&fresh)
}

async fn core(s:&Arc<App>,req:Request)->R<Response>{
    let method=req.method().clone();
    let path=req.uri().path().to_owned();
    if method==Method::GET {
        if let Some(after)=path.strip_prefix("/internal/policy/bundle/").and_then(|s|s.parse::<u64>().ok()){
            let key=s.sync_token.as_deref().ok_or_else(not_found)?;
            if req.headers().get_all(header::AUTHORIZATION).iter().count()!=1||!crate::authentic(req.headers(),key){
                return Err(Fault(StatusCode::UNAUTHORIZED,"缺少同步凭据"));
            }
            let fingerprint=req.uri().query().map(|query|query.strip_prefix("fingerprint=")
                .filter(|v|v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit())).ok_or_else(||bad("无效的 Policy 快照标记"))).transpose()?;
            let mut published=s.published.subscribe();
            let wait=tokio::time::Instant::now()+Duration::from_secs(18);
            loop{
                let _=*published.borrow_and_update();
                snapshot_refresh::Refresh::require(s).await?;
                let next={
                    let g=s.live.load();
                    if g.revision<after{return Err(Fault(StatusCode::CONFLICT,"Policy 权威版本倒退"));}
                    match &g.evaluator{
                        Evaluator::Remote{bundle,hash,..} if g.revision>after
                            ||fingerprint.is_some_and(|v|v!=hash)=>Some(bundle.clone()),
                        _=>None,
                    }
                };
                if let Some(raw)=next{return Ok(([(header::CONTENT_TYPE,"application/json")],raw).into_response());}
                if tokio::time::timeout_at(wait,published.changed()).await.is_err(){return Ok(StatusCode::NO_CONTENT.into_response());}
            }
        }
        if let Some(after)=path.strip_prefix("/internal/scoped/snapshot/").and_then(|s| s.parse::<u64>().ok()) {
            let secret=s.sync_token.as_deref().filter(|t|t.len()>=32).ok_or_else(not_found)?;
            if !crate::authentic(req.headers(),secret){return Err(Fault(StatusCode::UNAUTHORIZED,"缺少同步凭据"));}
            snapshot_refresh::Refresh::require(s).await?;
            let g=s.live.load();
            if g.revision<=after {return Ok(StatusCode::NO_CONTENT.into_response());}
            if !g.limited.is_empty()||!g.signin_blocked.is_empty(){
                return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"旧评审快照无法表示受限授权或个人登录状态"));
            }
            return Ok(Json(g.wire(s.registry.clone())).into_response());
        }
    }
    if method==Method::GET&&req.uri().query().is_none(){
        if path=="/api/health"{return Ok(Json(json!({"status":"ok"})).into_response());}
        if path=="/api/ready"{
            let ready=readiness::is_ready(s).await;
            let status=if ready{StatusCode::OK}else{StatusCode::SERVICE_UNAVAILABLE};
            return Ok((status,Json(json!({"status":if ready{"ready"}else{"not_ready"}}))).into_response());
        }
    }
    if path==password_reset::INTERNAL_ROUTE {
        if method!=Method::POST{return Err(not_found());}
        return password_reset::handle_internal(s,req).await;
    }
    if path==password_reset::STATUS_ROUTE{
        if method!=Method::POST{return Err(not_found());}
        return password_reset::handle_status(s,req).await;
    }
    let secure=browser_request(s,req.headers(),method==Method::POST)?;
    if req.uri().query().is_some(){return Err(bad("此接口不接受查询参数"));}
    let key=token(req.headers());
    let login=method==Method::POST&&path=="/api/login";
    let logout=method==Method::POST&&path=="/api/logout";
    let (mut me,observed)=if login||logout{(None,None)}else if let Some(store)=s.shared_sessions.as_ref(){
        match key{
            Some(key)=>store.lookup(&s.db,key).await?.map_or((None,None),|(user,revision)|(Some(user),Some(revision))),
            None=>(None,None),
        }
    }else{
        let mut auth=s.auth.lock().unwrap_or_else(|e|e.into_inner());
        auth.retain(|_,v|v.expires>Instant::now());
        (key.and_then(|k|auth.get(&k).map(|v|v.user.clone())),None)
    };
    if me.is_some()||login{
        snapshot_refresh::Refresh::require_observed(s,observed).await?;
    }
    if me.as_ref().is_some_and(|id|s.live.load().signin_blocked.contains(id)){
        me=None;
    }
    match (&method,path.as_str()) {
        (&Method::GET,"/api/session")=>{
            let g=s.live.load();
            let data=if let Some(id)=me.filter(|id|g.users.contains_key(id)){
                home_session(&g,&id)?
            }else{signed_out_session()};
            return Ok(Json(data).into_response());
        }
        (&Method::POST,"/api/login")=>{
            {
                let mut f=s.fails.lock().unwrap_or_else(|e|e.into_inner());
                if f.0.elapsed()>Duration::from_secs(60){*f=(Instant::now(),0);}
                if f.1>=20{return Err(Fault(StatusCode::TOO_MANY_REQUESTS,"登录尝试太多"));}
            }
            let q:Login=body(req).await?;
            if q.password.len()>1024||!slug(&q.username){return Err(Fault(StatusCode::UNAUTHORIZED,"用户名或密码错误"));}
            let _permit=s.passwords.try_acquire().map_err(|_|Fault(StatusCode::TOO_MANY_REQUESTS,"登录尝试太多"))?;
            // Bind the shared-session issuance fence to the graph *before*
            // Account verifies the credential. A later graph cannot attest to
            // a verification that was already in flight when it was published.
            let verified_graph=s.shared_sessions.as_ref().map(|_|s.live.load_full());
            let verified=s.identity.verify(&q.username,&q.password).await?;
            let graph=verified_graph.unwrap_or_else(||s.live.load_full());
            let Some(user_id)=verified.filter(|id|graph.login_ids.get(&q.username)==Some(id)&&graph.users.contains_key(id)) else{
                s.fails.lock().unwrap_or_else(|e|e.into_inner()).1+=1;
                return Err(Fault(StatusCode::UNAUTHORIZED,"用户名或密码错误"));
            };
            // Authorize identity before replacing the existing cookie. Workspace discovery
            // has a separate collection permission and is never performed during login.
            if graph.signin_blocked.contains(&user_id){
                return Err(Fault(StatusCode::UNAUTHORIZED,"用户名或密码错误"));
            }
            let data=home_session(&graph,&user_id)?;
            let keystr=URL_SAFE_NO_PAD.encode(random::<32>()?);
            let ttl=shared_sessions::TTL;
            if let Some(store)=s.shared_sessions.as_ref(){
                store.issue(&s.db,key,digest(&keystr),user_id,graph.revision).await?;
            }else{
                let mut a=s.auth.lock().unwrap_or_else(|e|e.into_inner());
                a.retain(|_,v|v.expires>Instant::now());
                if a.len()>=1000&&!key.is_some_and(|old|a.contains_key(&old)){
                    return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"会话容量已满"));
                }
                if let Some(k)=key{a.remove(&k);}
                a.insert(digest(&keystr),Session{user:user_id,expires:Instant::now()+Duration::from_secs(ttl.into())});
            }
            return Ok(([(header::SET_COOKIE,cookie(&keystr,ttl,secure))],Json(data)).into_response());
        }
        (&Method::POST,"/api/logout")=>{
            if let Some(k)=key{
                if let Some(store)=s.shared_sessions.as_ref(){store.revoke(&s.db,k).await?;}
                else{s.auth.lock().unwrap_or_else(|e|e.into_inner()).remove(&k);}
            }
            return Ok((StatusCode::NO_CONTENT,[(header::SET_COOKIE,cookie("",0,secure))]).into_response());
        }
        _=>()
    }
    if method==Method::POST&&path=="/api/scoped/workspace-context"{
        let q:workspace_context::Query=body(req).await?;
        let g=s.live.load_full();
        let actor=match me.filter(|id|g.users.contains_key(id)){
            Some(id)=>id,
            // The launcher also presents the login form. The anonymous
            // response has no identity/workspace and never runs Policy.
            None if q.for_home()=>return Ok(Json(signed_out_session()).into_response()),
            None=>return Err(Fault(StatusCode::UNAUTHORIZED,"请先登录")),
        };
        let value=blocking_with_policy_entry(move||workspace_context::read(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"工作区暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    let actor=me.ok_or(Fault(StatusCode::UNAUTHORIZED,"请先登录"))?;
    if s.dev_console&&method==Method::POST&&path=="/api/scoped/dns/authorize"{
        kube_product::require_service(req.headers(),&s.dns_iam_token)?;
        let mut q:DnsCheck=body(req).await?;
        if let Some(directory)=q.directory.take(){
            if q.protocol!="dns-target-v1"||q.action.is_some()||q.target.is_some()||q.collection{
                return Err(bad("无效的 DNS 范围目录请求"));
            }
            let graph=s.live.load_full();
            let data=blocking_with_policy_entry(move||
                dns_management_page::read(&graph,&actor,q.scope.as_deref(),q.role,directory)
            ).await.map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"DNS 范围目录暂不可用"))??;
            return Ok(Json(data).into_response());
        }
        return dns_check(&s.live.load(),&actor,q).map(|v|Json(v).into_response());
    }
    if s.dev_console&&method==Method::POST&&matches!(path.as_str(),
        "/api/scoped/kubernetes/authorize"|"/api/scoped/kubernetes/inventory-authorize"|"/api/scoped/kubernetes/collection"|"/api/scoped/kubernetes/register"){
        kube_product::require_service(req.headers(),&s.kube_iam_token)?;
        let graph=s.live.load_full();
        let result=match path.as_str(){
            "/api/scoped/kubernetes/authorize"=>{
                let q=body(req).await?;
                blocking_with_policy_entry(move||kube_product::authorize(&graph,&actor,q)).await
            },
            "/api/scoped/kubernetes/inventory-authorize"=>{
                let q=body(req).await?;
                blocking_with_policy_entry(move||kube_product::inventory(&graph,&actor,q)).await
            },
            "/api/scoped/kubernetes/collection"=>{
                let q=body(req).await?;
                blocking_with_policy_entry(move||kube_product::collection(&graph,&actor,q)).await
            },
            _=>{
                let q=body(req).await?;
                blocking_with_policy_entry(move||kube_product::register(&graph,&actor,q)).await
            },
        }.map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"集群授权暂不可用"))??;
        return Ok(Json(result).into_response());
    }
    if s.dev_console&&method==Method::GET&&path=="/api/scoped/account-admin/summary"{
        return account_paging::read(s.live.load_full(),actor,account_paging::summary).await;
    }
    if s.dev_console&&method==Method::POST {
        match path.as_str(){
            "/api/scoped/account-admin/details-page"=>{
                let q=body(req).await?;
                return account_paging::read(s.live.load_full(),actor,move|g,actor|account_detail::page(g,actor,q)).await;
            }
            "/api/scoped/account-admin/account-identity"=>{
                let q=body(req).await?;
                return account_paging::read(s.live.load_full(),actor,move|g,actor|account_paging::identity(g,actor,q)).await;
            }
            "/api/scoped/account-admin/accounts-page"=>{
                let q=body(req).await?;
                return account_paging::read(s.live.load_full(),actor,move|g,actor|account_paging::accounts(g,actor,q)).await;
            }
            "/api/scoped/account-admin/owner-options-page"=>{
                let q=body(req).await?;
                return account_paging::read(s.live.load_full(),actor,move|g,actor|account_paging::owners(g,actor,q)).await;
            }
            "/api/scoped/account-admin/system-role-directory-page"=>{
                let q=body(req).await?;
                return account_paging::read(s.live.load_full(),actor,move|g,actor|account_user_relations::role_directory(g,actor,q)).await;
            }
            "/api/scoped/account-admin/system-role-members-page"=>{
                let q=body(req).await?;
                return account_paging::read(s.live.load_full(),actor,move|g,actor|account_user_relations::members(g,actor,q)).await;
            }
            "/api/scoped/account-admin/system-role-options-page"=>{
                let q=body(req).await?;
                return account_paging::read(s.live.load_full(),actor,move|g,actor|account_user_relations::role_options(g,actor,q)).await;
            }
            "/api/scoped/account-admin/user-relations-page"=>{
                let q:account_user_relations::Query=body(req).await?;
                let app=s.clone();
                return account_paging::read(s.live.load_full(),actor,move|g,actor|{
                    let restricted=q.restricted();
                    let page=account_user_relations::page(g,actor,q)?;
                    if restricted{restricted_grant_page::ensure_current(&app,g.revision)?;}
                    Ok(page)
                }).await;
            }
            "/api/scoped/account-admin/user-accounts-page"=>{
                let q=body(req).await?;
                return account_paging::read(s.live.load_full(),actor,move|g,actor|account_paging::user_access(g,actor,q)).await;
            }
            _=>(),
        };
    }
    if s.dev_console&&method==Method::POST&&path=="/api/scoped/account-admin/users-page"{
        let q:AccountUsersPage=body(req).await?;
        return account_paging::read(s.live.load_full(),actor,move|g,actor|account_users_page(g,actor,q)).await;
    }
    if method==Method::POST&&path=="/api/scoped/group-members-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||group_members_page::page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"用户组成员暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/catalog-relations-page"{
        let g=s.live.load_full();
        let q=body(req).await?;
        let value=blocking_with_policy_entry(move||catalog_page::relations(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"关联列表暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&matches!(path.as_str(),"/api/scoped/catalog-page"|"/api/scoped/catalog-item"){
        let g=s.live.load_full();
        let value=if path=="/api/scoped/catalog-page"{
            let q=body(req).await?;
            blocking_with_policy_entry(move||catalog_page::page(&g,&actor,q)).await
        }else{
            let q=body(req).await?;
            blocking_with_policy_entry(move||catalog_page::item(&g,&actor,q)).await
        }.map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"角色或策略列表暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/identity/read"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||identity_read(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"资源查询暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/workspace-accounts-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||workspace_accounts::page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"账号目录暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/workspace-choices-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||workspace_choices::page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"工作区选项暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/workspace-roles-page"{
        let q=body(req).await?;
        let s=s.clone();
        let value=blocking_with_policy_entry(move||role_picker_read(
            ||s.live.load_full(),|g|g.revision,|g|workspace_roles::page(g,&actor,&q)
        )).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"切换角色列表暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&matches!(path.as_str(),"/api/scoped/projects-page"|"/api/scoped/project-directory-page"|"/api/scoped/grant-project-options-page"){
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||match path.as_str(){
            "/api/scoped/project-directory-page"=>project_page::management(&g,&actor,q),
            "/api/scoped/grant-project-options-page"=>project_page::grant_options(&g,&actor,q),
            _=>project_page::page(&g,&actor,q),
        }).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"项目列表暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/group-item"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||group_page::item(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"用户组详情暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/groups-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||group_page::page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"用户组列表暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/role-policy-audit-page"{
        let q=body(req).await?;
        let s=s.clone();
        let data=blocking_with_policy_entry(move||role_policy_audit::read(&s,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"角色策略变更记录暂不可用"))??;
        return Ok(Json(data).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/restricted-grants-page"{
        let q=body(req).await?;
        let s=s.clone();
        let value=blocking_with_policy_entry(move||restricted_grant_page::page(&s,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"受限授权绑定暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/restricted-grant-detail"{
        let q:restricted_grant_page::Detail=body(req).await?;
        let value=restricted_grant_page::detail(s,actor,q).await?;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/restricted-grant-audit-page"{
        let q:grant_audit::RestrictedQuery=body(req).await?;
        let s=s.clone();
        let value=blocking_with_policy_entry(move||grant_audit::read_restricted(&s,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"授权记录暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/grant-audit-page"{
        let q=body(req).await?;
        let s=s.clone();
        let data=blocking_with_policy_entry(move||grant_audit::read(&s,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"授权记录暂不可用"))??;
        return Ok(Json(data).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/grants-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||grant_page::page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"授权绑定暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/system-grant-options-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||grant_options_page::system_page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"系统授权选项暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/grant-options-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let group_role_batch=s.group_role_batch;
        let mut value=blocking_with_policy_entry(move||grant_options_page::page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"授权选项暂不可用"))??;
        value["group_role_batch_supported"]=json!(group_role_batch);
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/grant-user-options-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||workspace_members::grant_user_page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"授权用户选项暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/workspace-members-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let response=blocking_with_policy_entry(move||workspace_members::page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"用户列表暂不可用"))??;
        return Ok(Json(response).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/entitlements-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||entitlements::page::load_page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"授权关系暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/user-permissions-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||user_permission_page::page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"用户权限暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/catalog-resource"{
        let q:resource_catalog::ItemQuery=body(req).await?;
        let g=s.live.load_full();
        let result=blocking_with_policy_entry(move||resource_catalog::item(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_UNAVAILABLE))??;
        return Ok(Json(result).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/catalog"{
        let q:resource_catalog::Query=body(req).await?;
        let g=s.live.load_full();
        let app=Arc::clone(s);
        let result=blocking_with_policy_entry(move||resource_catalog::page(&g,&app.actions,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_UNAVAILABLE))??;
        return Ok(Json(result).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/explain"{
        let q:explain::Query=body(req).await?;
        let g=s.live.load_full();
        let result=blocking_with_policy_entry(move||explain::run(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_UNAVAILABLE))??;
        return Ok(Json(result).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/check"{
        let check:Check=body(req).await?;
        let g=s.live.load();
        if check.user.as_deref().is_some_and(|id|g.user_id(id)!=Some(actor.as_str())){
            if check.active_role.is_some(){
                return Err(Fault(StatusCode::FORBIDDEN,"选定角色时只能验证自己的权限。验证其他用户请先切换到「全部角色」，并且需要相应权限。"));
            }
            // simulate() is the single Policy gate for delegated simulation.
        }else{
            default_roles::require_self(&g,&actor,"iam:SimulateOwnAccess")?;
        }
        return simulate_for_browser(&g,&actor,check).map(|value|Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/role-policy-preview"{
        let q:Mutation=body(req).await?;
        let g=s.live.load_full();
        let result=blocking_with_policy_entry(move||preview_role_policy_delta(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"策略关联预检暂不可用"))??;
        return Ok(Json(result).into_response());
    }
    let account_admin=s.dev_console&&path=="/api/scoped/account-admin/changes";
    if method==Method::POST&&(path=="/api/scoped/changes"||account_admin){
        let q:Mutation=body(req).await?;
        if !account_admin&&matches!(&q.change,Change::ReplaceSystemRoleMember{..}|Change::SetPersonalSignIn{..}){return Err(forbidden());}
        if s.dev_console&&matches!(&q.change,Change::User{..}|Change::EditPerson{..})&&!account_admin{
            return Err(Fault(StatusCode::FORBIDDEN,"请在账号管理创建个人用户；IAM 只添加已有用户"));
        }
        let s=s.clone();
        let result=blocking_with_policy_entry(move||->R<(u64,Option<String>)>{
            let _lock=s.publisher.lock().map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"更新暂不可用"))?;
            let g=s.live.load_full();
            let db=Db::open(&s.db)?;
            let (next,id)=db.committed(||->R<(Graph,Option<String>)>{
                let rev=revision(&db,true)?;
                if rev!=q.expected_revision||rev!=g.revision{return Err(conflict());}
                if account_admin{account_admin_change(&g,&actor,&q.change)?;}
                let restricted_exit=restricted_member_exit(&g,&actor,&q)?;
                if restricted_exit.is_none(){
                    default_roles::authorize_change(&g,&actor,&q.change,q.active_role.as_ref())?;
                }
                let (op,target)=write(&s,&db,&g,&actor,q.change,q.active_role.as_ref())?;
                let id=match op{
                    "user"|"role"|"group"|"policy"|"project"=>Some(target.clone()),
                    "user_with_membership"=>target.split_once(':').map(|(_,id)|id.to_owned()),
                    _=>None,
                };
                let rev=rev.checked_add(1).ok_or_else(conflict)?;
                db.exec(&format!("INSERT INTO scoped_audit (revision,actor,operation,target) VALUES ({rev},{},{},{})",bin(actor),bin(op),bin(&target)))?;
                if let Some((subject,rows))=restricted_exit {
                    data_scope::persist_member_exit(&db,&g,subject,&rows)?;
                }
                db.exec(&format!("UPDATE scoped_revision SET revision={rev} WHERE id=1"))?;
                let graph=load(&db,&s.registry,&s.remote,Some(&g)).map_err(|_|bad("无法编译作用域或策略；整次写入已回滚"))?;
                if s.role_policy_audit && matches!(op,"role"|"role_policies"){
                    role_policy_audit::record(&db,&g,&graph,&target)?;
                }
                Ok((graph,id))
            })?;
            let rev=next.revision;s.live.store(Arc::new(next));s.published.send_replace(rev);Ok((rev,id))
        }).await.map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"更新暂不可用"))??;
        let (revision,id)=result;
        let body=id.map_or_else(||json!({"revision":revision}),|id|json!({"revision":revision,"id":id}));
        return Ok((StatusCode::CREATED,Json(body)).into_response());
    }
    Err(not_found())
}
async fn handler(State(s):State<Arc<App>>,req:Request)->Response{
    let entry=policy_entry_service(req.uri().path());
    let mut resp=POLICY_ENTRY_SERVICE.scope(entry,core(&s,req)).await.unwrap_or_else(IntoResponse::into_response);
    resp.headers_mut().insert(header::CACHE_CONTROL,header::HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(header::REFERRER_POLICY,header::HeaderValue::from_static("no-referrer"));
    resp
}
pub(crate) fn serve(addr:&str,origin:&str,registry:&str)->Result<(),String>{
    let addr=addr.parse::<SocketAddr>().map_err(|_|"invalid review address")?;
    if !addr.ip().is_loopback(){return Err("review API only listens on loopback".into());}
    let host=local_console_host(origin)?;
    let sync_token=std::env::var("ACLOUD_SCOPED_SYNC_TOKEN").ok();
    serve_at(addr,registry,origin.into(),host,false,sync_token)
}
pub(crate) fn serve_console(addr:&str,registry:&str)->Result<(),String>{
    let addr=addr.parse::<SocketAddr>().map_err(|_|"invalid dev console address")?;
    let sync_token=std::env::var("ACLOUD_SCOPED_SYNC_TOKEN").ok();
    serve_at(addr,registry,String::new(),String::new(),true,sync_token)
}
fn scoped_log_route(path: &str) -> Route {
    let quiet = &[
        "/api/health",
        "/api/ready",
        "/api/session"
    ];
    if let Some(&route) = quiet.iter().find(|&&route| path == route) {
        return Route::quiet(route);
    }
    if path.strip_prefix("/internal/scoped/snapshot/").is_some_and(|n| n.parse::<u64>().is_ok()) {
        return Route::quiet("/internal/scoped/snapshot/{revision}");
    }
    if path.strip_prefix("/internal/policy/bundle/").is_some_and(|n| n.parse::<u64>().is_ok()) {
        return Route::quiet("/internal/policy/bundle/{revision}");
    }
    let routes = &[
        "/api/login",
        "/api/logout",
        "/api/kubernetes/clusters",
        "/api/scoped/dns/authorize",
        "/api/scoped/kubernetes/collection",
        "/api/scoped/kubernetes/inventory-authorize",
        "/api/scoped/kubernetes/authorize",
        "/api/scoped/account-admin/users-page",
        "/api/scoped/account-admin/summary",
        "/api/scoped/account-admin/accounts-page",
        "/api/scoped/account-admin/details-page",
        "/api/scoped/account-admin/account-identity",
        "/api/scoped/account-admin/owner-options-page",
        "/api/scoped/account-admin/user-accounts-page",
        "/api/scoped/account-admin/user-relations-page",
        "/api/scoped/account-admin/system-role-options-page",
        "/api/scoped/account-admin/system-role-members-page",
        "/api/scoped/account-admin/system-role-directory-page",
        "/api/scoped/catalog-page",
        "/api/scoped/catalog-item",
        "/api/scoped/catalog-relations-page",
        "/api/scoped/identity/read",
        "/api/scoped/group-members-page",
        "/api/scoped/grant-options-page",
        "/api/scoped/system-grant-options-page",
        "/api/scoped/grant-user-options-page",
        "/api/scoped/entitlements-page",
        "/api/scoped/user-permissions-page",
        "/api/scoped/workspace-members-page",
        "/api/scoped/grants-page",
        "/api/scoped/grant-audit-page",
        "/api/scoped/restricted-grant-audit-page",
        "/api/scoped/restricted-grants-page",
        "/api/scoped/restricted-grant-detail",
        "/api/scoped/role-policy-audit-page",
        "/api/scoped/group-item",
        "/api/scoped/groups-page",
        "/api/scoped/projects-page",
        "/api/scoped/project-directory-page",
        "/api/scoped/grant-project-options-page",
        "/api/scoped/workspace-accounts-page",
        "/api/scoped/workspace-roles-page",
        "/api/scoped/workspace-context",
        "/api/scoped/workspace-choices-page",
        "/api/scoped/check",
        "/api/scoped/explain",
        "/api/scoped/catalog",
        "/api/scoped/catalog-resource",
        password_reset::INTERNAL_ROUTE,
        password_reset::STATUS_ROUTE,
        "/api/scoped/account-admin/changes",
        "/api/scoped/kubernetes/register",
        "/api/scoped/role-policy-preview",
        "/api/scoped/changes"
    ];
    routes.iter().find(|&&route| path == route).map_or(Route::unmatched(), |route| Route::named(route))
}

fn serve_at(addr:SocketAddr,registry:&str,origin:String,host:String,dev_console:bool,
    sync_token:Option<String>)->Result<(),String>{
    let mut startup=crate::startup::Startup::new("acloud-iam-server");
    startup.phase("action_registry");
    let mut first=String::new();BufReader::new(std::fs::File::open(registry).map_err(|e|e.to_string())?)
        .read_line(&mut first).map_err(|e|e.to_string())?;
    let mut registry:Value=serde_json::from_str(&first).map_err(|e|e.to_string())?;
    register_dns_actions(&mut registry)?;
    default_roles::registry(&mut registry)?;
    startup.phase("mysql_config");
    let config=Config::load()?;
    startup.phase("mysql_connect");
    let db=Db::open(&config)?;
    startup.phase("service_credentials");
    // The service never silently falls back to local authorization.
    let sync_token=Some(sync_token.filter(|t|t.len()>=32).ok_or("ACLOUD_SCOPED_SYNC_TOKEN is required")?);
    let check=crate::scoped_policy::service_token("ACLOUD_SCOPED_CHECK_TOKEN")?;
    if sync_token.as_deref()==Some(check.as_str()){return Err("Policy check and sync credentials must differ".into());}
    let identity=account_product::IdentityClient::from_env()?;
    let lifecycle=workspace_lifecycle::Lifecycle::from_env()?;
    let dns_iam_token=crate::scoped_policy::service_token("ACLOUD_DNS_IAM_TOKEN")?;
    let kube_iam_token=crate::scoped_policy::service_token("ACLOUD_KUBE_IAM_TOKEN")?;
    if dns_iam_token==kube_iam_token||[&dns_iam_token,&kube_iam_token].into_iter().any(|t|
        t==&check||sync_token.as_deref()==Some(t.as_str())){
        return Err("IAM product, Policy check and sync credentials must differ".into());
    }
    let remote=Remote::from_env(check)?;
    let snapshot_refresh=snapshot_refresh::Refresh::from_env()?;
    startup.phase("mysql_schema");
    let shared_sessions=shared_sessions::Store::from_env(snapshot_refresh.is_some(),&db)?;
    let password_reset=password_reset::from_env(dev_console,shared_sessions.is_some())?;
    let (view,role_policy_audit,group_role_batch)=db.read_only(||{
        verify_schema(&db)?;
        let role_policy_audit=role_policy_audit::available(&db)?;
        let group_role_batch=grant_audit::supports_batch(&db)?;
        startup.phase("iam_snapshot");
        Ok::<_,String>((load(&db,&registry,&remote,None)?,role_policy_audit,group_role_batch))
    })?;
    eprintln!("{}",json!({"event":"role_policy_audit_status","service":"acloud-iam-server",
        "status":if role_policy_audit{"enabled"}else{"legacy_schema"}}));
    if view.users.is_empty(){return Err("initialize the ACloud administrator with tools/sql/acloud-iam/admin.sql first".into());}
    drop(db);
    let (published,_)=tokio::sync::watch::channel(view.revision);
    let s=Arc::new(App{db:config,actions:resource_catalog::actions(&registry),registry,live:ArcSwap::from_pointee(view),publisher:Mutex::new(()),origin,host,dev_console,sync_token,identity,lifecycle,dns_iam_token,kube_iam_token,remote,published,role_policy_audit,group_role_batch,
        auth:Mutex::new(HashMap::new()),fails:Mutex::new((Instant::now(),0)),passwords:tokio::sync::Semaphore::new(4),snapshot_refresh,shared_sessions,password_reset,
        readiness_slots:Arc::new(tokio::sync::Semaphore::new(2))});
    startup.phase("runtime");
    tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().map_err(|e|e.to_string())?.block_on(async {
        startup.phase("listener");
        let listener=tokio::net::TcpListener::bind(addr).await.map_err(|e|e.to_string())?;
        startup.listening(addr);
        axum::serve(listener,Router::new().fallback(handler)
            .layer(axum::middleware::from_fn_with_state(AccessLog::new("acloud-iam-server", scoped_log_route), access))
            .with_state(s)).await.map_err(|e|e.to_string())
    })
}

#[cfg(test)]
mod console_request_tests {
    use super::*;
    #[test]
    fn dev_console_uses_origin_only_for_https_cookie_metadata() {
        let mut h=HeaderMap::new();
        assert!(!dev_secure_cookie(&h));
        h.insert(header::ORIGIN,header::HeaderValue::from_static("https://any-console.example"));
        assert!(dev_secure_cookie(&h));
        h.insert(header::ORIGIN,header::HeaderValue::from_static("http://any-console.example"));
        assert!(!dev_secure_cookie(&h));
    }
    #[test]
    fn cluster_query_requires_scope_and_unique_known_fields() {
        let request=|query:&str|format!("/api/kubernetes/clusters?{query}").parse::<axum::http::Uri>().unwrap();
        let parsed=cluster_query(&request("role=system%2Fread-only&scope=a%2Fengineering")).unwrap();
        assert_eq!(parsed.scope,"a/engineering");
        assert_eq!(parsed.role.as_deref(),Some("system/read-only"));
        for bad in ["", "role=reader", "scope=a&scope=b", "scope=a&role=r&role=r2","scope=a&actor=gaoyan",
            "scope=", "scope=a&role=", "scope=a&", "scope=foo%20bar","sc%6Fpe=a"]{
            assert!(cluster_query(&request(bad)).is_err(),"{bad}");
        }
    }
    #[test]
    fn accepts_only_exact_local_web_origins_with_nondefault_port() {
        for origin in ["http://127.0.0.1:8123","http://127.0.0.2:8123","http://iam.localhost:8123","http://[::1]:8123"]{
            assert!(local_console_host(origin).is_ok(),"{origin}");
        }
        for origin in ["https://iam.localhost:8123","http://IAM.localhost:8123","http://iam.localhost.evil.test:8123",
            "http://iam.localhost:80","http://iam.localhost:0","http://iam.localhost:8123/",
            "http://user@iam.localhost:8123","http://iam.localhost:8123/p","http://iam.localhost:8123?x",
            "http://0.0.0.0:8123","http://192.168.1.8:8123","http://127.1:8123","http://iam..localhost:8123"]{
            assert!(local_console_host(origin).is_err(),"{origin}");
        }
    }

    #[test]
    fn binding_domain_keeps_order_and_requires_tenant_eligibility() {
        let scope = |id: &str, parent: &str, kind: &str| {
            (id.to_owned(), Scope { id:id.into(), parent:parent.into(), kind:kind.into(),
                slug:id.into(), name:id.into(), description:String::new(), public_id:None })
        };
        let entry = |id: &str, owner: &str, reusable| {
            (id.to_owned(), Entry { id:id.into(), owner:owner.into(), name:id.into(), reusable })
        };
        let grant = |kind: &str, subject: &str, role: &str, scope: &str| Grant {
            kind:kind.into(), subject:subject.into(), role:role.into(), scope:scope.into(),
        };
        let mut g=Wire {
            revision:1, registry:json!({"actions":{"docs:Get":{"resource_types":{"object":"*"}}}}),
            scopes:BTreeMap::from([
                scope("system","","system"), scope("a/inside","system","account"),
                scope("a/inside/proj","a/inside","project"), scope("a/suspended","system","account"),
                scope("a/source","system","account"), scope("a/other","system","account"),
            ]),
            users:BTreeMap::from([("reader".into(),false)]),
            members:BTreeMap::from([("reader".into(),BTreeMap::from([
                ("a/inside".into(),false),("a/suspended".into(),false),
            ]))]),
            policies:BTreeMap::new(),
            roles:BTreeMap::from([entry("system/shared","system",true), entry("inside-only","a/inside",false)]),
            role_policies:BTreeMap::new(), resources:BTreeMap::new(),
            groups:BTreeMap::from([entry("good-group","a/inside",false), entry("foreign-group","a/source",false)]),
            user_groups:BTreeMap::from([("reader".into(),BTreeSet::from(["good-group".into(),"foreign-group".into()]))]),
            grants:vec![
                grant("user","reader","system/shared","system"),
                grant("user","reader","system/shared","a/inside"),
                grant("user","reader","system/shared","a/inside/proj"),
                grant("user","reader","system/shared","a/suspended"),
                grant("user","reader","system/shared","a/other"),
                grant("user","reader","inside-only","a/inside/proj"),
                grant("group","good-group","inside-only","a/inside"),
                grant("group","foreign-group","system/shared","a/inside"),
            ], all_projects:vec![],
        }.compile().unwrap();
        g.disabled_accounts.insert("reader".into(),BTreeSet::from(["a/suspended".into()]));
        assert_eq!(g.bindings("reader").collect::<Vec<_>>(),vec![
            ("system/shared","system"),("system/shared","a/inside"),("system/shared","a/inside/proj"),
            ("inside-only","a/inside"),
        ]);
        // A raw system binding is not a principal until it has a policy.
        // Neither branch may skip suspension or accept an unknown scope/user.
        for has_policy in [false,true] {
            if has_policy {
                g.role_policies.insert("system/shared".into(),BTreeSet::from(["system/fixture".into()]));
            }
            let principal=g.system_principal("reader");
            assert_eq!(principal,has_policy);
            assert_eq!(g.access("reader","a/other"),has_policy);
            assert!(g.access("reader","a/inside/proj"));
            for scope in ["system","a/inside","a/inside/proj","a/other","a/suspended","unknown"] {
                assert_eq!(g.access("reader",scope),g.access_with_principal("reader",scope,||principal));
            }
            for (user,scope) in [("reader","a/suspended"),("reader","unknown"),("unknown","a/inside")] {
                assert!(!g.access_with_principal(user,scope,||panic!("ineligible scope must stop before principal")));
            }
        }
        for scopes in [vec![],vec!["system"],vec!["a/inside","a/inside/proj"],vec!["a/other","a/suspended"]] {
            let expected=g.bindings("reader").filter(|(_,id)|scopes.contains(id)).collect::<Vec<_>>();
            assert_eq!(g.bindings_in("reader",|id|scopes.contains(&id)).collect::<Vec<_>>(),expected);
        }
    }

}

// Edge promotion contains policy inputs only. Password hashes, sessions, names
// of individual users and console configuration are never serialized here.
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    revision:u64, registry:Value, scopes:BTreeMap<String,Scope>,
    users:BTreeMap<String,bool>, members:BTreeMap<String,BTreeMap<String,bool>>,
    policies:BTreeMap<String,(Entry,String)>, roles:BTreeMap<String,Entry>,
    role_policies:BTreeMap<String,BTreeSet<String>>, resources:BTreeMap<String,Resource>,
    groups:BTreeMap<String,Entry>, user_groups:BTreeMap<String,BTreeSet<String>>,
    grants:Vec<Grant>,
    #[serde(default,skip_serializing_if="Vec::is_empty")]
    all_projects:Vec<Grant>,
}
impl Graph {
    fn wire(&self, registry:Value)->Wire{
        Wire{revision:self.revision,registry,scopes:self.scopes.clone(),
            users:self.users.keys().map(|id|(id.clone(),false)).collect(),
            // The data plane sees only effective memberships. Keeping the wire
            // shape stable also avoids including private personal details.
            members:self.members.iter().map(|(u,ms)|(u.clone(),ms.iter().filter(|(id,_)|
                !self.account_disabled(u,id)).map(|(id,admin)|(id.clone(),*admin)).collect())).collect(),
            policies:self.policies.clone(),roles:self.roles.clone(),
            role_policies:self.role_policies.clone(),resources:self.resources.clone(),groups:self.groups.clone(),
            user_groups:self.user_groups.clone(),grants:self.grants.iter().flat_map(|((kind,user),rs)|rs.iter()
                .map(move|(role,scope)|Grant{kind:kind.clone(),subject:user.clone(),role:role.clone(),scope:scope.clone()})).collect(),
            all_projects:project_wildcard::export(self)}
    }
}
impl Wire {
    fn compile(self)->Result<Graph,String>{
        let mut header=self.registry;header["revision"]=json!(self.revision);
        let mut raw=serde_json::to_vec(&header).map_err(|e|e.to_string())?;raw.push(b'\n');
        for (id,(_,doc)) in &self.policies {
            let policy=serde_json::value::RawValue::from_string(doc.clone()).map_err(|e|e.to_string())?;
            serde_json::to_writer(&mut raw,&json!({"kind":"identity","scope":id,"policy":policy})).map_err(|e|e.to_string())?;
            raw.push(b'\n');
        }
        // The cache may survive restarts; reject inconsistent hierarchy before activation.
        for (id,s) in &self.scopes {
            if id!=&s.id{return Err("inconsistent scope identifier".into());}
            let shape=match s.kind.as_str(){
                "system"=>id=="system"&&s.parent.is_empty(),
                "account"=>s.parent=="system"&&self.scopes.get("system").is_some_and(|p|p.kind=="system"),
                "project"=>self.scopes.get(&s.parent).is_some_and(|p|p.kind=="account"),
                _=>false,
            };
            if !shape{return Err("inconsistent scope hierarchy".into());}
        }
        let mut grants=BTreeMap::<(String,String),Vec<(String,String)>>::new();
        for entry in self.grants { grants.entry((entry.kind,entry.subject)).or_default().push((entry.role,entry.scope)); }
        let users=self.users.into_keys().map(|id|(id,User{username:String::new(),name:String::new()})).collect();
        let project_wildcards=project_wildcard::decode(self.all_projects,&self.scopes,&self.roles,&self.groups,&users)?;
        let engine=PolicySnapshot::load(Cursor::new(raw))?;
        Ok(Graph{limited:Default::default(),resource_index:Default::default(),catalog_index:catalog_page::Index::default(),revision:self.revision,scopes:self.scopes,
            users,
            login_ids:BTreeMap::new(),signin_blocked:BTreeSet::new(),descriptions:BTreeMap::new(),account_owners:BTreeMap::new(),account_catalog_ids:BTreeSet::new(),group_codes:BTreeMap::new(),group_created:BTreeMap::new(),groups_by_code:BTreeMap::new(),not_resource_allows:BTreeSet::new(),workspace_metadata_policies:BTreeMap::new(),disabled_accounts:BTreeMap::new(),personal_details:BTreeMap::new(),
            members:self.members,policies:self.policies,roles:self.roles,role_policies:self.role_policies,
            resources:self.resources,groups:self.groups,user_groups:self.user_groups,members_by_group:BTreeMap::new(),group_member_added:BTreeMap::new(),grants,project_wildcards,wildcard_order:BTreeMap::new(),grant_order:BTreeMap::new(),entitlements_index:entitlements::page::Index::default(),workspace_member_index:workspace_members::Index::default(),evaluator:Evaluator::Review(engine)})
    }
}
struct Edge {
    active:arc_swap::ArcSwapOption<Graph>,
    cache:Mutex<crate::sqlite_store::ScopedReviewCache>,
    check_token:String,
}
async fn edge_handler(State(s):State<Arc<Edge>>,req:Request)->Response {
    async fn run(s:Arc<Edge>,req:Request)->R<Response>{
        if req.method()==Method::GET&&req.uri().path()=="/v1/scoped/status"{
            return Ok(Json(json!({"active_revision":s.active.load().as_ref().map(|g|g.revision)})).into_response());
        }
        if req.method()!=Method::POST||req.uri().path()!="/v1/scoped/check"||req.uri().query().is_some(){return Err(not_found());}
        if !crate::authentic(req.headers(),&s.check_token){return Err(Fault(StatusCode::UNAUTHORIZED,"缺少可信网关凭据"));}
        let q:Check=body(req).await?;
        let user=q.user.clone().ok_or_else(||bad("需要可信网关提供用户 ID"))?;
        let g=s.active.load();
        let Some(g)=g.as_ref() else{return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"边缘尚无快照"));};
        if q.revision_floor.is_some_and(|r|r>g.revision){
            return Ok((StatusCode::SERVICE_UNAVAILABLE,Json(json!({"decision":"stale","active_revision":g.revision}))).into_response());
        }
        if !g.users.contains_key(&user){
            if q.active_role.is_some(){return Err(forbidden());}
            return Ok(Json(json!({"revision":g.revision,"user":user,"checks":q.resources.iter()
                .map(|id|json!({"resource":id,"scope":null,"decision":"implicit_deny"})).collect::<Vec<_>>() })).into_response());
        }
        simulate(g,&user,q).map(|v|Json(v).into_response())
    }
    run(s,req).await.unwrap_or_else(IntoResponse::into_response)
}
async fn sync_once(client:&reqwest::Client,upstream:&str,token:&str,edge:&Arc<Edge>)->Result<(),String>{
    let rev=edge.active.load().as_ref().map_or(0,|g|g.revision);
    let mut response=client.get(format!("{upstream}/internal/scoped/snapshot/{rev}")).bearer_auth(token).send().await.map_err(|e|e.to_string())?;
    if response.status()==reqwest::StatusCode::NO_CONTENT{return Ok(());}
    let mut raw=Vec::new();
    response=response.error_for_status().map_err(|e|e.to_string())?;
    while let Some(chunk)=response.chunk().await.map_err(|e|e.to_string())? {
        if raw.len()+chunk.len()>64*1024*1024{return Err("scoped review snapshot exceeds local transfer limit".into());}
        raw.extend_from_slice(&chunk);
    }
    let edge=edge.clone();
    tokio::task::spawn_blocking(move||{
        let data=String::from_utf8(raw).map_err(|e|e.to_string())?;
        let wire:Wire=serde_json::from_str(&data).map_err(|e|e.to_string())?;
        if wire.revision<=rev {return Ok(());}
        let graph=wire.compile()?;
        edge.cache.lock().map_err(|_|"cache unavailable")?.save(graph.revision,&data)?;
        edge.active.store(Some(Arc::new(graph)));
        Ok(())
    }).await.map_err(|e|e.to_string())?
}
pub(crate) fn serve_edge(addr:&str,upstream:&str,cache:&str)->Result<(),String>{
    let addr=addr.parse::<SocketAddr>().map_err(|_|"invalid local edge address")?;
    if !addr.ip().is_loopback(){return Err("review edge only listens on loopback".into());}
    if upstream.strip_prefix("http://127.0.0.1:").and_then(|v|v.parse::<u16>().ok()).filter(|v|*v!=0).is_none(){
        return Err("review upstream must be http://127.0.0.1:<port>".into());
    }
    let token=|k|std::env::var(k).ok().filter(|t|t.len()>=32&&t.len()<=256&&t.bytes().all(|b|b.is_ascii_graphic())).ok_or_else(||format!("invalid {k}"));
    let sync=token("ACLOUD_SCOPED_SYNC_TOKEN")?;
    let check_token=token("ACLOUD_SCOPED_CHECK_TOKEN")?;
    if sync==check_token{return Err("review sync and check tokens must be distinct".into());}
    let cache=crate::sqlite_store::ScopedReviewCache::open(std::path::Path::new(cache))?;
    let saved=cache.load()?.map(|d|serde_json::from_str::<Wire>(&d).map_err(|e|e.to_string()).and_then(Wire::compile)).transpose()?.map(Arc::new);
    let edge=Arc::new(Edge{active:arc_swap::ArcSwapOption::new(saved),cache:Mutex::new(cache),check_token});
    let upstream=upstream.to_owned();
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|e|e.to_string())?.block_on(async move {
        let client=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(5)).build().map_err(|e|e.to_string())?;
        let sync_edge=edge.clone();
        tokio::spawn(async move{
            loop{
                let _=sync_once(&client,&upstream,&sync,&sync_edge).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let listener=tokio::net::TcpListener::bind(addr).await.map_err(|e|e.to_string())?;
        axum::serve(listener,Router::new().fallback(edge_handler).with_state(edge)).await.map_err(|e|e.to_string())
    })
}

#[cfg(test)]
mod role_picker_retry_tests{
    use super::*;
    use std::cell::Cell;

    #[test]
    fn only_overtaken_read_restarts_once_with_new_graph(){
        for (initial,status_seen,after,reads) in [
            (POLICY_EDGE_ADVANCED,503,8,2),
            (POLICY_EDGE_ADVANCED,503,7,1),
            (POLICY_UNAVAILABLE,503,8,1),
            ("denied",403,8,1),
        ]{
            let loads=Cell::new(0);
            let calls=Cell::new(0);
            let result=role_picker_read(||{
                loads.set(loads.get()+1);
                if loads.get()==1{7}else{after}
            },|revision|*revision,|revision|{
                calls.set(calls.get()+1);
                if *revision==7{Err(Fault(StatusCode::from_u16(status_seen).unwrap(),initial))}
                else{Err::<(),_>(Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_EDGE_ADVANCED))}
            });
            assert_eq!(result.unwrap_err().0,StatusCode::from_u16(status_seen).unwrap());
            assert_eq!(calls.get(),reads);
        }
    }
}
