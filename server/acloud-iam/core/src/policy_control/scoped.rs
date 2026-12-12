//! Scoped IAM console and isolated local review modes, separate from the /v1 publisher.
mod read_batch;
mod account_product;
mod kube_product;
mod workspace_lifecycle;
use crate::http_access::{access, AccessLog, Route};
mod entitlements;
mod dns_management_page;
mod group_members_page;
mod default_roles;
mod workspace_members;
mod account_detail;
mod account_user_relations;
mod account_paging;
mod catalog_page;
mod grant_options_page;
mod grant_page;
mod grant_audit;
mod role_policy_audit;
mod project_wildcard;
mod project_page;
mod group_page;
mod user_permission_page;
mod workspace_accounts;
mod workspace_roles;
mod workspace_context;
mod workspace_choices;
use super::{bin, number, utf8, Config, Db, kube_names, resource_name::{Kind as IamKind, Name as IamName}};
use crate::iam_runtime::{Decision, Request as EvalRequest, Snapshot as PolicySnapshot};
use crate::scoped_policy::{Bundle,DecisionLogContext,Remote,RemoteError};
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
    account_owners: BTreeMap<String,String>,
    account_catalog_ids: BTreeSet<String>,
    group_codes: BTreeMap<String,String>,
    group_created: BTreeMap<String,String>,
    not_resource_allows: BTreeSet<String>,
    resource_uniform_policies: BTreeSet<String>,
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
    project_wildcards: project_wildcard::Bindings,
    wildcard_order: BTreeMap<String,Vec<(String,String,String)>>,
    entitlements_index: entitlements::page::Index,
    grant_order: BTreeMap<String, Vec<(String,String,String)>>,
    workspace_member_index: workspace_members::Index,
    evaluator: Evaluator,
    catalog_index: catalog_page::Index,
}
tokio::task_local! { static POLICY_ENTRY_SERVICE: &'static str; }

fn policy_entry_service(path:&str)->&'static str {
    if path.starts_with("/api/scoped/account-admin/") {"acloud-account-server"}
    else if path.starts_with("/api/scoped/dns/") {"acloud-dns-server"}
    else if path.starts_with("/api/scoped/kubernetes/")||path.starts_with("/api/kubernetes/")
        ||path.starts_with("/internal/console/") {"acloud-kubernetes-server"}
    else {"acloud-iam-server"}
}

fn blocking_with_policy_entry<R:Send+'static>(run:impl FnOnce()->R+Send+'static)->tokio::task::JoinHandle<R>{
    let entry=POLICY_ENTRY_SERVICE.try_with(|service|*service).ok();
    tokio::task::spawn_blocking(move||match entry {
        Some(service)=>POLICY_ENTRY_SERVICE.sync_scope(service,run),
        None=>run(),
    })
}

enum Evaluator{
    Remote{client:Remote, hash:String,bundle:axum::body::Bytes,actions:BTreeSet<String>},
    Review(PolicySnapshot),
}
impl Graph {
    fn evaluate_batch(&self,checks:Vec<Value>)->R<Vec<Decision>>{
        self.evaluate_logged(checks,DecisionLogContext::default())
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
    fn scoped_membership(&self,user:&str,scope:&str)->(Option<bool>,Option<bool>){
        let Some(membership)=self.members.get(user) else{return (None,None);};
        let direct=membership.contains_key(scope).then(||self.direct_admin_binding(user,scope));
        let inherited=self.scopes.get(scope).filter(|s|s.kind=="project"&&membership.contains_key(&s.parent))
            .map(|s|self.direct_admin_binding(user,&s.parent));
        (direct,inherited)
    }
    fn has_direct_role(&self,user:&str,role:&str,scope:&str)->bool{
        self.grants.get(&("user".into(),user.into())).into_iter().flatten().any(|(r,s)|r==role&&s==scope)
    }
    fn system_principal(&self,user:&str)->bool{
        self.grants.get(&("user".into(),user.into())).into_iter().flatten().any(|(role,scope)|
            scope=="system"&&role!=default_roles::PERSONAL&&!default_roles::is_workspace_admin(role)
            &&self.role_policies.get(role).is_some_and(|policies|!policies.is_empty()))
    }
    fn direct_admin_binding(&self,user:&str,scope:&str)->bool{
        self.scopes.get(scope).and_then(|s|default_roles::member_admin_role(&s.kind).ok())
            .is_some_and(|role|self.has_direct_role(user,role,scope))
    }
    fn manages(&self, user:&str, scope:&str)->bool {
        // UI capability and delegation guards use the same PDP as mutations.
        default_roles::require(self,user,scope,"iam:ManageWorkspace",None,None).is_ok()
    }
    fn access(&self, user:&str, scope:&str)->bool {
        if !self.users.contains_key(user)||!self.scopes.contains_key(scope)||self.account_disabled(user,scope){return false;}
        self.system_principal(user)
            || self.members.get(user).is_some_and(|members| self.ancestry(scope).iter().any(|s|members.contains_key(*s)))
    }
    // Relation reads are authorized against the viewer separately. Suspending
    // an account revokes its use, but does not delete the subject's membership
    // or the role and group bindings a permitted operator needs to inspect.
    fn member_scope_for_inspection(&self,viewer:&str,subject:&str,scope:&str)->bool{
        self.access(subject,scope)||(viewer!=subject&&self.account_disabled(subject,scope)
            &&self.members.get(subject).is_some_and(|members|
                self.ancestry(scope).iter().any(|id|members.contains_key(*id))))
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
    fn iam_entry_refs_read(&self,actor:&str,view:&str,active:Option<&ActiveRole>,kind:IamKind,e:&Entry)->bool{
        self.iam_entry_refs_read_checked(actor,view,active,kind,e).unwrap_or(false)
    }
    fn iam_entry_refs_read_checked(&self,actor:&str,view:&str,active:Option<&ActiveRole>,kind:IamKind,e:&Entry)->R<bool>{
        let primary=self.entry_arn(kind,e);
        let legacy=if kind==IamKind::Group&&self.group_codes.contains_key(&e.id){self.entry_arn_leaf(kind,e,None)}else{None};
        self.iam_read_aliases_checked(actor,view,active,kind,
            [primary.as_deref(),legacy.as_deref().filter(|alias|Some(*alias)!=primary.as_deref())])
    }
    fn iam_read(&self,actor:&str,view:&str,active:Option<&ActiveRole>,kind:IamKind,arn:Option<&str>)->bool{
        self.iam_read_checked(actor,view,active,kind,arn).unwrap_or(false)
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
                    Decision::Indeterminate=>outcome=Decision::Indeterminate,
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
    fn iam_entry_read(&self,actor:&str,view:&str,active:Option<&ActiveRole>,kind:IamKind,e:&Entry)->bool{
        self.can_reference(e,view)&&self.iam_entry_refs_read(actor,view,active,kind,e)
    }
    fn bindings(&self,user:&str)->impl Iterator<Item=(&str,&str)>+'_ {
        let user=user.to_owned();
        std::iter::once(("user",user.clone())).chain(self.user_groups.get(&user).into_iter()
            .flatten().filter(move|g|self.groups.get(*g).is_some_and(|g|self.access(&user,&g.owner)))
            .map(|g|("group",g.clone())))
            .flat_map(move|(kind,id)|self.grants.get(&(kind.into(),id)).into_iter().flatten())
            .map(|(role,scope)|(role.as_str(),scope.as_str()))
    }
    fn role_bindings(&self,user:&str,account:&Scope,id:&str)->BTreeSet<&str>{
        if id==default_roles::PERSONAL||!self.account_visible(user,&account.id){return BTreeSet::new();}
        self.bindings(user).filter_map(|(role,scope)|
            (role==id&&(scope=="system"||self.account_of(scope)==Some(account.id.as_str()))&&self.access(user,scope))
                .then_some(scope)).collect()
    }
    fn account_roles(&self, user:&str, account:&str)->BTreeMap<&str,BTreeSet<&str>> {
        let mut result=BTreeMap::<&str,BTreeSet<&str>>::new();
        if !self.account_visible(user,account){return result;}
        for (role,scope) in self.bindings(user){
            if role!=default_roles::PERSONAL&&(scope=="system"||self.account_of(scope)==Some(account))&&self.access(user,scope)&&self.roles.contains_key(role){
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
        if self.scopes.get(scope).is_some_and(|p|p.kind=="project"&&p.parent==active.account
            &&self.access(user,scope)&&project_wildcard::roles(self,user,p).any(|id|id==active.role)){
            return Ok(());
        }
        let roles=self.account_roles(user,&active.account);
        if self.account_of(scope)==Some(active.account.as_str())&&roles.get(active.role.as_str()).is_some_and(|bindings|
            self.scopes[scope].kind=="account"||self.ancestry(scope).iter().any(|s|bindings.contains(s))){
            Ok(())
        }else{Err(Fault(StatusCode::FORBIDDEN,"角色在此账号或项目不可用"))}
    }
    fn catalog(&self, user:&str) -> Value {
        let platform=self.manages(user,"system");
        let readable_projects:BTreeSet<_>=self.scopes.values().filter(|scope|scope.kind=="project"
            &&self.iam_read(user,&scope.id,None,IamKind::Project,self.scope_arn(scope).as_deref()))
            .map(|s|s.id.as_str()).collect();
        let visible:Vec<_>=self.scopes.values().filter(|s|match s.kind.as_str(){
            "project"=>readable_projects.contains(s.id.as_str()),
            "account"=>self.iam_read(user,&s.id,None,IamKind::Account,self.scope_arn(s).as_deref())
                ||(!self.access(user,&s.id)&&readable_projects.iter().any(|p|self.scopes[*p].parent==s.id)),
            "system"=>self.access(user,&s.id)||self.members.get(user).is_some_and(|m|m.keys().any(|id|self.access(user,id))),
            _=>false,
        })
            .map(|s|{
                let arn=self.scope_arn(s);
                let kind=if s.kind=="project"{IamKind::Project}else{IamKind::Account};
                let read=s.kind=="system"||self.iam_read(user,&s.id,None,kind,arn.as_deref());
                json!({"id":s.id,"name":s.name,"parent":s.parent,"kind":s.kind,"slug":s.slug,
                    "description":if read{s.description.as_str()}else{""},"public_id":s.public_id,"arn":arn,
                    "is_default":s.is_default_project(),
                    "access":self.access(user,&s.id),"can_manage":self.manages(user,&s.id)})
            }).collect();
        let default_scope=visible.iter().find(|s|s["id"]=="system"&&s["access"]==true)
            .or_else(||visible.iter().find(|s|s["kind"]=="account"))
            .or_else(||visible.iter().find(|s|s["kind"]=="project"))
            .and_then(|s|s["id"].as_str());
        let displayed:BTreeSet<_>=visible.iter().filter_map(|s|s["id"].as_str()).collect();
        let roles:BTreeMap<_,_>=self.scopes.values().filter(|s|s.kind=="account"&&displayed.contains(s.id.as_str())).filter_map(|a|{
            let items:Vec<_>=self.account_roles(user,&a.id).into_iter().filter_map(|(role,scopes)|{
                let entry=&self.roles[role];
                let scopes:Vec<_>=scopes.into_iter().filter(|scope|displayed.contains(scope)
                    &&self.iam_entry_read(user,scope,None,IamKind::Role,entry)).collect();
                (!scopes.is_empty()).then(||json!({
                    "id":role,"name":entry.name,"arn":self.entry_arn(IamKind::Role,entry),"scopes":scopes
                }))
            }).collect();
            (!items.is_empty()).then_some((&a.id,items))
        }).collect();
        json!({"authenticated":true,"mode":"scoped-db","user":{"id":user,"arn":self.user_arn(user),"username":self.users[user].username,"display_name":self.users[user].name,"platform_admin":platform},
            "revision":self.revision,"scopes":visible,"default_scope":default_scope,"roles_by_account":roles})
    }
    fn can_reference(&self, e:&Entry, scope:&str)->bool {
        if e.id==default_roles::PERSONAL{return scope=="system";}
        e.owner==scope || (e.reusable && self.contains(&e.owner,scope))
    }
    fn resolve(&self,user:&str,resource:&Resource, selection:Option<&ActiveRole>)->Vec<&str> {
        if !self.access(user,&resource.owner) {return vec![];}
        if selection.is_some_and(|s|self.account_of(&resource.owner)!=Some(s.account.as_str())){return vec![];}
        let ancestors=self.ancestry(&resource.owner);
        let mut scopes=BTreeSet::new();
        for (role,scope) in self.bindings(user) {
            if role==default_roles::PERSONAL||selection.is_some_and(|s|s.role!=role){continue;}
            if ancestors.contains(&scope) && self.access(user,scope) {
                if let Some(ids)=self.role_policies.get(role) {
                    // The wildcard template is not portable to other roles or
                    // scope kinds, including when old rows bypassed the API.
                    scopes.extend(ids.iter().map(String::as_str).filter(|id|
                        !default_roles::is_workspace_admin(id) ||
                        (*id==role && default_roles::check_role_scope(self,role,scope).is_ok() &&
                            self.has_direct_role(user,role,scope))));
                }
            }
        }
        // Only real project resources may inherit the wildcard. Account
        // resources and other accounts never see these attachments.
        if let Some(project)=self.scopes.get(&resource.owner).filter(|s|s.kind=="project"){
            for role in project_wildcard::roles(self,user,project){
                if selection.is_some_and(|s|s.role!=role){continue;}
                scopes.extend(self.role_policies.get(role).into_iter().flatten().map(String::as_str)
                    .filter(|id|!default_roles::managed(id)));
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
fn load(db:&Db, head:&Value, remote:&Remote)->Result<Graph,String>{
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
    // Membership is structural scope only. Ignore the historical is_admin bit.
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
    let mut resource_uniform_policies=BTreeSet::new();
    each(db,"SELECT id,owner,name,reusable,doc FROM scoped_policy",|r|{
        let [id,owner,name,reusable,doc]:[String;5]=r.try_into().map_err(|_|"policy row shape")?;
        let body=serde_json::from_str::<Value>(&doc).map_err(|e|e.to_string())?;
        let statements=&body["Statement"];
        let complement=|s:&Value|s["Effect"]=="Allow"&&s.get("NotResource").is_some();
        if statements.as_array().map_or_else(||complement(statements),|items|items.iter().any(complement)){
            not_resource_allows.insert(id.clone());
        }
        if read_batch::uniform_document(statements){resource_uniform_policies.insert(id.clone());}
        policies.insert(id.clone(),(Entry{id,owner,name,reusable:reusable=="1"},doc));Ok(())
    })?;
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
    let documents:BTreeMap<_,_>=policies.iter().map(|(id,(_,doc))|(id.clone(),doc.clone())).collect();
    let wire=Bundle{revision,registry:head.clone(),policies:documents};
    wire.compile()?; // Validate before committing policy data; the console never evaluates it.
    let bundle=wire.encode()?;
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
    let workspace_member_index=workspace_members::Index::new(&scopes,&members,&disabled_accounts);
    Ok(Graph{catalog_index,revision,descriptions,scopes,users,login_ids,account_owners,account_catalog_ids,group_codes,group_created,groups_by_code,not_resource_allows,resource_uniform_policies,disabled_accounts,personal_details,members,policies,roles,role_policies,resources,groups,user_groups,members_by_group,group_member_added,grants,project_wildcards,wildcard_order,grant_order,entitlements_index,workspace_member_index,evaluator})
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantOptions { account:String, target:GrantTarget, #[serde(default)] active_role:Option<ActiveRole> }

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

fn grant_options(g:&Graph,actor:&str,q:GrantOptions)->R<Value>{
    let scopes=grant_scopes(g,actor,&q.account,&q.target)?;
    let active=q.active_role.as_ref();
    let all=matches!(q.target,GrantTarget::AllProjects);
    grant_options_page::require_targets(g,actor,&scopes,active)?;
    let collect=|mut candidates:Box<dyn Iterator<Item=(&Entry,IamKind)>+'_>|->R<Vec<Value>>{
        let mut out=Vec::new();
        loop{
            let chunk:Vec<_>=candidates.by_ref().take(64).collect();
            if chunk.is_empty(){return Ok(out);}
            let allowed=grant_options_page::allowed_options(g,actor,active,&scopes,&chunk)?;
            out.extend(chunk.into_iter().zip(allowed).filter_map(|((e,_),ok)|
                ok.then(||json!({"id":e.id,"name":e.name}))));
        }
    };
    let roles=collect(Box::new(g.roles.values().filter(|e|(!all||project_wildcard::eligible_role(e,&q.account))&&scopes.iter().all(|s|
        default_roles::check_role_scope(g,&e.id,s).is_ok()&&g.can_reference(e,s)))
        .map(|e|(e,IamKind::Role))))?;
    let groups=collect(Box::new(g.groups.values().filter(|e|(!all||e.owner==q.account)&&g.access(actor,&e.owner)&&scopes.iter().all(|s|
        g.contains(&e.owner,s))).map(|e|(e,IamKind::Group))))?;
    Ok(json!({"revision":g.revision,"roles":roles,"groups":groups}))
}
fn checked_grant<'a>(g:&'a Graph,actor:&str,subject_kind:&str,subject:&str,role:&str,scope:&str)->R<&'a str>{
    allowed(g,actor,scope)?;
    default_roles::check_role_scope(g,role,scope)?;
    if subject_kind=="group"&&(scope=="system"||default_roles::is_workspace_admin(role)){
        return Err(bad("系统和内置管理员角色必须直接绑定给个人"));
    }
    let e=g.roles.get(role).ok_or_else(not_found)?;
    if !g.can_reference(e,scope){return Err(forbidden());}
    let subject=match subject_kind{
        "user"=>g.user_id(subject).filter(|id|scope=="system"||g.access(id,scope)).ok_or_else(forbidden)?,
        "group"=>g.groups.get(subject).filter(|e|g.access(actor,&e.owner)&&g.contains(&e.owner,scope))
            .map(|e|e.id.as_str()).ok_or_else(forbidden)?,
        _=>return Err(forbidden()),
    };
    if g.grants.get(&(subject_kind.to_owned(),subject.to_owned())).into_iter().flatten().any(|(r,s)|r==role&&s==scope){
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
    Member { user:String, scope:String, #[serde(default)] admin:Option<bool> },
    AddMember { username:String, scope:String },
    RemoveMember { user:String, scope:String },
    SetAccountAccess { account:String, user:String, disabled:bool },
    RemoveAccountAccess { account:String, user:String },
    Policy { scope:String, id:Option<String>, name:String, #[serde(default)] description:String, #[serde(default)] reusable:bool, document_json:String },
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
    let eligible=g.scopes.values().filter(|s|matches!(s.kind.as_str(),"system"|"account"));
    account_console_witness(eligible.map(|s|default_roles::require(g,actor,&s.id,"iam:ViewAccountConsole",None,None)))
}
fn account_profile_bit(decisions:&[Decision],index:usize)->R<bool>{
    match decisions.get(index){
        Some(Decision::Allow)=>Ok(true),
        Some(Decision::ExplicitDeny|Decision::ImplicitDeny)=>Ok(false),
        _=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定")),
    }
}
fn account_profile_batch(g:&Graph,actor:&str,checks:&[read_batch::Check<'_>])->R<Vec<Decision>>{
    let mut output=Vec::with_capacity(checks.len());
    // Each profile check has exactly one ARN. Keep below the Policy envelope's
    // check-count maximum; read_batch also caps bytes for large attachments.
    for chunk in checks.chunks(128){
        let chunk=chunk.iter().collect::<Vec<_>>();
        let answers=read_batch::visibility(g,actor,None,&chunk)?;
        if answers.len()!=chunk.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
        output.extend(answers);
    }
    Ok(output)
}
fn account_admin_profile(g:&Graph,actor:&str)->R<Value>{
    let user=g.users.get(actor).ok_or_else(forbidden)?;
    let system=g.scopes.get("system").ok_or_else(not_found)?;
    let mut checks=Vec::new();
    let platform_slot=checks.len();
    checks.push(read_batch::Check::workspace(g,system,"iam:ManageWorkspace"));
    struct Row<'a>{
        scope:&'a Scope, arn:Option<String>, get:Option<usize>, enter:usize,
        manage:usize, owner:Option<(&'a String,usize)>,
    }
    let mut rows=Vec::new();
    for scope in g.scopes.values().filter(|s|matches!(s.kind.as_str(),"system"|"account")&&g.access(actor,&s.id)){
        let arn=g.scope_arn(scope);
        let get=(scope.kind=="account").then(||{
            let i=checks.len();
            checks.push(read_batch::Check::one(&scope.id,IamKind::Account,arn.clone()));
            i
        });
        let enter=checks.len();
        checks.push(read_batch::Check::workspace(g,scope,"iam:ViewAccountConsole"));
        let manage=if scope.kind=="system"{platform_slot}else{
            let i=checks.len();
            checks.push(read_batch::Check::workspace(g,scope,"iam:ManageWorkspace"));
            i
        };
        let owner=g.account_owners.get(&scope.id).map(|id|{
            let i=checks.len();
            checks.push(read_batch::Check::one(&scope.id,IamKind::User,g.user_arn(id)));
            (id,i)
        });
        rows.push(Row{scope,arn,get,enter,manage,owner});
    }
    if rows.is_empty(){return Err(forbidden());}
    let decisions=account_profile_batch(g,actor,&checks)?;
    let platform=account_profile_bit(&decisions,platform_slot)?;
    let mut scopes=Vec::new();
    for Row{scope,arn,get,enter,manage,owner} in rows{
        // No decision for another account can authorize this row. Only fields
        // of an admitted row use its own independently authorized metadata.
        if let Some(get)=get{
            if !account_profile_bit(&decisions,get)?{continue;}
        }
        if !account_profile_bit(&decisions,enter)?{continue;}
        let can_manage=account_profile_bit(&decisions,manage)?;
        let owner=match owner{
            Some((id,i)) if account_profile_bit(&decisions,i)?=>
                g.users.get(id).map(|u|json!({"id":id,"username":u.username,"name":u.name})),
            _=>None,
        };
        scopes.push(json!({"id":scope.id,"name":scope.name,"parent":scope.parent,"kind":scope.kind,"slug":scope.slug,
            "description":scope.description,"public_id":scope.public_id,"arn":arn,"is_default":scope.is_default_project(),
            "access":true,"can_manage":can_manage,"owner":owner}));
    }
    if scopes.is_empty(){return Err(forbidden());}
    let default_scope=scopes.iter().find(|s|s["id"]=="system").or_else(||scopes.first())
        .and_then(|s|s["id"].as_str());
    let mut profile=json!({"authenticated":true,"mode":"scoped-db","user":{"id":actor,"arn":g.user_arn(actor),
        "username":user.username,"display_name":user.name,"platform_admin":platform},
        "revision":g.revision,"scopes":scopes,"default_scope":default_scope});
    if platform{
        // Load only after Policy confirmed system management. Each candidate
        // independently requires GetUser. Keep the same snapshot across both passes.
        let checks=g.users.keys().map(|id|read_batch::Check::one("system",IamKind::User,g.user_arn(id)))
            .collect::<Vec<_>>();
        let decisions=account_profile_batch(g,actor,&checks)?;
        let mut owners=Vec::new();
        for (i,(id,u)) in g.users.iter().enumerate(){
            if account_profile_bit(&decisions,i)?{
                owners.push(json!({"id":id,"username":u.username,"name":u.name}));
            }
        }
        profile["owner_candidates"]=json!(owners);
    }
    Ok(profile)
}
#[test]
fn account_console_admission_distinguishes_denial_and_incomplete_policy(){
    let stale=||Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 边缘未确认当前权限版本");
    assert!(account_console_witness([Err(forbidden()),Err(stale()),Ok(())]).is_ok());
    assert_eq!(account_console_witness([Err(forbidden()),Err(stale())]).unwrap_err().0,StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(account_console_witness([Err(forbidden()),Err(forbidden())]).unwrap_err().0,StatusCode::FORBIDDEN);
    assert!(matches!(account_profile_bit(&[Decision::Indeterminate],0),Err(Fault(StatusCode::SERVICE_UNAVAILABLE,_))));
    assert!(matches!(account_profile_bit(&[],0),Err(Fault(StatusCode::SERVICE_UNAVAILABLE,_))));
    assert!(account_profile_bit(&[Decision::Allow],0).unwrap());
    assert!(!account_profile_bit(&[Decision::ExplicitDeny],0).unwrap());
}
fn account_person_row(g:&Graph,id:&str,u:&User,platform_admin:bool)->Value{
    json!({"id":id,"username":u.username,"name":u.name,"platform_admin":platform_admin,
           "details":g.personal_details.get(id)})
}
fn account_users(g:&Graph,actor:&str)->R<Value>{
    allowed(g,actor,"system")?;
    default_roles::require(g,actor,"system","iam:ListPersonalUsers",None,None)?;
    let users:Vec<_>=g.users.iter().filter(|(id,_)|g.iam_read(actor,"system",None,IamKind::User,g.user_arn(id).as_deref()))
        .map(|(id,u)|account_person_row(g,id,u,g.manages(id,"system"))).collect();
    Ok(json!({"revision":g.revision,"users":users}))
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
    default_roles::require(g,actor,"system","iam:ListPersonalUsers",None,None)?;
    if !matches!(q.limit,15|30|50)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    if q.after.as_deref().is_some_and(|name|!slug(name))||q.after.is_some()!=q.revision.is_some(){
        return Err(bad("分页位置无效"));
    }
    if q.revision.is_some_and(|rev|rev!=g.revision){return Err(conflict());}
    if let Some(id)=q.user.as_deref(){
        if !q.query.is_empty()||q.after.is_some(){return Err(bad("个人用户查询不能与列表筛选同时使用"));}
        let u=g.users.get(id).ok_or_else(forbidden)?;
        if !g.iam_read_checked(actor,"system",None,IamKind::User,g.user_arn(id).as_deref())?{return Err(forbidden());}
        return Ok(json!({"revision":g.revision,"users":[account_person_row(g,id,u,g.manages(id,"system"))],"next_after":null}));
    }
    let query=q.query.trim().to_lowercase();
    let after=q.after.as_deref().unwrap_or("");
    let mut users=Vec::with_capacity(q.limit);
    let mut last_visible=None;
    let mut next=None;
    // Sorted across the entire directory by unique login name. A seek key
    // never proves visibility; every row and the next-page probe need Policy.
    let candidates=g.login_ids.range::<str,_>((Excluded(after),Unbounded)).filter_map(|(login,id)|{
        let u=&g.users[id];
        if !query.is_empty()&&!login.to_lowercase().contains(&query)&&!u.name.to_lowercase().contains(&query){return None;}
        Some(Ok(((login,id,u),read_batch::Check::one("system",IamKind::User,g.user_arn(id)))))
    });
    let mut authorized=Vec::with_capacity(q.limit);
    for row in read_batch::collection_rows(g,actor,None,q.limit,candidates){
        let (login,id,u)=row?;
        if authorized.len()==q.limit{next=last_visible;break;}
        authorized.push((id,u));
        last_visible=Some(login);
    }
    let system=&g.scopes["system"];
    let admin_checks=authorized.iter().map(|&(id,_)|Ok((id,
        read_batch::Check::workspace(g,system,"iam:ManageWorkspace").for_subject(id))));
    let admins=read_batch::rows(g,actor,None,q.limit,admin_checks).collect::<R<BTreeSet<_>>>()?;
    for (id,u) in authorized{users.push(account_person_row(g,id,u,admins.contains(id)));}
    Ok(json!({"revision":g.revision,"users":users,"next_after":next}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountUserAccess { user:String }
fn account_user_access(g:&Graph,viewer:&str,q:AccountUserAccess)->R<Value>{
    default_roles::require(g,viewer,"system","iam:ListPersonalUsers",None,None)?;
    let subject=g.user_id(&q.user).ok_or_else(forbidden)?;
    let subject_arn=g.user_arn(subject);
    if !g.iam_read(viewer,"system",None,IamKind::User,subject_arn.as_deref()){return Err(forbidden());}

    // The list is on demand, not repeated for every person in the directory.
    // Collect stored relationship targets but do not use membership as an Allow.
    let mut member_scopes=BTreeMap::<&str,Vec<&Scope>>::new();
    for scope in g.members.get(subject).into_iter().flat_map(|m|m.keys()).filter_map(|id|g.scopes.get(id)){
        if let Some(account)=g.account_of(&scope.id){member_scopes.entry(account).or_default().push(scope);}
    }
    let suspended=g.disabled_accounts.get(subject);
    let platform=g.system_principal(subject);
    let mut candidates:BTreeSet<&str>=member_scopes.keys().copied().collect();
    candidates.extend(suspended.into_iter().flatten().map(String::as_str));
    if platform{candidates.extend(g.scopes.values().filter(|s|s.kind=="account").map(|s|s.id.as_str()));}
    let mut accounts=Vec::new();
    for id in candidates{
        let Some(account)=g.scopes.get(id).filter(|s|s.kind=="account") else{continue;};
        let auth_arn=g.scope_arn(account);
        if !g.iam_read(viewer,id,None,IamKind::Account,auth_arn.as_deref())
            ||!g.iam_read(viewer,id,None,IamKind::User,subject_arn.as_deref()){continue;}
        let status=if g.account_disabled(subject,id){"suspended"}
        else if g.iam_read(subject,id,None,IamKind::Account,auth_arn.as_deref()){"account"}
        // Same project-only fallback as the user's session account switcher.
        else if !g.access(subject,id)&&member_scopes.get(id).is_some_and(|scopes|scopes.iter().any(|p|
            p.kind=="project"&&g.iam_read(subject,&p.id,None,IamKind::Project,g.scope_arn(p).as_deref()))){"projects"}
        // A stored relationship does not prove that Policy currently allows access.
        else if member_scopes.contains_key(id){"restricted"}else{continue;};
        accounts.push(json!({"id":id,"name":account.name,"public_id":account.public_id,"status":status}));
    }
    Ok(json!({"revision":g.revision,"accounts":accounts}))
}
fn account_admin_change(g:&Graph,actor:&str,change:&Change)->R<()>{
    require_account_admin(g,actor)?;
    let target=match change{
        Change::Account{..}|Change::User{scope:None,..}|Change::EditPerson{..}=>"system",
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
fn preserve_provisioning_links(role:&str,links:usize)->R<()>{
    if links==0&&default_roles::PROVISIONING_ROLES.contains(&role){
        return Err(Fault(StatusCode::CONFLICT,"初始化角色至少需要关联一条策略，可在同一次操作中替换"));
    }
    Ok(())
}
fn validate_role_policy_delta(g:&Graph,role:&str,attach:&[String],detach:&[String])->R<()>{
    let links=g.role_policies.get(role);
    if attach.iter().any(|p|links.is_some_and(|ids|ids.contains(p)))||
        detach.iter().any(|p|links.is_none_or(|ids|!ids.contains(p))){
        return Err(conflict());
    }
    preserve_provisioning_links(role,links.map_or(0,BTreeSet::len)-detach.len()+attach.len())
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
fn occupied_workspace(g:&Graph,id:&str,except_child:Option<&str>,except_member:Option<&str>)->bool{
    g.scopes.values().any(|s|s.parent==id&&Some(s.id.as_str())!=except_child)
        ||g.members.iter().any(|(user,m)|Some(user.as_str())!=except_member&&m.contains_key(id))
        ||g.policies.values().any(|(p,_)|p.owner==id)
        ||g.roles.values().any(|r|r.owner==id)
        ||g.groups.values().any(|r|r.owner==id)
        ||g.resources.values().any(|r|r.owner==id)
        ||g.grants.iter().any(|((kind,subject),rows)|rows.iter().any(|(role,scope)|
            scope==id&&!(kind=="user"&&Some(subject.as_str())==except_member&&default_roles::managed(role))))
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
            db.exec(&format!("INSERT INTO scoped_member VALUES ({},{},FALSE)",bin(owner),bin(&key)))?;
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
            add_grant(db,"user",&id,default_roles::PERSONAL,"system")?;
            if let Some(scope)=scope {
                db.exec(&format!("INSERT INTO scoped_member VALUES ({},{},FALSE)",bin(&id),bin(&scope)))?;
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
            if g.access(user,&scope){return Err(Fault(StatusCode::CONFLICT,"该用户已能访问此范围"));}
            let (q_scope,q_user)=(bin(&scope),bin(user));
            db.exec(&format!("INSERT INTO scoped_member VALUES ({q_user},{q_scope},FALSE)"))?;
            // Membership enables scoped grants but is not itself a grant.
            // Retire any historical pending row for this exact user and workspace.
            db.exec(&format!("DELETE FROM scoped_invitation WHERE scope_id={q_scope} AND user_id={q_user}"))?;
            ("add_member",format!("{scope}:{user}"))
        }
        Change::Member{user,scope,admin}=>{
            allowed(g,actor,&scope)?;
            let user=g.user_id(&user).filter(|_|scope!="system").ok_or_else(||bad("请选择现有用户和账号或项目"))?;
            if admin==Some(false)&&g.account_owners.get(&scope).is_some_and(|owner|owner==user){
                return Err(Fault(StatusCode::CONFLICT,"不能降级账号负责人"));
            }
            let role=default_roles::member_admin_role(&g.scopes[&scope].kind)?;
            let (u,t)=(bin(user),bin(&scope));
            if let Some(admin)=admin{
                let bit=u8::from(admin);
                db.exec(&format!("INSERT INTO scoped_member VALUES ({u},{t},{bit}) ON DUPLICATE KEY UPDATE is_admin={bit}"))?;
                if admin&&!g.has_direct_role(user,role,&scope){
                    add_grant(db,"user",user,role,&scope)?;
                }
                if !admin{
                    // An explicit demotion revokes only the administrator
                    // binding, not any separately granted role.
                    db.exec(&format!("DELETE FROM scoped_grant WHERE subject_kind='user' AND subject_id={u} AND scope_id={t} AND role_id={}",bin(role)))?;
                }
            }else if !g.members.get(user).is_some_and(|m|m.contains_key(&scope)){
                db.exec(&format!("INSERT INTO scoped_member VALUES ({u},{t},FALSE)"))?;
            }
            ("member",format!("{scope}:{user}"))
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
        Change::Policy{scope,id,name,description,reusable,document_json:doc}=>{
            allowed(g,actor,&scope)?;
            if !self::name(&name){return Err(bad("请输入有效的策略名称"));}
            let description=checked_description(&description)?;
            let id=if let Some(id)=id{
                labeled(&id,&name)?;
                let id=id_in(&scope,&id);absent(g.policies.contains_key(&id))?;id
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
            if links.iter().any(|id|default_roles::managed(id)){return Err(forbidden());}
            db.exec(&format!("INSERT INTO scoped_role VALUES ({},{},{},{})",bin(&id),bin(scope),bin(name),u8::from(reusable)))?;
            if !description.is_empty(){db.exec(&format!("INSERT INTO scoped_role_description VALUES ({},{})",bin(&id),bin(description)))?;}
            for p in links {db.exec(&format!("INSERT INTO scoped_role_policy VALUES ({},{})",bin(&id),bin(p)))?;}
            ("role",id)
        }
        Change::DeleteRole{role}=>{
            let entry=g.roles.get(&role).ok_or_else(not_found)?;
            allowed(g,actor,&entry.owner)?;
            if default_roles::PROVISIONING_ROLES.contains(&role.as_str()){
                return Err(Fault(StatusCode::CONFLICT,"角色仍被账号或个人身份初始化流程引用"));
            }
            // The complete, revision-fenced graph includes bindings the actor cannot list.
            if g.entitlements_index.subjects_of(&role).is_some()||project_wildcard::uses_role(g,&role){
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
            if links.difference(previous).any(|id|id!=&role&&default_roles::managed(id)){return Err(forbidden());}
            preserve_provisioning_links(&role,links.len())?;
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
            if g.grants.get(&("group".into(),group.clone())).is_some_and(|rows|!rows.is_empty())
                ||g.project_wildcards.contains_key(&("group".into(),group.clone())){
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
            // Honor the same member visibility as the detail table before removing a batch.
            let checks=users.iter().map(|id|Ok((id,read_batch::Check::one(&entry.owner,IamKind::User,g.user_arn(id)))));
            let mut visible=0;
            for id in read_batch::rows(g,actor,active,users.len(),checks){id?;visible+=1;}
            if visible!=users.len(){return Err(forbidden());}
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
            if users.iter().any(|id|!g.users.contains_key(id)||!g.access(id,&e.owner)){return Err(forbidden());}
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
            let user=g.user_id(&user).filter(|id|g.access(id,&e.owner)).ok_or_else(forbidden)?;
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
            let canonical=project_wildcard::add(db,g,actor,&account,&subject_kind,&subject,&role)?;
            ("grant_all_projects",format!("{account}:{subject_kind}:{canonical}:{role}"))
        }
        Change::RevokeAllProjects{account,subject_kind,subject,role}=>{
            let canonical=project_wildcard::remove(db,g,actor,&account,&subject_kind,&subject,&role)?;
            ("revoke_all_projects",format!("{account}:{subject_kind}:{canonical}:{role}"))
        }
        Change::GrantTargets{account,target,subject_kind,subject,role}=>{
            let scopes=grant_scopes(g,actor,&account,&target)?;
            let entry=g.roles.get(&role).ok_or_else(not_found)?;
            if !scopes.iter().all(|s|g.iam_entry_read(actor,s,None,IamKind::Role,entry)){return Err(forbidden());}
            if subject_kind=="group"{
                let group=g.groups.get(&subject).ok_or_else(forbidden)?;
                if !scopes.iter().all(|s|g.iam_entry_refs_read(actor,s,None,IamKind::Group,group)){return Err(forbidden());}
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

// Local review handoff only. This is deliberately not advertised as OIDC.
// Kube issues/validates its own host-only flow state; only its authenticated
// BFF can redeem a code, and the resulting grant never goes to the browser.
const BRIDGE_CODE_TTL: Duration = Duration::from_secs(60);
const BRIDGE_MAX_ENTRIES: usize = 2048;
type SessionKey = [u8;32];
struct BridgeCode { session:SessionKey, state:SessionKey, expires:Instant }
struct BridgeGrant { session:SessionKey, expires:Instant }
#[derive(Default)]
struct BridgeState {
    codes:HashMap<SessionKey,BridgeCode>,
    grants:HashMap<SessionKey,BridgeGrant>,
}
impl BridgeState {
    fn prune(&mut self, sessions:&HashMap<SessionKey,Session>, now:Instant) {
        self.codes.retain(|_,c|c.expires>now && sessions.get(&c.session).is_some_and(|s|s.expires>now));
        self.grants.retain(|_,g|g.expires>now && sessions.get(&g.session).is_some_and(|s|s.expires>now));
    }
    fn issue(&mut self, sessions:&HashMap<SessionKey,Session>, key:SessionKey, state:&str, now:Instant)->R<String> {
        self.prune(sessions,now);
        let session=sessions.get(&key).filter(|x|x.expires>now).ok_or_else(bridge_unauthorized)?;
        if self.codes.len()>=BRIDGE_MAX_ENTRIES {return Err(bridge_unavailable());}
        let raw=URL_SAFE_NO_PAD.encode(random::<32>()?);
        self.codes.insert(digest(&raw),BridgeCode{session:key,state:digest(state),expires:session.expires.min(now+BRIDGE_CODE_TTL)});
        Ok(raw)
    }
    fn exchange(&mut self, sessions:&HashMap<SessionKey,Session>, raw:&str, state:&str, now:Instant)->R<String> {
        self.prune(sessions,now);
        let key=digest(raw);
        let code=self.codes.get(&key).filter(|c|c.state==digest(state)).ok_or_else(bridge_unauthorized)?;
        if self.grants.len()>=BRIDGE_MAX_ENTRIES {return Err(bridge_unavailable());}
        let code=BridgeGrant{session:code.session,expires:sessions[&code.session].expires};
        let raw=URL_SAFE_NO_PAD.encode(random::<32>()?);
        self.codes.remove(&key);
        self.grants.insert(digest(&raw),code);
        Ok(raw)
    }
    fn subject(&mut self, sessions:&HashMap<SessionKey,Session>, raw:&str, now:Instant)->R<String>{
        self.prune(sessions,now);
        let grant=self.grants.get(&digest(raw)).ok_or_else(bridge_unauthorized)?;
        Ok(sessions[&grant.session].user.clone())
    }
}
struct ConsoleBridge { kube_origin:String, token:String, state:Mutex<BridgeState> }
impl ConsoleBridge {
    fn load(iam_origin:&str,sync_token:Option<&str>)->Result<Option<Self>,String> {
        match (std::env::var("ACLOUD_CONSOLE_KUBE_ORIGIN"),std::env::var("ACLOUD_CONSOLE_BRIDGE_TOKEN")){
            (Err(std::env::VarError::NotPresent),Err(std::env::VarError::NotPresent))=>Ok(None),
            (Ok(kube_origin),Ok(token))=>{
                local_console_host(&kube_origin)?;
                // A different port on the same host would still share browser cookies.
                let iam_url=reqwest::Url::parse(iam_origin).map_err(|_|"invalid IAM preview origin")?;
                let kube_url=reqwest::Url::parse(&kube_origin).map_err(|_|"invalid Kubernetes preview origin")?;
                if kube_url.host_str()==iam_url.host_str(){return Err("Kube console host must differ from IAM host".into());}
                if !(32..=256).contains(&token.len())||!token.bytes().all(|b|b.is_ascii_graphic())||sync_token==Some(token.as_str()){
                    return Err("invalid or reused console bridge token".into());
                }
                Ok(Some(Self{kube_origin,token,state:Mutex::new(BridgeState::default())}))
            }
            _=>Err("set both ACLOUD_CONSOLE_KUBE_ORIGIN and ACLOUD_CONSOLE_BRIDGE_TOKEN for review handoff".into())
        }
    }
}
fn bridge_unauthorized()->Fault {Fault(StatusCode::UNAUTHORIZED,"登录移交无效或已过期")}
fn bridge_unavailable()->Fault {Fault(StatusCode::SERVICE_UNAVAILABLE,"登录移交暂不可用")}
fn bridge_state(s:&str)->bool {
    (32..=80).contains(&s.len()) && s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')
}
fn bridge_secret(s:&str)->bool {s.len()==43 && bridge_state(s)}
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
    db:Config, registry:Value, live:ArcSwap<Graph>, publisher:Mutex<()>,
    origin:String, host:String, dev_console:bool, sync_token:Option<String>, bridge:Option<ConsoleBridge>,
    identity:account_product::IdentityClient, lifecycle:workspace_lifecycle::Lifecycle,
    dns_iam_token:String, kube_iam_token:String,
    remote:Remote, published:tokio::sync::watch::Sender<u64>, role_policy_audit:bool, group_role_batch:bool,
    auth:Mutex<HashMap<[u8;32],Session>>, fails:Mutex<(Instant,usize)>,
    passwords:tokio::sync::Semaphore,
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
fn cookie(s:&App,value:&str,ttl:u32,secure:bool)->String{
    let same_site=if s.bridge.is_some(){"Lax"}else{"Strict"};
    format!("{COOKIE}={value}; Path=/api; Max-Age={ttl}; HttpOnly; SameSite={same_site}{}",if secure{"; Secure"}else{""})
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
        if !g.iam_read(actor,view,active,action,Some(&q.arn)){return Err(denied());}
        return Ok(json!({"arn":q.arn,"id":entry.id,"public_id":entry.public_id,"name":entry.name,"description":entry.description,"ownership":g.ownership(&entry.id)}));
    }
    if action==IamKind::User{
        let user=g.users.get(parsed.id).filter(|_|view=="system"&&g.manages(actor,view)
            ||{
                let (direct,inherited)=g.scoped_membership(parsed.id,view);
                direct.is_some()||inherited.is_some()
            }).ok_or_else(denied)?;
        if !g.iam_read(actor,view,active,action,Some(&q.arn)){return Err(denied());}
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
    let entry=entry.filter(|e|e.owner==owner&&g.iam_entry_read(actor,view,active,action,e)).ok_or_else(denied)?;
    let links=if action==IamKind::Role{g.role_policies.get(&entry.id).map(|ids|ids.iter().filter(|id|
        g.policies.get(*id).is_some_and(|(p,_)|g.iam_entry_read(actor,view,active,IamKind::Policy,p))).collect::<Vec<_>>())}else{None};
    Ok(json!({"arn":q.arn,"id":entry.id,"name":entry.name,"ownership":g.ownership(&entry.owner),
        "policies":links,"document":document}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionView{user:String,scope:String,#[serde(default)] active_role:Option<ActiveRole>}

fn permission_view(g:&Graph, viewer:&str, q:PermissionView)->R<Value> {
    let scope=q.scope.as_str();
    if !g.scopes.contains_key(scope)||!g.access(viewer,scope){return Err(forbidden());}
    let actor=g.user_id(&q.user).ok_or_else(forbidden)?;
    if let Some(selected)=&q.active_role {
        if actor!=viewer{return Err(forbidden());}
        g.selected_at(viewer,selected,scope)?;
    }else if actor!=viewer&&!g.manages(viewer,scope){return Err(forbidden());}
    if actor==viewer{default_roles::require_self(g,viewer,"iam:ViewOwnPermissions")?;}
    else{default_roles::require(g,viewer,scope,"iam:ViewMemberPermissions",g.user_arn(actor),None)?;}
    if !g.member_scope_for_inspection(viewer,actor,scope)||(actor!=viewer&&!g.iam_read(viewer,scope,None,IamKind::User,g.user_arn(actor).as_deref())){
        return Err(forbidden());
    }
    let user=g.users.get(actor).ok_or_else(not_found)?;
    let ancestors=g.ancestry(scope);
    let memberships:Vec<_>=g.members.get(actor).into_iter().flatten().filter(|(scope,_)|ancestors.contains(&scope.as_str()))
        .map(|(scope,_)|json!({"scope":scope,"name":g.scopes[scope].name,"admin":g.direct_admin_binding(actor,scope)})).collect();
    let groups:Vec<_>=g.user_groups.get(actor).into_iter().flatten().filter_map(|id|g.groups.get(id))
        .filter(|group|ancestors.contains(&group.owner.as_str())&&g.member_scope_for_inspection(viewer,actor,&group.owner)
            &&g.iam_entry_refs_read(viewer,scope,q.active_role.as_ref(),IamKind::Group,group)).collect();
    let subjects=std::iter::once(("user",actor)).chain(groups.iter().map(|e|("group",e.id.as_str())));
    let mut grants=Vec::new();
    for (kind,id) in subjects {
        let group=g.groups.get(id);
        for (role,bound_scope) in g.grants.get(&(kind.into(),id.into())).into_iter().flatten() {
            if !ancestors.contains(&bound_scope.as_str())||!g.member_scope_for_inspection(viewer,actor,bound_scope)||
                q.active_role.as_ref().is_some_and(|sel|sel.role!=*role){continue;}
            let Some(role)=g.roles.get(role).filter(|role|g.iam_entry_read(viewer,scope,q.active_role.as_ref(),IamKind::Role,role))
                else{continue;};
            let policies:Vec<_>=g.role_policies.get(&role.id).into_iter().flatten()
                .filter_map(|id|g.policies.get(id))
                .filter(|(p,_)|g.iam_entry_read(viewer,scope,q.active_role.as_ref(),IamKind::Policy,p))
                .map(|(p,body)|json!({"id":p.id,"arn":g.entry_arn(IamKind::Policy,p),"name":p.name,"ownership":g.ownership(&p.owner),"document":body})).collect();
            grants.push(json!({"source":kind,"source_name":group.map_or(user.name.as_str(),|e|e.name.as_str()),
               "role":role.id,"role_name":role.name,"managed":default_roles::managed(&role.id),"scope":bound_scope,"scope_name":g.scopes[bound_scope].name,"policies":policies}));
        }
    }
    Ok(json!({"revision":g.revision,"user":{"id":actor,"name":user.name,"suspended":g.account_disabled(actor,scope)},"scope":scope,
        "memberships":memberships,"groups":groups,"grants":grants,
        "platform_admin":q.active_role.is_none()&&g.manages(actor,"system"),
        "scope_admin":q.active_role.is_none()&&g.manages(actor,scope)}))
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
    target:Option<DnsTarget>, targets:Option<Vec<DnsTarget>>, directory:Option<dns_management_page::Request> }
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
fn dns_allowed(g:&Graph,actor:&str,scope:&Scope,selection:Option<&ActiveRole>,action:&str)->R<bool>{
    let Some(resource)=dns_resource(g,actor,scope,selection) else{return Ok(false)};
    Ok(evaluate_scoped_resource(g,actor,action,&resource,selection)?==Decision::Allow)
}

fn scoped_dns_targets(g:&Graph,actor:&str,scope:&Scope,selection:Option<&ActiveRole>,action:&str,
    targets:&[DnsTarget])->R<Vec<(String,Decision)>>{
    let base=dns_resource(g,actor,scope,selection).ok_or_else(forbidden)?;
    let mut resources=vec![base.clone()];
    let mut paths=BTreeMap::new();
    for target in targets{
        let path=target.path(action)?;
        let parent=match target{
            DnsTarget::Record{zone,..}=>Some(format!("zone/{zone}")),
            _=>None,
        };
        for path in parent.iter().chain(std::iter::once(&path)){
            if !paths.contains_key(path){
                paths.insert(path.clone(),resources.len());
                resources.push(Resource{id:format!("{}/{path}",base.id),..base.clone()});
            }
        }
    }
    let requests:Vec<_>=resources.iter().map(|r|(action,r)).collect();
    let verdict=evaluate_scoped_many(g,actor,&requests,selection)?;
    let combine=|decisions:&[Decision]|{
        if decisions.contains(&Decision::ExplicitDeny){Decision::ExplicitDeny}
        else if decisions.iter().any(|d|matches!(d,Decision::Indeterminate|Decision::Stale|Decision::Cancelled)){Decision::Indeterminate}
        else if decisions.contains(&Decision::Allow){Decision::Allow}
        else{Decision::ImplicitDeny}
    };
    let mut results=vec![(base.id,verdict[0])];
    for target in targets{
        let idx=paths[&target.path(action)?];
        let mut decisions=vec![verdict[0],verdict[idx]];
        if let DnsTarget::Record{zone,..}=target{decisions.push(verdict[paths[&format!("zone/{zone}")]]);}
        results.push((resources[idx].id.clone(),combine(&decisions)));
    }
    Ok(results)
}

fn dns_check(g:&Graph,actor:&str,q:DnsCheck)->R<Value>{
    if q.protocol!="dns-target-v1"{return Err(bad("不兼容的 DNS 鉴权协议"));}
    match (&q.scope,&q.action){
        (Some(scope),Some(a))=>{
            if !DNS_ACTIONS.contains(&a.as_str()){return Err(bad("无效的 DNS 动作"));}
            let view=g.scopes.get(scope).ok_or_else(forbidden)?;
            let account=g.account_of(scope).ok_or_else(forbidden)?;
            let active=q.role.map(|role|ActiveRole{account:account.to_owned(),role});
            if let Some(mut targets)=q.targets{
                if targets.len()>128||!matches!(a.as_str(),"dns:ListZones"|"dns:ListRecords"){
                    return Err(bad("无效的 DNS 策略批次"));
                }
                let collection=match (a.as_str(),q.target){
                    ("dns:ListZones",None)=>0,
                    ("dns:ListRecords",Some(DnsTarget::Zone{id})) if targets.iter().all(|t|
                        matches!(t,DnsTarget::Record{zone,..} if zone==&id))=>{
                        targets.insert(0,DnsTarget::Zone{id});1
                    }
                    _=>return Err(bad("无效的 DNS 列表归属")),
                };
                let decision=scoped_dns_targets(g,actor,view,active.as_ref(),a,&targets)?;
                if decision[collection].1!=Decision::Allow{return Err(forbidden());}
                Ok(json!({"revision":g.revision,"owner":view.public_id,"items":decision.into_iter().skip(collection+1)
                    .map(|(arn,d)|json!({"arn":arn,"allow":d==Decision::Allow})).collect::<Vec<_>>() }))
            }else if let Some(target)=q.target{
                let decisions=scoped_dns_targets(g,actor,view,active.as_ref(),a,&[target])?;
                if decisions[1].1!=Decision::Allow{return Err(forbidden());}
                Ok(json!({"revision":g.revision,"owner":view.public_id}))
            }else{
                if a!="dns:ListZones"{return Err(bad("DNS 操作缺少资源目标"));}
                if !dns_allowed(g,actor,view,active.as_ref(),a)? {return Err(forbidden());}
                Ok(json!({"revision":g.revision,"owner":view.public_id}))
            }
        },
        (scope,None)=>{
            if q.target.is_some()||q.targets.is_some(){return Err(bad("DNS 资源缺少操作"));}
            // A selected role is always pinned to the account in the supplied view.
            let active=q.role.map(|role|->R<_>{
                let account=scope.as_ref().and_then(|s|g.account_of(s)).ok_or_else(forbidden)?;
                Ok(ActiveRole{account:account.to_owned(),role})
            }).transpose()?;
            let mut profile=g.catalog(actor);
            let mut keep=Vec::new();
            for mut item in profile["scopes"].as_array_mut().ok_or_else(not_found)?.drain(..){
                let Some(scope)=item["id"].as_str().and_then(|id|g.scopes.get(id)) else{continue;};
                if active.as_ref().is_some_and(|r|g.account_of(&scope.id)!=Some(r.account.as_str())){continue;}
                let Some(resource)=dns_resource(g,actor,scope,active.as_ref()) else{continue;};
                let requests:Vec<_>=DNS_ACTIONS.iter().map(|action|(*action,&resource)).collect();
                let decisions=evaluate_scoped_many(g,actor,&requests,active.as_ref())?;
                if decisions.first()!=Some(&Decision::Allow){continue;}
                let capabilities:Vec<_>=DNS_ACTIONS.into_iter().zip(decisions)
                    .filter_map(|(action,d)|(d==Decision::Allow).then_some(action)).collect();
                item["dns_actions"]=json!(capabilities);
                keep.push(item);
            }
            profile["scopes"]=json!(keep);
            Ok(profile)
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
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeExchange {code:String,state:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeSession {grant:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeCheck {grant:String,resources:Vec<String>,active_role:Option<ActiveRole>}

fn bridge_return(location:String)->R<Response> {
    let location=header::HeaderValue::from_str(&location).map_err(|_|bridge_unavailable())?;
    Ok((StatusCode::SEE_OTHER,[(header::LOCATION,location)]).into_response())
}
async fn bridge_route(s:&App,req:Request,path:&str)->R<Response>{
    let bridge=s.bridge.as_ref().ok_or_else(not_found)?;
    if path=="/api/scoped/console/authorize"{
        if req.method()!=Method::GET{return Err(Fault(StatusCode::METHOD_NOT_ALLOWED,"仅允许 GET"));}
        if !one_header(req.headers(),header::HOST,&s.host){return Err(forbidden());}
        let state=req.uri().query().and_then(|q|q.strip_prefix("state=")).filter(|v|bridge_state(v)).ok_or_else(||bad("移交状态参数无效"))?;
        let from_login=||bridge_return(format!("/?console_state={state}"));
        let Some(key)=token(req.headers()) else{return from_login();};
        let auth=s.auth.lock().map_err(|_|bridge_unavailable())?;
        let now=Instant::now();
        if auth.get(&key).is_none_or(|a|a.expires<=now){return from_login();}
        let code=bridge.state.lock().map_err(|_|bridge_unavailable())?.issue(&auth,key,state,now)?;
        return bridge_return(format!("{}/auth/callback?code={code}&state={state}",bridge.kube_origin));
    }
    if req.method()!=Method::POST{return Err(Fault(StatusCode::METHOD_NOT_ALLOWED,"仅允许 POST"));}
    if req.uri().query().is_some(){return Err(bad("此接口不接受查询参数"));}
    if req.headers().get_all(header::AUTHORIZATION).iter().count()!=1||!crate::authentic(req.headers(),&bridge.token){
        return Err(bridge_unauthorized());
    }
    match path {
        "/internal/console/exchange"=>{
            let q:BridgeExchange=body(req).await?;
            if !bridge_secret(&q.code)||!bridge_state(&q.state){return Err(bridge_unauthorized());}
            let auth=s.auth.lock().map_err(|_|bridge_unavailable())?;
            let raw=bridge.state.lock().map_err(|_|bridge_unavailable())?.exchange(&auth,&q.code,&q.state,Instant::now())?;
            Ok(Json(json!({"grant":raw})).into_response())
        }
        "/internal/console/session"=>{
            let q:BridgeSession=body(req).await?;
            Ok(Json(bridge_catalog(s,bridge_subject(s,bridge,&q.grant)?)?).into_response())
        }
        "/internal/console/check"=>{
            let q:BridgeCheck=body(req).await?;
            let actor=bridge_subject(s,bridge,&q.grant)?;
            let view=s.live.load();
            if !view.users.contains_key(&actor){return Err(bridge_unauthorized());}
            let result=simulate(&view,&actor,Check{user:None,action:"kubernetes:ListClusters".into(),resources:q.resources,revision_floor:None,active_role:q.active_role})?;
            Ok(Json(result).into_response())
        }
        _=>Err(not_found())
    }
}
fn bridge_subject(s:&App,bridge:&ConsoleBridge,grant:&str)->R<String> {
    if !bridge_secret(grant){return Err(bridge_unauthorized());}
    let auth=s.auth.lock().map_err(|_|bridge_unavailable())?;
    let mut state=bridge.state.lock().map_err(|_|bridge_unavailable())?;
    state.subject(&auth,grant,Instant::now())
}
fn session_catalog(view:&Graph,actor:&str)->R<Value>{
    default_roles::require_self(view,actor,"iam:GetOwnSession")?;
    let mut catalog=view.catalog(actor);
    if default_roles::require_self(view,actor,"iam:ListOwnWorkspaces").is_err(){
        catalog["scopes"]=json!([]);
        catalog["roles_by_account"]=json!({});
    }
    Ok(catalog)
}
// Home is only a launcher. Keep the existing session permission and cookie
// contract, but do not expand any workspace, membership or role collection.
fn home_session(view:&Graph,actor:&str)->R<Value>{
    default_roles::require_self(view,actor,"iam:GetOwnSession")?;
    let user=view.users.get(actor).ok_or_else(bridge_unauthorized)?;
    Ok(json!({"authenticated":true,"mode":"scoped-db","session_view":"home-v1","revision":view.revision,
        "user":{"id":actor,"username":user.username,"display_name":user.name}}))
}
fn bridge_catalog(s:&App,actor:String)->R<Value> {
    let view=s.live.load();
    if !view.users.contains_key(&actor){return Err(bridge_unauthorized());}
    let mut catalog=session_catalog(&view,&actor)?;
    if let Some(bridge)=&s.bridge {catalog["products"]=json!({"iam":s.origin,"kubernetes":bridge.kube_origin});}
    Ok(catalog)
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
    if path=="/api/scoped/console/authorize"||path.starts_with("/internal/console/"){return bridge_route(s,req,&path).await;}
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
            let g=s.live.load();
            if g.revision<=after {return Ok(StatusCode::NO_CONTENT.into_response());}
            return Ok(Json(g.wire(s.registry.clone())).into_response());
        }
    }
    if method==Method::GET&&path=="/api/health"&&req.uri().query().is_none(){
        return Ok(Json(json!({"status":"ok"})).into_response());
    }
    let secure=browser_request(s,req.headers(),method==Method::POST)?;
    let (active,all_projects,omit_memberships)=if let Some(query)=req.uri().query() {
        if method!=Method::GET||!path.starts_with("/api/scoped/catalog/") {return Err(bad("此接口不接受查询参数"));}
        let url=reqwest::Url::parse(&format!("http://localhost/?{query}")).map_err(|_|bad("筛选参数无效"))?;
        let (mut account,mut role,mut all_projects,mut omit_memberships)=(None,None,false,false);
        for (key,value) in url.query_pairs(){
            match key.as_ref(){
                "role_account" if account.is_none()=>account=Some(value.into_owned()),
                "role" if role.is_none()=>role=Some(value.into_owned()),
                "projects" if !all_projects&&value=="all"=>all_projects=true,
                "memberships" if !omit_memberships&&value=="omit"=>omit_memberships=true,
                _=>return Err(bad("筛选参数无效")),
            }
        }
        let active=match (account,role){
            (None,None)=>None,(Some(account),Some(role))=>Some(ActiveRole{account,role}),
            _=>return Err(bad("角色与账号必须同时提供")),
        };
        (active,all_projects,omit_memberships)
    }else{(None,false,false)};
    let key=token(req.headers());
    let me={
        let mut auth=s.auth.lock().unwrap_or_else(|e|e.into_inner());
        auth.retain(|_,v|v.expires>Instant::now());
        key.and_then(|k|auth.get(&k).map(|v|v.user.clone()))
    };
    // Negotiated only on the browser's ordinary login/session methods.
    // Missing, unknown and repeated values preserve the legacy representation.
    let compact_home=one_header(req.headers(),header::HeaderName::from_static("x-acloud-session-view"),"home-v1");
    match (&method,path.as_str()) {
        (&Method::GET,"/api/session")=>{
            let g=s.live.load();
            let mut data=if let Some(id)=me.filter(|id|g.users.contains_key(id)){
                if compact_home {home_session(&g,&id)?}else{session_catalog(&g,&id)?}
            }else{json!({"authenticated":false,"mode":"scoped-db","password_login":true})};
            if let Some(b)=&s.bridge {data["products"]=json!({"iam":s.origin,"kubernetes":b.kube_origin});}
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
            let verified=s.identity.verify(&q.username,&q.password).await?;
            let user_id={
                let g=s.live.load();
                verified.filter(|id|g.login_ids.get(&q.username)==Some(id)&&g.users.contains_key(id))
            };
            let Some(user_id)=user_id else{
                s.fails.lock().unwrap_or_else(|e|e.into_inner()).1+=1;
                return Err(Fault(StatusCode::UNAUTHORIZED,"用户名或密码错误"));
            };
            // Evaluate the compact response before creating the cookie and, in
            // particular, never run Policy checks under the session-map lock.
            let compact_data=if compact_home{
                let mut data=home_session(&s.live.load(),&user_id)?;
                if let Some(b)=&s.bridge{data["products"]=json!({"iam":s.origin,"kubernetes":b.kube_origin});}
                Some(data)
            }else{None};
            let keystr=URL_SAFE_NO_PAD.encode(random::<32>()?);
            let mut a=s.auth.lock().unwrap_or_else(|e|e.into_inner());
            if let Some(k)=key{a.remove(&k);}
            if a.len()>=1000{return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"会话容量已满"));}
            a.insert(digest(&keystr),Session{user:user_id.clone(),expires:Instant::now()+Duration::from_secs(28800)});
            let data=match compact_data{Some(data)=>data,None=>bridge_catalog(s,user_id)?};
            return Ok(([(header::SET_COOKIE,cookie(s,&keystr,28800,secure))],Json(data)).into_response());
        }
        (&Method::POST,"/api/logout")=>{
            if let Some(k)=key{s.auth.lock().unwrap_or_else(|e|e.into_inner()).remove(&k);}
            return Ok((StatusCode::NO_CONTENT,[(header::SET_COOKIE,cookie(s,"",0,secure))]).into_response());
        }
        _=>()
    }
    let actor=me.ok_or(Fault(StatusCode::UNAUTHORIZED,"请先登录"))?;
    if s.dev_console&&method==Method::POST&&path=="/api/scoped/dns/authorize"{
        kube_product::require_service(req.headers(),&s.dns_iam_token)?;
        let mut q:DnsCheck=body(req).await?;
        if let Some(directory)=q.directory.take(){
            if q.protocol!="dns-target-v1"||q.action.is_some()||q.target.is_some()||q.targets.is_some(){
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
        "/api/scoped/kubernetes/authorize"|"/api/scoped/kubernetes/inventory-authorize"|"/api/scoped/kubernetes/register"){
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
                let q=body(req).await?;
                return account_paging::read(s.live.load_full(),actor,move|g,actor|account_user_relations::page(g,actor,q)).await;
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
    if s.dev_console&&method==Method::POST&&path=="/api/scoped/account-admin/user-accounts"{
        let q:AccountUserAccess=body(req).await?;
        return account_user_access(&s.live.load(),&actor,q).map(|v|Json(v).into_response());
    }
    if s.dev_console&&method==Method::GET&&path=="/api/scoped/account-admin/users"{
        return account_users(&s.live.load(),&actor).map(|v|Json(v).into_response());
    }
    if s.dev_console&&method==Method::GET&&path=="/api/scoped/account-admin/profile"{
        return account_paging::read(s.live.load_full(),actor,account_admin_profile).await;
    }
    if method==Method::GET&&path=="/api/scoped/scopes"{
        default_roles::require_self(&s.live.load(),&actor,"iam:ListOwnWorkspaces")?;
        return Ok(Json(bridge_catalog(s,actor)?).into_response());
    }
    if method==Method::GET{
        if let Some(scope)=path.strip_prefix("/api/scoped/catalog/"){
            let g=&**s.live.load();
            let scope_obj=g.scopes.get(scope).ok_or_else(forbidden)?;
            if all_projects&&scope_obj.kind!="account"{return Err(bad("全部项目筛选仅适用于账号"));}
            let local_access=g.access(&actor,scope);
            if local_access{
                let kind=if scope_obj.kind=="project"{Some(IamKind::Project)}else if scope_obj.kind=="account"{Some(IamKind::Account)}else{None};
                if kind.is_some_and(|k|!g.iam_read(&actor,scope,None,k,g.scope_arn(scope_obj).as_deref())){
                    return Err(forbidden());
                }
                default_roles::require(g,&actor,scope,"iam:ListWorkspace",None,None)?;
            }else if !(all_projects&&g.account_visible(&actor,scope)&&g.scopes.values().any(|child|child.parent==scope
                &&default_roles::require(g,&actor,&child.id,"iam:ListWorkspace",None,None).is_ok())){
                return Err(forbidden());
            }
            if let Some(selection)=&active {
                g.selected_at(&actor,selection,scope)?;
            }
            let manager=local_access&&active.is_none()&&g.manages(&actor,scope);
            let platform=active.is_none()&&g.manages(&actor,"system");
            let visible=local_access&&active.is_none();
            let viewerscope=active.as_ref();
            let list_users=if !local_access{false}else{
                match default_roles::require(g,&actor,scope,"iam:ListUsers",None,viewerscope){
                    Ok(())=>true,
                    Err(Fault(StatusCode::FORBIDDEN,_))=>false,
                    Err(err)=>return Err(err),
                }
            };
            let user_visible=|id:&str|list_users&&g.iam_read(&actor,scope,viewerscope,IamKind::User,g.user_arn(id).as_deref());
            let users:Vec<_>=g.users.iter().filter(|(id,_)|{
                let (direct,inherited)=g.scoped_membership(id,scope);
                ((scope=="system"&&platform)||direct.is_some()||(inherited.is_some()&&g.access(id,scope)))&&user_visible(id)
            }).map(|(id,u)|json!({"id":id,"arn":g.user_arn(id),"username":u.username,"name":u.name})).collect();
            let candidates:BTreeSet<_>=g.members.keys().chain(g.disabled_accounts.keys()).collect();
            let members:Vec<_>=candidates.into_iter().filter_map(|id|{
                let (direct,inherited)=g.scoped_membership(id,scope);
                let account_manager=scope_obj.kind=="account"&&manager;
                let project_only=direct.is_none()&&account_manager&&g.has_account_membership(id,scope);
                let disabled=g.account_disabled(id,scope);
                if (direct.is_none()&&inherited.is_none()&&!project_only&&!(account_manager&&disabled))||!user_visible(id){return None;}
                let owner_scope=if scope_obj.kind=="project"{&scope_obj.parent}else{&scope_obj.id};
                let can_remove_project_member=scope_obj.kind=="project"&&manager
                    &&direct.is_some_and(|admin|!admin||g.manages(&actor,&scope_obj.parent));
                Some(json!({"id":id,"arn":g.user_arn(id),"username":g.users[id].username,"name":g.users[id].name,
                    "admin":direct.unwrap_or(false)||inherited.unwrap_or(false),"project_only":project_only,"disabled":disabled,
                    "inherited_from_account":inherited.is_some(),"direct_membership":direct.is_some(),
                    "is_account_owner":g.account_owners.get(owner_scope)==Some(id),
                    "can_remove_project_member":can_remove_project_member,
                    "can_manage_account_access":manager&&scope_obj.kind=="account"}))
            }).collect();
            let description=|kind:&str,id:&str|g.descriptions.get(&(kind.to_owned(),id.to_owned())).map_or("",String::as_str);
            let policy_json=|(p,d):&(Entry,String)|json!({"id":p.id,"arn":g.entry_arn(IamKind::Policy,p),"owner":p.owner,
                "ownership":g.ownership(&p.owner),"name":p.name,"managed":default_roles::managed(&p.id),"description":description("policy",&p.id),"reusable":p.reusable,"document":d});
            let role_json=|r:&Entry, view:&str|json!({"id":r.id,"arn":g.entry_arn(IamKind::Role,r),"owner":r.owner,
                "ownership":g.ownership(&r.owner),"name":r.name,"managed":default_roles::managed(&r.id),"description":description("role",&r.id),"reusable":r.reusable,"policies":g.role_policies.get(&r.id).map(|ids|ids.iter().filter(|id|g.policies.get(*id)
                    .is_some_and(|(p,_)|g.iam_entry_read(&actor,view,viewerscope,IamKind::Policy,p))).collect::<Vec<_>>())});
            let group_json=|p:&Entry|json!({"id":p.id,"arn":g.entry_arn(IamKind::Group,p),"owner":p.owner,
                "ownership":g.ownership(&p.owner),"name":p.name,"code":g.group_codes.get(&p.id),
                "description":description("group",&p.id),"reusable":p.reusable});
            let policies:Vec<_>=g.policies.values().filter(|(p,_)|g.iam_entry_read(&actor,scope,viewerscope,IamKind::Policy,p)).map(policy_json).collect();
            let roles:Vec<_>=g.roles.values().filter(|r|g.iam_entry_read(&actor,scope,viewerscope,IamKind::Role,r)).map(|r|role_json(r,scope)).collect();
            let group_allowed=|p:&Entry|p.owner==scope&&g.iam_entry_read(&actor,scope,viewerscope,IamKind::Group,p);
            let groups:Vec<_>=g.groups.values().filter(|p|group_allowed(p)).map(group_json).collect();
            let inherited_grant_groups:Vec<_>=if manager {
                let ancestors=g.ancestry(scope);
                g.groups.values().filter(|p|p.owner!=scope&&ancestors.contains(&p.owner.as_str())&&g.access(&actor,&p.owner)
                    &&g.iam_entry_refs_read(&actor,&p.owner,None,IamKind::Group,p)).map(group_json).collect()
            }else{vec![]};
            let group_members:Vec<_>=if omit_memberships{vec![]}else{g.user_groups.iter().flat_map(|(user,groups)|groups.iter()
                .filter(|id|g.groups.get(*id).is_some_and(|p|group_allowed(p))&&user_visible(user))
                .map(move|id|json!({"group":id,"user":user,"username":g.users[user].username}))).collect()};
            let grant_json=|kind:&str,subject:&str,role:&str,target:&str|{
                let subject_name=if kind=="user"{g.users.get(subject).map(|u|u.username.as_str())}
                    else{g.groups.get(subject).map(|group|group.name.as_str())}.unwrap_or(subject);
                json!({"kind":kind,"subject":subject,"subject_name":subject_name,"role":role,
                    "role_name":g.roles.get(role).map(|r|r.name.as_str()).unwrap_or(role),"scope":target,
                    "can_revoke":role!=default_roles::PERSONAL&&active.is_none()&&g.manages(&actor,target)})
            };
            let mut grants=Vec::new();
            let mut may_list=BTreeMap::new();
            for ((kind,subject),rows) in &g.grants{
                for (role,target) in rows{
                    if role==default_roles::PERSONAL{continue;}
                    let direct=target==scope&&visible&&(manager||(kind=="user"&&subject==&actor));
                    let child=active.is_none()&&all_projects&&g.scopes.get(target).is_some_and(|s|s.parent==scope)
                        &&g.manages(&actor,target);
                    if !(direct||child)||!*may_list.entry(target).or_insert_with(||
                        default_roles::require(g,&actor,target,"iam:ListRoleGrants",None,viewerscope).is_ok()){continue;}
                    let role_read=g.roles.get(role).is_some_and(|r|g.iam_entry_read(&actor,target,viewerscope,IamKind::Role,r));
                    let subject_read=if kind=="user"{g.iam_read(&actor,target,viewerscope,IamKind::User,g.user_arn(subject).as_deref())}
                        else{g.groups.get(subject).is_some_and(|e|g.iam_entry_refs_read(&actor,target,viewerscope,IamKind::Group,e))};
                    if role_read&&subject_read{grants.push(grant_json(kind,subject,role,target));}
                }
            }
            let may_list_resources=local_access&&default_roles::require(g,&actor,scope,"iam:GetResource",None,viewerscope).is_ok();
            let resources:Vec<_>=g.resources.values().filter(|r|may_list_resources&&r.owner==scope)
                .map(|r|json!({"id":r.id,"owner":r.owner,"ownership":g.ownership(&r.owner),"name":r.name,"resource_type":r.resource_type})).collect();
            let project_items=all_projects.then(||{
                let children:BTreeSet<&str>=g.scopes.values().filter(|s|s.kind=="project"&&s.parent==scope
                    &&g.iam_read(&actor,&s.id,viewerscope,IamKind::Project,g.scope_arn(s).as_deref())
                    &&default_roles::require(g,&actor,&s.id,"iam:ListWorkspace",None,None).is_ok())
                    .map(|s|s.id.as_str()).collect();
                let allowed=|kind,e:&Entry|children.contains(e.owner.as_str())&&g.iam_entry_read(&actor,&e.owner,viewerscope,kind,e);
                let policies:Vec<_>=g.policies.values().filter(|(e,_)|allowed(IamKind::Policy,e)).map(policy_json).collect();
                let roles:Vec<_>=g.roles.values().filter(|e|allowed(IamKind::Role,e)).map(|r|role_json(r,&r.owner)).collect();
                let groups:Vec<_>=g.groups.values().filter(|e|allowed(IamKind::Group,e)).map(group_json).collect();
                let user_scopes:BTreeSet<_>=if omit_memberships{BTreeSet::new()}else{children.iter().copied()
                    .filter(|s|default_roles::require(g,&actor,s,"iam:ListUsers",None,viewerscope).is_ok()).collect()};
                let group_members:Vec<_>=if user_scopes.is_empty(){vec![]}else{g.user_groups.iter().flat_map(|(user,groups)|groups.iter()
                    .filter(|id|g.groups.get(*id).is_some_and(|p|user_scopes.contains(p.owner.as_str())&&allowed(IamKind::Group,p)
                        &&g.iam_read(&actor,&p.owner,viewerscope,IamKind::User,g.user_arn(user).as_deref())))
                    .map(move |id|json!({"group":id,"user":user,"username":g.users[user].username}))).collect()};
                let resource_scopes:BTreeSet<_>=children.iter().copied().filter(|s|
                    default_roles::require(g,&actor,s,"iam:GetResource",None,viewerscope).is_ok()).collect();
                let resources:Vec<_>=g.resources.values().filter(|e|resource_scopes.contains(e.owner.as_str()))
                    .map(|e|json!({"id":e.id,"owner":e.owner,"ownership":g.ownership(&e.owner),"name":e.name,"resource_type":e.resource_type})).collect();
                json!({"policies":policies,"roles":roles,"groups":groups,"group_members":group_members,"resources":resources})
            });
            let scope_arn=g.scope_arn(scope_obj);
            let scope_kind=if scope_obj.kind=="project"{IamKind::Project}else{IamKind::Account};
            let scope_description=if scope_obj.kind=="system"||g.iam_read(&actor,scope,viewerscope,scope_kind,scope_arn.as_deref()){
                scope_obj.description.as_str()
            }else{""};
            let scope_display=json!({"id":scope_obj.id,"parent":scope_obj.parent,"kind":scope_obj.kind,
                "slug":scope_obj.slug,"name":scope_obj.name,"description":scope_description,"public_id":scope_obj.public_id,"arn":scope_arn});
            return Ok(Json(json!({"revision":g.revision,"scope":scope_display,"can_manage":manager,"users":users,"members":members,
                "roles":roles,"policies":policies,"groups":groups,"group_members":group_members,"grants":grants,"resources":resources,
                "inherited_grant_groups":inherited_grant_groups,"project_items":project_items})).into_response());
        }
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
        return identity_read(&s.live.load(),&actor,q).map(|value|Json(value).into_response());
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
    if method==Method::POST&&path=="/api/scoped/workspace-context"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let products=s.bridge.as_ref().map(|b|json!({"iam":s.origin,"kubernetes":b.kube_origin}));
        let mut value=blocking_with_policy_entry(move||workspace_context::read(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"工作区暂不可用"))??;
        if let Some(p)=products{value["products"]=p;}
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
    if method==Method::POST&&path=="/api/scoped/projects-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||project_page::page(&g,&actor,q)).await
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
    if method==Method::POST&&path=="/api/scoped/grant-options-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let group_role_batch=s.group_role_batch;
        let mut value=blocking_with_policy_entry(move||grant_options_page::page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"授权选项暂不可用"))??;
        value["group_role_batch_supported"]=json!(group_role_batch);
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/workspace-members-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let response=blocking_with_policy_entry(move||workspace_members::page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"用户列表暂不可用"))??;
        return Ok(Json(response).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/grant-options"{
        let q=body(req).await?;
        return grant_options(&s.live.load(),&actor,q).map(|value|Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/entitlements-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||entitlements::page::load_page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"授权关系暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/entitlements"{
        let q=body(req).await?;
        return entitlements::view(&s.live.load(),&actor,q).map(|value|Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/user-permissions-page"{
        let q=body(req).await?;
        let g=s.live.load_full();
        let value=blocking_with_policy_entry(move||user_permission_page::page(&g,&actor,q)).await
            .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"用户权限暂不可用"))??;
        return Ok(Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/permissions"{
        let q=body(req).await?;
        return permission_view(&s.live.load(),&actor,q).map(|value|Json(value).into_response());
    }
    if method==Method::POST&&path=="/api/scoped/check"{
        let check:Check=body(req).await?;
        let g=s.live.load();
        if check.user.as_deref().is_some_and(|id|g.user_id(id)!=Some(actor.as_str())){
            if check.active_role.is_some(){
                return Err(Fault(StatusCode::FORBIDDEN,"选定角色时只能验证自己的权限。验证其他用户请先切换到「全部角色」，并且需要相应权限。"));
            }
            default_roles::require(&g,&actor,"system","iam:SimulateUserAccess",None,None)?;
        }else{
            default_roles::require_self(&g,&actor,"iam:SimulateOwnAccess")?;
        }
        return simulate(&g,&actor,check).map(|value|Json(value).into_response());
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
        if !account_admin&&matches!(&q.change,Change::ReplaceSystemRoleMember{..}){return Err(forbidden());}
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
                if s.dev_console&&!g.manages(&actor,"system"){
                    if let Change::Member{scope,user,..}=&q.change{
                        if !g.user_id(user).and_then(|u|g.members.get(u)).is_some_and(|m|m.contains_key(scope)){
                            return Err(Fault(StatusCode::FORBIDDEN,"请通过添加用户将已有用户加入账号或项目"));
                        }
                    }
                }
                default_roles::authorize_change(&g,&actor,&q.change,q.active_role.as_ref())?;
                let (op,target)=write(&s,&db,&g,&actor,q.change,q.active_role.as_ref())?;
                let id=match op{
                    "user"|"role"|"group"|"policy"|"project"=>Some(target.clone()),
                    "user_with_membership"=>target.split_once(':').map(|(_,id)|id.to_owned()),
                    _=>None,
                };
                let rev=rev.checked_add(1).ok_or_else(conflict)?;
                db.exec(&format!("INSERT INTO scoped_audit (revision,actor,operation,target) VALUES ({rev},{},{},{})",bin(actor),bin(op),bin(&target)))?;
                db.exec(&format!("UPDATE scoped_revision SET revision={rev} WHERE id=1"))?;
                let graph=load(&db,&s.registry,&s.remote).map_err(|_|bad("无法编译作用域或策略；整次写入已回滚"))?;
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
    let bridge=ConsoleBridge::load(origin,sync_token.as_deref())?;
    serve_at(addr,registry,origin.into(),host,false,sync_token,bridge)
}
pub(crate) fn serve_console(addr:&str,registry:&str)->Result<(),String>{
    let addr=addr.parse::<SocketAddr>().map_err(|_|"invalid dev console address")?;
    let sync_token=std::env::var("ACLOUD_SCOPED_SYNC_TOKEN").ok();
    serve_at(addr,registry,String::new(),String::new(),true,sync_token,None)
}
fn scoped_log_route(path: &str) -> Route {
    let quiet = &[
        "/api/health",
        "/api/session"
    ];
    if let Some(&route) = quiet.iter().find(|&&route| path == route) {
        return Route::quiet(route);
    }
    if path.starts_with("/api/scoped/catalog/") {
        return Route::named("/api/scoped/catalog/{scope}");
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
        "/api/scoped/console/authorize",
        "/internal/console/exchange",
        "/internal/console/session",
        "/internal/console/check",
        "/api/scoped/dns/authorize",
        "/api/scoped/kubernetes/inventory-authorize",
        "/api/scoped/kubernetes/authorize",
        "/api/scoped/account-admin/users",
        "/api/scoped/account-admin/user-accounts",
        "/api/scoped/account-admin/users-page",
        "/api/scoped/account-admin/summary",
        "/api/scoped/account-admin/accounts-page",
        "/api/scoped/account-admin/details-page",
        "/api/scoped/account-admin/owner-options-page",
        "/api/scoped/account-admin/user-accounts-page",
        "/api/scoped/account-admin/user-relations-page",
        "/api/scoped/account-admin/system-role-options-page",
        "/api/scoped/account-admin/system-role-members-page",
        "/api/scoped/account-admin/system-role-directory-page",
        "/api/scoped/account-admin/profile",
        "/api/scoped/scopes",
        "/api/scoped/catalog-page",
        "/api/scoped/catalog-item",
        "/api/scoped/catalog-relations-page",
        "/api/scoped/identity/read",
        "/api/scoped/group-members-page",
        "/api/scoped/grant-options",
        "/api/scoped/grant-options-page",
        "/api/scoped/entitlements",
        "/api/scoped/entitlements-page",
        "/api/scoped/permissions",
        "/api/scoped/user-permissions-page",
        "/api/scoped/workspace-members-page",
        "/api/scoped/grants-page",
        "/api/scoped/grant-audit-page",
        "/api/scoped/role-policy-audit-page",
        "/api/scoped/group-item",
        "/api/scoped/groups-page",
        "/api/scoped/projects-page",
        "/api/scoped/workspace-accounts-page",
        "/api/scoped/workspace-roles-page",
        "/api/scoped/workspace-context",
        "/api/scoped/workspace-choices-page",
        "/api/scoped/check",
        "/api/scoped/account-admin/changes",
        "/api/scoped/kubernetes/register",
        "/api/scoped/role-policy-preview",
        "/api/scoped/changes"
    ];
    routes.iter().find(|&&route| path == route).map_or(Route::unmatched(), |route| Route::named(route))
}

fn serve_at(addr:SocketAddr,registry:&str,origin:String,host:String,dev_console:bool,
    sync_token:Option<String>,bridge:Option<ConsoleBridge>)->Result<(),String>{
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
    startup.phase("mysql_schema");
    let (view,role_policy_audit,group_role_batch)=db.read_only(||{
        verify_schema(&db)?;
        let role_policy_audit=role_policy_audit::available(&db)?;
        let group_role_batch=grant_audit::supports_batch(&db)?;
        startup.phase("iam_snapshot");
        Ok::<_,String>((load(&db,&registry,&remote)?,role_policy_audit,group_role_batch))
    })?;
    eprintln!("{}",json!({"event":"role_policy_audit_status","service":"acloud-iam-server",
        "status":if role_policy_audit{"enabled"}else{"legacy_schema"}}));
    if view.users.is_empty(){return Err("initialize the ACloud administrator with tools/sql/acloud-iam/admin.sql first".into());}
    for &role in default_roles::PROVISIONING_ROLES{
        if view.role_policies.get(role).is_none_or(|policies|policies.is_empty()){
            return Err(format!("missing provisioning role policy: {role}; use IAM init.sql and Account iam-roles.sql"));
        }
    }
    drop(db);
    let (published,_)=tokio::sync::watch::channel(view.revision);
    let s=Arc::new(App{db:config,registry,live:ArcSwap::from_pointee(view),publisher:Mutex::new(()),origin,host,dev_console,sync_token,bridge,identity,lifecycle,dns_iam_token,kube_iam_token,remote,published,role_policy_audit,group_role_batch,
        auth:Mutex::new(HashMap::new()),fails:Mutex::new((Instant::now(),0)),passwords:tokio::sync::Semaphore::new(4)});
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
mod console_bridge_tests {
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
    fn code_is_state_bound_and_single_use_and_grant_dies_with_source() {
        let now=Instant::now();
        let key=[1;32];
        let mut auth=HashMap::from([(key,Session{user:"alice".into(),expires:now+Duration::from_secs(120)})]);
        let mut bridge=BridgeState::default();
        let code=bridge.issue(&auth,key,"right",now).unwrap();
        assert!(bridge.exchange(&auth,&code,"wrong",now).is_err());
        let grant=bridge.exchange(&auth,&code,"right",now).unwrap();
        assert!(bridge.exchange(&auth,&code,"right",now).is_err());
        assert_eq!(bridge.subject(&auth,&grant,now).unwrap(),"alice");
        let expiring=bridge.issue(&auth,key,"second",now).unwrap();
        assert!(bridge.exchange(&auth,&expiring,"second",now+BRIDGE_CODE_TTL).is_err());
        auth.remove(&key);
        assert!(bridge.subject(&auth,&grant,now+BRIDGE_CODE_TTL).is_err());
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
        Ok(Graph{catalog_index:catalog_page::Index::default(),revision:self.revision,scopes:self.scopes,
            users,
            login_ids:BTreeMap::new(),descriptions:BTreeMap::new(),account_owners:BTreeMap::new(),account_catalog_ids:BTreeSet::new(),group_codes:BTreeMap::new(),group_created:BTreeMap::new(),groups_by_code:BTreeMap::new(),not_resource_allows:BTreeSet::new(),resource_uniform_policies:BTreeSet::new(),disabled_accounts:BTreeMap::new(),personal_details:BTreeMap::new(),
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
