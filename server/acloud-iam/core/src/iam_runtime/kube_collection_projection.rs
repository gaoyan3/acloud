//! Compile the exact set allowed by identity policies for one Kubernetes
//! family in one authoritative owner scope. The plan consumes installed
//! rules, never resource rows. Product SQL evaluates the resulting terms.
use super::{AccessMode, Attributes, Effect, KeyKind, Pattern, Plan, Request, Rule, Snapshot, Value};
use crate::kube_names::{self, collection::{project, Family, Field, Selector}};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap,BTreeSet};

const ARN_ATTR: &str = "acloud:resourcearn";
const PROJECT_ATTR:&str="acloud:workspaceproject";
const MAX_RULES: usize = 8192;
pub(crate) const MAX_CHECKS: usize = 512;
pub(crate) const MAX_DOMAIN_OWNERS:usize=512;
pub(crate) const MAX_DOMAIN_SLOTS:usize=MAX_DOMAIN_OWNERS*6;
pub(crate) const MAX_RESPONSE_TERMS: usize = 4096;
const MAX_REQUEST_WORK: usize = 65536;

#[derive(Default)]
pub(crate) struct Budget(usize);
impl Budget {
    fn consume(&mut self,count:usize)->Result<(),()> {
        self.0=self.0.checked_add(count).ok_or(())?;
        if self.exhausted(){Err(())}else{Ok(())}
    }
    pub(crate) fn exhausted(&self)->bool{self.0>MAX_REQUEST_WORK}
}
const MAX_TERMS: usize = 1024;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all="snake_case", tag="kind", content="value", deny_unknown_fields)]
pub(crate) enum Term {
    Exact(String),
    Prefix(String),
}

impl From<Field<'_>> for Term {
    fn from(value: Field<'_>) -> Self {
        match value {
            Field::Exact(s) => Self::Exact(s.to_owned()),
            Field::Prefix(s) => Self::Prefix(s.to_owned()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Predicate {
    pub(crate) cluster: Option<Term>,
    pub(crate) namespace: Option<Term>,
    pub(crate) item: Option<Term>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleSet {
    // The complement of the union, not the union of complements.
    pub(crate) invert: bool,
    pub(crate) any: BTreeSet<Predicate>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Collection {
    pub(crate) allow: BTreeSet<RuleSet>,
    pub(crate) deny: BTreeSet<RuleSet>,
}

fn family(action: &str, resource_type: &str) -> Option<Family> {
    match (action, resource_type) {
        ("kubernetes:listclusters" | "kubernetes:updatecluster" | "kubernetes:deletecluster","cluster") => Some(Family::Cluster),
        ("kubernetes:listnodes" | "kubernetes:cordonnode" | "kubernetes:uncordonnode","node") => Some(Family::Node),
        ("kubernetes:listpods","pod") => Some(Family::Pod),
        _ => None,
    }
}

pub(super) fn relevant_rule(rule: &Rule) -> bool {
    let attrs=Attributes::new();
    ["kubernetes:listclusters","kubernetes:updatecluster","kubernetes:deletecluster",
     "kubernetes:listnodes","kubernetes:cordonnode","kubernetes:uncordonnode","kubernetes:listpods"]
        .into_iter().any(|action|rule.action.matches(action,&attrs)==Some(true))
}

fn representative(family: Family, arn: &str) -> bool {
    match family {
        Family::Cluster => arn.strip_prefix(kube_names::CLUSTER_PREFIX).is_some_and(kube_names::cluster_id),
        Family::Node => kube_names::cluster_of(arn,kube_names::Kind::Node).is_some(),
        Family::Pod => kube_names::cluster_of(arn,kube_names::Kind::Pod).is_some(),
    }
}

fn hit(family: Family, pattern: &Pattern) -> Selector<'_> {
    match pattern {
        Pattern::Exact(value) | Pattern::Simple(value,_) => project(family,value),
        Pattern::Template(_) => {
            let (anchor,_)=pattern.literal();
            if anchor.starts_with(kube_names::CLUSTER_PREFIX) || kube_names::CLUSTER_PREFIX.starts_with(anchor) {
                Selector::Unsupported
            } else {
                Selector::Empty
            }
        }
    }
}

struct ResourceProjection {
    set: RuleSet,
    unsupported: bool,
}

fn compile_resource(rule: &Rule, family: Family) -> Result<Option<ResourceProjection>, ()> {
    if rule.principal.is_some() { return Err(()); }
    let Some(selector)=&rule.resource else {return Err(());};
    let mut any=BTreeSet::new();
    let mut unsupported=false;
    for pattern in &selector.items {
        let hit=hit(family,pattern);
        match hit {
            Selector::Unsupported => unsupported=true,
            Selector::Empty => {},
            Selector::Fields{cluster,namespace,item}=>{
                if cluster.is_none()&&namespace.is_none()&&item.is_none() {
                    if selector.inverted {return Ok(None);}
                    any.clear();
                    any.insert(Predicate{cluster:None,namespace:None,item:None});
                    unsupported=false;
                    break;
                }
                any.insert(Predicate{cluster:cluster.map(Into::into),namespace:namespace.map(Into::into),item:item.map(Into::into)});
            }
        }
    }
    if any.is_empty() && !selector.inverted && !unsupported {return Ok(None);}
    Ok(Some(ResourceProjection {set:RuleSet{invert:selector.inverted,any},unsupported}))
}

fn project_conditions(rule:&Rule,attrs:&Attributes,projection:&ResourceProjection)->Result<bool,()> {
    // A condition that is definitively false for the entire collection can
    // suppress even a selector that we cannot express. For the other
    // conditions, never treat unknown or row-dependent values as false.
    let mut unknown=false;
    let mut memo=super::aws::TypedMemo::default();
    let mut checks=0;
    for clause in rule.conditions.iter() {
        if clause.reads_key(ARN_ATTR) {unknown=true;continue;}
        match clause.eval_counted(attrs,&mut memo,&mut checks) {
            Some(false)=>return Ok(false),
            Some(true)=>{},
            None=>unknown=true,
        }
    }
    if projection.unsupported||unknown {return Err(());}
    Ok(true)
}

// Stores only attribute-independent selector compilation for the current
// immutable snapshot and request. Never reuses a final authorization result.
pub(crate) struct Compiler<'a> {
    snapshot: &'a Snapshot,
    static_rules: [BTreeMap<usize,Result<Option<ResourceProjection>,()>>;3],
}
impl<'a> Compiler<'a> {
    pub(crate) fn new(snapshot:&'a Snapshot)->Self {
        Self{snapshot,static_rules:Default::default()}
    }
    fn compile(&mut self,rule:&Rule,attrs:&Attributes,family:Family)->Result<Option<RuleSet>,()> {
        let fresh=|| {
            let Some(projection)=compile_resource(rule,family)? else{return Ok(None);};
            Ok(project_conditions(rule,attrs,&projection)?.then_some(projection.set))
        };
        let items=rule.resource.as_ref().map_or(0,|s|s.items.len());
        // One literal (often "*") is cheaper to project than to cache
        // for conditional rules. Keep the existing unconditional cache.
        if items>32 || (!rule.conditions.is_empty() && items<4) {return fresh();}
        let index=match family{Family::Cluster=>0,Family::Node=>1,Family::Pod=>2};
        let cache=&mut self.static_rules[index];
        // All rules come from the same borrowed immutable Snapshot. An address
        // is only an identity key, never dereferenced or stored beyond the request.
        let key=rule as *const Rule as usize;
        if let Some(compiled)=cache.get(&key){
            let Some(projection)=compiled.as_ref().map_err(|_|())?.as_ref() else{return Ok(None);};
            return Ok(project_conditions(rule,attrs,projection)?.then(||projection.set.clone()));
        }
        if cache.len()>=128 || rule.resource.is_none(){return fresh();}
        let compiled=compile_resource(rule,family);
        let result=match &compiled {
            Ok(Some(projection))=>project_conditions(rule,attrs,projection).map(|allow|allow.then(||projection.set.clone())),
            Ok(None)=>Ok(None),
            Err(())=>Err(()),
        };
        cache.insert(key,compiled);
        result
    }
}
#[cfg(test)]
fn allow_plan(plan:&Plan<'_>,budget:&mut Budget)->Result<Collection,()>{
    project_plan(plan,budget,&mut Compiler::new(plan.snapshot))
}
pub(crate) fn project_plan(plan: &Plan<'_>,budget:&mut Budget,compiler:&mut Compiler<'_>) -> Result<Collection, ()> {
    project_plan_checked(plan,budget,compiler,None)
}

/// This is not permission to share across callers or attachments. It only
/// proves invariance with respect to the project attribute at this exact
/// installed snapshot, for a request shape identical in every other field.
#[cfg(test)]
fn project_invariance_probe(plan:&Plan<'_>,budget:&mut Budget,compiler:&mut Compiler<'_>)->Result<(Collection,bool),()> {
    let mut invariant=true;
    let collection=project_plan_checked(plan,budget,compiler,Some(&mut invariant))?;
    Ok((collection,invariant))
}

pub(crate) fn valid_project_domain(ids:&[String])->bool{
    (2..=MAX_DOMAIN_OWNERS).contains(&ids.len())
        &&ids.iter().all(|id| matches!(id.len(),16|18)
            &&id.as_bytes()[0]!=b'0'&&id.bytes().all(|b|b.is_ascii_digit()))
        &&ids.windows(2).all(|pair|pair[0]<pair[1])
}

pub(crate) enum DomainProjection { Shared(Option<Collection>), Exact(Vec<Option<Collection>>) }

#[derive(Debug,PartialEq,Eq)]
pub(crate) enum DomainProjectionFailure { Invalid, CheckLimit }

/// All other request fields are fixed. Compile once only when the
/// installed policy proves independence from the substituted project.
/// Per-project work is otherwise charged against the original check budget.
pub(crate) fn project_domain(snapshot:&Snapshot,request:&mut Request,revision:u64,ids:&[String],
    budget:&mut Budget,compiler:&mut Compiler<'_>,checks_used:&mut usize)->Result<DomainProjection,DomainProjectionFailure>{
    if !valid_project_domain(ids){return Err(DomainProjectionFailure::Invalid);}
    let [target]=request.checks.as_mut_slice() else{return Err(DomainProjectionFailure::Invalid);};
    if target.attributes.get(PROJECT_ATTR)!=Some(&Value::Text(ids[0].clone())){return Err(DomainProjectionFailure::Invalid);}
    let mut invariant=true;
    let prepared=snapshot.prepare_scoped_at(request,revision).map_err(|_|DomainProjectionFailure::Invalid)?;
    let first=project_plan_checked(&prepared,budget,compiler,Some(&mut invariant)).ok();
    if invariant {return Ok(DomainProjection::Shared(first));}
    // The caller already charged the representative once.
    *checks_used=checks_used.checked_add(ids.len()-1).ok_or(DomainProjectionFailure::CheckLimit)?;
    if *checks_used>MAX_CHECKS{return Err(DomainProjectionFailure::CheckLimit);}
    let mut result=Vec::with_capacity(ids.len());
    result.push(first);
    for id in &ids[1..]{
        request.checks[0].attributes.insert(PROJECT_ATTR.into(),Value::Text(id.clone()));
        let prepared=snapshot.prepare_scoped_at(request,revision).map_err(|_|DomainProjectionFailure::Invalid)?;
        result.push(project_plan(&prepared,budget,compiler).ok());
    }
    Ok(DomainProjection::Exact(result))
}

fn project_plan_checked(plan: &Plan<'_>,budget:&mut Budget,compiler:&mut Compiler<'_>,
                        mut project_invariant:Option<&mut bool>) -> Result<Collection, ()> {
    if !std::ptr::eq(plan.snapshot,compiler.snapshot){return Err(());}
    let [target]=plan.tuples.as_slice() else{return Err(());};
    let t=target.tuple;
    let family=family(&t.action,&t.resource_type).ok_or(())?;
    if plan.overlay.is_some()||target.mode!=AccessMode::Union
        ||t.resource_account.as_ref().is_some_and(|account|Some(account)!=plan.caller.account.as_ref())
        || !plan.caller.kind.iam() || !representative(family,&t.resource)
        || !matches!(target.attrs.get(ARN_ATTR),Some(Value::Text(arn)) if arn==&t.resource) {
        return Err(());
    }
    // An action catalog can constrain its ARN family. A single valid
    // placeholder never authorizes other IDs outside that registry pattern.
    let registry=plan.snapshot.actions.get(&t.action).and_then(|action|action.resource_types.get(&t.resource_type)).ok_or(())?;
    if !matches!(hit(family,registry),Selector::Fields{cluster:None,namespace:None,item:None}) {return Err(());}
    let mut result=Collection::default();
    let mut visited=0;
    let mut terms=0;
    for group in &target.groups {
        if group.kind!=KeyKind::Identity||!group.pages.is_empty() {return Err(());}
        for page in group.sources(plan.snapshot) {
            let index=page.owner.kube_collection_rules.as_ref().ok_or(())?;
            let Some(ids)=index.get(group.scope) else{continue;};
            budget.consume(ids.len())?;
            visited+=ids.len();
            if visited>MAX_RULES {return Err(());}
            for &id in ids {
                let rule=&page.owner.rules[id];
                let reads_project=|pattern:&Pattern|matches!(pattern,Pattern::Template(template) if template.reads_key(PROJECT_ATTR));
                if let Some(independent)=project_invariant.as_deref_mut().filter(|value|**value){
                    // An action selector itself might change under a
                    // different project, even if it does not match here.
                    *independent=!rule.action.items.iter().any(reads_project);
                }
                if rule.action.matches(&t.action,&target.attrs)!=Some(true) {continue;}
                if let Some(independent)=project_invariant.as_deref_mut().filter(|value|**value){
                    // Conditions on a statically nonmatching action cannot
                    // affect this projection (e.g. ListNodes vs CordonNode).
                    *independent=!rule.resource.iter().flat_map(|selector|&selector.items).any(reads_project)
                        &&!rule.conditions.iter().any(|clause|clause.reads_key(PROJECT_ATTR));
                }
                let work=1+rule.resource.as_ref().map_or(0,|ss|ss.items.len())+rule.conditions.len();
                budget.consume(work)?;
                terms+=work;
                if terms>MAX_TERMS {return Err(());}
                let Some(set)=compiler.compile(rule,&target.attrs,family)? else{continue;};
                match rule.effect {
                    Effect::Allow=>result.allow.insert(set),
                    Effect::Deny=>result.deny.insert(set),
                };
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iam_runtime::{Decision, Request, Snapshot};
    use serde_json::{json, Value as JsonValue};

    const ACCOUNT: &str = "100000000000";
    const PROJECT: &str = "1000000000000000";
    const PODS: &str = "kubernetes:ListPods";
    const NODES: &str = "kubernetes:ListNodes";

    fn request(action:&str, resource_type:&str, arn:&str, scopes:&[&str]) -> Request {
        serde_json::from_value(json!({"action":action,"caller":{
            "kind":"user","id":format!("arn:aws:iam::{ACCOUNT}:user/fixture-user"),
            "account":ACCOUNT,"identity_scopes":scopes
        },"checks":[{"action":action,"resource":arn,"resource_type":resource_type,
            "resource_account":ACCOUNT,"attributes":{"acloud:resourcearn":arn,"acloud:workspaceproject":PROJECT}
        }]})).unwrap()
    }

    fn snapshot(documents:&[(&str,JsonValue)], sharded:bool) -> Snapshot {
        let header=json!({"revision":1,"actions":{
            PODS:{"resource_types":{"pod":"arn:acloud:kubernetes:::cluster/*/namespace/*/pod/*"},"required_types":["pod"]},
            NODES:{"resource_types":{"node":"arn:acloud:kubernetes:::cluster/*/node/*"},"required_types":["node"]}
        }});
        let policies=documents.iter().map(|(k,v)|(k.to_string(),v.to_string())).collect();
        if sharded {Snapshot::load_scoped_sharded(header,&policies,None).unwrap()}
        else {Snapshot::load_scoped(header,&policies).unwrap()}
    }

    fn admits(plan:&Collection, cluster:&str, ns:&str, item:&str)->bool {
        let satisfied=|s:&RuleSet|{
            let same=|t:Option<&Term>,value:&str|t.is_none_or(|t|match t {
                Term::Exact(id)=>id==value,Term::Prefix(id)=>value.starts_with(id)
            });
            s.any.iter().any(|p|same(p.cluster.as_ref(),cluster)
                &&same(p.namespace.as_ref(),ns)&&same(p.item.as_ref(),item)) != s.invert
        };
        plan.allow.iter().any(satisfied)&&!plan.deny.iter().any(satisfied)
    }

    #[test]
    fn cold_and_sharded_plans_agree_with_exact_list_decisions() {
        let prefix=kube_names::CLUSTER_PREFIX;
        let custom=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":PODS,"Resource":format!("{prefix}alpha/namespace/*/pod/*"),
             "Condition":{"StringEquals":{"acloud:workspaceproject":PROJECT}}},
            {"Effect":"Deny","Action":PODS,"Resource":format!("{prefix}alpha/namespace/secret/pod/*")},
            {"Effect":"Allow","Action":NODES,"NotResource":format!("{prefix}beta/node/*")},
            {"Effect":"Deny","Action":NODES,"Resource":format!("{prefix}alpha/node/hidden-*")},
            {"Effect":"Deny","Action":NODES,"Resource":"*",
             "Condition":{"StringEquals":{"acloud:workspaceproject":"wrong"}}}
        ]});
        let sibling=json!({"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":[PODS,NODES],"Resource":"*"}]});
        for sharded in [false,true] {
            let snapshot=snapshot(&[("custom",custom.clone()),("not-attached",sibling.clone())],sharded);
            for (action,family,representative) in [(PODS,"pod",kube_names::pod_arn("seed","default","zero")),
                (NODES,"node",kube_names::node_arn("seed","zero"))] {
                let mut fixture=request(action,family,&representative,&["custom"]);
                let plan=allow_plan(&snapshot.prepare_scoped_at(&mut fixture,1).unwrap(),&mut Budget::default()).unwrap();
                for cluster in ["alpha","alpha-foo","beta"] {
                    for ns in ["default","secret","node"] {
                        for item in ["ok","hidden-1","hidden","zero"] {
                            let arn=if family=="pod" {kube_names::pod_arn(cluster,ns,item)}
                                else {kube_names::node_arn(cluster,item)};
                            let mut q=request(action,family,&arn,&["custom"]);
                            let decision=snapshot.prepare_scoped_at(&mut q,1).unwrap().evaluate().decision;
                            assert_eq!(admits(&plan,cluster,ns,item),decision==Decision::Allow,"{arn}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn request_compiler_reuses_static_selectors_but_keeps_project_conditions_and_budgets() {
        let prefix=kube_names::CLUSTER_PREFIX;
        let documents=[("test",json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":[PODS,NODES],"Resource":format!("{prefix}fixture-00/*")},
            {"Effect":"Deny","Action":PODS,"Resource":["*",format!("{prefix}other-a/*"),
                format!("{prefix}other-b/*"),format!("{prefix}other-c/*")],
             "Condition":{"StringEquals":{"acloud:workspaceproject":PROJECT}}}
        ]}))];
        for sharded in [false,true]{
            let snap=snapshot(&documents,sharded);
            let different=snapshot(&documents,sharded);
            let mut compiler=Compiler::new(&snap);
            let mut expected_budget=Budget::default();
            let mut actual_budget=Budget::default();
            for i in 0..4 {
                for (action,kind,arn) in [
                    (PODS,"pod",kube_names::pod_arn("fixture-00","default","p1")),
                    (NODES,"node",kube_names::node_arn("fixture-00","n1"))
                ]{
                    let mut q=request(action,kind,&arn,&["test"]);
                    q.checks[0].attributes.insert("acloud:workspaceproject".into(),
                        Value::Text(format!("{}",1000000000000000u64+(i%2))));
                    let plan=snap.prepare_scoped_at(&mut q,1).unwrap();
                    let baseline=allow_plan(&plan,&mut expected_budget).unwrap();
                    let actual=project_plan(&plan,&mut actual_budget,&mut compiler).unwrap();
                    assert_eq!(baseline,actual);
                    assert_eq!(admits(&actual,"fixture-00","default",if kind=="pod"{"p1"}else{"n1"}),
                        action!=PODS||i%2==1);
                }
            }
            assert_eq!(actual_budget.0,expected_budget.0);
            assert_eq!(compiler.static_rules[1].len(),1);
            assert_eq!(compiler.static_rules[2].len(),2);
            let mut q=request(PODS,"pod",&kube_names::pod_arn("fixture-00","default","p1"),&["test"]);
            let different_plan=different.prepare_scoped_at(&mut q,1).unwrap();
            assert!(project_plan(&different_plan,&mut actual_budget,&mut compiler).is_err());
        }
    }

    #[test]
    fn workspace_invariance_requires_snapshot_proof_not_matching_request_shape() {
        let permit=json!({"Effect":"Allow","Action":[PODS,NODES],"Resource":"*"});
        let static_deny=json!({"Effect":"Deny","Action":PODS,"Resource":
            kube_names::pod_arn("alpha","secret","*")});
        let dependent=vec![
            json!({"Effect":"Deny","Action":PODS,"Resource":"*",
                   "Condition":{"StringEquals":{"acloud:workspaceproject":PROJECT}}}),
            json!({"Effect":"Deny","Action":PODS,"Resource":"*",
                   "Condition":{"StringEquals":{"acloud:resourcearn":"${acloud:workspaceproject}"}}}),
        ];
        let mut kinds=vec![(static_deny,true)];
        kinds.extend(dependent.into_iter().map(|rule|(rule,false)));
        for sharded in [false,true]{
            for (rule,expect_invariant) in &kinds {
                let snap=snapshot(&[("test",json!({"Version":"2012-10-17","Statement":[permit.clone(),rule.clone()]}))],sharded);
                let mut out=Vec::new();
                let mut compiler=Compiler::new(&snap);
                for id in [PROJECT,"1000000000000001"] {
                    let mut request=request(PODS,"pod",&kube_names::pod_arn("alpha","default","seed"),&["test"]);
                    request.checks[0].attributes.insert("acloud:workspaceproject".into(),Value::Text(id.into()));
                    let plan=snap.prepare_scoped_at(&mut request,1).unwrap();
                    let probe=project_invariance_probe(&plan,&mut Budget::default(),&mut compiler);
                    if rule.to_string().contains("acloud:resourcearn") {
                        assert!(probe.is_err(),"row-dependent condition must not compile to a shared plan");
                        continue;
                    }
                    let (collection,invariant)=probe.unwrap();
                    assert_eq!(invariant,*expect_invariant);
                    assert_eq!(collection,allow_plan(&plan,&mut Budget::default()).unwrap());
                    out.push(collection);
                }
                if !out.is_empty() { assert_eq!(out[0]==out[1],*expect_invariant); }
            }
        }
    }

    #[test]
    fn compact_project_domain_reuses_only_proven_rules_and_charges_exact_fallback() {
        let second="1000000000000001";
        let ids=vec![PROJECT.to_string(),second.to_string()];
        let pod=kube_names::pod_arn("alpha","default","seed");
        let allow=json!({"Effect":"Allow","Action":PODS,"Resource":"*"});
        let deny=json!({"Effect":"Deny","Action":PODS,"Resource":"*",
            "Condition":{"StringEquals":{"acloud:workspaceproject":PROJECT}}});
        for sharded in [false,true]{
            let snap=snapshot(&[("shared",json!({"Version":"2012-10-17","Statement":[allow.clone()]})),
                ("conditional",json!({"Version":"2012-10-17","Statement":[allow.clone(),deny.clone()]}))],sharded);
            let mut compiler=Compiler::new(&snap);
            let mut used=MAX_CHECKS;
            let mut first=request(PODS,"pod",&pod,&["shared"]);
            match project_domain(&snap,&mut first,1,&ids,&mut Budget::default(),&mut compiler,&mut used).unwrap(){
                DomainProjection::Shared(Some(plan))=>assert!(admits(&plan,"alpha","default","seed")),
                _=>panic!("static authorization must be shareable"),
            }
            assert_eq!(used,MAX_CHECKS);
            let mut first=request(PODS,"pod",&pod,&["conditional"]);
            assert!(matches!(project_domain(&snap,&mut first,1,&ids,&mut Budget::default(),&mut compiler,&mut used),
                Err(DomainProjectionFailure::CheckLimit)));
            used=1;
            match project_domain(&snap,&mut first,1,&ids,&mut Budget::default(),&mut compiler,&mut used).unwrap(){
                DomainProjection::Exact(plans)=>{
                    assert!(!admits(plans[0].as_ref().unwrap(),"alpha","default","seed"));
                    assert!(admits(plans[1].as_ref().unwrap(),"alpha","default","seed"));
                }
                _=>panic!("project-specific Deny must stay exact"),
            }
            assert_eq!(used,2);
            let mut node=request(NODES,"node",&kube_names::node_arn("alpha","n1"),&["conditional"]);
            let mut empty_budget=MAX_CHECKS;
            // A project-dependent Pod action cannot force Node expansion.
            assert!(matches!(project_domain(&snap,&mut node,1,&ids,&mut Budget::default(),&mut compiler,&mut empty_budget),
                Ok(DomainProjection::Shared(Some(_)))));
            assert_eq!(empty_budget,MAX_CHECKS);
            let mut wrong=request(PODS,"pod",&pod,&["conditional"]);
            wrong.checks[0].attributes.insert(PROJECT_ATTR.into(),Value::Text(second.into()));
            assert!(matches!(project_domain(&snap,&mut wrong,1,&ids,&mut Budget::default(),&mut compiler,&mut used),
                Err(DomainProjectionFailure::Invalid)));
        }
    }

    #[test]
    fn unsupported_or_unknown_rule_does_not_widen_a_plan() {
        let prefix=kube_names::CLUSTER_PREFIX;
        for bad in [
            json!({"Effect":"Deny","Action":PODS,"Resource":format!("{prefix}*/namespace/??/pod/*")}),
            json!({"Effect":"Deny","Action":PODS,"Resource":"*",
                "Condition":{"ArnLike":{"acloud:resourcearn":format!("{prefix}alpha/*")}}}),
            json!({"Effect":"Allow","Action":PODS,"Resource":"*",
                "Condition":{"StringEquals":{"acloud:workspaceproject":"${acloud:unavailable}"}}}),
        ]{
            let snap=snapshot(&[("test",json!({"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":PODS,"Resource":"*"},bad
            ]}))],true);
            let mut q=request(PODS,"pod",&kube_names::pod_arn("alpha","test","p1"),&["test"]);
            assert!(allow_plan(&snap.prepare_scoped_at(&mut q,1).unwrap(),&mut Budget::default()).is_err());
        }
    }
}
