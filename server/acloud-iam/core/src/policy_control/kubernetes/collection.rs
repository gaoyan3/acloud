//! Translate bounded, typed IAM directory permissions into MySQL predicates.
//! Column identifiers come exclusively from the resource family below.
use super::{bin, conflict, cookie, forbidden, lifecycle, unavailable, App, Error, R, Target, Workspace};
use axum::http::{header, HeaderMap, StatusCode};
use serde_json::json;
use crate::{iam_runtime::kube_collection_projection::{Collection, Predicate, RuleSet, Term, MAX_CHECKS, MAX_RESPONSE_TERMS},kube_names};
use serde::{Deserialize,Serialize};
use std::collections::{BTreeMap,BTreeSet};

#[derive(Clone,Copy)]
pub(super) enum Family { Cluster, Node, Pod }

impl Family {
    fn wire(self)->&'static str{
        match self{Self::Cluster=>"cluster",Self::Node=>"node",Self::Pod=>"pod"}
    }

    fn action_count(self)->usize {
        match self {Self::Cluster|Self::Node=>3,Self::Pod=>1}
    }
    fn columns(self)->[Option<(&'static str,fn(&str)->bool)>;3] {
        let cluster=Some((match self {
            Self::Cluster=>"SUBSTRING(CAST(d.arn AS BINARY),33)",
            _=>"CAST(i.cluster_id AS BINARY)",
        },kube_names::cluster_id as fn(&str)->bool));
        match self {
            Self::Cluster=>[cluster,None,None],
            Self::Node=>[cluster,None,Some(("CAST(i.node_id AS BINARY)",kube_names::item_id))],
            Self::Pod=>[cluster,Some(("CAST(i.namespace AS BINARY)",kube_names::namespace)),
                Some(("CAST(i.pod_id AS BINARY)",kube_names::item_id))],
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    actor:String,
    revision:u64,
    owners:Vec<Owner>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    scope:String,
    scope_owner:String,
    actions:Vec<Option<Vec<Collection>>>,
}

fn or(sql:Vec<String>)->String{
    if sql.is_empty(){"0".into()}else{format!("({})",sql.join(" OR "))}
}

fn row_term(sql:&str,valid:fn(&str)->bool,term:&Term)->R<String>{
    Ok(match term {
        Term::Exact(value) if valid(value)=>format!("{sql}={}",bin(value)),
        Term::Prefix(prefix) if !prefix.is_empty()&&(valid(prefix)||valid(&format!("{prefix}a")))=>{
            let mut ceiling=prefix.as_bytes().to_vec();
            let last=ceiling.last_mut().ok_or_else(unavailable)?;
            *last=last.checked_add(1).ok_or_else(unavailable)?;
            format!("({sql}>={} AND {sql}<{})",bin(prefix),bin(ceiling))
        },
        _=>return Err(unavailable()),
    })
}

fn predicate(family:Family,p:&Predicate)->R<String>{
    let fields=[p.cluster.as_ref(),p.namespace.as_ref(),p.item.as_ref()];
    let mut clauses=Vec::new();
    for (field,col) in fields.into_iter().zip(family.columns()){
        if let Some(term)=field{
            let (sql,valid)=col.ok_or_else(unavailable)?;
            clauses.push(row_term(sql,valid,term)?);
        }
    }
    Ok(if clauses.is_empty(){"1".into()}else{format!("({})",clauses.join(" AND "))})
}

fn rule(family:Family,r:&RuleSet)->R<String>{
    let alternatives=or(r.any.iter().map(|p|predicate(family,p)).collect::<R<_>>()?);
    Ok(if r.invert{format!("NOT ({alternatives})")}else{alternatives})
}

fn policy(family:Family,p:&Collection)->R<String>{
    let allows=or(p.allow.iter().map(|r|rule(family,r)).collect::<R<_>>()?);
    let denies=or(p.deny.iter().map(|r|rule(family,r)).collect::<R<_>>()?);
    Ok(format!("({allows} AND NOT ({denies}))"))
}

impl Plan {
    fn predicates(&self,scope:&str,family:Family)->R<Vec<String>>{
        if self.revision==0||self.actor.is_empty()||self.owners.len()>MAX_CHECKS{return Err(unavailable());}
        let count=family.action_count();
        let mut out:Vec<BTreeMap<String,Vec<(&str,&str)>>>=vec![BTreeMap::new();count];
        let mut seen=BTreeSet::new();
        let workspace_depth=scope.split('/').count();
        let mut terms=0;
        for owner in &self.owners{
            let parts:Vec<_>=owner.scope.split('/').collect();
            let valid_scope=owner.scope==scope||workspace_depth==2
                &&parts.len()==3&&owner.scope.rsplit_once('/').is_some_and(|(parent,_)|parent==scope);
            if !valid_scope||!seen.insert(&owner.scope)||owner.actions.len()!=count
                ||!lifecycle::valid_scope_owner(&owner.scope,&owner.scope_owner){
                return Err(unavailable());
            }
            if owner.actions[0].is_none(){return Err(unavailable());}
            for (policies,logical) in owner.actions.iter().zip(&mut out){
                let Some(bases)=policies.as_ref() else{continue;};
                if !(1..=2).contains(&bases.len()){return Err(unavailable());}
                for p in bases{
                    terms+=p.allow.iter().chain(&p.deny).map(|rule|1+rule.any.len()).sum::<usize>();
                    if terms>MAX_RESPONSE_TERMS{return Err(unavailable());}
                }
                let checks=bases.iter().map(|p|policy(family,p)).collect::<R<Vec<_>>>()?;
                // Reuse only an identical SQL predicate for this action. Keep both
                // scope and its canonical owner paired, and charge the original
                // Policy term budget before grouping.
                logical.entry(checks.join(" AND ")).or_default()
                    .push((&owner.scope,&owner.scope_owner));
            }
        }
        let out=out.into_iter().map(|groups|or(groups.into_iter().map(|(filter,owners)|{
            let range=if let [(scope,owner)]=owners.as_slice(){
                format!("d.scope={} AND d.scope_owner={}",bin(scope),bin(owner))
            }else{
                let tuples=owners.into_iter().map(|(scope,owner)|format!("({},{})",bin(scope),bin(owner)))
                    .collect::<Vec<_>>().join(",");
                format!("(d.scope,d.scope_owner) IN ({tuples})")
            };
            format!("({range} AND {filter})")
        }).collect())).collect::<Vec<_>>();
        if out.iter().map(String::len).sum::<usize>()>512*1024{return Err(unavailable());}
        Ok(out)
    }
}

#[derive(Serialize)]
pub(super) struct InventoryOwner { pub scope:String, pub scope_owner:String }

pub(super) enum Hint<'a> { Cluster(&'a Target), Inventory(&'a [InventoryOwner]) }

pub(super) async fn authorize(app:&App,headers:&HeaderMap,w:&Workspace,family:Family,hint:Option<Hint<'_>>)->R<(u64,Vec<String>)>{
    let endpoint=app.iam.join("collection").map_err(|_|unavailable())?;
    let mut query=json!({"scope":w.scope,"role":w.role,"kind":family.wire()});
    match hint {
        Some(Hint::Cluster(target))=>query["cluster_hint"]=json!(target),
        Some(Hint::Inventory(owners))=>query["inventory_owners"]=json!(owners),
        None=>{},
    }
    let response=app.http.post(endpoint).bearer_auth(&app.iam_token).header(header::COOKIE,cookie(headers)?.clone())
        .json(&query)
        .send().await.map_err(|_|unavailable())?;
    let plan:Plan=match response.status(){
        StatusCode::OK=>response.json().await.map_err(|_|unavailable())?,
        StatusCode::UNAUTHORIZED=>return Err(Error(StatusCode::UNAUTHORIZED,"请先登录")),
        StatusCode::FORBIDDEN=>return Err(forbidden()),
        StatusCode::CONFLICT=>return Err(conflict()),
        _=>return Err(unavailable()),
    };
    Ok((plan.revision,plan.predicates(&w.scope,family)?))
}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::json;

    #[test]
    fn many_owners_share_only_identical_per_action_predicates() {
        let allow=json!({"invert":false,"any":[{"cluster":{"kind":"exact","value":"common"},"namespace":null,"item":null}]});
        let deny=json!({"invert":false,"any":[{"cluster":null,"namespace":null,"item":{"kind":"exact","value":"private-node"}}]});
        let owners=(0..120).map(|i|json!({
            "scope":format!("a/lab/project-{i:03}"),"scope_owner":format!("{}",1000000000000000u64+i),
            "actions":[[{"allow":[allow],"deny":if i==0{vec![deny.clone()]}else{vec![]}}],null,null]
        })).collect::<Vec<_>>();
        let plan:Plan=serde_json::from_value(json!({"actor":"fixture","revision":1,"owners":owners})).unwrap();
        let sql=plan.predicates("a/lab",Family::Node).unwrap();
        assert_eq!(sql[0].matches("CAST(i.cluster_id AS BINARY)").count(),2);
        assert_eq!(sql[0].matches(&bin("private-node")).count(),1);
        assert!(sql[0].contains(&format!("d.scope={} AND d.scope_owner={}",bin("a/lab/project-000"),bin("1000000000000000"))));
        assert!(sql[0].contains(&format!("({},{})",bin("a/lab/project-119"),bin("1000000000000119"))));
        assert_eq!(sql[1..],["0","0"]);
    }

    #[test]
    fn scoped_prefix_denies_lower_to_binary_sql_and_cannot_change_owners(){
        let granted=json!({"invert":false,"any":[{"cluster":{"kind":"exact","value":"dev"},"namespace":null,"item":null}]});
        let denied=json!({"invert":false,"any":[{"cluster":null,"namespace":null,"item":{"kind":"prefix","value":"hidden-"}}]});
        let plan:Plan=serde_json::from_value(json!({"actor":"fixture","revision":1,"owners":[{
            "scope":"a/lab/demo","scope_owner":"1000000000000000",
            "actions":[[{"allow":[granted],"deny":[denied]}],null,null]
        }]})).unwrap();
        let sql=plan.predicates("a/lab",Family::Node).unwrap();
        assert!(sql[0].contains(&format!("d.scope_owner={}",bin("1000000000000000"))));
        assert!(sql[0].contains(&format!("CAST(i.node_id AS BINARY)>={} AND CAST(i.node_id AS BINARY)<{}",bin("hidden-"),bin("hidden."))));
        assert_eq!(sql[1..],["0","0"]);
        assert!(plan.predicates("a/other",Family::Node).is_err());
        assert!(plan.predicates("a/lab",Family::Pod).is_err());
        assert!(plan.predicates("a/lab",Family::Cluster).is_err());
    }
}
