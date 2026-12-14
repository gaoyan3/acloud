//! Resource selector proof for one DNS collection of immutable child IDs.
//! This is a pure grammar projection. It does not grant collection access or
//! accept an identity, SQL expression, or set of returned database rows.

use super::{Attributes, Effect, EvalMemo, KeyKind, Pattern, Patterns, Plan, Rule, Subject, Value, WorkStats};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const ID_LEN: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag="kind",content="ids",rename_all="snake_case",deny_unknown_fields)]
pub(crate) enum Coverage {
    Disjoint,
    Finite(BTreeSet<String>),
    Whole,
    Unsupported,
}

fn hex_prefix(value: &str) -> bool {
    value.len() <= ID_LEN && value.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn finite(id: &str) -> Coverage {
    Coverage::Finite(BTreeSet::from([id.to_owned()]))
}

/// Positional grammar: every valid target is exactly `prefix + 32 lowercase
/// hex bytes`. Callers may only construct this prefix from a confirmed DNS
/// workspace and, for records, its one confirmed parent zone.
fn hits(pattern: &Pattern, prefix: &str) -> Coverage {
    let (anchor, _) = pattern.literal();
    match pattern {
        Pattern::Exact(value) => value.strip_prefix(prefix)
            .filter(|id|id.len() == ID_LEN && hex_prefix(id))
            .map_or(Coverage::Disjoint, finite),
        Pattern::Simple(value, n) if &value[*n..] == "*" => {
            if prefix.starts_with(anchor) {
                Coverage::Whole
            } else if let Some(remaining) = anchor.strip_prefix(prefix).filter(|tail|hex_prefix(tail)) {
                if remaining.len() == ID_LEN { finite(remaining) } else { Coverage::Unsupported }
            } else {
                Coverage::Disjoint
            }
        }
        _ => {
            // The engine checks the literal anchor before attempting glob or
            // variable matching. A disjoint anchor cannot match any child.
            if prefix.starts_with(anchor) || anchor.strip_prefix(prefix).is_some_and(hex_prefix) {
                Coverage::Unsupported
            } else {
                Coverage::Disjoint
            }
        }
    }
}

pub(super) fn project(selector: &Patterns, prefix: &str) -> Coverage {
    if !prefix.ends_with('/') || !prefix.is_ascii() {
        return Coverage::Unsupported;
    }
    let mut finite = BTreeSet::new();
    let mut unsupported = false;
    let mut whole = false;
    for pattern in &selector.items {
        match hits(pattern, prefix) {
            Coverage::Whole => { whole = true; break; }
            Coverage::Finite(ids) => finite.extend(ids),
            Coverage::Unsupported => unsupported = true,
            Coverage::Disjoint => {}
        }
    }
    if whole {
        return if selector.inverted { Coverage::Disjoint } else { Coverage::Whole };
    }
    if unsupported || (selector.inverted && !finite.is_empty()) {
        // In particular, NotResource can deny every remaining row. Never
        // misrepresent a complement or unsupported glob by an empty deny set.
        return Coverage::Unsupported;
    }
    if finite.is_empty() {
        if selector.inverted { Coverage::Whole } else { Coverage::Disjoint }
    } else {
        Coverage::Finite(finite)
    }
}

const ARN_ATTR: &str = "acloud:resourcearn";
const ZERO_ID: &str = "00000000000000000000000000000000";
const MAX_EXCLUSIONS: usize = 1024;
const MAX_RULES: usize = 8192;
const MAX_TERMS: usize = 16_384;

pub(super) fn relevant_rule(rule:&Rule)->bool {
    let attrs=Attributes::new(); // Compiled action patterns never substitute context variables.
    ["dns:listzones","dns:listrecords"].into_iter()
        .any(|action|rule.action.matches(action,&attrs)!=Some(false))
}


fn family(action: &str, parent: &str) -> Option<String> {
    let (account,tail) = parent.strip_prefix("arn:acloud:dns::")?.split_once(":scope/")?;
    if account.len()!=12 || !account.bytes().all(|b|b.is_ascii_digit()) { return None; }
    let parts: Vec<_> = tail.split('/').collect();
    let [kind,owner,more @ ..]=parts.as_slice() else {return None;};
    let width=match *kind {"account"=>12,"project"=>16,_=>return None};
    if owner.len()!=width || !owner.bytes().all(|b|b.is_ascii_digit()) {return None;}
    match (action,more) {
        ("dns:listzones",[])=>Some(format!("{parent}/zone/")),
        ("dns:listrecords",["zone",id]) if id.len()==ID_LEN&&hex_prefix(id)=>Some(format!("{parent}/record/")),
        _=>None,
    }
}

/// Compute denied child IDs from attached policy statements, not from rows
/// in a database. This is deliberately not an authorization decision: the
/// caller must also require the collection verdict from the same snapshot.
pub(crate) fn deny_plan(plan:&Plan<'_>)->Coverage {
    let [target] = plan.tuples.as_slice() else {return Coverage::Unsupported;};
    let t=target.tuple;
    if plan.overlay.is_some() || t.resource_type!="dns-scope"
        || !matches!(target.attrs.get(ARN_ATTR),Some(Value::Text(arn)) if arn==&t.resource) {
        return Coverage::Unsupported;
    }
    let Some(prefix)=family(&t.action,&t.resource) else {return Coverage::Unsupported;};
    let mut excluded=BTreeSet::new();
    let mut deny_unsupported=false;
    let mut uncertainty=BTreeSet::new();
    let mut definite_allows=BTreeSet::new();
    let mut allow_unsupported=false;
    let mut uniform_allow=false;
    let mut visited=0;
    let mut terms=0;
    let subject=Subject{caller:plan.caller};
    for group in &target.groups {
        if group.kind!=KeyKind::Identity || !group.pages.is_empty(){
            return Coverage::Unsupported;
        }
        for page in group.sources(plan.snapshot) {
            let Some(index)=&page.owner.dns_collection_rules else {
                return Coverage::Unsupported;
            };
            let Some(ids)=index.get(group.scope) else {continue;};
            visited+=ids.len();
            if visited>MAX_RULES {return Coverage::Unsupported;}
            for &id in ids {
                let rule=&page.owner.rules[id];
                if rule.action.matches(&t.action,&target.attrs)!=Some(true) {continue;}
                let is_deny=rule.effect==Effect::Deny;
                let Some(resource)=&rule.resource else {return Coverage::Unsupported;};
                terms+=resource.items.len();
                if terms>MAX_TERMS {return Coverage::Unsupported;}
                let coverage=project(resource,&prefix);
                let decision_at=|child:&str|{
                    let mut tuple=t.clone();
                    tuple.resource=format!("{prefix}{child}");
                    let mut attrs=target.attrs.clone();
                    attrs.insert(ARN_ATTR.into(),Value::Text(tuple.resource.clone()));
                    rule.applies(&subject,&tuple,&attrs,&mut EvalMemo::default(),None,&mut WorkStats::default()).0
                };
                match coverage {
                    Coverage::Disjoint=>{}
                    Coverage::Unsupported=>{
                        if is_deny {
                            deny_unsupported=true;
                        } else if !rule.conditions.is_empty() || resource.items.iter().any(|p|matches!(p,Pattern::Template(_))) {
                            // Static glob/exact matching on our ASCII child IDs
                            // is total. It is only uncertain Allow that can turn
                            // a normally admitted child into Indeterminate.
                            allow_unsupported=true;
                        }
                    }
                    Coverage::Whole=>{
                        if rule.conditions.iter().any(|clause|clause.reads_key(ARN_ATTR)) {
                            if is_deny{deny_unsupported=true;}else{allow_unsupported=true;}
                        } else {
                            match (is_deny,decision_at(ZERO_ID)) {
                                (true,Some(true))=>return Coverage::Whole,
                                (false,Some(true))=>uniform_allow=true,
                                (_,Some(false))=>{},
                                (true,None)=>deny_unsupported=true,
                                (false,None)=>allow_unsupported=true,
                            }
                        }
                    }
                    Coverage::Finite(ids)=>{
                        for id in ids {
                            match (is_deny,decision_at(&id)) {
                                (true,Some(true)|None)=>{excluded.insert(id);},
                                (false,None)=>{uncertainty.insert(id);},
                                (false,Some(true))=>{definite_allows.insert(id);},
                                (_,Some(false))=>{},
                            }
                            if excluded.len()>MAX_EXCLUSIONS {return Coverage::Unsupported;}
                        }
                    }
                }
            }
        }
    }
    if deny_unsupported || (!uniform_allow && allow_unsupported) {return Coverage::Unsupported;}
    if !uniform_allow{
        // When the container was allowed, an implicit child refusal is fine
        // under the DNS contract, but an indeterminate child is not. A known
        // Allow eliminates unknown Allow only for the same policy basis.
        excluded.extend(uncertainty.difference(&definite_allows).cloned());
    }
    if excluded.len()>MAX_EXCLUSIONS {Coverage::Unsupported}
    else if excluded.is_empty() {Coverage::Disjoint}
    else {Coverage::Finite(excluded)}
}

#[cfg(test)]
mod tests {
    use super::*;
    const ZONES: &str = "arn:acloud:dns::123456789012:scope/project/1234567890123456/zone/";
    const ONE: &str = "0123456789abcdef0123456789abcdef";
    const TWO: &str = "ffffffffffffffffffffffffffffffff";

    fn selector(values: &[&str], inverted: bool) -> Patterns {
        Patterns {
            items: values.iter().map(|v|Pattern::compile(v, false, true, true).unwrap()).collect(),
            inverted,
        }
    }

    #[test]
    fn exact_targets_and_anchored_families() {
        let target = format!("{ZONES}{ONE}");
        let other = target.replace("1234567890123456", "9300000000000001");
        let full = format!("{ZONES}*");
        let explicit_suffix = format!("{target}*");
        assert_eq!(project(&selector(&[&other], false), ZONES), Coverage::Disjoint);
        assert_eq!(project(&selector(&[&target,&other,&explicit_suffix], false), ZONES), finite(ONE));
        assert_eq!(project(&selector(&[&full], false), ZONES), Coverage::Whole);
        assert_eq!(project(&selector(&["*"], false), ZONES), Coverage::Whole);
        assert_eq!(project(&selector(&[&other], true), ZONES), Coverage::Whole);
        assert_eq!(project(&selector(&[&full], true), ZONES), Coverage::Disjoint);
        assert_eq!(project(&selector(&[&target], true), ZONES), Coverage::Unsupported);
    }

    #[test]
    fn unsupported_patterns_never_become_an_empty_deny_set() {
        for mask in [format!("{ZONES}0*"), format!("{ZONES}???*"), format!("{ZONES}${{test:record}}")] {
            assert_eq!(project(&selector(&[&mask], false), ZONES), Coverage::Unsupported);
            assert_eq!(project(&selector(&[&mask], true), ZONES), Coverage::Unsupported);
            assert_eq!(project(&selector(&[&mask,"*"], false), ZONES), Coverage::Whole);
        }
        let records = format!("{ZONES}{ONE}/record/");
        let sibling = format!("{ZONES}{TWO}/record/*");
        let whole = format!("{ZONES}{ONE}/*");
        let invalid = format!("{records}UPPER*");
        assert_eq!(project(&selector(&[&sibling,&invalid], false), &records), Coverage::Disjoint);
        assert_eq!(project(&selector(&[&whole], false), &records), Coverage::Whole);
    }

    #[test]
    fn every_claimed_projection_agrees_with_the_engine_on_sample_targets() {
        let samples: Vec<_> = [ONE.to_owned(), TWO.to_owned(), "0".repeat(32),"a".repeat(32)]
            .into_iter().map(|id|(format!("{ZONES}{id}"),id)).collect();
        let inputs = [format!("{ZONES}{ONE}"), format!("{ZONES}*"), format!("{ZONES}a*"),
            format!("{ZONES}{TWO}*"), format!("{ZONES}zz*"), "arn:acloud:dns::other:*".into(),"*".into()];
        for a in &inputs {
            for b in &inputs {
                for inverted in [true,false] {
                    let s=selector(&[a,b],inverted);
                    let proof=project(&s,ZONES);
                    for (arn,id) in &samples {
                        let covered=match &proof {
                            Coverage::Disjoint=>false,
                            Coverage::Whole=>true,
                            Coverage::Finite(ids)=>ids.contains(id),
                            Coverage::Unsupported=>continue,
                        };
                        assert_eq!(s.matches(arn,&Default::default()),Some(covered),"{a} OR {b} inverted={inverted} for {arn}");
                    }
                }
            }
        }
    }
    fn snapshot(policies:BTreeSet<(String,String)>,sharded:bool)->super::super::Snapshot {
        let header=serde_json::json!({"revision":1,"actions":{
            "dns:ListZones":{"resource_types":{"dns-scope":"arn:acloud:dns::*:scope/*"},"required_types":["dns-scope"]},
            "dns:ListRecords":{"resource_types":{"dns-scope":"arn:acloud:dns::*:scope/*"},"required_types":["dns-scope"]}
        }});
        let policies=policies.into_iter().collect();
        if sharded {
            super::super::Snapshot::load_scoped_sharded(header,&policies,None).unwrap()
        } else {
            super::super::Snapshot::load_scoped(header,&policies).unwrap()
        }
    }

    fn request(action:&str,arn:&str,scopes:&[&str])->super::super::Request {
        serde_json::from_value(serde_json::json!({"action":action,"caller":{
            "kind":"user","id":"arn:aws:iam::123456789012:user/dns-reader",
            "account":"123456789012","identity_scopes":scopes
        },"checks":[{
            "action":action,"resource":arn,"resource_type":"dns-scope","resource_account":"123456789012",
            "attributes":{"acloud:resourcearn":arn,"acloud:workspaceproject":"1234567890123456"}
        }]})).unwrap()
    }

    #[test]
    fn compiled_plan_keeps_conditioned_denies_and_ignores_sibling_policies() {
        use serde_json::json;
        let action="dns:ListZones";
        let parent=ZONES.strip_suffix("/zone/").unwrap();
        let one=format!("{ZONES}{ONE}");
        let two=format!("{ZONES}{TWO}");
        let base=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":action,"Resource":"*"},
            {"Effect":"Deny","Action":action,"Resource":one,"Condition":{"ArnEquals":{"acloud:resourcearn":one}}},
            {"Effect":"Deny","Action":action,"Resource":two,"Condition":{"StringEquals":{"acloud:workspaceproject":"other"}}},
            {"Effect":"Deny","Action":action,"Resource":format!("{ZONES}*"),"Condition":{"StringEquals":{"acloud:workspaceproject":"other"}}},
            {"Effect":"Deny","Action":"dns:ListRecords","Resource":"*"}
        ]});
        let sibling=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Deny","Action":action,"Resource":two}
        ]});
        for shards in [false,true] {
            let snap=snapshot(BTreeSet::from([("fixture".into(),base.to_string()),("unused".into(),sibling.to_string())]),shards);
            let mut q=request(action,parent,&["fixture"]);
            let p=snap.prepare_scoped_at(&mut q,1).unwrap();
            assert_eq!(p.evaluate().decision,super::super::Decision::Allow);
            assert_eq!(deny_plan(&p),finite(ONE));
            for (id,decision) in [(ONE,super::super::Decision::ExplicitDeny),(TWO,super::super::Decision::Allow)] {
                let mut exact=request(action,&format!("{ZONES}{id}"),&["fixture"]);
                assert_eq!(snap.prepare_scoped_at(&mut exact,1).unwrap().evaluate().decision,decision);
            }
        }
    }

    #[test]
    fn unsupported_conditioned_collection_stays_unsupported() {
        use serde_json::json;
        let action="dns:ListZones";
        let parent=ZONES.strip_suffix("/zone/").unwrap();
        let base=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":action,"Resource":"*"},
            {"Effect":"Deny","Action":action,"Resource":format!("{ZONES}*"),"Condition":{"ArnLike":{"acloud:resourcearn":format!("{ZONES}0*")}}}
        ]});
        let snap=snapshot(BTreeSet::from([("fixture".into(),base.to_string())]),false);
        let mut q=request(action,parent,&["fixture"]);
        let plan=snap.prepare_scoped_at(&mut q,1).unwrap();
        assert_eq!(plan.evaluate().decision,super::super::Decision::Allow);
        assert_eq!(deny_plan(&plan),Coverage::Unsupported);
        let mut exact=request(action,&format!("{ZONES}{ONE}"),&["fixture"]);
        assert_eq!(snap.prepare_scoped_at(&mut exact,1).unwrap().evaluate().decision,super::super::Decision::ExplicitDeny);
    }

    #[test]
    fn uncertain_child_allow_is_excluded_unless_that_basis_has_a_definite_allow() {
        use serde_json::json;
        let action="dns:ListZones";
        let parent=ZONES.strip_suffix("/zone/").unwrap();
        let child=format!("{ZONES}{ONE}");
        let base=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":action,"Resource":parent},
            {"Effect":"Allow","Action":action,"Resource":child,
             "Condition":{"StringEquals":{"acloud:resourcearn":"${acloud:missing-fixture-variable}"}}}
        ]});
        let wider=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":action,"Resource":format!("{ZONES}*")}
        ]});
        let snap=snapshot(BTreeSet::from([("maybe".into(),base.to_string()),("allow".into(),wider.to_string())]),true);
        for (scopes,expected,proof) in [
            (vec!["maybe"],super::super::Decision::Indeterminate,finite(ONE)),
            (vec!["maybe","allow"],super::super::Decision::Allow,Coverage::Disjoint)
        ]{
            let mut col=request(action,parent,&scopes);
            let plan=snap.prepare_scoped_at(&mut col,1).unwrap();
            assert_eq!(plan.evaluate().decision,super::super::Decision::Allow);
            assert_eq!(deny_plan(&plan),proof);
            let mut exact=request(action,&child,&scopes);
            assert_eq!(snap.prepare_scoped_at(&mut exact,1).unwrap().evaluate().decision,expected);
        }
    }

}
