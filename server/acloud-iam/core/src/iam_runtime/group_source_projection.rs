// Prototype: partition native Group IDs using policy-authored boundaries,
// not the returned group catalogue. Leaves represent exact string tests,
// internal nodes represent trailing-prefix tests.
use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::BTreeSet;
use serde::{Deserialize,Serialize};

const MAX_ID: usize = 48;
const MAX_NODES: usize = 4096;
pub(crate) const MAX_CHECKS:usize=128;
pub(crate) const MAX_LEAF_DOMAIN:usize=64;
pub(crate) const MAX_RESPONSE_NODES:usize=4096;
pub(crate) const MAX_REQUEST_WORK:usize=65_536;
const ALPHABET: &[u8] = b"-0123456789_abcdefghijklmnopqrstuvwxyz";

#[derive(Default, Debug)]
struct Node {
    children: BTreeMap<u8, Node>,
}
impl Node {
    fn insert(&mut self, leaf: &[u8], nodes: &mut usize) -> Result<(), ()> {
        let mut current = self;
        for &b in leaf {
            if !current.children.contains_key(&b) {
                *nodes += 1;
                if *nodes > MAX_NODES {
                    return Err(());
                }
            }
            current = current.children.entry(b).or_default();
        }
        Ok(())
    }
    #[cfg(test)]
    fn visit(&self, prefix: &mut Vec<u8>, output: &mut BTreeSet<String>) {
        if !prefix.is_empty() {
            output.insert(String::from_utf8(prefix.clone()).expect("canonical group id"));
        }
        if prefix.len() == MAX_ID {
            return;
        }
        // All strings leaving this node by an untracked edge have identical
        // memberships in every authored exact/prefix clause.
        if let Some(&b) = ALPHABET.iter().find(|b| !self.children.contains_key(b)) {
            prefix.push(b);
            output.insert(String::from_utf8(prefix.clone()).expect("canonical group id"));
            prefix.pop();
        }
        for (&b, child) in &self.children {
            prefix.push(b);
            child.visit(prefix, output);
            prefix.pop();
        }
    }
}
pub(crate) fn domain(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID && id.bytes().all(|b| ALPHABET.contains(&b))
}
#[cfg(test)]
fn representatives(boundaries: &[&str]) -> Result<BTreeSet<String>, ()> {
    let mut trie = Node::default();
    let mut nodes = 1;
    for id in boundaries {
        if !domain(id) {
            return Err(());
        }
        trie.insert(id.as_bytes(), &mut nodes)?;
    }
    let mut samples = BTreeSet::new();
    trie.visit(&mut Vec::new(), &mut samples);
    Ok(samples)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn truth(id: &str, terms: &[&str]) -> Vec<bool> {
        terms.iter().map(|term| term.strip_suffix('*').map_or(id == *term, |prefix| id.starts_with(prefix))).collect()
    }
    #[test]
    fn cells_cover_exact_and_prefix_truth_vectors() {
        let terms = ["*", "x*", "x", "x1*", "x1", "x1_", "xy*", "xy1", "z", "z9*", "0_*", "_"];
        let leaves: Vec<_> = terms.iter().map(|s| s.trim_end_matches('*')).filter(|s| !s.is_empty()).collect();
        let samples = representatives(&leaves).unwrap();
        let cells: BTreeSet<_> = samples.iter().map(|id| truth(id, &terms)).collect();
        let alphabet = [b'x', b'y', b'z', b'0', b'1', b'9', b'_', b'-'];
        let mut ledger = vec![String::new()];
        for _ in 0..5 {
            for sample in std::mem::take(&mut ledger) {
                for b in alphabet {
                    let mut next = sample.clone();
                    next.push(char::from(b));
                    assert!(cells.contains(&truth(&next, &terms)));
                    ledger.push(next);
                }
            }
        }
        let canonical = "a".repeat(48);
        assert!(representatives(&[&canonical]).unwrap().contains(&canonical));
    }
    #[test]
    fn resource_results_do_not_increase_compiler_work() {
        let prefixes = (0..300).map(|i| format!("group-{i:04}-{}", "x".repeat(30))).collect::<Vec<_>>();
        let leaves = prefixes.iter().map(String::as_str).collect::<Vec<_>>();
        assert_eq!(representatives(&leaves), Err(()));
        assert_eq!(representatives(&["x*", "o"]), Err(()));
        assert_eq!(representatives(&["a/"]), Err(()));
        assert!(representatives(&[]).unwrap().len() == 1);
    }
}

// Compact table of proven exact/default outcomes. Application asks only
// where an opaque, validated ID lies in that table; it does not run rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum Outcome { Allow, ExplicitDeny, ImplicitDeny, Indeterminate }

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DecisionNode {
    exact: Option<Outcome>,
    untracked: Option<Outcome>,
    children: BTreeMap<u8, DecisionNode>,
}

impl DecisionNode {
    pub(crate) fn nodes(&self)->usize{
        1+self.children.values().map(Self::nodes).sum::<usize>()
    }
    fn compile(node: &Node, prefix: &mut String, f: &mut impl FnMut(&str) -> Outcome) -> Self {
        let exact = (!prefix.is_empty()).then(|| f(prefix));
        let untracked = if prefix.len() < MAX_ID {
            ALPHABET.iter().find(|b| !node.children.contains_key(b)).map(|&b| {
                prefix.push(char::from(b));
                let o = f(prefix);
                prefix.pop();
                o
            })
        } else { None };
        let children = node.children.iter().map(|(&b, child)| {
            prefix.push(char::from(b));
            let compiled = Self::compile(child, prefix, f);
            prefix.pop();
            (b, compiled)
        }).collect();
        Self{exact,untracked,children}
    }

    fn exact_domain(leaves:&[String],evaluate:&mut impl FnMut(&str)->Outcome)->Result<Self,()>{
        let mut result=Self::default();
        for leaf in leaves{
            let mut node=&mut result;
            for byte in leaf.bytes(){node=node.children.entry(byte).or_default();}
            if node.exact.is_some(){return Err(());}
            node.exact=Some(evaluate(leaf));
        }
        Ok(result)
    }

    pub(crate) fn get(&self,id:&str)->Result<Outcome,()> {
        if !domain(id) { return Err(()); }
        let mut current=self;
        for b in id.bytes() {
            let Some(child)=current.children.get(&b) else {
                return current.untracked.ok_or(());
            };
            current=child;
        }
        current.exact.ok_or(())
    }
}

#[cfg(test)]
mod plan_tests {
    use super::*;
    fn precedent(id:&str)->Outcome {
        if id.starts_with("priv-") || id=="denied" {return Outcome::ExplicitDeny;}
        if id.starts_with("unknown_") {return Outcome::Indeterminate;}
        if id.starts_with("team-") || id=="shared" {return Outcome::Allow;}
        Outcome::ImplicitDeny
    }
    #[test]
    fn lookup_uses_only_compiled_and_bounded_cells() {
        let mut root=Node::default();
        let mut nodes=1;
        for leaf in ["priv-","denied","unknown_","team-","shared"] {
            root.insert(leaf.as_bytes(),&mut nodes).unwrap();
        }
        let mut evaluated=0;
        let snapshot=DecisionNode::compile(&root,&mut String::new(),&mut |id|{
            evaluated+=1;
            precedent(id)
        });
        assert!(evaluated<=2*nodes);
        for prefix in ["team-","priv-","denied","unknown_","shared","random"] {
            for n in 0..10_000 {
                let name=format!("{prefix}{n}");
                assert_eq!(snapshot.get(&name),Ok(precedent(&name)));
            }
            assert_eq!(snapshot.get(prefix),Ok(precedent(prefix)));
        }
        assert_eq!(snapshot.get("team-/child"),Err(()));
    }
}

pub(crate) fn visible_source(all:&DecisionNode,positive_only:Option<&DecisionNode>,
                  primary:&str,alias:Option<&str>)->Result<bool,()> {
    let first=all.get(primary)?;
    let second=alias.map(|id|all.get(id)).transpose()?.unwrap_or(Outcome::ImplicitDeny);
    let originals=[first,second];
    if originals.contains(&Outcome::ExplicitDeny) {return Ok(false);}
    if originals.contains(&Outcome::Indeterminate) {return Err(());}
    if !originals.contains(&Outcome::Allow) {return Ok(false);}
    if let (Some(program),Some(other))=(positive_only,alias) {
        // If any attached original policy uses a NotResource Allow, no
        // alias may bypass an exclusion: it needs another positive proof.
        return Ok(program.get(primary)?==Outcome::Allow || program.get(other)?==Outcome::Allow);
    }
    Ok(true)
}

#[cfg(test)]
mod alias_tests {
    use super::*;
    #[test]
    fn deny_and_uncertainty_across_both_spellings_and_no_complement_shortcut() {
        let mut root=Node::default();
        let mut nodes=1;
        for leaf in ["blocked","uncertain","named","secondary"] {
            root.insert(leaf.as_bytes(),&mut nodes).unwrap();
        }
        let all=DecisionNode::compile(&root,&mut String::new(),&mut |id|match id{
            "blocked"=>Outcome::ExplicitDeny,
            "uncertain"=>Outcome::Indeterminate,
            _=>Outcome::Allow,
        });
        let positive=DecisionNode::compile(&root,&mut String::new(),&mut |id|match id{
            "named"|"secondary"=>Outcome::Allow,
            _=>Outcome::ImplicitDeny,
        });
        assert_eq!(visible_source(&all,Some(&positive),"named",Some("blocked")),Ok(false));
        assert_eq!(visible_source(&all,None,"blocked",Some("uncertain")),Ok(false));
        assert_eq!(visible_source(&all,Some(&positive),"complement",Some("secondary")),Ok(true));
        assert_eq!(visible_source(&all,Some(&positive),"complement",Some("another")),Ok(false));
        assert_eq!(visible_source(&all,Some(&positive),"complement",None),Ok(true));
        assert_eq!(visible_source(&all,None,"named",Some("uncertain")),Err(()));
    }
}

// Input here is the engine's normalized, variable-free ARN pattern source.
// Do not split/normalize arbitrary ArnLike conditions using this function:
// those have different wildcard matching semantics.
fn boundaries_for_resource(pattern:&str, family:&str) -> Result<Option<String>, ()> {
    use super::{Attributes,Pattern};
    if pattern=="*" || pattern=="arn:acloud:iam::*:*" {return Ok(None);}
    let first=pattern.find(['*','?','$']).unwrap_or(pattern.len());
    let literal=&pattern[..first];
    if !literal.starts_with(family) && !family.starts_with(literal) {return Ok(None);}
    if pattern.contains("${") {return Err(());}
    if let Some(leaf)=pattern.strip_prefix(family) {
        let boundary=leaf.strip_suffix('*').unwrap_or(leaf);
        if (boundary.is_empty() && leaf=="*") || domain(boundary) {
            return Ok((!boundary.is_empty()).then(||boundary.to_string()));
        }
        if !leaf.contains(['*','?']) {return Ok(None);}
    }
    // Canonical group ARNs have exactly five colons; no wildcard in a
    // prefix segment can borrow a colon and still satisfy all delimiters.
    // Likewise the native project path has exactly three slashes. Compile
    // the fixed family prefix with '*' in place of its only varying leaf.
    let parts:Vec<_>=pattern.split(':').collect();
    let ["arn","acloud","iam",region,account,object]=parts.as_slice()else{return Err(());};
    if !matches!(*region,""|"*")||!account.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'*'|b'?')){
        return Err(());
    }
    let leaf=if *object=="*" {""}
    else if let Some(tail)=object.strip_prefix("group/"){tail}
    else if let Some((project,tail))=object.strip_prefix("project/").and_then(|rest|rest.split_once("/group/")){
        if project.is_empty()||!project.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'*'|b'?')){return Err(());}
        tail
    }else if !object.contains(['*','?']){return Ok(None);}
    else{return Err(());};
    let prefix=&pattern[..pattern.len()-leaf.len()];
    let shape=if *object=="*"{pattern.to_owned()}else{format!("{prefix}*")};
    let shape=Pattern::compile(&shape,false,true,true).map_err(|_|())?;
    if shape.matches(&format!("{family}projection"),&Attributes::new())!=Some(true){return Ok(None);}
    if *object=="*"||leaf=="*"{return Ok(None);}
    let boundary=leaf.strip_suffix('*').unwrap_or(leaf);
    if domain(boundary){return Ok(Some(boundary.into()));}
    if !leaf.contains(['*','?']){return Ok(None);}
    Err(())

}
#[cfg(test)]
mod resource_tests {
    use super::*;
    #[test]
    fn unsupported_overlaps_are_not_inferred_from_one_placeholder() {
        let family="arn:acloud:iam::100000000000:project/1000000000000000/group/";
        assert_eq!(boundaries_for_resource("*",family),Ok(None));
        assert_eq!(boundaries_for_resource("arn:acloud:iam::*:*",family),Ok(None));
        assert_eq!(boundaries_for_resource(&format!("{family}engineering*"),family),Ok(Some("engineering".into())));
        assert_eq!(boundaries_for_resource("arn:acloud:iam::100000000001:group/secret",family),Ok(None));
        assert_eq!(boundaries_for_resource(&format!("{family}engineering?/other"),family),Err(()));
        assert_eq!(boundaries_for_resource(&format!("{family}${{aws:username}}"),family),Err(()));
        assert_eq!(boundaries_for_resource("arn:acloud:iam::*:project/*/group/*",family),Ok(None));
        assert_eq!(boundaries_for_resource("arn:acloud:iam:*:10*:?/group/sales-*",family),Err(()));
        assert_eq!(boundaries_for_resource("arn:acloud:iam:*:10*:project/*/group/sales-*",family),Ok(Some("sales-".into())));
        assert_eq!(boundaries_for_resource("arn:acloud:iam::100000000001:project/*/group/sales-*",family),Ok(None));
    }
}

#[cfg(test)]
mod real_engine_tests {
    use super::*;
    use super::super::{Attributes,Pattern};

    #[test]
    fn compiled_cells_agree_with_real_arn_engine_for_native_group_domains() {
        let families=[
            "arn:acloud:iam:::group/",
            "arn:acloud:iam::100000000000:group/",
            "arn:acloud:iam::100000000000:project/1000000000000000/group/",
        ];
        for family in families {
            let names=[
                ("*".into(),false),
                ("arn:acloud:iam::*:*".into(),false),
                (format!("{family}team-"),true),
                (format!("{family}dev-*"),true),
                (format!("{family}qa--*"),false),
                (format!("{family}engineering-a"),false),
                ("arn:acloud:dns::*:*".into(),true),
                ("arn:acloud:iam::100000000001:project/1000000000000000/group/*".into(),true),
                ("arn:acloud:iam::*:project/*/group/group-policy-*".into(),true),
                ("arn:acloud:iam:*:10*:group/group-policy-*".into(),true),
                ("arn:acloud:iam::*:group/other-*".into(),true)
            ];
            let mut root=Node::default();
            let mut nodes=1;
            let mut policies=Vec::new();
            for (literal,deny) in names{
                let pat=Pattern::compile(&literal,false,true,true).unwrap();
                let source=match &pat{
                    Pattern::Exact(s)|Pattern::Simple(s,_)=>s,
                    Pattern::Template(t)=>&t.source,
                };
                if let Some(leaf)=boundaries_for_resource(source,family).unwrap(){
                    root.insert(leaf.as_bytes(),&mut nodes).unwrap();
                }
                policies.push((pat,deny));
            }
            let attrs=Attributes::new();
            let truth=|group:&str| {
                let arn=format!("{family}{group}");
                let mut allow=false;
                for (pat,deny) in &policies{
                    match pat.matches(&arn,&attrs){
                        Some(true) if *deny=>return Outcome::ExplicitDeny,
                        Some(true)=>allow=true,
                        Some(false)=>{},
                        None=>return Outcome::Indeterminate,
                    }
                }
                if allow {Outcome::Allow} else {Outcome::ImplicitDeny}
            };
            let trie=DecisionNode::compile(&root,&mut String::new(),&mut |id|truth(id));
            for id in ["dev-","dev-x","qa--","qa-","team","team-","team--","engineering-a","group-policy-","other-","-","x"]{
                assert_eq!(trie.get(id),Ok(truth(id)),"{family}{id}");
                for n in 0..1000{
                    let id=format!("{id}{n}");
                    assert_eq!(trie.get(&id),Ok(truth(&id)),"{family}{id}");
                }
            }
        }
    }
}

// Proof-only typed projection candidate. A caller must establish that the
// family is a canonical group in ONE owner scope and must supply only the
// linked identity-policy rules for that viewer/scope and one fixed action.
#[cfg(feature="scoped-policy")]
pub(crate) mod scoped_rule_projection {
    use super::*;
    use super::super::{Attributes,Caller,Effect,EvalMemo,Pattern,Rule,Subject,Tuple,Value,WorkStats};
    use crate::aws::AccountClauseAtoms;
    const VAR:&str="acloud:resourcearn";
    const MAX_CELL_WORK:usize=16_384;

    fn visit_rule_boundaries(rule:&Rule,family:&str,mut visit:impl FnMut(&[u8])->Result<(),()>)->Result<(),()> {
        if rule.principal.is_some(){return Err(());}
        let selector=rule.resource.as_ref().ok_or(())?;
        for pattern in &selector.items{
            let source=match pattern{
                Pattern::Simple(s,_)|Pattern::Exact(s)=>s,
                Pattern::Template(t)=>&t.source,
            };
            if let Some(boundary)=boundaries_for_resource(source,family)?{
                visit(boundary.as_bytes())?;
            }
        }
        for clause in rule.conditions.iter(){
            match clause.account_clause_atoms(&[VAR])?{
                AccountClauseAtoms::Invariant=>{},
                AccountClauseAtoms::Exact(atoms)=>{
                    for atom in atoms {
                        if let Some(leaf)=atom.strip_prefix(family).filter(|id|domain(id)){
                            visit(leaf.as_bytes())?;
                        }
                    }
                },
                AccountClauseAtoms::Arn(atoms)=>{
                    for atom in atoms {
                        if let Some(boundary)=boundaries_for_resource(&atom,family)?{
                            visit(boundary.as_bytes())?;
                        }
                    }
                },
            }
        }
        Ok(())
    }

    // Validate the trusted owner / context representer and only gather the
    // engine's admitted identity-policy attachment groups. An optional
    // finite domain limits only the group-source proof, not attached rules.
    pub(crate) fn compile_scoped(plan:&super::super::Plan<'_>,budget:&mut usize,leaves:Option<&[String]>)->Result<DecisionNode,()>{
        use super::super::{AccessMode,CallerKind,KeyKind};
        let [target]=plan.tuples.as_slice() else{return Err(());};
        let t=target.tuple;
        if target.mode!=AccessMode::Union||plan.overlay.is_some()
            ||plan.caller.kind!=CallerKind::User||plan.caller.role_arn.is_some()
            ||plan.caller.account!=t.resource_account{
            return Err(());
        }
        let (family,leaf)=t.resource.rsplit_once("/").ok_or(())?;
        let family=format!("{family}/");
        let head=family.strip_prefix("arn:acloud:iam::").ok_or(())?;
        let (owner,path)=head.split_once(':').ok_or(())?;
        let valid_number=|s:&str,widths:&[usize]|widths.contains(&s.len())
            && !s.starts_with('0')&&s.bytes().all(|b|b.is_ascii_digit());
        let project=match path.strip_prefix("project/"){
            Some(rest)=>Some(rest.strip_suffix("/group/").ok_or(())?),
            None if path=="group/"=>None,
            _=>return Err(()),
        };
        if !domain(leaf) || (!owner.is_empty()&&!valid_number(owner,&[12,16]))
            ||project.is_some_and(|p|owner.is_empty()||!valid_number(p,&[16,18])){
            return Err(());
        }
        let account=if owner.len()==12{owner}else{"111111111111"};
        let derived=|key,wanted:Option<&str>|match (target.attrs.get(key),wanted){
            (None,None)=>true,
            (Some(Value::Text(a)),Some(b))=>a==b,
            _=>false,
        };
        if plan.caller.account.as_deref()!=Some(account)
            ||!derived("acloud:workspaceaccount",(!owner.is_empty()).then_some(owner))
            ||!derived("acloud:workspaceproject",project){return Err(());}
        let registry=plan.snapshot.actions.get(&t.action).and_then(|a|a.resource_types.get(&t.resource_type)).ok_or(())?;
        let registered=match registry{Pattern::Simple(s,_)|Pattern::Exact(s)=>s,Pattern::Template(t)=>&t.source};
        if !matches!(registered.as_str(),"*"|"arn:acloud:iam::*:*"){return Err(());}
        let mut rules=Vec::new();
        for group in &target.groups{
            if group.kind!=KeyKind::Identity||!group.pages.is_empty(){return Err(());}
            for page in group.sources(plan.snapshot){
                let index=page.owner.group_source_projection_rules.as_ref().ok_or(())?;
                if let Some(ids)=index.get(group.scope){
                    if rules.len()+ids.len()>4096{return Err(());}
                    rules.extend(ids.iter().map(|&id|&page.owner.rules[id]));
                }
            }
        }
        compile(&family,t,&target.attrs,plan.caller,&rules,budget,leaves)
    }

    pub(super) fn compile(family:&str,tuple:&Tuple,attrs:&Attributes,caller:&Caller,rules:&[&Rule],budget:&mut usize,leaves:Option<&[String]>)->Result<DecisionNode,()>{
        if tuple.action!="iam:getgroup"||tuple.resource_type!="group"
            ||!tuple.resource.strip_prefix(family).is_some_and(domain)
            ||!matches!(attrs.get(VAR),Some(Value::Text(arn)) if arn==&tuple.resource){
            return Err(());
        }
        if leaves.is_some_and(|ids|ids.is_empty()||ids.len()>MAX_LEAF_DOMAIN||ids.iter().any(|id|!domain(id))){
            return Err(());
        }
        let mut root=Node::default();
        let mut nodes=1;
        let mut rule_weight=0usize;
        for rule in rules {
            // Retain the projection's validation on every attached rule
            // even when unrelated identifier boundaries aren't needed.
            visit_rule_boundaries(rule,family,|boundary|
                if leaves.is_some(){Ok(())}else{root.insert(boundary,&mut nodes)})?;
            rule_weight=rule_weight.checked_add(1+rule.conditions.len()+rule.resource.as_ref().map_or(0,|r|r.items.len())).ok_or(())?;
        }
        let cells=leaves.map_or(2usize.saturating_mul(nodes),|ids|1+ids.len());
        let cost=cells.saturating_mul(rule_weight.max(1));
        if cost>MAX_CELL_WORK{return Err(());}
        *budget=budget.checked_add(cost).ok_or(())?;
        if *budget>MAX_REQUEST_WORK{return Err(());}
        let mut evaluate=|id:&str|{
            let mut tuple=tuple.clone();
            tuple.resource=format!("{family}{id}");
            let mut attrs=attrs.clone();
            attrs.insert(VAR.into(),Value::Text(tuple.resource.clone()));
            let mut memo=EvalMemo::default();
            let mut work=WorkStats::default();
            let (mut allow,mut uncertain_allow,mut uncertain_deny)=(false,false,false);
            for rule in rules{
                let verdict=rule.applies(&Subject{caller},&tuple,&attrs,&mut memo,None,&mut work).0;
                match (rule.effect,verdict){
                    (Effect::Deny,Some(true))=>return Outcome::ExplicitDeny,
                    (Effect::Deny,None)=>uncertain_deny=true,
                    (Effect::Allow,None)=>uncertain_allow=true,
                    (Effect::Allow,Some(true))=>allow=true,
                    _=>{},
                }
            }
            if uncertain_deny||(!allow&&uncertain_allow){Outcome::Indeterminate}
            else if allow {Outcome::Allow} else {Outcome::ImplicitDeny}
        };
        if let Some(ids)=leaves{DecisionNode::exact_domain(ids,&mut evaluate)}
        else{Ok(DecisionNode::compile(&root,&mut String::new(),&mut evaluate))}
    }
}

#[cfg(all(test,feature="scoped-policy"))]
mod real_rule_tests {
    use super::*;
    use super::super::{Decision,Request,Snapshot};
    use serde_json::json;

    #[test]
    fn real_policy_denies_and_uncertain_predicates_match_the_group_source_lookup() {
        let account="100000000000";
        let project="1000000000000000";
        let family=format!("arn:acloud:iam::{account}:project/{project}/group/");
        let header=json!({"revision":7,"actions":{
            "iam:GetGroup":{"resource_types":{"group":"arn:acloud:iam::*:*"},"required_types":["group"]}
        }});
        let policies=BTreeMap::from([("group-source-authority".into(),json!({
          "Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"iam:GetGroup","Resource":format!("{family}allow-*"),
             "Condition":{"StringEquals":{"acloud:workspaceproject":project}}},
            {"Effect":"Allow","Action":"iam:GetGroup","Resource":format!("{family}guard-*")},
            {"Effect":"Deny","Action":"iam:GetGroup","Resource":format!("{family}guard-*"),
             "Condition":{"NumericEquals":{"fixture:score":7}}},
            {"Effect":"Deny","Action":"iam:GetGroup","Resource":"*",
             "Condition":{"StringEquals":{"acloud:resourcearn":format!("{family}allow-suspended")}}},
            {"Effect":"Deny","Action":"iam:GetGroup","Resource":"*",
             "Condition":{"ArnLike":{"acloud:resourcearn":format!("{family}allow-secret-*")}}}
          ]
        }).to_string())]);
        let snapshot=Snapshot::load_scoped(header,&policies).unwrap();
        let make=|leaf:&str,workspace_project:&str,bindings:&[&str]|->Request{
            let arn=format!("{family}{leaf}");
            serde_json::from_value(json!({
                "action":"iam:GetGroup",
                "caller":{"kind":"user","id":format!("arn:aws:iam::{account}:user/observer"),
                    "account":account,"identity_scopes":bindings},
                "checks":[{"action":"iam:GetGroup","resource":arn,"resource_type":"group","resource_account":account,
                    "attributes":{"acloud:resourcearn":arn,"acloud:workspaceaccount":account,
                         "acloud:workspaceproject":workspace_project, "fixture:score":true}}]
            })).unwrap()
        };
        let mut wrong_context=make("representative","1000000000000001",&["group-source-authority"]);
        assert!(scoped_rule_projection::compile_scoped(
            &snapshot.prepare_scoped_at(&mut wrong_context,7).unwrap(),&mut 0,None).is_err());
        let mut no_bindings=make("representative",project,&[]);
        let restricted=scoped_rule_projection::compile_scoped(
            &snapshot.prepare_scoped_at(&mut no_bindings,7).unwrap(),&mut 0,None).unwrap();
        assert_eq!(restricted.get("allow-team"),Ok(Outcome::ImplicitDeny));
        let mut representative=make("representative",project,&["group-source-authority"]);
        let plan=snapshot.prepare_scoped_at(&mut representative,7).unwrap();
        let typed=scoped_rule_projection::compile_scoped(&plan,&mut 0,None).unwrap();
        let leaves=["allow-suspended","allow-secret-a","allow-team","guard-team","unbound"].map(str::to_owned);
        let bounded=scoped_rule_projection::compile_scoped(&plan,&mut 0,Some(&leaves)).unwrap();
        assert!(bounded.get("allow-other").is_err());
        assert!(scoped_rule_projection::compile_scoped(&plan,&mut 0,Some(&[String::from("bad/leaf")])).is_err());
        for (leaf,expected) in [
            ("allow-suspended",Outcome::ExplicitDeny),
            ("allow-secret-a",Outcome::ExplicitDeny),
            ("allow-team",Outcome::Allow),
            ("guard-team",Outcome::Indeterminate),
            ("unbound",Outcome::ImplicitDeny),
        ]{
            assert_eq!(typed.get(leaf),Ok(expected));
            assert_eq!(bounded.get(leaf),Ok(expected));
        }
        for leaf in ["allow-","allow-secret-","allow-suspended","guard-","unbound"]{
            let ids=std::iter::once(leaf.to_owned()).chain((0..256).map(|i|format!("{leaf}{i}")));
            for id in ids {
                let mut q=make(&id,project,&["group-source-authority"]);
                let exact=snapshot.prepare_scoped_at(&mut q,7).unwrap().evaluate().decision;
                let expected=match exact{
                    Decision::Allow=>Outcome::Allow,
                    Decision::ExplicitDeny=>Outcome::ExplicitDeny,
                    Decision::ImplicitDeny=>Outcome::ImplicitDeny,
                    Decision::Indeterminate=>Outcome::Indeterminate,
                    _=>panic!("unexpected exact decision {exact:?}"),
                };
                assert_eq!(typed.get(&id),Ok(expected),"{id}");
            }
        }
    }
}
