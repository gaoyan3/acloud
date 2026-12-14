//! Compile project navigation from policy-authored ARN boundaries, not selected rows.
use std::collections::{BTreeMap,BTreeSet};
use serde::{Deserialize,Serialize};
pub(crate) const MAX_CHECKS:usize=128;
pub(crate) const MAX_RESPONSE_NODES:usize=4096;
pub(crate) const MAX_TOTAL_WORK:usize=65_536;

#[derive(Default)]
struct Trie{next:BTreeMap<u8,Trie>}
impl Trie {
    fn insert(&mut self,prefix:&[u8]){
        let mut node=self;
        for byte in prefix{node=node.next.entry(*byte).or_default();}
    }
    #[cfg(test)]
    fn samples(&self,bytes:&mut Vec<u8>,out:&mut BTreeSet<String>){
        if valid(bytes){out.insert(String::from_utf8(bytes.clone()).unwrap());}
        if bytes.len()==18{return;}
        let start=if bytes.is_empty(){b'1'}else{b'0'};
        if let Some(edge)=(start..=b'9').find(|b|!self.next.contains_key(b)){
            bytes.push(edge);
            for width in [16,18]{
                if bytes.len()<=width{
                    let mut sample=bytes.clone();
                    sample.resize(width,b'0');
                    out.insert(String::from_utf8(sample).unwrap());
                }
            }
            bytes.pop();
        }
        for (&edge,node) in &self.next {
            bytes.push(edge);
            node.samples(bytes,out);
            bytes.pop();
        }
    }
}
fn valid(bytes:&[u8])->bool{
    matches!(bytes.len(),16|18)&&bytes[0]!=b'0'&&bytes.iter().all(u8::is_ascii_digit)
}
#[cfg(test)]
fn stats(id:&str,patterns:&[(&str,bool)])->(usize,Vec<bool>){
    (id.len(),patterns.iter().map(|(key,prefix)|if *prefix{id.starts_with(*key)}else{id==*key}).collect())
}
#[test]
fn every_project_cell_is_covered_by_a_valid_representative(){
    let patterns=[
        ("1000000000000000",false),
        ("100000000000",true),
        ("1000000000000000",true),
        ("100000000000000000",false),
        ("24",true),
        ("2390000000000000",false),
        ("239000000000000001",false),
    ];
    let mut t=Trie::default();
    for (value,_) in patterns{t.insert(value.as_bytes());}
    let mut samples=BTreeSet::new();
    t.samples(&mut Vec::new(),&mut samples);
    let vectors:BTreeSet<_>=samples.iter().map(|s|stats(s,&patterns)).collect();
    for i in 0u64..20_000{
        let (a,b)=(1_000_000_000_000_000+i*7,100_000_000_000_000_000+i*17);
        for id in [a,b,2_390_000_000_000_000+i,239_000_000_000_000_000+i]{
            assert!(vectors.contains(&stats(&id.to_string(),&patterns)),"{id}");
        }
    }
    assert!(samples.len()<300);
    assert!(samples.iter().all(|s|valid(s.as_bytes())));
}

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum Visibility{Allow,Deny,Unknown}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Plan{
    exact:Option<Visibility>,
    outside:[Option<Visibility>;2],
    branches:BTreeMap<u8,Plan>,
}

impl Plan {
    pub(crate) fn nodes(&self)->usize{1+self.branches.values().map(Self::nodes).sum::<usize>()}
    fn compile(root:&Trie,anchor:&mut Vec<u8>,eval:&mut impl FnMut(&str)->Visibility)->Self{
        let to_str=|id:&[u8]|std::str::from_utf8(id).unwrap().to_owned();
        let exact=valid(anchor).then(||eval(&to_str(anchor)));
        let mut outside=[None,None];
        if anchor.len()<18 {
            let start=if anchor.is_empty(){b'1'}else{b'0'};
            if let Some(edge)=(start..=b'9').find(|e|!root.next.contains_key(e)){
                anchor.push(edge);
                for (i,width) in [16,18].into_iter().enumerate(){
                    if anchor.len()<=width{
                        let mut s=anchor.clone();
                        s.resize(width,b'0');
                        outside[i]=Some(eval(&to_str(&s)));
                    }
                }
                anchor.pop();
            }
        }
        let branches=root.next.iter().map(|(&edge,child)|{
            anchor.push(edge);
            let plan=Plan::compile(child,anchor,eval);
            anchor.pop();
            (edge,plan)
        }).collect();
        Self{exact,outside,branches}
    }
    pub(crate) fn lookup(&self,id:&str)->Option<Visibility>{
        if !valid(id.as_bytes()){return None;}
        let mut current=self;
        for edge in id.bytes(){
            match current.branches.get(&edge){
                Some(next)=>current=next,
                None=>return current.outside[usize::from(id.len()==18)]
            }
        }
        current.exact
    }
}

#[test]
fn selected_role_can_only_narrow_visible_projects(){
    let rules=["100000000000", "100000000000000002", "200", "2777000000000000"];
    let mut groups=Trie::default();
    for rule in rules{groups.insert(rule.as_bytes());}
    let all=|id:&str|if id=="100000000000000002"{Visibility::Deny}
        else if id.starts_with("200"){Visibility::Unknown}
        else if id.starts_with("100000000000")||id=="2777000000000000"{Visibility::Allow}
        else{Visibility::Deny};
    let selection=|id:&str|if id.len()==18&&id.starts_with('1'){Visibility::Allow}else{Visibility::Deny};
    let actor=Plan::compile(&groups,&mut Vec::new(),&mut |id|all(id));
    let role=Plan::compile(&groups,&mut Vec::new(),&mut |id|selection(id));
    for id in ["1000000000000000","100000000000000002","100000000000000001","2000000000000000","2777000000000000"] {
        let exact=if all(id)==Visibility::Allow{selection(id)}else{all(id)};
        let selected=actor.lookup(id).and_then(|status|
            if status==Visibility::Allow{role.lookup(id)}else{Some(status)});
        assert_eq!(selected,Some(exact),"{id}");
    }
    assert!(actor.lookup("0000000000000000").is_none());
}
#[cfg(feature="scoped-policy")]
mod scoped_engine {
    use super::*;
    use super::super::{Attributes,Caller,Effect,EvalMemo,Pattern,Rule,Subject,Tuple,Value,WorkStats};
    use crate::aws::AccountClauseAtoms;

    const PROJECT:&str="acloud:workspaceproject";
    const RESOURCE:&str="acloud:resourcearn";

    fn leaf(value:&str,exact:bool)->Result<Option<&str>,()>{
        let bare=if exact{value}else{value.strip_suffix('*').unwrap_or(value)};
        if bare.is_empty()&&!exact{return Ok(None);}
        if !bare.bytes().all(|c|c.is_ascii_digit())||bare.starts_with('0')||bare.len()>18{
            return if !exact&&bare.contains(['*','?','$']){Err(())}else{Ok(None)};
        }
        if exact&&!valid(bare.as_bytes()){return Ok(None);}
        Ok(Some(bare))
    }

    fn resource_boundary<'a>(pattern:&'a str,family:&str)->Result<Option<&'a str>,()>{
        if matches!(pattern,"*"|"arn:acloud:iam::*:*"){return Ok(None);}
        let first=pattern.find(['*','?','$']).unwrap_or(pattern.len());
        let literal=&pattern[..first];
        if !literal.starts_with(family)&&!family.starts_with(literal){return Ok(None);}
        if pattern.contains("${"){return Err(());}
        if let Some(s)=pattern.strip_prefix(family){return leaf(s,false);}
        let fields:Vec<_>=pattern.split(':').collect();
        let ["arn","acloud","iam",region,account,object]=fields.as_slice()else{return Err(());};
        if !matches!(*region,""|"*")||!account.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'*'|b'?')){
            return Err(());
        }
        let Some(s)=object.strip_prefix("project/")else{
            return if *object=="*"||!object.contains(['*','?']){Ok(None)}else{Err(())};
        };
        let parent=format!("{}*",&pattern[..pattern.len()-s.len()]);
        let probe=Pattern::compile(&parent,false,true,true).map_err(|_|())?;
        if probe.matches(&format!("{family}1111111111111111"),&Attributes::new())!=Some(true){
            return Ok(None);
        }
        leaf(s,false)
    }

    pub(super) fn project(family:&str,t:&Tuple,attrs:&Attributes,caller:&Caller,rules:&[&Rule],budget:&mut usize)->Result<Plan,()>{
        if t.action!="iam:getproject"||t.resource_type!="project"{return Err(());}
        let mut trie=Trie::default();
        let mut boundaries=BTreeSet::new();
        let mut width=0usize;
        for rule in rules{
            if rule.principal.is_some(){return Err(());}
            let resource=rule.resource.as_ref().ok_or(())?;
            width=width.checked_add(1+resource.items.len()+rule.conditions.len()).ok_or(())?;
            if width>4096{return Err(());}
            for pattern in &resource.items{
                let source=match pattern{
                    Pattern::Simple(s,_)|Pattern::Exact(s)=>s,
                    Pattern::Template(t)=>&t.source,
                };
                if let Some(x)=resource_boundary(source,family)?{boundaries.insert(x.to_owned());}
            }
            for clause in rule.conditions.iter(){
                match clause.account_clause_atoms(&[RESOURCE,PROJECT])?{
                    AccountClauseAtoms::Invariant=>{},
                    AccountClauseAtoms::Exact(atoms)=>{
                        for atom in atoms{
                            let value=if clause.key==RESOURCE{let Some(s)=atom.strip_prefix(family) else{continue;};s}
                                else{atom.as_str()};
                            if let Some(x)=leaf(value,true)?{boundaries.insert(x.to_owned());}
                        }
                    },
                    AccountClauseAtoms::Arn(atoms)=>{
                        if clause.key!=RESOURCE{return Err(());}
                        for atom in atoms {
                            if let Some(x)=resource_boundary(&atom,family)?{boundaries.insert(x.to_owned());}
                        }
                    }
                }
            }
        }
        // Sum of path lengths bounds the number of trie nodes. Each
        // node requires at most three representatives, independent of
        // the projects stored in MySQL or returned on this page.
        let nodes=1+boundaries.iter().map(String::len).sum::<usize>();
        let cost=3*nodes.saturating_mul(width.max(1));
        if cost>16384{return Err(());}
        *budget=budget.checked_add(cost).ok_or(())?;
        if *budget>MAX_TOTAL_WORK{return Err(());}
        for x in boundaries{trie.insert(x.as_bytes());}
        Ok(Plan::compile(&trie,&mut Vec::new(),&mut |id|{
            let mut t=t.clone();
            t.resource=format!("{family}{id}");
            let mut attrs=attrs.clone();
            attrs.insert(PROJECT.into(),Value::Text(id.into()));
            attrs.insert(RESOURCE.into(),Value::Text(t.resource.clone()));
            let (mut allow,mut unknown_allow,mut unknown_deny)=(false,false,false);
            let mut memo=EvalMemo::default();
            let mut work=WorkStats::default();
            for rule in rules{
                match (rule.effect,rule.applies(&Subject{caller},&t,&attrs,&mut memo,None,&mut work).0){
                    (Effect::Deny,Some(true))=>return Visibility::Deny,
                    (Effect::Deny,None)=>unknown_deny=true,
                    (Effect::Allow,Some(true))=>allow=true,
                    (Effect::Allow,None)=>unknown_allow=true,
                    _=>{},
                }
            }
            if unknown_deny||(!allow&&unknown_allow){Visibility::Unknown}
            else if allow {Visibility::Allow}
            else {Visibility::Deny}
        }))
    }
}

// Accept only a single native project scope in the trusted account and
// identity-policy Evaluation mode. Snapshot overlays may change actions or
// resource policy context and are not projected by this compiler.
pub(crate) fn compile_scoped(plan:&super::Plan<'_>,budget:&mut usize)->Result<Plan,()>{
    use super::{AccessMode,CallerKind,KeyKind,Pattern,Value};
    let [target]=plan.tuples.as_slice()else{return Err(());};
    let tuple=target.tuple;
    if tuple.action!="iam:getproject"||tuple.resource_type!="project"||target.mode!=AccessMode::Union
        ||plan.overlay.is_some()||plan.caller.kind!=CallerKind::User||plan.caller.role_arn.is_some(){return Err(());}
    let (owner,id)=tuple.resource.strip_prefix("arn:acloud:iam::")
        .and_then(|s|s.split_once(":project/")).ok_or(())?;
    if !matches!(owner.len(),12|16)||owner.starts_with('0')||!owner.bytes().all(|c|c.is_ascii_digit())
        ||!valid(id.as_bytes()){return Err(());}
    let account=if owner.len()==12{owner}else{"111111111111"};
    if tuple.resource_account.as_deref()!=Some(account)||plan.caller.account.as_deref()!=Some(account){
        return Err(());
    }
    for (key,want) in [("acloud:resourcearn",tuple.resource.as_str()),
                        ("acloud:workspaceaccount",owner),("acloud:workspaceproject",id)]{
        if !matches!(target.attrs.get(key),Some(Value::Text(value)) if value==want){return Err(());}
    }
    let registry=plan.snapshot.actions.get(&tuple.action).and_then(|a|a.resource_types.get(&tuple.resource_type)).ok_or(())?;
    let pattern=match registry{Pattern::Simple(s,_)|Pattern::Exact(s)=>s,Pattern::Template(t)=>&t.source};
    if !matches!(pattern.as_str(),"*"|"arn:acloud:iam::*:*"){return Err(());}
    let mut rules=Vec::new();
    for group in &target.groups {
        if group.kind!=KeyKind::Identity||!group.pages.is_empty(){return Err(());}
        for page in group.sources(plan.snapshot){
            let index=page.owner.workspace_project_rules.as_ref().ok_or(())?;
            if let Some(ids)=index.get(group.scope){
                if rules.len()+ids.len()>4096{return Err(());}
                rules.extend(ids.iter().map(|&id|&page.owner.rules[id]));
            }
        }
    }
    let family=&tuple.resource[..tuple.resource.len()-id.len()];
    scoped_engine::project(family,tuple,&target.attrs,plan.caller,&rules,budget)
}

#[cfg(feature="scoped-policy")]
#[test]
fn project_leaf_and_arn_conditions_are_checked_against_the_real_policy(){
    use super::{Decision,Request,Snapshot};
    use serde_json::json;
    let account="100000000000";
    let family=format!("arn:acloud:iam::{account}:project/");
    let header=json!({"revision":7,"actions":{"iam:GetProject":{
        "resource_types":{"project":"arn:acloud:iam::*:*"},"required_types":["project"]
    }}});
    let policy=json!({"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":"iam:GetProject","Resource":"arn:acloud:iam::*:project/100*"},
        {"Effect":"Deny","Action":"iam:GetProject","Resource":"*","Condition":{
            "StringEquals":{"acloud:workspaceproject":["1000000000000001","100000000000000001"]}
        }},
        {"Effect":"Deny","Action":"iam:GetProject","Resource":"*","Condition":{
            "ArnLike":{"acloud:resourcearn":"arn:acloud:iam::*:project/1009*"}
        }},
        {"Effect":"Allow","Action":"iam:GetProject","Resource":format!("{family}2000000000000012")}
    ]}).to_string();
    let snapshot=Snapshot::load_scoped(header,&BTreeMap::from([("fixture/project".to_owned(),policy)])).unwrap();
    let make=|value:&str|->Request{
        let arn=format!("{family}{value}");
        serde_json::from_value(json!({"action":"iam:GetProject",
            "caller":{"kind":"user","id":format!("arn:aws:iam::{account}:user/fixture"),"account":account,"identity_scopes":["fixture/project"]},
            "checks":[{"action":"iam:GetProject","resource":arn,"resource_type":"project","resource_account":account,
                "attributes":{"acloud:resourcearn":arn,"acloud:workspaceaccount":account,"acloud:workspaceproject":value}}]
        })).unwrap()
    };
    let mut req=make("1000000000000000");
    let base=snapshot.prepare_scoped_at(&mut req,7).unwrap();
    let program=compile_scoped(&base,&mut 0).unwrap();
    for i in 0u64..256 {
        for id in [
            1_000_000_000_000_000+i,100_000_000_000_000_000+i,
            1_009_000_000_000_000+i,100_900_000_000_000_000+i,
            2_000_000_000_000_000+i,
        ] {
            let id=id.to_string();
            let mut q=make(&id);
            let exact=snapshot.prepare_scoped_at(&mut q,7).unwrap().evaluate().decision;
            let want=match exact{
               Decision::Allow=>Visibility::Allow,
               Decision::ExplicitDeny|Decision::ImplicitDeny=>Visibility::Deny,
               Decision::Indeterminate=>Visibility::Unknown,
               other=>panic!("unexpected decision {other:?}"),
            };
            assert_eq!(program.lookup(&id),Some(want),"{id}");
        }
    }
}
