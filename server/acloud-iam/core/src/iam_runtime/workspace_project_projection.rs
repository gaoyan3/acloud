//! Compile project navigation from policy-authored ARN boundaries, not selected rows.
use std::collections::{BTreeMap,BTreeSet};
use serde::{Deserialize,Serialize};
pub(crate) const MAX_CHECKS:usize=128;
pub(crate) const MAX_RESPONSE_NODES:usize=4096;
pub(crate) const MAX_TOTAL_WORK:usize=65_536;
pub(crate) const MAX_LOCAL_DOMAIN:usize=4;

pub(crate) fn valid_domain(ids:&[String])->bool{
    !ids.is_empty()&&ids.len()<=MAX_LOCAL_DOMAIN
        &&ids.iter().all(|id|valid(id.as_bytes()))
        &&ids.windows(2).all(|pair|pair[0]<pair[1])
}

#[derive(Default)]
struct Trie{next:BTreeMap<u8,Trie>,listed:bool}
impl Trie {
    fn insert(&mut self,prefix:&[u8]){
        let mut node=self;
        for byte in prefix{node=node.next.entry(*byte).or_default();}
        node.listed=true;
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
// The immutable response tree can be reused within one Policy request.
// Serialize the plain tree, not its allocation or another wire wrapper.
#[derive(Clone)]
pub(crate) struct Plan(std::sync::Arc<PlanNode>);

impl Serialize for Plan{
    fn serialize<S:serde::Serializer>(&self,serializer:S)->Result<S::Ok,S::Error>{
        self.0.as_ref().serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for Plan{
    fn deserialize<D:serde::Deserializer<'de>>(deserializer:D)->Result<Self,D::Error>{
        PlanNode::deserialize(deserializer).map(|tree|Self(std::sync::Arc::new(tree)))
    }
}

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanNode{
    exact:Option<Visibility>,
    outside:[Option<Visibility>;2],
    branches:BTreeMap<u8,PlanNode>,
}

impl PlanNode {
    fn nodes(&self)->usize{1+self.branches.values().map(Self::nodes).sum::<usize>()}
    fn compile(root:&Trie,anchor:&mut Vec<u8>,finite:bool,eval:&mut impl FnMut(&str)->Visibility)->Self{
        let to_str=|id:&[u8]|std::str::from_utf8(id).unwrap().to_owned();
        let exact=(valid(anchor)&&(!finite||root.listed)).then(||eval(&to_str(anchor)));
        let mut outside=[None,None];
        if !finite&&anchor.len()<18 {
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
            let plan=Self::compile(child,anchor,finite,eval);
            anchor.pop();
            (edge,plan)
        }).collect();
        Self{exact,outside,branches}
    }
}

impl Plan{
    pub(crate) fn nodes(&self)->usize{self.0.nodes()}
    pub(crate) fn identity(&self)->usize{std::sync::Arc::as_ptr(&self.0) as usize}
    fn compile(root:&Trie,anchor:&mut Vec<u8>,eval:&mut impl FnMut(&str)->Visibility)->Self{
        Self(std::sync::Arc::new(PlanNode::compile(root,anchor,false,eval)))
    }
    #[cfg(feature="scoped-policy")]
    fn compile_domain(root:&Trie,eval:&mut impl FnMut(&str)->Visibility)->Self{
        Self(std::sync::Arc::new(PlanNode::compile(root,&mut Vec::new(),true,eval)))
    }

    pub(crate) fn lookup(&self,id:&str)->Option<Visibility>{
        if !valid(id.as_bytes()){return None;}
        let mut current=self.0.as_ref();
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

    pub(super) const PROJECT:&str="acloud:workspaceproject";
    pub(super) const RESOURCE:&str="acloud:resourcearn";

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
        let ["arn","acloud",service,region,account,object]=fields.as_slice()else{return Err(());};
        let dns=family.starts_with("arn:acloud:dns::");
        if *service!=if dns{"dns"}else{"iam"}{return Err(());}
        if !matches!(*region,""|"*")||!account.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'*'|b'?')){
            return Err(());
        }
        let Some(s)=object.strip_prefix(if dns{"scope/project/"}else{"project/"})else{
            return if *object=="*"||dns&&*object=="scope/*"||!object.contains(['*','?']){Ok(None)}else{Err(())};
        };
        let parent=format!("{}*",&pattern[..pattern.len()-s.len()]);
        let probe=Pattern::compile(&parent,false,true,true).map_err(|_|())?;
        if probe.matches(&format!("{family}1111111111111111"),&Attributes::new())!=Some(true){
            return Ok(None);
        }
        leaf(s,false)
    }

    pub(super) fn project(family:Option<&str>,t:&Tuple,attrs:&Attributes,caller:&Caller,rules:&[&Rule],domain:Option<&[String]>,budget:&mut usize)->Result<Plan,()>{
        let varied:&[&str]=if family.is_some(){&[RESOURCE,PROJECT]}else{&[PROJECT]};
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
                if let Some(family)=family{
                    if let Some(x)=resource_boundary(source,family)?{boundaries.insert(x.to_owned());}
                }else if matches!(pattern,Pattern::Template(t) if t.reads_key(PROJECT)){
                    return Err(());
                }
            }
            for clause in rule.conditions.iter(){
                match clause.account_clause_atoms(varied)?{
                    AccountClauseAtoms::Invariant=>{},
                    AccountClauseAtoms::Exact(atoms)=>{
                        for atom in atoms{
                            let value=if clause.key==RESOURCE{let Some(s)=atom.strip_prefix(family.ok_or(())?) else{continue;};s}
                                else{atom.as_str()};
                            if let Some(x)=leaf(value,true)?{boundaries.insert(x.to_owned());}
                        }
                    },
                    AccountClauseAtoms::Arn(atoms)=>{
                        if clause.key!=RESOURCE{return Err(());}
                        for atom in atoms {
                            if let Some(x)=resource_boundary(&atom,family.ok_or(())?)?{boundaries.insert(x.to_owned());}
                        }
                    }
                }
            }
        }
        // Distinct prefixes bound the actual trie size. Summing the
        // lengths would repeatedly count a shared account/project prefix
        // and reject ordinary policies with several exact project ARNs.
        // A node contributes at most three representatives.
        let cost=if let Some(ids)=domain{
            // The same grammar was validated above. Only these authenticated
            // IDs can consume the proof, with no outside/fallback decisions.
            for id in ids{trie.insert(id.as_bytes());}
            (1+ids.len())*width.max(1)
        }else{
            let max_nodes=16_384/(3*width.max(1));
            let mut prefixes=BTreeSet::new();
            for id in &boundaries{
                for n in 1..=id.len(){
                    prefixes.insert(&id.as_bytes()[..n]);
                    if prefixes.len()+1>max_nodes{return Err(());}
                }
                trie.insert(id.as_bytes());
            }
            3*(1+prefixes.len())*width.max(1)
        };
        if cost>16_384{return Err(());}
        *budget=budget.checked_add(cost).ok_or(())?;
        if *budget>MAX_TOTAL_WORK{return Err(());}
        let mut evaluate=|id:&str|{
            let mut t=t.clone();
            let mut attrs=attrs.clone();
            attrs.insert(PROJECT.into(),Value::Text(id.into()));
            if let Some(family)=family{
                t.resource=format!("{family}{id}");
                attrs.insert(RESOURCE.into(),Value::Text(t.resource.clone()));
            }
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
        };
        Ok(if domain.is_some(){Plan::compile_domain(&trie,&mut evaluate)}
           else{Plan::compile(&trie,&mut Vec::new(),&mut evaluate)})
    }
}

#[cfg(feature="scoped-policy")]
#[derive(PartialEq,Eq,Hash)]
enum ProjectResourceKey{
    VaryingFamily(String),
    FixedArn(String),
}

#[cfg(feature="scoped-policy")]
#[derive(PartialEq,Eq,Hash)]
struct ProgramKey {
    caller_id:String,
    caller_account:Option<String>,
    action:String,
    resource:ProjectResourceKey,
    resource_type:String,
    resource_account:Option<String>,
    attrs:Vec<(String,super::Value)>,
    rules:Vec<usize>,
    domain:Option<Vec<String>>,
}

// Reuse is confined to one request against an immutable snapshot. All
// membership, tuple-shape and rule support checks precede cache lookup.
// The cache never replaces ordered response-node accounting in the handler.
#[cfg(feature="scoped-policy")]
pub(crate) struct Compiler<'a> {
    snapshot:&'a super::Snapshot,
    programs:std::collections::HashMap<ProgramKey,Plan>,
    work:usize,
    reused:usize,
}

#[cfg(feature="scoped-policy")]
impl<'a> Compiler<'a> {
    pub(crate) fn new(snapshot:&'a super::Snapshot)->Self{
        Self{snapshot,programs:std::collections::HashMap::new(),work:0,reused:0}
    }

    pub(crate) fn exhausted(&self)->bool{self.work>MAX_TOTAL_WORK}

    #[cfg(test)]
    pub(crate) fn compile(&mut self,plan:&super::Plan<'_>)->Result<Plan,()>{
        self.compile_with_domain(plan,None)
    }

    pub(crate) fn compile_with_domain(&mut self,plan:&super::Plan<'_>,domain:Option<&[String]>)->Result<Plan,()>{
        if self.exhausted()||!std::ptr::eq(self.snapshot,plan.snapshot){return Err(());}
        let before=self.work;
        let result=compile_project(plan,domain,&mut self.work,Some(&mut self.programs));
        // Successful cache misses always charge at least three work units.
        if result.is_ok()&&self.work==before{self.reused+=1;}
        result
    }

    pub(crate) fn stats(&self)->(usize,usize,usize){
        (self.programs.len(),self.reused,self.work)
    }
}

#[cfg(all(feature="scoped-policy",test))]
fn compile_scoped(plan:&super::Plan<'_>,budget:&mut usize)->Result<Plan,()>{
    compile_project(plan,None,budget,None)
}

// Accept only a single native project scope in the trusted account and
// identity-policy Evaluation mode. Snapshot overlays may change actions or
// resource policy context and are not projected by this compiler.
#[cfg(feature="scoped-policy")]
fn compile_project(plan:&super::Plan<'_>,domain:Option<&[String]>,budget:&mut usize,
    cache:Option<&mut std::collections::HashMap<ProgramKey,Plan>>)->Result<Plan,()>{
    use super::{AccessMode,Attributes,CallerKind,KeyKind,Pattern,Value};
    if domain.is_some_and(|ids|!valid_domain(ids)){return Err(());}
    let [target]=plan.tuples.as_slice()else{return Err(());};
    let tuple=target.tuple;
    let fixed_policy=matches!((tuple.action.as_str(),tuple.resource_type.as_str()),("iam:getpolicy","policy"));
    let fixed_role=matches!((tuple.action.as_str(),tuple.resource_type.as_str()),("iam:listrolesubjects","iam-target"));
    let dns_project=matches!((tuple.action.as_str(),tuple.resource_type.as_str()),("dns:listzones","dns-scope"));
    let fixed_user=match (tuple.action.as_str(),tuple.resource_type.as_str()){
        ("iam:getproject","project")|("iam:listgroups"|"iam:listroles"|"iam:listpolicies"|"iam:viewentitlements"|"iam:listscoperolegrants"|"iam:listrolegrants"|"iam:listusers","iam-target")=>false,
        ("iam:getuser","user")|("iam:viewmemberpermissions","iam-target")=>true,
        _ if fixed_policy||fixed_role||dns_project=>false,
        _=>return Err(()),
    };
    if target.mode!=AccessMode::Union||plan.overlay.is_some()
        ||plan.caller.kind!=CallerKind::User||plan.caller.role_arn.is_some(){return Err(());}
    let text=|key|match target.attrs.get(key){Some(Value::Text(v))=>Ok(v.as_str()),_=>Err(())};
    let project_key=scoped_engine::PROJECT;
    let fixed=fixed_user||fixed_policy||fixed_role;
    let (owner,id,family)=if fixed_user{
        let user=tuple.resource.strip_prefix("arn:acloud:iam:::user/").ok_or(())?;
        if user.is_empty()||!user.bytes().all(|b|b.is_ascii_alphanumeric()||b"-_.@+".contains(&b)){return Err(());}
        (text("acloud:workspaceaccount")?,text(project_key)?,None)
    }else if fixed_policy{
        let owner=text("acloud:workspaceaccount")?;
        let (policy_owner,code)=tuple.resource.strip_prefix("arn:acloud:iam::")
            .and_then(|path|path.split_once(":policy/")).ok_or(())?;
        // Fixed projections only cover a reusable account or system
        // policy. Its resource must not follow the varying project.
        let code_len=code.len();
        let opaque=code_len<=48&&code.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b"-_".contains(&b));
        let named=code_len<=64&&code.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            &&code.bytes().all(|b|b.is_ascii_alphanumeric()||b"-_.".contains(&b));
        if (!policy_owner.is_empty()&&policy_owner!=owner)||code.is_empty()||!(opaque||named){return Err(());}
        (owner,text(project_key)?,None)
    }else if fixed_role{
        let owner=text("acloud:workspaceaccount")?;
        let (role_owner,id)=tuple.resource.strip_prefix("arn:acloud:iam::")
            .and_then(|path|path.split_once(":role/")).ok_or(())?;
        if (!role_owner.is_empty()&&role_owner!=owner)||id.is_empty()||id.len()>48
            ||!id.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b"-_".contains(&b)){return Err(());}
        (owner,text(project_key)?,None)
    }else{
        let (prefix,segment)=if dns_project{("arn:acloud:dns::",":scope/project/")}
            else{("arn:acloud:iam::",":project/")};
        let (owner,id)=tuple.resource.strip_prefix(prefix).and_then(|s|s.split_once(segment)).ok_or(())?;
        (owner,id,Some(&tuple.resource[..tuple.resource.len()-id.len()]))
    };
    if !matches!(owner.len(),12|16)||owner.starts_with('0')||!owner.bytes().all(|c|c.is_ascii_digit())
        ||!valid(id.as_bytes()){return Err(());}
    let global_policy=fixed_policy&&tuple.resource.starts_with("arn:acloud:iam:::policy/");
    let global_role=fixed_role&&tuple.resource.starts_with("arn:acloud:iam:::role/");
    let account=if fixed_user||global_policy||global_role||owner.len()==16{"111111111111"}else{owner};
    if tuple.resource_account.as_deref()!=Some(account)||plan.caller.account.as_deref()!=Some(account){
        return Err(());
    }
    if fixed{
        let prefix=format!("arn:aws:iam::{account}:user/");
        let viewer=plan.caller.id.strip_prefix(&prefix).ok_or(())?;
        if viewer.is_empty()||viewer.contains('/'){return Err(());}
        for (key,want) in [("aws:principalaccount",account),("aws:resourceaccount",account),
                            ("aws:principalarn",plan.caller.id.as_str())]{
            if text(key)?!=want{return Err(());}
        }
    }
    for (key,want) in [("acloud:resourcearn",tuple.resource.as_str()),
                        ("acloud:workspaceaccount",owner),(project_key,id)]{
        if text(key)?!=want{return Err(());}
    }
    let registry=plan.snapshot.actions.get(&tuple.action).and_then(|a|a.resource_types.get(&tuple.resource_type)).ok_or(())?;
    if fixed{
        if matches!(registry,Pattern::Template(t) if t.reads_key(project_key))
            ||registry.matches(&tuple.resource,&target.attrs)!=Some(true){return Err(());}
    }else{
        let pattern=match registry{Pattern::Simple(s,_)|Pattern::Exact(s)=>s,Pattern::Template(t)=>&t.source};
        let registered=if dns_project{matches!(pattern.as_str(),"*"|"arn:acloud:dns::*:scope/*")}
            else{matches!(pattern.as_str(),"*"|"arn:acloud:iam::*:*"|"arn:acloud:iam:*:*:*")};
        if !registered{return Err(());}
    }
    let mut rules=Vec::new();
    for group in &target.groups {
        if group.kind!=KeyKind::Identity||!group.pages.is_empty(){return Err(());}
        for page in group.sources(plan.snapshot){
            let index=if fixed_user{&page.owner.fixed_user_account_rules}
                else if fixed_policy||fixed_role||matches!(tuple.action.as_str(),"iam:listgroups"|"iam:listroles"|"iam:listpolicies"|"iam:viewentitlements"|"iam:listscoperolegrants"|"iam:listrolegrants"|"iam:listusers"){&page.owner.relation_collection_rules}
                else{&page.owner.workspace_project_rules};
            if let Some(ids)=index.as_ref().ok_or(())?.get(group.scope){
                let attrs=Attributes::new();
                for &id in ids{
                    let rule=&page.owner.rules[id];
                    if rule.action.matches(&tuple.action,&attrs)==Some(true){
                        if rules.len()>=4096{return Err(());}
                        rules.push(rule);
                    }
                }
            }
        }
    }
    if let Some(cache)=cache {
        // Rule::applies reads the prepared attributes and action/resource.
        // Principal-sensitive rules are not supported by this projection.
        if rules.iter().any(|rule|rule.principal.is_some()){return Err(());}
        // These two prepared values have already passed consistency
        // validation above. Only omit a value which project() overwrites
        // for every representative. Fixed ARNs and other attributes stay
        // distinct even when their rules have the same identity.
        let mut attrs:Vec<_>=target.attrs.iter().filter(|(key,_)|
            key.as_str()!=scoped_engine::PROJECT&&(family.is_none()||key.as_str()!=scoped_engine::RESOURCE))
            .map(|(k,v)|(k.clone(),v.clone())).collect();
        attrs.sort_unstable_by(|a,b|a.0.cmp(&b.0));
        let resource=if let Some(family)=family{ProjectResourceKey::VaryingFamily(family.into())}
            else{ProjectResourceKey::FixedArn(tuple.resource.clone())};
        let key=ProgramKey{caller_id:plan.caller.id.clone(),caller_account:plan.caller.account.clone(),
            action:tuple.action.clone(),resource,resource_type:tuple.resource_type.clone(),
            resource_account:tuple.resource_account.clone(),attrs,
            // These are identities of immutable compiled rules, not dereferenced
            // pointers, and cannot escape this snapshot and request.
            rules:rules.iter().map(|&r|r as *const super::Rule as usize).collect(),domain:domain.map(<[String]>::to_vec)};
        if let Some(compiled)=cache.get(&key){return Ok(compiled.clone());}
        let compiled=scoped_engine::project(family,tuple,&target.attrs,plan.caller,&rules,domain,budget)?;
        cache.insert(key,compiled.clone());
        Ok(compiled)
    }else{
        scoped_engine::project(family,tuple,&target.attrs,plan.caller,&rules,domain,budget)
    }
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
        {"Effect":"Allow","Action":"iam:GetProject","Resource":format!("{family}2000000000000012")},
        {"Effect":"Deny","Action":"iam:GetProject","Resource":format!("{family}1000000000000002"),
            "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}}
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

    let mut compiler=Compiler::new(&snapshot);
    let first=compiler.compile(&base).unwrap();
    let first_cost=compiler.work;
    assert!(first_cost>0);
    // The seed project differs, including an exact Deny. The symbolic
    // output has to retain that distinction without redoing the work.
    let mut denied_seed=make("1000000000000001");
    let denied_base=snapshot.prepare_scoped_at(&mut denied_seed,7).unwrap();
    let second=compiler.compile(&denied_base).unwrap();
    assert_eq!(compiler.programs.len(),1);
    assert_eq!(compiler.work,first_cost);
    assert!(std::sync::Arc::ptr_eq(&first.0,&second.0));
    let wire=serde_json::to_value(&first).unwrap();
    let legacy:PlanNode=serde_json::from_value(wire.clone()).unwrap();
    let decoded:Plan=serde_json::from_value(serde_json::to_value(legacy).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(),wire);
    assert_eq!(first.lookup("1000000000000001"),Some(Visibility::Deny));
    assert_eq!(second.lookup("1000000000000000"),Some(Visibility::Allow));

    let domain=["1000000000000000","100000000000000001","1000000000000002"].map(str::to_owned);
    let bounded=compiler.compile_with_domain(&base,Some(&domain)).unwrap();
    let work=compiler.work;
    assert!(work-first_cost<first_cost);
    assert_eq!(bounded.lookup(&domain[0]),Some(Visibility::Allow));
    assert_eq!(bounded.lookup(&domain[1]),Some(Visibility::Deny));
    assert_eq!(bounded.lookup(&domain[2]),Some(Visibility::Unknown));
    assert_eq!(bounded.lookup("2000000000000012"),None);
    for id in &domain {assert_eq!(bounded.lookup(id),program.lookup(id));}
    let reuse=compiler.compile_with_domain(&denied_base,Some(&domain)).unwrap();
    assert_eq!(reuse.identity(),bounded.identity());
    assert_eq!(compiler.work,work);
    let other=compiler.compile_with_domain(&base,Some(&domain[1..])).unwrap();
    assert_ne!(other.identity(),bounded.identity());
    assert_eq!(other.lookup(&domain[0]),None);
    assert_eq!(other.lookup(&domain[2]),Some(Visibility::Unknown));
    assert!(compiler.compile_with_domain(&base,Some(&[])).is_err());

    let mut uncached_work=0;
    let mut compiler=Compiler::new(&snapshot);
    for offset in 0..32u64{
        let id=(1_000_000_000_000_000u64+offset).to_string();
        let mut seed=make(&id);
        let prepared=snapshot.prepare_scoped_at(&mut seed,7).unwrap();
        let old=compile_scoped(&prepared,&mut uncached_work).unwrap();
        let new=compiler.compile(&prepared).unwrap();
        assert_eq!(serde_json::to_value(old).unwrap(),serde_json::to_value(new).unwrap());
    }
    assert_eq!(compiler.work*32,uncached_work);
    assert_eq!(compiler.programs.len(),1);
    println!("32 valid seed projects, identical projected plans: work {uncached_work} -> {}",compiler.work);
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

#[cfg(feature="scoped-policy")]
#[test]
fn relation_projection_keeps_the_inspected_user_and_distinguishes_project_lists(){
    use super::{Decision,Request,Snapshot};
    use serde_json::json;
    const OWNER:&str="100000000000";
    const ENGINE:&str="111111111111";
    const SUBJECT:&str="arn:acloud:iam:::user/inspected";
    const OTHER:&str="arn:acloud:iam:::user/other";
    const A:&str="1000000000000000";
    const B:&str="1000000000000001";
    const C:&str="100000000000000002";
    const D:&str="100000000000000003";
    let uri=|id:&str|format!("arn:acloud:iam::{OWNER}:project/{id}");
    let actions=[("iam:GetUser","user"),("iam:ViewMemberPermissions","iam-target"),
        ("iam:ListGroups","iam-target"),("iam:ListRoles","iam-target")];
    let mut catalog=json!({"revision":7,"actions":{}});
    for (action,kind) in actions{
        catalog["actions"][action]=json!({"resource_types":{(kind):if kind=="user"{"arn:acloud:iam:::user/*"}else{"arn:acloud:iam:*:*:*"}},
            "required_types":[kind]});
    }
    let statements=json!([
        {"Effect":"Allow","Action":"iam:GetUser","Resource":SUBJECT,
            "Condition":{"StringEquals":{"aws:principalaccount":ENGINE}}},
        {"Effect":"Allow","Action":"iam:ViewMemberPermissions","Resource":SUBJECT,
            "Condition":{"StringNotEquals":{"acloud:workspaceproject":B}}},
        {"Effect":"Deny","Action":"iam:GetUser","Resource":SUBJECT,
            "Condition":{"StringEquals":{"acloud:workspaceproject":C}}},
        {"Effect":"Deny","Action":"iam:ViewMemberPermissions","Resource":OTHER},
        {"Effect":"Allow","Action":"iam:ListGroups","Resource":format!("arn:acloud:iam::{OWNER}:project/*")},
        {"Effect":"Deny","Action":"iam:ListGroups","Resource":uri(D)},
        {"Effect":"Allow","Action":"iam:ListRoles","Resource":[uri(A),uri(B)]},
    ]);
    let policy=json!({"Version":"2012-10-17","Statement":statements}).to_string();
    let docs=BTreeMap::from([("relations".to_owned(),policy)]);
    let snapshot=Snapshot::load_scoped_sharded(catalog.clone(),&docs,None).unwrap();
    let make=|action:&str, kind:&str, id:&str, subject:&str|->Request{
        let fixed=matches!(action,"iam:GetUser"|"iam:ViewMemberPermissions");
        let engine=if fixed{ENGINE}else{OWNER};
        let arn=if fixed{subject.to_owned()}else{uri(id)};
        serde_json::from_value(json!({"action":action,
            "caller":{"kind":"user","id":format!("arn:aws:iam::{engine}:user/viewer"),"account":engine,"identity_scopes":["relations"]},
            "checks":[{"action":action,"resource":arn,"resource_type":kind,"resource_account":engine,
                "attributes":{"acloud:resourcearn":arn,"acloud:workspaceaccount":OWNER,"acloud:workspaceproject":id}}]
        })).unwrap()
    };
    for (action,kind) in actions{
        for subject in [SUBJECT,OTHER]{
            let mut request=make(action,kind,A,subject);
            let base=snapshot.prepare_scoped_at(&mut request,7).unwrap();
            let plan=compile_scoped(&base,&mut 0).unwrap();
            for id in [A,B,C,D,"2000000000000000","300000000000000001"]{
                let mut request=make(action,kind,id,subject);
                let direct=snapshot.prepare_scoped_at(&mut request,7).unwrap().evaluate().decision;
                assert_eq!(plan.lookup(id),Some(match direct{
                    Decision::Allow=>Visibility::Allow,
                    Decision::ImplicitDeny|Decision::ExplicitDeny=>Visibility::Deny,
                    Decision::Indeterminate=>Visibility::Unknown,
                    d=>panic!("unexpected decision {d:?}"),
                }),"{action} {subject} {id}");
            }
        }
    }
    let policy=json!({"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":"iam:ViewMemberPermissions","Resource":SUBJECT},
        {"Effect":"Deny","Action":"iam:ViewMemberPermissions","Resource":SUBJECT,
            "Condition":{"StringLike":{"acloud:workspaceproject":"100*"}}}
    ]}).to_string();
    let snapshot=Snapshot::load_scoped_sharded(catalog,&BTreeMap::from([("relations".into(),policy)]),None).unwrap();
    let mut request=make("iam:ViewMemberPermissions","iam-target",A,SUBJECT);
    let base=snapshot.prepare_scoped_at(&mut request,7).unwrap();
    assert!(compile_scoped(&base,&mut 0).is_err());
}

#[cfg(feature="scoped-policy")]
#[test]
fn shared_policy_project_projection_preserves_the_fixed_resource_account(){
    fixed_resource_project_projection_preserves_resource_account("iam:GetPolicy","policy","policy","SharedReader");
    fixed_resource_project_projection_preserves_resource_account("iam:ListRoleSubjects","iam-target","role","shared-role");
}

#[cfg(all(feature="scoped-policy",test))]
fn fixed_resource_project_projection_preserves_resource_account(action:&str,kind:&str,segment:&str,id:&str){
    use super::{Decision,Request,Snapshot};
    use serde_json::json;
    let p0="1000000000000000";
    let p1="200000000000000001";
    for owner in ["100000000000","2000000000000000"]{
        for global in [false,true]{
            let canonical=if global{"".to_owned()}else{owner.to_owned()};
            let policy=format!("arn:acloud:iam::{canonical}:{segment}/{id}");
            let engine=if global||owner.len()==16{"111111111111"}else{owner};
            let doc=json!({"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":action,"Resource":policy,
                 "Condition":{"StringEquals":{"aws:principalaccount":engine,"aws:resourceaccount":engine}}},
                {"Effect":"Deny","Action":action,"Resource":policy,
                 "Condition":{"StringEquals":{"acloud:workspaceproject":p1}}}
            ]}).to_string();
            let snapshot=Snapshot::load_scoped_sharded(json!({
                "revision":7,"actions":{(action):{"resource_types":{(kind):"arn:acloud:iam::*:*"},"required_types":[kind]}}
            }),&BTreeMap::from([("shared".into(),doc)]),None).unwrap();
            let req=|project:&str, account:&str,arn:&str|->Request{
                serde_json::from_value(json!({"action":action,
                   "caller":{"kind":"user","id":format!("arn:aws:iam::{engine}:user/fixture"),"account":engine,"identity_scopes":["shared"]},
                   "checks":[{"action":action,"resource":arn,"resource_type":kind,"resource_account":engine,
                       "attributes":{"acloud:resourcearn":arn,"acloud:workspaceaccount":account,"acloud:workspaceproject":project}}]
                })).unwrap()
            };
            let mut seed=req(p0,owner,&policy);
            let mut compiler=Compiler::new(&snapshot);
            let plan=compiler.compile(&snapshot.prepare_scoped_at(&mut seed,7).unwrap()).unwrap();
            let first_cost=compiler.work;
            let mut another_seed=req(p1,owner,&policy);
            let reused=compiler.compile(&snapshot.prepare_scoped_at(&mut another_seed,7).unwrap()).unwrap();
            assert_eq!(compiler.work,first_cost);
            assert_eq!(reused.lookup(p0),Some(Visibility::Allow));
            assert_eq!(reused.lookup(p1),Some(Visibility::Deny));

            let different_arn=format!("arn:acloud:iam::{canonical}:{segment}/OtherReader");
            let different_arn=different_arn.to_ascii_lowercase();
            let mut other_resource=req(p0,owner,&different_arn);
            let different=compiler.compile(&snapshot.prepare_scoped_at(&mut other_resource,7).unwrap()).unwrap();
            assert_eq!(compiler.programs.len(),2);
            assert_eq!(different.lookup(p0),Some(Visibility::Deny));

            if global{
                let mut other_owner=req(p0,"300000000000",&policy);
                compiler.compile(&snapshot.prepare_scoped_at(&mut other_owner,7).unwrap()).unwrap();
                assert_eq!(compiler.programs.len(),3);
            }
            for (id,verdict,want) in [(p0,Decision::Allow,Visibility::Allow),(p1,Decision::ExplicitDeny,Visibility::Deny)]{
                let mut exact=req(id,owner,&policy);
                assert_eq!(snapshot.prepare_scoped_at(&mut exact,7).unwrap().evaluate().decision,verdict);
                assert_eq!(plan.lookup(id),Some(want));
            }
            if !global{
                let mut other=req(p0,"300000000000",&policy);
                assert!(compile_scoped(&snapshot.prepare_scoped_at(&mut other,7).unwrap(),&mut 0).is_err());
            }
        }
    }
}

#[cfg(all(feature="scoped-policy",test))]
#[test]
fn project_program_reuse_requires_the_same_rules_and_request_context(){
    use super::{Decision,Request,Snapshot};
    use serde_json::json;
    const ACCOUNT:&str="100000000000";
    const A:&str="1000000000000000";
    const B:&str="1000000000000001";
    const ACTION:&str="iam:ListScopeRoleGrants";
    let uri=|id:&str|format!("arn:acloud:iam::{ACCOUNT}:project/{id}");
    let header=json!({"revision":7,"actions":{(ACTION):{
        "resource_types":{"iam-target":"arn:acloud:iam::*:*"},"required_types":["iam-target"]},
        "iam:GetProject":{"resource_types":{"project":"arn:acloud:iam::*:*"},"required_types":["project"]}}});
    let docs=BTreeMap::from([
        ("common".into(),json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":ACTION,"Resource":"*",
             "Condition":{"StringEquals":{"aws:principaltag/team":"allowed"}}}]}).to_string()),
        ("irrelevant".into(),json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"iam:GetProject","Resource":uri(A)}]}).to_string()),
        ("local".into(),json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Deny","Action":ACTION,"Resource":uri(B)}]}).to_string()),
    ]);
    let snapshot=Snapshot::load_scoped_sharded(header,&docs,None).unwrap();
    let request=|scopes:&[&str],username:&str,project:&str|->Request{
        let arn=uri(project);
        serde_json::from_value(json!({"action":ACTION,"caller":{
            "kind":"user","id":format!("arn:aws:iam::{ACCOUNT}:user/engineer"),"account":ACCOUNT,
            "identity_scopes":scopes,"attributes":{"aws:principaltag/team":username}
        },"checks":[{"action":ACTION,"resource":arn,"resource_type":"iam-target","resource_account":ACCOUNT,
            "attributes":{"acloud:resourcearn":arn,"acloud:workspaceaccount":ACCOUNT,"acloud:workspaceproject":project}}]})).unwrap()
    };
    let mut compiler=Compiler::new(&snapshot);
    let cases=[
        (&["common"][..],"allowed",[Visibility::Allow,Visibility::Allow],1),
        (&["common","irrelevant"][..],"allowed",[Visibility::Allow,Visibility::Allow],1),
        (&["common"][..],"other",[Visibility::Deny,Visibility::Deny],2),
        (&["common","local"][..],"allowed",[Visibility::Allow,Visibility::Deny],3),
    ];
    for (scopes,username,expected,unique) in cases {
        let mut seed=request(scopes,username,A);
        let projected=compiler.compile(&snapshot.prepare_scoped_at(&mut seed,7).unwrap()).unwrap();
        assert_eq!(compiler.programs.len(),unique);
        for (project,want) in [A,B].into_iter().zip(expected){
            let mut exact=request(scopes,username,project);
            let decision=snapshot.prepare_scoped_at(&mut exact,7).unwrap().evaluate().decision;
            assert_eq!(Some(want),projected.lookup(project));
            assert_eq!(want,match decision{
                Decision::Allow=>Visibility::Allow,
                Decision::ExplicitDeny|Decision::ImplicitDeny=>Visibility::Deny,
                other=>panic!("unexpected Decision: {other:?}"),
            });
        }
    }
}

#[cfg(feature="scoped-policy")]
#[test]
fn dns_scope_project_set_agrees_with_exact_policy() {
    use super::{Decision,Request,Snapshot};
    use serde_json::json;
    const ACCOUNT:&str="100000000000";
    const ACTION:&str="dns:ListZones";
    const IDS:[&str;6]=["1000000000000000","1000000000000001","1000000000000002",
        "100000000000000001","1009000000000000","2000000000000001"];
    let family=format!("arn:acloud:dns::{ACCOUNT}:scope/project/");
    let doc=json!({"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":ACTION,"Resource":"arn:acloud:dns::*:scope/project/100*"},
        {"Effect":"Allow","Action":ACTION,"Resource":"arn:acloud:dns::100000000000:scope/account/*"},
        {"Effect":"Allow","Action":"dns:ListRecords","Resource":"*"},
        {"Effect":"Deny","Action":ACTION,"Resource":"arn:acloud:dns::*:scope/*",
         "Condition":{"StringEquals":{"acloud:workspaceproject":[IDS[1],IDS[3]]}}},
        {"Effect":"Deny","Action":ACTION,"Resource":"*",
         "Condition":{"ArnLike":{"acloud:resourcearn":"arn:acloud:dns::*:scope/project/1009*"}}},
        {"Effect":"Deny","Action":ACTION,"Resource":"arn:acloud:dns::200000000000:scope/project/*"}
    ]});
    let header=json!({"revision":7,"actions":{(ACTION):{
        "resource_types":{"dns-scope":"arn:acloud:dns::*:scope/*"},"required_types":["dns-scope"]
    }}});
    let snapshot=Snapshot::load_scoped(header,&BTreeMap::from([("fixture/dns".into(),doc.to_string())])).unwrap();
    let request=|id:&str,arn:String|->Request{
        serde_json::from_value(json!({"action":ACTION,
            "caller":{"kind":"user","id":format!("arn:aws:iam::{ACCOUNT}:user/fixture"),
                "account":ACCOUNT,"identity_scopes":["fixture/dns"]},
            "checks":[{"action":ACTION,"resource":arn,"resource_type":"dns-scope","resource_account":ACCOUNT,
                "attributes":{"acloud:resourcearn":arn,"acloud:workspaceaccount":ACCOUNT,"acloud:workspaceproject":id}}]
        })).unwrap()
    };
    let mut seed=request(IDS[0],format!("{family}{}",IDS[0]));
    let plan=compile_scoped(&snapshot.prepare_scoped_at(&mut seed,7).unwrap(),&mut 0).unwrap();
    for (id,want) in IDS.into_iter().zip([true,false,true,false,false,false]){
        let mut exact=request(id,format!("{family}{id}"));
        let decision=snapshot.prepare_scoped_at(&mut exact,7).unwrap().evaluate().decision;
        assert_eq!(decision==Decision::Allow,want,"{id}");
        assert_eq!(plan.lookup(id),Some(if want{Visibility::Allow}else{Visibility::Deny}),"{id}");
    }
    let mut invalid=request(IDS[0],format!("arn:acloud:dns::{ACCOUNT}:scope/account/{ACCOUNT}"));
    assert!(compile_scoped(&snapshot.prepare_scoped_at(&mut invalid,7).unwrap(),&mut 0).is_err());
}
