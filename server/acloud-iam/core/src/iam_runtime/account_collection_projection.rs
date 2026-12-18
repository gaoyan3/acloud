//! Partition typed account selectors by immutable public account ID.
//! A predicate can be finite, cofinite, or refuse to project unsupported syntax.
use super::Pattern;
use std::collections::BTreeSet;
use serde::{Deserialize,Serialize};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd,Serialize,Deserialize)]
#[serde(try_from="String",into="String")]
pub(crate) struct AccountId(u64);
const LEGACY_MIN:u64=1_000_000_000_000_000;

impl AccountId {
    fn parse(s: &str) -> Option<Self> {
        if !matches!(s.len(),12|16)||s.starts_with('0')||!s.bytes().all(|c|c.is_ascii_digit()){
            return None;
        }
        Some(Self(s.parse().ok()?))
    }
    fn legacy(self)->bool{self.0>=LEGACY_MIN}
}

impl TryFrom<String> for AccountId {
    type Error=&'static str;
    fn try_from(value:String)->Result<Self,Self::Error>{
        Self::parse(&value).ok_or("invalid account projection ID")
    }
}
impl From<AccountId> for String {
    fn from(id:AccountId)->Self{
        id.0.to_string()
    }
}

#[derive(Clone, Debug, Eq, PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountSet {
    // Membership outside the finite exceptions.
    outside: bool,
    #[serde(default,skip_serializing_if="is_false")]
    outside_legacy: bool,
    flips: BTreeSet<AccountId>,
}

fn is_false(value:&bool)->bool{!*value}

impl AccountSet {
    fn whole() -> Self {
        Self { outside: true, outside_legacy:true, flips:BTreeSet::new() }
    }

    fn empty() -> Self {
        Self { outside: false, outside_legacy:false, flips:BTreeSet::new() }
    }

    fn one(id:AccountId) -> Self {
        Self { outside: false, outside_legacy:false, flips:BTreeSet::from([id]) }
    }

    fn outside_for(&self,id:AccountId)->bool{
        if id.legacy(){self.outside_legacy}else{self.outside}
    }
    fn contains(&self, id: AccountId) -> bool {
        self.outside_for(id) ^ self.flips.contains(&id)
    }

    fn complement(mut self) -> Self {
        self.outside = !self.outside;
        self.outside_legacy = !self.outside_legacy;
        self
    }

    fn combine(&self, other: &Self, op: impl Fn(bool,bool)->bool) -> Self {
        let outside=op(self.outside,other.outside);
        let outside_legacy=op(self.outside_legacy,other.outside_legacy);
        let flips=self.flips.union(&other.flips).copied().filter(|id|
            op(self.contains(*id),other.contains(*id)) != if id.legacy(){outside_legacy}else{outside}).collect();
        Self{outside,outside_legacy,flips}
    }

    fn union(&self, other: &Self) -> Self {
        self.combine(other,|a,b|a||b)
    }

    fn intersect(&self, other: &Self) -> Self {
        self.combine(other,|a,b|a&&b)
    }

    fn subtract(&self, other: &Self) -> Self {
        self.combine(other,|a,b|a&&!b)
    }
}

const PREFIX:&str="arn:acloud:iam::";
#[derive(Clone,Copy)]
enum AccountFamily { Iam, Dns }
impl AccountFamily {
    fn fields(self)->(&'static str,&'static str,&'static str){
        match self{
            Self::Iam=>(PREFIX,"arn:acloud:iam:*:","account/"),
            Self::Dns=>("arn:acloud:dns::","arn:acloud:dns:*:","scope/account/"),
        }
    }
    fn arn(self,id:&str)->String{
        let (prefix,_,stem)=self.fields();
        format!("{prefix}{id}:{stem}{id}")
    }
}

fn field(s:&str) -> Result<AccountSet,()> {
    if s=="*" {return Ok(AccountSet::whole());}
    if s.contains(['*','?','$']) {return Err(());}
    Ok(AccountId::parse(s).map_or_else(AccountSet::empty,AccountSet::one))
}

// A directory account's ARN repeats the immutable public ID. The two
// fields must describe the same ID, so AND their predicates. Only exact
// account fields and a whole-field wildcard are recognized in this draft.
#[cfg(test)]
fn resource(selector:&str)->Result<AccountSet,()>{resource_for(selector,AccountFamily::Iam)}

fn resource_for(selector:&str,family:AccountFamily)->Result<AccountSet,()>{
    let (prefix,wild_region,stem)=family.fields();
    if selector=="*" {return Ok(AccountSet::whole());}
    let i=selector.find(['*','?','$']).unwrap_or(selector.len());
    let anchor=&selector[..i];
    if !prefix.starts_with(anchor)&&!anchor.starts_with(prefix){
        return Ok(AccountSet::empty());
    }
    let s=selector.strip_prefix(prefix).or_else(||selector.strip_prefix(wild_region)).ok_or(())?;
    let Some((authority,object))=s.split_once(':') else {
        return if s.contains(['*','?','$']) {Err(())} else {Ok(AccountSet::empty())};
    };
    let owner=field(authority)?;
    if owner==AccountSet::empty(){return Ok(owner);}
    if object=="*"||matches!(family,AccountFamily::Dns)&&object=="scope/*" {return Ok(owner);}
    let Some(id)=object.strip_prefix(stem) else {
        let anchor=&object[..object.find(['*','?','$']).unwrap_or(object.len())];
        // The canonical resource component always starts with account/.
        // In particular arn:...:*:role/* can never match this directory.
        if !anchor.starts_with(stem)&&!stem.starts_with(anchor){
            return Ok(AccountSet::empty());
        }
        return if object.contains(['*','?','$']){Err(())}else{Ok(AccountSet::empty())};
    };
    Ok(owner.intersect(&field(id)?))
}

#[cfg(test)]
fn compiled_resource(pattern:&Pattern)->Result<AccountSet,()>{compiled_resource_for(pattern,AccountFamily::Iam)}

fn compiled_resource_for(pattern:&Pattern,family:AccountFamily)->Result<AccountSet,()>{
    let (prefix,_,_)=family.fields();
    match pattern {
        Pattern::Exact(value)|Pattern::Simple(value,_)=>resource_for(value,family),
        Pattern::Template(template)=>{
            if !prefix.starts_with(&template.prefix)&&!template.prefix.starts_with(prefix){
                return Ok(AccountSet::empty());
            }
            // Static ARN templates may have wildcard account fields.
            // Substituted bytes are literals in the real engine and must
            // never be interpreted as wildcard characters by projection.
            if template.source.contains("${"){return Err(());}
            resource_for(&template.source,family)
        }
    }
}

#[cfg(test)]
fn resource_set(inputs:&[&str],inverted:bool)->Result<AccountSet,()>{
    let mut set=AccountSet::empty();
    let mut unknown=false;
    for raw in inputs{
        match resource(raw){
            Ok(x)=>set=set.union(&x),
            Err(())=>unknown=true,
        }
        if set==AccountSet::whole(){break;}
    }
    if unknown&&set!=AccountSet::whole(){return Err(());}
    Ok(if inverted{set.complement()}else{set})
}

// Requiring both account metadata visibility and console admission
// uses the same account ID, never borrowing permissions from two rows.
#[cfg(feature="scoped-policy")]
const ACCOUNT_CONTEXT:&[&str]=&["acloud:workspaceaccount","acloud:resourcearn",
    "aws:principalaccount","aws:resourceaccount","aws:principalarn"];

#[cfg(feature="scoped-policy")]
fn exact_arn_id(text:&str,prefix:&str,suffix:impl Fn(&str,&str)->bool)->Option<AccountId>{
    let (number,object)=text.strip_prefix(prefix)?.split_once(':')?;
    suffix(number,object).then_some(AccountId::parse(number)?)
}

#[cfg(feature="scoped-policy")]
fn principal_pattern(text:&str, user:&str)->Result<AccountSet,()>{
    let prefix="arn:aws:iam::";
    let end=text.find(['*','?','$']).unwrap_or(text.len());
    if !text[..end].starts_with(prefix)&&!prefix.starts_with(&text[..end]){
        return Ok(AccountSet::empty());
    }
    let (owner,object)=text.strip_prefix(prefix).and_then(|s|s.split_once(':')).ok_or(())?;
    let owner=field(owner)?;
    if object=="*"||object=="user/*"||object==format!("user/{user}"){return Ok(owner);}
    if object.contains(['*','?','$']) {return Err(());}
    Ok(AccountSet::empty())
}

#[cfg(feature="scoped-policy")]
#[cfg(test)]
fn clause_boundaries(clause:&crate::aws::Clause,user:&str)->Result<BTreeSet<AccountId>,()>{
    clause_boundaries_for(clause,user,AccountFamily::Iam)
}
#[cfg(feature="scoped-policy")]
fn clause_boundaries_for(clause:&crate::aws::Clause,user:&str,family:AccountFamily)->Result<BTreeSet<AccountId>,()>{
    let (prefix,_,stem)=family.fields();
    use crate::aws::AccountClauseAtoms;
    let mut keys=BTreeSet::new();
    match clause.account_clause_atoms(ACCOUNT_CONTEXT)?{
        AccountClauseAtoms::Invariant=>{},
        AccountClauseAtoms::Exact(values)=>{
            keys.extend(values.iter().filter_map(|value|match clause.key.as_str(){
                "acloud:resourcearn"=>exact_arn_id(value,prefix,|id,resource|resource.strip_prefix(stem)==Some(id)),
                "aws:principalarn"=>exact_arn_id(value,"arn:aws:iam::",|_,resource|resource.strip_prefix("user/")==Some(user)),
                _=>AccountId::parse(value),
            }));
        },
        AccountClauseAtoms::Arn(values)=>{
            for value in values{
                let set=match clause.key.as_str(){
                    "acloud:resourcearn"=>resource_for(&value,family)?,
                    "aws:principalarn"=>principal_pattern(&value,user)?,
                    // ARN operations on scalar account-number text aren't
                    // projected until their unknown behaviour is tested.
                    _=>return Err(()),
                };
                keys.extend(set.flips);
            }
        }
    }
    Ok(keys)
}

#[cfg(test)]
fn managed_accounts(
    read_allow:&AccountSet, read_excluded:&AccountSet,
    console_allow:&AccountSet, console_excluded:&AccountSet,
)->AccountSet{
    read_allow.subtract(read_excluded).intersect(&console_allow.subtract(console_excluded))
}

#[cfg(test)]
mod tests{
    use super::*;
    const A:&str="100000000000";
    const B:&str="100000000001";
    const C:&str="999999999999";
    fn account(s:&str)->AccountId{AccountId::parse(s).unwrap()}
    fn arn(x:&str,y:&str)->String{format!("{PREFIX}{x}:account/{y}")}

    #[test]
    fn repeated_identity_is_intersection_not_union(){
        assert_eq!(resource(&arn(A,B)),Ok(AccountSet::empty()));
        assert_eq!(resource(&arn(A,"*")),Ok(AccountSet::one(account(A))));
        assert_eq!(resource(&arn("*",B)),Ok(AccountSet::one(account(B))));
        assert_eq!(resource(&arn("*","*")),Ok(AccountSet::whole()));
        assert_eq!(resource(&format!("{PREFIX}*:role/name")),Ok(AccountSet::empty()));
        assert_eq!(resource(&format!("{PREFIX}*:role/*")),Ok(AccountSet::empty()));
        assert_eq!(resource(&format!("{PREFIX}*:policy/*")),Ok(AccountSet::empty()));
        assert_eq!(resource(&format!("{PREFIX}*:*")),Ok(AccountSet::whole()));
    }

    #[test]
    fn complement_flips_exact_ids_not_the_off_scope_universe(){
        let allow=resource_set(&[&arn(A,A),&arn(B,B)],true).unwrap();
        assert!(!allow.contains(account(A)));
        assert!(!allow.contains(account(B)));
        assert!(allow.contains(account(C)));
        let x=resource_set(&[&arn("10000*","*")],false);
        assert_eq!(x,Err(()));
        assert_eq!(resource_set(&[&arn("10000*","*"),"*"],true),Ok(AccountSet::empty()));
    }

    #[test]
    fn supported_static_predictions_match_the_existing_engine() {
        let patterns=[
            "*".to_owned(),
            "arn:acloud:iam::*:*".into(),
            "arn:acloud:iam:*:*:*".into(),
            arn("*","*"),
            arn(A,A),arn(A,"*"),arn("*",B),arn(A,B),
            arn("10000*","*"),arn("*","?00000000001"),
            "arn:acloud:iam::*:role/*".into(),
            "arn:acloud:iam::100000000000:account/${aws:PrincipalAccount}".into(),
            "arn:acloud:dns::100000000000:zone/*".into(),
        ];
        for condition in patterns{
            let real=Pattern::compile(&condition,false,true,true).unwrap();
            let result=compiled_resource(&real);
            for id in [A,B,C,"438422151125","271234567890","876987654321"] {
                let Ok(ref set)=result else{continue;};
                assert_eq!(real.matches(&arn(id,id),&Default::default()),Some(set.contains(account(id))),
                    "{condition} on {id}");
            }
        }
    }

    #[cfg(feature="scoped-policy")]
    #[test]
    fn finite_clauses_cover_exact_and_negative_account_boundaries() {
        use serde_json::json;
        let exact=super::super::Clause::compile_document("StringNotEquals",
            "acloud:workspaceaccount".into(),json!([A,B]),true).unwrap();
        assert_eq!(clause_boundaries(&exact,"demo"),Ok(BTreeSet::from([account(A),account(B)])));

        let resources=super::super::Clause::compile_document("ArnLike",
            "acloud:resourcearn".into(),json!([arn(A,"*"),arn("*",B)]),true).unwrap();
        assert_eq!(clause_boundaries(&resources,"demo"),Ok(BTreeSet::from([account(A),account(B)])));

        let fixed_user=super::super::Clause::compile_document("ArnEquals",
            "aws:principalarn".into(),json!(format!("arn:aws:iam::{A}:user/demo")),true).unwrap();
        assert_eq!(clause_boundaries(&fixed_user,"demo"),Ok(BTreeSet::from([account(A)])));
        assert_eq!(clause_boundaries(&fixed_user,"other"),Ok(BTreeSet::new()));

        let partial=super::super::Clause::compile_document("StringLike",
            "acloud:workspaceaccount".into(),json!("10*"),true).unwrap();
        assert_eq!(clause_boundaries(&partial,"demo"),Err(()));
        let rhs=super::super::Clause::compile_document("StringEquals",
            "aws:username".into(),json!("${aws:principalaccount}"),true).unwrap();
        assert_eq!(clause_boundaries(&rhs,"demo"),Err(()));
    }

    #[test]
    fn relation_checks_cannot_hide_uncertainty_behind_another_deny(){
        let yes=AccountProof{allow:AccountSet::whole(),indeterminate:AccountSet::empty()};
        let partial=AccountProof{allow:AccountSet::one(account(A)),indeterminate:AccountSet::one(account(B))};
        let deny=AccountProof{allow:AccountSet::empty(),indeterminate:AccountSet::empty()};
        assert_eq!(yes.all_known(&partial).admits(A),Ok(true));
        for result in [deny.all_known(&partial),partial.all_known(&deny),partial.with_missing_action()]{
            assert_eq!(result.admits(A),Ok(false));
            assert_eq!(result.admits(B),Err(()));
            assert_eq!(result.admits(C),Ok(false));
        }
    }

    #[test]
    fn restrict_local_proof_preserves_allow_deny_and_uncertainty() {
        let [allowed,denied,unknown,unrelated]=["123456789012","123456789013",
            "1234567890123456","1234567890123457"].map(|n|AccountId::parse(n).unwrap());
        let proof=AccountProof{
            allow:AccountSet::whole().subtract(&AccountSet::one(denied)),
            indeterminate:AccountSet::one(unknown),
        };
        let scoped=proof.clone().restrict(&[allowed,denied,unknown]);
        for id in [allowed,denied,unknown]{
            let number=String::from(id);
            assert_eq!(scoped.admits(&number),proof.admits(&number));
        }
        assert_eq!(scoped.admits(&String::from(unrelated)),Ok(false));
        assert_eq!(scoped.admits(&String::from(unknown)),Err(()));
    }

    #[test]
    fn account_permissions_cannot_be_borrowed_across_accounts(){
        let a=AccountSet::one(account(A));
        let b=AccountSet::one(account(B));
        let everything=AccountSet::whole();
        let empty=AccountSet::empty();
        assert_eq!(managed_accounts(&a,&empty,&b,&empty),empty);
        let denied=managed_accounts(&everything,&a,&everything,&b);
        assert!(!denied.contains(account(A)));
        assert!(!denied.contains(account(B)));
        assert!(denied.contains(account(C)));
    }
}

#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountProof{
    pub(crate) allow:AccountSet,
    pub(crate) indeterminate:AccountSet,
}
impl AccountProof {
    pub(crate) fn denied()->Self{
        Self{allow:AccountSet::empty(),indeterminate:AccountSet::empty()}
    }

    // Console entry is checked only once the same account's metadata
    // is allowed. This also preserves metadata uncertainty priority.
    pub(crate) fn then(&self,entry:&Self)->Self{
        Self{allow:self.allow.intersect(&entry.allow),
            indeterminate:self.indeterminate.union(&self.allow.intersect(&entry.indeterminate))}
    }
    // An unavailable subsequent action affects only accounts that passed
    // the previous one; denied accounts need not prove later actions.
    pub(crate) fn then_optional(&self,next:Option<&Self>)->Self{
        next.map_or_else(||Self{allow:AccountSet::empty(),indeterminate:self.indeterminate.union(&self.allow)},
            |next|self.then(next))
    }
    // Relation lists evaluate all required actions in the same scope.
    // An unknown action remains unknown even if another action denied.
    pub(crate) fn all_known(&self,next:&Self)->Self{
        Self{allow:self.allow.intersect(&next.allow),
             indeterminate:self.indeterminate.union(&next.indeterminate)}
    }
    pub(crate) fn with_missing_action(mut self)->Self{
        self.allow=AccountSet::empty();
        self
    }
    pub(crate) fn admits(&self,number:&str)->Result<bool,()>{
        let account=AccountId::parse(number).ok_or(())?;
        if self.indeterminate.contains(account){return Err(());}
        Ok(self.allow.contains(account))
    }
    // Restrict the proof, not the policy: no new Allow and no unknown
    // decision can become known for a requested account.
    pub(crate) fn restrict(self, ids:&[AccountId])->Self{
        let domain=AccountSet{outside:false,outside_legacy:false,flips:ids.iter().copied().collect()};
        Self{allow:self.allow.intersect(&domain),indeterminate:self.indeterminate.intersect(&domain)}
    }
    pub(crate) fn terms(&self)->usize{self.allow.flips.len()+self.indeterminate.flips.len()}
}

pub(super) fn relevant_rule(rule:&super::Rule)->bool{
    let attrs=super::Attributes::new();
    ["iam:getaccount","iam:viewaccountconsole","iam:listprojects","dns:listzones"].iter().any(|action|rule.action.matches(action,&attrs)==Some(true))
}

pub(super) fn relevant_fixed_user_rule(rule:&super::Rule)->bool{
    let attrs=super::Attributes::new();
    ["iam:getuser","iam:viewmemberpermissions"].iter().any(|action|rule.action.matches(action,&attrs)==Some(true))
}

pub(crate) const MAX_CHECKS:usize=512;
pub(crate) const MAX_LOCAL_DOMAIN:usize=4;
pub(crate) const MAX_RESPONSE_TERMS:usize=4096;
pub(crate) use proof::{plan_account_domain,Budget};
#[cfg(test)]
pub(crate) use proof::plan_account;

mod proof {
    use super::*;
    use super::super::{AccessMode, Caller, CallerKind, Effect, EvalMemo, KeyKind, Plan, Rule, Subject, TuplePlan, Value, WorkStats};

    const MAX_RULES:usize=8192;
    const MAX_BOUNDARIES:usize=1024;
    const MAX_WORK:usize=16_384;
    const MAX_REQUEST_WORK:usize=65_536;

    #[derive(Default)]
    pub(crate) struct Budget(usize);
    impl Budget{
        fn consume(&mut self,count:usize)->Result<(),()>{
            self.0=self.0.checked_add(count).ok_or(())?;
            if self.exhausted(){Err(())}else{Ok(())}
        }
        pub(crate) fn exhausted(&self)->bool{self.0>MAX_REQUEST_WORK}
    }


    #[derive(Default)]
    struct Coverage {
        allow:Option<AccountSet>,
        deny:Option<AccountSet>,
        uncertain_allow:Option<AccountSet>,
        uncertain_deny:Option<AccountSet>,
    }
    impl Coverage {
        fn finish(self)->(AccountSet,AccountSet){
            let allow=self.allow.unwrap_or_else(AccountSet::empty);
            let deny=self.deny.unwrap_or_else(AccountSet::empty);
            let unknown_allow=self.uncertain_allow.unwrap_or_else(AccountSet::empty);
            let unknown_deny=self.uncertain_deny.unwrap_or_else(AccountSet::empty);
            let known_allow=allow.subtract(&deny).subtract(&unknown_deny);
            let unknown=unknown_deny.union(&unknown_allow.subtract(&allow)).subtract(&deny);
            (known_allow,unknown)
        }
    }
    #[cfg(test)]
    fn arn(id:&str)->String{AccountFamily::Iam.arn(id)}

    fn prove_resource(rule:&Rule,family:AccountFamily)->Result<AccountSet,()>{
        let selector=rule.resource.as_ref().ok_or(())?;
        if selector.items.len()>MAX_BOUNDARIES{return Err(());}
        let mut set=AccountSet::empty();
        let mut unsupported=false;
        for pattern in &selector.items{
            match compiled_resource_for(pattern,family){
                Ok(proof)=>set=set.union(&proof),
                Err(())=>unsupported=true,
            }
            if set==AccountSet::whole(){break;}
        }
        if unsupported&&set!=AccountSet::whole(){return Err(());}
        Ok(if selector.inverted{set.complement()}else{set})
    }

    const WORKSPACE_ACCOUNT:&str="acloud:workspaceaccount";
    const FIXED_USER_ARN_PREFIX:&str="arn:acloud:iam:::user/";
    const SYSTEM_ENGINE_ACCOUNT:&str="111111111111";

    #[derive(Clone,Copy)]
    enum Target<'a>{ Account(&'a str,AccountFamily), FixedUser }

    fn is_fixed_user_rule(action:&str,kind:&str)->bool{
        matches!((action,kind),("iam:getuser","user")|("iam:viewmemberpermissions","iam-target"))
    }

    fn reads_workspace_account(pattern:&Pattern)->bool{
        matches!(pattern,Pattern::Template(template) if template.reads_key(WORKSPACE_ACCOUNT))
    }

    fn validate_fixed_user(plan:&Plan<'_>,target:&TuplePlan<'_>)->Result<(),()>{
        let t=target.tuple;
        let user=t.resource.strip_prefix(FIXED_USER_ARN_PREFIX).ok_or(())?;
        if user.is_empty()||!user.bytes().all(|b|b.is_ascii_alphanumeric()||b"-_.@+".contains(&b)){
            return Err(());
        }
        let engine=SYSTEM_ENGINE_ACCOUNT;
        let requester_prefix=format!("arn:aws:iam::{engine}:user/");
        let requester=plan.caller.id.strip_prefix(&requester_prefix).ok_or(())?;
        if requester.is_empty()||requester.contains('/')||plan.caller.account.as_deref()!=Some(engine)
            ||t.resource_account.as_deref()!=Some(engine)||target.attrs.contains_key("acloud:workspaceproject"){
            return Err(());
        }
        if !matches!(target.attrs.get(WORKSPACE_ACCOUNT),Some(Value::Text(number)) if AccountId::parse(number).is_some()){
            return Err(());
        }
        for (key,value) in [("acloud:resourcearn",t.resource.as_str()),
            ("aws:principalaccount",engine),("aws:resourceaccount",engine),("aws:principalarn",plan.caller.id.as_str())]{
            if !matches!(target.attrs.get(key),Some(Value::Text(actual)) if actual==value){return Err(());}
        }
        let registry=plan.snapshot.actions.get(&t.action).and_then(|a|a.resource_types.get(&t.resource_type)).ok_or(())?;
        if reads_workspace_account(registry)||registry.matches(&t.resource,&target.attrs)!=Some(true){return Err(());}
        Ok(())
    }

    fn validate<'a>(plan:&'a Plan<'_>,target:&TuplePlan<'_>)->Result<Target<'a>,()>{
        let t=target.tuple;
        if target.mode!=AccessMode::Union||plan.overlay.is_some()
            ||plan.caller.kind!=CallerKind::User||plan.caller.role_arn.is_some(){
            return Err(());
        }
        if is_fixed_user_rule(&t.action,&t.resource_type){
            validate_fixed_user(plan,target)?;
            return Ok(Target::FixedUser);
        }
        let family=match (t.action.as_str(),t.resource_type.as_str()){
            ("iam:getaccount","account")|("iam:viewaccountconsole"|"iam:listprojects"|"iam:listgroups"|"iam:listroles","iam-target")=>AccountFamily::Iam,
            ("dns:listzones","dns-scope") if !target.attrs.contains_key("acloud:workspaceproject")=>AccountFamily::Dns,
            _=>return Err(()),
        };
        let (prefix,_,stem)=family.fields();
        let (public,object)=t.resource.strip_prefix(prefix).and_then(|s|s.split_once(':')).ok_or(())?;
        let repeated=object.strip_prefix(stem).ok_or(())?;
        let id=AccountId::parse(public).ok_or(())?;
        let account=if id.legacy(){"111111111111"}else{public};
        let user=plan.caller.id.strip_prefix(&format!("arn:aws:iam::{account}:user/")).ok_or(())?;
        if user.is_empty()||user.contains('/')||public!=repeated
            ||plan.caller.account.as_deref()!=Some(account)||t.resource_account.as_deref()!=Some(account){
            return Err(());
        }
        let registry=plan.snapshot.actions.get(&t.action).and_then(|a|a.resource_types.get(&t.resource_type)).ok_or(())?;
        if compiled_resource_for(registry,family)?!=AccountSet::whole(){return Err(());}
        for (key,value) in [("acloud:workspaceaccount",public),("acloud:resourcearn",&t.resource),
            ("aws:principalaccount",account),("aws:resourceaccount",account),("aws:principalarn",&plan.caller.id)]{
            if !matches!(target.attrs.get(key),Some(Value::Text(actual)) if actual==value){return Err(());}
        }
        Ok(Target::Account(user,family))
    }

    fn fixed_user_resource(rule:&Rule,target:&TuplePlan<'_>)->Result<AccountSet,()>{
        let resource=rule.resource.as_ref().ok_or(())?;
        if resource.items.len()>MAX_BOUNDARIES||resource.items.iter().any(reads_workspace_account){return Err(());}
        Ok(if resource.matches(&target.tuple.resource,&target.attrs)==Some(false){
            AccountSet::empty()
        }else{AccountSet::whole()})
    }

    fn fixed_user_boundaries(clause:&crate::aws::Clause)->Result<BTreeSet<AccountId>,()>{
        match clause.account_clause_atoms(&[WORKSPACE_ACCOUNT])?{
            crate::aws::AccountClauseAtoms::Invariant=>Ok(BTreeSet::new()),
            crate::aws::AccountClauseAtoms::Exact(atoms)=>Ok(atoms.iter().filter_map(|v|AccountId::parse(v)).collect()),
            crate::aws::AccountClauseAtoms::Arn(_)=>Err(()),
        }
    }

    fn decision(rule:&Rule,caller:&Caller,target:&TuplePlan<'_>,mode:Target<'_>,id:AccountId)->Option<bool>{
        let public=id.0.to_string();
        let mut tuple=target.tuple.clone();
        let mut attrs=target.attrs.clone();
        if let Target::Account(user,family)=mode{
            let account=if id.legacy(){SYSTEM_ENGINE_ACCOUNT}else{public.as_str()};
            tuple.resource=family.arn(&public);
            tuple.resource_account=Some(account.into());
            attrs.insert("acloud:resourcearn".into(),Value::Text(tuple.resource.clone()));
            attrs.insert("aws:principalarn".into(),Value::Text(format!("arn:aws:iam::{account}:user/{user}")));
            for key in ["aws:principalaccount","aws:resourceaccount"]{
                attrs.insert(key.into(),Value::Text(account.into()));
            }
        }
        // An inspected user stays the same resource, with the same engine
        // identity, across every account. Only its authorization scope varies.
        attrs.insert(WORKSPACE_ACCOUNT.into(),Value::Text(public));
        // Every accepted rule is identity-only and has no principal clause;
        // the synthetic caller's variable-bearing attributes are above.
        rule.applies(&Subject{caller},&tuple,&attrs,&mut EvalMemo::default(),None,&mut WorkStats::default()).0
    }

    fn merge(slot:&mut Option<AccountSet>,set:AccountSet){
        if set==AccountSet::empty(){return;}
        *slot=Some(slot.take().map_or_else(||set.clone(),|old|old.union(&set)));
    }

    #[cfg(test)]
    pub(crate) fn plan_account(plan:&Plan<'_>,budget:&mut Budget)->Result<AccountProof,()>{
        plan_account_domain(plan,budget,None)
    }

    pub(crate) fn plan_account_domain(plan:&Plan<'_>,budget:&mut Budget,domain:Option<&[AccountId]>)->Result<AccountProof,()>{
        if domain.is_some_and(|ids|ids.is_empty()||ids.len()>MAX_LOCAL_DOMAIN){return Err(());}
        let [target]=plan.tuples.as_slice() else{return Err(());};
        let mode=validate(plan,target)?;
        let mut coverage=Coverage::default();
        let mut visited=0;
        let mut work=0;
        for group in &target.groups{
            if group.kind!=KeyKind::Identity||!group.pages.is_empty(){return Err(());}
            for page in group.sources(plan.snapshot){
                let scopes=match mode{
                    Target::Account(..) if matches!(target.tuple.action.as_str(),"iam:listgroups"|"iam:listroles")=>
                        page.owner.relation_collection_rules.as_ref(),
                    Target::Account(..)=>page.owner.account_collection_rules.as_ref(),
                    Target::FixedUser=>page.owner.fixed_user_account_rules.as_ref(),
                }.ok_or(())?;
                let Some(ids)=scopes.get(group.scope) else{continue;};
                budget.consume(ids.len())?;
                visited+=ids.len();
                if visited>MAX_RULES{return Err(());}
                for &id in ids{
                    let rule=&page.owner.rules[id];
                    if rule.action.matches(&target.tuple.action,&target.attrs)!=Some(true){continue;}
                    if rule.principal.is_some(){return Err(());}
                    // Canonical exact ARNs encode one finite account ID each.
                    // Charge the complete unique boundary set before narrowing
                    // to this domain. Other selector forms use the general proof.
                    if let (Target::Account(_,family),Some(domain),Some(selector))=(mode,domain,rule.resource.as_ref()){
                        if rule.conditions.is_empty()&&!selector.inverted&&selector.items.len()<=MAX_BOUNDARIES
                            &&rule.action.items.iter().all(|item|matches!(item,Pattern::Exact(_)))
                        {
                            let (prefix,_,stem)=family.fields();
                            let exact=selector.items.iter().map(|pattern|{
                                let Pattern::Exact(value)=pattern else{return None;};
                                let (authority,object)=value.strip_prefix(prefix)?.split_once(':')?;
                                if object.strip_prefix(stem)?!=authority{return None;}
                                AccountId::parse(authority)
                            }).collect::<Option<Vec<_>>>();
                            if let Some(mut ids)=exact{
                                if ids.is_empty(){continue;}
                                ids.sort_unstable();
                                ids.dedup();
                                let cost=(ids.len()+2)*(1+selector.items.len());
                                budget.consume(cost)?;
                                work+=cost;
                                if work>MAX_WORK{return Err(());}
                                let slot=if rule.effect==Effect::Deny{&mut coverage.deny}else{&mut coverage.allow};
                                let matches=AccountSet{outside:false,outside_legacy:false,
                                    flips:domain.iter().copied().filter(|id|ids.binary_search(id).is_ok()).collect()};
                                merge(slot,matches);
                                continue;
                            }
                        }
                    }
                    let set=match mode{Target::Account(_,family)=>prove_resource(rule,family)?,Target::FixedUser=>fixed_user_resource(rule,target)?};
                    if set==AccountSet::empty(){continue;}
                    let mut boundaries=set.flips.clone();
                    if boundaries.len()>MAX_BOUNDARIES{return Err(());}
                    for clause in rule.conditions.iter(){
                        boundaries.extend(match mode{
                            Target::Account(user,family)=>clause_boundaries_for(clause,user,family)?,
                            Target::FixedUser=>fixed_user_boundaries(clause)?,
                        });
                        if boundaries.len()>MAX_BOUNDARIES{return Err(());}
                    }
                    let cost=(boundaries.len()+2)*(1+rule.conditions.len()+rule.resource.as_ref().map_or(0,|r|r.items.len()));
                    budget.consume(cost)?;
                    work+=cost;
                    if work>MAX_WORK{return Err(());}
                    // Exact, unconditional account rules have a complete
                    // typed resource proof. No synthetic tuple is needed;
                    // keep the same representability and budget checks.
                    if matches!(mode,Target::Account(..))&&rule.conditions.is_empty()
                        &&rule.action.items.iter().all(|item|matches!(item,Pattern::Exact(_)))
                        &&rule.resource.as_ref().is_some_and(|resource|!resource.inverted
                            &&resource.items.iter().all(|item|matches!(item,Pattern::Exact(_))))
                    {
                        let slot=if rule.effect==Effect::Deny{&mut coverage.deny}else{&mut coverage.allow};
                        let matches=match domain {
                            Some(ids)=>AccountSet{outside:false,outside_legacy:false,
                                flips:ids.iter().copied().filter(|id|set.contains(*id)).collect()},
                            None=>set,
                        };
                        merge(slot,matches);
                        continue;
                    }
                    let (certain,maybe)=if let Some(ids)=domain.filter(|ids|ids.len()<boundaries.len()+2){
                        // The representability checks and charging above
                        // are identical to whole-account projection. Only
                        // the now-unneeded synthetic partition evaluations
                        // are omitted. A finite proof is false outside its
                        // authenticated account domain.
                        let mut certain=AccountSet::empty();
                        let mut maybe=AccountSet::empty();
                        for &id in ids{
                            match decision(rule,plan.caller,target,mode,id){
                                Some(true)=>{certain.flips.insert(id);},
                                None=>{maybe.flips.insert(id);},
                                Some(false)=>(),
                            }
                        }
                        (certain,maybe)
                    }else{
                        let outside=|start|{
                            let id=(0..=boundaries.len()).map(|i|AccountId(start+i as u64))
                                .find(|id|!boundaries.contains(id)).ok_or(())?;
                            Ok::<_,()>(decision(rule,plan.caller,target,mode,id))
                        };
                        let (native,legacy)=(outside(100_000_000_000)?,outside(LEGACY_MIN)?);
                        let mut certain=AccountSet{outside:native==Some(true),outside_legacy:legacy==Some(true),flips:BTreeSet::new()};
                        let mut maybe=AccountSet{outside:native.is_none(),outside_legacy:legacy.is_none(),flips:BTreeSet::new()};
                        for id in boundaries{
                            let matches=decision(rule,plan.caller,target,mode,id);
                            if (matches==Some(true))!=certain.outside_for(id){certain.flips.insert(id);}
                            if matches.is_none()!=maybe.outside_for(id){maybe.flips.insert(id);}
                        }
                        (certain,maybe)
                    };
                    if rule.effect==Effect::Deny{
                        merge(&mut coverage.deny,certain);
                        merge(&mut coverage.uncertain_deny,maybe);
                    }else{
                        merge(&mut coverage.allow,certain);
                        merge(&mut coverage.uncertain_allow,maybe);
                    }
                }
            }
        }
        let (allow,indeterminate)=coverage.finish();
        let proof=AccountProof{allow,indeterminate};
        Ok(match domain{Some(ids)=>proof.restrict(ids),None=>proof})
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use super::super::super::{Decision, Snapshot, Request};
        use serde_json::json;
        use std::collections::BTreeMap;
        const A:&str="100000000000";
        const B:&str="100000000001";
        const C:&str="200000000003";
        const D:&str="200000000004";
        const META:&str="iam:GetAccount";
        const CONSOLE:&str="iam:ViewAccountConsole";

        fn request(action:&str,account:&str,attachments:&[&str])->Request{
            let arn=arn(account);
            serde_json::from_value(json!({"action":action,"caller":{"kind":"user",
                "id":format!("arn:aws:iam::{account}:user/fixture"),"account":account,"identity_scopes":attachments
            },"checks":[{"action":action,"resource":arn,"resource_account":account,
                "resource_type":if action==META{"account"}else{"iam-target"},
                "attributes":{"acloud:workspaceaccount":account,"acloud:resourcearn":arn}}]})).unwrap()
        }

        fn header()->serde_json::Value{
            json!({"revision":1,"actions":{
                (META):{"resource_types":{"account":"arn:acloud:iam::*:account/*"},"required_types":["account"]},
                (CONSOLE):{"resource_types":{"iam-target":"arn:acloud:iam:*:*:*"},"required_types":["iam-target"]}
            }})
        }

        fn assert_domain_parity(plan:&Plan<'_>){
            let mut whole_budget=Budget::default();
            let expected=plan_account(plan,&mut whole_budget).unwrap();
            for ids in [&[A][..],&[B,C][..],&[D,"1000000000000001"][..],&[A,B,C,D][..]] {
                let domain:Vec<_>=ids.iter().map(|id|AccountId::parse(id).unwrap()).collect();
                let mut finite_budget=Budget::default();
                let actual=plan_account_domain(plan,&mut finite_budget,Some(&domain)).unwrap();
                assert_eq!(actual,expected.clone().restrict(&domain));
                assert_eq!(finite_budget.0,whole_budget.0);
            }
        }

        #[test]
        fn exact_unconditional_account_rules_match_engine_on_local_and_open_domains(){
            const LEGACY:&str="1000000000000001";
            let doc=json!({"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":[META,CONSOLE],"Resource":[arn(A),arn(B),arn(C),arn(A),arn(LEGACY)]},
                {"Effect":"Allow","Action":META,"Resource":arn(D)},
                {"Effect":"Deny","Action":META,"Resource":[arn(B),format!("arn:acloud:iam::{A}:account/{D}")]},
                {"Effect":"Deny","Action":META,"Resource":arn(B)},
                {"Effect":"Deny","Action":CONSOLE,"Resource":arn(LEGACY)},
                {"Effect":"Deny","Action":META,"Resource":arn(C),
                 "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}}
            ]});
            let docs=BTreeMap::from([("assigned".to_owned(),doc.to_string())]);
            let mut h=header();
            h["actions"][META]["resource_types"]["account"]=json!("arn:acloud:iam::*:account/*");
            let snap=Snapshot::load_scoped_sharded(h,&docs,None).unwrap();
            let make=|action:&str,account:&str|->Request{
                let engine=if account==LEGACY{SYSTEM_ENGINE_ACCOUNT}else{account};
                serde_json::from_value(json!({"action":action,"caller":{"kind":"user",
                    "id":format!("arn:aws:iam::{engine}:user/fixture"),"account":engine,"identity_scopes":["assigned"]
                },"checks":[{"action":action,"resource":arn(account),"resource_account":engine,
                    "resource_type":if action==META{"account"}else{"iam-target"},
                    "attributes":{"acloud:workspaceaccount":account,"acloud:resourcearn":arn(account)}}]})).unwrap()
            };
            for action in [META,CONSOLE]{
                let mut seed=make(action,A);
                let plan=snap.prepare_scoped_at(&mut seed,1).unwrap();
                assert_domain_parity(&plan);
                let whole=plan_account(&plan,&mut Budget::default()).unwrap();
                for public in [A,B,C,D,LEGACY]{
                    let mut exact=make(action,public);
                    let evaluated=snap.prepare_scoped_at(&mut exact,1).unwrap().evaluate().decision;
                    let expected=match evaluated{
                        Decision::Indeterminate=>Err(()),
                        other=>Ok(other==Decision::Allow),
                    };
                    let domain=[AccountId::parse(public).unwrap()];
                    let limited=plan_account_domain(&plan,&mut Budget::default(),Some(&domain)).unwrap();
                    assert_eq!(whole.admits(public),expected,"{action}/{public}");
                    assert_eq!(limited.admits(public),expected,"{action}/{public}");
                    let mut exhausted=Budget(MAX_REQUEST_WORK);
                    assert!(plan_account_domain(&plan,&mut exhausted,Some(&domain)).is_err());
                }
            }
        }

        #[test]
        fn dns_account_proof_is_separate_from_dns_project_and_iam_permissions(){
            const ACTION:&str="dns:ListZones";
            const LEGACY:&str="1000000000000000";
            let mut header=header();
            header["actions"][ACTION]=json!({"resource_types":{"dns-scope":"arn:acloud:dns::*:scope/*"},"required_types":["dns-scope"]});
            let doc=json!({"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":ACTION,"Resource":"arn:acloud:dns::*:scope/*"},
                {"Effect":"Allow","Action":ACTION,"Resource":[AccountFamily::Dns.arn(A),AccountFamily::Dns.arn(LEGACY),AccountFamily::Dns.arn(A)]},
                {"Effect":"Deny","Action":ACTION,"Resource":"arn:acloud:dns::*:scope/project/*"},
                {"Effect":"Deny","Action":ACTION,"Resource":"*","Condition":{"ArnEquals":{
                    "acloud:resourcearn":AccountFamily::Dns.arn(B)}}},
                {"Effect":"Deny","Action":ACTION,"Resource":"*","Condition":{"StringEquals":{
                    "aws:principalaccount":C}}},
                {"Effect":"Deny","Action":META,"Resource":"*"}
            ]});
            let snap=Snapshot::load_scoped(header,&BTreeMap::from([("dns".to_owned(),doc.to_string())])).unwrap();
            let request=|public:&str,resource:String|->Request{
                let engine=if public.len()==16{SYSTEM_ENGINE_ACCOUNT}else{public};
                serde_json::from_value(json!({"action":ACTION,"caller":{
                    "kind":"user","id":format!("arn:aws:iam::{engine}:user/fixture"),"account":engine,"identity_scopes":["dns"]
                },"checks":[{"action":ACTION,"resource":resource,"resource_type":"dns-scope","resource_account":engine,
                    "attributes":{"acloud:resourcearn":resource,"acloud:workspaceaccount":public}}]})).unwrap()
            };
            let mut seed=request(A,AccountFamily::Dns.arn(A));
            let runtime=snap.prepare_scoped_at(&mut seed,1).unwrap();
            assert_domain_parity(&runtime);
            let proof=plan_account(&runtime,&mut Budget::default()).unwrap();
            for (account,want) in [(A,true),(B,false),(C,false),(D,true),(LEGACY,true)] {
                let mut q=request(account,AccountFamily::Dns.arn(account));
                assert_eq!(snap.prepare_scoped_at(&mut q,1).unwrap().evaluate().decision==Decision::Allow,want);
                assert_eq!(proof.admits(account),Ok(want));
                let domain=[AccountId::parse(account).unwrap()];
                let mut limited_budget=Budget::default();
                let mut open_budget=Budget::default();
                let limited=plan_account_domain(&runtime,&mut limited_budget,Some(&domain)).unwrap();
                assert_eq!(limited.admits(account),Ok(want));
                assert_eq!(limited,plan_account(&runtime,&mut open_budget).unwrap().restrict(&domain));
                assert_eq!(limited_budget.0,open_budget.0);
            }
            for id in [format!("arn:acloud:dns::{A}:scope/account/{B}"),format!("arn:acloud:dns::{A}:scope/project/{LEGACY}")]{
                let mut q=request(A,id);
                assert!(plan_account(&snap.prepare_scoped_at(&mut q,1).unwrap(),&mut Budget::default()).is_err());
            }
        }

        const GET_USER:&str="iam:GetUser";
        const VIEW_MEMBER:&str="iam:ViewMemberPermissions";
        const INSPECTED:&str="arn:acloud:iam:::user/inspected";
        const OTHER:&str="arn:acloud:iam:::user/other";

        fn fixed_request(action:&str,account:&str,arn:&str,attachments:&[&str])->Request{
            let engine=SYSTEM_ENGINE_ACCOUNT;
            serde_json::from_value(json!({"action":action,"caller":{"kind":"user",
                "id":format!("arn:aws:iam::{engine}:user/viewer"),"account":engine,"identity_scopes":attachments
            },"checks":[{"action":action,"resource":arn,"resource_account":engine,
                "resource_type":if action==GET_USER{"user"}else{"iam-target"},
                "attributes":{"acloud:workspaceaccount":account,"acloud:resourcearn":arn}}]})).unwrap()
        }

        fn fixed_header()->serde_json::Value{
            let mut h=header();
            h["actions"][GET_USER]=json!({"resource_types":{"user":"arn:acloud:iam:::user/*"},"required_types":["user"]});
            h["actions"][VIEW_MEMBER]=json!({"resource_types":{"iam-target":"arn:acloud:iam:*:*:*"},"required_types":["iam-target"]});
            h
        }

        #[test]
        fn fixed_user_proof_preserves_identity_where_only_the_account_scope_changes(){
            let docs=BTreeMap::from([
                ("viewer".to_owned(),json!({"Version":"2012-10-17","Statement":[
                    {"Effect":"Allow","Action":GET_USER,"Resource":INSPECTED,
                      "Condition":{"StringEquals":{"aws:principalaccount":SYSTEM_ENGINE_ACCOUNT}}},
                    {"Effect":"Allow","Action":VIEW_MEMBER,"Resource":INSPECTED},
                    {"Effect":"Deny","Action":VIEW_MEMBER,"Resource":INSPECTED,
                      "Condition":{"StringEquals":{"acloud:workspaceaccount":B}}},
                    {"Effect":"Deny","Action":GET_USER,"Resource":INSPECTED,
                      "Condition":{"StringEquals":{"acloud:workspaceaccount":C}}},
                    {"Effect":"Deny","Action":VIEW_MEMBER,"Resource":OTHER},
                ]}).to_string()),
            ]);
            for snapshot in [
                Snapshot::load_scoped_cached(fixed_header(),&docs,true,None).unwrap(),
                Snapshot::load_scoped_sharded(fixed_header(),&docs,None).unwrap(),
            ]{
                for subject in [INSPECTED,OTHER]{
                    let mut proofs=Vec::new();
                    for action in [GET_USER,VIEW_MEMBER]{
                        let mut sample=fixed_request(action,A,subject,&["viewer"]);
                        let runtime=snapshot.prepare_scoped_at(&mut sample,1).unwrap();
                        assert_domain_parity(&runtime);
                        let p=plan_account(&runtime,&mut Budget::default()).unwrap();
                        for account in [A,B,C,D,"1000000000000001"]{
                            let mut exact=fixed_request(action,account,subject,&["viewer"]);
                            let result=snapshot.prepare_scoped_at(&mut exact,1).unwrap().evaluate().decision;
                            assert_eq!(p.admits(account),match result{
                                Decision::Indeterminate=>Err(()),
                                _=>Ok(result==Decision::Allow),
                            },"{action}/{account}/{subject}");
                        }
                        proofs.push(p);
                    }
                    let both=proofs[0].then(&proofs[1]);
                    assert_eq!(both.admits(A),Ok(subject==INSPECTED));
                    for account in [B,C]{assert_eq!(both.admits(account),Ok(false));}
                }
            }
        }

        #[test]
        fn fixed_user_proof_refuses_unsupported_account_prefix(){
            let docs=BTreeMap::from([("viewer".to_owned(),json!({"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":VIEW_MEMBER,"Resource":INSPECTED},
                {"Effect":"Deny","Action":VIEW_MEMBER,"Resource":INSPECTED,
                  "Condition":{"StringLike":{"acloud:workspaceaccount":"1000*"}}},
            ]}).to_string())]);
            let snapshot=Snapshot::load_scoped_sharded(fixed_header(),&docs,None).unwrap();
            let mut sample=fixed_request(VIEW_MEMBER,A,INSPECTED,&["viewer"]);
            let runtime=snapshot.prepare_scoped_at(&mut sample,1).unwrap();
            assert!(plan_account(&runtime,&mut Budget::default()).is_err());
            assert!(plan_account_domain(&runtime,&mut Budget::default(),Some(&[AccountId::parse(D).unwrap()])).is_err());
        }

        #[test]
        fn computed_directory_partitions_match_real_policy_for_both_actions() {
            let documents=BTreeMap::from([
                ("platform".to_owned(),json!({"Version":"2012-10-17","Statement":[
                    {"Effect":"Allow","Action":META,"Resource":"*",
                     "Condition":{"StringNotEquals":{"acloud:workspaceaccount":B}}},
                    {"Effect":"Allow","Action":CONSOLE,"NotResource":arn(C)},
                    {"Effect":"Deny","Action":META,"Resource":arn(D)},
                    {"Effect":"Deny","Action":"iam:*","Resource":"arn:acloud:iam::*:role/*"},
                    {"Effect":"Deny","Action":CONSOLE,"Resource":"*",
                     "Condition":{"ArnEquals":{"aws:principalarn":format!("arn:aws:iam::{A}:user/fixture")}}}
                ]}).to_string()),
                ("side".to_owned(),json!({"Version":"2012-10-17","Statement":[
                    {"Effect":"Allow","Action":META,"Resource":"*",
                     "Condition":{"ArnEquals":{"acloud:resourcearn":arn(B)}}},
                    {"Effect":"Deny","Action":META,"Resource":arn(C),
                     "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}}
                ]}).to_string()),
                ("unused".to_owned(),json!({"Version":"2012-10-17","Statement":[
                    {"Effect":"Deny","Action":[META,CONSOLE],"Resource":"*"}
                ]}).to_string()),
            ]);
            for snapshot in [
                Snapshot::load_scoped_cached(header(),&documents,true,None).unwrap(),
                Snapshot::load_scoped_sharded(header(),&documents,None).unwrap(),
            ]{
                for attachments in [&["platform"][..],&["platform","side"][..]]{
                    let mut programs=Vec::new();
                    for action in [META,CONSOLE]{
                        let mut representative=request(action,A,attachments);
                        let runtime=snapshot.prepare_scoped_at(&mut representative,1).unwrap();
                        assert_domain_parity(&runtime);
                        let AccountProof{allow:allowed,indeterminate:unknown}=plan_account(&runtime,&mut Budget::default()).unwrap();
                        for id in [A,B,C,D,"900000000001","900000000002"] {
                            let candidate=AccountId::parse(id).unwrap();
                            let mut q=request(action,id,attachments);
                            let exact=snapshot.prepare_scoped_at(&mut q,1).unwrap().evaluate().decision;
                            assert_eq!(allowed.contains(candidate),exact==Decision::Allow,"{action}/{id}/{attachments:?}");
                            assert_eq!(unknown.contains(candidate),exact==Decision::Indeterminate,"{action}/{id}/{attachments:?}");
                        }
                        programs.push(allowed);
                    }
                    let visible=programs[0].intersect(&programs[1]);
                    assert!(!visible.contains(AccountId::parse(A).unwrap()));
                    assert!(!visible.contains(AccountId::parse(C).unwrap()));
                    assert!(!visible.contains(AccountId::parse(D).unwrap()));
                    assert!(visible.contains(AccountId::parse("900000000001").unwrap()));
                    assert_eq!(visible.contains(AccountId::parse(B).unwrap()),attachments.len()==2);
                }
            }
        }

        #[test]
        fn registry_restrictions_and_unsupported_context_do_not_widen_projection() {
            let documents=BTreeMap::from([("platform".to_owned(),json!({"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":META,"Resource":"*"},
                {"Effect":"Deny","Action":META,"Resource":"*",
                    "Condition":{"StringLike":{"acloud:workspaceaccount":"10*"}}}
            ]}).to_string())]);
            let snapshot=Snapshot::load_scoped_sharded(header(),&documents,None).unwrap();
            let mut q=request(META,A,&["platform"]);
            assert!(plan_account(&snapshot.prepare_scoped_at(&mut q,1).unwrap(),&mut Budget::default()).is_err());

            let mut restricted=header();
            restricted["actions"][META]["resource_types"]["account"]=json!(arn(A));
            let snapshot=Snapshot::load_scoped_sharded(restricted,&documents,None).unwrap();
            let mut q=request(META,A,&[]);
            assert!(plan_account(&snapshot.prepare_scoped_at(&mut q,1).unwrap(),&mut Budget::default()).is_err());
        }
    }

}
#[cfg(all(test,feature="scoped-policy"))]
#[test]
fn console_account_proof_distinguishes_public_width_from_engine_identity(){
    use super::{Decision,Request,Snapshot};
    use serde_json::json;
    use std::collections::BTreeMap;
    const NATIVE:&str="111111111111";
    const LEGACY:&str="1234567890123456";
    const LEGACY_SIBLING:&str="1234567890123457";
    let header=json!({"revision":7,"actions":{"iam:GetAccount":{
        "resource_types":{"account":"arn:acloud:iam::*:account/*"},"required_types":["account"]
    }}});
    let policy=json!({"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":"iam:GetAccount","Resource":"*"},
        {"Effect":"Deny","Action":"iam:GetAccount","Resource":"*","Condition":{
            "StringEquals":{"aws:principalaccount":NATIVE,"acloud:workspaceaccount":LEGACY}
        }}
    ]}).to_string();
    let snapshot=Snapshot::load_scoped(header,&BTreeMap::from([("fixture/account".into(),policy)])).unwrap();
    let make=|id:&str,engine_account:&str|->Request{
        let arn=format!("arn:acloud:iam::{id}:account/{id}");
        serde_json::from_value(json!({"action":"iam:GetAccount",
            "caller":{"kind":"user","id":format!("arn:aws:iam::{engine_account}:user/fixture"),
                "account":engine_account,"identity_scopes":["fixture/account"]},
            "checks":[{"action":"iam:GetAccount","resource":arn,"resource_type":"account","resource_account":engine_account,
                "attributes":{"acloud:resourcearn":arn,"acloud:workspaceaccount":id}}]
        })).unwrap()
    };
    let mut seed=make(LEGACY,NATIVE);
    let runtime=snapshot.prepare_scoped_at(&mut seed,7).unwrap();
    let typed=plan_account(&runtime,&mut Budget::default()).unwrap();
    for (id,account,allowed) in [(LEGACY,NATIVE,false),(LEGACY_SIBLING,NATIVE,true),(NATIVE,NATIVE,true),
        ("222222222222","222222222222",true)]{
        let mut exact=make(id,account);
        let old=snapshot.prepare_scoped_at(&mut exact,7).unwrap().evaluate().decision;
        assert_eq!(old,if allowed{Decision::Allow}else{Decision::ExplicitDeny});
        assert_eq!(typed.admits(id),Ok(allowed),"{id}");
    }
}
