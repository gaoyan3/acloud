//! The trusted gateway authenticates. This module resolves authorization
//! relationships, never credentials. One immutable graph lives with the rules.
use crate::cow_map::CowMap;
use serde::{Deserialize,Serialize};
use serde_json::value::RawValue;
use std::collections::HashSet;

#[derive(Clone,Copy,Debug,Eq,Hash,Ord,PartialEq,PartialOrd,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum IdentityKind{User,Group,Role}
impl IdentityKind{
    pub fn as_str(self)->&'static str{match self{Self::User=>"user",Self::Group=>"group",Self::Role=>"role"}}
    pub fn parse(s:&str)->Result<Self,String>{match s{
        "user"=>Ok(Self::User),"group"=>Ok(Self::Group),"role"=>Ok(Self::Role),
        _=>Err("invalid identity kind".into()),
    }}
    fn index(self)->usize{match self{Self::User=>0,Self::Group=>1,Self::Role=>2}}
}
#[derive(Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum IdentityOp{Put,Delete}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdentityChange{
    pub op:IdentityOp,
    pub kind:IdentityKind,
    pub id:String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub value:Option<Box<RawValue>>,
}
fn enabled()->bool{true}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct User{
    account:String,
    #[serde(default="enabled")] enabled:bool,
    #[serde(default)]groups:Vec<String>,
    #[serde(default)]roles:Vec<String>,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Group{#[serde(default)]roles:Vec<String>}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Role{#[serde(default)]policy_scopes:Vec<String>}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum Record{User(User),Group(Group),Role(Role)}
impl Record{
    fn kind(&self)->IdentityKind{match self{Self::User(_)=>IdentityKind::User,Self::Group(_)=>IdentityKind::Group,Self::Role(_)=>IdentityKind::Role}}
    pub fn references(&self)->Vec<(IdentityKind,&str)>{
        match self {
            Self::User(u)=>u.groups.iter().map(|s|(IdentityKind::Group,s.as_str()))
                .chain(u.roles.iter().map(|s|(IdentityKind::Role,s.as_str()))).collect(),
            Self::Group(g)=>g.roles.iter().map(|s|(IdentityKind::Role,s.as_str())).collect(),
            Self::Role(_)=>Vec::new(),
        }
    }
}
pub(crate) struct CheckedChange{pub kind:IdentityKind,pub id:String,pub record:Option<Record>}
fn id_ok(s:&str)->bool{!s.is_empty()&&s.len()<=256&&s.bytes().all(|b|b.is_ascii_graphic())}
fn scope_ok(s:&str)->bool{!s.is_empty()&&s.len()<=4096&&s.bytes().all(|b|b.is_ascii_graphic())}
fn account_ok(s:&str)->bool{s.len()==12&&s.bytes().all(|b|b.is_ascii_digit())}
fn list_ok(v:&[String],check:fn(&str)->bool)->bool{
    let mut seen=HashSet::with_capacity(v.len());
    v.iter().all(|x|check(x)&&seen.insert(x))
}
fn validate_record(kind:IdentityKind,id:&str,v:&Record)->Result<(),String>{
    if v.kind()!=kind{return Err("identity record kind mismatch".into());}
    let valid=match v{
        Record::User(u)=>{
            let arn:Vec<_>=id.splitn(6,':').collect();
            arn.len()==6&&arn[0]=="arn"&&!arn[1].is_empty()&&arn[2]=="iam"&&arn[3].is_empty()
                &&arn[4]==u.account&&account_ok(&u.account)
                &&arn[5].strip_prefix("user/").is_some_and(|name|!name.is_empty())
                &&list_ok(&u.groups,id_ok)&&list_ok(&u.roles,id_ok)
        },
        Record::Group(g)=>list_ok(&g.roles,id_ok),
        Record::Role(r)=>list_ok(&r.policy_scopes,scope_ok),
    };
    if !valid{return Err("invalid identity record or duplicate attachment".into());}
    Ok(())
}
pub(crate) fn validate(changes:&[IdentityChange])->Result<Vec<CheckedChange>,String>{
    let mut seen=HashSet::new();
    let mut compiled=Vec::with_capacity(changes.len());
    for c in changes {
        let (kind,id)=(c.kind,c.id.as_str());
        if !id_ok(id)||!seen.insert((kind,id)){return Err("invalid or duplicate identity ID in one update".into());}
        let record=match (&c.op,&c.value){
            (IdentityOp::Delete,None)=>None,
            (IdentityOp::Put,Some(p))=>{
                let convert=|e:serde_json::Error|e.to_string();
                let rec=match kind {
                    IdentityKind::User=>Record::User(serde_json::from_str(p.get()).map_err(convert)?),
                    IdentityKind::Group=>Record::Group(serde_json::from_str(p.get()).map_err(convert)?),
                    IdentityKind::Role=>Record::Role(serde_json::from_str(p.get()).map_err(convert)?),
                };
                validate_record(kind,id,&rec)?;
                Some(rec)
            }
            _=>return Err("put requires value; delete must not contain a value".into()),
        };
        compiled.push(CheckedChange{kind,id:id.to_owned(),record});
    }
    Ok(compiled)
}

#[derive(Clone,Default)]
pub(crate) struct IdentityGraph {
    // None is a durable tombstone, not an absent stable identity.
    nodes:[CowMap<String,Option<Record>>;3],
    counts:[usize;3],
}
impl IdentityGraph {
    fn get(&self,k:IdentityKind,id:&str)->Option<&Record>{self.nodes[k.index()].get(id)?.as_ref()}
    pub fn load_row(&mut self,kind:IdentityKind,id:String,record:Option<Record>)->Result<(),String>{
        if !id_ok(&id)||self.nodes[kind.index()].get(id.as_str()).is_some(){return Err("invalid or duplicate saved identity ID".into());}
        if let Some(r)=&record{validate_record(kind,&id,r)?;self.counts[kind.index()]+=1;}
        self.nodes[kind.index()].put(id,record);
        Ok(())
    }
    pub fn stage(&self,changes:&[CheckedChange])->Result<Self,String>{
        let mut next=self.clone();
        for c in changes {
            let i=c.kind.index();
            let current=next.nodes[i].get(c.id.as_str());
            match (&c.record,current){
                (None,None|Some(None))=>return Err("identity to delete is not active".into()),
                (Some(_),Some(None))=>return Err("deleted identity ID cannot be reused".into()),
                (None,Some(Some(_)))=>next.counts[i]-=1,
                (Some(_),None)=>next.counts[i]+=1,
                _=>{},
            }
            next.nodes[i].put(c.id.clone(),c.record.clone());
        }
        for c in changes{
            if let Some(record)=&c.record{
                if record.references().into_iter().any(|(kind,id)|next.get(kind,id).is_none()){
                    return Err("identity reference is not active".into());
                }
            }
        }
        Ok(next)
    }
    pub fn counts(&self)->[usize;3]{self.counts}
    pub fn resolve(&self,user:&str,account:&str)->Option<Vec<&str>> {
        let Record::User(u)=self.get(IdentityKind::User,user)? else{return None;};
        if !u.enabled||u.account!=account{return None;}
        let mut roles:Vec<&str>=u.roles.iter().map(String::as_str).collect();
        for g in &u.groups{
            if let Some(Record::Group(g))=self.get(IdentityKind::Group,g){
                roles.extend(g.roles.iter().map(String::as_str));
            }
        }
        roles.sort_unstable(); roles.dedup();
        let mut scopes=Vec::new();
        for role in roles {
            if let Some(Record::Role(r))=self.get(IdentityKind::Role,role){
                scopes.extend(r.policy_scopes.iter().map(String::as_str));
            }
        }
        scopes.sort_unstable(); scopes.dedup();
        Some(scopes)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::json;
    fn stage(g:&IdentityGraph,v:serde_json::Value)->Result<IdentityGraph,String>{
        g.stage(&validate(&serde_json::from_value::<Vec<IdentityChange>>(v).unwrap())?)
    }
    #[test]
    fn snapshot_dedup_deletion_and_no_reuse(){
        let u="arn:aws:iam::111111111111:user/a";
        let base=stage(&IdentityGraph::default(),json!([
            {"kind":"user","op":"put","id":u,"value":{"account":"111111111111","groups":["g"],"roles":["r"]}},
            {"kind":"group","op":"put","id":"g","value":{"roles":["r","s"]}},
            {"kind":"role","op":"put","id":"s","value":{"policy_scopes":["common","branch"]}},
            {"kind":"role","op":"put","id":"r","value":{"policy_scopes":["common"]}}
        ])).unwrap();
        assert_eq!(base.resolve(u,"111111111111"),Some(vec!["branch","common"]));
        assert_eq!(base.resolve(u,"222222222222"),None);
        let cut=stage(&base,json!([{"kind":"group","op":"delete","id":"g"}])).unwrap();
        assert_eq!(cut.resolve(u,"111111111111"),Some(vec!["common"]));
        assert_eq!(base.resolve(u,"111111111111"),Some(vec!["branch","common"]));
        assert!(stage(&cut,json!([{"kind":"group","op":"put","id":"g","value":{"roles":["r"]}}])).is_err());
        assert!(stage(&cut,json!([{"kind":"group","op":"put","id":"unknown","value":{"roles":["bad"]}}])).is_err());
        let disabled=stage(&cut,json!([{"kind":"user","op":"put","id":u,"value":{"account":"111111111111","enabled":false}}])).unwrap();
        assert_eq!(disabled.resolve(u,"111111111111"),None);
    }
}
