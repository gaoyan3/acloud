//! Canonical exact identifiers for native IAM objects, not a glob parser.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub(super) enum Kind{Account,Project,User,Group,Role,Policy}
impl Kind{
    pub(super) const fn segment(self)->&'static str{match self{
        Self::Account=>"account",Self::Project=>"project",Self::User=>"user",
        Self::Group=>"group",Self::Role=>"role",Self::Policy=>"policy",
    }}
    pub(super) const fn action(self)->&'static str{match self{
        Self::Account=>"iam:GetAccount",Self::Project=>"iam:GetProject",Self::User=>"iam:GetUser",
        Self::Group=>"iam:GetGroup",Self::Role=>"iam:GetRole",Self::Policy=>"iam:GetPolicy",
    }}
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub(super) struct Name<'a>{pub account:Option<&'a str>,pub project:Option<&'a str>,pub kind:Kind,pub id:&'a str}
fn decimal(s:&str,len:usize)->bool{s.len()==len&&!s.starts_with('0')&&s.bytes().all(|c|c.is_ascii_digit())}
// The original 16/18-digit identifiers remain valid on existing workspaces.
fn account_number(s:&str)->bool{decimal(s,12)||decimal(s,16)}
fn project_number(s:&str)->bool{decimal(s,16)||decimal(s,18)}
fn object_id(s:&str)->bool{!s.is_empty()&&s.len()<=48&&s.bytes().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||c==b'-'||c==b'_')}
pub(super) fn policy_code(s:&str)->bool{
    s.len()<=64&&s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        &&s.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'.'|b'_'|b'-'))
}
impl<'a> Name<'a>{
    fn valid(&self)->bool{
        if self.account.is_some_and(|a|!account_number(a))||self.project.is_some_and(|p|self.account.is_none()||!project_number(p)){return false;}
        match self.kind{
            Kind::Account=>self.account==Some(self.id)&&self.project.is_none(),
            Kind::Project=>self.account.is_some()&&self.project.is_none()&&project_number(self.id),
            Kind::User=>self.account.is_none()&&self.project.is_none()&&object_id(self.id),
            Kind::Policy=>object_id(self.id)||policy_code(self.id),
            _=>object_id(self.id),
        }
    }
    pub(super) fn render(self)->Option<String>{
        self.valid().then(||{
            let prefix=format!("arn:acloud:iam::{}:",self.account.unwrap_or(""));
            match self.project{
                Some(project)=>format!("{prefix}project/{project}/{}/{}",self.kind.segment(),self.id),
                None=>format!("{prefix}{}/{}",self.kind.segment(),self.id),
            }
        })
    }
    pub(super) fn parse(value:&'a str)->Option<Self>{
        let mut parts=value.splitn(6,':');
        if (parts.next(),parts.next(),parts.next(),parts.next())!=(Some("arn"),Some("acloud"),Some("iam"),Some("")){return None;}
        let account=parts.next().filter(|s|!s.is_empty());
        let mut path=parts.next()?.split('/');
        let first=path.next()?;
        let second=path.next()?;
        let (project,kind,id)=match path.next(){
            None=>(None,first,second),
            Some(kind) if first=="project"=>(Some(second),kind,path.next()?),
            _=>return None,
        };
        if path.next().is_some(){return None;}
        let kind=match kind{"account"=>Kind::Account,"project"=>Kind::Project,"user"=>Kind::User,
            "group"=>Kind::Group,"role"=>Kind::Role,"policy"=>Kind::Policy,_=>return None};
        let out=Self{account,project,kind,id};
        out.valid().then_some(out)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn exact_roundtrip_scope_shapes(){
        for value in [
            "arn:acloud:iam:::user/gaoyan",
            "arn:acloud:iam::100000000000:account/100000000000",
            "arn:acloud:iam::100000000000:project/1000000000000000",
            "arn:acloud:iam::100000000000:project/1000000000000000/role/default-reader",
            "arn:acloud:iam:::role/default-reader",
            "arn:acloud:iam:::policy/DNSReadOnlyAccess",
            "arn:acloud:iam::100000000000:project/1000000000000000/policy/DNSRecordWrite-example.com",
            "arn:acloud:iam::1234567890123456:account/1234567890123456",
            "arn:acloud:iam::1234567890123456:project/123456789012345678",
            "arn:acloud:iam::1234567890123456:group/g_works",
            "arn:acloud:iam::1234567890123456:project/123456789012345678/role/r_works",
            "arn:acloud:iam::1234567890123456:project/123456789012345678/policy/p_works",
        ]{assert_eq!(Name::parse(value).unwrap().render().as_deref(),Some(value));}
    }
    #[test]
    fn reject_wildcards_noncanonical_ids_and_invalid_parent_shapes(){
        for value in [
            "arn:acloud:iam:::policy/DNS/*","arn:acloud:iam:::policy/DNS%2e","arn:acloud:iam:::policy/*.example.com",
            "arn:acloud:iam:::role/*","arn:acloud:iam:::role/%2A","arn:acloud:iam:::role/a/b",
            "arn:acloud:iam:::role/.","arn:acloud:iam:::role/A","arn:acloud:iam:x::role/a",
            "arn:acloud:iam:::project/123456789012345678/role/a",
            "arn:acloud:iam:::project/123456789012345678",
            "arn:acloud:iam::1234567890123456:account/2345678901234567",
            "arn:acloud:iam::1234567890123456:user/alice",
            "arn:acloud:iam::0123456789012345:role/a",
            "arn:acloud:iam::012345678901:role/a",
            "arn:acloud:iam::100000000000:project/0123456789012345",
            "arn:acloud:iam::1234567890123456:project/12345678901234567/role/a",
            "arn:aws:iam:::role/a",
        ]{assert!(Name::parse(value).is_none(),"{value}");}
    }
}
