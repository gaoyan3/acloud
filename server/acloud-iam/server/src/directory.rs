//! Named console identities and explicitly scoped account access.
use crate::{hash, origin, password, DigestKey};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::{BTreeMap, HashSet},env,fs};
use subtle::ConstantTimeEq;

#[derive(Clone, Copy, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Access { Admin, ReadOnly }
pub(crate) struct Account {
    pub name: String,
    pub upstream: Url,
    pub token: String,
    pub cluster: String,
    projects: BTreeMap<String, String>,
}
struct Person {
    display: String,
    local: Option<DigestKey>,
    password_hash: Option<String>,
    sso_subject: Option<String>,
    accounts: BTreeMap<String, Access>,
    projects: BTreeMap<String, HashSet<String>>,
}
pub(crate) struct Broker {
    pub issuer: String,
    pub token: String,
    pub login_path: String,
}
pub(crate) struct Directory {
    pub accounts: BTreeMap<String, Account>,
    people: BTreeMap<String, Person>,
    pub broker: Option<Broker>,
    pub public_origin: Url,
    pub lab: bool,
    password_dummy: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    public_origin: String,
    accounts: Vec<AccountInput>,
    people: Vec<PersonInput>,
    broker: Option<BrokerInput>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountInput {
    id: String, name: String, control_url: String, control_token_env: String, cluster_id: String,
    #[serde(default)] projects: Vec<ProjectInput>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectInput { id: String, name: String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PersonInput {
    id: String, display_name: String, login_key_sha256: Option<String>, sso_subject: Option<String>,
    password_hash: Option<String>,
    #[serde(default)] accounts: BTreeMap<String, Access>,
    #[serde(default)] projects: BTreeMap<String, HashSet<String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BrokerInput { issuer: String, token_env: String, login_path: String }

pub(crate) fn slug(v: &str) -> bool {
    !v.is_empty() && v.len() <= 64 && v.as_bytes()[0].is_ascii_alphanumeric()
        && v.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
}
fn human(v: &str) -> bool { !v.trim().is_empty() && v.len() <= 256 && !v.chars().any(char::is_control) }
fn hex_digest(v: &str) -> Option<DigestKey> {
    if v.len() != 64 || !v.bytes().all(|c| c.is_ascii_hexdigit()) { return None; }
    let mut out = [0;32];
    for (i,b) in out.iter_mut().enumerate() { *b=u8::from_str_radix(&v[2*i..2*i+2],16).ok()?; }
    Some(out)
}
fn token(name: &str) -> Result<String, String> {
    if name.is_empty() || !name.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c==b'_') {
        return Err("invalid directory credential environment name".into());
    }
    let value=env::var(name).map_err(|_|format!("missing directory credential {name}"))?;
    if !(32..=512).contains(&value.len()) || !value.bytes().all(|c| c.is_ascii_graphic()) {
        return Err(format!("invalid directory credential {name}"));
    }
    Ok(value)
}
impl Directory {
    pub fn load(path: &str) -> Result<Self,String> {
        use std::io::Read;
        let mut bytes=Vec::new();
        fs::File::open(path).map_err(|_|"could not read console directory")?
            .take(4*1024*1024+1).read_to_end(&mut bytes).map_err(|_|"could not read console directory")?;
        if bytes.len()>4*1024*1024 {return Err("console directory exceeds 4 MiB".into());}
        let doc:Document=serde_json::from_slice(&bytes).map_err(|e|format!("bad console directory at line {} column {}",e.line(),e.column()))?;
        let lab=env::var("PORTAL_DIRECTORY_HTTP_LAB").as_deref()==Ok("1");
        let public_origin=Url::parse(&doc.public_origin).map_err(|_|"invalid directory public origin")?;
        let canonical=public_origin.origin().ascii_serialization();
        if (public_origin.scheme()!="https" && !(lab && public_origin.scheme()=="http" && public_origin.host_str().is_some_and(|h|h=="localhost" || h.parse::<std::net::IpAddr>().is_ok_and(|ip|ip.is_loopback()))))
            || public_origin.host_str().is_none() || public_origin.username()!="" || public_origin.password().is_some()
            || (doc.public_origin!=canonical && doc.public_origin.strip_suffix('/')!=Some(canonical.as_str()))
        { return Err("directory requires a bare HTTPS public origin (loopback HTTP in explicit lab mode only)".into()); }
        let mut accounts=BTreeMap::new();
        let (mut clusters,mut origins,mut credentials)=(HashSet::new(),HashSet::new(),HashSet::new());
        for a in doc.accounts {
            if !slug(&a.id)||!human(&a.name)||a.cluster_id.is_empty()||a.cluster_id.len()>128||!a.cluster_id.bytes().all(|b|b.is_ascii_alphanumeric()||b"-_.".contains(&b)) || accounts.contains_key(&a.id) {
                return Err("invalid or repeated account".into());
            }
            let upstream=origin(&a.control_url,"account control URL")?;
            let secret=token(&a.control_token_env)?;
            if !clusters.insert(a.cluster_id.clone()) || !origins.insert(upstream.origin().ascii_serialization()) || !credentials.insert(hash(&secret)) {
                return Err("accounts must have distinct authorities, cluster IDs and credentials".into());
            }
            let mut projects = BTreeMap::new();
            for project in a.projects {
                if !slug(&project.id) || !human(&project.name) || projects.insert(project.id, project.name).is_some() {
                    return Err("invalid or repeated project within account".into());
                }
            }
            accounts.insert(a.id,Account{name:a.name,upstream,token:secret,cluster:a.cluster_id,projects});
        }
        let broker=if let Some(b)=doc.broker {
            let u=Url::parse(&b.issuer).map_err(|_|"invalid SSO issuer")?;
            let valid_login=b.login_path.strip_prefix("/auth/").is_some_and(|p|!p.is_empty()&&p.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-'||c==b'_'));
            if u.scheme()!="https" || u.host_str().is_none() || u.username()!="" || u.password().is_some()||u.query().is_some()||u.fragment().is_some()||!valid_login {
                return Err("invalid SSO issuer or login path".into());
            }
            let secret=token(&b.token_env)?;
            if !credentials.insert(hash(&secret)){return Err("SSO broker credential must be distinct".into());}
            Some(Broker{issuer:b.issuer,token:secret,login_path:b.login_path})
        } else {None};
        if accounts.is_empty() {return Err("directory needs at least one account".into());}
        let mut people=BTreeMap::new();
        let mut subjects=HashSet::new();
        let mut local_keys=HashSet::new();
        let mut password_hashes=HashSet::new();
        let mut password_dummy=None;
        for p in doc.people {
            if !slug(&p.id)||!human(&p.display_name)||people.contains_key(&p.id)
                || p.accounts.keys().any(|id|!accounts.contains_key(id))
                || p.projects.iter().any(|(id, projects)| projects.is_empty() || accounts.get(id).map_or(true, |account|
                    projects.iter().any(|project| !account.projects.contains_key(project))))
                || p.sso_subject.as_ref().is_some_and(|s|broker.is_none()||!human(s)||!subjects.insert(s.clone()))
            {return Err("invalid person, duplicate identity, or unknown account membership".into());}
            let local=match p.login_key_sha256 {
                Some(h) if lab=>Some(hex_digest(&h).filter(|x|!credentials.contains(x)&&local_keys.insert(*x)).ok_or("invalid or reused lab login key digest")?),
                Some(_)=>return Err("local keys allowed only in explicit directory lab mode".into()),
                None=>None,
            };
            if let Some(h) = &p.password_hash {
                if !password::valid_hash(h) || !password_hashes.insert(h.clone()) {
                    return Err("invalid or reused personal password hash".into());
                }
                password_dummy.get_or_insert_with(|| h.clone());
            }
            if p.sso_subject.is_none() && local.is_none() && p.password_hash.is_none() {
                return Err("named user requires a personal password hash, SSO subject or lab login key".into());
            }
            people.insert(p.id,Person{display:p.display_name,local,password_hash:p.password_hash,sso_subject:p.sso_subject,accounts:p.accounts,projects:p.projects});
        }
        if people.is_empty() { return Err("directory needs at least one named user".into()); }
        Ok(Self{accounts,people,broker,public_origin,lab,password_dummy})
    }
    pub fn password_login_enabled(&self) -> bool { self.password_dummy.is_some() }

    // Unknown users still verify one hash, avoiding a fast username discovery path.
    pub fn password_challenge(&self, v: &Value) -> Option<(Option<String>, String, String)> {
        if v.as_object()?.len() != 2 { return None; }
        let username = v["username"].as_str().filter(|s| slug(s))?;
        let password = v["password"].as_str().filter(|s| (1..=1024).contains(&s.len()))?;
        let actual = self.people.get(username).and_then(|p| p.password_hash.as_ref());
        let hash = actual.or(self.password_dummy.as_ref())?;
        Some((actual.map(|_| username.to_owned()), hash.clone(), password.to_owned()))
    }

    pub fn lab_login(&self,v:&Value)->Option<String>{
        if !self.lab || v.as_object()?.len()!=2 {return None;}
        let id=v["username"].as_str().filter(|s|slug(s))?;
        let key=v["access_code"].as_str().filter(|s|(43..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'))?;
        let p=self.people.get(id)?;
        bool::from(p.local?.ct_eq(&hash(key))).then(||id.to_owned())
    }
    pub fn federated(&self,v:&Value)->Option<String>{
        if v.as_object()?.len()!=2 || v["issuer"].as_str()?!=self.broker.as_ref()?.issuer {return None;}
        let subject=v["subject"].as_str()?;
        self.people.iter().find(|(_,p)|p.sso_subject.as_deref()==Some(subject)).map(|(id,_)|id.clone())
    }
    pub fn access(&self,person:&str,account:&str)->Option<(&Account,Access)>{
        let role=*self.people.get(person)?.accounts.get(account)?;
        Some((self.accounts.get(account)?,role))
    }
    pub fn project(&self, person: &str, account: &str, project: &str) -> Option<Value> {
        let p = self.people.get(person)?;
        let a = self.accounts.get(account)?;
        if p.accounts.get(account) != Some(&Access::Admin)
            && !p.projects.get(account).is_some_and(|projects| projects.contains(project))
        { return None; }
        let name = a.projects.get(project)?;
        Some(json!({"id":project,"name":name,"account_id":account}))
    }

    pub fn profile(&self,person:&str)->Option<(Value,Vec<Value>)>{
        let p=self.people.get(person)?;
        let accounts=self.accounts.iter().filter_map(|(id,a)| {
            let role=p.accounts.get(id);
            let assigned=p.projects.get(id);
            if role.is_none() && assigned.is_none() { return None; }
            let projects: Vec<_> = a.projects.iter()
                .filter(|(project,_)| role == Some(&Access::Admin) || assigned.is_some_and(|ids| ids.contains(*project)))
                .map(|(project,name)| json!({"id":project,"name":name})).collect();
            Some(json!({"id":id,"name":a.name,"role":role,"projects":projects}))
        }).collect();
        Some((json!({"id":person,"display_name":p.display}),accounts))
    }
}
