//! Trusted console-to-PDP protocol. The console resolves identity and ownership;
//! only the Policy process evaluates the supplied, version-bound policy inputs.
use crate::{http_access::{AccessLog,DecisionCounts,GroupSourceProjectionStats,PolicyFailure,PolicyFailureReason,PolicyInstallTimings,PolicyLogDetails,PolicySnapshotWait,PolicyLogRow,Route,WorkspaceProjectionStats,access},iam_http::decision_counts,iam_runtime::{Decision,Request as EvalRequest,Snapshot,dns_collection_projection::{self,Coverage},kube_collection_projection::{self,Collection},account_collection_projection::{self,AccountProof},group_source_projection::{self as group_sources,DecisionNode as GroupSourceProof},workspace_project_projection::{self as workspace_projects,Plan as WorkspaceProjectProof}}};
use arc_swap::ArcSwapOption;
use axum::{body::to_bytes,extract::{Request,State},http::{HeaderMap,Method,StatusCode,header},response::{Response,IntoResponse},Json,Router};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,net::SocketAddr,path::Path,sync::{Arc,Mutex},time::Duration};

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bundle {
    pub revision:u64,
    pub registry:Value,
    pub policies:BTreeMap<String,String>,
}
impl Bundle {
    #[cfg(test)]
    fn encode(&self)->Result<Vec<u8>,String>{serde_json::to_vec(self).map_err(|e|e.to_string())}
    pub fn compile(&self)->Result<Snapshot,String>{
        let mut header=self.registry.clone();
        header["revision"]=json!(self.revision);
        Snapshot::load_scoped(header,&self.policies)
    }
}

#[cfg(feature="control")]
pub(crate) fn encode_validated_bundle<'p,T>(
    revision:u64, registry:&Value,
    policies:&BTreeMap<String,(T,String)>,
    prior_document:impl Fn(&str)->Option<&'p str>,
)->Result<Vec<u8>,String>{
    use serde::ser::Serializer;
    struct Documents<'a,T>(&'a BTreeMap<String,(T,String)>);
    impl<T> Serialize for Documents<'_,T>{
        fn serialize<S:Serializer>(&self, serializer:S)->Result<S::Ok,S::Error>{
            serializer.collect_map(self.0.iter().map(|(id,(_,doc))|(id,doc)))
        }
    }
    #[derive(Serialize)]
    struct Outgoing<'a,I>{
        revision:u64,
        registry:&'a Value,
        policies:I,
    }
    let mut header=registry.clone();
    header["revision"]=json!(revision);
    Snapshot::validate_scoped(header,policies.iter().map(|(id,(_,doc))|(id,doc)),prior_document)?;
    serde_json::to_vec(&Outgoing{revision,registry,policies:Documents(policies)}).map_err(|e|e.to_string())
}

pub(crate) fn fingerprint(raw:&[u8])->String{format!("{:x}",Sha256::digest(raw))}
pub(crate) fn service_token(key:&str)->Result<String,String>{
    std::env::var(key).ok().filter(|t|(32..=256).contains(&t.len())&&t.bytes().all(|b|b.is_ascii_graphic()))
        .ok_or_else(||format!("invalid or missing {key}"))
}
pub(crate) fn origin(input:&str)->Result<reqwest::Url,String>{
    let url=reqwest::Url::parse(input).map_err(|_|"invalid internal HTTP origin")?;
    if url.scheme()!="http"||url.host_str().is_none()||url.path()!="/"||url.query().is_some()
        ||url.fragment().is_some()||!url.username().is_empty()||url.password().is_some(){
        return Err("Policy URL must be a bare internal HTTP origin".into());
    }
    Ok(url)
}
fn client(timeout:Duration)->Result<reqwest::Client,String>{
    reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2)).timeout(timeout).build().map_err(|e|e.to_string())
}

const CALLER_SERVICE:&str="x-acloud-policy-caller-service";
const ENTRY_SERVICE:&str="x-acloud-policy-entry-service";
const REQUESTER:&str="x-acloud-policy-requester";
const REQUESTER_USERNAME:&str="x-acloud-policy-requester-username";
const SELECTED_ROLE:&str="x-acloud-policy-selected-role";
const POLICY_BASES:&str="x-acloud-policy-bases";
const ACTIVE_REVISION:&str="x-acloud-policy-active-revision";
// This authenticated transport hint cannot affect Policy evaluation.
const WORKSPACE_PROJECT_FORMAT:&str="x-acloud-policy-workspace-project-format";
const WORKSPACE_PROJECT_DICTIONARY:&str="dictionary-v1";

#[cfg(feature="control")]
#[derive(Debug)]
pub(crate) enum RemoteError { Unavailable, EdgeAdvanced }

#[cfg(feature="control")]
fn edge_advanced(status:StatusCode, headers:&HeaderMap, requested:u64)->bool{
    if status!=StatusCode::SERVICE_UNAVAILABLE{return false;}
    let all=headers.get_all(ACTIVE_REVISION);
    let mut values=all.iter();
    let Some(value)=values.next().and_then(|v|v.to_str().ok()) else{return false;};
    values.next().is_none()&&!value.is_empty()&&value.bytes().all(|x|x.is_ascii_digit())
        &&value.parse::<u64>().is_ok_and(|active|active>requested)
}


#[cfg(feature="control")]
#[derive(Clone,Copy,Default)]
pub(crate) struct DecisionLogContext<'a>{
    pub entry_service:Option<&'static str>,
    pub requester:Option<&'a str>,
    pub username:Option<&'a str>,
    pub selected_role:Option<&'a str>,
    pub bases:Option<&'a str>,
}

fn safe_label(value:&str,max:usize)->Option<&str>{
    (!value.is_empty()&&value.len()<=max&&value.bytes().all(|b|
        b.is_ascii_alphanumeric()||matches!(b,b'/'|b':'|b'.'|b'_'|b'-'|b'@'))).then_some(value)
}

fn log_hint<'a>(headers:&'a HeaderMap,name:&'static str,max:usize)->Option<&'a str>{
    if headers.get_all(name).iter().count()!=1{return None;}
    safe_label(headers.get(name)?.to_str().ok()?,max)
}

fn clipped(value:&str,max:usize)->String{
    if value.len()<=max{return value.to_owned();}
    let end=(0..=max).rev().find(|&n|value.is_char_boundary(n)).unwrap_or(0);
    format!("{}…",&value[..end])
}

const MAX_LOG_ROWS:usize=256;

impl PolicyLogDetails{
    fn bind(headers:&HeaderMap,revision:u64)->Self{
        Self{
            caller_service:if log_hint(headers,CALLER_SERVICE,64)==Some("acloud-iam-server"){
                "acloud-iam-server"
            }else{"unknown"},
            entry_service:match log_hint(headers,ENTRY_SERVICE,64){
                Some("acloud-iam-server")=>Some("acloud-iam-server"),
                Some("acloud-account-server")=>Some("acloud-account-server"),
                Some("acloud-dns-server")=>Some("acloud-dns-server"),
                Some("acloud-kubernetes-server")=>Some("acloud-kubernetes-server"),
                _=>None,
            },
            requester:log_hint(headers,REQUESTER,48).map(str::to_owned),
            username:log_hint(headers,REQUESTER_USERNAME,48).map(str::to_owned),
            selected_role:log_hint(headers,SELECTED_ROLE,200).map(str::to_owned),
            requested_revision:revision,
            rows:Vec::new(),omitted:0,account_collection_programs:None,group_source_programs:None,group_source_projection_stats:None,workspace_project_programs:None,workspace_projection_stats:None,
        }
    }
    fn capture(&mut self,checks:&[EvalRequest],bases:Option<&str>){
        let bases=bases.filter(|v|v.len()==checks.len()&&v.bytes().all(|b|matches!(b,b'a'|b's')));
        for (index,check) in checks.iter().enumerate(){
            let policy_basis=match bases.and_then(|b|b.as_bytes().get(index)){
                Some(b'a')=>"all_roles",Some(b's')=>"selected_role",_=>"unspecified",
            };
            for (principal,action,resource,resource_type) in check.scoped_log_rows(){
                if self.rows.len()==MAX_LOG_ROWS{self.omitted+=1;continue;}
                self.rows.push(PolicyLogRow{
                    check_index:index,principal:clipped(principal,512),action:clipped(action,128),
                    resource:clipped(resource,768),resource_type:clipped(resource_type,64),
                    policy_basis,decision:None,
                });
            }
        }
    }
    fn finish(&mut self,decisions:&[Decision]){
        for row in &mut self.rows {
            row.decision=decisions.get(row.check_index).map(|d|match d{
                Decision::Allow=>"allow",Decision::ExplicitDeny=>"explicit_deny",
                Decision::ImplicitDeny=>"implicit_deny",Decision::Indeterminate=>"indeterminate",
                Decision::Stale=>"stale",Decision::Cancelled=>"cancelled",
            });
        }
    }

}

#[cfg(feature="control")]
#[derive(Clone)]
pub(crate) struct Remote {
    http:reqwest::Client,url:reqwest::Url,key:String,
}
#[cfg(feature="control")]
enum Projection {
    Kubernetes(Vec<Value>,BTreeMap<usize,Vec<String>>),
    Account(Vec<Value>,BTreeMap<usize,Vec<String>>),
    GroupSources(BTreeMap<usize,Vec<String>>),
    WorkspaceProjects(BTreeMap<usize,Vec<String>>),
}

#[cfg(feature="control")]
impl Remote {
    pub fn from_env(key:String)->Result<Self,String>{
        let source=std::env::var("ACLOUD_SCOPED_POLICY_URL").map_err(|_|"ACLOUD_SCOPED_POLICY_URL is required")?;
        Self::from_origin(&source,key)
    }
    pub(crate) fn from_origin(source:&str,key:String)->Result<Self,String>{
        let url=origin(source)?.join("/v1/scoped/evaluate").map_err(|e|e.to_string())?;
        Ok(Self{http:client(Duration::from_secs(3))?,url,key})
    }
    /// A zero-evaluation request proves that the authenticated Policy
    /// peer can serve this exact revision and fingerprint.
    pub(crate) async fn probe_snapshot(&self,revision:u64,hash:&str)->Result<(),RemoteError>{
        let mut response=self.http.post(self.url.clone()).bearer_auth(&self.key)
            .header(CALLER_SERVICE,"acloud-iam-server")
            .timeout(Duration::from_millis(550))
            .json(&scoped_request_body(revision,hash,Vec::new()))
            .send().await.map_err(|_|RemoteError::Unavailable)?;
        if response.status()!=StatusCode::OK{return Err(RemoteError::Unavailable);}
        let mut raw=Vec::new();
        while let Some(chunk)=response.chunk().await.map_err(|_|RemoteError::Unavailable)?{
            if raw.len().saturating_add(chunk.len())>2048{return Err(RemoteError::Unavailable);}
            raw.extend_from_slice(&chunk);
        }
        let proof=serde_json::from_slice::<Verdicts>(&raw).map_err(|_|RemoteError::Unavailable)?;
        if proof.revision!=revision||proof.fingerprint!=hash||!proof.decisions.is_empty(){
            return Err(RemoteError::Unavailable);
        }
        Ok(())
    }
    pub fn decide(&self,revision:u64,hash:&str,requests:Vec<Value>, log:DecisionLogContext<'_>)->Result<Vec<Decision>,RemoteError>{
        self.decide_dns(revision,hash,requests,&[],log).map(|(decisions,_)|decisions)
    }
    pub(crate) fn decide_dns(&self,revision:u64,hash:&str,requests:Vec<Value>, project:&[usize],
                           log:DecisionLogContext<'_>)->Result<(Vec<Decision>,BTreeMap<usize,Coverage>),RemoteError>{
        self.send(revision,hash,requests,project,None,log).map(|data|(data.decisions,data.dns_children))
    }
    pub(crate) fn kube_collections(&self,revision:u64,hash:&str,requests:Vec<Value>,admission:Vec<Value>,
                           domains:BTreeMap<usize,Vec<String>>,slots:Vec<(usize,Option<usize>)>,
                           log:DecisionLogContext<'_>)->Result<(Vec<Option<Collection>>,Vec<Decision>),RemoteError>{
        let data=self.send(revision,hash,requests,&[],Some(Projection::Kubernetes(admission,domains)),log)?;
        let compiled=data.kube_collections.ok_or(RemoteError::Unavailable)?;
        if slots.is_empty(){return Ok((compiled,data.decisions));}
        let plans=slots.into_iter().map(|(index,member)|{
            if let Some(plans)=data.kube_exact_domains.get(&index){
                let i=member.ok_or(RemoteError::Unavailable)?;
                plans.get(i).cloned().ok_or(RemoteError::Unavailable)
            }else{
                compiled.get(index).cloned().ok_or(RemoteError::Unavailable)
            }
        }).collect::<Result<Vec<_>,_>>()?;
        Ok((plans,data.decisions))
    }
    pub(crate) fn account_collections(&self,revision:u64,hash:&str,requests:Vec<Value>,admission:Vec<Value>,
                           domains:BTreeMap<usize,Vec<String>>,
                           log:DecisionLogContext<'_>)->Result<(Vec<Option<AccountProof>>,Vec<Decision>),RemoteError>{
        let data=self.send(revision,hash,requests,&[],Some(Projection::Account(admission,domains)),log)?;
        Ok((data.account_collections.ok_or(RemoteError::Unavailable)?,data.decisions))
    }
    pub(crate) fn group_sources(&self,revision:u64,hash:&str,requests:Vec<Value>,domains:BTreeMap<usize,Vec<String>>,log:DecisionLogContext<'_>)
        ->Result<Vec<Option<GroupSourceProof>>,RemoteError>{
        self.send(revision,hash,requests,&[],Some(Projection::GroupSources(domains)),log)?
            .group_sources.ok_or(RemoteError::Unavailable)
    }
    pub(crate) fn workspace_projects(&self,revision:u64,hash:&str,requests:Vec<Value>,domains:BTreeMap<usize,Vec<String>>,log:DecisionLogContext<'_>)
        ->Result<Vec<Option<WorkspaceProjectProof>>,RemoteError>{
        self.send(revision,hash,requests,&[],Some(Projection::WorkspaceProjects(domains)),log)?
            .workspace_projects.ok_or(RemoteError::Unavailable)
    }
    fn send(&self,revision:u64,hash:&str,requests:Vec<Value>, project:&[usize], projection:Option<Projection>,
                           log:DecisionLogContext<'_>)->Result<Verdicts,RemoteError>{
        let count=requests.len();
        let kube=matches!(projection,Some(Projection::Kubernetes(..)));
        let account=matches!(projection,Some(Projection::Account(..)));
        let groups=matches!(projection,Some(Projection::GroupSources(_)));
        let projects=matches!(projection,Some(Projection::WorkspaceProjects(_)));
        let decision_count=match &projection{
            Some(Projection::Kubernetes(admission,_)|Projection::Account(admission,_))=>admission.len(),
            Some(Projection::GroupSources(_)|Projection::WorkspaceProjects(_))=>0,
            None=>count,
        };
        // Scoped read helpers are synchronous; park their worker while the
        // asynchronous transport runs on the multi-threaded server runtime.
        tokio::task::block_in_place(||tokio::runtime::Handle::current().block_on(async {
            // Header hints are accepted only after service authentication. They never
            // enter the evaluator, and older Policy instances ignore them.
            let mut request=self.http.post(self.url.clone()).bearer_auth(&self.key)
                .header(CALLER_SERVICE,"acloud-iam-server");
            for (name,value,max) in [(ENTRY_SERVICE,log.entry_service,64),(REQUESTER,log.requester,48),(REQUESTER_USERNAME,log.username,48),
                (SELECTED_ROLE,log.selected_role,200),(POLICY_BASES,log.bases,256)]{
                if let Some(value)=value.and_then(|v|safe_label(v,max)){request=request.header(name,value);}
            }
            let mut input=scoped_request_body(revision,hash,requests);
            if !project.is_empty(){input["dns_children"]=json!(project);}
            let kube_domains=match &projection{
                Some(Projection::Kubernetes(_,domains))=>domains.clone(),
                _=>BTreeMap::new(),
            };
            if let Some(projection)=projection {
                let (key,admission_key,admission)=match projection{
                    Projection::Kubernetes(admission,domains)=>{
                        if !domains.is_empty(){input["kube_project_domains"]=json!(domains);}
                        ("kube_collections","kube_admission",admission)
                    },
                    Projection::Account(admission,domains)=>{
                        if !domains.is_empty(){input["account_local_domains"]=json!(domains);}
                        ("account_collections","account_admission",admission)
                    },
                    Projection::GroupSources(domains)=>{
                        if !domains.is_empty(){input["group_local_domains"]=json!(domains);}
                        ("group_sources","",Vec::new())
                    },
                    Projection::WorkspaceProjects(domains)=>{
                        if !domains.is_empty(){input["workspace_project_domains"]=json!(domains);}
                        ("workspace_projects","",Vec::new())
                    },
                };
                input[key]=json!(true);
                if !admission.is_empty(){input[admission_key]=Value::Array(admission);}
            }
            if projects{request=request.header(WORKSPACE_PROJECT_FORMAT,WORKSPACE_PROJECT_DICTIONARY);}
            let response=request.json(&input).send().await.map_err(|_|RemoteError::Unavailable)?;
            if response.status()!=StatusCode::OK{
                return Err(if edge_advanced(response.status(), response.headers(), revision){
                    RemoteError::EdgeAdvanced
                }else{RemoteError::Unavailable});
            }
            let mut data=response.json::<Verdicts>().await.map_err(|_|RemoteError::Unavailable)?;
            if data.revision!=revision||data.fingerprint!=hash||data.decisions.len()!=decision_count
                ||data.kube_collections.as_ref().map(Vec::len)!=kube.then_some(count)
                ||data.kube_domains_proven!=!kube_domains.is_empty()
                ||data.kube_exact_domains.iter().any(|(index,plans)|{
                    kube_domains.get(index).is_none_or(|ids|ids.len()!=plans.len())
                        ||data.kube_collections.as_ref().and_then(|base|base.get(*index)).is_none_or(Option::is_some)
                })
                ||data.account_collections.as_ref().map(Vec::len)!=account.then_some(count)
                ||data.group_sources.as_ref().map(Vec::len)!=groups.then_some(count)
                ||!data.dns_children.keys().copied().eq(project.iter().copied()) {
                return Err(RemoteError::Unavailable);
            }
            data.validate_workspace_format(projects.then_some(count)).map_err(|_|RemoteError::Unavailable)?;
            Ok(data)
        }))
    }
}

fn scoped_request_body(revision:u64,hash:&str,checks:Vec<Value>)->Value{
    // The caller already owns complete JSON values. Move their array into
    // the envelope rather than serializing to a second JSON value tree.
    let mut payload=json!({"revision":revision,"fingerprint":hash});
    payload["checks"]=Value::Array(checks);
    payload
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Checks {
    revision:u64,
    fingerprint:String,
    checks:Vec<EvalRequest>,
    #[serde(default)]
    dns_children:Vec<usize>,
    #[serde(default)]
    kube_collections:bool,
    #[serde(default)]
    kube_admission:Vec<EvalRequest>,
    #[serde(default)]
    kube_project_domains:BTreeMap<usize,Vec<String>>,
    #[serde(default)]
    account_collections:bool,
    #[serde(default)]
    account_admission:Vec<EvalRequest>,
    #[serde(default)]
    account_local_domains:BTreeMap<usize,Vec<account_collection_projection::AccountId>>,
    #[serde(default)]
    group_sources:bool,
    #[serde(default)]
    group_local_domains:BTreeMap<usize,Vec<String>>,
    #[serde(default)]
    workspace_projects:bool,
    #[serde(default)]
    workspace_project_domains:BTreeMap<usize,Vec<String>>,
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Verdicts {
    revision:u64,
    fingerprint:String,
    decisions:Vec<Decision>,
    #[serde(default,skip_serializing_if="BTreeMap::is_empty")]
    dns_children:BTreeMap<usize,Coverage>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    kube_collections:Option<Vec<Option<Collection>>>,
    #[serde(default,skip_serializing_if="BTreeMap::is_empty")]
    kube_exact_domains:BTreeMap<usize,Vec<Option<Collection>>>,
    #[serde(default,skip_serializing_if="is_false")]
    kube_domains_proven:bool,
    #[serde(default,skip_serializing_if="Option::is_none")]
    account_collections:Option<Vec<Option<AccountProof>>>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    group_sources:Option<Vec<Option<GroupSourceProof>>>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    workspace_projects:Option<Vec<Option<WorkspaceProjectProof>>>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    workspace_project_dictionary:Option<WorkspaceProjectDictionary>,
}

fn is_false(value:&bool)->bool{!*value}

impl Verdicts{
    #[cfg(any(feature="control",test))]
    fn validate_workspace_format(&mut self,expected:Option<usize>)->Result<(),()>{
        match (self.workspace_projects.as_ref(),self.workspace_project_dictionary.take(),expected){
            (Some(plans),None,Some(count)) if plans.len()==count=>Ok(()),
            (None,Some(dictionary),Some(count))=>{
                self.workspace_projects=Some(dictionary.expand(count)?);
                Ok(())
            }
            (None,None,None)=>Ok(()),
            _=>Err(()),
        }
    }
}

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceProjectDictionary{
    plans:Vec<WorkspaceProjectProof>,
    slots:Vec<Option<usize>>,
}

impl WorkspaceProjectDictionary{
    fn compress(source:&[Option<WorkspaceProjectProof>])->Option<Self>{
        let mut identities=BTreeMap::new();
        let mut plans=Vec::new();
        let mut references=0usize;
        let slots=source.iter().map(|slot|slot.as_ref().map(|plan|{
            references+=1;
            // The source owns every plan throughout the request.
            *identities.entry(plan.identity()).or_insert_with(||{
                let index=plans.len();
                plans.push(plan.clone());
                index
            })
        })).collect();
        (plans.len()<references).then_some(Self{plans,slots})
    }

    #[cfg(any(feature="control",test))]
    fn expand(self,expected:usize)->Result<Vec<Option<WorkspaceProjectProof>>,()>{
        if expected>workspace_projects::MAX_CHECKS||self.slots.len()!=expected||self.plans.len()>expected{
            return Err(());
        }
        let sizes=self.plans.iter().map(WorkspaceProjectProof::nodes).collect::<Vec<_>>();
        let mut used=0usize;
        let mut nodes=0usize;
        let mut output=Vec::with_capacity(expected);
        for slot in self.slots{
            if let Some(index)=slot{
                let plan=self.plans.get(index).ok_or(())?;
                // Canonical first appearance also ensures that the pool
                // cannot carry unrelated plans that no requested slot uses.
                if index>used{return Err(());}
                if index==used{used+=1;}
                nodes=nodes.checked_add(sizes[index]).ok_or(())?;
                if nodes>workspace_projects::MAX_RESPONSE_NODES{return Err(());}
                output.push(Some(plan.clone()));
            }else{output.push(None);}
        }
        (used==self.plans.len()).then_some(output).ok_or(())
    }
}
struct Installed{revision:u64,fingerprint:String,snapshot:Arc<Snapshot>}

// Bound the decoded reuse metadata held by the sync worker. Authenticated
// reads never pin it. Above either limit, compile without reuse as before;
// neither limit changes which bundles or authorization requests are valid.
// Leave room for the measured 50k-document fixture plus seeded policies.
const REUSE_WIRE_LIMIT:usize=10*1024*1024;
const REUSE_POLICY_LIMIT:usize=52_000;

fn retains_reuse_metadata(wire_bytes:usize,documents:usize)->bool{
    wire_bytes<=REUSE_WIRE_LIMIT&&documents<=REUSE_POLICY_LIMIT
}
// Partial inputs can prove a shard unchanged but never the whole snapshot.
struct ReuseInputs{
    doc:Bundle,complete:bool,
    compact:Option<crate::iam_runtime::CompactScopedSource>,
}
impl ReuseInputs {
    fn source(&self)->&dyn crate::iam_runtime::ScopedSource {
        self.compact.as_ref().map_or(&self.doc.policies as _,|v|v as _)
    }
}
const PARTIAL_REGISTRY_LIMIT:usize=256*1024;
// Only the sync worker may re-read the installed predecessor, and it drops
// the decoded copy before persistence. Keep the steady reuse budget unchanged.
const DURABLE_REUSE_MIN_BYTES:usize=16*1024*1024;
const DURABLE_REUSE_MAX_BYTES:usize=24*1024*1024;

fn durable_predecessor(
    installed:&Installed,incoming_bytes:usize,retained:Option<&ReuseInputs>,
    load:impl FnOnce(u64,usize)->Option<String>,
)->Option<ReuseInputs>{
    if !(DURABLE_REUSE_MIN_BYTES..=DURABLE_REUSE_MAX_BYTES).contains(&incoming_bytes)
        ||retained.is_some_and(|input|input.complete){return None;}
    let document=load(installed.revision,DURABLE_REUSE_MAX_BYTES)?;
    if document.len()>DURABLE_REUSE_MAX_BYTES||fingerprint(document.as_bytes())!=installed.fingerprint{
        return None;
    }
    let doc=serde_json::from_str::<Bundle>(&document).ok()?;
    (doc.revision==installed.revision).then_some(ReuseInputs{doc,complete:true,compact:None})
}

fn compile(raw:&[u8],hash:String,previous:Option<(&Installed,&ReuseInputs)>)
    ->Result<(Installed,Option<Arc<ReuseInputs>>),String>{
    let doc=serde_json::from_slice::<Bundle>(raw).map_err(|e|e.to_string())?;
    compile_decoded(raw.len(),doc,hash,previous)
}

fn compile_decoded(wire_bytes:usize,mut doc:Bundle,hash:String,previous:Option<(&Installed,&ReuseInputs)>)
    ->Result<(Installed,Option<Arc<ReuseInputs>>),String>{
    if doc.revision==0{return Err("zero policy revision".into());}
    let keep=retains_reuse_metadata(wire_bytes,doc.policies.len());
    let revision=doc.revision;
    let sharded=doc.policies.len()>=256;
    let previous=previous.filter(|(live,old)| (keep||sharded)&&old.doc.revision==live.revision
        &&revision>live.revision&&doc.registry==old.doc.registry);
    let snapshot=match previous{
        Some((live,old)) if old.complete&&doc.policies==old.doc.policies=>Arc::clone(&live.snapshot),
        _ if keep||sharded=>{
            let mut header=doc.registry.clone();
            header["revision"]=json!(revision);
            let previous=previous.map(|(v,b)|(b.source(),v.snapshot.as_ref()));
            if sharded{Arc::new(Snapshot::load_scoped_sharded(header,&doc.policies,previous)?)}
            else{Arc::new(Snapshot::load_scoped_cached(header,&doc.policies,true,previous)?)}
        },
        _=>Arc::new(doc.compile()?),
    };
    let inputs=if keep{Some(Arc::new(ReuseInputs{doc,complete:true,compact:None}))}
        else if sharded&&serde_json::to_vec(&doc.registry).map_err(|e|e.to_string())?.len()<=PARTIAL_REGISTRY_LIMIT {
            let compact=snapshot.compact_scoped_shard_inputs(&doc.policies,REUSE_WIRE_LIMIT-PARTIAL_REGISTRY_LIMIT);
            doc.policies=BTreeMap::new();
            compact.map(|compact|Arc::new(ReuseInputs{doc,complete:false,compact:Some(compact)}))
        }else{None};
    Ok((Installed{revision,fingerprint:hash,snapshot},inputs))
}
fn activate(edge:&Edge,installed:Installed,save:impl FnOnce()->Result<(),String>)->Result<(),String>{
    // Durable state is authoritative across restart. Readers never see a
    // failed install, even when the compiled artifact was reusable.
    save()?;
    let revision=installed.revision;
    edge.active.store(Some(Arc::new(installed)));
    edge.signal.send_replace(revision);
    Ok(())
}
struct Edge{
    active:ArcSwapOption<Installed>, key:String,
    signal:tokio::sync::watch::Sender<u64>,
    cache:Mutex<crate::sqlite_store::ScopedReviewCache>,
    detail_log:bool,
}
fn snapshot_failure(active:Option<&Installed>,requested:u64,hash:&str)->PolicyFailureReason {
    use PolicyFailureReason::*;
    match active {
        None=>NoActiveSnapshot,
        Some(active) if active.revision<requested=>SnapshotBehind,
        Some(active) if active.revision>requested=>SnapshotAhead,
        Some(active) if active.fingerprint!=hash=>SnapshotFingerprintMismatch,
        // The exact snapshot may have arrived immediately after the deadline.
        Some(_)=>SnapshotWaitExpired,
    }
}
fn group_source_limit_reason(work:usize,nodes:usize)->Option<PolicyFailureReason>{
    if work>group_sources::MAX_REQUEST_WORK{Some(PolicyFailureReason::GroupSourceComputeLimit)}
    else if nodes>group_sources::MAX_RESPONSE_NODES{Some(PolicyFailureReason::GroupSourceResponseLimit)}
    else{None}
}

fn unavailability_counts(active_revision:Option<u64>,requested_revision:u64,policy_failure_reason:PolicyFailureReason)->DecisionCounts {
    DecisionCounts{revision:active_revision,policy_failure:Some(PolicyFailure{requested_revision,policy_failure_reason}),..Default::default()}
}

// This reason is local log metadata, not part of the HTTP body or headers.
fn kubernetes_collection_limit_response(exhausted:bool,terms:usize,active:u64,requested:u64)->Option<Response>{
    let reason=if exhausted{PolicyFailureReason::KubernetesCollectionComputeLimit}
        else if terms>kube_collection_projection::MAX_RESPONSE_TERMS{PolicyFailureReason::KubernetesCollectionResponseLimit}
        else{return None;};
    let mut response=StatusCode::SERVICE_UNAVAILABLE.into_response();
    response.extensions_mut().insert(unavailability_counts(Some(active),requested,reason));
    Some(response)
}

async fn handler(State(s):State<Arc<Edge>>,req:Request)->Response {
    if req.method()==Method::GET&&req.uri().path()=="/ready"&&req.uri().query().is_none(){
        return match s.active.load().as_ref(){
            Some(v)=>Json(json!({"mode":"scoped-policy","revision":v.revision})).into_response(),
            None=>StatusCode::SERVICE_UNAVAILABLE.into_response(),
        };
    }
    if req.method()!=Method::POST||req.uri().path()!="/v1/scoped/evaluate"||req.uri().query().is_some(){
        return StatusCode::NOT_FOUND.into_response();
    }
    if req.headers().get_all(header::AUTHORIZATION).iter().count()!=1||!crate::authentic(req.headers(),&s.key){
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let (parts,body)=req.into_parts();
    let mut formats=parts.headers.get_all(WORKSPACE_PROJECT_FORMAT).iter();
    let compact_workspace=formats.next().is_some_and(|v|v==WORKSPACE_PROJECT_DICTIONARY)&&formats.next().is_none();
    let Ok(raw)=to_bytes(body,512*1024).await else{return StatusCode::BAD_REQUEST.into_response()};
    let Ok(q)=serde_json::from_slice::<Checks>(&raw) else{return StatusCode::BAD_REQUEST.into_response()};
    let limit=if q.kube_collections{kube_collection_projection::MAX_CHECKS}
        else if q.account_collections{account_collection_projection::MAX_CHECKS}
        else if q.group_sources{group_sources::MAX_CHECKS}
        else if q.workspace_projects{workspace_projects::MAX_CHECKS}else{256};
    if q.revision==0||q.fingerprint.len()!=64||q.checks.len()>limit
        ||(q.kube_collections&&(q.account_collections||!q.dns_children.is_empty()))
        ||(q.account_collections&&!q.dns_children.is_empty())
        ||(q.group_sources&&(q.kube_collections||q.account_collections||!q.dns_children.is_empty()))
        ||(q.workspace_projects&&(q.kube_collections||q.account_collections||q.group_sources||!q.dns_children.is_empty()))
        ||(!q.account_collections&&!q.account_local_domains.is_empty())
        ||q.account_local_domains.iter().any(|(i,ids)|*i>=q.checks.len()
            ||ids.is_empty()||ids.len()>account_collection_projection::MAX_LOCAL_DOMAIN)
        ||(!q.group_sources&&!q.group_local_domains.is_empty())
        ||q.group_local_domains.iter().any(|(i,ids)|*i>=q.checks.len()
            ||ids.is_empty()||ids.len()>group_sources::MAX_LEAF_DOMAIN||ids.iter().any(|id|!group_sources::domain(id))
            ||ids.windows(2).any(|pair|pair[0]>=pair[1]))
        ||(!q.workspace_projects&&!q.workspace_project_domains.is_empty())
        ||q.workspace_project_domains.iter().any(|(i,ids)|*i>=q.checks.len()||!workspace_projects::valid_domain(ids))
        ||q.account_admission.len()>1||(!q.account_collections&&!q.account_admission.is_empty())
        ||q.kube_admission.len()>2||(!q.kube_collections&&!q.kube_admission.is_empty())
        ||(!q.kube_collections&&!q.kube_project_domains.is_empty())
        ||q.kube_project_domains.iter().any(|(i,ids)|*i>=q.checks.len()
            ||!kube_collection_projection::valid_project_domain(ids))
        ||q.kube_project_domains.values().map(Vec::len).sum::<usize>()>kube_collection_projection::MAX_DOMAIN_SLOTS
        ||q.dns_children.len()>2||q.dns_children.windows(2).any(|pair|pair[0]>=pair[1])
        ||q.dns_children.last().is_some_and(|index|*index>=q.checks.len()){
        return StatusCode::BAD_REQUEST.into_response();
    }
    let details=(s.detail_log&&!q.kube_collections).then(||{
        let mut details=PolicyLogDetails::bind(&parts.headers,q.revision);
        if q.account_collections{
            details.account_collection_programs=Some(q.checks.len());
        }else if q.group_sources {
            // Trace only the scope-program count. No per-group IDs or
            // synthetic representer decisions are logged.
            details.group_source_programs=Some(q.checks.len());
            details.group_source_projection_stats=Some(GroupSourceProjectionStats::default());
        }else if q.workspace_projects{
            details.workspace_project_programs=Some(q.checks.len());
            details.workspace_projection_stats=Some(WorkspaceProjectionStats::default());
        }else{
            details.capture(&q.checks,log_hint(&parts.headers,POLICY_BASES,256));
        }
        details
    });
    let mut changes=s.signal.subscribe();
    let deadline=tokio::time::Instant::now()+Duration::from_millis(1200);
    let mut wait_started=None;
    let current=loop{
        if let Some(v)=s.active.load_full(){
            if v.revision==q.revision&&v.fingerprint==q.fingerprint{break Some(v);}
            if v.revision>q.revision{break None;}
        }
        let _=*changes.borrow_and_update();
        if s.active.load().as_ref().is_some_and(|v|v.revision>q.revision
            ||v.revision==q.revision&&v.fingerprint==q.fingerprint){continue;}
        wait_started.get_or_insert_with(std::time::Instant::now);
        if tokio::time::timeout_at(deadline,changes.changed()).await.is_err(){break None;}
    };
    let waited=wait_started.map(elapsed_us);
    let mut response=if let Some(v)=current{
        evaluate_installed(&v,q,details,compact_workspace)
    }else{
        let mut response=StatusCode::SERVICE_UNAVAILABLE.into_response();
        let active=s.active.load_full();
        response.extensions_mut().insert(unavailability_counts(
            active.as_ref().map(|v|v.revision),q.revision,snapshot_failure(active.as_deref(),q.revision,&q.fingerprint),
        ));
        if let Some(active)=active.as_ref(){
            // Only the authenticated exact-revision evaluation path sends a hint.
            if active.revision>q.revision{
                if let Ok(value)=header::HeaderValue::from_str(&active.revision.to_string()){
                    response.headers_mut().insert(ACTIVE_REVISION,value);
                }
            }
        }
        if let Some(details)=details{response.extensions_mut().insert(details);}
        response
    };
    if let Some(us)=waited{response.extensions_mut().insert(PolicySnapshotWait(us));}
    response
}

fn evaluate_installed(v:&Installed,mut q:Checks,mut details:Option<PolicyLogDetails>,compact_workspace:bool)->Response{
    let mut decisions=Vec::with_capacity(if q.kube_collections{q.kube_admission.len()}else{q.checks.len()});
    for admission in q.kube_admission.iter_mut().chain(&mut q.account_admission) {
        if admission.revision_floor.is_some_and(|n|n>v.revision){
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        let Ok(admission)=v.snapshot.prepare_scoped_at(admission,v.revision) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        decisions.push(admission.evaluate().decision);
    }
    let mut dns_children=BTreeMap::new();
    let mut kube_collections=q.kube_collections.then(||Vec::with_capacity(q.checks.len()));
    let mut kube_terms=0usize;
    let mut kube_exact_domains=BTreeMap::new();
    let mut kube_checks_used=q.checks.len();
    let mut kube_budget=kube_collection_projection::Budget::default();
    let mut kube_compiler=q.kube_collections.then(||kube_collection_projection::Compiler::new(&v.snapshot));
    let mut account_collections=q.account_collections.then(||Vec::with_capacity(q.checks.len()));
    let mut group_sources=q.group_sources.then(||Vec::with_capacity(q.checks.len()));
    let mut groups_work=0usize;
    let mut groups_nodes=0usize;
    let mut workspace_projects=q.workspace_projects.then(||Vec::with_capacity(q.checks.len()));
    let mut projects_compiler=q.workspace_projects.then(||workspace_projects::Compiler::new(&v.snapshot));
    let mut projects_nodes=0usize;
    let mut account_terms=0usize;
    let mut account_budget=account_collection_projection::Budget::default();
    for (index,check) in q.checks.iter_mut().enumerate(){
        if check.revision_floor.is_some_and(|n|n>v.revision){
            let mut response=StatusCode::SERVICE_UNAVAILABLE.into_response();
            response.extensions_mut().insert(unavailability_counts(Some(v.revision),q.revision,PolicyFailureReason::RevisionFloorAhead));
            if let Some(details)=details{response.extensions_mut().insert(details);}
            return response;
        }
        if let (Some(collections),Some(compiler))=(&mut kube_collections,&mut kube_compiler) {
            let terms=|plan:&Collection|plan.allow.iter().chain(&plan.deny)
                .map(|rule|1+rule.any.len()).sum::<usize>();
            let result=if let Some(domain)=q.kube_project_domains.get(&index){
                match kube_collection_projection::project_domain(&v.snapshot,check,v.revision,domain,&mut kube_budget,
                                                                  compiler,&mut kube_checks_used){
                    Ok(kube_collection_projection::DomainProjection::Shared(plan))=>plan,
                    Ok(kube_collection_projection::DomainProjection::Exact(plans))=>{
                        kube_terms+=plans.iter().filter_map(Option::as_ref).map(terms).sum::<usize>();
                        kube_exact_domains.insert(index,plans);
                        None
                    },
                    Err(kube_collection_projection::DomainProjectionFailure::CheckLimit)=>{
                        let mut response=StatusCode::SERVICE_UNAVAILABLE.into_response();
                        response.extensions_mut().insert(unavailability_counts(Some(v.revision),q.revision,
                            PolicyFailureReason::KubernetesCollectionCheckLimit));
                        if let Some(details)=details{response.extensions_mut().insert(details);}
                        return response;
                    },
                    Err(kube_collection_projection::DomainProjectionFailure::Invalid)=>
                        return StatusCode::SERVICE_UNAVAILABLE.into_response(),
                }
            }else{
                let Ok(plan)=v.snapshot.prepare_scoped_at(check,v.revision) else{return StatusCode::BAD_REQUEST.into_response()};
                kube_collection_projection::project_plan(&plan,&mut kube_budget,compiler).ok()
            };
            kube_terms+=result.as_ref().map_or(0,terms);
            if let Some(response)=kubernetes_collection_limit_response(kube_budget.exhausted(),kube_terms,v.revision,q.revision){
                return response;
            }
            collections.push(result);
            continue;
        }
        let Ok(check)=v.snapshot.prepare_scoped_at(check,v.revision) else{return StatusCode::BAD_REQUEST.into_response()};
        if let Some(collections)=&mut account_collections{
            let domain=q.account_local_domains.get(&index).map(Vec::as_slice);
            let result=account_collection_projection::plan_account_domain(&check,&mut account_budget,domain).ok();
            account_terms+=result.as_ref().map_or(0,AccountProof::terms);
            let limit=if account_budget.exhausted(){Some(PolicyFailureReason::AccountCollectionComputeLimit)}
                else if account_terms>account_collection_projection::MAX_RESPONSE_TERMS{Some(PolicyFailureReason::AccountCollectionResponseLimit)}
                else{None};
            if let Some(reason)=limit{
                let mut response=StatusCode::SERVICE_UNAVAILABLE.into_response();
                response.extensions_mut().insert(unavailability_counts(Some(v.revision),q.revision,reason));
                if let Some(details)=details{response.extensions_mut().insert(details);}
                return response;
            }
            collections.push(result);
            continue;
        }
        if let Some(collections)=&mut group_sources {
            let domain=q.group_local_domains.get(&index).map(Vec::as_slice);
            let result=group_sources::scoped_rule_projection::compile_scoped(&check,&mut groups_work,domain).ok();
            groups_nodes+=result.as_ref().map_or(0,GroupSourceProof::nodes);
            if let Some(stats)=details.as_mut().and_then(|d|d.group_source_projection_stats.as_mut()){
                stats.bounded_programs+=usize::from(domain.is_some());
                stats.unavailable_programs+=usize::from(result.is_none());
                stats.compile_work_units=groups_work;
                stats.projected_nodes=groups_nodes;
            }
            if let Some(reason)=group_source_limit_reason(groups_work,groups_nodes){
                let mut response=StatusCode::SERVICE_UNAVAILABLE.into_response();
                response.extensions_mut().insert(unavailability_counts(Some(v.revision),q.revision,reason));
                if let Some(details)=details{response.extensions_mut().insert(details);}
                return response;
            }
            collections.push(result);
            continue;
        }
        if let (Some(collections),Some(compiler))=(&mut workspace_projects,&mut projects_compiler) {
            let domain=q.workspace_project_domains.get(&index).map(Vec::as_slice);
            let result=compiler.compile_with_domain(&check,domain).ok();
            projects_nodes+=result.as_ref().map_or(0,WorkspaceProjectProof::nodes);
            if let Some(stats)=details.as_mut().and_then(|d|d.workspace_projection_stats.as_mut()){
                (stats.compiled_programs,stats.reused_programs,stats.compile_work_units)=compiler.stats();
                stats.bounded_programs+=usize::from(domain.is_some());
                stats.unavailable_programs+=usize::from(result.is_none());
                stats.projected_nodes=projects_nodes;
            }
            let limit=if compiler.exhausted(){Some(PolicyFailureReason::WorkspaceProjectComputeLimit)}
                else if projects_nodes>workspace_projects::MAX_RESPONSE_NODES{Some(PolicyFailureReason::WorkspaceProjectResponseLimit)}
                else{None};
            if let Some(reason)=limit{
                let mut response=StatusCode::SERVICE_UNAVAILABLE.into_response();
                response.extensions_mut().insert(unavailability_counts(Some(v.revision),q.revision,reason));
                if let Some(details)=details{response.extensions_mut().insert(details);}
                return response;
            }
            collections.push(result);
            continue;
        }
        decisions.push(check.evaluate().decision);
        if q.dns_children.contains(&index) {
            dns_children.insert(index,dns_collection_projection::deny_plan(&check));
        }
    }
    if let Some(ref mut details)=details{details.finish(&decisions);}
    let counts=decision_counts(v.revision,decisions.iter().copied());
    let workspace_project_dictionary=if compact_workspace{
        workspace_projects.as_deref().and_then(WorkspaceProjectDictionary::compress)
    }else{None};
    if workspace_project_dictionary.is_some(){workspace_projects=None;}
    let mut response=Json(Verdicts{revision:v.revision,fingerprint:v.fingerprint.clone(),decisions,dns_children,kube_collections,kube_exact_domains,
        kube_domains_proven:!q.kube_project_domains.is_empty(),
        account_collections,group_sources,workspace_projects,workspace_project_dictionary}).into_response();
    response.extensions_mut().insert(counts);
    if let Some(details)=details{response.extensions_mut().insert(details);}
    response
}

// The worker must not display reqwest errors (which can include a URL
// fingerprint) or bundle compiler errors (which can contain policy data).
#[derive(Debug)]
enum SyncError {
    InvalidBundleUrl,
    RequestFailed(&'static str),
    UpstreamStatus(u16),
    BodyReadFailed(&'static str),
    SnapshotTooLarge,
    InvalidSnapshot,
    RevisionRegressed,
    CacheWriteFailed,
    WorkerFailed,
}

fn transport_reason(error:&reqwest::Error)->&'static str {
    if error.is_timeout(){"timeout"}
    else if error.is_connect(){"connect_failed"}
    else {"io_error"}
}

impl SyncError {
    fn log_fields(&self)->(&'static str,&'static str,Option<u16>) {
        match self {
            Self::InvalidBundleUrl=>("request","invalid_bundle_url",None),
            Self::RequestFailed(reason)=>("request",reason,None),
            Self::UpstreamStatus(status)=>("headers","upstream_http_error",Some(*status)),
            Self::BodyReadFailed(reason)=>("body",reason,None),
            Self::SnapshotTooLarge=>("body","snapshot_too_large",None),
            Self::InvalidSnapshot=>("validate","invalid_snapshot",None),
            Self::RevisionRegressed=>("validate","revision_regressed",None),
            Self::CacheWriteFailed=>("persist","cache_write_failed",None),
            Self::WorkerFailed=>("install","worker_failed",None),
        }
    }
}

fn elapsed_us(started:std::time::Instant)->u64{
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

async fn sync(http:&reqwest::Client,upstream:&reqwest::Url,token:&str,edge:&Arc<Edge>,
              inputs:&mut Option<Arc<ReuseInputs>>,log:&AccessLog)->Result<(),SyncError>{
    let prior=edge.active.load_full();
    let rev=prior.as_ref().map_or(0,|g|g.revision);
    let mut url=upstream.join(&format!("/internal/policy/bundle/{rev}")).map_err(|_|SyncError::InvalidBundleUrl)?;
    if let Some(v)=&prior{url.query_pairs_mut().append_pair("fingerprint",&v.fingerprint);}
    let mut r=http.get(url).bearer_auth(token).send().await.map_err(|e|SyncError::RequestFailed(transport_reason(&e)))?;
    if r.status()==StatusCode::NO_CONTENT{return Ok(());}
    r=r.error_for_status().map_err(|e|match e.status(){
        Some(status)=>SyncError::UpstreamStatus(status.as_u16()),
        None=>SyncError::RequestFailed(transport_reason(&e)),
    })?;
    let body_started=std::time::Instant::now();
    let mut raw=Vec::new();
    while let Some(chunk)=r.chunk().await.map_err(|e|SyncError::BodyReadFailed(transport_reason(&e)))?{
        if raw.len().saturating_add(chunk.len())>64*1024*1024{return Err(SyncError::SnapshotTooLarge);}
        raw.extend_from_slice(&chunk);
    }
    let edge=edge.clone();
    let previous=inputs.clone();
    let body_read_us=elapsed_us(body_started);
    let queued=std::time::Instant::now();
    let changed=tokio::task::spawn_blocking(move||->Result<Option<(Option<Arc<ReuseInputs>>,bool,PolicyInstallTimings)>,SyncError>{
        let worker_queue_us=elapsed_us(queued);
        let verify_started=std::time::Instant::now();
        let hash=fingerprint(&raw);
        if prior.as_ref().is_some_and(|v|v.fingerprint==hash){return Ok(None);}
        let hash_us=elapsed_us(verify_started);
        let predecessor_started=std::time::Instant::now();
        let retained=previous.as_deref();
        let durable=prior.as_deref().and_then(|installed|durable_predecessor(installed,raw.len(),retained,
            |revision,limit|edge.cache.lock().ok()?.load_predecessor(revision,limit).ok().flatten()));
        let predecessor_us=elapsed_us(predecessor_started);
        let decode_started=std::time::Instant::now();
        let doc=serde_json::from_slice::<Bundle>(&raw).map_err(|_|SyncError::InvalidSnapshot)?;
        let incoming_decode_us=elapsed_us(decode_started);
        let build_started=std::time::Instant::now();
        let (next,parsed)=compile_decoded(raw.len(),doc,hash,prior.as_deref().zip(durable.as_ref().or(retained)))
            .map_err(|_|SyncError::InvalidSnapshot)?;
        let snapshot_build_us=elapsed_us(build_started);
        drop(durable); // Do not retain the decoded predecessor during persistence.
        if next.revision<rev{return Err(SyncError::RevisionRegressed);}
        let version=next.revision;
        let first=prior.is_none();
        let json=std::str::from_utf8(&raw).map_err(|_|SyncError::InvalidSnapshot)?;
        let verify_compile_us=elapsed_us(verify_started);
        let activation_started=std::time::Instant::now();
        activate(&edge,next,||edge.cache.lock().map_err(|_|"Policy cache unavailable")?
            .save_console_policy(version,json)).map_err(|_|SyncError::CacheWriteFailed)?;
        let timings=PolicyInstallTimings{revision:version,bundle_bytes:raw.len(),body_read_us,worker_queue_us,
            verify_compile_us,hash_us,predecessor_us,incoming_decode_us,snapshot_build_us,
            persist_activate_us:elapsed_us(activation_started)};
        Ok(Some((parsed,first,timings)))
    }).await.map_err(|_|SyncError::WorkerFailed)??;
    if let Some((parsed,first,timings))=changed{
        *inputs=parsed;
        if first{log.policy_snapshot_active(timings.revision);}
        log.policy_snapshot_installed(timings);
    }
    Ok(())
}

fn access_route(path:&str)->Route {
    match path{
        "/ready"=>Route::quiet("/ready"),
        "/v1/scoped/evaluate"=>Route::named("/v1/scoped/evaluate"),
        _=>Route::unmatched(),
    }
}

pub(crate) fn serve(addr:&str,upstream:&str,path:&str)->Result<(),String>{
    let mut startup=crate::startup::Startup::new("acloud-iam-policy");
    startup.phase("config");
    let addr=addr.parse::<SocketAddr>().map_err(|_|"invalid Policy bind address")?;
    let upstream=origin(upstream)?;
    let token=service_token("ACLOUD_SCOPED_SYNC_TOKEN")?;
    let key=service_token("ACLOUD_SCOPED_CHECK_TOKEN")?;
    if token==key{return Err("Policy check and sync credentials must differ".into());}
    startup.phase("sqlite_open");
    let cache=crate::sqlite_store::ScopedReviewCache::open_console_policy(Path::new(path))?;
    startup.phase("sqlite_restore");
    let (active,inputs)=match cache.load()?{
        Some(d)=>{
            let (installed,inputs)=compile(d.as_bytes(),fingerprint(d.as_bytes()),None)?;
            (Some(installed),inputs)
        }
        None=>(None,None),
    };
    eprintln!("{}", json!({"event":"startup","service":"acloud-iam-policy","phase":"snapshot",
                          "status":if active.is_some(){"restored"}else{"waiting_for_sync"},
                          "revision":active.as_ref().map(|v|v.revision)}));
    startup.phase("sync_worker");
    let (signal,_)=tokio::sync::watch::channel(active.as_ref().map_or(0,|v|v.revision));
    let detail_log=std::env::var("ACLOUD_POLICY_DECISION_LOG").ok().as_deref()!=Some("0");
    let edge=Arc::new(Edge{active:ArcSwapOption::new(active.map(Arc::new)),key,signal,cache:Mutex::new(cache),detail_log});
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|e|e.to_string())?.block_on(async move{
        let http=client(Duration::from_secs(25))?;
        let state=edge.clone();
        let log=AccessLog::new("acloud-iam-policy",access_route);
        let sync_log=log.clone();
        tokio::spawn(async move{
            let mut inputs=inputs;
            loop{
                if let Err(err)=sync(&http,&upstream,&token,&state,&mut inputs,&sync_log).await{
                    let (phase,reason,http_status)=err.log_fields();
                    let active_revision=state.active.load().as_ref().map(|v|v.revision);
                    sync_log.policy_sync_failure(phase,reason,http_status,active_revision);
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            }
        });
        startup.phase("listener");
        let listener=tokio::net::TcpListener::bind(addr).await.map_err(|e|e.to_string())?;
        startup.listening(addr);
        let router=Router::new().fallback(handler).with_state(edge)
            .layer(axum::middleware::from_fn_with_state(log,access));
        axum::serve(listener,router).await.map_err(|e|e.to_string())
    })
}

#[cfg(test)]
mod reuse_tests{
    use super::*;
    fn bundle(revision:u64,body:&str,pattern:&str)->Bundle{
        Bundle{revision,registry:json!({"actions":{"s3:GetObject":{"resource_types":{"object":pattern},"required_types":["object"]}}}),
            policies:BTreeMap::from([("demo/read".into(),body.into())])}
    }
    const ALLOW:&str=r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#;
    const DENY:&str=r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"s3:GetObject","Resource":"*"}]}"#;
    const PATTERN:&str="arn:aws:s3:::bucket/*";
    #[cfg(feature="control")]
    #[test]
    fn borrowed_bundle_preserves_order_bytes_and_fingerprint(){
        let mut old=bundle(42,ALLOW,PATTERN);
        old.policies.insert("demo/z".into(),DENY.to_owned());
        old.policies.insert("demo/a".into(),format!(" \n{}\t", ALLOW.replace("\"*\"", "\"arn:aws:s3:::bucket/\\u8d44\\u6e90/*\"")));
        let rows:BTreeMap<_,_>=old.policies.iter().rev().map(|(id,doc)|(id.clone(),((),doc.clone()))).collect();
        let expected=old.encode().unwrap();
        for observed in [
            encode_validated_bundle(old.revision,&old.registry,&rows,|_|None).unwrap(),
            encode_validated_bundle(old.revision,&old.registry,&rows,|id|old.policies.get(id).map(String::as_str)).unwrap(),
        ] {
            assert_eq!(observed,expected);
            assert_eq!(fingerprint(&observed),fingerprint(&expected));
            assert_eq!(serde_json::from_slice::<Bundle>(&observed).unwrap().policies,old.policies);
        }
        let mut changed=rows;
        changed.get_mut("demo/z").unwrap().1=DENY.replace("Deny","Invalid");
        assert!(encode_validated_bundle(old.revision,&old.registry,&changed,|id|old.policies.get(id).map(String::as_str)).is_err());
    }

    fn built(b:Bundle,previous:Option<(&Installed,&ReuseInputs)>)->(Installed,Arc<ReuseInputs>){
        let raw=b.encode().unwrap();
        let (next,doc)=compile(&raw,fingerprint(&raw),previous).unwrap();
        (next,doc.unwrap())
    }
    fn decide(v:&Installed,revision_floor:u64)->(u64,Decision){
        let mut q=serde_json::from_value(json!({
            "revision_floor":revision_floor,"action":"s3:GetObject",
            "caller":{"kind":"user","id":"arn:aws:iam::111111111111:user/reader",
                "account":"111111111111","identity_scopes":["demo/read"]},
            "checks":[{"action":"s3:GetObject","resource":"arn:aws:s3:::bucket/report",
                "resource_type":"object","resource_account":"111111111111"}]
        })).unwrap();
        let p=v.snapshot.prepare_scoped_at(&mut q,v.revision).unwrap();
        let result=p.evaluate();
        let mut traced=0;
        p.trace_all(None,|record|{assert_eq!(record["revision"],v.revision);traced+=1;true}).unwrap();
        assert!(traced>0);
        (result.revision,result.decision)
    }
    #[test]
    fn large_snapshot_reuse_is_bounded_and_does_not_reuse_changed_policy(){
        assert!(retains_reuse_metadata(REUSE_WIRE_LIMIT,REUSE_POLICY_LIMIT));
        assert!(!retains_reuse_metadata(REUSE_WIRE_LIMIT+1,1));
        assert!(!retains_reuse_metadata(1024,REUSE_POLICY_LIMIT+1));

        let padded=|revision,body:&str,spaces|bundle(revision,&format!("{body}{}"," ".repeat(spaces)),PATTERN);
        let (old,prior)=built(padded(42,ALLOW,8*1024*1024),None);
        assert_eq!(decide(&old,42),(42,Decision::Allow));
        let (same,same_doc)=built(padded(43,ALLOW,8*1024*1024),Some((&old,&prior)));
        assert!(Arc::ptr_eq(&same.snapshot,&old.snapshot));
        assert_ne!(same.fingerprint,old.fingerprint);
        assert_eq!(decide(&same,43),(43,Decision::Allow));

        let bytes=padded(44,DENY,REUSE_WIRE_LIMIT).encode().unwrap();
        let (fallback,metadata)=compile(&bytes,fingerprint(&bytes),Some((&same,&same_doc))).unwrap();
        assert!(metadata.is_none());
        assert_eq!(decide(&fallback,44),(44,Decision::ExplicitDeny));
        assert_eq!(decide(&same,43),(43,Decision::Allow));

        let (restored,_)=built(padded(45,DENY,8*1024*1024),None);
        assert_eq!(decide(&restored,45),(45,Decision::ExplicitDeny));
    }

    #[test]
    fn durable_reuse_requires_exact_installed_bytes_and_bounds_predecessor_reads(){
        let dir=std::env::temp_dir().join(format!("acloud-durable-predecessor-unit-{}",std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        {
            let cache=crate::sqlite_store::ScopedReviewCache::open_console_policy(&dir.join("policy.sqlite")).unwrap();
            let old=bundle(44,ALLOW,PATTERN);
            let raw=String::from_utf8(old.encode().unwrap()).unwrap();
            let (installed,retained)=built(old,None);
            cache.save_console_policy(44,&raw).unwrap();
            assert_eq!(cache.load_predecessor(44,raw.len()).unwrap().as_deref(),Some(raw.as_str()));
            assert_eq!(cache.load_predecessor(44,raw.len()-1).unwrap(),None);
            assert_eq!(cache.load_predecessor(43,raw.len()).unwrap(),None);
            for size in [DURABLE_REUSE_MIN_BYTES-1,DURABLE_REUSE_MAX_BYTES+1]{
                assert!(durable_predecessor(&installed,size,None,|_,_|panic!("unexpected read")).is_none());
            }
            assert!(durable_predecessor(&installed,DURABLE_REUSE_MIN_BYTES,Some(&retained),
                |_,_|panic!("already retained")).is_none());
            let load=|revision,limit|cache.load_predecessor(revision,limit).unwrap();
            let input=durable_predecessor(&installed,DURABLE_REUSE_MIN_BYTES,None,load).unwrap();
            assert!(input.complete);
            let (next,_)=built(bundle(45,DENY,PATTERN),Some((&installed,&input)));
            assert_eq!(decide(&next,45),(45,Decision::ExplicitDeny));
            let tampered=raw.replace("Allow","Deny");
            assert_ne!(tampered,raw);
            cache.save_console_policy(44,&tampered).unwrap();
            assert!(durable_predecessor(&installed,DURABLE_REUSE_MIN_BYTES,None,load).is_none());
            let other_revision=Installed{revision:43,fingerprint:installed.fingerprint.clone(),
                snapshot:installed.snapshot.clone()};
            assert!(durable_predecessor(&other_revision,DURABLE_REUSE_MIN_BYTES,None,|_,_|Some(raw)).is_none());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn partial_inputs_rebuild_changed_and_omitted_shards_and_never_reuse_subsets(){
        fn named(v:&Installed, name:&str)->Result<Decision,String>{
            let mut q=serde_json::from_value(json!({
                "action":"s3:GetObject","caller":{"kind":"user","id":"arn:aws:iam::111111111111:user/reader",
                    "account":"111111111111","identity_scopes":[name]},
                "checks":[{"action":"s3:GetObject","resource":"arn:aws:s3:::bucket/report",
                    "resource_type":"object","resource_account":"111111111111"}]
            })).unwrap();
            Ok(v.snapshot.prepare_scoped_at(&mut q,v.revision)?.evaluate().decision)
        }
        let body=format!("{ALLOW}{}"," ".repeat(35_000));
        let doc=bundle(50,ALLOW,PATTERN);
        let rows:BTreeMap<_,_>=(0..320).map(|i|(format!("demo/p-{i:03}"),body.clone())).collect();
        let (old,prior)=built(Bundle{revision:50,registry:doc.registry.clone(),policies:rows.clone()},None);
        assert!(!prior.complete);
        assert!(prior.doc.policies.is_empty());
        let retained:BTreeMap<_,_>=rows.iter().filter(|(id,body)|prior.source().body(id)==Some(body.as_str()))
            .map(|(id,body)|(id.clone(),body.clone())).collect();
        assert!(!retained.is_empty()&&retained.len()<rows.len());
        let bytes=retained.iter().map(|(k,v)|k.len()+v.len()+8).sum::<usize>();
        assert!(bytes<=REUSE_WIRE_LIMIT-PARTIAL_REGISTRY_LIMIT);
        let kept=retained.keys().next().unwrap().clone();
        let omitted=rows.keys().find(|id|!retained.contains_key(*id)).unwrap().clone();
        assert_eq!(named(&old,&kept),Ok(Decision::Allow));
        assert_eq!(named(&old,&omitted),Ok(Decision::Allow));
        let mut changed=rows.clone();
        changed.insert(kept.clone(),DENY.to_owned());
        changed.remove(&omitted);
        changed.insert("demo/new".into(),ALLOW.into());
        let (next,_)=built(Bundle{revision:51,registry:doc.registry.clone(),policies:changed},Some((&old,&prior)));
        assert_eq!(named(&next,&kept),Ok(Decision::ExplicitDeny));
        assert_eq!(named(&next,&omitted),Err(format!("active policy scope missing: Identity/{omitted}")));
        assert_eq!(named(&next,"demo/new"),Ok(Decision::Allow));
        assert_eq!(named(&old,&omitted),Ok(Decision::Allow));

        // These bytes exactly match the partial predecessor cache, but the
        // published graph removed every uncached policy.
        let (subset,subset_inputs)=built(Bundle{revision:52,registry:doc.registry,policies:retained},
            Some((&old,&prior)));
        assert!(subset_inputs.complete);
        assert!(!Arc::ptr_eq(&subset.snapshot,&old.snapshot));
        assert_eq!(named(&subset,&kept),Ok(Decision::Allow));
        assert_eq!(named(&subset,&omitted),Err(format!("active policy scope missing: Identity/{omitted}")));
    }

    #[tokio::test]
    async fn workspace_project_wire_returns_authorized_project_sets_only(){
        let action="iam:GetProject";
        let owner="123456789012";
        let first="1000000000000000";
        let second="1000000000000001";
        let arn=format!("arn:acloud:iam::{owner}:project/{first}");
        let document=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":action,"Resource":format!("arn:acloud:iam::{owner}:project/*")},
            {"Effect":"Deny","Action":action,"Resource":"*","Condition":{
                "StringEquals":{"acloud:workspaceproject":second}
            }}
        ]}).to_string();
        let (installed,_)=built(Bundle{revision:51,registry:json!({"actions":{(action):{
            "resource_types":{"project":"arn:acloud:iam::*:*"},"required_types":["project"]}}}),
            policies:BTreeMap::from([("fixture/project".into(),document)])},None);
        let fingerprint=installed.fingerprint.clone();
        let dir=std::env::temp_dir().join(format!("acloud-workspace-project-wire-unit-{}",std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (signal,_)=tokio::sync::watch::channel(51);
        let edge=Arc::new(Edge{
            active:ArcSwapOption::new(Some(Arc::new(installed))),key:"test-only-credential".into(),signal,
            cache:Mutex::new(crate::sqlite_store::ScopedReviewCache::open_console_policy(&dir.join("policy.sqlite")).unwrap()),
            detail_log:true,
        });
        let evaluate=|project:bool,multiple:bool,token:&str,revision:u64,context:&str,domains:Option<Value>|{
            let mut body=json!({"revision":revision,"fingerprint":fingerprint,"checks":[{
                "action":action,"caller":{"kind":"user","id":format!("arn:aws:iam::{owner}:user/fixture"),
                    "account":owner,"identity_scopes":["fixture/project"]},
                "checks":[{"action":action,"resource":arn,"resource_type":"project","resource_account":owner,
                    "attributes":{"acloud:resourcearn":arn,"acloud:workspaceaccount":owner,"acloud:workspaceproject":context}}]
            }]});
            if project{body["workspace_projects"]=json!(true);}
            if let Some(domains)=domains{body["workspace_project_domains"]=domains;}
            if multiple{body["group_sources"]=json!(true);}
            let req=Request::builder().method(Method::POST).uri("/v1/scoped/evaluate")
                .header(header::AUTHORIZATION,format!("Bearer {token}"))
                .body(axum::body::Body::from(body.to_string())).unwrap();
            handler(State(edge.clone()),req)
        };
        let response=evaluate(true,false,"test-only-credential",51,first,None).await;
        assert_eq!(response.status(),StatusCode::OK);
        let data:Verdicts=serde_json::from_slice(&to_bytes(response.into_body(),65536).await.unwrap()).unwrap();
        assert!(data.decisions.is_empty());
        let sources=data.workspace_projects.unwrap();
        let [Some(proof)]=sources.as_slice() else{panic!("expected a single project set")};
        assert_eq!(proof.lookup(first),Some(workspace_projects::Visibility::Allow));
        assert_eq!(proof.lookup(second),Some(workspace_projects::Visibility::Deny));
        assert!(proof.lookup("unfinished-id").is_none());
        let domain=json!({"0":[second]});
        let bounded=evaluate(true,false,"test-only-credential",51,first,Some(domain.clone())).await;
        assert_eq!(bounded.status(),StatusCode::OK);
        let stats=bounded.extensions().get::<PolicyLogDetails>().unwrap().workspace_projection_stats.unwrap();
        assert_eq!((stats.bounded_programs,stats.unavailable_programs),(1,0));
        let data:Verdicts=serde_json::from_slice(&to_bytes(bounded.into_body(),65536).await.unwrap()).unwrap();
        let plans=data.workspace_projects.unwrap();
        assert_eq!(plans[0].as_ref().unwrap().lookup(first),None);
        assert_eq!(plans[0].as_ref().unwrap().lookup(second),Some(workspace_projects::Visibility::Deny));
        assert_eq!(evaluate(false,false,"test-only-credential",51,first,Some(domain)).await.status(),StatusCode::BAD_REQUEST);
        assert_eq!(evaluate(true,false,"test-only-credential",51,first,Some(json!({"1":[second]}))).await.status(),StatusCode::BAD_REQUEST);
        assert_eq!(evaluate(true,false,"test-only-credential",51,first,Some(json!({"0":[second,second]}))).await.status(),StatusCode::BAD_REQUEST);
        let ordinary=evaluate(false,false,"test-only-credential",51,first,None).await;
        let exact:Verdicts=serde_json::from_slice(&to_bytes(ordinary.into_body(),4096).await.unwrap()).unwrap();
        assert_eq!(exact.decisions,[Decision::Allow]);
        assert!(exact.workspace_projects.is_none());
        let malformed=evaluate(true,false,"test-only-credential",51,second,None).await;
        let stats=malformed.extensions().get::<PolicyLogDetails>().unwrap().workspace_projection_stats.unwrap();
        assert_eq!((stats.bounded_programs,stats.unavailable_programs),(0,1));
        let refused:Verdicts=serde_json::from_slice(&to_bytes(malformed.into_body(),4096).await.unwrap()).unwrap();
        assert!(refused.workspace_projects.unwrap()[0].is_none());
        assert_eq!(evaluate(true,true,"test-only-credential",51,first,None).await.status(),StatusCode::BAD_REQUEST);
        assert_eq!(evaluate(true,false,"bad-key",51,first,None).await.status(),StatusCode::UNAUTHORIZED);
        assert_eq!(evaluate(true,false,"test-only-credential",50,first,None).await.status(),StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn group_source_exhaustion_reasons_do_not_classify_compile_refusals(){
        assert_eq!(group_source_limit_reason(group_sources::MAX_REQUEST_WORK,group_sources::MAX_RESPONSE_NODES),None);
        assert_eq!(group_source_limit_reason(group_sources::MAX_REQUEST_WORK+1,0),Some(PolicyFailureReason::GroupSourceComputeLimit));
        assert_eq!(group_source_limit_reason(0,group_sources::MAX_RESPONSE_NODES+1),Some(PolicyFailureReason::GroupSourceResponseLimit));
    }

    #[tokio::test]
    async fn group_source_wire_preserves_empty_503_with_budget_reason(){
        let action="iam:GetGroup";
        let id="123456789012";
        let family=format!("arn:acloud:iam::{id}:group/");
        for (bounded,expected) in [(false,PolicyFailureReason::GroupSourceResponseLimit),
                                   (true,PolicyFailureReason::GroupSourceComputeLimit)]{
            let resources=if bounded {
                (0..80).map(|i|format!("{family}member-{i:02}")).collect::<Vec<_>>()
            }else{vec![format!("{family}g{}*","x".repeat(42))]};
            let document=json!({"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":action,"Resource":resources}
            ]}).to_string();
            let (installed,_)=built(Bundle{revision:42,registry:json!({"actions":{(action):{
                "resource_types":{"group":"arn:acloud:iam::*:*"},"required_types":["group"]}}}),
                policies:BTreeMap::from([("fixture/budget".into(),document)])},None);
            let fingerprint=installed.fingerprint.clone();
            let dir=std::env::temp_dir().join(format!("acloud-group-source-budgets-{}-{bounded}",std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let (signal,_)=tokio::sync::watch::channel(42);
            let edge=Arc::new(Edge{
                active:ArcSwapOption::new(Some(Arc::new(installed))),key:"test-only-credential".into(),signal,
                cache:Mutex::new(crate::sqlite_store::ScopedReviewCache::open_console_policy(&dir.join("policy.sqlite")).unwrap()),
                detail_log:true,
            });
            let arn=format!("{family}representative");
            let entry=json!({"action":action,"caller":{"kind":"user","id":format!("arn:aws:iam::{id}:user/fixture"),
                    "account":id,"identity_scopes":["fixture/budget"]},
                "checks":[{"action":action,"resource":arn,"resource_type":"group","resource_account":id,
                    "attributes":{"acloud:resourcearn":arn,"acloud:workspaceaccount":id}}]});
            let count=if bounded{24}else{group_sources::MAX_CHECKS};
            let mut body=json!({"revision":42,"fingerprint":fingerprint,"checks":vec![entry;count],"group_sources":true});
            if bounded{
                let leaves=(0..48).map(|i|format!("member-{i:02}")).collect::<Vec<_>>();
                body["group_local_domains"]=json!((0..count).map(|i|(i,leaves.clone())).collect::<BTreeMap<_,_>>());
            }
            let req=Request::builder().method(Method::POST).uri("/v1/scoped/evaluate")
                .header(header::AUTHORIZATION,"Bearer test-only-credential")
                .body(axum::body::Body::from(body.to_string())).unwrap();
            let response=handler(State(edge.clone()),req).await;
            assert_eq!(response.status(),StatusCode::SERVICE_UNAVAILABLE);
            let failure=response.extensions().get::<DecisionCounts>().unwrap().policy_failure.unwrap();
            assert_eq!(failure.policy_failure_reason,expected);
            let stats=response.extensions().get::<PolicyLogDetails>().unwrap().group_source_projection_stats.unwrap();
            assert!(stats.compile_work_units>0&&stats.projected_nodes>0);
            assert_eq!(stats.bounded_programs>0,bounded);
            assert!(to_bytes(response.into_body(),1024).await.unwrap().is_empty());
            drop(edge);
            std::fs::remove_dir_all(dir).ok();
        }
    }

    #[tokio::test]
    async fn group_source_wire_has_one_bounded_projection_no_named_verdicts(){
        let action="iam:GetGroup";
        let id="123456789012";
        let family=format!("arn:acloud:iam::{id}:group/");
        let document=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":action,"Resource":format!("{family}team-*")},
            {"Effect":"Deny","Action":action,"Resource":format!("{family}team-secret*")}
        ]}).to_string();
        let (installed,_)=built(Bundle{revision:42,registry:json!({"actions":{(action):{
            "resource_types":{"group":"arn:acloud:iam::*:*"},"required_types":["group"]}}}),
            policies:BTreeMap::from([("fixture/group-source".into(),document)])},None);
        let fingerprint=installed.fingerprint.clone();
        let dir=std::env::temp_dir().join(format!("acloud-group-source-wire-unit-{}",std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (signal,_)=tokio::sync::watch::channel(42);
        let edge=Arc::new(Edge{
            active:ArcSwapOption::new(Some(Arc::new(installed))),key:"test-only-credential".into(),signal,
            cache:Mutex::new(crate::sqlite_store::ScopedReviewCache::open_console_policy(&dir.join("policy.sqlite")).unwrap()),
            detail_log:true,
        });
        let evaluate=|project:bool,multiple:bool,token:&str,revision:u64,leaf:&str|{
            let arn=format!("{family}{leaf}");
            let mut body=json!({"revision":revision,"fingerprint":fingerprint,"checks":[{
                "action":action,"caller":{"kind":"user","id":format!("arn:aws:iam::{id}:user/fixture"),
                    "account":id,"identity_scopes":["fixture/group-source"]},
                "checks":[{"action":action,"resource":arn,"resource_type":"group","resource_account":id,
                    "attributes":{"acloud:resourcearn":arn,"acloud:workspaceaccount":id}}]
            }]});
            if project{body["group_sources"]=json!(true);}
            if project&&leaf=="finite-domain"{
                body["group_local_domains"]=json!({"0":["team-collaborators","team-secret-1"]});
            }
            if multiple{body["account_collections"]=json!(true);}
            let req=Request::builder().method(Method::POST).uri("/v1/scoped/evaluate")
                .header(header::AUTHORIZATION,format!("Bearer {token}"))
                .body(axum::body::Body::from(body.to_string())).unwrap();
            handler(State(edge.clone()),req)
        };
        let response=evaluate(true,false,"test-only-credential",42,"placeholder").await;
        assert_eq!(response.status(),StatusCode::OK);
        let data:Verdicts=serde_json::from_slice(&to_bytes(response.into_body(),65536).await.unwrap()).unwrap();
        assert!(data.decisions.is_empty());
        let sources=data.group_sources.unwrap();
        let [Some(proof)]=sources.as_slice() else{panic!("expected a single group plan")};
        let ordinary=evaluate(false,false,"test-only-credential",42,"team-secret-1").await;
        let exact:Verdicts=serde_json::from_slice(&to_bytes(ordinary.into_body(),4096).await.unwrap()).unwrap();
        assert_eq!(exact.decisions,[Decision::ExplicitDeny]);
        assert!(exact.group_sources.is_none());
        assert_eq!(proof.get("team-secret-1"),Ok(group_sources::Outcome::ExplicitDeny));
        assert_eq!(proof.get("team-collaborators"),Ok(group_sources::Outcome::Allow));
        assert_eq!(proof.get("everyone"),Ok(group_sources::Outcome::ImplicitDeny));
        let bounded=evaluate(true,false,"test-only-credential",42,"finite-domain").await;
        assert_eq!(bounded.status(),StatusCode::OK);
        let stats=bounded.extensions().get::<PolicyLogDetails>().unwrap().group_source_projection_stats.unwrap();
        assert_eq!((stats.bounded_programs,stats.unavailable_programs),(1,0));
        assert!(stats.compile_work_units>0&&stats.projected_nodes>0);
        let refuse=evaluate(true,false,"test-only-credential",42,"noncanonical/child").await;
        assert_eq!(refuse.status(),StatusCode::OK);
        let stats=refuse.extensions().get::<PolicyLogDetails>().unwrap().group_source_projection_stats.unwrap();
        assert_eq!((stats.bounded_programs,stats.unavailable_programs),(0,1));
        let declined:Verdicts=serde_json::from_slice(&to_bytes(refuse.into_body(),4096).await.unwrap()).unwrap();
        assert!(declined.group_sources.unwrap()[0].is_none());
        assert_eq!(evaluate(true,true,"test-only-credential",42,"placeholder").await.status(),StatusCode::BAD_REQUEST);
        assert_eq!(evaluate(true,false,"bad-key",42,"placeholder").await.status(),StatusCode::UNAUTHORIZED);
        assert_eq!(evaluate(true,false,"test-only-credential",41,"placeholder").await.status(),StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn account_collection_wire_is_distinct_from_named_account_checks(){
        let action="iam:GetAccount";
        let id="123456789012";
        let arn=format!("arn:acloud:iam::{id}:account/{id}");
        let policy=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":action,"Resource":"*"},
            {"Effect":"Deny","Action":action,"Resource":arn}
        ]}).to_string();
        let (installed,_)=built(Bundle{revision:42,registry:json!({"actions":{(action):{
            "resource_types":{"account":"arn:acloud:iam::*:account/*"},"required_types":["account"]}}}),
            policies:BTreeMap::from([("fixture/directory".into(),policy)])},None);
        let fingerprint=installed.fingerprint.clone();
        let dir=std::env::temp_dir().join(format!("acloud-account-collection-wire-unit-{}",std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (signal,_)=tokio::sync::watch::channel(42);
        let edge=Arc::new(Edge{
            active:ArcSwapOption::new(Some(Arc::new(installed))),key:"test-only-credential".into(),signal,
            cache:Mutex::new(crate::sqlite_store::ScopedReviewCache::open_console_policy(&dir.join("policy.sqlite")).unwrap()),
            detail_log:false,
        });
        let evaluate=|project:bool,kube:bool,token:&str,revision:u64|{
            let mut body=json!({"revision":revision,"fingerprint":fingerprint,"checks":[{
                "action":action,"caller":{"kind":"user","id":format!("arn:aws:iam::{id}:user/fixture"),
                    "account":id,"identity_scopes":["fixture/directory"]},
                "checks":[{"action":action,"resource":arn,"resource_type":"account","resource_account":id,
                    "attributes":{"acloud:resourcearn":arn,"acloud:workspaceaccount":id}}]
            }]});
            if project{body["account_collections"]=json!(true);}
            if kube{body["kube_collections"]=json!(true);}
            let req=Request::builder().method(Method::POST).uri("/v1/scoped/evaluate")
                .header(header::AUTHORIZATION,format!("Bearer {token}"))
                .body(axum::body::Body::from(body.to_string())).unwrap();
            handler(State(edge.clone()),req)
        };
        let one=evaluate(false,false,"test-only-credential",42).await;
        assert_eq!(one.status(),StatusCode::OK);
        let one:Value=serde_json::from_slice(&to_bytes(one.into_body(),4096).await.unwrap()).unwrap();
        assert_eq!(one["decisions"],json!(["explicit_deny"]));
        assert!(one.get("account_collections").is_none());
        let all=evaluate(true,false,"test-only-credential",42).await;
        assert_eq!(all.status(),StatusCode::OK);
        let all:Value=serde_json::from_slice(&to_bytes(all.into_body(),4096).await.unwrap()).unwrap();
        assert_eq!(all["decisions"],json!([]));
        assert_eq!(all["account_collections"][0]["allow"],json!({"outside":true,"outside_legacy":true,"flips":[id]}));
        assert_eq!(all["account_collections"][0]["indeterminate"],json!({"outside":false,"flips":[]}));
        assert_eq!(evaluate(true,true,"test-only-credential",42).await.status(),StatusCode::BAD_REQUEST);
        assert_eq!(evaluate(true,false,"bad-key",42).await.status(),StatusCode::UNAUTHORIZED);
        assert_eq!(evaluate(true,false,"test-only-credential",41).await.status(),StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn kube_collection_wire_is_trusted_revision_pinned_and_not_a_single_resource_verdict() {
        let a="kubernetes:ListNodes";
        let arn="arn:acloud:kubernetes:::cluster/fixture/node/placeholder";
        let resource="arn:acloud:kubernetes:::cluster/allowed/node/*";
        let document=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":a,"Resource":resource},
            {"Effect":"Deny","Action":a,"Resource":"arn:acloud:kubernetes:::cluster/allowed/node/hidden-*"}
        ]}).to_string();
        let (installed,_)=built(Bundle {revision:42,
            registry:json!({"actions":{(a):{"resource_types":{"node":"arn:acloud:kubernetes:::cluster/*/node/*"},"required_types":["node"]}}}),
            policies:BTreeMap::from([("demo/kube".into(),document)])},None);
        let fp=installed.fingerprint.clone();
        let dir=std::env::temp_dir().join(format!("acloud-scoped-kube-proof-unit-{}",std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (signal,_)=tokio::sync::watch::channel(42);
        let edge=Arc::new(Edge{
            active:ArcSwapOption::new(Some(Arc::new(installed))),key:"test-only-credential".into(),signal,
            cache:Mutex::new(crate::sqlite_store::ScopedReviewCache::open_console_policy(&dir.join("policy.sqlite")).unwrap()),
            detail_log:false,
        });
        let evaluate=|mode:bool, dns:bool, token:&str, revision:u64, domain:Option<&[&str]>|{
            let mut body=json!({"revision":revision,"fingerprint":fp,"checks":[{
                "action":a,"caller":{"kind":"user","id":"arn:aws:iam::111111111111:user/fixture",
                "account":"111111111111","identity_scopes":["demo/kube"]},
                "checks":[{"action":a,"resource":arn,"resource_type":"node","resource_account":"111111111111",
                "attributes":{"acloud:resourcearn":arn}}]
            }]});
            if mode {body["kube_collections"]=json!(true);}
            if dns {body["dns_children"]=json!([0]);}
            if let Some(ids)=domain{
                body["kube_project_domains"]=json!({"0":ids});
                body["checks"][0]["checks"][0]["attributes"]["acloud:workspaceproject"]=json!("1000000000000000");
            }
            let req=Request::builder().method(Method::POST).uri("/v1/scoped/evaluate")
                .header(header::AUTHORIZATION,format!("Bearer {token}"))
                .body(axum::body::Body::from(body.to_string())).unwrap();
            handler(State(edge.clone()),req)
        };
        let plain=evaluate(false,false,"test-only-credential",42,None).await;
        assert_eq!(plain.status(),StatusCode::OK);
        let plain:Value=serde_json::from_slice(&to_bytes(plain.into_body(),4096).await.unwrap()).unwrap();
        assert_eq!(plain["decisions"],json!(["implicit_deny"]));
        assert!(plain.get("kube_collections").is_none());
        let projection=evaluate(true,false,"test-only-credential",42,None).await;
        assert_eq!(projection.status(),StatusCode::OK);
        let projection:Value=serde_json::from_slice(&to_bytes(projection.into_body(),4096).await.unwrap()).unwrap();
        assert_eq!(projection["revision"],42);
        assert_eq!(projection["fingerprint"],fp);
        assert_eq!(projection["decisions"],json!([]));
        assert_eq!(projection["kube_collections"][0]["allow"][0]["any"][0]["cluster"]["value"],"allowed");
        assert_eq!(projection["kube_collections"][0]["deny"][0]["any"][0]["item"],json!({"kind":"prefix","value":"hidden-"}));
        assert_eq!(evaluate(true,true,"test-only-credential",42,None).await.status(),StatusCode::BAD_REQUEST);
        assert_eq!(evaluate(true,false,"bad-key",42,None).await.status(),StatusCode::UNAUTHORIZED);
        assert_eq!(evaluate(true,false,"test-only-credential",41,None).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        let ids=["1000000000000000","1000000000000001"];
        let grouped=evaluate(true,false,"test-only-credential",42,Some(&ids)).await;
        assert_eq!(grouped.status(),StatusCode::OK);
        let grouped:Value=serde_json::from_slice(&to_bytes(grouped.into_body(),4096).await.unwrap()).unwrap();
        assert_eq!(grouped["kube_domains_proven"],true);
        assert_eq!(grouped["kube_collections"],projection["kube_collections"]);
        assert!(grouped.get("kube_exact_domains").is_none());
        assert_eq!(evaluate(false,false,"test-only-credential",42,Some(&ids)).await.status(),StatusCode::BAD_REQUEST);
        assert_eq!(evaluate(true,false,"test-only-credential",42,Some(&[ids[1],ids[0]])).await.status(),StatusCode::BAD_REQUEST);
        assert_eq!(evaluate(true,false,"test-only-credential",42,Some(&[ids[0],ids[0]])).await.status(),StatusCode::BAD_REQUEST);
        assert_eq!(evaluate(true,false,"test-only-credential",41,Some(&ids)).await.status(),StatusCode::SERVICE_UNAVAILABLE);

    }

    #[test]
    fn owned_scoped_request_body_preserves_wire_bytes() {
        for checks in [vec![],vec![json!({"action":"iam:ListUsers","caller":{
            "kind":"user","identity_scopes":["scope-a","scope-b"]},"checks":[{"attributes":{
            "roles":["example"],"limit":30,"skip":false,"optional":null}}]})]] {
            let expected=json!({"revision":7,"fingerprint":"fixed","checks":checks});
            let bytes=serde_json::to_vec(&expected).unwrap();
            assert_eq!(serde_json::to_vec(&scoped_request_body(7,"fixed",checks)).unwrap(),bytes);
        }
    }

    #[tokio::test]
    async fn dns_projection_is_optional_typed_and_pinned_to_the_evaluated_snapshot() {
        let root="arn:acloud:dns::123456789012:scope/project/1234567890123456";
        let id="01111111111111111111111111111111";
        let child=format!("{root}/zone/{id}");
        let document=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"dns:ListZones","Resource":"*"},
            {"Effect":"Deny","Action":"dns:ListZones","Resource":child}
        ]}).to_string();
        let (installed,_)=built(Bundle {revision:42,
            registry:json!({"actions":{"dns:ListZones":{"resource_types":{"dns-scope":"arn:acloud:dns::*:scope/*"},"required_types":["dns-scope"]}}}),
            policies:BTreeMap::from([("demo/dns".into(),document)])},None);
        let fp=installed.fingerprint.clone();
        let dir=std::env::temp_dir().join(format!("acloud-scoped-dns-proof-unit-{}",std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (signal,_)=tokio::sync::watch::channel(42);
        let edge=Arc::new(Edge{
            active:ArcSwapOption::new(Some(Arc::new(installed))),
            key:"test-only-credential".into(),signal,
            cache:Mutex::new(crate::sqlite_store::ScopedReviewCache::open_console_policy(&dir.join("policy.sqlite")).unwrap()),
            detail_log:false,
        });
        let evaluate=|projection:Option<Value>, token:&str, revision:u64|{
            let mut body=json!({"revision":revision,"fingerprint":fp,"checks":[{
                "action":"dns:ListZones",
                "caller":{"kind":"user","id":"arn:aws:iam::123456789012:user/dns-fixture",
                    "account":"123456789012","identity_scopes":["demo/dns"]},
                "checks":[{"action":"dns:ListZones","resource":root,"resource_type":"dns-scope",
                    "resource_account":"123456789012","attributes":{"acloud:resourcearn":root}}]
            }]});
            if let Some(indexes)=projection{body["dns_children"]=indexes;}
            let req=Request::builder().method(Method::POST).uri("/v1/scoped/evaluate")
                .header(header::AUTHORIZATION,format!("Bearer {token}"))
                .body(axum::body::Body::from(body.to_string())).unwrap();
            handler(State(edge.clone()),req)
        };
        let plain=evaluate(None,"test-only-credential",42).await;
        assert_eq!(plain.status(),StatusCode::OK);
        let plain:Value=serde_json::from_slice(&to_bytes(plain.into_body(),4096).await.unwrap()).unwrap();
        assert_eq!(plain["decisions"],json!(["allow"]));
        assert!(plain.get("dns_children").is_none());
        let projected=evaluate(Some(json!([0])),"test-only-credential",42).await;
        assert_eq!(projected.status(),StatusCode::OK);
        let projected:Value=serde_json::from_slice(&to_bytes(projected.into_body(),4096).await.unwrap()).unwrap();
        assert_eq!(projected["revision"],42);
        assert_eq!(projected["fingerprint"],fp);
        assert_eq!(projected["decisions"],json!(["allow"]));
        assert_eq!(projected["dns_children"],json!({"0":{"kind":"finite","ids":[id]}}));
        for invalid in [json!([1]),json!([0,0]),json!([0,1,2])] {
            assert_eq!(evaluate(Some(invalid),"test-only-credential",42).await.status(),StatusCode::BAD_REQUEST);
        }
        assert_eq!(evaluate(Some(json!([0])),"bad-key",42).await.status(),StatusCode::UNAUTHORIZED);
        assert_eq!(evaluate(Some(json!([0])),"test-only-credential",41).await.status(),StatusCode::SERVICE_UNAVAILABLE);
        drop(edge);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn kubernetes_collection_budget_reasons_are_local_and_distinct(){
        let cap=kube_collection_projection::MAX_RESPONSE_TERMS;
        assert!(kubernetes_collection_limit_response(false,cap,51,51).is_none());
        for (exhausted,terms,reason) in [
            (true,0,"kubernetes_collection_compute_limit"),
            (true,cap+1,"kubernetes_collection_compute_limit"),
            (false,cap+1,"kubernetes_collection_response_limit")
        ]{
            let response=kubernetes_collection_limit_response(exhausted,terms,51,51).unwrap();
            assert_eq!(response.status(),StatusCode::SERVICE_UNAVAILABLE);
            assert!(!response.headers().contains_key(ACTIVE_REVISION));
            let log=serde_json::to_value(response.extensions().get::<DecisionCounts>().unwrap()).unwrap();
            assert_eq!(log,json!({"revision":51,"requested_revision":51,"policy_failure_reason":reason,
                "allow":0,"implicit_deny":0,"explicit_deny":0,"indeterminate":0}));
            assert!(to_bytes(response.into_body(),1024).await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn workspace_project_budget_reasons_are_local_and_distinct() {
        let action="iam:GetProject";
        let owner="123456789012";
        let base_id=1_000_000_000_000_000u64;
        let uri=|n|format!("arn:acloud:iam::{owner}:project/{n}");
        let allowed:Vec<_>=(0..48).map(|i|uri(base_id+i)).collect();
        let target=uri(base_id);
        let doc=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":action,"Resource":allowed}]}).to_string();
        let (installed,_)=built(Bundle{revision:51,registry:json!({"actions":{(action):{
            "resource_types":{"project":"arn:acloud:iam::*:*"},"required_types":["project"]}}}),
            policies:BTreeMap::from([("fixture/project".into(),doc)])},None);
        let fingerprint=installed.fingerprint.clone();
        let dir=std::env::temp_dir().join(format!("acloud-project-limits-unit-{}",std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (signal,_)=tokio::sync::watch::channel(51);
        let edge=Arc::new(Edge{
            active:ArcSwapOption::new(Some(Arc::new(installed))),key:"test-only-credential".into(),signal,
            cache:Mutex::new(crate::sqlite_store::ScopedReviewCache::open_console_policy(&dir.join("policy.sqlite")).unwrap()),
            detail_log:true,
        });
        let query=|count:usize,distinct:bool,format:&[&str]|{
            let checks:Vec<_>=(0..count).map(|i|json!({
                "action":action,"caller":{"kind":"user","id":format!("arn:aws:iam::{owner}:user/fixture"),
                    "account":owner,"identity_scopes":["fixture/project"]},
                "checks":[{"action":action,"resource":target,"resource_type":"project","resource_account":owner,
                    "attributes":{"acloud:resourcearn":target,"acloud:workspaceaccount":owner,
                        "acloud:workspaceproject":base_id.to_string(),"acloud:fixture":if distinct{i}else{0}}}]
            })).collect();
            let mut builder=Request::builder().method(Method::POST).uri("/v1/scoped/evaluate")
                .header(header::AUTHORIZATION,"Bearer test-only-credential");
            for value in format{builder=builder.header(WORKSPACE_PROJECT_FORMAT,*value);}
            let req=builder.body(axum::body::Body::from(json!({"revision":51,"fingerprint":fingerprint,
                    "workspace_projects":true,"checks":checks}).to_string())).unwrap();
            handler(State(edge.clone()),req)
        };
        for (distinct,reason) in [(true,"workspace_project_compute_limit"),
                                    (false,"workspace_project_response_limit")]{
            let response=query(110,distinct,&[WORKSPACE_PROJECT_DICTIONARY]).await;
            assert_eq!(response.status(),StatusCode::SERVICE_UNAVAILABLE);
            assert!(!response.headers().contains_key(ACTIVE_REVISION));
            let log=serde_json::to_value(response.extensions().get::<DecisionCounts>().unwrap()).unwrap();
            assert_eq!(log["policy_failure_reason"],reason);
            assert_eq!(log["requested_revision"],51);
            assert_eq!(log["revision"],51);
            assert_eq!(log["allow"],0);
            let line=log.to_string();
            assert!(!line.contains(&fingerprint)&&!line.contains(&target)&&!line.contains("test-only-credential"));
            let stats=response.extensions().get::<PolicyLogDetails>().unwrap().workspace_projection_stats.unwrap();
            assert!(stats.compile_work_units>0&&stats.projected_nodes>0);
            if distinct{
                assert!(stats.compiled_programs>1);
                assert_eq!(stats.reused_programs,0);
            }else{
                assert_eq!(stats.compiled_programs,1);
                assert!(stats.reused_programs>0);
            }
            assert!(to_bytes(response.into_body(),1024).await.unwrap().is_empty());
        }
        let response=query(2,false,&[]).await;
        assert_eq!(response.status(),StatusCode::OK);
        let stats=response.extensions().get::<PolicyLogDetails>().unwrap().workspace_projection_stats.unwrap();
        assert_eq!((stats.compiled_programs,stats.reused_programs),(1,1));
        let wire:Value=serde_json::from_slice(&to_bytes(response.into_body(),1024*1024).await.unwrap()).unwrap();
        assert_eq!(wire["workspace_projects"].as_array().unwrap().len(),2);
        assert!(wire.get("compile_stats").is_none());

        let plain=to_bytes(query(32,false,&[]).await.into_body(),1024*1024).await.unwrap();
        let compact=to_bytes(query(32,false,&[WORKSPACE_PROJECT_DICTIONARY]).await.into_body(),1024*1024).await.unwrap();
        let mut decoded:Verdicts=serde_json::from_slice(&compact).unwrap();
        let dictionary=decoded.workspace_project_dictionary.as_ref().unwrap();
        assert_eq!(dictionary.plans.len(),1);
        assert_eq!(dictionary.slots,vec![Some(0);32]);
        assert!(decoded.workspace_projects.is_none());
        assert!(decoded.validate_workspace_format(Some(32)).is_ok());
        assert_eq!(serde_json::to_vec(&decoded).unwrap(),plain.as_ref());
        assert!(compact.len()*4<plain.len());
        println!("32 identical workspace plans: {} -> {} response bytes",plain.len(),compact.len());

        let proof=decoded.workspace_projects.unwrap().remove(0).unwrap();
        let nullable=vec![None,Some(proof.clone()),None,Some(proof)];
        let packed=WorkspaceProjectDictionary::compress(&nullable).unwrap();
        assert_eq!(packed.slots,vec![None,Some(0),None,Some(0)]);
        assert_eq!(serde_json::to_vec(&packed.expand(4).unwrap()).unwrap(),serde_json::to_vec(&nullable).unwrap());

        for (slots,expected) in [(json!([0,1]),2),(json!([0,0]),1),(json!([null,null]),2)]{
            let mut malformed:Value=serde_json::from_slice(&compact).unwrap();
            malformed["workspace_project_dictionary"]["slots"]=slots;
            let mut parsed:Verdicts=serde_json::from_value(malformed).unwrap();
            assert!(parsed.validate_workspace_format(Some(expected)).is_err());
        }
        let mut mixed:Value=serde_json::from_slice(&compact).unwrap();
        mixed["workspace_projects"]=wire["workspace_projects"].clone();
        let mut decoded:Verdicts=serde_json::from_value(mixed).unwrap();
        assert!(decoded.validate_workspace_format(Some(32)).is_err());

        let both_formats=[WORKSPACE_PROJECT_DICTIONARY,WORKSPACE_PROJECT_DICTIONARY];
        for hint in [&both_formats[..],&["unknown"][..]]{
            let encoded=to_bytes(query(32,false,hint).await.into_body(),1024*1024).await.unwrap();
            assert_eq!(plain,encoded);
        }
        assert_eq!(query(2,true,&[WORKSPACE_PROJECT_DICTIONARY]).await.status(),StatusCode::OK);
        drop(edge);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn account_collection_limits_log_distinct_bounded_reasons(){
        let action="iam:GetAccount";
        let owner="123456789012";
        let base=123_456_789_012u64;
        let uri=|n|format!("arn:acloud:iam::{n}:account/{n}");
        let accounts:Vec<_>=(0..48).map(|i|uri(base+i)).collect();
        let target=uri(base);
        let grouped=vec![json!({"Effect":"Allow","Action":action,"Resource":accounts})];
        let split:Vec<_>=accounts.iter().map(|arn|json!({"Effect":"Allow","Action":action,"Resource":arn})).collect();
        let encode=|rules|json!({"Version":"2012-10-17","Statement":rules}).to_string();
        let (installed,_)=built(Bundle{revision:57,registry:json!({"actions":{(action):{
            "resource_types":{"account":"arn:acloud:iam::*:account/*"},"required_types":["account"]}}}),
            policies:BTreeMap::from([("fixture/compute".into(),encode(grouped)),("fixture/response".into(),encode(split))])},None);
        let fingerprint=installed.fingerprint.clone();
        let dir=std::env::temp_dir().join(format!("acloud-account-limits-unit-{}",std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (signal,_)=tokio::sync::watch::channel(57);
        let edge=Arc::new(Edge{
            active:ArcSwapOption::new(Some(Arc::new(installed))),key:"test-only-credential".into(),signal,
            cache:Mutex::new(crate::sqlite_store::ScopedReviewCache::open_console_policy(&dir.join("policy.sqlite")).unwrap()),
            detail_log:false,
        });
        let query=|count,policy:&str,domain:Option<Value>|{
            let check=json!({"action":action,
                "caller":{"kind":"user","id":format!("arn:aws:iam::{owner}:user/fixture"),"account":owner,"identity_scopes":[policy]},
                "checks":[{"action":action,"resource":target,"resource_type":"account","resource_account":owner,
                    "attributes":{"acloud:resourcearn":target,"acloud:workspaceaccount":owner}}]});
            let mut body=json!({"revision":57,"fingerprint":fingerprint,
                "account_collections":true,"checks":vec![check;count]});
            if let Some(domain)=domain{body["account_local_domains"]=domain;}
            let req=Request::builder().method(Method::POST).uri("/v1/scoped/evaluate")
                .header(header::AUTHORIZATION,"Bearer test-only-credential")
                .body(axum::body::Body::from(body.to_string())).unwrap();
            handler(State(edge.clone()),req)
        };
        for (policy,reason) in [("fixture/compute","account_collection_compute_limit"),
                                ("fixture/response","account_collection_response_limit")]{
            let response=query(96,policy,None).await;
            assert_eq!(response.status(),StatusCode::SERVICE_UNAVAILABLE);
            assert!(!response.headers().contains_key(ACTIVE_REVISION));
            let log=serde_json::to_value(response.extensions().get::<DecisionCounts>().unwrap()).unwrap();
            assert_eq!(log["policy_failure_reason"],reason);
            assert_eq!(log["requested_revision"],57);
            assert_eq!(log["revision"],57);
            assert_eq!(log["allow"],0);
            let line=log.to_string();
            assert!(!line.contains(&fingerprint)&&!line.contains(&target)&&!line.contains(policy)&&!line.contains("test-only-credential"));
            assert!(to_bytes(response.into_body(),1024).await.unwrap().is_empty());
            assert_eq!(query(1,policy,None).await.status(),StatusCode::OK);
        }
        for domain in [json!({"1":[owner]}),json!({"0":[]}),json!({"0":["not-an-account"]}),
            json!({"0":[owner,owner,owner,owner,owner]})]{
            assert_eq!(query(1,"fixture/response",Some(domain)).await.status(),StatusCode::BAD_REQUEST);
        }
        let domains:BTreeMap<_,_>=(0..96).map(|i|(i.to_string(),vec![owner])).collect();
        let compact=query(96,"fixture/response",Some(json!(domains))).await;
        assert_eq!(compact.status(),StatusCode::OK);
        let body=to_bytes(compact.into_body(),128*1024).await.unwrap();
        let verdicts:Verdicts=serde_json::from_slice(&body).unwrap();
        for proof in verdicts.account_collections.unwrap(){
            let proof=proof.unwrap();
            assert_eq!(proof.terms(),1);
            assert_eq!(proof.admits(owner),Ok(true));
            assert_eq!(proof.admits("123456789013"),Ok(false));
        }
        drop(edge);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn unavailable_checks_log_bounded_reasons_without_changing_wire_response() {
        let (installed,_)=built(bundle(40,ALLOW,PATTERN),None);
        let hash=installed.fingerprint.clone();
        let other_hash="a".repeat(64);
        assert_ne!(hash,other_hash);
        assert_eq!(snapshot_failure(Some(&installed),40,&hash),PolicyFailureReason::SnapshotWaitExpired);
        let dir=std::env::temp_dir().join(format!("acloud-scoped-log-unit-{}",std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let (signal,_)=tokio::sync::watch::channel(40);
        let edge=Arc::new(Edge{
            active:ArcSwapOption::new(Some(Arc::new(installed))),
            key:"test-only-credential".into(),signal,
            cache:Mutex::new(crate::sqlite_store::ScopedReviewCache::open_console_policy(&dir.join("policy.sqlite")).unwrap()),
            detail_log:false,
        });
        let call=|revision,fp:&str,checks:Value,key:&str|{
            let req=Request::builder().method(Method::POST).uri("/v1/scoped/evaluate")
                .header(header::AUTHORIZATION,format!("Bearer {key}"))
                .body(axum::body::Body::from(json!({"revision":revision,"fingerprint":fp,"checks":checks}).to_string())).unwrap();
            handler(State(edge.clone()),req)
        };
        for (revision,fp,checks,reason,hint) in [
            (39,hash.as_str(),json!([]),"snapshot_ahead",Some("40")),
            (41,hash.as_str(),json!([]),"snapshot_behind",None),
            (40,other_hash.as_str(),json!([]),"snapshot_fingerprint_mismatch",None),
            (40,hash.as_str(),json!([{"revision_floor":41,"caller":{
                "kind":"user","id":"arn:aws:iam::111111111111:user/reader","account":"111111111111"
            },"action":"s3:GetObject","checks":[]}]),"revision_floor_ahead",None),
        ]{
            let response=call(revision,fp,checks,"test-only-credential").await;
            assert_eq!(response.status(),StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.headers().get(ACTIVE_REVISION).map(|v|v.to_str().unwrap()),hint);
            let log=serde_json::to_value(response.extensions().get::<DecisionCounts>().unwrap()).unwrap();
            assert_eq!(log["policy_failure_reason"],reason);
            assert_eq!(log["requested_revision"],revision);
            assert_eq!(log["revision"],40);
            assert_eq!(log["allow"],0);
            let line=log.to_string();
            assert!(!line.contains(&hash) && !line.contains(&other_hash) && !line.contains("test-only-credential"));
            assert!(to_bytes(response.into_body(),1024).await.unwrap().is_empty());
        }

        let ok=call(40,&hash,json!([]),"test-only-credential").await;
        assert_eq!(ok.status(),StatusCode::OK);
        assert!(serde_json::to_value(ok.extensions().get::<DecisionCounts>().unwrap()).unwrap().get("policy_failure_reason").is_none());
        let denied=call(40,&other_hash,json!([]),"wrong-credential").await;
        assert_eq!(denied.status(),StatusCode::UNAUTHORIZED);
        assert!(denied.extensions().get::<DecisionCounts>().is_none());
        edge.active.store(None);
        let unavailable=call(40,&hash,json!([]),"test-only-credential").await;
        assert_eq!(unavailable.status(),StatusCode::SERVICE_UNAVAILABLE);
        assert!(!unavailable.headers().contains_key(ACTIVE_REVISION));
        let log=serde_json::to_value(unavailable.extensions().get::<DecisionCounts>().unwrap()).unwrap();
        assert_eq!(log["policy_failure_reason"],"no_active_snapshot");
        assert!(log.get("revision").is_none());
        drop(edge);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn identical_compiler_inputs_reuse_rules_but_keep_exact_new_revision(){
        let (first,input)=built(bundle(40,ALLOW,PATTERN),None);
        let (same,current_input)=built(bundle(41,ALLOW,PATTERN),Some((&first,&input)));
        assert!(Arc::ptr_eq(&first.snapshot,&same.snapshot));
        assert_ne!(first.fingerprint,same.fingerprint);
        assert_eq!(decide(&same,41),(41,Decision::Allow));
        assert_eq!(decide(&first,40),(40,Decision::Allow));
        let (cold,_)=built(bundle(41,ALLOW,PATTERN),None);
        assert_eq!(decide(&cold,41),decide(&same,41));
        let (edited,edit_input)=built(bundle(42,DENY,PATTERN),Some((&same,&current_input)));
        assert!(!Arc::ptr_eq(&same.snapshot,&edited.snapshot));
        assert_eq!(decide(&edited,42),(42,Decision::ExplicitDeny));
        let (registry,_)=built(bundle(43,DENY,"arn:aws:s3:::bucket/report*"),Some((&edited,&edit_input)));
        assert!(!Arc::ptr_eq(&edited.snapshot,&registry.snapshot));
        assert_eq!(decide(&registry,43),(43,Decision::ExplicitDeny));
        let (same_rev,_)=built(bundle(42,DENY,PATTERN),Some((&edited,&edit_input)));
        assert!(!Arc::ptr_eq(&edited.snapshot,&same_rev.snapshot));
        let raw=bundle(43,"not JSON",PATTERN).encode().unwrap();
        assert!(compile(&raw,fingerprint(&raw),Some((&edited,&edit_input))).is_err());
        assert_eq!(decide(&edited,42),(42,Decision::ExplicitDeny));
    }

    #[test]
    fn large_bundle_registry_change_and_cold_rebuild_do_not_reuse_stale_decisions(){
        let fixture=|rev,decision,pattern|{
            let mut b=bundle(rev,decision,pattern);
            for i in 0..512{b.policies.insert(format!("other/{i:04}"),ALLOW.into());}
            b
        };
        let (first,docs)=built(fixture(40,ALLOW,PATTERN),None);
        let (next,latest)=built(fixture(41,DENY,PATTERN),Some((&first,&docs)));
        assert_eq!(decide(&first,40),(40,Decision::Allow));
        assert_eq!(decide(&next,41),(41,Decision::ExplicitDeny));
        let (same,_)=built(fixture(42,DENY,PATTERN),Some((&next,&latest)));
        assert!(Arc::ptr_eq(&next.snapshot,&same.snapshot));
        let (registry,_)=built(fixture(43,DENY,"arn:aws:s3:::bucket/report*"),Some((&next,&latest)));
        assert!(!Arc::ptr_eq(&next.snapshot,&registry.snapshot));
        let (cold,_)=built(fixture(43,DENY,"arn:aws:s3:::bucket/report*"),None);
        assert_eq!(decide(&registry,43),decide(&cold,43));
    }

    #[test]
    fn failed_persistence_does_not_publish_or_signal_a_reused_revision(){
        let dir=std::env::temp_dir().join(format!("acloud-scoped-reuse-unit-{}",std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path=dir.join("policy.sqlite");
        {
            let (first,input)=built(bundle(40,ALLOW,PATTERN),None);
            let (same,_)=built(bundle(41,ALLOW,PATTERN),Some((&first,&input)));
            let (signal,receiver)=tokio::sync::watch::channel(40);
            let edge=Edge{active:ArcSwapOption::new(Some(Arc::new(first))),key:String::new(),
                cache:Mutex::new(crate::sqlite_store::ScopedReviewCache::open_console_policy(&path).unwrap()),
                signal,detail_log:false};
            assert!(activate(&edge,same,||Err("simulated SQLite save failure".into())).is_err());
            assert_eq!(edge.active.load().as_ref().unwrap().revision,40);
            assert_eq!(*receiver.borrow(),40);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(all(test, feature="control"))]
mod revision_hint_tests{
    use super::*;

    #[test]
    fn trusts_only_single_strictly_newer_numeric_503_hint(){
        let mut h=HeaderMap::new();
        assert!(!edge_advanced(StatusCode::SERVICE_UNAVAILABLE,&h,7));
        for raw in ["7","6","8, 9","+8","18446744073709551616"]{
            h.insert(ACTIVE_REVISION,header::HeaderValue::from_str(raw).unwrap());
            assert!(!edge_advanced(StatusCode::SERVICE_UNAVAILABLE,&h,7),"{raw}");
        }
        h.insert(ACTIVE_REVISION,header::HeaderValue::from_static("8"));
        assert!(edge_advanced(StatusCode::SERVICE_UNAVAILABLE,&h,7));
        assert!(!edge_advanced(StatusCode::UNAUTHORIZED,&h,7));
        h.append(ACTIVE_REVISION,header::HeaderValue::from_static("9"));
        assert!(!edge_advanced(StatusCode::SERVICE_UNAVAILABLE,&h,7));
    }
}
