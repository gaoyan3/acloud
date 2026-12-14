//! Authorization-aware pages for configured relationships. Permission decisions
//! still use Policy; the indexes are only structural candidate accelerators.
use super::{named_entry, scope_view, NamedEntry, ScopeView, Subject};
use super::super::*;
use std::collections::VecDeque;
use std::ops::Bound::{Excluded, Included, Unbounded};

type RoleGrants=BTreeMap<String, BTreeMap<String, Vec<usize>>>;
#[derive(Default)]
pub(in crate::policy_control::scoped) struct Index {
    role_grants: RoleGrants,
    wildcard_grants: RoleGrants,
    policy_roles: BTreeMap<String, BTreeSet<String>>,
}
impl Index {
    pub(in crate::policy_control::scoped) fn subjects_of(&self,role:&str)->Option<&BTreeMap<String,Vec<usize>>>{
        self.role_grants.get(role)
    }
    pub(in crate::policy_control::scoped) fn wildcard_subjects_of(&self,role:&str)->Option<&BTreeMap<String,Vec<usize>>>{
        self.wildcard_grants.get(role)
    }
    pub(in crate::policy_control::scoped) fn roles_of(&self,policy:&str)->Option<&BTreeSet<String>>{
        self.policy_roles.get(policy)
    }
    pub(in crate::policy_control::scoped) fn build(grant_order:&BTreeMap<String,Vec<(String,String,String)>>,
        wildcard_order:&BTreeMap<String,Vec<(String,String,String)>>,
        role_policies:&BTreeMap<String,BTreeSet<String>>) -> Self {
        let mut idx=Self::default();
        for (order,index) in [(grant_order,&mut idx.role_grants),(wildcard_order,&mut idx.wildcard_grants)]{
            for (scope,links) in order {
                for (offset,(_,_,role)) in links.iter().enumerate() {
                    // Store only positions into the same immutable ordered graph.
                    index.entry(role.clone()).or_default().entry(scope.clone()).or_default().push(offset);
                }
            }
        }
        for (role,policies) in role_policies {
            for policy in policies {
                idx.policy_roles.entry(policy.clone()).or_default().insert(role.clone());
            }
        }
        idx
    }
}

type GrantRows=Vec<(String,String,String)>;

/// Structural seek only. Caller must still check both collection gates and
/// every published relationship in its own effective scope.
fn grant_scopes<'a>(
    grants:&'a BTreeMap<String,GrantRows>, base:&'a str, kind:&str,
    children:Option<&'a BTreeSet<String>>, filter:Option<&str>, after:&str,
)->impl Iterator<Item=(&'a String,&'a GrantRows)> {
    let exact=filter.or_else(||(kind=="project").then_some(base));
    let exact_row=exact.filter(|id|*id>=after).and_then(|id|grants.get_key_value(id));
    let direct_account=exact.is_none()&&kind=="account";
    let mut own=(direct_account&&base>=after).then_some(base);
    let child_range=children.filter(|_|direct_account).map(|ids|ids.range::<str,_>((Included(after),Unbounded)));
    let mut peers=child_range.into_iter().flatten().peekable();
    let scoped=std::iter::from_fn(move||{
        if own.is_some_and(|id|peers.peek().is_none_or(|p|id<p.as_str())){
            own.take()
        }else{peers.next().map(String::as_str)}
    }).filter_map(|id|grants.get_key_value(id));
    let global=(exact.is_none()&&!direct_account).then(||grants.range::<str,_>((Included(after),Unbounded)));
    exact_row.into_iter().chain(scoped).chain(global.into_iter().flatten())
}

type EffectiveRole<'a>=(&'a str,&'a str); // (grant scope, role id)

/// One collection decision per effective workspace. A grant summary is
/// not a read of the underlying role, account identity, or policy document.
fn workspace_coverage(g:&Graph,actor:&str,active:Option<&ActiveRole>,ids:&[&str])->R<Vec<bool>>{
    let checks=ids.iter().map(|id|
        read_batch::Check::workspace(g,&g.scopes[*id],"iam:ViewEntitlements")).collect::<Vec<_>>();
    let results=read_batch::visibility(g,actor,active,&checks.iter().collect::<Vec<_>>())?;
    if results.len()!=ids.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
    results.into_iter().map(|verdict|match verdict{
        Decision::Allow=>Ok(true),
        Decision::ExplicitDeny|Decision::ImplicitDeny=>Ok(false),
        _=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定")),
    }).collect()
}

fn covered_grant_scopes<'a>(
    g:&'a Graph, actor:&'a str, active:Option<&'a ActiveRole>,base:&'a str,
    mut scopes:impl Iterator<Item=(&'a String,&'a GrantRows)>+'a,
)->impl Iterator<Item=R<(&'a str,&'a GrantRows)>>+'a{
    let mut pending=Vec::new().into_iter();
    let mut stopped=false;
    std::iter::from_fn(move||loop{
        if let Some(row)=pending.next(){return Some(Ok(row));}
        if stopped{return None;}
        let batch:Vec<_>=scopes.by_ref().filter(|(target,_)|
            target.as_str()==base||(g.contains(base,target)&&g.access(actor,target))).take(32).collect();
        if batch.is_empty(){return None;}
        let checked=(||->R<Vec<_>>{
            let ids=batch.iter().filter_map(|(scope,_)|(scope.as_str()!=base).then_some(scope.as_str())).collect::<Vec<_>>();
            let mut results=workspace_coverage(g,actor,active,&ids)?.into_iter();
            let mut selected=Vec::new();
            for (scope,rows) in batch{
                // load_page already checked the base scope at this revision.
                if scope==base||results.next()==Some(true){selected.push((scope.as_str(),rows));}
            }
            Ok(selected)
        })();
        match checked{
            Ok(scopes)=>pending=scopes.into_iter(),
            Err(e)=>{stopped=true;return Some(Err(e));}
        }
    })
}

fn grant_subject_in_scope(g:&Graph,target:&str,kind:&str,id:&str,all:bool)->bool{
    match kind{
        "user"=>g.users.contains_key(id)&&(target=="system"||g.workspace_member(id,target)),
        "group"=>target!="system"&&g.groups.get(id).is_some_and(|group|
            if all{group.owner==target}else{g.contains(&group.owner,target)}),
        _=>false,
    }
}

/// Project linked-policy metadata from an authorized collection view.
fn collection_policy_metadata<'a>(
    g:&'a Graph,key:EffectiveRole<'a>,term:&'a str,
)->impl Iterator<Item=NamedEntry<'a>>+'a + use<'a>{
    let role=g.roles.get(key.1);
    role.into_iter().flat_map(move|role|g.linked_policy_ids(role))
        .filter_map(move|id|{
            let (policy,_)=g.policies.get(id)?;
            if !g.can_reference(policy,key.0){return None;}
            let data=named_entry(g,IamKind::Policy,policy)?;
            matches_entry(&data,term).then_some(data)
        })
}

#[derive(Copy, Clone, Deserialize, Serialize)]
#[serde(rename_all="snake_case")]
enum Tab { Grants, Roles, Policies, RolePolicies, PolicyRoles }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::policy_control::scoped) struct Query {
    scope: String,
    tab: Tab,
    #[serde(default)]
    query: String,
    limit: usize,
    cursor: Option<String>,
    filter_scope: Option<String>,
    active_role: Option<ActiveRole>,
    target: Option<String>,
    link_view: Option<String>,
}

fn allow_gate(g:&Graph,actor:&str,scope:&str,action:&str,active:Option<&ActiveRole>)->R<bool>{
    match default_roles::require(g,actor,scope,action,None,active){
        Ok(())=>Ok(true),
        Err(Fault(StatusCode::FORBIDDEN|StatusCode::NOT_FOUND,_))=>Ok(false),
        Err(e)=>Err(e)
    }
}

fn entry_key<'a>(kind:IamKind,view:&'a str,e:&'a Entry)->(u8,&'a str,&'a str){
    (match kind{IamKind::Role=>1,IamKind::Policy=>2,_=>0},e.id.as_str(),view)
}

struct PolicyRow<'a> {
    policy: &'a Entry,
    data: NamedEntry<'a>,
    remaining: Option<std::collections::btree_set::Iter<'a, String>>,
    search: Option<std::collections::btree_set::Iter<'a, String>>,
    visible: bool,
    matched: bool,
    preview: Vec<NamedEntry<'a>>,
}

struct Viewer<'a> {
    g:&'a Graph,
    actor:&'a str,
    active:Option<&'a ActiveRole>,
    base:&'a str,
    covered:BTreeMap<&'a str,bool>,
    project_role_list:bool,
    policy_role_collections:BTreeMap<(&'a str,&'a str),bool>,
    chosen_roles:BTreeMap<&'a str,Option<&'a str>>,
    readable_objects:BTreeMap<(u8,&'a str,&'a str),bool>,
}

impl<'a> Viewer<'a> {
    fn covered(&mut self,id:&'a str)->R<bool>{
        if let Some(v)=self.covered.get(id){return Ok(*v);}
        let allow=self.g.contains(self.base,id)
            &&allow_gate(self.g,self.actor,id,"iam:ViewEntitlements",self.active)?;
        self.covered.insert(id,allow);
        Ok(allow)
    }
    fn entry_view(&mut self,e:&'a Entry)->R<&'a str>{
        Ok(if self.covered(&e.owner)?{&e.owner}else{self.base})
    }
    fn entry_allowed(&mut self,kind:IamKind,e:&'a Entry,view:&'a str)->R<bool>{
        let key=entry_key(kind,view,e);
        if let Some(v)=self.readable_objects.get(&key){return Ok(*v);}
        let visible=self.g.can_reference(e,view)&&self.g.iam_entry_refs_read_checked(self.actor,view,self.active,kind,e)?;
        self.readable_objects.insert(key,visible);
        Ok(visible)
    }
    fn subject_metadata(&self,kind:&'a str,id:&'a str)->Option<Subject<'a>>{
        let g=self.g;
        match kind{
            "user"=>{
                let user=g.users.get(id)?;
                Some(Subject{kind,id,name:&user.name,username:Some(&user.username),arn:g.user_arn(id),scope:None})
            }
            "group"=>{
                let group=g.groups.get(id)?;
                Some(Subject{kind,id,name:&group.name,username:None,
                    arn:g.entry_arn(IamKind::Group,group),scope:scope_view(g,&group.owner)})
            }
            _=>None,
        }
    }
    fn subject_candidate(&self,view:&'a str,kind:&'a str,id:&'a str)
        ->Option<((&'a str,&'a str,&'a str),Subject<'a>,read_batch::Check<'a>)>{
        let g=self.g;
        let subject=self.subject_metadata(kind,id)?;
        if kind=="user"{
            let check=read_batch::Check::one(view,IamKind::User,subject.arn.clone());
            Some(((view,kind,id),subject,check))
        }else{
            let group=&g.groups[id];
            let owner=group.owner.as_str();
            let check=read_batch::Check::entry(g,owner,IamKind::Group,group);
            Some(((owner,kind,id),subject,check))
        }
    }
    fn cover_many(&mut self,ids:impl IntoIterator<Item=&'a str>)->R<()>{
        let mut missing=BTreeSet::new();
        for id in ids{
            if self.covered.contains_key(id){continue;}
            if self.g.contains(self.base,id)&&self.g.access(self.actor,id){
                missing.insert(id);
            }else{self.covered.insert(id,false);}
        }
        let ids:Vec<_>=missing.into_iter().collect();
        for chunk in ids.chunks(32){
            for (&id,decision) in chunk.iter().zip(workspace_coverage(self.g,self.actor,self.active,chunk)?){
                self.covered.insert(id,decision);
            }
        }
        Ok(())
    }
    fn entries_allow_many(&mut self,kind:IamKind,entries:impl IntoIterator<Item=(&'a str,&'a Entry)>)->R<()>{
        let mut keys=BTreeSet::new();
        let mut checks=Vec::new();
        for (view,e) in entries{
            let key=entry_key(kind,view,e);
            if self.readable_objects.contains_key(&key)||!keys.insert(key){continue;}
            if self.g.can_reference(e,view){
                checks.push(Ok((key,read_batch::Check::entry(self.g,view,kind,e))));
            }
        }
        let allowed=read_batch::rows(self.g,self.actor,self.active,63,checks.into_iter()).collect::<R<BTreeSet<_>>>()?;
        for key in keys{
            self.readable_objects.insert(key,allowed.contains(&key));
        }
        Ok(())
    }
    fn entry_is_allowed(&self,kind:IamKind,view:&'a str,e:&'a Entry)->bool{
        self.readable_objects.get(&entry_key(kind,view,e))==Some(&true)
    }
    fn role_views(&mut self,roles:&[&'a Entry])->R<()>{
        let g=self.g;
        let mut distinct=BTreeSet::new();
        let unknown:Vec<_>=roles.iter().copied().filter(|r|
            !self.chosen_roles.contains_key(r.id.as_str())&&distinct.insert(r.id.as_str())).collect();
        self.cover_many(unknown.iter().map(|r|r.owner.as_str()))?;
        let home:Vec<_>=unknown.iter().map(|&role|{
            let view=if self.covered.get(role.owner.as_str())==Some(&true){role.owner.as_str()}else{self.base};
            (view,role)
        }).collect();
        self.entries_allow_many(IamKind::Role,home.iter().copied())?;
        let mut fallback=Vec::new();
        for (view,role) in home{
            if self.entry_is_allowed(IamKind::Role,view,role){
                self.chosen_roles.insert(role.id.as_str(),Some(view));
            }else{
                self.chosen_roles.insert(role.id.as_str(),None);
                fallback.push(role);
            }
        }
        let mut sources=fallback.into_iter().filter_map(|role|{
            let by_scope=g.entitlements_index.role_grants.get(&role.id)?;
            let bindings=by_scope.iter().flat_map(move |(scope,offsets)|
                offsets.iter().filter_map(move |&offset|{
                    let (kind,subject,_)=g.grant_order.get(scope)?.get(offset)?;
                    Some((scope.as_str(),kind.as_str(),subject.as_str()))
                }));
            Some((role,bindings))
        }).collect::<VecDeque<_>>();
        while !sources.is_empty(){
            let mut batch=Vec::new();
            for _ in 0..sources.len(){
                let (role,mut bindings)=sources.pop_front().unwrap();
                if self.chosen_roles[role.id.as_str()].is_some(){continue;}
                let size=(64-batch.len()).min(16);
                let mut exhausted=false;
                for _ in 0..size{
                    let Some((scope,kind,subject))=bindings.next()else{exhausted=true;break;};
                    batch.push((role,scope,kind,subject));
                }
                if !exhausted{sources.push_back((role,bindings));}
                if batch.len()==64{break;}
            }
            self.cover_many(batch.iter().map(|(_,scope,_,_)|*scope))?;
            let eligible:Vec<_>=batch.into_iter().filter(|(_,scope,_,_)|self.covered[scope]).collect();
            self.entries_allow_many(IamKind::Role,eligible.iter().map(|(role,scope,_,_)|(*scope,*role)))?;
            let mut checks=Vec::new();
            let mut unique=BTreeSet::new();
            let mut proofs=Vec::new();
            for (role,scope,kind,user) in eligible{
                if !self.entry_is_allowed(IamKind::Role,scope,role){continue;}
                let Some((subject,_,check))=self.subject_candidate(scope,kind,user)else{continue;};
                if unique.insert(subject){checks.push(Ok((subject,check)));}
                proofs.push((role.id.as_str(),scope,subject));
            }
            let allowed=read_batch::rows(g,self.actor,self.active,63,checks.into_iter()).collect::<R<BTreeSet<_>>>()?;
            // Each role's binding stream is ordered. Never let a later
            // role/subject proof, or a policy in another view, replace it.
            for (role,scope,subject) in proofs{
                if allowed.contains(&subject){
                    let chosen=self.chosen_roles.get_mut(role).unwrap();
                    if chosen.is_none(){*chosen=Some(scope);}
                }
            }
        }
        Ok(())
    }
    fn choose_role_view(&mut self,role:&'a Entry)->R<Option<&'a str>>{
        self.role_views(&[role])?;
        Ok(self.chosen_roles[role.id.as_str()])
    }
    fn can_see_policy(&mut self,policy:&'a Entry)->R<bool>{
        let view=self.entry_view(policy)?;
        if self.entry_allowed(IamKind::Policy,policy,view)?{return Ok(true);}
        Ok(!self.policy_roles(policy,"","",1)?.0.is_empty())
    }
    fn explicit_link_view(&self,parent:&Entry,kind:IamKind,action:&'static str,requested:&str)->R<&'a str>{
        let g=self.g;
        let base=g.scopes.get(self.base).ok_or_else(forbidden)?;
        let view=g.scopes.get(requested).ok_or_else(forbidden)?;
        if !g.contains(&base.id,&view.id)||!g.access(self.actor,&base.id)||!g.access(self.actor,&view.id)
            ||!g.can_reference(parent,&view.id){return Err(forbidden());}
        // No need to discover a default binding view when one was supplied.
        // Keep each permission independently required, in a single request.
        let mut checks=vec![read_batch::Check::workspace(g,base,"iam:ViewEntitlements")];
        if view.id!=base.id{
            checks.push(read_batch::Check::workspace(g,view,"iam:ViewEntitlements"));
        }
        checks.push(read_batch::Check::entry(g,&view.id,kind,parent));
        checks.push(read_batch::Check::workspace(g,view,action));
        let decisions=read_batch::visibility(g,self.actor,self.active,&checks.iter().collect::<Vec<_>>())?;
        if decisions.len()!=checks.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
        if !default_roles::check_outcome(&decisions)?{return Err(forbidden());}
        Ok(&view.id)
    }

    // Both callers authorize the named role, scope and collection first.
    // This only returns linked summaries, not policy documents.
    fn role_policies(&self,role:&'a str,view:&'a str,after:&str,term:&str,limit:usize)->(Vec<NamedEntry<'a>>,bool){
        let mut candidates=self.g.role_policies.get(role).into_iter()
            .flat_map(|links|links.range::<str,_>((Excluded(after),Unbounded)))
            .filter_map(|id|{
                let (entry,_)=self.g.policies.get(id)?;
                if !self.g.can_reference(entry,view){return None;}
                let data=named_entry(self.g,IamKind::Policy,entry)?;
                matches_entry(&data,term).then_some(data)
            });
        let out=candidates.by_ref().take(limit).collect();
        (out,candidates.next().is_some())
    }

    fn project_policy_roles(&self,policy:&Entry,after:&str,term:&str,limit:usize)->(Vec<NamedEntry<'a>>,bool){
        let mut candidates=self.g.entitlements_index.roles_of(&policy.id).into_iter()
            .flat_map(|links|links.range::<str,_>((Excluded(after),Unbounded))).filter_map(|id|{
                let role=self.g.roles.get(id)?;
                if !self.g.can_reference(role,self.base)||!self.g.can_reference(policy,&role.owner){return None;}
                let data=named_entry(self.g,IamKind::Role,role)?;
                matches_entry(&data,term).then_some(data)
            });
        let out=candidates.by_ref().take(limit).collect();
        (out,candidates.next().is_some())
    }

    // Check the selected policy and the role collection once per view.
    // Related roles are structural results, not individual GetRole requests.
    fn allow_policy_role_collections(&mut self,policy:&'a Entry,views:impl Iterator<Item=&'a str>)->R<()>{
        let g=self.g;
        let policy_id=policy.id.as_str();
        let missing=views.filter(|&view|!self.policy_role_collections.contains_key(&(policy_id,view)))
            .collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>();
        for chunk in missing.chunks(32){
            let mut checks=Vec::with_capacity(chunk.len()*2);
            let mut indexes=Vec::with_capacity(chunk.len());
            for &view in chunk{
                if !g.can_reference(policy,view){continue;}
                let key=entry_key(IamKind::Policy,view,policy);
                let policy_check=match self.readable_objects.get(&key){
                    Some(false)=>continue,
                    Some(true)=>None,
                    None=>{
                        let index=checks.len();
                        checks.push(read_batch::Check::entry(g,view,IamKind::Policy,policy));
                        Some(index)
                    }
                };
                let list_check=checks.len();
                checks.push(read_batch::Check::workspace(g,&g.scopes[view],"iam:ListRoles"));
                indexes.push((view,policy_check,list_check));
            }
            let decisions=read_batch::visibility(g,self.actor,self.active,&checks.iter().collect::<Vec<_>>())?;
            if decisions.len()!=checks.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
            for &view in chunk{self.policy_role_collections.insert((policy_id,view),false);}
            for (view,policy_check,list_check) in indexes{
                let can_read=if let Some(i)=policy_check{
                    let allow=default_roles::check_outcome(&decisions[i..=i])?;
                    self.readable_objects.insert(entry_key(IamKind::Policy,view,policy),allow);
                    allow
                }else{true};
                let can_list=default_roles::check_outcome(&decisions[list_check..=list_check])?;
                self.policy_role_collections.insert((policy_id,view),can_read&&can_list);
            }
        }
        Ok(())
    }

    fn policy_roles(&mut self,policy:&'a Entry,after:&str,term:&str,limit:usize)->R<(Vec<NamedEntry<'a>>,bool)>{
        let mut out=Vec::with_capacity(limit);
        let g=self.g;
        let Some(links)=g.entitlements_index.roles_of(&policy.id)else{return Ok((out,false));};
        let mut candidates=links.range::<str,_>((Excluded(after),Unbounded)).filter_map(|id|{
            let role=g.roles.get(id)?;
            g.can_reference(policy,&role.owner).then_some(role)
        });
        loop{
            let chunk:Vec<_>=candidates.by_ref().take((limit-out.len()+1).clamp(32,64)).collect();
            if chunk.is_empty(){return Ok((out,false));}
            let chosen=self.role_collection_views(&chunk)?;
            self.allow_policy_role_collections(policy,chosen.values().copied())?;
            for role in chunk{
                let Some(&view)=chosen.get(role.id.as_str())else{continue;};
                if !self.policy_role_collections[&(policy.id.as_str(),view)]{continue;}
                let Some(data)=named_entry(g,IamKind::Role,role)else{continue;};
                if !matches_entry(&data,term){continue;}
                if out.len()==limit{return Ok((out,true));}
                out.push(data);
            }
        }
    }
    fn grants(&self,after:&[String],term:&str,filter:Option<&str>,limit:usize)->R<(Vec<Value>,Option<Vec<String>>)>{
        let g=self.g;
        let resumed_all=after.first().is_some_and(|phase|phase=="1");
        let kind=&g.scopes[self.base].kind;
        let candidates=[(false,&g.grant_order),(true,&g.wildcard_order)].into_iter()
            .filter(|(all,_)|!resumed_all||*all)
            .flat_map(|(all,order)|{
                let after_scope=after.get(1).filter(|_|all==resumed_all).map(String::as_str).unwrap_or("");
                let scopes=grant_scopes(order,self.base,kind,g.catalog_index.projects_in(self.base),filter,after_scope);
                covered_grant_scopes(g,self.actor,self.active,self.base,scopes)
                    .flat_map(move |scope|read_batch::expand(scope,move |(target,rows)|{
                        let start=if target!=after_scope{Ok(0)}else if let [_,_,kind,subject,role]=after{
                            Ok(rows.partition_point(|(a,b,c)| (a,b,c)<=(kind,subject,role)))
                        }else{Err(bad("分页位置无效"))};
                        read_batch::expand(start,move|start|rows[start..].iter().filter_map(move |(kind,id,role_id)|{
                            let role=g.roles.get(role_id)?;
                            if !g.can_reference(role,target)||all&&!project_wildcard::eligible_role(role,target){
                                return None;
                            }
                            // Subject metadata must come from a binding valid
                            // in this scope. Keep suspended members inspectable.
                            if !grant_subject_in_scope(g,target,kind,id,all){return None;}
                            let subject=self.subject_metadata(kind,id)?;
                            let scope=scope_view(g,target)?;
                            let role=named_entry(g,IamKind::Role,role)?;
                            let key=(target,role_id.as_str());
                            if !(matches_entry(&role,term)||matches_scope(&scope,term)||matches_subject(&subject,term)
                                ||all&&matches_text("全部项目 *",term)||collection_policy_metadata(g,key,term).next().is_some()){
                                return None;
                            }
                            Some(Ok((key,scope,subject,role,all)))
                        }))
                    }))
            });
        let mut page=Vec::with_capacity(limit);
        let mut more=false;
        for row in candidates{
            let row=row?;
            if page.len()==limit{more=true;break;}
            page.push(row);
        }
        let last=if more{page.last().map(|(key,_,subject,_,all)|
            vec![if *all{"1".into()}else{"0".into()},key.0.into(),subject.kind.into(),subject.id.into(),key.1.into()])}else{None};
        let out=page.into_iter().map(|(key,scope,subject,role,all)|{
            let mut linked=collection_policy_metadata(g,key,"");
            let links=linked.by_ref().take(PREVIEW).collect::<Vec<_>>();
            json!({"all_projects":all,"scope":scope,"subject":subject,"role":role,"links":links,
                "more_links":linked.next().is_some(),"link_view":key.0})
        }).collect();
        Ok((out,last))
    }
    /// Choose views using collection coverage and structural references.
    /// This is separate from role_views, which still handles exact reads.
    fn role_collection_views(&mut self,roles:&[&'a Entry])->R<BTreeMap<&'a str,&'a str>>{
        let g=self.g;
        self.cover_many(roles.iter().map(|r|r.owner.as_str()))?;
        let mut chosen=BTreeMap::new();
        let mut fallback=Vec::new();
        for &role in roles{
            let owner=role.owner.as_str();
            if self.covered[owner]{
                chosen.insert(role.id.as_str(),owner);
            }else if g.can_reference(role,self.base){
                chosen.insert(role.id.as_str(),self.base);
            }else if role.reusable{
                fallback.push(role);
            }
        }
        // A reusable role whose owning account is excluded can still be
        // referenced by a valid grant in an independently covered child.
        let base=self.base;
        let mut sources=fallback.into_iter().filter_map(|role|{
            let by_scope=g.entitlements_index.subjects_of(&role.id)?;
            Some((role,by_scope.iter().filter_map(move|(scope,offsets)|{
                if !g.contains(base,scope)||!g.can_reference(role,scope){return None;}
                let grants=g.grant_order.get(scope)?;
                offsets.iter().filter_map(|&i|grants.get(i))
                    .any(|(kind,id,_)|grant_subject_in_scope(g,scope,kind,id,false))
                    .then_some(scope.as_str())
            })))
        }).collect::<VecDeque<_>>();
        while !sources.is_empty(){
            let mut batch=Vec::new();
            for _ in 0..sources.len(){
                let (role,mut views)=sources.pop_front().unwrap();
                if chosen.contains_key(role.id.as_str()){continue;}
                let available=(32-batch.len()).min(8);
                let found=views.by_ref().take(available).collect::<Vec<_>>();
                if found.len()==available{sources.push_back((role,views));}
                batch.extend(found.into_iter().map(|view|(role.id.as_str(),view)));
                if batch.len()==32{break;}
            }
            // Resolve only distinct scopes, never the candidate role IDs or
            // the user/group rows from the binding index.
            self.cover_many(batch.iter().map(|&(_,view)|view))?;
            for (role,view) in batch{
                if self.covered[view]{chosen.entry(role).or_insert(view);}
            }
        }
        Ok(chosen)
    }
    fn roles(&mut self,after:&[String],term:&str,filter:Option<&str>,limit:usize)->R<(Vec<Value>,Option<Vec<String>>)>{
        let g=self.g;
        let base=self.base;
        let after_owner=after.first().map(String::as_str).unwrap_or("");
        let mut candidates=g.catalog_index.role_owners().range::<str,_>((Included(after_owner),Unbounded))
            .filter(|(owner,_)|filter.is_none_or(|scope|scope==owner.as_str())
                &&(g.contains(base,owner)||g.contains(owner,base))).flat_map(|(owner,ids)|{
                let after_id=if owner==after_owner{after.get(1).map(String::as_str).unwrap_or("")}else{""};
                ids.range::<str,_>((Excluded(after_id),Unbounded)).filter_map(move|id|{
                    let role=g.roles.get(id)?;
                    Some((role,named_entry(g,IamKind::Role,role)?))
                })
            });
        let mut page=Vec::new();
        let mut more=false;
        while !more{
            let chunk:Vec<_>=candidates.by_ref().take((limit-page.len()+9).clamp(16,32)).collect();
            if chunk.is_empty(){break;}
            let views=self.role_collection_views(&chunk.iter().map(|(role,_)|*role).collect::<Vec<_>>())?;
            for (role,data) in chunk{
                let Some(&view)=views.get(role.id.as_str())else{continue;};
                let key=(view,role.id.as_str());
                if !matches_entry(&data,term)&&collection_policy_metadata(g,key,term).next().is_none(){
                    continue;
                }
                if page.len()==limit{more=true;break;}
                page.push((key,data));
            }
        }
        let last=if more{page.last().map(|(key,data)|vec![data.scope.id.into(),key.1.into()])}else{None};
        let out=page.into_iter().map(|(key,data)|{
            let mut linked=collection_policy_metadata(g,key,"");
            let links=linked.by_ref().take(PREVIEW).collect::<Vec<_>>();
            let mut row=json!(data);
            row["links"]=json!(links);
            row["more_links"]=json!(linked.next().is_some());
            row["link_view"]=json!(key.0);
            row
        }).collect();
        Ok((out,last))
    }
    // Advance each policy's ordered inverse-link stream only as far as needed.
    // Qualification (visibility AND search) does not require filling previews.
    fn advance_policy_links(&mut self,rows:&mut [PolicyRow<'a>],term:&str,previews:bool)->R<()>{
        if self.g.scopes[self.base].kind=="project"{
            if rows.is_empty()||!self.project_role_list{return Ok(());}
            let base=self.base;
            // Scope coverage admits policy metadata. The project role
            // collection gate controls its linked-role summaries.
            for row in rows{
                if !self.g.can_reference(row.policy,base){continue;}
                row.visible=true;
                if previews{
                    row.preview=self.project_policy_roles(row.policy,"","",PREVIEW+1).0;
                }else if !row.matched{
                    row.matched=!self.project_policy_roles(row.policy,"",term,1).0.is_empty();
                }
            }
            return Ok(());
        }
        let g=self.g;
        let mut pending=(0..rows.len()).collect::<VecDeque<_>>();
        while !pending.is_empty(){
            let mut batch=Vec::new();
            for _ in 0..pending.len(){
                let slot=pending.pop_front().unwrap();
                let row=&mut rows[slot];
                if (previews&&row.preview.len()>PREVIEW)||(!previews&&row.visible&&row.matched){continue;}
                // Reuse the scope cache for links; search matching happens
                // after a role's effective collection view is established.
                let search_only=!previews&&!row.matched;
                let stream=if search_only{&mut row.search}else{&mut row.remaining};
                let Some(roles)=stream.as_mut()else{continue;};
                let mut exhausted=false;
                // Search can cross many scopes. Group that work by scope in
                // larger batches without expanding the bounded preview.
                let stream_limit=if search_only{32}else{PREVIEW+1};
                for _ in 0..(64-batch.len()).min(stream_limit){
                    let Some((role,data))=roles.find_map(|id|{
                        let role=g.roles.get(id)?;
                        if !g.can_reference(row.policy,&role.owner){return None;}
                        Some((role,named_entry(g,IamKind::Role,role)?))
                    })else{exhausted=true;break;};
                    batch.push((slot,role,data,search_only));
                }
                if exhausted{*stream=None;}else{pending.push_back(slot);}
                if batch.len()==64{break;}
            }
            let views=self.role_collection_views(&batch.iter().map(|(_,role,_,_)|*role).collect::<Vec<_>>())?;
            for (slot,role,data,search_only) in batch{
                let Some(&view)=views.get(role.id.as_str())else{continue;};
                let row=&mut rows[slot];
                if !g.can_reference(row.policy,view){continue;}
                row.visible=true;
                row.matched|=search_only&&matches_entry(&data,term);
                if !search_only&&row.preview.len()<=PREVIEW{row.preview.push(data);}
            }
        }
        Ok(())
    }
    fn policies(&mut self,after:&[String],term:&str,filter:Option<&str>,limit:usize)->R<(Vec<Value>,Option<Vec<String>>)>{
        let g=self.g;
        let base=self.base;
        let after_owner=after.first().map(String::as_str).unwrap_or("");
        let mut candidates=g.catalog_index.policy_owners().range::<str,_>((Included(after_owner),Unbounded))
            .filter(|(owner,_)|filter.is_none_or(|scope|scope==owner.as_str())
                &&(g.contains(base,owner)||g.contains(owner,base))).flat_map(|(owner,ids)|{
                let after_id=if owner==after_owner{after.get(1).map(String::as_str).unwrap_or("")}else{""};
                ids.range::<str,_>((Excluded(after_id),Unbounded)).filter_map(move|id|{
                    let (policy,_)=g.policies.get(id)?;
                    Some((policy,named_entry(g,IamKind::Policy,policy)?))
                })
            });
        let mut page=Vec::new();
        let mut more=false;
        while !more{
            let chunk:Vec<_>=candidates.by_ref().take((limit-page.len()+9).clamp(24,32)).collect();
            if chunk.is_empty(){break;}
            let chunk:Vec<_>=chunk.into_iter().map(|(p,data)|{
                let matched=matches_entry(&data,term);
                (p,data,matched)
            }).collect();
            self.cover_many(chunk.iter().map(|(p,_,_)|p.owner.as_str()))?;
            let mut rows:Vec<_>=chunk.into_iter().map(|(policy,data,matched)|{
                let remaining=g.entitlements_index.roles_of(&policy.id).map(BTreeSet::iter);
                let visible=self.covered[policy.owner.as_str()]||g.can_reference(policy,base);
                PolicyRow{policy,matched,data,search:if matched{None}else{remaining.clone()},remaining,
                    visible,preview:Vec::new()}
            }).collect();
            self.advance_policy_links(&mut rows,term,false)?;
            for row in rows{
                if !row.visible||!row.matched{continue;}
                if page.len()==limit{more=true;break;}
                page.push(row);
            }
        }
        let last=if more{page.last().map(|row|vec![row.policy.owner.clone(),row.policy.id.clone()])}else{None};
        self.advance_policy_links(&mut page,term,true)?;
        let out=page.into_iter().map(|row|{
            let mut data=json!(row.data);
            data["links"]=json!(&row.preview[..row.preview.len().min(PREVIEW)]);
            data["more_links"]=json!(row.preview.len()>PREVIEW);
            data
        }).collect();
        Ok((out,last))
    }
}

const PREVIEW:usize=3;
fn matches_text(value:&str,term:&str)->bool{term.is_empty()||value.to_lowercase().contains(term)}
fn matches_scope(s:&ScopeView,term:&str)->bool{
    [s.id,s.name,&s.label,match s.kind{"system"=>"系统级","account"=>"账号级",_=>"项目级"}]
        .iter().any(|v|matches_text(v,term))
}
fn matches_entry(row:&NamedEntry,term:&str)->bool{
    matches_text(row.id,term)||matches_text(row.name,term)||row.arn.as_deref().is_some_and(|v|matches_text(v,term))
        ||matches_scope(&row.scope,term)
}
fn matches_subject(row:&Subject,term:&str)->bool{
    [Some(row.id),Some(row.name),row.username,row.arn.as_deref(),Some(if row.kind=="group"{"用户组授权"}else{"直接授权"})]
        .into_iter().flatten().any(|v|matches_text(v,term))||row.scope.as_ref().is_some_and(|s|matches_scope(s,term))
}

pub(in crate::policy_control::scoped) fn load_page(g:&Graph,actor:&str,q:Query)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256
        ||q.target.as_ref().is_some_and(|id|id.len()>200)
        ||q.filter_scope.as_ref().is_some_and(|id|id.len()>140)
        ||q.link_view.as_ref().is_some_and(|id|id.len()>140){return Err(bad("分页或搜索参数无效"));}
    let scope=scope_view(g,&q.scope).ok_or_else(forbidden)?;
    let active=q.active_role.as_ref();
    if let Some(role)=active{g.selected_at(actor,role,scope.id)?;}
    let mut viewer=Viewer{g,actor,active,base:scope.id,covered:BTreeMap::new(),project_role_list:false,policy_role_collections:BTreeMap::new(),chosen_roles:BTreeMap::new(),readable_objects:BTreeMap::new()};
    let project_inverse=matches!(q.tab,Tab::PolicyRoles)&&scope.kind=="project";
    let explicit=matches!(q.tab,Tab::RolePolicies)&&q.link_view.is_some()||project_inverse;
    if matches!(q.tab,Tab::PolicyRoles)&&q.link_view.as_ref().is_some_and(|view|!project_inverse||view!=scope.id){
        return Err(forbidden());
    }
    if matches!(q.tab,Tab::Policies)&&scope.kind=="project"{
        if !g.access(actor,scope.id){return Err(forbidden());}
        let view=&g.scopes[scope.id];
        // The policy collection and optional linked-role previews are two
        // independent decisions for the same scope, in one request.
        let checks=[
            read_batch::Check::workspace(g,view,"iam:ViewEntitlements"),
            read_batch::Check::workspace(g,view,"iam:ListRoles"),
        ];
        let decisions=read_batch::visibility(g,actor,active,&checks.iter().collect::<Vec<_>>())?;
        if decisions.len()!=checks.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
        if !default_roles::check_outcome(&decisions[..1])?{return Err(forbidden());}
        viewer.covered.insert(scope.id,true);
        viewer.project_role_list=default_roles::check_outcome(&decisions[1..])?;
    }else if !explicit&&!viewer.covered(scope.id)?{return Err(forbidden());}
    let term=q.query.trim().to_lowercase();
    let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(&json!([actor,q.scope,q.tab,&term,q.filter_scope,q.target,q.link_view,active.map(|a|[&a.account,&a.role])]))
        .map_err(|_|bad("分页参数无效"))?);
    let key_width=match q.tab{Tab::Grants=>5,Tab::Roles|Tab::Policies=>2,_=>1};
    let after=q.cursor.as_deref().map(|raw|->R<Vec<String>>{
        if raw.len()>4096{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (ctx,parts):(String,Vec<String>)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if ctx!=context||parts.len()!=key_width||matches!(q.tab,Tab::Grants)&&!matches!(parts[0].as_str(),"0"|"1")||parts.iter().any(|s|s.is_empty()||s.len()>200){
            return Err(bad("分页位置无效"));
        }
        Ok(parts)
    }).transpose()?.unwrap_or_default();
    let id_after=after.first().map(String::as_str).unwrap_or("");
    let filter=q.filter_scope.as_deref();
    let (items,last)=match q.tab {
        Tab::Grants=>viewer.grants(&after,&term,filter,q.limit)?,
        Tab::Roles=>viewer.roles(&after,&term,filter,q.limit)?,
        Tab::Policies=>viewer.policies(&after,&term,filter,q.limit)?,
        Tab::RolePolicies|Tab::PolicyRoles=>{
            let target=q.target.as_deref().ok_or_else(||bad("关联对象无效"))?;
            let (rows,more)=if matches!(q.tab,Tab::RolePolicies){
                let role=g.roles.get(target).ok_or_else(forbidden)?;
                let view=if let Some(link_view)=q.link_view.as_deref(){
                    viewer.explicit_link_view(role,IamKind::Role,"iam:ListPolicies",link_view)?
                }else{
                    let chosen=viewer.choose_role_view(role)?.ok_or_else(forbidden)?;
                    if !read_batch::collection_scope(g,actor,active,&g.scopes[chosen],"iam:ListPolicies")?{
                        return Err(forbidden());
                    }
                    chosen
                };
                viewer.role_policies(&role.id,view,id_after,&term,q.limit)
            }else{
                let (policy,_)=g.policies.get(target).ok_or_else(forbidden)?;
                if project_inverse{
                    viewer.explicit_link_view(policy,IamKind::Policy,"iam:ListRoles",scope.id)?;
                    viewer.project_policy_roles(policy,id_after,&term,q.limit)
                }else{
                    if !viewer.can_see_policy(policy)?{return Err(forbidden());}
                    viewer.policy_roles(policy,id_after,&term,q.limit)?
                }
            };
            let last=if more{rows.last().map(|r|vec![r.id.to_owned()])}else{None};
            (rows.into_iter().map(|r|json!(r)).collect(),last)
        }
    };
    let cursor=last.map(|k|serde_json::to_vec(&(&context,k)).map(|v|URL_SAFE_NO_PAD.encode(v))).transpose()
        .map_err(|_|bad("分页位置无效"))?;
    Ok(json!({"revision":g.revision,"scope":scope,"items":items,"next_cursor":cursor}))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_scope_seek_skips_unrelated_scopes_and_preserves_order() {
        let mut all:BTreeMap<String,GrantRows>=(0..5_000)
            .flat_map(|i|[(format!("a/early-{i:04}"),vec![]),(format!("z/late-{i:04}"),vec![])])
            .collect();
        for id in ["m/target","m/target/project-a","m/target/project-b"]{
            all.insert(id.into(),vec![]);
        }
        // A project with no binding is skipped without treating it as a
        // visible scope. The grant map is not the authorization source.
        let children=["m/target/project-a","m/target/project-b","m/target/project-c"]
            .into_iter().map(str::to_owned).collect::<BTreeSet<_>>();
        let base="m/target";
        let scan=|kind,filter,after|grant_scopes(&all,base,kind,Some(&children),filter,after)
            .map(|(id,_)|id.as_str()).collect::<Vec<_>>();
        assert_eq!(all.range::<str,_>((Included(""),Unbounded)).count(),10_003);
        assert_eq!(scan("account",Some("m/target/project-b"),""),["m/target/project-b"]);
        assert_eq!(scan("account",None,""),[base,"m/target/project-a","m/target/project-b"]);
        assert_eq!(scan("account",None,"m/target/project-b"),["m/target/project-b"]);
        assert!(scan("account",Some("m/target/project-a"),"m/target/project-b").is_empty());
        assert!(scan("account",Some("missing"),"").is_empty());
        assert_eq!(scan("project",None,""),[base]);
        assert_eq!(scan("system",None,"").len(),all.len());
    }
}
