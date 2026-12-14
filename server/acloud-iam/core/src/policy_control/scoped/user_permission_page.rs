//! User details: independently page role grants, groups and a grant's policies.
//! A grant key identifies a possible relation, not authorization to read it.
use super::*;
use std::collections::VecDeque;
use std::ops::Bound::{Excluded,Included,Unbounded};

#[derive(Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
enum Collection{Roles,Groups,Policies,Policy}

#[derive(Clone,Copy,Debug,PartialEq,Eq,PartialOrd,Ord,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
enum Source{User,Group}
impl Source{
    fn as_str(self)->&'static str{match self{Self::User=>"user",Self::Group=>"group"}}
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantKey{source:Source,source_id:String,role:String,scope:String,#[serde(default,skip_serializing_if="is_false")] all_projects:bool}

fn is_false(value:&bool)->bool{!*value}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query{
    user:String,
    scope:String,
    collection:Collection,
    #[serde(default)]
    all_projects:bool,
    #[serde(default)]
    query:String,
    source:Option<Source>,
    grant_scope:Option<String>,
    grant:Option<GrantKey>,
    policy:Option<String>,
    limit:Option<usize>,
    cursor:Option<String>,
    active_role:Option<ActiveRole>,
}

#[derive(Serialize,Deserialize)]
enum Position{Role(GrantKey),Group(String),Policy(String)}

struct View<'a> {
    graph:&'a Graph,
    viewer:&'a str,
    actor:&'a str,
    user:&'a User,
    request:&'a Query,
    ancestors:Vec<&'a str>,
    projects:BTreeSet<&'a str>,
    context:String,
}

struct RoleRow<'a,'t>{
    source:Source,
    source_id:&'a str,
    bound:&'a str,
    all_projects:bool,
    role:&'a Entry,
    group:Option<&'a Entry>,
    missing:Vec<&'t String>,
}

fn folded(s:&str)->String{
    icu_normalizer::ComposingNormalizerBorrowed::new_nfkc().normalize(s).to_lowercase()
}
fn terms(query:&str)->Vec<String>{
    folded(query).split_whitespace().map(str::to_owned).collect()
}
fn contains(tokens:&[String],fields:&[&str])->bool{
    if tokens.is_empty(){return true;}
    let name=folded(&fields.join(" "));
    tokens.iter().all(|t|name.contains(t))
}
fn valid_id(s:&str)->bool{!s.is_empty()&&s.len()<=256&&!s.chars().any(char::is_control)}

impl<'a> View<'a> {
    fn new(graph:&'a Graph,viewer:&'a str,q:&'a Query)->R<Self>{
        let scope=q.scope.as_str();
        if !graph.scopes.contains_key(scope)||!graph.access(viewer,scope){return Err(forbidden());}
        let actor=graph.user_id(&q.user).ok_or_else(forbidden)?;
        if q.all_projects&&(graph.scopes[scope].kind!="account"||!matches!(q.collection,Collection::Roles|Collection::Groups)){
            return Err(bad("全部项目筛选仅适用于账号角色或用户组列表"));
        }
        let active=q.active_role.as_ref();
        if let Some(selected)=active{graph.selected_at(viewer,selected,scope)?;}
        let arn=graph.user_arn(actor);
        if actor==viewer{
            default_roles::require_self(graph,viewer,"iam:ViewOwnPermissions")?;
        }else{
            default_roles::require(graph,viewer,scope,"iam:ViewMemberPermissions",arn.clone(),active)?;
            if !graph.iam_read_checked(viewer,scope,active,IamKind::User,arn.as_deref())?{
                return Err(forbidden());
            }
        }
        let user=graph.users.get(actor).ok_or_else(not_found)?;
        let mut projects=BTreeSet::new();
        if q.all_projects{
            let membership=graph.user_groups.get(actor);
            let target_allowed=|bound:&str|graph.scopes.get(bound).is_some_and(|p|p.kind=="project"&&p.parent==scope)
                &&q.grant_scope.as_deref().is_none_or(|s|s==bound)
                &&graph.access(viewer,bound)&&graph.member_scope_for_inspection(viewer,actor,bound);
            // Check only the target user's actual group owners, not every project.
            // A project group without any attached role still counts as membership.
            let targets:BTreeSet<&str>=if q.collection==Collection::Groups{
                membership.into_iter().flatten().filter_map(|id|graph.groups.get(id))
                    .map(|group|group.owner.as_str()).filter(|bound|target_allowed(bound)).collect()
            }else{
                let groups=membership.into_iter().flatten().map(|id|("group",id.as_str()));
                std::iter::once(("user",actor)).chain(groups)
                    .flat_map(|(kind,id)|graph.grants.get(&(kind.to_owned(),id.to_owned())).into_iter().flatten())
                    .map(|(_,bound)|bound.as_str()).filter(|bound|target_allowed(bound)).collect()
            };
            let targets:Vec<_>=targets.into_iter().collect();
            for batch in targets.chunks(16){
                let checks:Vec<_>=batch.iter().flat_map(|&target|{
                    let project=&graph.scopes[target];
                    let metadata=read_batch::Check::one(target,IamKind::Project,graph.scope_arn(project));
                    std::iter::once(metadata).chain((actor!=viewer).then(||[
                        read_batch::Check::target(target,"iam:ViewMemberPermissions",arn.clone()),
                        read_batch::Check::one(target,IamKind::User,arn.clone()),
                    ]).into_iter().flatten())
                }).collect();
                let verdicts=read_batch::visibility(graph,viewer,active,&checks.iter().collect::<Vec<_>>())?;
                let count=if actor==viewer{1}else{3};
                if verdicts.len()!=batch.len()*count{
                    return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));
                }
                for (&project,results) in batch.iter().zip(verdicts.chunks_exact(count)){
                    if results.iter().all(|d|*d==Decision::Allow){projects.insert(project);}
                    else if results.iter().any(|d|!matches!(d,Decision::Allow|Decision::ExplicitDeny|Decision::ImplicitDeny)){
                        return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定"));
                    }
                }
            }
        }
        if !graph.member_scope_for_inspection(viewer,actor,scope)&&projects.is_empty(){return Err(forbidden());}
        let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(&json!([
            viewer,actor,scope,q.collection,q.all_projects,terms(&q.query),q.source,q.grant_scope,q.grant,
            q.active_role.as_ref().map(|r|[&r.account,&r.role]),
        ])).map_err(|_|bad("分页参数无效"))?);
        Ok(Self{graph,viewer,actor,user,request:q,ancestors:graph.ancestry(scope),projects,context})
    }

    fn resume(&self)->R<Option<Position>>{
        let Some(cursor)=&self.request.cursor else{return Ok(None);};
        let invalid=||bad("分页位置无效");
        if cursor.len()>4096{return Err(invalid());}
        let bytes=URL_SAFE_NO_PAD.decode(cursor).map_err(|_|invalid())?;
        let (hash,key):(String,Position)=serde_json::from_slice(&bytes).map_err(|_|invalid())?;
        if hash!=self.context{return Err(invalid());}
        Ok(Some(key))
    }

    fn output(&self,items:Vec<Value>,next:Option<Position>)->R<Value>{
        let cursor=next.map(|key|->R<String>{
            Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&self.context,key)).map_err(|_|bad("分页位置无效"))?))
        }).transpose()?;
        Ok(json!({"revision":self.graph.revision,"user":{"id":self.actor,"name":self.user.name,"suspended":self.graph.account_disabled(self.actor,&self.request.scope)},
            "scope":self.request.scope,"items":items,"next_cursor":cursor}))
    }

    fn read_entry(&self,kind:IamKind,e:&Entry)->R<bool>{
        Ok(self.graph.can_reference(e,&self.request.scope)
            &&self.graph.iam_entry_refs_read_checked(self.viewer,&self.request.scope,self.request.active_role.as_ref(),kind,e)?)
    }

    fn group_structural(&self,id:&str)->Option<&'a Entry>{
        self.graph.groups.get(id).filter(|group|self.ancestors.contains(&group.owner.as_str())
            &&self.graph.member_scope_for_inspection(self.viewer,self.actor,&group.owner))
    }

    fn read_group(&self,group:&Entry)->R<bool>{
        self.graph.iam_entry_refs_read_checked(self.viewer,&self.request.scope,self.request.active_role.as_ref(),IamKind::Group,group)
    }

    fn role_view(&self,bound:&'a str)->&'a str{
        if self.projects.contains(bound){bound}else{&self.request.scope}
    }

    fn valid_scope(&self,target:&str)->bool{
        (self.ancestors.contains(&target)||self.projects.contains(target))&&self.graph.member_scope_for_inspection(self.viewer,self.actor,target)
    }

    fn role_allowed(&self,role:&str,scope:&str)->Option<&'a Entry>{
        if !self.valid_scope(scope)||(self.actor==self.viewer&&self.request.active_role.as_ref().is_some_and(|sel|sel.role!=role)){return None;}
        self.graph.roles.get(role)
    }

    fn grants(&self,source:Source,id:&str)->&'a [(String,String)]{
        self.graph.grants.get(&(source.as_str().to_owned(),id.to_owned())).map(Vec::as_slice).unwrap_or_default()
    }

    fn grant_json(&self,key:&GrantKey,role:&Entry,group:Option<&Entry>)->Value{
        json!({"grant":key,"source":key.source,"source_name":group.map_or(self.user.name.as_str(),|e|e.name.as_str()),
            "role":role.id,"role_name":role.name,
            "scope":key.scope,"scope_name":self.graph.scopes[&key.scope].name,"scope_kind":self.graph.scopes[&key.scope].kind,
            "all_projects":key.all_projects})
    }

    fn policy_links(&self,role:&str)->Option<&'a BTreeSet<String>>{self.graph.role_policies.get(role)}

    fn unmatched<'t>(&self,tokens:&'t [String],role:&Entry,bound:&str,group:Option<&Entry>)->Vec<&'t String>{
        if tokens.is_empty(){return Vec::new();}
        let scope_name=self.graph.scopes[bound].name.as_str();
        let base=folded(&[role.name.as_str(),role.id.as_str(),group.map_or(self.user.name.as_str(),|e|e.name.as_str()),
            scope_name,bound].join(" "));
        tokens.iter().filter(|t|!base.contains(t.as_str())).collect()
    }

    fn may_match(&self,mut missing:Vec<&String>,role:&Entry)->bool{
        if missing.is_empty(){return true;}
        // Cheap negative screen only: skip provably nonmatching rows before
        // remote checks. Positive matching runs again against visible policies.
        for id in self.policy_links(&role.id).into_iter().flatten(){
            if let Some((p,_))=self.graph.policies.get(id){
                let label=folded(&[p.name.as_str(),id.as_str()].join(" "));
                missing.retain(|t|!label.contains(t.as_str()));
                if missing.is_empty(){return true;}
            }
        }
        false
    }

    // Cache only inside one immutable graph, viewer, workspace and active role.
    // Distinct bindings still keep their own labels, search tokens and cursor.
    fn allow_entries(&self,kind:IamKind,entries:impl IntoIterator<Item=(&'a str,&'a Entry)>,
        cache:&mut BTreeMap<(&'a str,&'a str),bool>)->R<()>{
        if cache.len()>=4096{cache.clear();}
        let mut unknown=BTreeMap::new();
        for (view,e) in entries{
            let key=(view,e.id.as_str());
            if !cache.contains_key(&key){unknown.insert(key,e);}
        }
        let checks=unknown.iter().map(|(&key,&e)|
            Ok((key,read_batch::Check::entry(self.graph,key.0,kind,e))));
        let visible=read_batch::rows(self.graph,self.viewer,self.request.active_role.as_ref(),63,checks)
            .collect::<R<BTreeSet<_>>>()?;
        cache.extend(unknown.keys().map(|&key|(key,visible.contains(&key))));
        Ok(())
    }

    fn search_role_links(&self,rows:&mut [RoleRow<'a,'_>],cache:&mut BTreeMap<(&'a str,&'a str),bool>)->R<()>{
        let mut queue=rows.iter().enumerate().filter_map(|(i,row)|{
            (!row.missing.is_empty()).then(||self.policy_links(&row.role.id).map(|ids|(i,ids.iter()))).flatten()
        }).collect::<VecDeque<_>>();
        while !queue.is_empty(){
            let mut batch=Vec::new();
            for _ in 0..queue.len(){
                let (i,mut links)=queue.pop_front().unwrap();
                let row=&rows[i];
                let view=self.role_view(row.bound);
                if row.missing.is_empty(){continue;}
                let mut done=false;
                for _ in 0..(64-batch.len()).min(8){
                    let next=links.find_map(|id|{
                        let (policy,_)=self.graph.policies.get(id)?;
                        let label=folded(&[policy.name.as_str(),id.as_str()].join(" "));
                        (!cache.get(&(view,id.as_str())).is_some_and(|allowed|!*allowed)
                            &&row.missing.iter().any(|token|label.contains(token.as_str()))
                            &&self.graph.can_reference(policy,view)).then_some((policy,label))
                    });
                    let Some((policy,label))=next else {done=true;break;};
                    batch.push((i,view,policy,label));
                }
                if !done{queue.push_back((i,links));}
                if batch.len()==64{break;}
            }
            self.allow_entries(IamKind::Policy,batch.iter().map(|(_,v,p,_)|(*v,*p)),cache)?;
            for (i,view,policy,label) in batch{
                if cache[&(view,policy.id.as_str())]{rows[i].missing.retain(|token|!label.contains(token.as_str()));}
            }
        }
        Ok(())
    }

    fn roles(&self,limit:usize)->R<Value>{
        let after=match self.resume()?{
            None=>None,
            Some(Position::Role(k)) if valid_id(&k.source_id)&&valid_id(&k.role)&&valid_id(&k.scope)=>Some(k),
            _=>return Err(bad("分页位置无效")),
        };
        let q=self.request;
        let tokens=terms(&q.query);
        let group_start=after.as_ref().filter(|key|key.source==Source::Group)
            .map(|key|Included(key.source_id.as_str())).unwrap_or(Unbounded);
        let groups=(q.source!=Some(Source::User)).then(||self.graph.user_groups.get(self.actor)).flatten().into_iter()
            .flat_map(|groups|groups.range::<str,_>((group_start,Unbounded))).map(|id|(Source::Group,id.as_str()));
        let sources=std::iter::once((Source::User,self.actor)).chain(groups);
        let after=after.as_ref();
        let tokens=&tokens;
        let mut candidates=sources.flat_map(|(kind,id)|{
            let eligible=q.source.is_none_or(|source|source==kind)&&after.is_none_or(|k|kind>=k.source);
            let rows=if eligible{self.grants(kind,id)}else{&[]};
            let offset=after.filter(|k|k.source==kind&&k.source_id==id);
            let start=offset.map_or(0,|k|if k.all_projects{rows.len()}else{
                rows.partition_point(|(role,scope)|(role,scope)<=(&k.role,&k.scope))
            });
            let wildcard=eligible.then(||self.graph.project_wildcards.get(&(kind.as_str().into(),id.into()))).flatten();
            let ordinary=rows[start..].iter().map(|(role,bound)|(role,bound,false));
            let all=wildcard.into_iter().flatten()
                .filter(move |(bound,role)|offset.is_none_or(|k|!k.all_projects||(bound,role)>(&k.scope,&k.role)))
                .map(|(bound,role)|(role,bound,true));
            ordinary.chain(all).filter_map(move |(role,bound,all_projects)|{
                if q.grant_scope.as_ref().is_some_and(|s|s!=bound){return None;}
                let role=self.role_allowed(role,bound)?;
                let view=self.role_view(bound);
                let group=if kind==Source::Group{
                    Some(self.graph.groups.get(id).filter(|group|self.graph.contains(&group.owner,view)
                        &&self.graph.member_scope_for_inspection(self.viewer,self.actor,&group.owner))?)
                }else{None};
                let missing=self.unmatched(tokens,role,bound,group);
                if !self.may_match(missing.clone(),role)||!self.graph.can_reference(role,view){return None;}
                Some(RoleRow{source:kind,source_id:id,bound,all_projects,role,group,missing})
            })
        });
        let mut items=Vec::with_capacity(limit);
        let mut last=None;
        let mut next=None;
        let (mut group_reads,mut role_reads,mut policy_reads)=(BTreeMap::new(),BTreeMap::new(),BTreeMap::new());
        'page:loop{
            let mut batch:Vec<_>=candidates.by_ref().take((limit-items.len()+1).clamp(16,64)).collect();
            if batch.is_empty(){break;}
            self.allow_entries(IamKind::Group,batch.iter().filter_map(|row|row.group.map(|group|(self.role_view(row.bound),group))),&mut group_reads)?;
            batch.retain(|row|row.group.is_none_or(|group|group_reads[&(self.role_view(row.bound),group.id.as_str())]));
            self.allow_entries(IamKind::Role,batch.iter().map(|row|(self.role_view(row.bound),row.role)),&mut role_reads)?;
            batch.retain(|row|role_reads[&(self.role_view(row.bound),row.role.id.as_str())]);
            self.search_role_links(&mut batch,&mut policy_reads)?;
            for row in batch{
                if !row.missing.is_empty(){continue;}
                if items.len()==limit{
                    next=last.take().map(Position::Role);
                    break 'page;
                }
                let key=GrantKey{source:row.source,source_id:row.source_id.to_owned(),role:row.role.id.clone(),scope:row.bound.to_owned(),all_projects:row.all_projects};
                items.push(self.grant_json(&key,row.role,row.group));
                last=Some(key);
            }
        }
        let mut keys=Vec::with_capacity(items.len());
        for row in &items{
            let target=row["scope"].as_str().ok_or_else(not_found)?;
            // Do not turn an inherited display row into a mutation on an
            // ancestor. Use that workspace's own page to manage its binding.
            let local=target==q.scope||self.projects.contains(target);
            let eligible=local&&row["source"]=="user";
            keys.push(if eligible{Some((target,row["role"].as_str().ok_or_else(not_found)?,
                row["all_projects"]==true))}else{None});
        }
        let allowed=default_roles::revoke_permissions(self.graph,self.viewer,q.active_role.as_ref(),
            keys.iter().flatten().copied())?;
        let values=keys.iter().map(|key|key.is_some_and(|key|allowed[&key])).collect::<Vec<_>>();
        for (row,value) in items.iter_mut().zip(values){row["can_revoke"]=json!(value);}
        let mut response=self.output(items,next)?;
        let mut choices=Vec::new();
        for target in &self.ancestors{
            let scope=&self.graph.scopes[*target];
            if !self.graph.access(self.viewer,target){continue;}
            let visible=if *target=="system"{true}else{
                let kind=if scope.kind=="project"{IamKind::Project}else{IamKind::Account};
                self.graph.iam_read_checked(self.viewer,target,self.request.active_role.as_ref(),kind,self.graph.scope_arn(scope).as_deref())?
            };
            if visible{choices.push(json!({"value":target,"label":scope.name,"kind":scope.kind}));}
        }
        response["scope_choices"]=json!(choices);
        Ok(response)
    }

    fn groups(&self,limit:usize)->R<Value>{
        let after=match self.resume()?{
            None=>None,
            Some(Position::Group(id)) if valid_id(&id)=>Some(id),
            _=>return Err(bad("分页位置无效")),
        };
        let graph=self.graph;
        let active=self.request.active_role.as_ref();
        let scope=&graph.scopes[&self.request.scope];
        let local=read_batch::collection_scope(graph,self.viewer,active,scope,"iam:ListGroups")?;
        let child_lists=read_batch::collection_owners(graph,self.viewer,active,limit,"iam:ListGroups",
            self.projects.iter().map(|&id|(id,Some(&graph.scopes[id])))).collect::<R<BTreeSet<_>>>()?;
        if !local&&child_lists.is_empty(){return Err(forbidden());}
        let tokens=terms(&self.request.query);
        let mut items=Vec::with_capacity(limit);
        let mut last=None;
        let mut next=None;
        if let Some(groups)=self.graph.user_groups.get(self.actor){
            let bound=after.as_deref().map(Excluded).unwrap_or(Unbounded);
            let candidates=groups.range::<str,_>((bound,Unbounded)).filter_map(|id|{
                let group=self.graph.groups.get(id)?;
                let child=self.projects.contains(group.owner.as_str());
                if child{
                    if !child_lists.contains(group.owner.as_str()){return None;}
                }else if !local||self.group_structural(id).is_none(){
                    return None;
                }
                let owner_name=if child{self.graph.scopes[&group.owner].name.as_str()}else{""};
                contains(&tokens,&[&group.name,&group.id,&group.owner,owner_name]).then(||
                    (id,group,child))
            });
            for (id,group,child) in candidates{
                if items.len()==limit{next=last.take().map(Position::Group);break;}
                let owner=&self.graph.scopes[&group.owner];
                let owner_name=if child||self.graph.members.get(self.actor).is_some_and(|m|m.contains_key(&group.owner)){
                    &owner.name
                }else{&group.owner};
                items.push(json!({"id":id,"name":group.name,"owner":group.owner,"owner_name":owner_name,"owner_kind":owner.kind}));
                last=Some(id.clone());
            }
        }
        self.output(items,next)
    }

    fn read_grant(&self,key:&GrantKey)->R<(&'a Entry,Option<&'a Entry>)>{
        let Some(role)=self.role_allowed(&key.role,&key.scope) else{return Err(forbidden());};
        let group=match key.source {
            Source::User if key.source_id==self.actor=>None,
            Source::Group if self.graph.user_groups.get(self.actor).is_some_and(|groups|groups.contains(&key.source_id))=>{
                let group=self.group_structural(&key.source_id).ok_or_else(forbidden)?;
                if !self.read_group(group)?{return Err(forbidden());}
                Some(group)
            }
            _=>return Err(forbidden()),
        };
        let exists=if key.all_projects{
            self.graph.project_wildcards.get(&(key.source.as_str().into(),key.source_id.clone()))
                .is_some_and(|rows|rows.contains(&(key.scope.clone(),key.role.clone())))
        }else{
            self.grants(key.source,&key.source_id).binary_search_by(|(role,scope)|(role,scope).cmp(&(&key.role,&key.scope))).is_ok()
        };
        if !exists||!self.read_entry(IamKind::Role,role)?{
            return Err(forbidden());
        }
        Ok((role,group))
    }

    fn policies(&self,limit:usize)->R<Value>{
        let key=self.request.grant.as_ref().ok_or_else(||bad("缺少角色授权"))?;
        let (role,group)=self.read_grant(key)?;
        let after=match self.resume()?{
            None=>None,
            Some(Position::Policy(id)) if valid_id(&id)=>Some(id),
            _=>return Err(bad("分页位置无效")),
        };
        // The parent grant was authorized above. The collection needs one
        // ListPolicies decision; policy documents still require exact GetPolicy.
        let scope=&self.graph.scopes[&self.request.scope];
        if !read_batch::collection_scope(self.graph,self.viewer,self.request.active_role.as_ref(),scope,"iam:ListPolicies")?{
            return Err(forbidden());
        }
        let tokens=terms(&self.request.query);
        let mut items=Vec::with_capacity(limit);
        let mut last=None;
        let mut next=None;
        if let Some(policies)=self.policy_links(&role.id){
            let bound=after.as_deref().map(Excluded).unwrap_or(Unbounded);
            let candidates=policies.range::<str,_>((bound,Unbounded)).filter_map(|id|{
                let (policy,_)=self.graph.policies.get(id)?;
                if !contains(&tokens,&[&policy.name,id])||!self.graph.can_reference(policy,&self.request.scope){return None;}
                Some((id,policy))
            });
            for (id,policy) in candidates{
                if items.len()==limit{next=last.take().map(Position::Policy);break;}
                items.push(json!({"id":id,"name":policy.name,"arn":self.graph.entry_arn(IamKind::Policy,policy),
                    "owner":{"label":self.graph.scopes.get(&policy.owner).map(|s|s.name.as_str()).unwrap_or(&policy.owner)}}));
                last=Some(id.clone());
            }
        }
        let mut response=self.output(items,next)?;
        response["role"]=self.grant_json(key,role,group);
        Ok(response)
    }

    fn policy(&self)->R<Value>{
        let key=self.request.grant.as_ref().ok_or_else(||bad("缺少角色授权"))?;
        let (role,_)=self.read_grant(key)?;
        let id=self.request.policy.as_ref().ok_or_else(||bad("缺少策略"))?;
        if !self.policy_links(&role.id).is_some_and(|p|p.contains(id)){return Err(forbidden());}
        let (policy,body)=self.graph.policies.get(id).ok_or_else(forbidden)?;
        if !self.read_entry(IamKind::Policy,policy)?{return Err(forbidden());}
        Ok(json!({"revision":self.graph.revision,"id":id,"name":policy.name,"document":body}))
    }
}

pub(super) fn page(g:&Graph,viewer:&str,q:Query)->R<Value>{
    let limit=q.limit.unwrap_or(20);
    if !(1..=100).contains(&limit)||q.query.len()>512||q.query.chars().any(char::is_control)
        ||q.grant_scope.as_ref().is_some_and(|s|!valid_id(s))
        ||q.policy.as_ref().is_some_and(|s|!valid_id(s))
        ||q.grant.as_ref().is_some_and(|k|[&k.scope,&k.role,&k.source_id].iter().any(|s|!valid_id(s)))
        ||(!matches!(q.collection,Collection::Policies|Collection::Policy)&&q.grant.is_some())
        ||(q.collection!=Collection::Policy&&q.policy.is_some())
        ||(q.collection==Collection::Policy&&q.cursor.is_some())
        ||(q.collection!=Collection::Roles&&(q.source.is_some()||q.grant_scope.is_some())){
        return Err(bad("分页或搜索参数无效"));
    }
    let view=View::new(g,viewer,&q)?;
    match q.collection{
        Collection::Roles=>view.roles(limit),
        Collection::Groups=>view.groups(limit),
        Collection::Policies=>view.policies(limit),
        Collection::Policy=>view.policy(),
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn search_keeps_nfkc_and_tokens_across_fields(){
        assert!(contains(&terms("ＰＲＯＤ ③"),&["prod","＃3"]));
        assert!(!contains(&terms("secret"),&["public"]));
    }
}
