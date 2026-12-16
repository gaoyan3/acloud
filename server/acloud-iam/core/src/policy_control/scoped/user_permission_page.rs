//! User details: independently page role grants, groups and a grant's policies.
//! A grant key identifies a possible relation, not authorization to read it.
use super::*;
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
    windowed_relations:bool,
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
            // Keep the member-inspection permission separate from the
            // exact subject read, but resolve both on the same Policy call.
            let target=arn.clone().or_else(||graph.scope_arn(&graph.scopes[scope]))
                .or_else(||(scope=="system").then(||"arn:acloud:iam:::workspace/system".into()));
            let checks=[
                read_batch::Check::target(scope,"iam:ViewMemberPermissions",target),
                read_batch::Check::one(scope,IamKind::User,arn.clone()),
            ];
            let decisions=read_batch::visibility(graph,viewer,active,&checks.iter().collect::<Vec<_>>())?;
            let [view,subject]=decisions.as_slice()else{
                return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));
            };
            if !default_roles::check_outcome(&[*view])?||!default_roles::check_outcome(&[*subject])?{
                return Err(forbidden());
            }
        }
        let user=graph.users.get(actor).ok_or_else(not_found)?;
        let mut projects=BTreeSet::new();
        let mut windowed_relations=false;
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
            let subject=if actor==viewer{None}else{Some(arn.as_deref().ok_or_else(forbidden)?)};
            // Related projects with a small number of distinct programs can
            // share the same compiled proof without changing the three gates.
            let window=workspace_project_authority::Authority::inspection_window(graph,viewer,active,scope,targets.len());
            // A scoped search does not need proofs for related projects
            // that cannot contribute a result. The handlers still require
            // independent local collection admission to use this window.
            windowed_relations=(targets.len()>64||!terms(&q.query).is_empty())
                &&graph.member_scope_for_inspection(viewer,actor,scope);
            if windowed_relations{projects.extend(targets);}
            else{
                for batch in targets.chunks(window){
                    let verdicts=workspace_project_authority::Authority::inspected_user_scopes(graph,viewer,active,subject,batch)?;
                    for (&project,allowed) in batch.iter().zip(verdicts){
                        if allowed{projects.insert(project);}
                    }
                }
            }
        }
        if !graph.member_scope_for_inspection(viewer,actor,scope)&&projects.is_empty(){return Err(forbidden());}
        let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(&json!([
            viewer,actor,scope,q.collection,q.all_projects,terms(&q.query),q.source,q.grant_scope,q.grant,
            q.active_role.as_ref().map(|r|[&r.account,&r.role]),
        ])).map_err(|_|bad("分页参数无效"))?);
        Ok(Self{graph,viewer,actor,user,request:q,ancestors:graph.ancestry(scope),projects,windowed_relations,context})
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

    fn policy_labels_match(&self,mut missing:Vec<&String>,role:&Entry,view:&str)->bool{
        for id in self.policy_links(&role.id).into_iter().flatten(){
            let Some((policy,_))=self.graph.policies.get(id) else{continue;};
            if !self.graph.can_reference(policy,view){continue;}
            let label=folded(&[policy.name.as_str(),id.as_str()].join(" "));
            missing.retain(|t|!label.contains(t.as_str()));
            if missing.is_empty(){return true;}
        }
        false
    }

    fn roles(&self,limit:usize)->R<Value>{
        let after=match self.resume()?{
            None=>None,
            Some(Position::Role(k)) if valid_id(&k.source_id)&&valid_id(&k.role)&&valid_id(&k.scope)=>Some(k),
            _=>return Err(bad("分页位置无效")),
        };
        let q=self.request;
        let graph=self.graph;
        let active=q.active_role.as_ref();
        let scope=&graph.scopes[&q.scope];
        let local=read_batch::collection_scope(graph,self.viewer,active,scope,"iam:ListRoles")?;
        let windowed=self.windowed_relations&&local;
        let projects=if windowed{std::borrow::Cow::Borrowed(&self.projects)}else{self.admitted_projects()?};
        let child_lists=if windowed{BTreeSet::new()}else{
            read_batch::collection_owners(graph,self.viewer,active,limit,"iam:ListRoles",
                projects.iter().map(|&id|(id,Some(&graph.scopes[id])))).collect::<R<BTreeSet<_>>>()?
        };
        if !local&&child_lists.is_empty(){return Err(forbidden());}
        let child_lists=&child_lists;
        let projects=&projects;
        let tokens=terms(&q.query);
        let group_start=after.as_ref().filter(|key|key.source==Source::Group)
            .map(|key|Included(key.source_id.as_str())).unwrap_or(Unbounded);
        let groups=(q.source!=Some(Source::User)).then(||self.graph.user_groups.get(self.actor)).flatten().into_iter()
            .flat_map(|groups|groups.range::<str,_>((group_start,Unbounded))).map(|id|(Source::Group,id.as_str()));
        let sources=std::iter::once((Source::User,self.actor)).chain(groups);
        let after=after.as_ref();
        let tokens=&tokens;
        let candidates=sources.flat_map(|(kind,id)|{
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
                let view=if projects.contains(bound.as_str()){bound}else{&q.scope};
                if (view==&q.scope&&!local)||(view!=&q.scope&&!windowed&&!child_lists.contains(view.as_str())){
                    return None;
                }
                let group=if kind==Source::Group{
                    Some(self.graph.groups.get(id).filter(|group|self.graph.contains(&group.owner,view)
                        &&self.graph.member_scope_for_inspection(self.viewer,self.actor,&group.owner))?)
                }else{None};
                let missing=self.unmatched(tokens,role,bound,group);
                // With no linked policy there is no possible label match.
                // Do not read any policy label until ListPolicies allows it.
                if !missing.is_empty()&&self.policy_links(&role.id).is_none_or(|links|links.is_empty()){return None;}
                if !self.graph.can_reference(role,view){return None;}
                Some(RoleRow{source:kind,source_id:id,bound,all_projects,role,group,missing})
            })
        });
        let mut items=Vec::with_capacity(limit);
        let mut last=None;
        let mut next=None;
        // The relationship list includes role/source summaries within each
        // admitted view. Search may also use linked policy labels, but only
        // where the caller can list policies, never by reading each document.
        let mut candidates=candidates;
        let mut pending=std::collections::VecDeque::new();
        let mut local_policy_list=None;
        let mut project_policy_lists=BTreeMap::new();
        let mut project_role_lists=BTreeMap::new();
        let arn=if windowed&&self.actor!=self.viewer{Some(graph.user_arn(self.actor).ok_or_else(forbidden)?)}else{None};
        let window=limit.saturating_add(1).clamp(16,32);
        let role_view=|bound:&'a str| if projects.contains(bound){bound}else{q.scope.as_str()};
        while let Some(row)=pending.pop_front().or_else(||candidates.next()){
            let view=role_view(row.bound);
            if windowed&&view!=q.scope{
                if !project_role_lists.contains_key(view){
                    pending.extend(candidates.by_ref().take(window.saturating_sub(1+pending.len())));
                    let mut views=BTreeSet::from([view]);
                    views.extend(pending.iter().map(|other|role_view(other.bound))
                        .filter(|other|*other!=q.scope&&!project_role_lists.contains_key(other)));
                    // Select pending scope checks from already available role
                    // terms, never from the content of an unread policy label.
                    let labels=std::iter::once(&row).chain(pending.iter()).filter(|other|!other.missing.is_empty())
                        .map(|other|role_view(other.bound))
                        .filter(|id|views.contains(id)&&!project_policy_lists.contains_key(id))
                        .collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>();
                    let views=views.into_iter().collect::<Vec<_>>();
                    let (verdicts,label_verdicts)=workspace_project_authority::Authority::inspected_user_role_label_scope_results(
                        graph,self.viewer,active,arn.as_deref(),&views,&labels)?;
                    project_role_lists.extend(views.into_iter().zip(verdicts));
                    // Consume these independent optional results only after
                    // admission, and only for rows needing policy-label search.
                    project_policy_lists.extend(labels.into_iter().zip(label_verdicts));
                }
                match project_role_lists.get(view).ok_or_else(||Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"))?{
                    Ok(false)=>continue,Ok(true)=>(),Err(error)=>return Err(Fault(error.0,error.1)),
                }
            }
            if !row.missing.is_empty(){
                let allowed=if view==q.scope{
                    if let Some(allowed)=local_policy_list{allowed}else{
                        let allowed=read_batch::collection_scope(graph,self.viewer,active,&graph.scopes[view],"iam:ListPolicies")?;
                        local_policy_list=Some(allowed);
                        allowed
                    }
                }else{
                    if let Some(role)=active{graph.selected_at(self.viewer,role,view)?;}
                    if !project_policy_lists.contains_key(view){
                        // Only policy-label fallback candidates need proofs.
                        // Keep speculative per-scope errors pending until used.
                        pending.extend(candidates.by_ref().take(window.saturating_sub(1+pending.len())));
                        let mut views=BTreeSet::from([view]);
                        views.extend(pending.iter().filter(|other|!other.missing.is_empty()).map(|other|role_view(other.bound))
                            .filter(|other|*other!=q.scope&&!project_policy_lists.contains_key(other)
                                &&(!windowed||matches!(project_role_lists.get(other),Some(Ok(true))))));
                        let views:Vec<_>=views.into_iter().collect();
                        let proofs=workspace_project_authority::Authority::project_collection_window(
                            graph,self.viewer,active,"iam:ListPolicies",&views)?;
                        project_policy_lists.extend(views.into_iter().zip(proofs));
                    }
                    match project_policy_lists.get(view).ok_or_else(||Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"))?{
                        Ok(allowed)=>*allowed,Err(error)=>return Err(Fault(error.0,error.1)),
                    }
                };
                if !allowed||!self.policy_labels_match(row.missing,row.role,view){continue;}
            }
            if items.len()==limit{
                next=last.take().map(Position::Role);
                break;
            }
            let key=GrantKey{source:row.source,source_id:row.source_id.to_owned(),role:row.role.id.clone(),scope:row.bound.to_owned(),all_projects:row.all_projects};
            items.push(self.grant_json(&key,row.role,row.group));
            last=Some(key);
        }
        for row in &mut items{
            let target=row["scope"].as_str().ok_or_else(not_found)?;
            // Structural eligibility only. The confirmation checks RevokeRole
            // on demand; inherited bindings are managed at their source.
            let local=target==q.scope||projects.contains(target);
            row["revocable_here"]=json!(local&&row["source"]=="user");
        }
        let mut response=self.output(items,next)?;
        let scopes:Vec<_>=self.ancestors.iter().copied().filter(|id|graph.access(self.viewer,id))
            .map(|id|&graph.scopes[id]).collect();
        // The fixed ancestor labels are separate from role-list admission.
        // Batch their independent checks without promoting a successful row
        // or exposing the parent via a project decision.
        let checks:Vec<_>=scopes.iter().filter(|scope|scope.id!="system").map(|scope|{
            let kind=if scope.kind=="project"{IamKind::Project}else{IamKind::Account};
            read_batch::Check::one(&scope.id,kind,graph.scope_arn(scope))
        }).collect();
        let decisions=read_batch::visibility(graph,self.viewer,active,&checks.iter().collect::<Vec<_>>())?;
        let mut decisions=decisions.iter();
        let mut choices=Vec::new();
        for scope in scopes{
            let visible=if scope.id=="system"{true}else{
                let decision=decisions.next().ok_or_else(||Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"))?;
                default_roles::check_outcome(std::slice::from_ref(decision))?
            };
            if visible{choices.push(json!({"value":scope.id,"label":scope.name,"kind":scope.kind}));}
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
        if self.windowed_relations&&local{return self.groups_windowed(limit,after.as_deref());}
        // Without independent local list admission, keep the existing proof
        // of at least one authorized child even if this search yields no rows.
        let projects=self.admitted_projects()?;
        let child_lists=read_batch::collection_owners(graph,self.viewer,active,limit,"iam:ListGroups",
            projects.iter().map(|&id|(id,Some(&graph.scopes[id])))).collect::<R<BTreeSet<_>>>()?;
        if !local&&child_lists.is_empty(){return Err(forbidden());}
        let tokens=terms(&self.request.query);
        let mut items=Vec::with_capacity(limit);
        let mut last=None;
        let mut next=None;
        if let Some(groups)=self.graph.user_groups.get(self.actor){
            let bound=after.as_deref().map(Excluded).unwrap_or(Unbounded);
            let candidates=groups.range::<str,_>((bound,Unbounded)).filter_map(|id|{
                let group=self.graph.groups.get(id)?;
                let child=projects.contains(group.owner.as_str());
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

    fn admitted_projects(&self)->R<std::borrow::Cow<'_, BTreeSet<&'a str>>>{
        let graph=self.graph;
        let active=self.request.active_role.as_ref();
        let scope=&graph.scopes[&self.request.scope];
        Ok(if self.windowed_relations{
            let arn=graph.user_arn(self.actor);
            let subject=if self.actor==self.viewer{None}else{Some(arn.as_deref().ok_or_else(forbidden)?)};
            let mut visible=BTreeSet::new();
            let owners=self.projects.iter().copied().collect::<Vec<_>>();
            let window=workspace_project_authority::Authority::inspection_window(graph,self.viewer,active,&scope.id,owners.len());
            for batch in owners.chunks(window){
                let verdicts=workspace_project_authority::Authority::inspected_user_scopes(graph,self.viewer,active,subject,batch)?;
                visible.extend(batch.iter().copied().zip(verdicts).filter_map(|(id,visible)|visible.then_some(id)));
            }
            std::borrow::Cow::Owned(visible)
        }else{std::borrow::Cow::Borrowed(&self.projects)})
    }

    fn groups_windowed(&self,limit:usize,after:Option<&str>)->R<Value>{
        let graph=self.graph;
        let active=self.request.active_role.as_ref();
        let arn=graph.user_arn(self.actor);
        let subject=if self.actor==self.viewer{None}else{Some(arn.as_deref().ok_or_else(forbidden)?)};
        let tokens=terms(&self.request.query);
        let mut items=Vec::with_capacity(limit);
        let mut last=None;
        let mut proofs=BTreeMap::new();
        let mut rows=graph.user_groups.get(self.actor).into_iter().flat_map(|groups|
            groups.range::<str,_>((after.map(Excluded).unwrap_or(Unbounded),Unbounded)))
            .filter_map(|id|{
                let group=graph.groups.get(id)?;
                let child=self.projects.contains(group.owner.as_str());
                if !child&&self.group_structural(id).is_none(){return None;}
                let parent=&graph.scopes[&group.owner];
                let name=if child{parent.name.as_str()}else{""};
                contains(&tokens,&[&group.name,&group.id,&group.owner,name]).then_some((id,group,child,parent))
            });
        loop{
            let batch=rows.by_ref().take((limit+1).clamp(16,32)).collect::<Vec<_>>();
            if batch.is_empty(){return self.output(items,None);}
            let owners=batch.iter().filter(|(_,_,child,_)|*child).map(|(_,group,_,_)|group.owner.as_str())
                .filter(|id|!proofs.contains_key(*id)).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>();
            if !owners.is_empty(){
                let evaluations=workspace_project_authority::Authority::inspected_user_scope_results(
                    graph,self.viewer,active,subject,&owners,Some("iam:ListGroups"))?;
                proofs.extend(owners.into_iter().zip(evaluations));
            }
            for (id,group,child,owner) in batch{
                if child{
                    match proofs.get(group.owner.as_str()).ok_or_else(forbidden)?{
                        Ok(false)=>continue,Ok(true)=>(),Err(error)=>return Err(Fault(error.0,error.1)),
                    }
                }
                if items.len()==limit{return self.output(items,last.map(Position::Group));}
                let owner_name=if child||graph.members.get(self.actor).is_some_and(|m|m.contains_key(&group.owner)){
                    &owner.name
                }else{&group.owner};
                items.push(json!({"id":id,"name":group.name,"owner":group.owner,"owner_name":owner_name,"owner_kind":owner.kind}));
                last=Some(id.clone());
            }
        }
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
