//! Read stored personal-user relations. A visible directory row never authorizes a relation.
use super::*;
use crate::iam_runtime::group_source_projection::{self as group_source,DecisionNode};
use relation_authority::{Collection,Window};
use std::ops::Bound::{Excluded,Included,Unbounded};

#[derive(Deserialize,Serialize,Clone,Copy)]
#[serde(rename_all="snake_case")]
enum Tab { Roles, Groups, RestrictedRoles }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page { #[serde(default)] query:String, limit:usize, cursor:Option<String> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query { user:String, tab:Tab, page:Page }
impl Query {
    pub(super) fn restricted(&self)->bool{matches!(self.tab,Tab::RestrictedRoles)}
}

#[derive(Deserialize,Serialize)]
enum Position {
    Group(String),
    Role(bool,String,bool,String,String),
    RestrictedRole(bool,String,String,data_scope::TargetKind,String,u64),
}

struct View<'a>{
    g:&'a Graph,viewer:&'a str,subject:&'a str,user:&'a User,arn:Option<String>,
    limit:usize,query:String,
}

fn sources_unavailable()->Fault{Fault(StatusCode::SERVICE_UNAVAILABLE,"无法确认继承来源组权限")}

struct GroupSourcePlan {
    primary:Option<DecisionNode>,
    // Presence means the original grants may authorize through a complement.
    // The extra proof excludes those policies, matching the named read.
    positive_only:Option<Option<DecisionNode>>,
}

fn group_leaves(g:&Graph,group:&Entry)->R<Option<(String,Option<String>)>>{
    let Some(primary)=g.entry_arn(IamKind::Group,group)else{return Ok(None);};
    let alias=if g.group_codes.contains_key(&group.id){
        g.entry_arn_leaf(IamKind::Group,group,None).filter(|v|v!=&primary)
    }else{None};
    fn leaf(arn:&str)->R<String>{
        IamName::parse(arn).filter(|name|name.kind==IamKind::Group)
            .map(|name|name.id.to_owned()).ok_or_else(sources_unavailable)
    }
    Ok(Some((leaf(&primary)?,alias.as_deref().map(leaf).transpose()?)))
}

fn group_source_plans<'a>(g:&Graph,viewer:&str,groups:impl Iterator<Item=&'a Entry>)->R<BTreeMap<String,GroupSourcePlan>>{
    let mut owners=BTreeMap::<&str,BTreeSet<String>>::new();
    for group in groups{
        let Some((primary,alias))=group_leaves(g,group)? else{continue;};
        owners.entry(&group.owner).or_default().extend(std::iter::once(primary).chain(alias));
    }
    let mut requests=Vec::new();
    let mut domains=BTreeMap::new();
    let mut slots=BTreeMap::new();
    for (owner,leaves) in owners {
        let leaves:Vec<_>=leaves.into_iter().collect();
        let resource=Resource{id:IamName{
            account:g.account_of(owner).and_then(|id|g.scopes[id].public_id.as_deref()),
            project:g.scopes.get(owner).filter(|s|s.kind=="project").and_then(|s|s.public_id.as_deref()),
            kind:IamKind::Group,id:"projection"
        }.render().ok_or_else(sources_unavailable)?,owner:owner.into(),name:String::new(),resource_type:"group".into()};
        let attached=g.resolve(viewer,&resource,None);
        if attached.is_empty()||!g.registry_action("iam:GetGroup"){continue;}
        let primary=requests.len();
        domains.insert(primary,leaves.clone());
        requests.push(attachment_input(g,viewer,"iam:GetGroup",&resource,&attached));
        let positive=attached.iter().any(|id|g.not_resource_allows.contains(*id)).then(||{
            let pos=requests.len();
            domains.insert(pos,leaves);
            let complement_free:Vec<_>=attached.iter().copied().filter(|id|!g.not_resource_allows.contains(*id)).collect();
            requests.push(attachment_input(g,viewer,"iam:GetGroup",&resource,&complement_free));
            pos
        });
        slots.insert(owner.to_owned(),(primary,positive));
        if requests.len()>group_source::MAX_CHECKS{return Err(sources_unavailable());}
    }
    if requests.is_empty(){return Ok(BTreeMap::new());}
    let bases="a".repeat(requests.len());
    let mut plans=g.group_source_plans(requests,domains,g.decision_log(viewer,None,&bases))?;
    slots.into_iter().map(|(owner,(primary,positive))|{
        let original=plans.get_mut(primary).ok_or_else(sources_unavailable)?.take();
        let alternate=positive.map(|slot|plans.get_mut(slot).ok_or_else(sources_unavailable).map(Option::take)).transpose()?;
        Ok((owner,GroupSourcePlan{primary:original,positive_only:alternate}))
    }).collect()
}

// System has one fixed scope. Non-system candidates always use
// collection proofs; invoking this helper never puts a row on the wire.
fn system_visible(g:&Graph,viewer:&str,scope:&Scope,subject_arn:&str,collection:Option<Collection>)->R<bool>{
    debug_assert_eq!(scope.kind,"system");
    let mut checks=vec![
        read_batch::Check::target(&scope.id,"iam:ViewMemberPermissions",Some(subject_arn.into())),
        read_batch::Check::one(&scope.id,IamKind::User,Some(subject_arn.into())),
    ];
    if let Some(action)=collection{
        checks.extend(action.actions().iter().map(|&action|read_batch::Check::workspace(g,scope,action)));
    }
    let decisions=read_batch::visibility(g,viewer,None,&checks.iter().collect::<Vec<_>>())?;
    if decisions.len()!=checks.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
    default_roles::check_outcome(&decisions)
}

fn visible_scope<'a>(g:&Graph,viewer:&str,arn:&str,window:&Window<'a>,known:&mut BTreeMap<&'a str,bool>,
                        scope:&'a Scope,collection:Option<Collection>)->R<bool>{
    if let Some(&allowed)=known.get(scope.id.as_str()){return Ok(allowed);}
    let allowed=if !g.access(viewer,&scope.id){false}else if scope.kind=="system"{
        system_visible(g,viewer,scope,arn,collection)?
    }else{window.contains(scope)?};
    known.insert(&scope.id,allowed);
    Ok(allowed)
}

fn group_visible(g:&Graph,group:&Entry,plans:&BTreeMap<String,GroupSourcePlan>)->R<bool>{
        let Some(plan)=plans.get(&group.owner) else{return Ok(false);};
        let Some((id,alias))=group_leaves(g,group)? else{return Ok(false);};
        let alias=alias.as_deref();
        let original=plan.primary.as_ref().ok_or_else(sources_unavailable)?;
        // Explicit Deny short-circuits here, even if the optional
        // complement-free program could not be projected.
        if !group_source::visible_source(original,None,&id,alias).map_err(|_|sources_unavailable())?{
            return Ok(false);
        }
        let positive=if alias.is_some(){
            plan.positive_only.as_ref().map(|p|p.as_ref().ok_or_else(sources_unavailable)).transpose()?
        }else{None};
        group_source::visible_source(original,positive,&id,alias).map_err(|_|sources_unavailable())
    }

enum RoleEvent<'a>{
    Source(&'a Entry,&'a Scope),
    Grant {
        subject:&'a str, group:Option<&'a Entry>, role:&'a Entry,
        scope:&'a Scope, all:bool, restricted:Option<(data_scope::TargetKind,usize)>,
    },
}

impl View<'_>{
    fn groups(&mut self,after:Option<Position>)->R<(Vec<Value>,Option<Position>)>{
        let after=match after{None=>None,Some(Position::Group(id))=>Some(id),_=>return Err(bad("分页位置无效"))};
        let g=self.g;
        let mut rows=Vec::with_capacity(self.limit);
        let mut last=None;
        let subject=self.subject;
        let limit=self.limit;
        let viewer=self.viewer;
        let query=self.query.as_str();
        let mut candidates=g.user_groups.get(subject).into_iter().flat_map(|set|
            set.range::<str,_>((after.as_deref().map_or(Unbounded,Excluded),Unbounded))).filter_map(|id| {
            let group=g.groups.get(id)?;
            let scope=g.scopes.get(&group.owner)?;
            (g.access(viewer,&scope.id)&&(query.is_empty()||[&group.id,&group.name,&scope.id,&scope.name]
                .iter().any(|field|field.to_lowercase().contains(query)))).then_some((id,group,scope))
        });
        let Some(subject_arn)=self.arn.clone()else{return Ok((rows,None));};
        // Collection owner proofs are bounded by the requested page, not
        // every relation of the subject. Apply each verdict in seek order.
        let mut known=BTreeMap::new();
        loop{
            let batch:Vec<_>=candidates.by_ref().take((limit+1-rows.len()).clamp(16,32)).collect();
            if batch.is_empty(){break;}
            let owners=batch.iter().map(|(_,_,scope)|scope.id.as_str())
                .filter(|id|!known.contains_key(id)).collect();
            let collection=Some(Collection::Groups);
            let authority=Window::load(g,viewer,&subject_arn,collection,owners)?;
            for (id,group,scope) in batch{
                let allowed=visible_scope(g,viewer,&subject_arn,&authority,&mut known,scope,collection)?;
                if !allowed{continue;}
                if rows.len()==limit{return Ok((rows,last));}
                rows.push(json!({"id":id,"name":group.name,"arn":g.entry_arn(IamKind::Group,group),
                    "scope":scope.id,"scope_name":scope.name,"scope_kind":scope.kind,
                    "suspended":g.account_disabled(subject,&scope.id)}));
                last=Some(Position::Group(id.clone()));
            }
        }
        Ok((rows,None))
    }
    fn roles(&mut self,after:Option<Position>,restricted:bool)->R<(Vec<Value>,Option<Position>)>{
        let (ordinary_after,restricted_after)=match after{
            None=>(None,None),
            Some(Position::Role(g,s,a,r,p)) if !restricted=>(Some((g,s,a,r,p)),None),
            Some(Position::RestrictedRole(g,s,p,t,r,revision)) if restricted=>{
                if revision!=self.g.revision{return Err(conflict());}
                (None,Some((g,s,p,t,r)))
            }
            _=>return Err(bad("分页位置无效")),
        };
        let source_after=ordinary_after.as_ref().map(|k|(k.0,k.1.as_str()))
            .or_else(||restricted_after.as_ref().map(|k|(k.0,k.1.as_str())));
        let g=self.g;
        let subject=self.subject;
        let viewer=self.viewer;
        let Some(arn)=self.arn.as_deref()else{return Ok((Vec::new(),None));};
        let groups=g.user_groups.get(subject).into_iter().flat_map(|set|
            set.range::<str,_>((source_after.filter(|x|x.0).map_or(Unbounded,|x|Included(x.1)),Unbounded)));
        let sources=std::iter::once((false,subject)).chain(groups.map(|id|(true,id.as_str())));
        let after=ordinary_after.as_ref();
        let restricted_after=restricted_after.as_ref();
        let search=self.query.as_str();
        let mut events=sources.flat_map(|(inherited,source)|{
            let group=inherited.then(||g.groups.get(source)).flatten();
            let src=group.and_then(|e|g.scopes.get(&e.owner).filter(|s|g.access(viewer,&s.id)).map(|s|(e,s)));
            let kind=if inherited{"group"}else{"user"};
            let eligible=!source_after.is_some_and(|(g,s)|(inherited,source)<(g,s))&&(!inherited||src.is_some());
            let summary_after=restricted_after.filter(|k|k.0==inherited&&k.1==source)
                .map(|k|(k.2.as_str(),k.3,k.4.as_str()));
            let summaries=(restricted&&eligible).then(||g.limited.subject_summaries(kind,source,summary_after))
                .into_iter().flatten().map(|(scope,target,role,count)|(role,scope,false,Some((target,count))));
            let ordinary_and_wildcard=(!restricted&&eligible).then(||{
                let key=(kind.into(),source.to_owned());
                let grants=g.grants.get(&key).map(Vec::as_slice).unwrap_or_default();
                let wildcard=g.project_wildcards.get(&key);
                let offset=after.filter(|k|k.0==inherited&&k.1==source);
                let start=offset.map_or(0,|k|if k.2{grants.len()}else{
                    grants.partition_point(|(role,scope)|(role,scope)<=(&k.3,&k.4))
                });
                grants[start..].iter().map(|(id,scope)|(id.as_str(),scope.as_str(),false,None))
                    .chain(wildcard.into_iter().flatten()
                        .filter(move |(scope,id)|offset.is_none_or(|k|!k.2||(scope,id)>(&k.4,&k.3)))
                        .map(|(scope,id)|(id.as_str(),scope.as_str(),true,None)))
            });
            let mut candidates=summaries.chain(ordinary_and_wildcard.into_iter().flatten()).filter_map(move |(id,scope_id,all,limited)|{
                let (role,scope)=(g.roles.get(id)?,g.scopes.get(scope_id)?);
                if !g.can_reference(role,scope_id)||!g.access(viewer,scope_id){return None;}
                if limited.is_some()&&(scope.kind!="project"||!g.member_scope_for_inspection(viewer,subject,scope_id)
                    ||group.is_some_and(|e|!g.contains(&e.owner,scope_id)||!g.member_scope_for_inspection(viewer,subject,&e.owner))){
                    return None;
                }
                if !search.is_empty()&&![id,role.name.as_str(),scope.id.as_str(),scope.name.as_str(),
                    group.map_or("",|e|e.name.as_str()),if all{"全部项目 *"}else{""}]
                    .iter().any(|field|field.to_lowercase().contains(search)){return None;}
                Some(RoleEvent::Grant{subject:source,group,role,scope,all,restricted:limited})
            }).peekable();
            // The source is not being disclosed when none of its grants
            // are candidates for this query/page. Avoid checking it then.
            let source_gate=src.filter(|_|candidates.peek().is_some())
                .map(|(entry,owner)|RoleEvent::Source(entry,owner));
            source_gate.into_iter().chain(candidates)
        });
        let mut rows=Vec::with_capacity(self.limit);
        let mut last=None;
        let mut source_access=BTreeMap::<&str,bool>::new();
        let mut grant_access=BTreeMap::new();
        let mut inherited_visible=false;
        loop{
            // One inherited row may occupy both a Source and a Grant
            // event. Extend the usual window only until it can cover the
            // remaining grant candidates and lookahead, within the same cap.
            let remaining=self.limit+1-rows.len();
            let minimum=remaining.clamp(16,32);
            let mut batch=Vec::with_capacity(minimum);
            let mut candidates=0;
            for event in events.by_ref().take(32){
                if matches!(&event,RoleEvent::Grant{..}){candidates+=1;}
                batch.push(event);
                if batch.len()>=minimum&&candidates>=remaining{break;}
            }
            if batch.is_empty(){break;}
            let source_owners:BTreeSet<_>=batch.iter().filter_map(|event|match event{
                RoleEvent::Source(_,scope) if !source_access.contains_key(scope.id.as_str())=>Some(scope.id.as_str()),
                _=>None,
            }).collect();
            let grant_scopes:BTreeSet<_>=batch.iter().filter_map(|event|match event{
                RoleEvent::Grant{scope,..} if !grant_access.contains_key(scope.id.as_str())=>Some(scope.id.as_str()),
                _=>None,
            }).collect();
            let roles=Some(if restricted{Collection::RestrictedRoles}else{Collection::Roles});
            // Coincident workspace sets can share their base checks, but
            // source visibility must not depend on the ListRoles result.
            let coincident=!source_owners.is_empty()&&source_owners==grant_scopes;
            let (source_scope,grants)=if coincident&&source_owners.iter().all(|id|g.scopes[*id].kind=="account"){
                (None,Window::matching_account_roles(g,viewer,arn,grant_scopes)?)
            }else if coincident&&source_owners.iter().all(|id|g.scopes[*id].kind=="project"){
                (None,Window::load(g,viewer,arn,roles,grant_scopes)?)
            }else{
                (Some(Window::load(g,viewer,arn,None,source_owners)?),
                    Window::load(g,viewer,arn,roles,grant_scopes)?)
            };
            let source_plans=group_source_plans(g,viewer,batch.iter().filter_map(|event|match event{
                RoleEvent::Source(group,scope)=>{
                    // Only a proven denial can remove a source from the
                    // proof domain. A missing or unresolved proof is not
                    // a denial; the ordered event loop still handles it.
                    let denied=if let Some(&known)=source_access.get(scope.id.as_str()){
                        !known
                    }else if scope.kind=="system"{
                        false
                    }else{
                        let lookup=if let Some(source_scope)=&source_scope{
                            source_scope.contains(scope)
                        }else{grants.contains_source(scope)};
                        if let Ok(allowed)=lookup{
                            source_access.insert(scope.id.as_str(),allowed);
                            !allowed
                        }else{false}
                    };
                    (!denied).then_some(*group)
                }
                _=>None,
            }))?;
            for event in batch{
                match event{
                    RoleEvent::Source(group,scope)=>{
                        // The role collection may allow this role but does
                        // not authorize disclosure of its separate source.
                        let source_allowed=if let Some(&known)=source_access.get(scope.id.as_str()){
                            known
                        }else if let Some(source_scope)=&source_scope{
                            visible_scope(g,viewer,arn,source_scope,&mut source_access,scope,None)?
                        }else{
                            let allowed=grants.contains_source(scope)?;
                            source_access.insert(scope.id.as_str(),allowed);
                            allowed
                        };
                        inherited_visible=source_allowed&&group_visible(g,group,&source_plans)?;
                    }
                    RoleEvent::Grant{subject:source,group,role,scope,all,restricted}=>{
                        if group.is_some()&&!inherited_visible{continue;}
                        if !visible_scope(g,viewer,arn,&grants,&mut grant_access,scope,roles)?{continue;}
                        if rows.len()==self.limit{return Ok((rows,last));}
                        let mut row=json!({"id":role.id,"name":role.name,"arn":g.entry_arn(IamKind::Role,role),
                            "source":if group.is_some(){"group"}else{"user"},"source_id":source,
                            "source_name":group.map(|e|&e.name),"all_projects":all,"scope":scope.id,"scope_name":scope.name,"scope_kind":scope.kind,
                            "suspended":g.account_disabled(subject,&scope.id)||group.is_some_and(|e|g.account_disabled(subject,&e.owner))});
                        last=Some(if let Some((target,count))=restricted{
                            let (service,resource_type)=target.wire();
                            row["data_scope"]=json!({"mode":"include","service":service,"resource_type":resource_type,"resource_count":count});
                            Position::RestrictedRole(group.is_some(),source.into(),scope.id.clone(),target,role.id.clone(),g.revision)
                        }else{
                            Position::Role(group.is_some(),source.into(),all,role.id.clone(),scope.id.clone())
                        });
                        rows.push(row);
                    }
                }
            }
        }
        Ok((rows,None))
    }
}

pub(super) fn page(g:&Graph,viewer:&str,q:Query)->R<Value>{
    let valid_limit=if q.restricted(){(1..=50).contains(&q.page.limit)}else{matches!(q.page.limit,15|30|50)};
    if !valid_limit||q.page.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    let (subject,user)=account_paging::visible_person(g,viewer,&q.user)?;
    let query=q.page.query.trim().to_lowercase();
    let ctx=crate::scoped_policy::fingerprint(&serde_json::to_vec(&json!(["account_person",viewer,subject,q.tab,&query]))
        .map_err(|_|bad("分页参数无效"))?);
    let after=q.page.cursor.as_deref().map(|raw|->R<Position>{
        if raw.len()>4096{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (key,position):(String,Position)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if key!=ctx{return Err(bad("分页位置无效"));}
        Ok(position)
    }).transpose()?;
    let mut view=View{g,viewer,subject,user,arn:g.user_arn(subject),limit:q.page.limit,query};
    let (items,next)=match q.tab{Tab::Roles=>view.roles(after,false)?,Tab::RestrictedRoles=>view.roles(after,true)?,Tab::Groups=>view.groups(after)?};
    let cursor=next.map(|key|serde_json::to_vec(&(&ctx,key)).map(|bytes|URL_SAFE_NO_PAD.encode(bytes))
        .map_err(|_|bad("分页位置无效"))).transpose()?;
    Ok(json!({"revision":g.revision,"user":{"id":subject,"name":view.user.name,"username":view.user.username},
        "items":items,"next_cursor":cursor}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RoleOptionsQuery { user:String, page:Page }

/// System-only grant options. The collection gate does not grant mutations.
pub(super) fn role_options(g:&Graph,viewer:&str,q:RoleOptionsQuery)->R<Value>{
    if !matches!(q.page.limit,15|30|50)||q.page.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    // Check product admission without probing each account. The selected
    // user and grant options are authorized separately below.
    account_collection::Authority::require_product_witness(g,viewer)?;
    let (subject,_)=account_paging::visible_person_for_role_options(g,viewer,&q.user)?;
    let search=q.page.query.trim().to_lowercase();
    let ctx=crate::scoped_policy::fingerprint(&serde_json::to_vec(&json!([
        "account_system_role_options",viewer,subject,&search,
    ])).map_err(|_|bad("分页参数无效"))?);
    let after=q.page.cursor.as_deref().map(|raw|->R<String>{
        if raw.len()>4096{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (key,id):(String,String)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if key!=ctx{return Err(bad("分页位置无效"));}
        Ok(id)
    }).transpose()?;
    let candidates=g.catalog_index.roles_in("system").into_iter().flat_map(|set|
        set.range::<str,_>((after.as_deref().map_or(Unbounded,Excluded),Unbounded)))
        .filter_map(|id|{
            let role=g.roles.get(id)?;
            if g.has_direct_role(subject,id,"system")
                ||(!search.is_empty()&&!role.name.to_lowercase().contains(&search)&&!id.contains(&search)){
                return None;
            }
            Some(role)
        });
    let mut items=Vec::with_capacity(q.page.limit);
    let mut last=None;
    let mut more=false;
    for role in candidates{
        if items.len()==q.page.limit{more=true;break;}
        items.push(json!({"id":role.id,"name":role.name,"arn":g.entry_arn(IamKind::Role,role)}));
        last=Some(&role.id);
    }
    let cursor=if more{Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&ctx,last))
        .map_err(|_|bad("分页位置无效"))?))}else{None};
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":cursor}))
}

/// The system role directory is a collection, not a role or binding detail.
pub(super) fn role_directory(g:&Graph,viewer:&str,q:Page)->R<Value>{
    if !matches!(q.limit,15|30|50)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    let scope="system";
    account_collection::Authority::require_product_witness(g,viewer)?;
    default_roles::require(g,viewer,scope,"iam:ListRoles",None,None)?;
    let search=q.query.trim().to_lowercase();
    let context=crate::scoped_policy::fingerprint(
        &json!(["account_system_role_directory",viewer,&search]).to_string().into_bytes());
    let after=q.cursor.as_deref().map(|raw|->R<String>{
        if raw.len()>4096{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (ctx,rev,id):(String,u64,String)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if ctx!=context{return Err(bad("分页位置无效"));}
        if rev!=g.revision{return Err(conflict());}
        Ok(id)
    }).transpose()?;
    let candidates=g.catalog_index.roles_in(scope).into_iter().flat_map(|roles|
        roles.range::<str,_>((after.as_deref().map_or(Unbounded,Excluded),Unbounded)))
        .filter_map(|id|{
            let role=g.roles.get(id)?;
            if !search.is_empty()&&!role.name.to_lowercase().contains(&search)&&!id.contains(&search){return None;}
            Some(role)
        });
    let mut items=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut more=false;
    for role in candidates{
        if items.len()==q.limit{more=true;break;}
        items.push(json!({"id":role.id,"name":role.name,"arn":g.entry_arn(IamKind::Role,role)}));
        last=Some(&role.id);
    }
    let cursor=if more{Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&context,g.revision,last))
        .map_err(|_|bad("分页位置无效"))?))}else{None};
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":cursor}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RoleMembersQuery {
    role: String,
    query: Option<String>,
    limit: usize,
    cursor: Option<String>,
}

/// Direct bindings for one explicitly selected system role. This is not a
/// person-picker endpoint: pickers use the ListPersonalUsers directory and
/// never evaluate permissions for individual candidate rows.
pub(super) fn members(g: &Graph, viewer: &str, q: RoleMembersQuery) -> R<Value> {
    let scope = "system";
    let raw = q.query.as_deref().unwrap_or("");
    if !matches!(q.limit, 15 | 30 | 50) || raw.len() > 256 || raw.chars().any(char::is_control) {
        return Err(bad("分页或搜索参数无效"));
    }
    account_collection::Authority::require_product_witness(g,viewer)?;
    let role = g.roles.get(&q.role).filter(|r| r.owner == scope).ok_or_else(forbidden)?;
    let arn = g.entry_arn(IamKind::Role, role).ok_or_else(forbidden)?;
    // Listing direct bindings does not require permission to browse picker
    // candidates or modify bindings. Those operations authorize independently.
    let gates = [
        read_batch::Check::one(scope,IamKind::Role,Some(arn.clone())),
        read_batch::Check::target(scope,"iam:ListRoleGrants",Some(arn)),
    ];
    let decisions=read_batch::visibility(g,viewer,None,&gates.iter().collect::<Vec<_>>())?;
    if decisions.len()!=gates.len(){
        return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));
    }
    for required in &decisions{
        if !default_roles::check_outcome(std::slice::from_ref(required))?{return Err(forbidden());}
    }
    let search = raw.trim().to_lowercase();
    let key = crate::scoped_policy::fingerprint(
        &json!(["system_role_members", viewer, &role.id, &search]).to_string().into_bytes());
    let marker = q.cursor.as_deref().map(|cursor| -> R<String> {
        if cursor.len() > 4096 { return Err(bad("分页位置无效")); }
        let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| bad("分页位置无效"))?;
        let (ctx, rev, id): (String, u64, String) =
            serde_json::from_slice(&bytes).map_err(|_| bad("分页位置无效"))?;
        if ctx != key { return Err(bad("分页位置无效")); }
        if rev != g.revision { return Err(conflict()); }
        Ok(id)
    }).transpose()?;
    let offsets = g.entitlements_index.subjects_of(&role.id).and_then(|scopes| scopes.get(scope));
    let grants = g.grant_order.get(scope).map(Vec::as_slice).unwrap_or(&[]);
    let matching = |u: &User| search.is_empty() || u.name.to_lowercase().contains(&search)
        || u.username.to_lowercase().contains(&search);
    let offsets = offsets.map(Vec::as_slice).unwrap_or(&[]);
    let start = offsets.partition_point(|&i| grants[i].0.as_str() < "user"
        || (grants[i].0 == "user" && marker.as_ref().is_some_and(|id| grants[i].1 <= *id)));
    let candidates=offsets[start..].iter().filter_map(|&i|{
        let (kind,id,_)=&grants[i];
        let u=g.users.get(id)?;
        (kind=="user"&&matching(u)).then_some((id,u))
    });
    let mut items=Vec::with_capacity(q.limit+1);
    for (id,u) in candidates.take(q.limit+1){
        items.push(json!({"id":id,"name":u.name,"username":u.username}));
    }
    let next_cursor = if items.len() > q.limit {
        items.pop();
        Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&key, g.revision, &items[q.limit - 1]["id"]))
            .map_err(|_| bad("分页位置无效"))?))
    } else { None };
    Ok(json!({"revision": g.revision, "role": {"id": role.id, "name": role.name},
        "items": items, "next_cursor": next_cursor}))
}
