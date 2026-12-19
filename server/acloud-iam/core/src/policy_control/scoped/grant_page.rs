//! Console role bindings, not the legacy identity export.
use super::*;
use std::cell::Cell;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    scope: String,
    user: Option<String>,
    group: Option<String>,
    #[serde(default)]
    all_projects: bool,
    #[serde(default)]
    query: String,
    limit: usize,
    cursor: Option<String>,
    active_role: Option<ActiveRole>,
}

type Key=(String,bool,String,String,String);

fn scope_kind(scope:&Scope)->Option<IamKind>{
    match scope.kind.as_str(){
        "account"=>Some(IamKind::Account),
        "project"=>Some(IamKind::Project),
        _=>None,
    }
}

// Metadata admission is intentionally independent of the selected role.
// The two list decisions still narrow to that role and honor all-role Deny.
fn local_collection<'a>(g:&'a Graph,actor:&str,obj:&'a Scope,active:Option<&ActiveRole>,
    named:Option<(read_batch::Check<'a>,bool)>,additional:&[read_batch::Check<'a>])->R<(bool,bool,bool)>{
    if !g.access(actor,&obj.id){return Ok((false,false,false));}
    let metadata=scope_kind(obj);
    let mut checks=vec![
        read_batch::Check::workspace(g,obj,"iam:ListRoleGrants"),
        read_batch::Check::workspace(g,obj,"iam:ListScopeRoleGrants"),
    ];
    let meta_index=checks.len();
    if let Some(kind)=metadata{
        checks.push(read_batch::Check::one(&obj.id,kind,g.scope_arn(obj)).all_roles_only());
    }
    let subject_index=checks.len();
    let requires_others=named.map(|(check,requires_others)|{
        checks.push(check);
        requires_others
    });
    let extra_start=checks.len();
    let checks=checks.iter().chain(additional).collect::<Vec<_>>();
    let decisions=read_batch::parent_collection_visibility(g,actor,active,&checks)?;
    if decisions.len()!=checks.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
    if metadata.is_some()&&!default_roles::check_outcome(&decisions[meta_index..meta_index+1])?{
        return Ok((false,false,false));
    }
    let list=default_roles::check_outcome(&decisions[..1])?;
    let others=list&&default_roles::check_outcome(&decisions[1..2])?;
    if let Some(requires_others)=requires_others{
        if !list||requires_others&&!others||!default_roles::check_outcome(&decisions[subject_index..subject_index+1])?{
            return Err(forbidden());
        }
    }
    if !additional.is_empty()&&!default_roles::check_outcome(&decisions[extra_start..])?{return Err(forbidden());}
    Ok((true,list,others))
}

fn named_target<'a>(g:&'a Graph,actor:&str,scope:&'a str,user:Option<&str>,group:Option<&str>,
    all_projects:bool)->R<(Option<(read_batch::Check<'a>,bool)>,Option<&'a str>)>{
    Ok(if let Some(user)=user{
        let entry=g.users.get(user).ok_or_else(forbidden)?;
        let arn=g.user_arn(user).ok_or_else(forbidden)?;
        (Some((read_batch::Check::one(scope,IamKind::User,Some(arn)),user!=actor)),Some(entry.name.as_str()))
    }else if let Some(group)=group{
        let entry=g.groups.get(group).filter(|e|g.access(actor,&e.owner)&&g.contains(&e.owner,scope)
            &&(!all_projects||e.owner==scope)).ok_or_else(forbidden)?;
        (Some((read_batch::Check::entry(g,scope,IamKind::Group,entry),true)),Some(entry.name.as_str()))
    }else{(None,None)})
}

pub(super) fn authorize_restricted(g:&Graph,actor:&str,scope:&Scope,active:Option<&ActiveRole>,
    user:Option<&str>,group:Option<&str>,overview:bool)->R<()>{
    if let Some(role)=active{g.selected_at(actor,role,&scope.id)?;}
    let (named,_)=named_target(g,actor,&scope.id,user,group,false)?;
    let overview_check=[read_batch::Check::workspace(g,scope,"iam:ViewEntitlements")];
    let (local,list,others)=local_collection(g,actor,scope,active,named,
        if overview{&overview_check}else{&[]})?;
    if !local||!list||(!others&&(overview||user!=Some(actor))){return Err(forbidden());}
    Ok(())
}

pub(super) fn authorize_inherited_restricted(g:&Graph,actor:&str,scope:&Scope,active:Option<&ActiveRole>,
    user:&str)->R<()>{
    if let Some(role)=active{g.selected_at(actor,role,&scope.id)?;}
    let (named,_)=named_target(g,actor,&scope.id,Some(user),None,false)?;
    let mut checks=vec![read_batch::Check::workspace(g,scope,"iam:ListGroups")];
    if user!=actor{
        checks.push(read_batch::Check::target(&scope.id,"iam:ViewMemberPermissions",g.user_arn(user)));
    }
    // The collection grants visibility of group binding summaries, not GetGroup
    // details. Keep the exact user's identity gate and group list gate separate.
    let (local,list,others)=local_collection(g,actor,scope,active,named,&checks)?;
    if !local||!list||!others{return Err(forbidden());}
    Ok(())
}

pub(super) fn page(g:&Graph,actor:&str,q:Query)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    let scope=q.scope.as_str();
    let obj=g.scopes.get(scope).ok_or_else(forbidden)?;
    if q.user.is_some()&&q.group.is_some(){return Err(bad("只能指定一种授权主体"));}
    let exact=q.user.as_deref().map(|id|("user",id)).or_else(||q.group.as_deref().map(|id|("group",id)));
    if let Some((_,id))=exact{
        if id.is_empty()||id.len()>256||id.chars().any(char::is_control){
            return Err(bad("授权主体或范围无效"));
        }
    }
    if q.all_projects&&obj.kind!="account"{return Err(bad("全部项目筛选仅适用于账号"));}
    let active=q.active_role.as_ref();
    if let Some(role)=active{g.selected_at(actor,role,scope)?;}
    // A named target is independently readable before any binding rows or
    // cross-project candidates are considered. Keep the group ARN aliases and
    // require the broader ListScopeRoleGrants decision except for one's own user.
    let (named,name)=named_target(g,actor,scope,q.user.as_deref(),q.group.as_deref(),q.all_projects)?;
    let (local,local_list,local_others)=local_collection(g,actor,obj,active,named,&[])?;
    if exact.is_some()&&!local_list{return Err(forbidden());}
    let exact_user=q.user.as_deref();
    let exact_projects:BTreeSet<_>=exact.filter(|_|q.all_projects).into_iter()
        .flat_map(|(kind,id)|g.grants.get(&(kind.into(),id.into())))
        .flatten().map(|(_,target)|target.as_str())
        .filter(|&target|g.scopes.get(target).is_some_and(|p|p.kind=="project"&&p.parent==scope)
            &&exact_user.is_none_or(|user|g.access(user,target))).collect();
    let children=||{
        let mut exact_targets=exact_projects.iter().copied();
        let mut catalogue=g.catalog_index.projects_in(scope).into_iter().flatten().map(String::as_str);
        std::iter::from_fn(move||if exact.is_some(){exact_targets.next()}else{catalogue.next()})
            .filter(|child|g.access(actor,child))
    };
    // A system session role can make structural access true without granting
    // account metadata. A project member still has a separate child-only
    // path; neither the account name nor its bindings are read on that path.
    if !local&&(exact.is_some()||!q.all_projects||!g.account_visible(actor,scope)
        ||g.workspace_member(actor,scope)||!g.has_account_membership(actor,scope)){
        return Err(forbidden());
    }
    let include_children=q.all_projects&&(active.is_none()||exact.is_some());
    // A cross-project query may be authorized by a child even when there
    // are no bindings there. Do not mistake row existence for permission.
    let admitted=Cell::new(local);
    let query=q.query.trim().to_lowercase();
    // The token is a continuation hint, never a grant. Context fingerprint
    // prevents accidental reuse in different queries; list permissions are rechecked.
    let mut cursor_context=vec![json!(actor),json!(scope),json!(q.all_projects),json!(query),
        json!(active.map(|x|[&x.account,&x.role]))];
    if let Some(user)=q.user.as_deref(){cursor_context.push(json!(user));}
    if let Some(group)=q.group.as_deref(){cursor_context.push(json!(["group",group]));}
    let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(&cursor_context).map_err(|_|bad("分页参数无效"))?);
    let after:Option<Key>=q.cursor.as_ref().map(|raw|->R<Key>{
        if raw.len()>4096{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (hash,key):(String,Key)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if hash!=context||!matches!(key.2.as_str(),"group"|"user")||
            exact.is_some_and(|(kind,id)|key.2!=kind||key.3!=id||
                (key.0!=scope&&(!q.all_projects||!g.scopes.get(&key.0).is_some_and(|p|p.kind=="project"&&p.parent==scope)))){return Err(bad("分页位置无效"));}
        Ok(key)
    }).transpose()?;
    let mut items=Vec::with_capacity(q.limit);
    let mut peers=include_children.then(children).into_iter().flatten().peekable();
    let own=(local_list&&exact.is_none()).then_some(scope);
    // Preserve the scope/subject/role cursor order; skip projects with no
    // candidate bindings before doing any RPC.
    let mut own=own;
    let targets=std::iter::from_fn(move ||{
        if own.is_some_and(|id|peers.peek().is_none_or(|&child|id<child)){own.take()}else{peers.next()}
    });
    let eligible=targets.filter(|&target|{
        !admitted.get() || (!after.as_ref().is_some_and(|key|target<key.0.as_str())
            && (g.grant_order.contains_key(target)||g.wildcard_order.contains_key(target)||exact.is_some()))
    });
    let mut ordered=eligible.peekable();
    let mut pending=Vec::new().into_iter();
    let mut windows=0usize;
    let mut shared=None;
    let targets=std::iter::from_fn(|| loop{
        if let Some(pair)=pending.next(){return Some(Ok(pair));}
        // The current scope retains the self-service path: ListRoleGrants
        // alone can show the caller's own direct bindings. Revocation is separate.
        if ordered.peek()==Some(&scope){
            ordered.next();
            return Some(Ok(Some((scope,local_others))));
        }
        let batch:Vec<_>=std::iter::from_fn(||{
            if ordered.peek()==Some(&scope){None}else{ordered.next()}
        }).take(if exact.is_some(){21}else{32}).collect();
        if batch.is_empty(){return None;}
        // Child workspaces require both actions; neither project membership
        // nor a single successful gate grants visibility into their bindings.
        if windows==1&&exact.is_some()&&ordered.peek().is_some(){
            // The first window stays cheap. If a later window is required,
            // compile at most one shared proof, scoped to this request.
            match workspace_project_authority::Authority::shared_grant_scopes(g,actor,active,scope,&batch){
                Ok(proofs)=>shared=proofs,
                Err(error)=>return Some(Err(error)),
            }
        }
        windows+=1;
        let verdicts=match if let Some(proofs)=shared.as_ref(){
            workspace_project_authority::Authority::grant_scope_rows(proofs,&batch)
        }else{
            workspace_project_authority::Authority::grant_scopes(g,actor,active,&batch)
        }{
            Ok(verdicts)=>verdicts,
            Err(e)=>return Some(Err(e)),
        };
        let mut allowed=Vec::new();
        for (target,visible) in batch.into_iter().zip(verdicts){
            if visible{admitted.set(true);allowed.push(Some((target,true)));}
        }
        pending=allowed.into_iter();
    });
    let mut last=None;
    let mut next_cursor=None;
    let list_check=exact.map(|_|(scope,local_others));
    let after=&after;
    let query=&query;
    let candidates=list_check.into_iter().map(|pair|Ok(Some(pair))).chain(targets)
        .flat_map(|result|read_batch::expand(result,|pair|pair.into_iter().flat_map(|(target,read_others)|{
        [(false,g.grant_order.get(target)),(true,g.wildcard_order.get(target))].into_iter().flat_map(move |(all,entries)|{
        let rows=entries.map(Vec::as_slice).unwrap_or_default();
        let first=exact.map_or(0,|subject_key|{
            rows.partition_point(|(kind,subject,_)| (kind.as_str(),subject.as_str())<subject_key)
        });
        let end=exact.map_or(rows.len(),|subject_key|{
            rows.partition_point(|(kind,subject,_)| (kind.as_str(),subject.as_str())<=subject_key)
        });
        let start=after.as_ref().filter(|key|target==key.0&&all==key.1).map_or(0,|key|{
            rows.partition_point(|(kind,subject,role)| (kind,subject,role)<=(&key.2,&key.3,&key.4))
        });
        let start=if after.as_ref().is_some_and(|key|(target,all)<(key.0.as_str(),key.1)){end}else{first.max(start).min(end)};
        rows[start..end].iter().filter_map(move |(kind,subject,role)|{
            if !read_others&&(kind!="user"||subject!=actor){return None;}
            let r=g.roles.get(role)?;
            let subject_name=match kind.as_str(){
                "user"=>g.users.get(subject)?.username.as_str(),
                "group"=>g.groups.get(subject).filter(|e|g.contains(&e.owner,target))?.name.as_str(),
                _=>return None,
            };
            if !query.is_empty()&&![subject_name,r.name.as_str(),g.scopes[target].name.as_str(),if all{"全部项目 *"}else{""}]
                .iter().any(|name|name.to_lowercase().contains(query)){return None;}
            g.can_reference(r,target).then_some(Ok((target,kind,subject,role,r,subject_name,all)))
        })
        })
    })));
    // The list gates authorize the relationship rows in their own scope.
    // Exact resource reads remain at the parent/detail endpoints.
    for row in candidates{
        let (target,kind,subject,role,r,subject_name,all)=row?;
        if items.len()==q.limit{
            next_cursor=Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&context,last.take().unwrap()))
                .map_err(|_|bad("分页位置无效"))?));
            break;
        }
        last=Some((target.to_owned(),all,kind.clone(),subject.clone(),role.clone()));
        items.push(json!({"kind":kind,"subject":subject,"subject_name":subject_name,"role":role,"role_name":r.name,"role_owner_kind":g.scopes[&r.owner].kind,"role_owner_name":g.scopes[&r.owner].name,
            "scope":target,"scope_name":g.scopes[target].name,"scope_kind":g.scopes[target].kind,"all_projects":all}));
    }
    if !admitted.get(){return Err(forbidden());}
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next_cursor,"subject_name":name}))
}
