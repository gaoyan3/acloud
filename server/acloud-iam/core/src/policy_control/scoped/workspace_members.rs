//! Bounded console member directory, pinned to one authoritative graph per page.
use super::*;
use std::collections::HashMap;
use std::ops::Bound::{Excluded,Unbounded};

#[derive(Default)]
pub(super) struct Index{
    pub(super) direct:BTreeMap<String,BTreeSet<String>>,
    pub(super) account_extra:BTreeMap<String,BTreeSet<String>>,
    // Same pinned graph as the membership sets. This bypasses repeated
    // string folding and catalogue lookups, not scope authorization.
    search_names:HashMap<String,(String,String)>,
}
impl Index{
    pub(super) fn new(scopes:&BTreeMap<String,Scope>,
        members:&BTreeMap<String,BTreeMap<String,bool>>,
        suspended:&BTreeMap<String,BTreeSet<String>>,
        users:&BTreeMap<String,User>)->Self{
        let mut index=Self::default();
        for (user,entries) in members{
            for id in entries.keys(){
                let Some(scope)=scopes.get(id) else{continue;};
                index.direct.entry(id.clone()).or_default().insert(user.clone());
                if scope.kind=="project"{
                    index.account_extra.entry(scope.parent.clone()).or_default().insert(user.clone());
                }
            }
        }
        for (user,accounts) in suspended{
            for account in accounts{
                index.account_extra.entry(account.clone()).or_default().insert(user.clone());
            }
        }
        for id in members.keys().chain(suspended.keys()){
            if let Some(u)=users.get(id){
                index.search_names.entry(id.clone()).or_insert_with(||(u.username.to_lowercase(),u.name.to_lowercase()));
            }
        }
        index
    }

    fn search_matches(&self,id:&str,term:&str)->Option<bool>{
        self.search_names.get(id).map(|(login,name)|login.contains(term)||name.contains(term))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query{
    scope:String,
    for_group:Option<String>,
    #[serde(default)]
    query:String,
    limit:usize,
    cursor:Option<String>,
    active_role:Option<ActiveRole>,
}

fn workspace_target(g:&Graph,scope:&Scope)->Option<Resource>{
    Some(Resource{id:g.scope_arn(scope)?,owner:scope.id.clone(),name:String::new(),resource_type:"iam-target".into()})
}

/// List permission controls the collection, not individual writes.
fn authorize(g:&Graph,actor:&str,scope:&Scope,active:Option<&ActiveRole>)->R<()>{
    default_roles::require(g,actor,&scope.id,"iam:ListUsers",Some(workspace_target(g,scope).ok_or_else(forbidden)?.id),active)
}

// The picker is read-only. Preserve the exact canonical and alias write
// preflight decisions, then the independent directory permission.
fn authorize_group_picker(g:&Graph,actor:&str,scope:&Scope,entry:&Entry,active:Option<&ActiveRole>)->R<()>{
    let directory=workspace_target(g,scope).ok_or_else(forbidden)?;
    let primary=Resource{id:g.entry_arn(IamKind::Group,entry).unwrap_or_else(||directory.id.clone()),
        ..directory.clone()};
    let alias=g.group_codes.get(&entry.id).and_then(|_|g.entry_arn_leaf(IamKind::Group,entry,None))
        .filter(|id|id!=&primary.id)
        .map(|id|Resource{id,..directory.clone()});
    let mut checks=vec![("iam:AddGroupMember",&primary)];
    if let Some(alias)=alias.as_ref(){checks.push(("iam:AddGroupMember",alias));}
    checks.push(("iam:ListUsers",&directory));
    // Bindings depend only on the owning workspace, which is identical
    // for both group spellings and the collection check.
    let all=g.resolve(actor,&directory,None);
    let selected=active.map(|role|g.resolve(actor,&directory,Some(role))).filter(|ids|ids!=&all);
    if !group_picker_batch_fits(checks.len(),&all,selected.as_deref()){
        // Keep the existing transport headroom for unusually wide bindings.
        // This fallback checks the same three targets, never candidate rows.
        default_roles::authorize_change(g,actor,&Change::GroupMembers{group:entry.id.clone(),users:vec![]},active)?;
        return authorize(g,actor,scope,active);
    }
    let width=if selected.is_some(){2}else{1};
    let mut inputs=Vec::with_capacity(checks.len()*width);
    let mut bases=String::with_capacity(inputs.capacity());
    for (action,target) in &checks{
        inputs.push(attachment_input(g,actor,action,target,&all));
        bases.push('a');
        if let Some(selected)=&selected{
            inputs.push(attachment_input(g,actor,action,target,selected));
            bases.push('s');
        }
    }
    let decisions=g.evaluate_logged(inputs,g.decision_log(actor,active,&bases))?;
    if decisions.len()!=checks.len()*width{return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
    // Match the old short-circuit precedence for individual decisions:
    // a denial cannot become an Allow or be masked by a later check.
    for decisions in decisions.chunks_exact(width){
        let decision=if decisions[0]==Decision::Allow{*decisions.last().unwrap()}else{decisions[0]};
        if !default_roles::check_outcome(&[decision])?{return Err(forbidden());}
    }
    Ok(())
}

fn group_picker_batch_fits(targets:usize,all:&[&str],selected:Option<&[&str]>)->bool{
    // JSON strings use at most six encoded bytes per source byte.
    // Reserve fixed space for caller, resource and attributes per check.
    let bound=|ids:&[&str]|ids.iter().fold(4096usize,|n,id|{
        n.saturating_add(id.len().saturating_mul(6).saturating_add(3))
    });
    targets.saturating_mul(bound(all).saturating_add(selected.map_or(0,bound)))<=500*1024
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn picker_keeps_transport_headroom_for_wide_bindings(){
        assert!(group_picker_batch_fits(3,&["a/default/short"],Some(&["a/default/short"])));
        let long="a".repeat(200);
        let ids=vec![long.as_str();140];
        assert!(group_picker_batch_fits(2,&ids,None));
        assert!(!group_picker_batch_fits(3,&ids,Some(&ids)));
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ActionQuery{
    scope:String,
    user:String,
    active_role:Option<ActiveRole>,
}

pub(super) fn action_capabilities(g:&Graph,actor:&str,q:ActionQuery)->R<Value>{
    let scope=g.scopes.get(&q.scope).ok_or_else(forbidden)?;
    let is_account=scope.kind=="account";
    if !is_account&&scope.kind!="project"{return Err(bad("请选择账号或项目"));}
    let active=q.active_role.as_ref();
    if let Some(role)=active{g.selected_at(actor,role,&scope.id)?;}
    if !g.access(actor,&scope.id){return Err(forbidden());}
    authorize(g,actor,scope,active)?;
    let (direct,inherited)=g.scoped_membership(&q.user,&scope.id);
    if !g.users.contains_key(&q.user)||!(direct||inherited||is_account&&(
        g.has_account_membership(&q.user,&scope.id)||g.account_disabled(&q.user,&scope.id))){
        return Err(not_found());
    }
    let mut toggle=false;
    let mut remove_account=false;
    let mut remove_project=false;
    if is_account{
        let target=g.user_arn(&q.user).or_else(||g.scope_arn(scope));
        let mut checks=vec![read_batch::Check::target(&scope.id,"iam:SetAccountMemberAccess",target.clone())];
        if g.account_owners.get(&scope.id)!=Some(&q.user){
            checks.push(read_batch::Check::target(&scope.id,"iam:RemoveAccountMember",target));
        }
        let decisions=action_decisions(g,actor,active,&checks)?;
        toggle=default_roles::check_outcome(&decisions[..1])?;
        remove_account=default_roles::check_outcome(&decisions[1..])?;
    }else if direct{
        match default_roles::member_removal_checks(g,actor,&q.user,&scope.id,active){
            Ok(checks)=>remove_project=default_roles::check_outcome(&action_decisions(g,actor,active,&checks)?)?,
            Err(Fault(StatusCode::FORBIDDEN|StatusCode::NOT_FOUND,_))=>{},
            Err(error)=>return Err(error),
        }
    }
    Ok(json!({"can_set_account_access":toggle,"can_remove_account_member":remove_account,
        "can_remove_project_member":remove_project}))
}

fn action_decisions(g:&Graph,actor:&str,active:Option<&ActiveRole>,checks:&[read_batch::Check<'_>])->R<Vec<Decision>>{
    let decisions=read_batch::visibility(g,actor,active,&checks.iter().collect::<Vec<_>>())?;
    if decisions.len()!=checks.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
    Ok(decisions)
}

// Ordinary member lists and mutation selectors share seek order, not
// authorization or candidate eligibility.
fn indexed_ids<'a>(g:&'a Graph,scope:&Scope,from:&'a str,include_account_extra:bool)->impl Iterator<Item=&'a String>+use<'a>{
    let index=&g.workspace_member_index;
    let mut direct=index.direct.get(&scope.id).into_iter().flat_map(move |set|set.range::<str,_>((Excluded(from),Unbounded))).peekable();
    let extra=if scope.kind=="project"{index.direct.get(&scope.parent)}
        else if include_account_extra{index.account_extra.get(&scope.id)}else{None};
    let mut extra=extra.into_iter().flat_map(move |set|set.range::<str,_>((Excluded(from),Unbounded))).peekable();
    std::iter::from_fn(move || match (direct.peek(),extra.peek()){
        (Some(d),Some(e)) if d==e=>{extra.next();direct.next()},
        (Some(d),Some(e)) if d>e=>extra.next(),
        (Some(_),_)=>direct.next(),
        (None,Some(_))=>extra.next(),
        (None,None)=>None,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GrantUserQuery{
    account:String,
    role:String,
    target:GrantTarget,
    active_role:Option<ActiveRole>,
    #[serde(default)]
    query:String,
    limit:usize,
    cursor:Option<String>,
}

pub(super) fn grant_user_page(g:&Graph,actor:&str,q:GrantUserQuery)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256||matches!(q.target,GrantTarget::AllProjects){
        return Err(bad("授权用户选项参数无效"));
    }
    let scopes=grant_scopes(g,actor,&q.account,&q.target)?;
    let active=q.active_role.as_ref();
    let readable=grant_options_page::fixed_role_targets(g,actor,&scopes,&q.role,active,"iam:ListUsers")?;
    let search=q.query.trim().to_lowercase();
    let ctx=crate::scoped_policy::fingerprint(&serde_json::to_vec(&json!([
        "fixed_role_grant_users",actor,&q.account,&q.role,&scopes,active.map(|r|[&r.account,&r.role]),&search
    ])).map_err(|_|bad("分页参数无效"))?);
    let after=q.cursor.as_deref().map(|raw|->R<String>{
        if raw.len()>1024{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (hash,key):(String,String)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if hash!=ctx||key.is_empty()||key.len()>48{return Err(bad("分页位置无效"));}
        Ok(key)
    }).transpose()?;
    // Projects share the same parent, so the narrowest direct project
    // index minimizes work before the membership intersection.
    let seed=scopes.iter().min_by_key(|&&id|g.workspace_member_index.direct.get(id).map_or(0,BTreeSet::len))
        .ok_or_else(forbidden)?;
    let mut items=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut next_cursor=None;
    for id in indexed_ids(g,&g.scopes[*seed],after.as_deref().unwrap_or(""),false){
        // Only consult names for IDs from the admitted scope's ordered index.
        // Membership intersection and readable duplicate rules still apply below.
        let matched=if search.is_empty(){None}else{g.workspace_member_index.search_matches(id,&search)};
        if matched==Some(false){continue;}
        let Some(user)=g.users.get(id) else{continue;};
        if !search.is_empty()&&matched.is_none()
            &&!user.username.to_lowercase().contains(&search)&&!user.name.to_lowercase().contains(&search){
            continue;
        }
        if !scopes.iter().all(|scope|g.tenant_binding_recipient(id,scope)){continue;}
        if grant_options_page::is_visible_duplicate(g,"user",id,&q.role,&readable){continue;}
        if items.len()==q.limit{
            next_cursor=Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&ctx,last.take().unwrap()))
                .map_err(|_|bad("分页位置无效"))?));
            break;
        }
        items.push(json!({"id":id,"username":user.username,"name":user.name}));
        last=Some(id);
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next_cursor}))
}

pub(super) fn page(g:&Graph,actor:&str,q:Query)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    let scope=q.scope.as_str();
    let obj=g.scopes.get(scope).ok_or_else(forbidden)?;
    let is_account=obj.kind=="account";
    if !is_account&&obj.kind!="project"{return Err(bad("请选择账号或项目"));}
    let active=q.active_role.as_ref();
    if let Some(role)=active{g.selected_at(actor,role,scope)?;}
    // This endpoint lists one directory. Navigating to an account from a
    // child project does not authorize the parent directory or require scans
    // of its other projects. An empty page means the authorized list is empty.
    if !g.access(actor,scope){return Err(forbidden());}
    if let Some(group)=q.for_group.as_ref(){
        let entry=g.groups.get(group).filter(|entry|entry.owner==scope).ok_or_else(forbidden)?;
        authorize_group_picker(g,actor,obj,entry,active)?;
    }else{
        authorize(g,actor,obj,active)?;
    }
    let query=q.query.trim().to_lowercase();
    let mut context=json!([actor,scope,query,active.map(|r|[&r.account,&r.role])]);
    if let Some(group)=q.for_group.as_ref(){context.as_array_mut().unwrap().push(json!(group));}
    let ctx=crate::scoped_policy::fingerprint(&serde_json::to_vec(&context).map_err(|_|bad("分页参数无效"))?);
    let after:Option<String>=q.cursor.as_ref().map(|raw|->R<String>{
        if raw.len()>1024{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (hash,key):(String,String)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if hash!=ctx||key.is_empty()||key.len()>48{return Err(bad("分页位置无效"));}
        Ok(key)
    }).transpose()?;
    let from=after.as_deref().unwrap_or("");
    let mut items=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut next_cursor=None;
    let candidates=indexed_ids(g,obj,from,true).filter_map(|id|{
        // The search index can only be consulted for IDs in this authorized
        // workspace. The group selector also searches descriptions and keeps
        // its independent filtering and mutation permissions.
        let matched=(!query.is_empty()&&q.for_group.is_none())
            .then(||g.workspace_member_index.search_matches(id,&query)).flatten();
        if matched==Some(false){return None;}
        let u=g.users.get(id)?;
        let details=q.for_group.as_ref().and_then(|_|g.personal_details.get(id));
        if !query.is_empty()&&matched.is_none()
            &&!u.username.to_lowercase().contains(&query)&&!u.name.to_lowercase().contains(&query)
            &&!details.is_some_and(|d|d.description.to_lowercase().contains(&query)){return None;}
        if let Some(group)=q.for_group.as_ref(){
            if !g.tenant_binding_recipient(id,scope)||g.members_by_group.get(group).is_some_and(|ids|ids.contains(id)){return None;}
        }
        let (direct,inherited)=g.scoped_membership(id,scope);
        let project_only=is_account&&!direct&&g.has_account_membership(id,scope);
        let disabled=g.account_disabled(id,scope);
        if !direct&&!inherited&&!project_only&&!(is_account&&disabled){return None;}
        Some((id,u,direct,inherited,project_only,disabled,details))
    });
    for (id,u,direct,inherited,project_only,disabled,details) in candidates{
        if items.len()==q.limit{
            next_cursor=Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&ctx,last.take().unwrap()))
                .map_err(|_|bad("分页位置无效"))?));
            break;
        }
        if q.for_group.is_some(){
            items.push(json!({"id":id,"username":u.username,"name":u.name,"description":details.map(|d|d.description.as_str())}));
            last=Some(id);continue;
        }
        let owner_scope=if is_account{scope}else{&obj.parent};
        items.push(json!({"id":id,"arn":g.user_arn(id),"username":u.username,"name":u.name,
            "project_only":project_only,"disabled":disabled,
            "inherited_from_account":inherited,"direct_membership":direct,
            "is_account_owner":g.account_owners.get(owner_scope)==Some(id)}));
        last=Some(id);
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next_cursor}))
}
