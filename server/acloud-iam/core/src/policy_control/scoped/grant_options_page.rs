//! Bounded, authorized grant-form options over the common target ancestry.
use super::*;
use std::ops::Bound::{Excluded,Unbounded};

#[derive(Clone,Copy,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
enum Kind { Role, Group }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    account: String,
    user: Option<String>,
    group: Option<String>,
    fixed_role: Option<String>,
    target: GrantTarget,
    active_role: Option<ActiveRole>,
    kind: Kind,
    #[serde(default)]
    for_group: bool,
    #[serde(default)]
    query: String,
    cursor: Option<String>,
    limit: usize,
}

pub(super) fn require_targets(
    g:&Graph,actor:&str,scopes:&[&str],active:Option<&ActiveRole>,
)->R<()>{
    const ACTION:&str="iam:ListGrantOptions";
    // Keep the common one-scope request on its existing single check.
    if let [scope]=scopes{return default_roles::require(g,actor,scope,ACTION,None,active);}
    for chunk in scopes.chunks(64){
        let mut checks=Vec::with_capacity(chunk.len());
        let mut local_failure=None;
        for scope in chunk{
            let workspace=&g.scopes[*scope]; // grant_scopes already validated these
            let valid=(||->R<()>{
                if !g.access(actor,scope)||g.scope_arn(workspace).is_none(){return Err(forbidden());}
                if let Some(role)=active{g.selected_at(actor,role,scope)?;}
                Ok(())
            })();
            if let Err(error)=valid{local_failure=Some(error);break;}
            checks.push(read_batch::Check::workspace(g,workspace,ACTION));
        }
        let refs=checks.iter().collect::<Vec<_>>();
        let decisions=read_batch::visibility(g,actor,active,&refs)?;
        if decisions.len()!=refs.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
        for decision in decisions{
            match decision{
                Decision::Allow=>{},
                Decision::ExplicitDeny|Decision::ImplicitDeny=>return Err(forbidden()),
                _=>return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定")),
            }
        }
        if let Some(error)=local_failure{return Err(error);}
    }
    Ok(())
}

/// Fixed-role pickers share the write's exact role read and binding
/// evaluation. The optional subject-list decision controls whether the
/// picker may consult existing binding edges in that target.
pub(super) fn fixed_role_targets<'a>(
    g:&Graph,actor:&str,scopes:&[&'a str],role_id:&str,active:Option<&ActiveRole>,collection:Option<&'static str>,
)->R<BTreeSet<&'a str>>{
    let role=g.roles.get(role_id).filter(|r|scopes.iter().all(|scope|g.can_reference(r,scope))).ok_or_else(forbidden)?;
    let arn=g.entry_arn(IamKind::Role,role).ok_or_else(forbidden)?;
    let width=3+usize::from(collection.is_some());
    let mut readable=BTreeSet::new();
    for chunk in scopes.chunks(32){
        let mut checks=Vec::with_capacity(chunk.len()*width);
        for &scope in chunk{
            if let Some(action)=collection{checks.push(read_batch::Check::workspace(g,&g.scopes[scope],action));}
            checks.push(read_batch::Check::entry(g,scope,IamKind::Role,role));
            checks.push(default_roles::binding_check(g,actor,scope,role,false,false,active)?);
            checks.push(read_batch::Check::target(scope,"iam:ListRoleSubjects",Some(arn.clone())));
        }
        let decisions=read_batch::visibility(g,actor,active,&checks.iter().collect::<Vec<_>>())?;
        if decisions.len()!=checks.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
        for (&scope,result) in chunk.iter().zip(decisions.chunks_exact(width)){
            if !default_roles::check_outcome(&result[..width-1])?{return Err(forbidden());}
            if default_roles::check_outcome(&result[width-1..])?{readable.insert(scope);}
        }
    }
    Ok(readable)
}

pub(super) fn is_visible_duplicate(g:&Graph,kind:&str,id:&str,role:&str,readable:&BTreeSet<&str>)->bool{
    !readable.is_empty()&&g.grants.get(&(kind.into(),id.into())).into_iter().flatten()
        .any(|(bound,scope)|bound==role&&readable.contains(scope.as_str()))
}

// Every option needs a positive decision in every selected scope. Keep matched
// indexes rather than joining results from different roles or resources.
pub(super) fn allowed_options<'a>(
    g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,scopes:&[&'a str],
    chunk:&[(&'a Entry,IamKind)],
)->R<Vec<bool>>{
    let checks=chunk.iter().enumerate().flat_map(|(i,&(item,kind))|scopes.iter().map(move|scope|
        Ok((i,read_batch::Check::entry(g,scope,kind,item)))));
    let mut allowed=vec![0;chunk.len()];
    for index in read_batch::rows(g,actor,active,63,checks){allowed[index?]+=1;}
    Ok(allowed.into_iter().map(|count|count==scopes.len()).collect())
}

/// Role candidates are operations, not general role reads. For every
/// candidate use the same GrantRole binding context as the eventual write.
fn grantable_roles<'a>(
    g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,scopes:&[&'a str],all:bool,
    candidates:&[(&'a Entry,IamKind)],
)->R<Vec<bool>>{
    let pairs=candidates.iter().enumerate().flat_map(|(i,&(role,_))|scopes.iter().map(move|&scope|{
        Ok((i,[
            read_batch::Check::entry(g,scope,IamKind::Role,role),
            default_roles::binding_check(g,actor,scope,role,false,all,active)?,
        ]))
    }));
    let mut allowed=vec![0;candidates.len()];
    for index in read_batch::paired_rows(g,actor,active,63,pairs){allowed[index?]+=1;}
    Ok(allowed.into_iter().map(|count|count==scopes.len()).collect())
}

pub(super) fn page(g:&Graph,actor:&str,q:Query)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    if q.group.is_some()&&matches!(&q.target,GrantTarget::Projects{ids} if ids.len()>50){
        return Err(bad("一次最多选择 50 个项目"));
    }
    let scopes=grant_scopes(g,actor,&q.account,&q.target)?;
    let active=q.active_role.as_ref();
    let all=matches!(q.target,GrantTarget::AllProjects);
    let fixed=if let Some(role)=q.fixed_role.as_deref(){
        if !matches!(q.kind,Kind::Group)||!q.for_group||all||q.user.is_some()||q.group.is_some(){
            return Err(bad("指定角色时仅支持账号或指定项目的用户组选项"));
        }
        Some((role,fixed_role_targets(g,actor,&scopes,role,active,None)?))
    }else{
        require_targets(g,actor,&scopes,active)?;
        None
    };
    // This optional filter is for one exact, already selected editable user.
    // Guard subject details before using existing edges to filter choices.
    // For groups, ListRoleGrants and GetGroup protect these edges. The picker
    // is read-only; the write independently checks GrantRole in each target.
    if q.user.is_some()&&q.group.is_some(){return Err(bad("只能指定一种授权主体"));}
    let linked=if all{
        if let Some(user)=q.user.as_deref(){
            let canonical=g.user_id(user).ok_or_else(forbidden)?;
            default_roles::require(g,actor,&q.account,"iam:ListRoleGrants",None,active)?;
            if !g.tenant_binding_recipient(canonical,&q.account)
                ||!g.iam_read_checked(actor,&q.account,active,IamKind::User,g.user_arn(canonical).as_deref())?{
                return Err(forbidden());
            }
            g.project_wildcards.get(&("user".into(),canonical.to_owned())).into_iter().flatten()
                .filter(|(a,_)|a==&q.account).map(|(_,r)|r.as_str()).collect()
        }else if let Some(group)=q.group.as_deref(){
            if !matches!(q.kind,Kind::Role)||!q.for_group||group.is_empty()||group.len()>256{
                return Err(bad("指定用户组时仅支持角色选项"));
            }
            let entry=g.groups.get(group).filter(|entry|entry.owner==q.account).ok_or_else(forbidden)?;
            default_roles::require(g,actor,&q.account,"iam:ListRoleGrants",None,active)?;
            if !g.iam_entry_refs_read_checked(actor,&q.account,active,IamKind::Group,entry)?{return Err(forbidden());}
            g.project_wildcards.get(&("group".into(),group.to_owned())).into_iter().flatten()
                .filter(|(account,_)|account==&q.account).map(|(_,role)|role.as_str()).collect()
        }else{BTreeSet::new()}
    }else if let Some(group)=q.group.as_deref(){
        if !matches!(q.kind,Kind::Role)||!q.for_group||group.is_empty()||group.len()>256{
            return Err(bad("指定用户组时仅支持角色选项"));
        }
        let entry=g.groups.get(group).filter(|e|g.access(actor,&e.owner)
            &&scopes.iter().all(|scope|g.contains(&e.owner,scope))).ok_or_else(forbidden)?;
        if scopes.len()>1&&entry.owner!=q.account{return Err(forbidden());}
        for scope in &scopes{
            default_roles::require(g,actor,scope,"iam:ListRoleGrants",None,active)?;
            if !g.iam_entry_refs_read_checked(actor,scope,active,IamKind::Group,entry)?{return Err(forbidden());}
        }
        // GrantTargets writes every binding atomically. Hide a role already
        // directly bound in ANY target, or the whole batch would conflict.
        g.grants.get(&("group".to_owned(),group.to_owned())).into_iter().flatten()
            .filter(|(_,scope)|scopes.binary_search(&scope.as_str()).is_ok())
            .map(|(role,_)|role.as_str()).collect::<BTreeSet<_>>()
    }else if let Some(user)=q.user.as_deref(){
        if scopes.len()!=1||!matches!(q.kind,Kind::Role)||q.for_group||user.is_empty()||user.len()>256{
            return Err(bad("指定用户时仅支持单一范围的角色选项"));
        }
        let scope=scopes[0];
        let canonical=g.user_id(user).ok_or_else(forbidden)?;
        let arn=g.user_arn(canonical).ok_or_else(forbidden)?;
        if (scope!="system"&&!g.tenant_binding_recipient(canonical,scope))
            ||!g.iam_read_checked(actor,scope,active,IamKind::User,Some(arn.as_str()))?{
            return Err(forbidden());
        }
        // Duplicate filtering reads role bindings, not workspace administration.
        // Without that read capability, don't consult existing grants at all.
        let may_see=match default_roles::require(g,actor,scope,"iam:ListRoleGrants",None,active){
            Ok(())=>true,Err(Fault(StatusCode::FORBIDDEN|StatusCode::NOT_FOUND,_))=>false,Err(e)=>return Err(e),
        };
        if may_see{
            g.grants.get(&("user".to_owned(),canonical.to_owned())).into_iter().flatten()
                .filter(|(_,s)|s==scope).map(|(r,_)|r.as_str()).collect::<BTreeSet<_>>()
        }else{BTreeSet::new()}
    }else{BTreeSet::new()};
    let query=q.query.trim().to_lowercase();
    let mut cursor_context=vec![json!(actor),json!(q.account),json!(scopes),json!(all),json!(query),json!(q.kind),
        json!(q.for_group),json!(active.map(|a|[&a.account,&a.role]))];
    if let Some(role)=q.fixed_role.as_deref(){cursor_context.push(json!(["fixed_role",role]));}
    if let Some(user)=q.user.as_deref(){cursor_context.push(json!(user));}
    if let Some(group)=q.group.as_deref(){cursor_context.push(json!(["group",group]));}
    let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(&cursor_context).map_err(|_|bad("分页参数无效"))?);
    let after:Option<(String,String)>=q.cursor.as_ref().map(|raw|->R<(String,String)>{
        if raw.len()>4096{return Err(bad("分页位置无效"));}
        let data=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (hash,key):(String,(String,String))=serde_json::from_slice(&data).map_err(|_|bad("分页位置无效"))?;
        if hash!=context{return Err(bad("分页位置无效"));}
        Ok(key)
    }).transpose()?;
    let owners:BTreeSet<_>=g.ancestry(scopes[0]).into_iter()
        .filter(|owner|scopes.iter().all(|target|g.contains(owner,target))).collect();
    let mut items=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut next_cursor=None;
    'owners:for owner in owners{
        if all&&matches!(q.kind,Kind::Group)&&owner!=q.account{continue;}
        if after.as_ref().is_some_and(|key|owner<key.0.as_str()){continue;}
        let span=match q.kind{
            Kind::Role=>g.catalog_index.roles_in(owner),
            Kind::Group if g.access(actor,owner)=>g.catalog_index.groups_in(owner),
            Kind::Group=>None,
        };
        let Some(ids)=span else{continue;};
        let bound=after.as_ref().filter(|key|key.0==owner).map_or("",|key|key.1.as_str());
        let mut candidates=ids.range::<str,_>((Excluded(bound),Unbounded)).filter_map(|id|{
            if linked.contains(id.as_str()){return None;}
            let (item,kind)=match q.kind{
                Kind::Role=>(&g.roles[id],IamKind::Role),
                Kind::Group=>(&g.groups[id],IamKind::Group),
            };
            if !query.is_empty()&&![item.id.as_str(),item.name.as_str()].into_iter().any(|v|v.to_lowercase().contains(&query)){
                return None;
            }
            if kind==IamKind::Role&&(all&&!project_wildcard::eligible_role(item,&q.account)
                ||scopes.iter().any(|s|!g.can_reference(item,s))){
                return None;
            }
            Some((item,kind))
        });
        loop{
            let chunk:Vec<_>=candidates.by_ref().take((q.limit-items.len()+1).clamp(16,64)).collect();
            if chunk.is_empty(){break;}
            let allowed=match q.kind{
                Kind::Role=>grantable_roles(g,actor,active,&scopes,all,&chunk)?,
                Kind::Group=>allowed_options(g,actor,active,&scopes,&chunk)?,
            };
            for ((item,_),allowed) in chunk.into_iter().zip(allowed){
                if !allowed{continue;}
                if fixed.as_ref().is_some_and(|(role,readable)|is_visible_duplicate(g,"group",&item.id,role,readable)){
                    continue;
                }
                if items.len()==q.limit{
                    next_cursor=Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&context,last.take().unwrap()))
                        .map_err(|_|bad("分页位置无效"))?));
                    break 'owners;
                }
                let owned=&g.scopes[&item.owner];
                items.push(json!({"id":item.id,"name":item.name,"owner_kind":owned.kind,"owner_name":owned.name}));
                last=Some((owner.to_owned(),item.id.clone()));
            }
        }
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next_cursor}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SystemQuery {
    active_role: Option<ActiveRole>,
    #[serde(default)]
    query: String,
    cursor: Option<String>,
    limit: usize,
}

/// IAM system grants target personal users only. This picker does not need
/// access to the Account Console, or to any user/group directory.
pub(super) fn system_page(g:&Graph,actor:&str,q:SystemQuery)->R<Value>{
    const SCOPE:&str="system";
    if !(1..=100).contains(&q.limit)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    let active=q.active_role.as_ref();
    require_targets(g,actor,&[SCOPE],active)?;
    let query=q.query.trim().to_lowercase();
    let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(&json!([
        "iam_system_grant_options",actor,&query,active.map(|a|[&a.account,&a.role]),
    ])).map_err(|_|bad("分页位置无效"))?);
    let after=q.cursor.as_deref().map(|raw|->R<String>{
        if raw.len()>4096{return Err(bad("分页位置无效"));}
        let data=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (key,id):(String,String)=serde_json::from_slice(&data).map_err(|_|bad("分页位置无效"))?;
        if key!=context{return Err(bad("分页位置无效"));}
        Ok(id)
    }).transpose()?;
    let mut roles=g.catalog_index.roles_in(SCOPE).into_iter().flat_map(|ids|
        ids.range::<str,_>((Excluded(after.as_deref().unwrap_or("")),Unbounded)))
        .filter_map(|id|g.roles.get(id))
        .filter(|role|g.can_reference(role,SCOPE)&&
            (query.is_empty()||role.name.to_lowercase().contains(&query)||role.id.to_lowercase().contains(&query)));
    let mut items=Vec::with_capacity(q.limit);
    let mut last=None;
    let next_cursor='pages:loop{
        let chunk:Vec<_>=roles.by_ref().take((q.limit-items.len()+1).clamp(16,64)).collect();
        if chunk.is_empty(){break None;}
        let mut checks=Vec::with_capacity(2*chunk.len());
        let mut ends=Vec::with_capacity(chunk.len());
        for role in &chunk{
            checks.push(read_batch::Check::entry(g,SCOPE,IamKind::Role,role));
            checks.extend(default_roles::binding_checks(g,actor,SCOPE,role,false,false,active)?);
            ends.push(checks.len());
        }
        let refs=checks.iter().collect::<Vec<_>>();
        let decisions=read_batch::visibility(g,actor,active,&refs)?;
        if decisions.len()!=refs.len(){
            return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));
        }
        let mut start=0;
        let results=ends.into_iter().map(|end|{
            let result=default_roles::check_outcome(&decisions[start..end]);
            start=end;
            result
        }).collect::<R<Vec<_>>>()?;
        for (role,allowed) in chunk.into_iter().zip(results){
            if !allowed{continue;}
            if items.len()==q.limit{
                let cursor=URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&context,last))
                    .map_err(|_|bad("分页位置无效"))?);
                break 'pages Some(cursor);
            }
            items.push(json!({"id":role.id,"name":role.name,"owner_kind":"system"}));
            last=Some(role.id.as_str());
        }
    };
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next_cursor}))
}
