//! Bounded console member directory, pinned to one authoritative graph per page.
use super::*;
use std::ops::Bound::{Excluded,Unbounded};

#[derive(Default)]
pub(super) struct Index{
    pub(super) direct:BTreeMap<String,BTreeSet<String>>,
    pub(super) account_extra:BTreeMap<String,BTreeSet<String>>,
}
impl Index{
    pub(super) fn new(scopes:&BTreeMap<String,Scope>,
        members:&BTreeMap<String,BTreeMap<String,bool>>,
        suspended:&BTreeMap<String,BTreeSet<String>>)->Self{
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
        index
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

/// One collection decision for the selected scope. The other checks in
/// the same request are only UI operation hints, never row/field gates.
fn authorize(g:&Graph,actor:&str,scope:&Scope,active:Option<&ActiveRole>)->R<(bool,bool)>{
    let target=workspace_target(g,scope).ok_or_else(forbidden)?;
    let parent=(scope.kind=="project"&&active.is_none()&&g.access(actor,&scope.parent))
        .then(||g.scopes.get(&scope.parent).and_then(|p|workspace_target(g,p))).flatten();
    let mut checks=vec![("iam:ListUsers",&target)];
    if active.is_none(){checks.push(("iam:ManageWorkspace",&target));}
    if let Some(parent)=&parent{checks.push(("iam:ManageWorkspace",parent));}
    let decisions=evaluate_scoped_many(g,actor,&checks,active)?;
    match decisions.first(){
        Some(Decision::Allow)=>Ok((decisions.get(1)==Some(&Decision::Allow),decisions.get(2)==Some(&Decision::Allow))),
        Some(Decision::ExplicitDeny|Decision::ImplicitDeny)=>Err(forbidden()),
        _=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定")),
    }
}

pub(super) fn page(g:&Graph,actor:&str,q:Query)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    let scope=q.scope.as_str();
    let obj=g.scopes.get(scope).ok_or_else(forbidden)?;
    let is_account=obj.kind=="account";
    if !is_account&&obj.kind!="project"{return Err(bad("请选择账号或项目"));}
    let active=q.active_role.as_ref();
    if let Some(role)=active{g.selected_at(actor,role,scope)?;}
    if !g.access(actor,scope){
        if q.for_group.is_some(){return Err(forbidden());}
        if !is_account||!g.account_visible(actor,scope){return Err(forbidden());}
        if !read_batch::any_list_workspace(g,actor,scope)?{return Err(forbidden());}
        // A project-only viewer may enter its containing account's workspace,
        // but cannot list the account's people from that broader scope.
        return Ok(json!({"revision":g.revision,"items":[],"next_cursor":null}));
    }
    if let Some(group)=q.for_group.as_ref(){
        let entry=g.groups.get(group).filter(|entry|entry.owner==scope).ok_or_else(forbidden)?;
        if !g.access(actor,&entry.owner){return Err(forbidden());}
        default_roles::authorize_change(g,actor,&Change::GroupMembers{group:group.clone(),users:vec![]},active)?;
    }
    let (manager,parent_manager)=authorize(g,actor,obj,active)?;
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
    let index=&g.workspace_member_index;
    let mut direct=index.direct.get(scope).into_iter().flat_map(|set|set.range::<str,_>((Excluded(from),Unbounded))).peekable();
    let extra=if is_account{index.account_extra.get(scope)}else{index.direct.get(&obj.parent)};
    let mut extra=extra.into_iter().flat_map(|set|set.range::<str,_>((Excluded(from),Unbounded))).peekable();
    let mut items=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut next_cursor=None;
    let candidates=std::iter::from_fn(move || match (direct.peek(),extra.peek()){
        (Some(d),Some(e)) if d==e=>{extra.next();direct.next()},
        (Some(d),Some(e)) if d>e=>extra.next(),
        (Some(_),_)=>direct.next(),
        (None,Some(_))=>extra.next(),
        (None,None)=>None,
    }).filter_map(|id|{
        let u=g.users.get(id)?;
        let details=q.for_group.as_ref().and_then(|_|g.personal_details.get(id));
        // Reject text misses before walking memberships, after scope authorization.
        if !query.is_empty()&&!u.username.to_lowercase().contains(&query)&&!u.name.to_lowercase().contains(&query)
            &&!details.is_some_and(|d|d.description.to_lowercase().contains(&query)){return None;}
        if let Some(group)=q.for_group.as_ref(){
            if !g.access(id,scope)||g.members_by_group.get(group).is_some_and(|ids|ids.contains(id)){return None;}
        }
        let (direct,inherited)=g.scoped_membership(id,scope);
        let project_only=is_account&&direct.is_none()&&g.has_account_membership(id,scope);
        let disabled=g.account_disabled(id,scope);
        if direct.is_none()&&inherited.is_none()&&!project_only&&!(is_account&&disabled){return None;}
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
        let can_remove_project_member=if !is_account&&manager{
            match direct{
                Some(false)=>true,
                Some(true)=>parent_manager,
                None=>false,
            }
        }else{false};
        let owner_scope=if is_account{scope}else{&obj.parent};
        items.push(json!({"id":id,"arn":g.user_arn(id),"username":u.username,"name":u.name,
            "admin":direct.unwrap_or(false)||inherited.unwrap_or(false),"project_only":project_only,"disabled":disabled,
            "inherited_from_account":inherited.is_some(),"direct_membership":direct.is_some(),
            "is_account_owner":g.account_owners.get(owner_scope)==Some(id),
            "can_remove_project_member":can_remove_project_member,
            "can_manage_account_access":manager&&is_account&&!g.account_protected(id,scope)}));
        last=Some(id);
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next_cursor}))
}
