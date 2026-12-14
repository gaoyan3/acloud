//! Read stored personal-user relations. A visible directory row never authorizes a relation.
use super::*;
use std::ops::Bound::{Excluded,Included,Unbounded};

#[derive(Deserialize,Serialize,Clone,Copy)]
#[serde(rename_all="snake_case")]
enum Tab { Roles, Groups }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page { #[serde(default)] query:String, limit:usize, cursor:Option<String> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query { user:String, tab:Tab, page:Page }

#[derive(Deserialize,Serialize)]
enum Position { Group(String), Role(bool,String,bool,String,String) }

struct View<'a>{
    g:&'a Graph,viewer:&'a str,subject:&'a str,user:&'a User,arn:Option<String>,
    limit:usize,query:String,checked:BTreeMap<(String,Option<&'static str>),bool>,
}

fn permitted(result:R<()>)->R<bool>{
    match result{
        Ok(())=>Ok(true),Err(Fault(StatusCode::FORBIDDEN|StatusCode::NOT_FOUND,_))=>Ok(false),Err(e)=>Err(e),
    }
}

impl View<'_>{
    fn matches(&self,fields:&[&str])->bool{
        self.query.is_empty()||fields.iter().any(|v|v.to_lowercase().contains(&self.query))
    }
    fn scope_visible(&mut self,scope:&str,collection:Option<&'static str>)->R<bool>{
        let key=(scope.to_owned(),collection);
        if let Some(value)=self.checked.get(&key){return Ok(*value);}
        let g=self.g;
        let Some(s)=g.scopes.get(scope).filter(|s|g.access(self.viewer,&s.id))else{return Ok(false);};
        let kind=match s.kind.as_str(){
            "system"=>None,
            "account"=>Some(IamKind::Account),
            "project"=>Some(IamKind::Project),
            _=>return Ok(false),
        };
        // The list covers a real owner scope. It cannot substitute for the
        // target-person relationship or for the workspace label being returned.
        let Some(arn)=self.arn.as_ref() else{return Ok(false);};
        let mut checks=vec![
            read_batch::Check::target(&s.id,"iam:ViewMemberPermissions",Some(arn.clone())),
            read_batch::Check::one(&s.id,IamKind::User,Some(arn.clone())),
        ];
        if let Some(kind)=kind{
            checks.push(read_batch::Check::one(&s.id,kind,g.scope_arn(s)));
        }
        if let Some(action)=collection{
            checks.push(read_batch::Check::workspace(g,s,action));
        }
        let decisions=read_batch::visibility(g,self.viewer,None,&checks.iter().collect::<Vec<_>>())?;
        if decisions.len()!=checks.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
        let allowed=default_roles::check_outcome(&decisions)?;
        self.checked.insert(key,allowed);
        Ok(allowed)
    }
    fn group_visible(&mut self,group:&Entry)->R<bool>{
        Ok(self.scope_visible(&group.owner,None)?&&self.g.iam_entry_refs_read_checked(self.viewer,&group.owner,None,IamKind::Group,group)?)
    }
    fn groups(&mut self,after:Option<Position>)->R<(Vec<Value>,Option<Position>)>{
        let after=match after{None=>None,Some(Position::Group(id))=>Some(id),_=>return Err(bad("分页位置无效"))};
        let g=self.g;
        let mut rows=Vec::with_capacity(self.limit);
        let mut last=None;
        let subject=self.subject;
        let limit=self.limit;
        let candidates=g.user_groups.get(subject).into_iter().flat_map(|set|
            set.range::<str,_>((after.as_deref().map_or(Unbounded,Excluded),Unbounded))).filter_map(|id| (||->R<_>{
            let Some(group)=g.groups.get(id) else{return Ok(None);};
            let Some(scope)=g.scopes.get(&group.owner) else{return Ok(None);};
            if !self.matches(&[&group.id,&group.name,&scope.id,&scope.name])
                ||!self.scope_visible(&group.owner,Some("iam:ListGroups"))?{return Ok(None);}
            Ok(Some((id,group,scope)))
        })().transpose());
        for row in candidates{
            let (id,group,scope)=row?;
            if rows.len()==limit{return Ok((rows,last));}
            rows.push(json!({"id":id,"name":group.name,"arn":g.entry_arn(IamKind::Group,group),
                "scope":scope.id,"scope_name":scope.name,"scope_kind":scope.kind,
                "suspended":g.account_disabled(subject,&scope.id)}));
            last=Some(Position::Group(id.clone()));
        }
        Ok((rows,None))
    }
    fn roles(&mut self,after:Option<Position>)->R<(Vec<Value>,Option<Position>)>{
        let after=match after{None=>None,Some(Position::Role(g,s,a,r,p))=>Some((g,s,a,r,p)),_=>return Err(bad("分页位置无效"))};
        let g=self.g;
        let groups=g.user_groups.get(self.subject).into_iter().flat_map(|set|
            set.range::<str,_>((after.as_ref().filter(|x|x.0).map_or(Unbounded,|x|Included(x.1.as_str())),Unbounded)));
        let sources=std::iter::once((false,self.subject)).chain(groups.map(|id|(true,id.as_str())));
        let mut rows=Vec::with_capacity(self.limit);
        let mut last=None;
        'source:for (inherited,source) in sources{
            if after.as_ref().is_some_and(|k|inherited<k.0){continue;}
            let key=(if inherited{"group"}else{"user"}.into(),source.into());
            let grants=g.grants.get(&key).map(Vec::as_slice).unwrap_or_default();
            let wildcard=g.project_wildcards.get(&key);
            if grants.is_empty()&&wildcard.is_none(){continue;}
            let offset=after.as_ref().filter(|k|k.0==inherited&&k.1==source);
            let start=offset.map_or(0,|k|if k.2{grants.len()}else{
                grants.partition_point(|(role,scope)|(role,scope)<=(&k.3,&k.4))
            });
            let group=if inherited{
                let Some(group)=g.groups.get(source)else{continue;};
                Some(group)
            }else{None};
            // A role list is not permission to disclose a separate group
            // name or membership. Check the exact source once, not per role.
            if let Some(group)=group{
                if !self.group_visible(group)?{continue 'source;}
            }
            let subject=self.subject;
            let limit=self.limit;
            let ordinary=grants[start..].iter().map(|(id,scope)|(id,scope,false));
            let all=wildcard.into_iter().flatten()
                .filter(|(scope,id)|offset.is_none_or(|k|!k.2||(scope,id)>(&k.4,&k.3)))
                .map(|(scope,id)|(id,scope,true));
            let candidates=ordinary.chain(all).filter_map(|(id,scope_id,all)| (||->R<_>{
                let (Some(role),Some(scope))=(g.roles.get(id),g.scopes.get(scope_id))else{return Ok(None);};
                if !g.can_reference(role,scope_id)||!self.matches(&[id,&role.name,&scope.id,&scope.name,
                    group.map_or("",|e|e.name.as_str()),if all{"全部项目 *"}else{""}])||!self.scope_visible(scope_id,Some("iam:ListRoles"))?{return Ok(None);}
                Ok(Some((id,role,scope,scope_id,all)))
            })().transpose());
            for row in candidates{
                let (id,role,scope,scope_id,all)=row?;
                if rows.len()==limit{return Ok((rows,last));}
                rows.push(json!({"id":id,"name":role.name,"arn":g.entry_arn(IamKind::Role,role),
                    "source":if inherited{"group"}else{"user"},"source_id":source,
                    "source_name":group.map(|e|&e.name),"all_projects":all,"scope":scope.id,"scope_name":scope.name,"scope_kind":scope.kind,
                    "suspended":g.account_disabled(subject,scope_id)||group.is_some_and(|e|g.account_disabled(subject,&e.owner))}));
                last=Some(Position::Role(inherited,source.into(),all,id.clone(),scope_id.clone()));
            }
        }
        Ok((rows,None))
    }
}

pub(super) fn page(g:&Graph,viewer:&str,q:Query)->R<Value>{
    if !matches!(q.page.limit,15|30|50)||q.page.query.len()>256{return Err(bad("分页或搜索参数无效"));}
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
    let mut view=View{g,viewer,subject,user,arn:g.user_arn(subject),limit:q.page.limit,query,checked:BTreeMap::new()};
    let (items,next)=match q.tab{Tab::Roles=>view.roles(after)?,Tab::Groups=>view.groups(after)?};
    let cursor=next.map(|key|serde_json::to_vec(&(&ctx,key)).map(|bytes|URL_SAFE_NO_PAD.encode(bytes))
        .map_err(|_|bad("分页位置无效"))).transpose()?;
    Ok(json!({"revision":g.revision,"user":{"id":subject,"name":view.user.name,"username":view.user.username},
        "items":items,"next_cursor":cursor}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RoleOptionsQuery { user:String, page:Page }

/// System-only grant options. Visibility and grant authority are separate
/// and each comes from the same pinned IAM Policy revision.
pub(super) fn role_options(g:&Graph,viewer:&str,q:RoleOptionsQuery)->R<Value>{
    if !matches!(q.page.limit,15|30|50)||q.page.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    // Match the Account mutation's product gate. The menu permission
    // ListWorkspace is unrelated to reading and granting a specific role.
    require_account_admin(g,viewer)?;
    let (subject,_)=account_paging::visible_person(g,viewer,&q.user)?;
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
            Some(Ok((role,read_batch::Check::entry(g,"system",IamKind::Role,role))))
        });
    let readable=read_batch::rows(g,viewer,None,q.page.limit,candidates);
    let eligible=readable.map(|r|{
        let entry=r?;
        let check=default_roles::binding_check(g,viewer,"system",entry,false,false,None)?;
        Ok((entry,check))
    });
    let mut items=Vec::with_capacity(q.page.limit);
    let mut last=None;
    let mut more=false;
    for row in read_batch::rows(g,viewer,None,q.page.limit,eligible){
        let role=row?;
        if items.len()==q.page.limit{more=true;break;}
        items.push(json!({"id":role.id,"name":role.name,"arn":g.entry_arn(IamKind::Role,role)}));
        last=Some(&role.id);
    }
    let cursor=if more{Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&ctx,last))
        .map_err(|_|bad("分页位置无效"))?))}else{None};
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":cursor}))
}

/// Readable system roles with readable direct bindings, not a named admin role.
pub(super) fn role_directory(g:&Graph,viewer:&str,q:Page)->R<Value>{
    if !matches!(q.limit,15|30|50)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    let scope="system";
    require_account_admin(g,viewer)?;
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
            Some(Ok((role,read_batch::Check::entry(g,scope,IamKind::Role,role))))
        });
    let readable=read_batch::rows(g,viewer,None,q.limit,candidates);
    let bindings=readable.map(|r|r.map(|role|(role,
        read_batch::Check::target(scope,"iam:ListRoleGrants",g.entry_arn(IamKind::Role,role)))));
    let mut items=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut more=false;
    for row in read_batch::rows(g,viewer,None,q.limit,bindings){
        let role=row?;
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
pub(super) struct RevokeQuery {
    user:String,
    role:String,
    expected_revision:u64,
}

/// Preview only one current, direct system binding. The mutation independently
/// rechecks authorization and its revision; a preview grants no write authority.
pub(super) fn preview_revoke(g:&Graph,viewer:&str,q:RevokeQuery)->R<Value>{
    let scope="system";
    let (subject,_)=account_paging::visible_person(g,viewer,&q.user)?;
    let role=g.roles.get(&q.role).filter(|r|r.owner==scope).ok_or_else(forbidden)?;
    let change=Change::Revoke{scope:scope.into(),role:role.id.clone(),subject_kind:"user".into(),
        subject:subject.into()};
    account_admin_change(g,viewer,&change)?;
    let subject_arn=g.user_arn(subject).ok_or_else(forbidden)?;
    default_roles::require(g,viewer,scope,"iam:ViewMemberPermissions",Some(subject_arn),None)?;
    if !g.iam_entry_refs_read_checked(viewer,scope,None,IamKind::Role,role)?{return Err(forbidden());}
    default_roles::authorize_change(g,viewer,&change,None)?;
    if q.expected_revision!=g.revision{return Err(conflict());}
    if !g.grants.get(&("user".into(),subject.into())).is_some_and(|bindings|
        bindings.iter().any(|(id,target)|id==&role.id&&target==scope)){
        return Err(not_found());
    }
    Ok(json!({"revision":g.revision}))
}

fn member_capability(g:&Graph,viewer:&str,role:&Entry,revoke:bool)->R<bool>{
    let checks=match default_roles::binding_checks(g,viewer,"system",role,revoke,false,None){
        Ok(checks)=>checks,
        Err(Fault(StatusCode::FORBIDDEN|StatusCode::NOT_FOUND,_))=>return Ok(false),
        Err(error)=>return Err(error),
    };
    let refs=checks.iter().collect::<Vec<_>>();
    let decisions=read_batch::visibility(g,viewer,None,&refs)?;
    if decisions.len()!=checks.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
    default_roles::check_outcome(&decisions)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RoleMembersQuery {
    role: String,
    #[serde(default)]
    available: bool,
    query: Option<String>,
    limit: usize,
    cursor: Option<String>,
}

/// A role-centric list of direct system bindings, independent of the role's name.
pub(super) fn members(g: &Graph, viewer: &str, q: RoleMembersQuery) -> R<Value> {
    let scope = "system";
    let raw = q.query.as_deref().unwrap_or("");
    if !matches!(q.limit, 15 | 30 | 50) || raw.len() > 256 || raw.chars().any(char::is_control) {
        return Err(bad("分页或搜索参数无效"));
    }
    require_account_admin(g, viewer)?;
    let role = g.roles.get(&q.role).filter(|r| r.owner == scope).ok_or_else(forbidden)?;
    let arn = g.entry_arn(IamKind::Role, role).ok_or_else(forbidden)?;
    if !g.iam_entry_refs_read_checked(viewer, scope, None, IamKind::Role, role)? { return Err(forbidden()); }
    if !q.available {
        default_roles::require(g,viewer,scope,"iam:ListRoleGrants",Some(arn),None)?;
    }
    let can_grant=permitted(default_roles::require(g,viewer,scope,"iam:ListPersonalUsers",None,None))?
        &&member_capability(g,viewer,role,false)?;
    if q.available&&!can_grant{return Err(forbidden());}
    let can_revoke=!q.available&&member_capability(g,viewer,role,true)?;
    let search = raw.trim().to_lowercase();
    let key = crate::scoped_policy::fingerprint(
        &json!(["system_role_members", viewer, &role.id, q.available, &search]).to_string().into_bytes());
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
    let candidates: Box<dyn Iterator<Item = (&String, &User)>> = if q.available {
        let bound = marker.as_deref().map_or(Unbounded, Excluded);
        Box::new(g.users.range::<str, _>((bound, Unbounded))
            .filter(|(id, u)| matching(u) && !g.has_direct_role(id, &role.id, scope)))
    } else {
        let offsets = offsets.map(Vec::as_slice).unwrap_or(&[]);
        let start = offsets.partition_point(|&i| grants[i].0.as_str() < "user"
            || (grants[i].0 == "user" && marker.as_ref().is_some_and(|id| grants[i].1 <= *id)));
        Box::new(offsets[start..].iter().filter_map(|&i| {
            let (kind, id, _) = &grants[i];
            let u = g.users.get(id)?;
            (kind == "user" && matching(u)).then_some((id, u))
        }))
    };
    // ListRoleGrants authorizes the existing binding collection. Available
    // subjects are different: never offer identities this operator cannot read.
    let visible:Box<dyn Iterator<Item=R<(&String,&User)>>> = if q.available {
        Box::new(read_batch::rows(g,viewer,None,q.limit,candidates.map(|(id,u)|
            Ok(((id,u),read_batch::Check::one(scope,IamKind::User,g.user_arn(id)))))))
    }else{Box::new(candidates.map(Ok))};
    let mut items=Vec::with_capacity(q.limit+1);
    for row in visible.take(q.limit+1){
        let (id,u)=row?;
        items.push(json!({"id":id,"name":u.name,"username":u.username}));
    }
    let next_cursor = if items.len() > q.limit {
        items.pop();
        Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&key, g.revision, &items[q.limit - 1]["id"]))
            .map_err(|_| bad("分页位置无效"))?))
    } else { None };
    Ok(json!({"revision": g.revision, "role": {"id": role.id, "name": role.name},
        "items": items, "next_cursor": next_cursor,"can_grant":can_grant,"can_revoke":can_revoke}))
}
