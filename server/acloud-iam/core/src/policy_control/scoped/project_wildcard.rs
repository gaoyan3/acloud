//! A typed, account-owned wildcard binding is not an ordinary account grant.
use super::*;

pub(super) type Bindings=BTreeMap<(String,String),BTreeSet<(String,String)>>;

pub(super) fn eligible_role(role:&Entry,account:&str)->bool{
    // The role definition may be shared from system, but the binding
    // still belongs to this account and is only resolved for its projects.
    (role.owner==account||role.owner=="system")&&role.reusable
}

pub(super) fn decode(rows:Vec<Grant>,scopes:&BTreeMap<String,Scope>,roles:&BTreeMap<String,Entry>,
    groups:&BTreeMap<String,Entry>,users:&BTreeMap<String,User>)->Result<Bindings,String>{
    let mut out=Bindings::new();
    for r in rows{
        if !scopes.get(&r.scope).is_some_and(|a|a.kind=="account")
            || !roles.get(&r.role).is_some_and(|e|eligible_role(e,&r.scope))
            || !match r.kind.as_str(){
                "user"=>users.contains_key(&r.subject),
                "group"=>groups.get(&r.subject).is_some_and(|g|g.owner==r.scope),
                _=>false,
            }
            || !out.entry((r.kind,r.subject)).or_default().insert((r.scope,r.role)){
            return Err("invalid all-projects role binding".into());
        }
    }
    Ok(out)
}

fn exists(db:&Db)->Result<bool,String>{
    Ok(db.one("SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='scoped_project_wildcard_grant' LIMIT 1")?.is_some())
}
pub(super) fn load(db:&Db,scopes:&BTreeMap<String,Scope>,roles:&BTreeMap<String,Entry>,
    groups:&BTreeMap<String,Entry>,users:&BTreeMap<String,User>)->Result<Bindings,String>{
    let mut rows=Vec::new();
    if exists(db)?{
        each(db,"SELECT subject_kind,subject_id,role_id,account_id FROM scoped_project_wildcard_grant",|r|{
            let [kind,subject,role,scope]:[String;4]=r.try_into().map_err(|_|"all-projects grant shape")?;
            rows.push(Grant{kind,subject,role,scope});Ok(())
        })?;
    }
    decode(rows,scopes,roles,groups,users)
}

pub(super) fn export(g:&Graph)->Vec<Grant>{
    g.project_wildcards.iter().flat_map(|((kind,subject),rows)|rows.iter().map(move|(scope,role)|
        Grant{kind:kind.clone(),subject:subject.clone(),scope:scope.clone(),role:role.clone()})).collect()
}

pub(super) fn index(bindings:&Bindings)->BTreeMap<String,Vec<(String,String,String)>>{
    let mut by_account=BTreeMap::<String,Vec<_>>::new();
    for ((kind,subject),rows) in bindings{
        for (account,role) in rows{
            by_account.entry(account.clone()).or_default().push((kind.clone(),subject.clone(),role.clone()));
        }
    }
    for rows in by_account.values_mut(){rows.sort_unstable();}
    by_account
}

pub(super) fn uses_role(g:&Graph,role:&str)->bool{
    g.project_wildcards.values().any(|rows|rows.iter().any(|(_,r)|r==role))
}

pub(super) fn roles<'a>(g:&'a Graph,user:&'a str,project:&'a Scope)->impl Iterator<Item=&'a str>+'a{
    roles_for_account(g,user,&project.parent).filter(move|_|project.kind=="project")
}

pub(super) fn roles_for_account<'a>(g:&'a Graph,user:&'a str,account:&'a str)->impl Iterator<Item=&'a str>+'a{
    sources(g,user,account).map(|(role,_)|role)
}

pub(super) fn sources<'a>(g:&'a Graph,user:&'a str,account:&'a str)->impl Iterator<Item=(&'a str,Option<&'a str>)>+'a{
    let can_apply=!g.project_wildcards.is_empty()&&g.tenant_binding_recipient(user,account);
    let user_rows=can_apply.then(||g.project_wildcards.get(&("user".into(),user.to_owned()))).flatten();
    let groups=can_apply.then(||g.user_groups.get(user)).flatten().into_iter().flatten()
        .filter_map(move|group|g.project_wildcards.get(&("group".into(),group.clone())).map(|rows|(rows,Some(group.as_str()))));
    user_rows.into_iter().map(|rows|(rows,None)).chain(groups).flat_map(move|(rows,group)|
        rows.range((account.to_owned(),String::new())..)
            .take_while(move|(a,_)|a==account).map(move|(_,role)|(role.as_str(),group)))
}

pub(super) fn add(db:&Db,g:&Graph,actor:&str,account:&str,kind:&str,subject:&str,role:&str,active:Option<&ActiveRole>)->R<String>{
    allowed(g,actor,account)?;
    if !g.scopes.get(account).is_some_and(|a|a.kind=="account"){return Err(forbidden());}
    g.roles.get(role).filter(|e|eligible_role(e,account)).ok_or_else(forbidden)?;
    let subject=match kind{
        "user"=>g.user_id(subject).filter(|id|g.tenant_binding_recipient(id,account)).ok_or_else(forbidden)?,
        "group"=>{
            let group=g.groups.get(subject).filter(|e|e.owner==account).ok_or_else(forbidden)?;
            if !g.iam_entry_refs_read_checked(actor,account,active,IamKind::Group,group)?{return Err(forbidden());}
            group.id.as_str()
        },
        _=>return Err(forbidden()),
    };
    if g.project_wildcards.get(&(kind.to_owned(),subject.to_owned())).is_some_and(|rs|rs.contains(&(account.to_owned(),role.to_owned()))){
        return Err(conflict());
    }
    if !exists(db)?{return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"请先初始化全部项目授权表"));}
    db.exec(&format!("INSERT INTO scoped_project_wildcard_grant (subject_kind,subject_id,role_id,account_id) VALUES ({},{},{},{})",
        bin(kind),bin(subject),bin(role),bin(account)))?;
    grant_audit::record_project_wildcard(db,g,actor,grant_audit::Operation::Grant,kind,subject,role,account)?;
    Ok(subject.to_owned())
}

pub(super) fn remove(db:&Db,g:&Graph,actor:&str,account:&str,kind:&str,subject:&str,role:&str)->R<String>{
    let subject=match kind{"user"=>g.user_id(subject).ok_or_else(not_found)?,"group"=>subject,_=>return Err(forbidden())};
    if !g.project_wildcards.get(&(kind.to_owned(),subject.to_owned())).is_some_and(|rs|rs.contains(&(account.to_owned(),role.to_owned()))){
        return Err(not_found());
    }
    db.exec(&format!("DELETE FROM scoped_project_wildcard_grant WHERE subject_kind={} AND subject_id={} AND account_id={} AND role_id={}",
        bin(kind),bin(subject),bin(account),bin(role)))?;
    grant_audit::record_project_wildcard(db,g,actor,grant_audit::Operation::Revoke,kind,subject,role,account)?;
    Ok(subject.to_owned())
}

pub(super) fn remove_user(db:&Db,g:&Graph,subject:&str,account:&str)->R<()>{
    if g.project_wildcards.contains_key(&("user".into(),subject.to_owned())){
        db.exec(&format!("DELETE FROM scoped_project_wildcard_grant WHERE subject_kind='user' AND subject_id={} AND account_id={}",
            bin(subject),bin(account)))?;
    }
    Ok(())
}
