//! Product entry returns only the current authorized workspace and exact role.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    product: Product,
    scope: Option<String>,
    role: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all="snake_case")]
enum Product { Iam, Kubernetes }

pub(super) fn read_scope(g:&Graph, actor:&str, scope:&Scope)->R<bool>{
    let kind=match scope.kind.as_str(){
        "account"=>IamKind::Account,
        "project"=>IamKind::Project,
        "system"=>return can_list_system(g,actor),
        _=>return Ok(false),
    };
    g.iam_read_checked(actor,&scope.id,None,kind,g.scope_arn(scope).as_deref())
}

pub(super) fn has_readable_project_via_account(g:&Graph,actor:&str,account:&str)->R<bool>{
    if !g.access(actor,account)&&project_wildcard::roles_for_account(g,actor,account).next().is_none(){
        return Ok(false);
    }
    let checks=g.catalog_index.projects_in(account).into_iter().flatten().filter_map(|id|{
        let project=g.scopes.get(id)?;
        Some(Ok(((),read_batch::Check::one(id,IamKind::Project,g.scope_arn(project)))))
    });
    Ok(read_batch::rows(g,actor,None,15,checks).next().transpose()?.is_some())
}

pub(super) fn read_account(g:&Graph,actor:&str,scope:&Scope)->R<(bool,bool)>{
    if read_scope(g,actor,scope)?{return Ok((true,true));}
    if !g.account_visible(actor,&scope.id){return Ok((false,false));}
    let readable=has_readable_project_via_account(g,actor,&scope.id)?
        ||read_batch::any_readable_project(g,actor,&scope.id)?;
    Ok((readable,false))
}

// Project viewers need the parent key and slug to switch workspaces. The
// display name, description and account identifiers require GetAccount.
pub(super) fn name(scope:&Scope,direct:bool)->&str{
    if direct{&scope.name}else{&scope.slug}
}

pub(super) fn row(g:&Graph,scope:&Scope,direct:bool)->Value{
    json!({"id":scope.id,"parent":scope.parent,"kind":scope.kind,"name":name(scope,direct),"slug":scope.slug,
        "description":if direct {scope.description.as_str()}else{""},
        "public_id":if direct{scope.public_id.as_deref()}else{None},
        "arn":if direct{g.scope_arn(scope)}else{None},"is_default":scope.is_default_project(),"access":direct})
}

fn can_list_system(g:&Graph,actor:&str)->R<bool>{
    match default_roles::require(g,actor,"system","iam:ListWorkspace",None,None){
        Ok(())=>Ok(true),
        Err(Fault(StatusCode::FORBIDDEN|StatusCode::NOT_FOUND,_))=>Ok(false),
        Err(error)=>Err(error),
    }
}

fn default_scope<'a>(g:&'a Graph,actor:&str,product:&Product)->R<Option<(&'a Scope,bool)>>{
    let platform=can_list_system(g,actor)?;
    if platform{
        for id in &g.account_catalog_ids{
            let scope=&g.scopes[id];
            if read_scope(g,actor,scope)?{return Ok(Some((scope,true)));}
        }
        for project in g.scopes.values().filter(|s|s.kind=="project"){
            if read_scope(g,actor,project)?{return Ok(Some((project,true)));}
        }
    }else{
        let mut accounts=BTreeSet::new();
        let mut projects=BTreeMap::<&str,Vec<&Scope>>::new();
        for m in g.members.get(actor).into_iter().flat_map(|m|m.keys()).filter_map(|id|g.scopes.get(id)){
            if m.kind=="account"{accounts.insert(m.id.as_str());}
            else if m.kind=="project"{projects.entry(&m.parent).or_default().push(m);}
        }
        for id in &accounts{
            let scope=&g.scopes[*id];
            if read_scope(g,actor,scope)?{return Ok(Some((scope,true)));}
        }
        // Project-only members visit only their own membership rows. For a
        // denied account membership, inspect that account's descendants.
        let eligible:BTreeSet<_>=accounts.iter().copied().chain(projects.keys().copied()).collect();
        for account in eligible{
            if accounts.contains(account){
                let prefix=format!("{account}/");
                for (_,project) in g.scopes.range(prefix.clone()..).take_while(|(id,_)|id.starts_with(&prefix)){
                    if project.kind=="project"&&read_scope(g,actor,project)?{return Ok(Some((project,true)));}
                }
            }else if let Some(member_projects)=projects.get(account){
                for project in member_projects{
                    if read_scope(g,actor,project)?{return Ok(Some((project,true)));}
                }
            }
        }
    }
    // Keep the system workspace available to a platform administrator even
    // on a fresh installation without any readable product accounts.
    if matches!(product,Product::Iam)&&platform{
        return Ok(g.scopes.get("system").map(|s|(s,true)));
    }
    Ok(None)
}

pub(super) fn read(g:&Graph,actor:&str,q:Query)->R<Value>{
    if q.scope.as_ref().is_some_and(|s|s.is_empty()||s.len()>256)
        ||q.role.as_ref().is_some_and(|s|s.is_empty()||s.len()>512){return Err(bad("无效的工作区或角色"));}
    let mut out=home_session(g,actor)?;
    out["session_view"]=json!("workspace-v1");
    let allowed=match default_roles::require_self(g,actor,"iam:ListOwnWorkspaces"){
        Ok(())=>true,Err(Fault(StatusCode::FORBIDDEN,_))=>false,Err(e)=>return Err(e),
    };
    let selected=if !allowed{None}
    else if let Some(id)=q.scope.as_deref(){
        match g.scopes.get(id){
            Some(s) if s.kind=="account"=>{let (visible,direct)=read_account(g,actor,s)?;visible.then_some((s,direct))}
            Some(s) if s.kind=="project"||matches!(q.product,Product::Iam)&&s.kind=="system"=>
                read_scope(g,actor,s)?.then_some((s,true)),
            _=>None,
        }
    }else{default_scope(g,actor,&q.product)?};
    if matches!(q.product,Product::Iam)&&allowed&&can_list_system(g,actor)?{
        out["system_available"]=json!(true);
    }
    let mut account=None;
    let mut selected_role=None;
    if let Some((s,direct))=selected{
        out["selected"]=row(g,s,direct);
        if matches!(q.product,Product::Kubernetes)&&s.kind=="account"{
            if let Some(p)=g.scopes.get(&format!("{}/default",s.id)){
                if read_scope(g,actor,p)?{out["default_project"]=row(g,p,true);}
            }
        }
        account=if s.kind=="account"{Some(s)}else if s.kind=="project"{g.scopes.get(&s.parent)}else{None};
        if let Some(a)=account{
            // The selected project already passed its exact read check.
            // Use it as the navigation witness, not the membership shape.
            let read=if s.kind=="account"{direct}else{read_scope(g,actor,a)?};
            out["account"]=row(g,a,read);
            if let Some(id)=q.role.as_ref(){
                if let Some(e)=g.roles.get(id){
                    // Match exact chooser constraints, without evaluating the
                    // other role candidates or widening the requested role.
                    let mut bindings=g.role_bindings(actor,a,id);
                    if s.kind=="project"&&project_wildcard::roles(g,actor,s).any(|grant|grant==id){
                        bindings.insert(&s.id);
                    }
                    if workspace_roles::visible(g,actor,s,e,&bindings,&mut BTreeMap::new())?{
                        selected_role=Some(json!({"id":id,"name":e.name}));
                    }
                }
            }
        }
    }else{
        out["selected"]=Value::Null;
        if q.scope.is_some(){out["scope_unavailable"]=json!(true);}
    }
    if let Some(a)=account{out["role_account"]=json!(a.id);}
    out["selected_role"]=json!(selected_role);
    out["role_unavailable"]=json!(q.role.is_some()&&selected_role.is_none());
    Ok(out)
}
