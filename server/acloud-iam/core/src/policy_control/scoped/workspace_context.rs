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

// Conservative discovery hint only: an Allow with a nonliteral selector
// might match either action. No resource, condition or permission is decided
// here. The exact account/project must still pass the authoritative Policy.
pub(super) fn metadata_candidates(statements:&Value)->(bool,bool){
    let might_allow=|s:&Value,action:&str|{
        if s["Effect"]=="Deny"{return false;}
        if s.get("NotAction").is_some(){return true;}
        let selector=&s["Action"];
        let maybe=|term:&Value|term.as_str().is_none_or(|literal|
            literal.contains(['*','?','$'])||literal.eq_ignore_ascii_case(action));
        selector.as_array().map_or_else(||maybe(selector),|terms|terms.iter().any(maybe))
    };
    let any=|action|statements.as_array().map_or_else(||might_allow(statements,action),
        |items|items.iter().any(|s|might_allow(s,action)));
    (any(IamKind::Account.action()),any(IamKind::Project.action()))
}

fn first_scope<'a>(g:&'a Graph,actor:&str,kind:IamKind,mut candidates:impl Iterator<Item=&'a Scope>)
    ->R<Option<&'a Scope>>{
    // Keep the common first match one decision, batch the remainder.
    if let Some(candidate)=candidates.next(){
        if read_scope(g,actor,candidate)?{return Ok(Some(candidate));}
    }
    read_batch::rows(g,actor,None,63,candidates.map(move|s|
        Ok((s,read_batch::Check::one(&s.id,kind,g.scope_arn(s)))))).next().transpose()
}

fn default_scope<'a>(g:&'a Graph,actor:&'a str,system_available:bool)->R<Option<(&'a Scope,bool)>>{
    let system=Resource{id:"arn:acloud:iam:::workspace/system".into(),owner:"system".into(),
        name:String::new(),resource_type:"iam-target".into()};
    // Membership still determines the small local domain. Only a potential
    // system-level Allow for the exact action can require a wider search.
    let (wide_accounts,wide_projects)=g.resolve(actor,&system,None).into_iter()
        .filter_map(|id|g.workspace_metadata_policies.get(id))
        .fold((false,false),|(a,p),&(next_a,next_p)|(a||next_a,p||next_p));
    let mut accounts=BTreeSet::new();
    let mut projects=BTreeMap::<&str,Vec<&Scope>>::new();
    for member in g.members.get(actor).into_iter().flat_map(|m|m.keys()).filter_map(|id|g.scopes.get(id)){
        if member.kind=="account"{accounts.insert(member.id.as_str());}
        else if member.kind=="project"{projects.entry(&member.parent).or_default().push(member);}
    }
    let account_ids:Box<dyn Iterator<Item=&str>>=if wide_accounts{
        Box::new(g.account_catalog_ids.iter().map(String::as_str))
    }else{Box::new(accounts.iter().copied())};
    if let Some(account)=first_scope(g,actor,IamKind::Account,account_ids.map(|id|&g.scopes[id]))?{
        return Ok(Some((account,true)));
    }
    let project_scopes:Box<dyn Iterator<Item=&Scope>>=if wide_projects{
        Box::new(g.scopes.values().filter(|s|s.kind=="project"))
    }else{
        let eligible:BTreeSet<_>=accounts.iter().copied().chain(projects.keys().copied()).collect();
        Box::new(eligible.into_iter().flat_map(|account|->Box<dyn Iterator<Item=&Scope>>{
            if accounts.contains(account){
                Box::new(g.catalog_index.projects_in(account).into_iter().flatten().map(|id|&g.scopes[id]))
            }else{Box::new(projects.get(account).into_iter().flatten().copied())}
        }))
    };
    if let Some(project)=first_scope(g,actor,IamKind::Project,project_scopes)?{return Ok(Some((project,true)));}
    // This permission controls the IAM system workspace alone, not any account.
    Ok(system_available.then(||g.scopes.get("system").map(|s|(s,true))).flatten())
}

pub(super) fn read(g:&Graph,actor:&str,q:Query)->R<Value>{
    if q.scope.as_ref().is_some_and(|s|s.is_empty()||s.len()>256)
        ||q.role.as_ref().is_some_and(|s|s.is_empty()||s.len()>512){return Err(bad("无效的工作区或角色"));}
    let mut out=home_session(g,actor)?;
    out["session_view"]=json!("workspace-v1");
    let allowed=match default_roles::require_self(g,actor,"iam:ListOwnWorkspaces"){
        Ok(())=>true,Err(Fault(StatusCode::FORBIDDEN,_))=>false,Err(e)=>return Err(e),
    };
    let system_available=matches!(q.product,Product::Iam)&&allowed&&can_list_system(g,actor)?;
    let selected=if !allowed{None}
    else if let Some(id)=q.scope.as_deref(){
        match g.scopes.get(id){
            Some(s) if s.kind=="account"=>{let (visible,direct)=read_account(g,actor,s)?;visible.then_some((s,direct))}
            Some(s) if s.kind=="system"=>system_available.then_some((s,true)),
            Some(s) if s.kind=="project"=>read_scope(g,actor,s)?.then_some((s,true)),
            _=>None,
        }
    }else{default_scope(g,actor,system_available)?};
    if system_available{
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
                    // Match the caller's own chooser bindings, without
                    // authorizing role details or widening operation permissions.
                    let mut bindings=g.role_bindings(actor,a,id);
                    if s.kind=="project"&&project_wildcard::roles(g,actor,s).any(|grant|grant==id){
                        bindings.insert(&s.id);
                    }
                    let mut visible_scopes=BTreeMap::from([(s.id.clone(),direct)]);
                    if workspace_roles::visible(g,actor,s,e,&bindings,&mut visible_scopes)?{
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
