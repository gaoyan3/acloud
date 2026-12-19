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
enum Product { Home, Iam, Kubernetes }

impl Query {
    pub(super) fn for_home(&self)->bool{matches!(self.product,Product::Home)}
}

pub(super) fn read_scope(g:&Graph, actor:&str, scope:&Scope)->R<bool>{
    let kind=match scope.kind.as_str(){
        "account"=>IamKind::Account,
        "project"=>IamKind::Project,
        "system"=>return can_list_system(g,actor),
        _=>return Ok(false),
    };
    g.iam_read_checked(actor,&scope.id,None,kind,g.scope_arn(scope).as_deref())
}

pub(super) fn read_account(g:&Graph,actor:&str,scope:&Scope)->R<(bool,bool)>{
    if read_scope(g,actor,scope)?{return Ok((true,true));}
    Ok((account_witness(g,actor,scope)?,false))
}

fn account_witness(g:&Graph,actor:&str,scope:&Scope)->R<bool>{
    if !g.account_visible(actor,&scope.id){return Ok(false);}
    let inherited=g.access(actor,&scope.id)||project_wildcard::roles_for_account(g,actor,&scope.id).next().is_some();
    let catalogue=if inherited{g.catalog_index.projects_in(&scope.id)}else{None};
    let mut candidates=catalogue.into_iter().flatten().filter_map(|id|g.scopes.get(id))
        .chain(read_batch::member_projects(g,actor,&scope.id));
    // The account is explicit; the first readable *child* is just a
    // navigation witness. It must not cause one Policy verdict per project.
    Ok(first_project(g,actor,&mut candidates)?.is_some())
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

fn first_project<'a>(g:&'a Graph,actor:&'a str,candidates:impl Iterator<Item=&'a Scope>)
    ->R<Option<&'a Scope>>{
    let mut shared=workspace_project_authority::Authority::new(g,actor,None);
    let mut reusable=BTreeMap::new();
    let mut matched=None;
    // The exact first landing check is made by first_scope. For its next
    // candidate, keep unrelated local project policies out of the proof.
    // If the witness is further away, use large but bounded windows.
    let width=crate::iam_runtime::workspace_project_projection::MAX_CHECKS-1;
    read_batch::first_witness(candidates,width,|window|{
        let mut bounded=workspace_project_authority::Authority::new(g,actor,None);
        workspace_project_authority::Authority::picker_window(&mut shared,&mut bounded,window,&mut reusable)?;
        Ok(window.iter().map(|&project|{
            let authority=if reusable.get(project.parent.as_str())==Some(&true){&shared}else{&bounded};
            match authority.visible(project){
                Ok(true)=>{if matched.is_none(){matched=Some(project);}Decision::Allow},
                Ok(false)=>Decision::ImplicitDeny,
                Err(_)=>Decision::Indeterminate,
            }
        }).collect())
    })?;
    Ok(matched)
}

fn first_default_account<'a>(g:&'a Graph,actor:&'a str,kube:bool,mut candidates:impl Iterator<Item=&'a Scope>)
    ->R<Option<(&'a Scope,Option<bool>)>>{
    let Some(first)=candidates.next()else{return Ok(None);};
    if kube{
        let (visible,_,default)=kube_account_entry(g,actor,first,false)?;
        if visible{return Ok(Some((first,default)));}
    }else if read_scope(g,actor,first)?{return Ok(Some((first,None)));}
    // Keep a small first fallback, since the next readable account is
    // usually near the front. Grow to bounded windows rather than compile
    // every account binding, including accounts after the selected one.
    let mut width=8;
    loop{
        let window:Vec<_>=candidates.by_ref().take(width).collect();
        if window.is_empty(){return Ok(None);}
        let domain=window.iter().map(|scope|scope.id.as_str()).collect();
        let labels=account_collection::Authority::workspace_metadata_window(g,actor,domain)?;
        // Preserve preference order: an indeterminate earlier account must
        // not be skipped in favor of a later Allow.
        for scope in window{
            if labels.contains(scope)?{return Ok(Some((scope,None)));}
        }
        width=crate::iam_runtime::account_collection_projection::MAX_CHECKS/2;
    }
}

fn first_default_project<'a>(g:&'a Graph,actor:&'a str,mut candidates:impl Iterator<Item=&'a Scope>)
    ->R<Option<&'a Scope>>{
    if let Some(first)=candidates.next(){
        if read_scope(g,actor,first)?{return Ok(Some(first));}
    }
    first_project(g,actor,candidates)
}

// The optional value is the exact default-project read for a selected
// account. A rejected first account's project decision is never used.
fn default_scope<'a>(g:&'a Graph,actor:&'a str,system_available:bool,kube:bool)->R<Option<(&'a Scope,Option<bool>)>>{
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
    if let Some(account)=first_default_account(g,actor,kube,account_ids.map(|id|&g.scopes[id]))?{
        return Ok(Some(account));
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
    if let Some(project)=first_default_project(g,actor,project_scopes)?{return Ok(Some((project,None)));}
    // This permission controls the IAM system workspace alone, not any account.
    Ok(system_available.then(||g.scopes.get("system").map(|s|(s,None))).flatten())
}

fn read_visibility(decision:Decision)->R<bool>{
    match decision{
        Decision::Allow=>Ok(true),
        Decision::ImplicitDeny|Decision::ExplicitDeny=>Ok(false),
        _=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定")),
    }
}

fn kube_default_project<'a>(g:&'a Graph,account:&Scope)->Option<&'a Scope>{
    g.scopes.get(&format!("{}/default",account.id))
}

// The Kubernetes account entry optionally exposes its default project.
// Account visibility, account metadata and project metadata remain three
// different results, even when both exact reads share one Policy request.
fn kube_account_entry(g:&Graph,actor:&str,account:&Scope,allow_navigation:bool)->R<(bool,bool,Option<bool>)>{
    let Some(project)=kube_default_project(g,account).filter(|p|
        g.access(actor,&account.id)&&g.access(actor,&p.id))
    else{
        let direct=read_scope(g,actor,account)?;
        let visible=direct||(allow_navigation&&account_witness(g,actor,account)?);
        return Ok((visible,direct,None));
    };
    let account_check=read_batch::Check::one(&account.id,IamKind::Account,g.scope_arn(account));
    let project_check=read_batch::Check::one(&project.id,IamKind::Project,g.scope_arn(project));
    let decisions=read_batch::visibility(g,actor,None,&[&account_check,&project_check])?;
    let direct=read_visibility(decisions[0])?;
    // Keep the original ordered project witness search for an account with
    // hidden metadata. A default project cannot mask an earlier unknown.
    if !direct&&(!allow_navigation||!account_witness(g,actor,account)?){return Ok((false,false,None));}
    Ok((true,direct,Some(read_visibility(decisions[1])?)))
}

// Batch transport for the two independent exact decisions. The parent's
// label is never consumed when project admission is denied.
fn explicit_project(g:&Graph,actor:&str,project:&Scope)->R<(bool,bool)>{
    if !g.access(actor,&project.id){return Ok((false,false));}
    let account=g.scopes.get(&project.parent).filter(|scope|scope.kind=="account"&&g.access(actor,&scope.id));
    let Some(account)=account else{return Ok((read_scope(g,actor,project)?,false));};
    let project_check=read_batch::Check::one(&project.id,IamKind::Project,g.scope_arn(project));
    let account_check=read_batch::Check::one(&account.id,IamKind::Account,g.scope_arn(account));
    let decisions=read_batch::visibility(g,actor,None,&[&project_check,&account_check])?;
    if !read_visibility(decisions[0])?{return Ok((false,false));}
    Ok((true,read_visibility(decisions[1])?))
}

pub(super) fn read(g:&Graph,actor:&str,q:Query)->R<Value>{
    if q.scope.as_ref().is_some_and(|s|s.is_empty()||s.len()>256)
        ||q.role.as_ref().is_some_and(|s|s.is_empty()||s.len()>512){return Err(bad("无效的工作区或角色"));}
    let (allowed,system_available)=default_roles::workspace_session(g,actor,matches!(q.product,Product::Home|Product::Iam))?;
    let mut out=home_session_payload(g,actor)?;
    out["session_view"]=json!("workspace-v1");
    let mut explicit_parent_read=None;
    let mut prepared_default_read=None;
    let selected=if !allowed{None}
    else if let Some(id)=q.scope.as_deref(){
        match g.scopes.get(id){
            Some(s) if s.kind=="account"=>{
                let (visible,direct)=if matches!(q.product,Product::Kubernetes){
                    let (visible,direct,default)=kube_account_entry(g,actor,s,true)?;
                    prepared_default_read=default;
                    (visible,direct)
                }else{read_account(g,actor,s)?};
                visible.then_some((s,direct))
            }
            Some(s) if s.kind=="system"=>system_available.then_some((s,true)),
            Some(s) if s.kind=="project"=>{
                let (visible,parent)=explicit_project(g,actor,s)?;
                explicit_parent_read=Some(parent);
                visible.then_some((s,true))
            },
            _=>None,
        }
    }else{
        default_scope(g,actor,system_available,matches!(q.product,Product::Kubernetes))?
            .map(|(scope,default)|{prepared_default_read=default;(scope,true)})
    };
    if system_available{
        out["system_available"]=json!(true);
    }
    let mut account=None;
    let mut selected_role=None;
    if let Some((s,direct))=selected{
        out["selected"]=row(g,s,direct);
        if matches!(q.product,Product::Kubernetes)&&s.kind=="account"{
            if let Some(p)=kube_default_project(g,s){
                let read=if let Some(read)=prepared_default_read{read}else{read_scope(g,actor,p)?};
                if read{out["default_project"]=row(g,p,true);}
            }
        }
        account=if s.kind=="account"{Some(s)}else if s.kind=="project"{g.scopes.get(&s.parent)}else{None};
        if let Some(a)=account{
            // The selected project already passed its exact read check.
            // Use it as the navigation witness, not the membership shape.
            let read=if s.kind=="account"{direct}
                else if let Some(read)=explicit_parent_read{read}
                else{read_scope(g,actor,a)?};
            out["account"]=row(g,a,read);
            if let Some(id)=q.role.as_ref(){
                if let Some(e)=g.roles.get(id){
                    // Match the caller's own chooser bindings, without
                    // authorizing role details or widening operation permissions.
                    let mut bindings=g.role_bindings(actor,a,id);
                    if s.kind=="project"&&project_wildcard::roles(g,actor,s).any(|grant|grant==id){
                        bindings.insert(&s.id);
                    }
                    let visible_scopes=BTreeMap::from([(s.id.clone(),direct),(a.id.clone(),read)]);
                    if workspace_roles::visible(g,actor,s,e,&bindings,&visible_scopes)?{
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
