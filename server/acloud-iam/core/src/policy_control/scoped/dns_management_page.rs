//! Minimal DNS workspace profile and Policy-filtered scope picker.
use super::*;
use std::ops::Bound::{Excluded, Included, Unbounded};

#[derive(Deserialize)]
#[serde(tag="mode",rename_all="snake_case",deny_unknown_fields)]
pub(super) enum Request {
    Profile,
    Options { q:Option<String>, cursor:Option<String>, limit:usize, kind:Option<DirectoryKind> },
}

#[derive(Deserialize,Serialize,Clone,Copy,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
pub(super) enum DirectoryKind { Accounts, Projects }

fn workspace_view(scope:&Scope,metadata:bool)->Value{
    // ListZones permits discovering the DNS workspace key, not reading IAM
    // metadata. A product-only role can use its scope without GetProject.
    json!({"id":scope.id,"kind":scope.kind,"name":if metadata{&scope.name}else{&scope.slug},"slug":scope.slug,
        "parent":scope.parent,"is_default":scope.is_default_project(),
        "public_id":if metadata{scope.public_id.as_deref()}else{None}})
}

fn visible(g:&Graph, actor:&str, active:Option<&ActiveRole>, scope:&Scope)->R<Option<bool>>{
    let kind=match scope.kind.as_str(){
        "account"=>IamKind::Account,
        "project"=>IamKind::Project,
        _=>return Ok(None),
    };
    let Some(resource)=dns_resource(g,actor,scope,active) else{return Ok(None);};
    match evaluate_scoped_resource(g,actor,"dns:ListZones",&resource,active)?{
        Decision::Allow=>Ok(Some(g.iam_read_checked(actor,&scope.id,active,kind,g.scope_arn(scope).as_deref())?)),
        Decision::ExplicitDeny|Decision::ImplicitDeny=>Ok(None),
        _=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成 DNS 范围鉴权")),
    }
}

// Profile needs only one exact DNS navigation check and one independent IAM
// metadata check. Evaluate both at the pinned revision without authorizing
// the subsequent zone list, and ignore metadata unless navigation passes.
fn profile_visible(g:&Graph,actor:&str,active:Option<&ActiveRole>,scope:&Scope)->R<Option<bool>>{
    let kind=match scope.kind.as_str(){
        "account"=>IamKind::Account,
        "project"=>IamKind::Project,
        _=>return Ok(None),
    };
    if scope.kind=="project" && g.limited.grants(g,actor,&scope.id,data_scope::TargetKind::DnsZone).next().is_some(){
        if !dns_navigation_allowed(g,actor,scope,active)?{return Ok(None);}
        return Ok(Some(g.iam_read_checked(actor,&scope.id,active,kind,g.scope_arn(scope).as_deref())?));
    }
    let Some(resource)=dns_resource(g,actor,scope,active)else{return Ok(None);};
    // Keep the legacy Policy availability check for the empty attachment
    // case, which the shared read batch normally resolves locally.
    if !g.registry_action("dns:ListZones")||g.resolve(actor,&resource,None).is_empty(){
        return visible(g,actor,active,scope);
    }
    let nav=read_batch::Check::resource(&scope.id,"dns:ListZones","dns-scope",Some(resource.id));
    let metadata=read_batch::Check::one(&scope.id,kind,g.scope_arn(scope));
    let results=read_batch::parent_collection_visibility(g,actor,active,&[&nav,&metadata])?;
    match results.as_slice(){
        [Decision::Allow,Decision::Allow]=>Ok(Some(true)),
        [Decision::Allow,Decision::ExplicitDeny|Decision::ImplicitDeny]=>Ok(Some(false)),
        [Decision::ExplicitDeny|Decision::ImplicitDeny,_]=>Ok(None),
        _=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成 DNS 范围鉴权")),
    }
}

fn candidates<'a>(g:&'a Graph, account:Option<&'a str>, after:&'a str)->Box<dyn Iterator<Item=&'a Scope>+'a>{
    if let Some(id)=account{
        let account=g.scopes.get(id).filter(|s|s.id.as_str()>after);
        let prefix=format!("{id}/");
        let lower=if prefix.as_str()>after{Included(prefix.as_str())}else{Excluded(after)};
        // Do not scan the whole platform on a query pinned to one account.
        return Box::new(account.into_iter().chain(
            g.scopes.range::<str,_>((lower,Unbounded)).map(|(_,s)|s)
                .take_while(move|s|s.id.starts_with(&prefix)),
        ));
    }
    Box::new(g.scopes.range::<str,_>((Excluded(after),Unbounded)).map(|(_,s)|s))
}

struct ProjectChoices<'a>{
    restricted:BTreeSet<&'a str>,
    navigation:workspace_project_authority::Authority<'a>,
    metadata:workspace_project_authority::Authority<'a>,
}

// Keep ordinary project projection and IAM label checks independent of
// restricted DNS grants. Only missing navigation needs concrete zone checks.
fn restricted_choices<'a>(g:&Graph,actor:&str,active:Option<&ActiveRole>,
    navigation:&workspace_project_authority::Authority<'_>,projects:&[&'a Scope])->R<BTreeSet<&'a str>>{
    if !g.limited.has_kind(data_scope::TargetKind::DnsZone){return Ok(BTreeSet::new());}
    let candidates=g.limited.project_candidates(g,actor,projects,data_scope::TargetKind::DnsZone);
    let mut missing=Vec::new();
    for &scope in projects{
        if !candidates.contains(scope.id.as_str()){continue;}
        if dns_resource(g,actor,scope,active).is_none()||!navigation.visible(scope)?{
            missing.push(scope);
        }
    }
    dns_scope_plan::navigation(g,actor,active,missing)
}

impl<'a> ProjectChoices<'a>{
    fn load(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,
            projects:impl Iterator<Item=&'a Scope>)->R<Self>{
        let projects:Vec<_>=projects.collect();
        let candidates:Vec<_>=projects.iter().copied().filter(|scope|dns_resource(g,actor,scope,active).is_some()).collect();
        let mut navigation=workspace_project_authority::Authority::for_dns(g,actor,active);
        let mut metadata=workspace_project_authority::Authority::new(g,actor,active);
        navigation.compile_bindings(candidates.iter().copied())?;
        metadata.compile_bindings(candidates.into_iter())?;
        let restricted=restricted_choices(g,actor,active,&navigation,&projects)?;
        Ok(Self{navigation,metadata,restricted})
    }

    fn window(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,projects:&[&'a Scope])->R<Self>{
        let eligible:Vec<_>=projects.iter().copied().filter(|s|dns_resource(g,actor,s,active).is_some())
            .map(|s|s.id.as_str()).collect();
        let mut navigation=workspace_project_authority::Authority::for_dns(g,actor,active);
        let mut metadata=workspace_project_authority::Authority::new(g,actor,active);
        workspace_project_authority::Authority::dns_picker_window(&mut navigation,&mut metadata,&eligible)?;
        let restricted=restricted_choices(g,actor,active,&navigation,projects)?;
        Ok(Self{navigation,metadata,restricted})
    }

    fn visible(&self,g:&Graph,actor:&str,active:Option<&ActiveRole>,scope:&Scope)->R<Option<bool>>{
        // Use the same structural eligibility as an explicitly named DNS
        // scope; project and account-wide bindings are not interchangeable.
        if !self.restricted.contains(scope.id.as_str()) &&
            (dns_resource(g,actor,scope,active).is_none()||!self.navigation.visible(scope)?){
            return Ok(None);
        }
        // DNS admission alone exposes the navigation key, not IAM metadata.
        Ok(Some(self.metadata.visible(scope)?))
    }
}

fn account_projects<'a>(g:&'a Graph,account:&str)->impl Iterator<Item=&'a Scope>+'a{
    g.catalog_index.projects_in(account).into_iter().flatten().filter_map(|id|g.scopes.get(id))
}

fn preferred_project<'a>(g:&'a Graph,actor:&str,active:Option<&ActiveRole>,account:&str,
                         proof:&ProjectChoices<'_>)->R<Option<(&'a Scope,bool)>>{
    let mut first=None;
    for project in account_projects(g,account){
        if first.is_some()&&!project.is_default_project(){continue;}
        let Some(metadata)=proof.visible(g,actor,active,project)?else{continue;};
        if project.is_default_project(){return Ok(Some((project,metadata)));}
        first=Some((project,metadata));
    }
    Ok(first)
}

fn preferred_scope<'a>(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,account:Option<&str>)
    ->R<Option<(&'a Scope,bool)>>{
    if let Some(account)=account{
        let proof=ProjectChoices::load(g,actor,active,account_projects(g,account))?;
        return preferred_project(g,actor,active,account,&proof);
    }
    // Unpinned startup has no selected-role account. Resolve direct
    // account visibility and project navigation independently, warming
    // each proof only on reaching that kind in the original order.
    if active.is_some(){return Err(forbidden());}
    let scopes=||candidates(g,None,"");
    let mut accounts=None;
    let mut projects=None;
    let (mut account,mut project)=(None,None);
    for scope in scopes(){
        match scope.kind.as_str(){
            "account" if account.is_none()&&g.access(actor,&scope.id)=>{
                if accounts.is_none(){
                    let ids=scopes().filter(|s|s.kind=="account").map(|s|s.id.as_str()).collect();
                    accounts=Some(account_collection::Authority::dns_choices(g,actor,ids)?);
                }
                let (dns,iam)=accounts.as_ref().unwrap();
                if dns.contains(scope)?{account=Some((scope,iam.contains(scope)?));}
            }
            "project" if (scope.is_default_project()||project.is_none())&&g.access(actor,&scope.id)=>{
                if projects.is_none(){
                    projects=Some(ProjectChoices::load(g,actor,None,scopes().filter(|s|s.kind=="project"))?);
                }
                let Some(metadata)=projects.as_ref().unwrap().visible(g,actor,None,scope)?else{continue;};
                if scope.is_default_project(){return Ok(Some((scope,metadata)));}
                project=Some((scope,metadata));
            }
            _=>{}
        }
    }
    Ok(account.or(project))
}

fn matches_search(scope:&Scope, search:&str,metadata:bool)->bool{
    search.is_empty()||[scope.slug.as_str(),scope.id.as_str(),
        if metadata{scope.name.as_str()}else{""},
        if metadata{scope.public_id.as_deref().unwrap_or("")}else{""}]
        .into_iter().any(|value|value.to_lowercase().contains(search))
}

pub(super) fn read(g:&Graph,actor:&str,scope:Option<&str>,role:Option<String>,request:Request)->R<Value>{
    let user=g.users.get(actor).ok_or(Fault(StatusCode::UNAUTHORIZED,"请先登录"))?;
    if scope.is_some_and(|scope|scope.is_empty()||scope.len()>256||scope.chars().any(char::is_control)){
        return Err(bad("DNS 范围参数无效"));
    }
    let active=role.map(|role|->R<_>{
        let account=scope.and_then(|id|g.account_of(id)).ok_or_else(forbidden)?;
        Ok(ActiveRole{account:account.to_owned(),role})
    }).transpose()?;
    let active=active.as_ref();
    match request{
        Request::Profile=>{
            let current=match scope.and_then(|id|g.scopes.get(id)){
                Some(item)=>match profile_visible(g,actor,active,item)?{
                    Some(metadata)=>Some((item,metadata)),
                    // IAM "all projects" is represented by the account ID.
                    // Suggest only a project in it already allowed by this
                    // exact role selection. This does not authorize an
                    // account request, explicit project, or record URL.
                    None if item.kind=="account"=>preferred_scope(g,actor,active,Some(&item.id))?,
                    None=>None,
                },
                None if scope.is_none()=>preferred_scope(g,actor,active,None)?,
                None=>None,
            };
            Ok(json!({"authenticated":true,"revision":g.revision,
                "current":current.map(|(scope,metadata)|workspace_view(scope,metadata)),
                "user":{"id":actor,"username":user.username,"display_name":user.name}}))
        }
        Request::Options { q,cursor,limit,kind }=>{
            let account_filter=match kind{
                Some(DirectoryKind::Projects)=>Some(scope.and_then(|id|g.account_of(id)).ok_or_else(forbidden)?),
                _=>active.map(|r|r.account.as_str()),
            };
            // Account switching clears the previous account's selected role.
            if kind==Some(DirectoryKind::Accounts)&&active.is_some(){return Err(bad("切换账号时不能指定角色"));}
            let query=q.as_deref().unwrap_or("").trim();
            if !(1..=100).contains(&limit)||query.chars().count()>100||query.chars().any(char::is_control){
                return Err(bad("DNS 分页或搜索参数无效"));
            }
            let query=query.to_lowercase();
            let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(
                &json!([actor,query,active.map(|selection|[&selection.account,&selection.role]),kind,account_filter]),
            ).map_err(|_|bad("分页参数无效"))?);
            let after=cursor.as_ref().map(|raw|->R<String>{
                if raw.len()>2048{return Err(bad("DNS 分页位置无效"));}
                let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("DNS 分页位置无效"))?;
                let (hash,id):(String,String)=serde_json::from_slice(&bytes).map_err(|_|bad("DNS 分页位置无效"))?;
                if hash!=context||id.len()>256||id.chars().any(char::is_control){
                    return Err(bad("DNS 分页位置无效"));
                }
                Ok(id)
            }).transpose()?.unwrap_or_default();
            // The cursor/page select an ordered window before compiling
            // attachment programs. Off-page local policies cannot consume
            // the current window's budget or reject a complete earlier page.
            let mut project_rows=candidates(g,account_filter,&after)
                .filter(|scope|scope.kind=="project"&&matches_search(scope,&query,true));
            let mut project_window:Option<(&str,ProjectChoices<'_>)>=None;
            let account_search=||candidates(g,None,&after).filter(|scope|
                scope.kind=="account"&&matches_search(scope,&query,true));
            let account_proof=if active.is_none()&&kind!=Some(DirectoryKind::Projects){
                let ids=account_search().map(|scope|scope.id.as_str()).collect();
                Some(account_collection::Authority::dns_choices(g,actor,ids)?)
            }else{None};
            let mut witnesses=None;
            let mut items=Vec::with_capacity(limit);
            let mut next_cursor=None;
            let mut last=None;
            for scope in candidates(g,account_filter,&after){
                // DNS exposes only accounts and projects. In a mixed page
                // the graph's system entry is not an account-proof candidate.
                if !matches!(scope.kind.as_str(),"account"|"project"){continue;}
                if kind==Some(DirectoryKind::Accounts)&&scope.kind!="account"{continue;}
                if kind==Some(DirectoryKind::Projects)&&scope.kind=="account"&&!query.is_empty(){continue;}
                if !matches_search(scope,&query,true){continue;}
                let access=if scope.kind=="project"{
                    if project_window.as_ref().is_none_or(|(last,_)|scope.id.as_str()>*last){
                        let lookahead=(limit-items.len()).saturating_add(8).clamp(16,64);
                        let next:Vec<_>=project_rows.by_ref().take(lookahead).collect();
                        let last=next.last().ok_or_else(||Fault(StatusCode::SERVICE_UNAVAILABLE,"无法确认 DNS 项目分页范围"))?;
                        project_window=Some((last.id.as_str(),ProjectChoices::window(g,actor,active,&next)?));
                    }
                    project_window.as_ref().unwrap().1.visible(g,actor,active,scope)?
                }else if let Some((dns,iam))=&account_proof{
                    if dns.contains(scope)?{Some(iam.contains(scope)?)}else{None}
                }else{visible(g,actor,active,scope)?};
                let metadata=match access{
                    Some(metadata)=>metadata,
                    // Discovering an account through a usable child is navigation
                    // only. It neither grants account access nor exposes its metadata.
                    None if kind==Some(DirectoryKind::Accounts)&&matches_search(scope,&query,false)=>{
                        if witnesses.is_none(){
                            let projects=account_search().filter(|a|matches_search(a,&query,false))
                                .flat_map(|a|account_projects(g,&a.id));
                            witnesses=Some(ProjectChoices::load(g,actor,None,projects)?);
                        }
                        if preferred_project(g,actor,None,&scope.id,witnesses.as_ref().unwrap())?.is_some(){false}
                        else{continue;}
                    },
                    None=>continue,
                };
                if !matches_search(scope,&query,metadata){continue;}
                if items.len()==limit{
                    next_cursor=Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&context,last.take().unwrap()))
                        .map_err(|_|bad("DNS 分页位置无效"))?));
                    break;
                }
                last=Some(scope.id.as_str());
                items.push(workspace_view(scope,metadata));
            }
            Ok(json!({"revision":g.revision,"items":items,"next_cursor":next_cursor}))
        }
    }
}
