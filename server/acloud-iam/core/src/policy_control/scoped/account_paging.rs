use super::*;
use std::ops::Bound::{Excluded,Unbounded};

pub(super) async fn read<F>(g:Arc<Graph>,actor:String,operation:F)->R<Response>
where F:FnOnce(&Graph,&str)->R<Value>+Send+'static{
    // Remote Policy calls block until their decision. Keep account catalogue
    // scans off the async serving threads even if the authorized set is sparse.
    Ok(Json(super::blocking_with_policy_entry(move||operation(&g,&actor)).await
        .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"账号列表暂不可用"))??).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    #[serde(default)] query:String,
    limit:usize,
    after:Option<String>,
    revision:Option<u64>,
}
impl Page {
    fn validate(&self,g:&Graph,valid_key:impl Fn(&str)->bool)->R<String>{
        if !matches!(self.limit,15|30|50)||self.query.len()>256
            ||self.after.is_some()!=self.revision.is_some()
            ||self.after.as_deref().is_some_and(|key|!valid_key(key)){
            return Err(bad("分页或搜索参数无效"));
        }
        if self.revision.is_some_and(|rev|rev!=g.revision){return Err(conflict());}
        Ok(self.query.trim().to_lowercase())
    }
    fn after(&self)->&str{self.after.as_deref().unwrap_or("")}
}
fn account_key(key:&str)->bool{
    // The seek is safe even when the named account has been removed; never
    // treat an observed or supplied seek key as proof of authorization.
    !key.is_empty()&&key.len()<=256&&!key.chars().any(char::is_control)
}
fn matches_query(query:&str,fields:&[&str])->bool{
    query.is_empty()||fields.iter().any(|value|value.to_lowercase().contains(query))
}
fn allowed_check(result:R<()>)->R<bool>{
    match result {
        Ok(())=>Ok(true),
        Err(Fault(StatusCode::FORBIDDEN,_))=>Ok(false),
        Err(other)=>Err(other),
    }
}
fn console_scope(g:&Graph,actor:&str,id:&str)->R<bool>{
    allowed_check(default_roles::require(g,actor,id,"iam:ViewAccountConsole",None,None))
}
pub(super) fn can_view(g:&Graph,actor:&str,scope:&Scope)->R<bool>{
    Ok(g.iam_read_checked(actor,&scope.id,None,IamKind::Account,g.scope_arn(scope).as_deref())?
        &&console_scope(g,actor,&scope.id)?)
}
pub(super) fn account_candidates<'a>(g:&'a Graph,actor:&str,after:&str)->impl Iterator<Item=&'a String>+'a{
    let global=g.access(actor,"system");
    // For a tenant member, account access can only come from their direct
    // account membership; project-only membership cannot admit this console.
    let all=global.then(||g.account_catalog_ids.range::<str,_>((Excluded(after),Unbounded)));
    let direct=(!global).then(||g.members.get(actor)).flatten()
        .map(|members|members.range::<str,_>((Excluded(after),Unbounded)));
    all.into_iter().flatten()
        .chain(direct.into_iter().flatten().map(|(id,_)|id)
            .filter(move|id|g.account_catalog_ids.contains(*id)))
}
fn require_console(g:&Graph,actor:&str)->R<()>{
    // Keep the direct system admission fast path, including indeterminate
    // outcomes, before falling back to a paired proof on a single account.
    if console_scope(g,actor,"system")?{return Ok(());}
    account_collection::Authority::require_account_witness(g,actor)
}

pub(super) fn summary(g:&Graph,actor:&str)->R<Value>{
    require_console(g,actor)?;
    let user=g.users.get(actor).ok_or_else(forbidden)?;
    Ok(json!({"authenticated":true,"mode":"scoped-db","revision":g.revision,
        "user":{"id":actor,"arn":g.user_arn(actor),"username":user.username,"display_name":user.name}}))
}

fn account_list_row(g:&Graph,scope:&Scope)->Value{
    json!({"id":scope.id,"name":scope.name,"slug":scope.slug,"kind":scope.kind,"public_id":scope.public_id,
        "description":scope.description,"arn":g.scope_arn(scope)})
}

pub(super) fn many_account_documents(g:&Graph,actor:&str,minimum:usize)->bool{
    let mut documents=BTreeSet::new();
    for (role,scope) in g.bindings(actor){
        if !g.account_catalog_ids.contains(scope){continue;}
        let Some(entry)=g.roles.get(role)else{continue;};
        for id in g.linked_policy_ids(entry){
            if let Some((_,document))=g.policies.get(id){
                documents.insert(document.as_str());
                if documents.len()>=minimum{return true;}
            }
        }
    }
    false
}

fn unfiltered_window(g:&Graph,actor:&str,q:&Page)->R<Option<Value>>{
    // For high-cardinality local policies, prove a bounded ordered prefix.
    // The extra authorized row, not the candidate count, determines whether
    // there's another page. If the window is sparse, use the complete path.
    let size=q.limit+1+q.limit/2;
    if !many_account_documents(g,actor,size){return Ok(None);}
    let mut candidates=account_candidates(g,actor,q.after());
    let window=candidates.by_ref().take(size).collect::<Vec<_>>();
    let complete=candidates.next().is_none();
    let domain=window.iter().map(|id|id.as_str()).collect();
    let Some(authority)=account_collection::Authority::try_system_rows(g,actor,domain)? else{return Ok(None);};
    let mut rows=Vec::with_capacity(q.limit);
    let mut last=None;
    for id in window{
        let scope=&g.scopes[id];
        if !authority.contains(scope)?{continue;}
        if rows.len()==q.limit{
            return Ok(Some(json!({"revision":g.revision,"accounts":rows,"next_after":last})));
        }
        rows.push(account_list_row(g,scope));
        last=Some(id);
    }
    Ok(complete.then(||json!({"revision":g.revision,"accounts":rows,"next_after":null})))
}

pub(super) fn accounts(g:&Graph,actor:&str,q:Page)->R<Value>{
    let matches=|scope:&Scope,query:&str|
        matches_query(query,&[&scope.name,&scope.slug,scope.public_id.as_deref().unwrap_or(""),&scope.description]);
    let query=q.validate(g,account_key);
    if g.account_catalog_ids.len()>=128&&many_account_documents(g,actor,128){
        return bounded_accounts(g,actor,q,query);
    }
    if matches!(&query,Ok(search) if search.is_empty())&&g.access(actor,"system"){
        if let Some(page)=unfiltered_window(g,actor,&q)?{return Ok(page);}
    }
    let authority=match &query{
        Ok(search) if !search.is_empty()&&g.access(actor,"system")=>{
            let mut skipped=0;
            let domain=account_candidates(g,actor,q.after()).filter(|id|{
                let in_search=matches(&g.scopes[*id],search);
                skipped+=usize::from(!in_search);
                in_search
            }).map(String::as_str).collect();
            // A barely selective search doesn't justify a second catalogue
            // request for users admitted through an account-level witness.
            if skipped>=q.limit{
                account_collection::Authority::for_searched_rows(g,actor,domain)?
            }else{account_collection::Authority::load(g,actor)?}
        }
        // Preserve admission before reporting invalid/stale pagination and
        // leave ordinary no-search and tenant-only admission unchanged.
        _=>account_collection::Authority::load(g,actor)?,
    };
    authority.require_console()?;
    let query=query?;
    let mut rows=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut next=None;
    for id in account_candidates(g,actor,q.after()){
        let scope=&g.scopes[id];
        if !matches(scope,&query)||!authority.contains(scope)?{continue;}
        if rows.len()==q.limit{next=last;break;}
        rows.push(account_list_row(g,scope));
        last=Some(id);
    }
    Ok(json!({"revision":g.revision,"accounts":rows,"next_after":next}))
}

// Keep list admission independent of the search and cursor. The first
// window shares system admission with row proofs. For the unfiltered
// first page the same ordered, complete paired scan can witness admission.
fn bounded_accounts(g:&Graph,actor:&str,q:Page,query:R<String>)->R<Value>{
    use account_collection::Authority;
    // This is a graph fact for one actor, not a Policy verdict.
    let system_principal=g.system_principal(actor);
    let mut candidates=account_candidates(g,actor,q.after()).filter(|id|{
        let Ok(search)=&query else{return false;};
        let s=&g.scopes[*id];
        g.access_with_principal(actor,id,||system_principal)&&matches_query(search,&[&s.name,&s.slug,s.public_id.as_deref().unwrap_or(""),&s.description])
    });
    let width=q.limit.min(50)+1+q.limit.min(50)/2;
    let mut window=candidates.by_ref().take(width).collect::<Vec<_>>();
    let domain=window.iter().map(|id|id.as_str()).collect();
    let mut proof=Authority::directory_rows(g,actor,domain)?;
    let system=proof.has_system_entry();
    let mut bindings=None;
    let unfiltered=q.after.is_none()&&matches!(&query,Ok(search) if search.is_empty());
    if !system&&!unfiltered{Authority::require_account_witness(g,actor)?;}
    // Invalid or stale pagination is surfaced only after independent admission.
    query.as_ref().map_err(|e|Fault(e.0,e.1))?;
    let mut rows=Vec::with_capacity(q.limit);
    let mut last=None;
    loop{
        for id in window{
            let scope=&g.scopes[id];
            if !proof.contains(scope)?{continue;}
            if rows.len()==q.limit{
                return Ok(json!({"revision":g.revision,"accounts":rows,"next_after":last}));
            }
            rows.push(account_list_row(g,scope));
            last=Some(id);
        }
        // Two decisions per compiled program, plus one common program.
        let width=crate::iam_runtime::account_collection_projection::MAX_CHECKS/2-1;
        window=candidates.by_ref().take(width).collect();
        if window.is_empty(){break;}
        let domain=window.iter().map(|id|id.as_str()).collect();
        // A request pins one graph. Reuse only its raw attachments, never a verdict.
        if bindings.is_none(){bindings=Some(account_collection::ContinuationBindings::load(g,actor)?);}
        let Some(inputs)=bindings.as_ref()else{return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"账号列表暂不可用"));};
        proof=Authority::paired_rows(g,actor,domain,inputs)?;
    }
    if !system&&unfiltered&&rows.is_empty(){return Err(forbidden());}
    Ok(json!({"revision":g.revision,"accounts":rows,"next_after":null}))
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    account: String,
}

pub(super) fn identity(g:&Graph,actor:&str,q:Identity)->R<Value>{
    let scope=g.scopes.get(&q.account).filter(|s|s.kind=="account").ok_or_else(forbidden)?;
    if !can_view(g,actor,scope)?{return Err(forbidden());}
    let owner=if let Some(id)=g.account_owners.get(&scope.id) {
        if g.iam_read_checked(actor,&scope.id,None,IamKind::User,g.user_arn(id).as_deref())?{
            g.users.get(id).map(|user|json!({"id":id,"username":user.username,"name":user.name}))
        }else{None}
    }else{None};
    let mut account=workspace_context::row(g,scope,true);
    account["owner"]=json!(owner);
    Ok(json!({"account":account,"revision":g.revision}))
}

pub(super) fn owners(g:&Graph,actor:&str,q:Page)->R<Value>{
    // Listing people does not authorize appointing one. Account creation
    // validates CreateAccount and DelegateWorkspaceAdmin on submission.
    require_console(g,actor)?;
    default_roles::require(g,actor,"system","iam:ListPersonalUsers",None,None)?;
    let query=q.validate(g,slug)?;
    let mut rows=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut next=None;
    for (login,id) in g.login_ids.range::<str,_>((Excluded(q.after()),Unbounded)){
        let u=&g.users[id];
        if !matches_query(&query,&[login,&u.name]){continue;}
        if rows.len()==q.limit{next=last;break;}
        rows.push(json!({"id":id,"username":login,"name":u.name}));
        last=Some(login);
    }
    Ok(json!({"revision":g.revision,"users":rows,"next_after":next}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UserAccessPage{
    user:String,
    page:Page,
}
pub(super) fn visible_person<'a>(g:&'a Graph,viewer:&str,user:&str)->R<(&'a str,&'a User)>{
    visible_person_id(g,viewer,g.user_id(user))
}

pub(super) fn visible_person_id<'a>(g:&'a Graph,viewer:&str,subject:Option<&'a str>)->R<(&'a str,&'a User)>{
    person_admission(g,viewer,subject,false)
}

pub(super) fn visible_person_for_role_options<'a>(g:&'a Graph,viewer:&str,user:&str)->R<(&'a str,&'a User)>{
    person_admission(g,viewer,g.user_id(user),true)
}

fn person_admission<'a>(g:&'a Graph,viewer:&str,subject:Option<&'a str>,role_options:bool)->R<(&'a str,&'a User)>{
    let scope=g.scopes.get("system").ok_or_else(not_found)?;
    if !g.access(viewer,&scope.id){return Err(forbidden());}
    let directory=Resource{
        id:g.scope_arn(scope).unwrap_or_else(||"arn:acloud:iam:::workspace/system".into()),
        owner:scope.id.clone(),name:String::new(),resource_type:"iam-target".into(),
    };
    let attachments=g.resolve(viewer,&directory,None);
    // The directory check still goes to Policy when the subject is unknown
    // or an accessible workspace has no attachments. Never fabricate a user ARN.
    let mut inputs=vec![attachment_input(g,viewer,"iam:ListPersonalUsers",&directory,&attachments)];
    if !attachments.is_empty()&&g.registry_action(IamKind::User.action()){
        if let Some(id)=subject.and_then(|id|g.user_arn(id)){
            let target=Resource{id,owner:scope.id.clone(),name:String::new(),resource_type:IamKind::User.segment().into()};
            inputs.push(attachment_input(g,viewer,IamKind::User.action(),&target,&attachments));
            if role_options{
                inputs.push(attachment_input(g,viewer,"iam:ListGrantOptions",&directory,&attachments));
            }
        }
    }
    let decisions=read_batch::run(g,viewer,None,'a',inputs)?;
    // Preserve ordered admission even when both decisions arrive together.
    let (gate,exact)=decisions.split_first()
        .ok_or_else(||Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"))?;
    if !default_roles::check_outcome(std::slice::from_ref(gate))?{return Err(forbidden());}
    let subject=subject.ok_or_else(forbidden)?;
    let (user_decision,options)=exact.split_first().ok_or_else(forbidden)?;
    if !default_roles::check_outcome(std::slice::from_ref(user_decision))?{return Err(forbidden());}
    if role_options&&!default_roles::check_outcome(options)?{return Err(forbidden());}
    Ok((subject,&g.users[subject]))
}
fn direct_project_candidates<'a,'b>(
    g:&'a Graph, account:&'a str, member_scopes:&'b BTreeMap<&'a str,Vec<&'a str>>,
)->impl Iterator<Item=&'a Scope>+'b where 'a:'b{
    member_scopes.get(account).into_iter().flatten().filter_map(move|key|{
        let scope=g.scopes.get(*key)?;
        (scope.kind=="project"&&scope.parent==account).then_some(scope)
    })
}

pub(super) fn user_access(g:&Graph,viewer:&str,request:UserAccessPage)->R<Value>{
    let (subject,user)=visible_person(g,viewer,&request.user)?;
    let subject_arn=g.user_arn(subject);
    let q=request.page;
    let query=q.validate(g,account_key)?;

    // For an ordinary subject, only gather account keys from stored
    // memberships and suspensions. System principals may have a policy over
    // any account, so seek the existing graph index instead of copying it.
    let mut member_scopes=BTreeMap::<&str,Vec<&str>>::new();
    for scope in g.members.get(subject).into_iter().flat_map(|m|m.keys()).filter_map(|id|g.scopes.get(id)){
        if let Some(account)=g.account_of(&scope.id){member_scopes.entry(account).or_default().push(&scope.id);}
    }
    let keys:BTreeSet<&str>;
    let candidates:Box<dyn Iterator<Item=&str>>=if g.system_principal(subject){
        Box::new(g.account_catalog_ids.range::<str,_>((Excluded(q.after()),Unbounded)).map(String::as_str))
    }else{
        keys=member_scopes.keys().copied().chain(
            g.disabled_accounts.get(subject).into_iter().flatten().map(String::as_str)).collect();
        Box::new(keys.range::<&str,_>((Excluded(q.after()),Unbounded)).copied())
    };
    let mut rows=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut next=None;
    let mut candidates=candidates.filter_map(|id|{
        let scope=g.scopes.get(id).filter(|s|s.kind=="account")?;
        matches_query(&query,&[&scope.name,&scope.slug,scope.public_id.as_deref().unwrap_or("")]).then_some((id,scope))
    });
    let mut subject_projects=workspace_project_authority::Authority::for_inspected_subject(g,viewer,subject);
    'pages:loop{
        let chunk:Vec<_>=candidates.by_ref().take((q.limit-rows.len()+1).clamp(16,64)).collect();
        if chunk.is_empty(){break;}
        // The three viewer actions must allow the same scope for the
        // same inspected user. Only that visible set is used for status.
        let viewer_proof=account_collection::Authority::viewer_relation(g,viewer,
            subject_arn.as_deref().ok_or_else(forbidden)?,chunk.iter().map(|(id,_)|*id).collect())?;
        let mut visible=Vec::new();
        for (id,scope) in chunk{
            if viewer_proof.contains(scope)?{visible.push((id,scope));}
        }
        // Determine effective access independently as the subject. Viewer
        // authority to inspect the relationship is not authority for the subject.
        let eligible:BTreeSet<_>=visible.iter().filter(|(id,_)|!g.account_disabled(subject,id))
            .map(|(id,_)|*id).collect();
        let mut direct=BTreeSet::new();
        if !eligible.is_empty(){
            let proof=account_collection::Authority::subject_metadata(g,viewer,subject,eligible.clone())?;
            for &(id,scope) in &visible{
                if eligible.contains(id)&&proof.contains(scope)?{direct.insert(id);}
            }
        }
        let remaining=||eligible.iter().copied().filter(|id|!direct.contains(id));
        subject_projects.compile(remaining().filter_map(|id|
            direct_project_candidates(g,id,&member_scopes).find(|p|p.public_id.is_some()&&g.access(subject,&p.id))))?;
        let mut projects=BTreeSet::new();
        for id in remaining(){
            for project in direct_project_candidates(g,id,&member_scopes){
                if subject_projects.visible(project)?{projects.insert(id);break;}
            }
        }
        for (id,scope) in visible{
            let status=if g.account_disabled(subject,id){"suspended"}
                else if direct.contains(id){"account"}
                else if projects.contains(id){"projects"}
                else if member_scopes.contains_key(id){"restricted"}
                else{continue;};
            if rows.len()==q.limit{next=last;break 'pages;}
            rows.push(json!({"id":id,"name":scope.name,"public_id":scope.public_id,"status":status}));
            last=Some(id);
        }
    }
    Ok(json!({"revision":g.revision,"user":{"id":subject,"name":user.name,"username":user.username},"accounts":rows,"next_after":next}))
}
