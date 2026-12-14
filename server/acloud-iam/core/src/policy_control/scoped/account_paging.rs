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
fn account_candidates<'a>(g:&'a Graph,actor:&str,after:&str)->impl Iterator<Item=&'a String>+'a{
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
    if console_scope(g,actor,"system")?{return Ok(());}
    let candidates=account_candidates(g,actor,"").filter(|id|g.access(actor,id)).map(|id|&g.scopes[id]);
    // Entry is an existential proof over complete accounts, not over
    // separately allowed action sets. Keep the first account scalar.
    let allowed=read_batch::first_witness(candidates,|chunk|{
        if let [scope]=chunk{
            return Ok(vec![if can_view(g,actor,scope)?{Decision::Allow}else{Decision::ImplicitDeny}]);
        }
        let reads:Vec<_>=chunk.iter().map(|s|read_batch::Check::one(&s.id,IamKind::Account,g.scope_arn(s))).collect();
        let mut result=read_batch::visibility(g,actor,None,&reads.iter().collect::<Vec<_>>())?;
        let passed:Vec<_>=result.iter().take_while(|d|**d!=Decision::Indeterminate)
            .enumerate().filter_map(|(i,d)|(*d==Decision::Allow).then_some(i)).collect();
        let checks=read_batch::workspace_actions(g,actor,"iam:ViewAccountConsole",
            passed.iter().map(|&i|chunk[i].id.as_str()))?;
        if checks.len()!=passed.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
        for (i,decision) in passed.into_iter().zip(checks){result[i]=decision;}
        Ok(result)
    })?;
    if allowed{Ok(())}else{Err(forbidden())}
}

pub(super) fn summary(g:&Graph,actor:&str)->R<Value>{
    require_console(g,actor)?;
    let user=g.users.get(actor).ok_or_else(forbidden)?;
    Ok(json!({"authenticated":true,"mode":"scoped-db","revision":g.revision,
        "user":{"id":actor,"arn":g.user_arn(actor),"username":user.username,"display_name":user.name}}))
}

pub(super) fn accounts(g:&Graph,actor:&str,q:Page)->R<Value>{
    require_console(g,actor)?;
    let query=q.validate(g,account_key)?;
    let mut rows=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut next=None;
    let mut candidates=account_candidates(g,actor,q.after()).filter_map(|id|{
        let scope=&g.scopes[id];
        matches_query(&query,&[&scope.name,&scope.slug,scope.public_id.as_deref().unwrap_or(""),&scope.description])
            .then_some((id,scope))
    });
    'pages:loop{
        let chunk:Vec<_>=candidates.by_ref().take((q.limit-rows.len()+1).clamp(16,64)).collect();
        if chunk.is_empty(){break;}
        let metadata=chunk.iter().map(|&(id,scope)|
            Ok(((id,scope),read_batch::Check::one(id,IamKind::Account,g.scope_arn(scope)))));
        let readable=read_batch::rows(g,actor,None,63,metadata).collect::<R<Vec<_>>>()?;
        let console=readable.into_iter().map(|(id,scope)|
            Ok(((id,scope),read_batch::Check::workspace(g,scope,"iam:ViewAccountConsole"))));
        let console=read_batch::rows(g,actor,None,63,console).collect::<R<Vec<_>>>()?;
        let owner_checks=console.iter().take(q.limit-rows.len()).filter_map(|&(id,_)| {
            let owner=g.account_owners.get(id)?;
            Some(Ok(((id,owner),read_batch::Check::one(id,IamKind::User,g.user_arn(owner)))))
        });
        let owners=read_batch::rows(g,actor,None,63,owner_checks).collect::<R<BTreeMap<_,_>>>()?;
        for (id,scope) in console{
            if rows.len()==q.limit{next=last;break 'pages;}
            let owner=owners.get(id).and_then(|owner|g.users.get(*owner)
                .map(|u|json!({"id":owner,"username":u.username,"name":u.name})));
            rows.push(json!({"id":id,"name":scope.name,"slug":scope.slug,"kind":scope.kind,"public_id":scope.public_id,
                "description":scope.description,"arn":g.scope_arn(scope),"owner":owner}));
            last=Some(id);
        }
    }
    Ok(json!({"revision":g.revision,"accounts":rows,"next_after":next}))
}

pub(super) fn owners(g:&Graph,actor:&str,q:Page)->R<Value>{
    // This picker serves account creation; require the same Policy actions as the write.
    require_console(g,actor)?;
    default_roles::require(g,actor,"system","iam:CreateAccount",None,None)?;
    let query=q.validate(g,slug)?;
    let mut rows=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut next=None;
    let candidates=g.login_ids.range::<str,_>((Excluded(q.after()),Unbounded)).filter_map(|(login,id)|{
        let u=&g.users[id];
        matches_query(&query,&[login,&u.name]).then(||Ok(((login,id,u),
            read_batch::Check::one("system",IamKind::User,g.user_arn(id)))))
    });
    let delegatable=read_batch::rows(g,actor,None,q.limit,candidates).map(|row|row.map(|(login,id,u)|{
        let check=read_batch::Check::target("system","iam:DelegateWorkspaceAdmin",g.user_arn(id));
        ((login,id,u),check)
    }));
    for row in read_batch::rows(g,actor,None,q.limit,delegatable){
        let (login,id,u)=row?;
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
    default_roles::require(g,viewer,"system","iam:ListPersonalUsers",None,None)?;
    let subject=g.user_id(user).ok_or_else(forbidden)?;
    if !g.iam_read_checked(viewer,"system",None,IamKind::User,g.user_arn(subject).as_deref())?{return Err(forbidden());}
    Ok((subject,&g.users[subject]))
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
    'pages:loop{
        let chunk:Vec<_>=candidates.by_ref().take((q.limit-rows.len()+1).clamp(16,64)).collect();
        if chunk.is_empty(){break;}
        // Join the viewer's proofs inside the same account. A directory
        // read and a relation Allow in different accounts cannot qualify a row.
        let checks:Vec<_>=chunk.iter().flat_map(|&(id,scope)|[
            read_batch::Check::one(id,IamKind::Account,g.scope_arn(scope)),
            read_batch::Check::one(id,IamKind::User,subject_arn.clone()),
            read_batch::Check::target(id,"iam:ViewMemberPermissions",subject_arn.clone()),
        ]).collect();
        let decisions=read_batch::visibility(g,viewer,None,&checks.iter().collect::<Vec<_>>())?;
        if decisions.len()!=checks.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
        let mut visible=Vec::new();
        for (row,proof) in chunk.into_iter().zip(decisions.chunks_exact(3)){
            // Preserve the old admission order: a denied metadata read
            // doesn't require the remaining (unexposed) results to succeed.
            let mut allowed=true;
            for result in proof{
                if !default_roles::check_outcome(std::slice::from_ref(result))?{allowed=false;break;}
            }
            if allowed{visible.push(row);}
        }
        // Determine effective access independently as the subject. Viewer
        // authority to inspect the relationship is not authority for the subject.
        let direct=visible.iter().filter(|(id,_)|!g.account_disabled(subject,id)).map(|&(id,scope)|
            Ok((id,read_batch::Check::one(id,IamKind::Account,g.scope_arn(scope)).for_subject(subject))));
        let direct=read_batch::rows(g,viewer,None,63,direct).collect::<R<BTreeSet<_>>>()?;
        let projects=visible.iter().filter(|(id,_)|!g.account_disabled(subject,id)&&!direct.contains(id))
            .flat_map(|&(id,_)|member_scopes.get(id).into_iter().flatten().filter_map(move |p|{
                let p=&g.scopes[*p];
                (p.kind=="project").then(||Ok((id,read_batch::Check::one(&p.id,IamKind::Project,g.scope_arn(p)).for_subject(subject))))
            }));
        let projects=read_batch::rows(g,viewer,None,63,projects).collect::<R<BTreeSet<_>>>()?;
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
