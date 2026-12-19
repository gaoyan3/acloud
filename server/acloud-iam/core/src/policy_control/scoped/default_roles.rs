//! Workspace and personal roles are stored in MySQL. No user flag grants permissions.
use super::*;

const SELF: &[&str] = &["iam:GetOwnSession","iam:ListOwnWorkspaces","iam:SimulateOwnAccess","iam:ViewOwnPermissions"];

// Supported action names describe request syntax; they grant nothing.
const WORKSPACE_ACTIONS: &[&str] = &["iam:RemoveMember", "iam:SetMember",
    "iam:CreatePolicy", "iam:UpdatePolicy", "iam:DeletePolicy", "iam:CreateRole", "iam:UpdateRole", "iam:DeleteRole", "iam:AttachRolePolicy", "iam:AttachPolicy", "iam:DetachPolicy", "iam:CreateGroup", "iam:UpdateGroup", "iam:DeleteGroup",
    "iam:AddGroupMember", "iam:RemoveGroupMember", "iam:GrantRole", "iam:RevokeRole", "iam:RegisterResource", "iam:MoveResource",
    "kubernetes:RegisterCluster","iam:ViewEntitlements","iam:ViewMemberPermissions",
    "iam:ListGrantOptions"];
const ACCOUNT_ACTIONS: &[&str] = &["iam:CreateProject", "iam:UpdateProject", "iam:DeleteProject",
    "iam:SetAccountMemberAccess", "iam:RemoveAccountMember", "iam:UpdateAccount", "iam:ViewAccountConsole","iam:DelegateWorkspaceAdmin"];
pub(super) fn registry(registry:&mut Value)->Result<(),String>{
    let actions=registry["actions"].as_object_mut().ok_or("missing action registry")?;
    for kind in [IamKind::Account,IamKind::Project,IamKind::User,IamKind::Group,IamKind::Role,IamKind::Policy]{
        let ty=kind.segment();
        actions.insert(kind.action().into(),json!({"resource_types":{(ty):"arn:acloud:iam::*:*"},"required_types":[ty]}));
    }
    for action in WORKSPACE_ACTIONS.iter().chain(ACCOUNT_ACTIONS).copied()
        .chain(SELF.iter().copied())
        .chain(["iam:GetResource","iam:ListWorkspace","iam:ListUsers","iam:ListProjects","iam:ListGroups","iam:ListRoles","iam:ListPolicies","iam:ListRoleGrants","iam:ListScopeRoleGrants","iam:ListRoleSubjects","iam:ListGrantAudit","iam:ListRolePolicyAudit","iam:ListPersonalUsers","iam:SimulateUserAccess","iam:ExplainAccess","iam:ListResources","iam:ListActions",
            "iam:CreateAccount","iam:DeleteAccount","iam:CreateUser","iam:UpdateUser","iam:DisablePersonalSignIn","iam:EnablePersonalSignIn","iam:ResetPersonalPassword",password_reset::VIEW_ACTION]){
        actions.insert(action.into(),json!({"resource_types":{"iam-target":"arn:acloud:iam::*:*"},"required_types":["iam-target"]}));
    }
    Ok(())
}
pub(super) fn require(g:&Graph,actor:&str,scope:&str,action:&str,arn:Option<String>,active:Option<&ActiveRole>)->R<()>{
    let workspace=g.scopes.get(scope).ok_or_else(not_found)?;
    if !g.access(actor,scope){return Err(forbidden());}
    if let Some(active)=active{g.selected_at(actor,active,scope)?;}
    let id=arn.or_else(||g.scope_arn(workspace))
        .or_else(||(scope=="system").then(||"arn:acloud:iam:::workspace/system".into()))
        .ok_or_else(forbidden)?;
    let target=Resource{id,owner:scope.into(),name:String::new(),resource_type:"iam-target".into()};
    match evaluate_scoped_resource(g,actor,action,&target,active)?{
        Decision::Allow=>Ok(()),
        Decision::ExplicitDeny|Decision::ImplicitDeny=>Err(forbidden()),
        _=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定")),
    }
}

// A signed-in person with no workspace still needs access to their own
// session and account selection. The server, never the client, binds this policy to
// the authenticated person's own ARN. Global policy denies still take priority.
fn self_resource(g:&Graph,actor:&str)->R<Resource>{
    if !g.users.contains_key(actor){return Err(forbidden());}
    let id=g.user_arn(actor).ok_or_else(forbidden)?;
    Ok(Resource{id,owner:"system".into(),name:String::new(),resource_type:"iam-target".into()})
}

fn self_allowed(decision:Decision)->R<bool>{
    match decision{
        Decision::Allow=>Ok(true),
        Decision::ExplicitDeny|Decision::ImplicitDeny=>Ok(false),
        _=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定")),
    }
}

pub(super) fn require_self(g:&Graph,actor:&str,action:&str)->R<()>{
    if !SELF.contains(&action){return Err(forbidden());}
    let resource=self_resource(g,actor)?;
    let scopes=g.own_session_policies(actor,&resource);
    if self_allowed(super::evaluate_attachments(g,actor,action,&resource,&scopes)?)?{Ok(())}
    else{Err(forbidden())}
}

// A session is mandatory. Discovery is a separate permission: denial
// leaves a valid session with no selected workspace, not a login failure.
pub(super) fn workspace_session(g:&Graph,actor:&str,include_system:bool)->R<(bool,bool)>{
    let resource=self_resource(g,actor)?;
    let scopes=g.own_session_policies(actor,&resource);
    let mut inputs:Vec<_>=["iam:GetOwnSession","iam:ListOwnWorkspaces"].into_iter()
        .map(|action|attachment_input(g,actor,action,&resource,&scopes)).collect();
    let system=include_system&&g.access(actor,"system");
    let mut batched=false;
    if system{
        let target=Resource{id:"arn:acloud:iam:::workspace/system".into(),owner:"system".into(),
            name:String::new(),resource_type:"iam-target".into()};
        let attachments=g.resolve(actor,&target,None);
        inputs.push(attachment_input(g,actor,"iam:ListWorkspace",&target,&attachments));
        batched=read_batch::fits_single_request(&inputs)?;
        if !batched{inputs.pop();}
    }
    let decisions=read_batch::run(g,actor,None,'a',inputs)?;
    let (session,discovery,system_decision)=match &decisions[..]{
        [session,discovery,system] if batched=>(*session,*discovery,Some(*system)),
        [session,discovery] if !batched=>(*session,*discovery,None),
        _=>return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定")),
    };
    if !self_allowed(session)?{return Err(forbidden());}
    if !self_allowed(discovery)?{return Ok((false,false));}
    let system_available=match system_decision{
        Some(result)=>self_allowed(result)?,
        None if system=>match require(g,actor,"system","iam:ListWorkspace",None,None){
            Ok(())=>true,
            Err(Fault(StatusCode::FORBIDDEN|StatusCode::NOT_FOUND,_))=>false,
            Err(error)=>return Err(error),
        },
        None=>false,
    };
    Ok((true,system_available))
}

/// Use the very same scoped action checks for a write and its UI capability.
pub(super) fn binding_check<'a>(g:&'a Graph,actor:&str,scope:&'a str,role:&Entry,
    revoke:bool,all_projects:bool,active:Option<&ActiveRole>)->R<read_batch::Check<'a>>{
    let workspace=g.scopes.get(scope).ok_or_else(not_found)?;
    if !g.access(actor,scope){return Err(forbidden());}
    if let Some(active)=active{g.selected_at(actor,active,scope)?;}
    if all_projects&&!project_wildcard::eligible_role(role,scope){return Err(forbidden());}
    let arn=g.entry_arn(IamKind::Role,role);
    let action=if revoke{"iam:RevokeRole"}else{"iam:GrantRole"};
    let primary=arn.or_else(||g.scope_arn(workspace))
        .or_else(||(scope=="system").then(||"arn:acloud:iam:::workspace/system".into()));
    let facts=read_batch::RoleBindingContext::new(g,&role.owner,scope,all_projects)?;
    Ok(read_batch::Check::target(scope,action,primary).with_binding(facts))
}

pub(super) fn binding_checks<'a>(g:&'a Graph,actor:&str,scope:&'a str,role:&Entry,
    revoke:bool,all_projects:bool,active:Option<&ActiveRole>)->R<Vec<read_batch::Check<'a>>>{
    Ok(vec![binding_check(g,actor,scope,role,revoke,all_projects,active)?])
}

/// Account/project membership removal deletes the subject's direct grants in
/// this exact scope. Authorize those removals through the ordinary revoke
/// planner, including its selected-role and binding-context checks.
pub(super) fn member_removal_checks<'a>(g:&'a Graph,actor:&str,subject:&str,scope:&'a str,
    active:Option<&ActiveRole>)->R<Vec<read_batch::Check<'a>>>{
    let view=g.scopes.get(scope).ok_or_else(not_found)?;
    let target=g.user_arn(subject).or_else(||g.scope_arn(view)).ok_or_else(forbidden)?;
    let key=("user".to_owned(),subject.to_owned());
    let mut checks=vec![read_batch::Check::target(scope,"iam:RemoveMember",Some(target))];
    for (role,_) in g.grants.get(&key).into_iter().flatten().filter(|(_,bound)|bound==scope){
        let role=g.roles.get(role).ok_or_else(not_found)?;
        checks.extend(binding_checks(g,actor,scope,role,true,false,active)?);
    }
    if view.kind=="account"{
        for (_,role) in g.project_wildcards.get(&key).into_iter().flat_map(|roles|
            roles.range((scope.to_owned(),String::new())..)).take_while(|(account,_)|account==scope){
            let role=g.roles.get(role).ok_or_else(not_found)?;
            checks.extend(binding_checks(g,actor,scope,role,true,true,active)?);
        }
    }
    Ok(checks)
}

/// Complete submit-time proof for member cleanup. Consumers must persist the
/// returned rows and their audit in the transaction for this same revision.
pub(super) fn authorize_restricted_member_exit<'a>(
    g: &'a Graph, actor: &str, subject: &str, scope: &str, active: Option<&ActiveRole>,
    mode: data_scope::MembershipExit, expected_revision: u64,
)->R<Vec<data_scope::RemovedBinding<'a>>>{
    if g.revision != expected_revision {
        return Err(conflict());
    }
    let subject = g.user_id(subject).ok_or_else(not_found)?;
    let rows = g.limited.member_exit(g, subject, scope, mode)?;
    let mut checks = match mode {
        data_scope::MembershipExit::Exact => {
            g.members.get(subject).and_then(|members| members.get(scope)).ok_or_else(not_found)?;
            member_removal_checks(g, actor, subject, scope, active)?
        }
        data_scope::MembershipExit::AccountTree => {
            account_member(g, actor, scope, subject)?;
            let arn = g.user_arn(subject).ok_or_else(not_found)?;
            vec![read_batch::Check::target(scope, "iam:RemoveAccountMember", Some(arn))]
        }
    };
    for row in &rows {
        let role = g.roles.get(row.role).ok_or_else(forbidden)?;
        checks.push(binding_check(g, actor, row.scope, role, true, false, active)?);
    }
    require_binding(g, actor, &checks, active)?;
    Ok(rows)
}

pub(super) fn check_outcome(decisions:&[Decision])->R<bool>{
    if decisions.iter().any(|d|!matches!(d,Decision::Allow|Decision::ExplicitDeny|Decision::ImplicitDeny)){
        return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定"));
    }
    Ok(!decisions.is_empty()&&decisions.iter().all(|d|*d==Decision::Allow))
}

fn require_binding(g:&Graph,actor:&str,checks:&[read_batch::Check<'_>],active:Option<&ActiveRole>)->R<()>{
    if checks.is_empty(){return Err(forbidden());}
    for chunk in checks.chunks(128){
        let refs=chunk.iter().collect::<Vec<_>>();
        let decisions=read_batch::parent_collection_visibility(g,actor,active,&refs)?;
        if decisions.len()!=refs.len(){
            return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));
        }
        if !check_outcome(&decisions)?{return Err(forbidden());}
    }
    Ok(())
}

fn require_exact_write_checks(g:&Graph,actor:&str,active:Option<&ActiveRole>,
    checks:&[read_batch::Check<'_>])->R<()>{
    let refs=checks.iter().collect::<Vec<_>>();
    let decisions=read_batch::parent_collection_visibility(g,actor,active,&refs)?;
    if decisions.len()!=checks.len(){
        return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));
    }
    // Preserve write-first refusal when a remaining check is unknown.
    for verdict in decisions{
        if !check_outcome(&[verdict])?{return Err(forbidden());}
    }
    Ok(())
}

// The target is already resolved from the pinned graph: evaluating the
// exact read and write in one request does not disclose it to the caller.
fn authorize_metadata_change(g:&Graph,actor:&str,entry:&Entry,kind:IamKind,action:&'static str,
    active:Option<&ActiveRole>)->R<()>{
    let scope=&entry.owner;
    if !g.access(actor,scope){return Err(forbidden());}
    if let Some(active)=active{g.selected_at(actor,active,scope)?;}
    let arn=g.entry_arn(kind,entry).ok_or_else(forbidden)?;
    require_exact_write_checks(g,actor,active,&[
        read_batch::Check::target(scope,action,Some(arn)),
        read_batch::Check::entry(g,scope,kind,entry),
    ])
}

fn authorize_policy_links<'a>(g:&Graph,actor:&str,scope:&'a str,before:&BTreeSet<String>,requested:&[String],
    active:Option<&ActiveRole>,mut checks:Vec<read_batch::Check<'a>>)->R<()>{
    if !g.access(actor,scope){return Err(forbidden());}
    if let Some(active)=active{g.selected_at(actor,active,scope)?;}
    let prefix=checks.len();
    let next:BTreeSet<_>=requested.iter().cloned().collect();
    for (ids,action) in [(next.difference(before),"iam:AttachPolicy"),(before.difference(&next),"iam:DetachPolicy")]{
        for id in ids{
            let arn=g.policies.get(id).filter(|(entry,_)|g.can_reference(entry,scope))
                .and_then(|(entry,_)|g.entry_arn(IamKind::Policy,entry));
            let Some(arn)=arn else{
                // Refuse an invalid policy reference only after the caller's
                // base write permission has been established.
                require_exact_write_checks(g,actor,active,&checks[..prefix])?;
                return Err(forbidden());
            };
            checks.push(read_batch::Check::target(scope,action,Some(arn)));
        }
    }
    require_exact_write_checks(g,actor,active,&checks)
}
pub(super) fn authorize_change(g:&Graph,actor:&str,change:&Change,active:Option<&ActiveRole>)->R<()>{
    let check=|scope:&str,action:&str,arn:Option<String>|require(g,actor,scope,action,arn,active);
    let workspace=|id:&str|g.scopes.get(id).ok_or_else(not_found);
    let role=|id:&str|g.roles.get(id).ok_or_else(not_found);
    let group=|id:&str|g.groups.get(id).ok_or_else(not_found);
    let user=|id:&str|g.user_id(id).and_then(|id|g.user_arn(id));
    match change{
        Change::Account{owner_user,..}=>{
            let system=workspace("system")?;
            if !g.access(actor,&system.id){return Err(forbidden());}
            if let Some(active)=active{g.selected_at(actor,active,&system.id)?;}
            let owner_check=match owner_user.as_deref().and_then(user){
                Some(arn)=>read_batch::Check::target(&system.id,"iam:DelegateWorkspaceAdmin",Some(arn)),
                // Unresolved owner remains subject to the same scope check;
                // the transaction rejects it instead of creating an ownerless account.
                None=>read_batch::Check::workspace(g,system,"iam:DelegateWorkspaceAdmin"),
            };
            require_exact_write_checks(g,actor,active,&[
                read_batch::Check::workspace(g,system,"iam:CreateAccount"),
                owner_check,
            ])
        }
        Change::Project{account,..}=>check(account,"iam:CreateProject",None),
        Change::EditWorkspace{id,..}=>{
            let target=workspace(id)?;
            if target.kind=="project"{check(id,"iam:UpdateProject",g.scope_arn(target))}
            else{check(id,"iam:UpdateAccount",None)}
        }
        Change::RemoveWorkspace{id}=>{
            let target=workspace(id)?;
            let action=if target.kind=="project"{"iam:DeleteProject"}else{"iam:DeleteAccount"};
            check(if target.kind=="project"{id}else{&target.parent},action,g.scope_arn(target))
        }
        Change::User{scope,..}=>{
            check("system","iam:CreateUser",None)?;
            if let Some(scope)=scope{check(scope,"iam:SetMember",None)?;}
            Ok(())
        }
        Change::EditPerson{user:id,..}=>check("system","iam:UpdateUser",user(id)),
        Change::SetPersonalSignIn{user:id,disabled}=>{
            // Input is a stable ID, not a username or role alias. A missing
            // identity must not turn the check into a workspace-wide grant.
            let arn=g.user_arn(id).filter(|_|g.users.contains_key(id)).ok_or_else(forbidden)?;
            let action=if *disabled{"iam:DisablePersonalSignIn"}else{"iam:EnablePersonalSignIn"};
            check("system",action,Some(arn))
        },
        Change::AddMember{username,scope}=>{
            let arn=g.login_ids.get(username.trim()).and_then(|id|g.user_arn(id));
            check(scope,"iam:SetMember",arn)
        }
        Change::RemoveMember{user:id,scope}=>{
            if let Some(subject)=g.user_id(id){
                let checks=member_removal_checks(g,actor,subject,scope,active)?;
                require_binding(g,actor,&checks,active)
            }else{
                check(scope,"iam:RemoveMember",None)?;
                Err(not_found())
            }
        }
        Change::SetAccountAccess{account,user:id,..}=>check(account,"iam:SetAccountMemberAccess",user(id)),
        Change::RemoveAccountAccess{account,user:id}=>check(account,"iam:RemoveAccountMember",user(id)),
        Change::Policy{scope,..}=>check(scope,"iam:CreatePolicy",None),
        Change::Role{scope,policies,..}=>{
            let view=workspace(scope)?;
            let mut checks=vec![read_batch::Check::workspace(g,view,"iam:CreateRole")];
            if !policies.is_empty(){checks.push(read_batch::Check::workspace(g,view,"iam:AttachRolePolicy"));}
            authorize_policy_links(g,actor,scope,&BTreeSet::new(),policies,active,checks)
        }
        Change::EditPolicy{policy:id,..}=>{
            let (target,_)=g.policies.get(id).ok_or_else(forbidden)?;
            authorize_metadata_change(g,actor,target,IamKind::Policy,"iam:UpdatePolicy",active)
        }
        Change::DeletePolicy{policy:id}=>{
            let (target,_)=g.policies.get(id).ok_or_else(forbidden)?;
            authorize_metadata_change(g,actor,target,IamKind::Policy,"iam:DeletePolicy",active)
        }
        Change::EditRole{role:id,..}=>{
            let target=g.roles.get(id).ok_or_else(forbidden)?;
            authorize_metadata_change(g,actor,target,IamKind::Role,"iam:UpdateRole",active)
        }
        Change::DeleteRole{role:id}=>{
            let target=g.roles.get(id).ok_or_else(forbidden)?;
            authorize_metadata_change(g,actor,target,IamKind::Role,"iam:DeleteRole",active)
        }
        Change::RolePolicies{role:id,policies}=>{
            let target=role(id)?;
            let view=workspace(&target.owner)?;
            let role=g.entry_arn(IamKind::Role,target)
                .map(|arn|read_batch::Check::target(&view.id,"iam:AttachRolePolicy",Some(arn)))
                .unwrap_or_else(||read_batch::Check::workspace(g,view,"iam:AttachRolePolicy"));
            let empty=BTreeSet::new();
            authorize_policy_links(g,actor,&view.id,g.role_policies.get(id).unwrap_or(&empty),policies,active,vec![role])
        }
        Change::RolePolicyDelta{role:id,attach,detach}=>{
            let target=role(id)?;
            let scope=&target.owner;
            if !g.access(actor,scope){return Err(forbidden());}
            if let Some(active)=active{g.selected_at(actor,active,scope)?;}
            let arn=g.entry_arn(IamKind::Role,target).ok_or_else(forbidden)?;
            let mut checks=vec![
                read_batch::Check::target(scope,"iam:AttachRolePolicy",Some(arn)),
                read_batch::Check::entry(g,scope,IamKind::Role,target),
            ];
            // Authorize the role before disclosing an invalid request, while
            // keeping the ordinary valid request on one bounded Policy plan.
            let shape=if attach.is_empty()&&detach.is_empty(){Err(bad("没有选择关联变更"))}
                else if attach.iter().chain(detach).collect::<BTreeSet<_>>().len()!=attach.len()+detach.len(){
                    Err(bad("策略重复或变更冲突"))
                }else{Ok(())};
            if let Err(error)=shape{
                require_binding(g,actor,&checks,active)?;
                return Err(error);
            }
            for (ids,action) in [(attach,"iam:AttachPolicy"),(detach,"iam:DetachPolicy")]{
                for id in ids{
                    let policy=g.policies.get(id).filter(|(p,_)|g.can_reference(p,scope))
                        .and_then(|(entry,_)|g.entry_arn(IamKind::Policy,entry).map(|arn|(entry,arn)));
                    let Some((entry,arn))=policy else{
                        require_binding(g,actor,&checks,active)?;
                        return Err(forbidden());
                    };
                    // Keep distinct read and mutation actions for each named
                    // target. In particular GetPolicy is not AttachPolicy.
                    checks.push(read_batch::Check::entry(g,scope,IamKind::Policy,entry));
                    checks.push(read_batch::Check::target(scope,action,Some(arn)));
                }
            }
            require_binding(g,actor,&checks,active)
        }
        Change::Group{scope,..}=>check(scope,"iam:CreateGroup",None),
        Change::EditGroup{group:id,..}|Change::GroupMember{group:id,..}
        |Change::DeleteGroup{group:id}|Change::RemoveGroupMember{group:id,..}|Change::GroupMembers{group:id,..}|Change::RemoveGroupMembers{group:id,..}=>{
            let target=if matches!(change,Change::DeleteGroup{..}|Change::RemoveGroupMember{..}|Change::RemoveGroupMembers{..}){
                g.groups.get(id).ok_or_else(forbidden)?
            }else{group(id)?};
            let action=match change{
                Change::EditGroup{..}=>"iam:UpdateGroup",
                Change::DeleteGroup{..}=>"iam:DeleteGroup",
                Change::RemoveGroupMember{..}|Change::RemoveGroupMembers{..}=>"iam:RemoveGroupMember",
                _=>"iam:AddGroupMember",
            };
            let scope=&target.owner;
            let workspace=g.scopes.get(scope).ok_or_else(not_found)?;
            if !g.access(actor,scope){return Err(forbidden());}
            if let Some(active)=active{g.selected_at(actor,active,scope)?;}
            let arn=g.entry_arn(IamKind::Group,target).or_else(||g.scope_arn(workspace))
                .or_else(||(scope=="system").then(||"arn:acloud:iam:::workspace/system".into()))
                .ok_or_else(forbidden)?;
            let legacy=g.group_codes.get(id).and_then(|_|g.entry_arn_leaf(IamKind::Group,target,None))
                .filter(|alias|alias!=&arn);
            let mut checks=vec![read_batch::Check::target(scope,action,Some(arn))];
            // Each distinct spelling is a required write check. Do not treat
            // the two spellings as alternative ways to authorize a mutation.
            if let Some(alias)=legacy{checks.push(read_batch::Check::target(scope,action,Some(alias)));}
            if matches!(change,Change::DeleteGroup{..}|Change::RemoveGroupMember{..}|Change::RemoveGroupMembers{..}){
                // Reads retain the independent alias and NotResource rules.
                checks.push(read_batch::Check::entry(g,scope,IamKind::Group,target));
            }
            require_exact_write_checks(g,actor,active,&checks)
        }
        Change::Grant{role:id,scope,..}|Change::Revoke{role:id,scope,..}=>{
            let revoke=matches!(change,Change::Revoke{..});
            require_binding(g,actor,&binding_checks(g,actor,scope,role(id)?,revoke,false,active)?,active)
        }
        Change::ReplaceSystemRoleMember{role:id,..}=>{
            let entry=role(id)?;
            if entry.owner!="system"{return Err(forbidden());}
            let mut checks=binding_checks(g,actor,"system",entry,true,false,active)?;
            checks.extend(binding_checks(g,actor,"system",entry,false,false,active)?);
            require_binding(g,actor,&checks,active)
        }
        Change::GrantTargets{account,target:GrantTarget::AllProjects,role:id,..}
        |Change::RevokeAllProjects{account,role:id,..}=>{
            let revoke=matches!(change,Change::RevokeAllProjects{..});
            require_binding(g,actor,&binding_checks(g,actor,account,role(id)?,revoke,true,active)?,active)
        }
        Change::GrantTargets{account,target,role:id,..}=>{
            let entry=role(id)?;
            let scopes=grant_scopes(g,actor,account,target)?;
            let mut checks=Vec::with_capacity(scopes.len());
            for scope in scopes{
                checks.extend(binding_checks(g,actor,scope,entry,false,false,active)?);
            }
            require_binding(g,actor,&checks,active)
        }
        Change::GroupRoleGrants{account,target,group:id,roles}=>{
            let scopes=group_grant_scopes(g,actor,account,target,roles)?;
            let group=g.groups.get(id).filter(|e|g.access(actor,&e.owner)
                &&scopes.iter().all(|scope|g.contains(&e.owner,scope))).ok_or_else(forbidden)?;
            let mut checks=Vec::with_capacity(scopes.len()*(roles.len()+1));
            for scope in &scopes{
                if let Some(active)=active{g.selected_at(actor,active,scope)?;}
                checks.push(read_batch::Check::entry(g,scope,IamKind::Group,group));
            }
            let prefix=checks.len();
            let writes=||->R<Vec<_>>{
                let mut writes=Vec::with_capacity(roles.len()*scopes.len());
                for id in roles{
                    let entry=role(id)?;
                    for scope in &scopes{
                        if !g.can_reference(entry,scope){return Err(forbidden());}
                        writes.push(binding_check(g,actor,scope,entry,false,false,active)?);
                    }
                }
                Ok(writes)
            };
            match writes(){
                Ok(writes)=>checks.extend(writes),
                Err(fault)=>{
                    // Do not reveal a bad role reference before authorizing
                    // the group read in all of the submitted target scopes.
                    require_exact_write_checks(g,actor,active,&checks[..prefix])?;
                    return Err(fault);
                }
            }
            // Keep every target scope and concrete role in the plan. The read
            // prefix also preserves the separate alias and NotResource proof.
            for chunk in checks.chunks(128){
                require_exact_write_checks(g,actor,active,chunk)?;
            }
            Ok(())
        }
        Change::Resource{scope,..}=>check(scope,"iam:RegisterResource",None),
        Change::MoveResource{id,scope}=>{
            let target=g.resources.get(id).ok_or_else(not_found)?;
            check(&target.owner,"iam:MoveResource",None)?;
            check(scope,"iam:MoveResource",None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iam_registry_contains_exact_actions_not_retired_workspace_management() {
        let mut value = json!({"actions":{}});
        registry(&mut value).unwrap();
        let actions = value["actions"].as_object().unwrap();
        for action in ["iam:ListUsers", "iam:ListRoleSubjects", "iam:GrantRole", "iam:RevokeRole"] {
            assert!(actions.contains_key(action), "{action} missing");
        }
        assert!(!actions.contains_key("iam:ManageWorkspace"));
    }
}
