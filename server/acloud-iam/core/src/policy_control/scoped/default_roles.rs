//! Workspace and personal roles are stored in MySQL. No user flag grants permissions.
use super::*;

pub(super) const ACCOUNT_ADMIN: &str = "system/builtin-account-admin";
pub(super) const ACCOUNT_READER: &str = "system/builtin-account-reader";
pub(super) const PROJECT_ADMIN: &str = "system/builtin-project-admin";
pub(super) const PROJECT_READER: &str = "system/builtin-project-reader";

pub(super) const PERSONAL: &str = "system/personal-self-service";
const SELF: &[&str] = &["iam:GetOwnSession","iam:ListOwnWorkspaces","iam:SimulateOwnAccess","iam:ViewOwnPermissions"];

const ADMIN: &[&str] = &["iam:RemoveMember", "iam:SetMember",
    "iam:CreatePolicy", "iam:UpdatePolicy", "iam:DeletePolicy", "iam:CreateRole", "iam:UpdateRole", "iam:DeleteRole", "iam:AttachRolePolicy", "iam:AttachPolicy", "iam:DetachPolicy", "iam:CreateGroup", "iam:UpdateGroup", "iam:DeleteGroup",
    "iam:AddGroupMember", "iam:RemoveGroupMember", "iam:GrantRole", "iam:RevokeRole", "iam:RegisterResource", "iam:MoveResource",
    "kubernetes:RegisterCluster","iam:ViewEntitlements","iam:ViewMemberPermissions",
    "iam:ListGrantOptions","iam:ManageWorkspace"];
const ACCOUNT_ONLY: &[&str] = &["iam:CreateProject", "iam:UpdateProject", "iam:DeleteProject",
    "iam:SetAccountMemberAccess", "iam:RemoveAccountMember", "iam:UpdateAccount", "iam:ViewAccountConsole","iam:DelegateWorkspaceAdmin"];
pub(super) fn required_grant_level(role:&str)->Option<&'static str>{
    match role{
        ACCOUNT_ADMIN|ACCOUNT_READER=>Some("account"),
        PROJECT_ADMIN|PROJECT_READER=>Some("project"),
        PERSONAL=>Some("system"),
        _=>None,
    }
}
pub(super) fn managed(role:&str)->bool {
    required_grant_level(role).is_some()
}
pub(super) fn metadata_protected(id:&str)->bool{
    managed(id)||matches!(id,"system/platform-admin"|"system/dns-reader"|"system/dns-record-operator"|"system/dns-admin"|"system/kubernetes-reader"|"system/kubernetes-node-operator"|"system/kubernetes-directory-admin"|"system/iam-reader")
}
pub(super) fn registry(registry:&mut Value)->Result<(),String>{
    let actions=registry["actions"].as_object_mut().ok_or("missing action registry")?;
    for kind in [IamKind::Account,IamKind::Project,IamKind::User,IamKind::Group,IamKind::Role,IamKind::Policy]{
        let ty=kind.segment();
        actions.insert(kind.action().into(),json!({"resource_types":{(ty):"arn:acloud:iam::*:*"},"required_types":[ty]}));
    }
    for action in ADMIN.iter().chain(ACCOUNT_ONLY).copied().filter(|a|!a.ends_with('*'))
        .chain(SELF.iter().copied())
        .chain(["iam:GetResource","iam:ListWorkspace","iam:ListUsers","iam:ListRoleGrants","iam:ListGrantAudit","iam:ListRolePolicyAudit","iam:ListPersonalUsers","iam:SimulateUserAccess",
            "iam:CreateAccount","iam:DeleteAccount","iam:CreateUser","iam:UpdateUser"]){
        actions.insert(action.into(),json!({"resource_types":{"iam-target":"arn:acloud:iam::*:*"},"required_types":["iam-target"]}));
    }
    Ok(())
}
pub(super) fn is_workspace_admin(role:&str)->bool{
    matches!(role,ACCOUNT_ADMIN|PROJECT_ADMIN)
}
pub(super) fn member_admin_role(scope_kind:&str)->R<&'static str>{
    match scope_kind{
        "account"=>Ok(ACCOUNT_ADMIN),
        "project"=>Ok(PROJECT_ADMIN),
        _=>Err(bad("成员角色只能绑定到账号或项目")),
    }
}
pub(super) fn check_role_scope(g:&Graph,role:&str,scope:&str)->R<()>{
    let Some(level)=required_grant_level(role) else{return Ok(());};
    let s=g.scopes.get(scope).ok_or_else(not_found)?;
    if s.kind==level{
        Ok(())
    }else{Err(bad("内置角色与授权范围不匹配"))}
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
        Decision::Indeterminate=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定")),
        _=>Err(forbidden()),
    }
}

// A signed-in person with no workspace still needs access to their own
// session and account selection. The server, never the client, binds this policy to
// the authenticated person's own ARN. Global policy denies still take priority.
pub(super) fn require_self(g:&Graph,actor:&str,action:&str)->R<()>{
    if !SELF.contains(&action)||!g.users.contains_key(actor){return Err(forbidden());}
    let id=g.user_arn(actor).ok_or_else(forbidden)?;
    let resource=Resource{id,owner:"system".into(),name:String::new(),resource_type:"iam-target".into()};
    let mut scopes=g.resolve(actor,&resource,None);
    if g.has_direct_role(actor,PERSONAL,"system"){
        scopes.extend(g.role_policies.get(PERSONAL).into_iter().flatten().map(String::as_str));
    }
    if super::evaluate_attachments(g,actor,action,&resource,&scopes)?==Decision::Allow{Ok(())}else{Err(forbidden())}
}

/// Use the very same scoped action checks for a write and its UI capability.
pub(super) fn binding_checks<'a>(g:&'a Graph,actor:&str,scope:&'a str,role:&Entry,
    revoke:bool,all_projects:bool,active:Option<&ActiveRole>)->R<Vec<read_batch::Check<'a>>>{
    let workspace=g.scopes.get(scope).ok_or_else(not_found)?;
    if !g.access(actor,scope){return Err(forbidden());}
    if let Some(active)=active{g.selected_at(actor,active,scope)?;}
    if all_projects&&!project_wildcard::eligible_role(role,scope){return Err(forbidden());}
    let arn=g.entry_arn(IamKind::Role,role);
    let action=if revoke{"iam:RevokeRole"}else{"iam:GrantRole"};
    let primary=arn.clone().or_else(||g.scope_arn(workspace))
        .or_else(||(scope=="system").then(||"arn:acloud:iam:::workspace/system".into()));
    let mut checks=vec![read_batch::Check::target(scope,action,primary)];
    if !all_projects&&is_workspace_admin(&role.id){
        let parent=g.scopes.get(&workspace.parent).ok_or_else(not_found)?;
        if !g.access(actor,&parent.id){return Err(forbidden());}
        if let Some(active)=active{g.selected_at(actor,active,&parent.id)?;}
        checks.push(read_batch::Check::target(&workspace.parent,"iam:DelegateWorkspaceAdmin",arn));
    }
    Ok(checks)
}

pub(super) fn check_outcome(decisions:&[Decision])->R<bool>{
    if decisions.iter().any(|d|!matches!(d,Decision::Allow|Decision::ExplicitDeny|Decision::ImplicitDeny)){
        return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定"));
    }
    Ok(!decisions.is_empty()&&decisions.iter().all(|d|*d==Decision::Allow))
}

pub(super) fn revoke_permissions<'a>(g:&'a Graph,actor:&str,active:Option<&ActiveRole>,
    bindings:impl IntoIterator<Item=(&'a str,&'a str,bool)>)->R<BTreeMap<(&'a str,&'a str,bool),bool>>{
    let mut plans=BTreeMap::new();
    for key in bindings{
        if let std::collections::btree_map::Entry::Vacant(slot)=plans.entry(key){
            let (scope,id,all)=key;
            let role=g.roles.get(id).ok_or_else(not_found)?;
            let checks=match binding_checks(g,actor,scope,role,true,all,active){
                Ok(checks)=>checks,
                Err(Fault(StatusCode::FORBIDDEN|StatusCode::NOT_FOUND,_))=>vec![],
                Err(e)=>return Err(e),
            };
            slot.insert(checks);
        }
    }
    let requests=plans.values().flatten().collect::<Vec<_>>();
    let decisions=read_batch::visibility(g,actor,active,&requests)?;
    if decisions.len()!=requests.len(){
        return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));
    }
    let mut start=0;
    plans.into_iter().map(|(key,checks)|{
        let end=start+checks.len();
        let allowed=check_outcome(&decisions[start..end])?;
        start=end;
        Ok((key,allowed))
    }).collect()
}

fn require_binding(g:&Graph,actor:&str,checks:&[read_batch::Check<'_>],active:Option<&ActiveRole>)->R<()>{
    let refs=checks.iter().collect::<Vec<_>>();
    if check_outcome(&read_batch::visibility(g,actor,active,&refs)?)?{Ok(())}else{Err(forbidden())}
}

fn authorize_policy_links(g:&Graph,actor:&str,scope:&str,before:&BTreeSet<String>,requested:&[String],active:Option<&ActiveRole>)->R<()>{
    let next:BTreeSet<_>=requested.iter().cloned().collect();
    let mut operations=Vec::new();
    for (ids,action) in [(next.difference(before),"iam:AttachPolicy"),(before.difference(&next),"iam:DetachPolicy")]{
        for id in ids{
            let entry=g.policies.get(id).filter(|(p,_)|g.can_reference(p,scope)).ok_or_else(forbidden)?;
            let arn=g.entry_arn(IamKind::Policy,&entry.0).ok_or_else(forbidden)?;
            operations.push((action,Resource{id:arn,owner:scope.to_owned(),name:String::new(),resource_type:"iam-target".into()}));
        }
    }
    let requests:Vec<_>=operations.iter().map(|(action,resource)|(*action,resource)).collect();
    if evaluate_scoped_many(g,actor,&requests,active)?.iter().all(|d|*d==Decision::Allow){Ok(())}else{Err(forbidden())}
}
pub(super) fn authorize_change(g:&Graph,actor:&str,change:&Change,active:Option<&ActiveRole>)->R<()>{
    let check=|scope:&str,action:&str,arn:Option<String>|require(g,actor,scope,action,arn,active);
    let workspace=|id:&str|g.scopes.get(id).ok_or_else(not_found);
    let role=|id:&str|g.roles.get(id).ok_or_else(not_found);
    let group=|id:&str|g.groups.get(id).ok_or_else(not_found);
    let user=|id:&str|g.user_id(id).and_then(|id|g.user_arn(id));
    match change{
        Change::Account{owner_user,..}=>{
            check("system","iam:CreateAccount",None)?;
            check("system","iam:DelegateWorkspaceAdmin",owner_user.as_deref().and_then(user))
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
        Change::Member{user:id,scope,admin}=>{
            check(scope,"iam:SetMember",user(id))?;
            let target=workspace(scope)?;
            if *admin==Some(true)||(*admin==Some(false)&&g.user_id(id).is_some_and(|u|g.direct_admin_binding(u,scope))){
                check(&target.parent,"iam:DelegateWorkspaceAdmin",user(id))?;
            }
            Ok(())
        }
        Change::AddMember{username,scope}=>{
            let arn=g.login_ids.get(username.trim()).and_then(|id|g.user_arn(id));
            check(scope,"iam:SetMember",arn)
        }
        Change::RemoveMember{user:id,scope}=>{
            check(scope,"iam:RemoveMember",user(id))?;
            let target=workspace(scope)?;
            if g.user_id(id).is_some_and(|u|g.direct_admin_binding(u,scope)){
                check(&target.parent,"iam:DelegateWorkspaceAdmin",user(id))?;
            }
            Ok(())
        }
        Change::SetAccountAccess{account,user:id,..}=>check(account,"iam:SetAccountMemberAccess",user(id)),
        Change::RemoveAccountAccess{account,user:id}=>check(account,"iam:RemoveAccountMember",user(id)),
        Change::Policy{scope,..}=>check(scope,"iam:CreatePolicy",None),
        Change::Role{scope,policies,..}=>{
            check(scope,"iam:CreateRole",None)?;
            if !policies.is_empty(){check(scope,"iam:AttachRolePolicy",None)?;}
            authorize_policy_links(g,actor,scope,&BTreeSet::new(),policies,active)
        }
        Change::EditPolicy{policy:id,..}=>{
            let (target,_)=g.policies.get(id).ok_or_else(forbidden)?;
            let arn=g.entry_arn(IamKind::Policy,target).ok_or_else(forbidden)?;
            check(&target.owner,"iam:UpdatePolicy",Some(arn))?;
            if metadata_protected(id){return Err(bad("内置策略不可修改"));}
            if !g.iam_entry_refs_read_checked(actor,&target.owner,active,IamKind::Policy,target)?{return Err(forbidden());}
            Ok(())
        }
        Change::DeletePolicy{policy:id}=>{
            let (target,_)=g.policies.get(id).ok_or_else(forbidden)?;
            let arn=g.entry_arn(IamKind::Policy,target).ok_or_else(forbidden)?;
            check(&target.owner,"iam:DeletePolicy",Some(arn))?;
            if metadata_protected(id){return Err(bad("系统维护的策略不可删除"));}
            if !g.iam_entry_refs_read_checked(actor,&target.owner,active,IamKind::Policy,target)?{return Err(forbidden());}
            Ok(())
        }
        Change::EditRole{role:id,..}=>{
            let target=g.roles.get(id).ok_or_else(forbidden)?;
            let arn=g.entry_arn(IamKind::Role,target).ok_or_else(forbidden)?;
            check(&target.owner,"iam:UpdateRole",Some(arn))?;
            if metadata_protected(id){return Err(bad("内置角色不可修改"));}
            if !g.iam_entry_refs_read_checked(actor,&target.owner,active,IamKind::Role,target)?{return Err(forbidden());}
            Ok(())
        }
        Change::DeleteRole{role:id}=>{
            let target=g.roles.get(id).ok_or_else(forbidden)?;
            let arn=g.entry_arn(IamKind::Role,target).ok_or_else(forbidden)?;
            check(&target.owner,"iam:DeleteRole",Some(arn))?;
            if metadata_protected(id){return Err(bad("系统维护的角色不可删除"));}
            if !g.iam_entry_refs_read_checked(actor,&target.owner,active,IamKind::Role,target)?{return Err(forbidden());}
            Ok(())
        }
        Change::RolePolicies{role:id,policies}=>{
            let target=role(id)?;
            check(&target.owner,"iam:AttachRolePolicy",g.entry_arn(IamKind::Role,target))?;
            if managed(id){return Err(bad("内置角色的策略不可修改"));}
            let empty=BTreeSet::new();
            authorize_policy_links(g,actor,&target.owner,g.role_policies.get(id).unwrap_or(&empty),policies,active)
        }
        Change::RolePolicyDelta{role:id,attach,detach}=>{
            let target=role(id)?;
            check(&target.owner,"iam:AttachRolePolicy",g.entry_arn(IamKind::Role,target))?;
            if managed(id){return Err(bad("内置角色的策略不可修改"));}
            if !g.iam_entry_refs_read_checked(actor,&target.owner,active,IamKind::Role,target)?{return Err(forbidden());}
            if attach.is_empty()&&detach.is_empty(){return Err(bad("没有选择关联变更"));}
            let unique:BTreeSet<_>=attach.iter().chain(detach).collect();
            if unique.len()!=attach.len()+detach.len(){return Err(bad("策略重复或变更冲突"));}
            let mut operations=Vec::with_capacity(unique.len());
            for (ids,action) in [(attach,"iam:AttachPolicy"),(detach,"iam:DetachPolicy")]{
                for id in ids{
                    let (policy,_)=g.policies.get(id).filter(|(p,_)|!managed(id)&&g.can_reference(p,&target.owner))
                        .ok_or_else(forbidden)?;
                    // Updates can target only explicitly selected, visible policies;
                    // an omitted or invisible attachment never implies removal.
                    if !g.iam_entry_refs_read_checked(actor,&target.owner,active,IamKind::Policy,policy)?{return Err(forbidden());}
                    let arn=g.entry_arn(IamKind::Policy,policy).ok_or_else(forbidden)?;
                    operations.push((action,Resource{id:arn,owner:target.owner.clone(),name:String::new(),resource_type:"iam-target".into()}));
                }
            }
            let inputs:Vec<_>=operations.iter().map(|(action,target)|(*action,target)).collect();
            let outcomes=evaluate_scoped_many(g,actor,&inputs,active)?;
            if outcomes.contains(&Decision::Indeterminate){
                Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定"))
            }else if outcomes.iter().all(|d|*d==Decision::Allow){Ok(())}else{Err(forbidden())}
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
            check(&target.owner,action,g.entry_arn(IamKind::Group,target))?;
            if let Some(alias)=g.group_codes.get(id).and_then(|_|g.entry_arn_leaf(IamKind::Group,target,None)){
                check(&target.owner,action,Some(alias))?;
            }
            if matches!(change,Change::DeleteGroup{..}|Change::RemoveGroupMember{..}|Change::RemoveGroupMembers{..})
                &&!g.iam_entry_refs_read_checked(actor,&target.owner,active,IamKind::Group,target)?{return Err(forbidden());}
            Ok(())
        }
        Change::Grant{role:id,scope,..}|Change::Revoke{role:id,scope,..}=>{
            let revoke=matches!(change,Change::Revoke{..});
            require_binding(g,actor,&binding_checks(g,actor,scope,role(id)?,revoke,false,active)?,active)
        }
        Change::ReplaceSystemRoleMember{role:id,..}=>{
            let entry=role(id)?;
            if entry.owner!="system"{return Err(forbidden());}
            let arn=g.entry_arn(IamKind::Role,entry).ok_or_else(forbidden)?;
            check("system","iam:RevokeRole",Some(arn.clone()))?;
            check("system","iam:GrantRole",Some(arn))
        }
        Change::GrantTargets{account,target:GrantTarget::AllProjects,role:id,..}
        |Change::RevokeAllProjects{account,role:id,..}=>{
            let revoke=matches!(change,Change::RevokeAllProjects{..});
            require_binding(g,actor,&binding_checks(g,actor,account,role(id)?,revoke,true,active)?,active)
        }
        Change::GrantTargets{account,target,role:id,..}=>{
            let arn=g.entry_arn(IamKind::Role,role(id)?);
            for scope in grant_scopes(g,actor,account,target)?{
                check(scope,"iam:GrantRole",arn.clone())?;
                if is_workspace_admin(id){check(&workspace(scope)?.parent,"iam:DelegateWorkspaceAdmin",arn.clone())?;}
            }
            Ok(())
        }
        Change::GroupRoleGrants{account,target,group:id,roles}=>{
            let scopes=group_grant_scopes(g,actor,account,target,roles)?;
            let group=g.groups.get(id).filter(|e|g.access(actor,&e.owner)
                &&scopes.iter().all(|scope|g.contains(&e.owner,scope))).ok_or_else(forbidden)?;
            for scope in &scopes{
                if let Some(active)=active{g.selected_at(actor,active,scope)?;}
                if !g.iam_entry_refs_read_checked(actor,scope,active,IamKind::Group,group)?{return Err(forbidden());}
            }
            let roles=roles.iter().map(|id|{
                if is_workspace_admin(id){return Err(forbidden());}
                let entry=role(id)?;
                for scope in &scopes{
                    check_role_scope(g,id,scope)?;
                    if !g.can_reference(entry,scope){return Err(forbidden());}
                }
                Ok((entry,IamKind::Role))
            }).collect::<R<Vec<_>>>()?;
            if !grant_options_page::allowed_options(g,actor,active,&scopes,&roles)?.into_iter().all(|v|v){
                return Err(forbidden());
            }
            let mut resources=Vec::with_capacity(roles.len()*scopes.len());
            for (entry,_) in roles{
                let arn=g.entry_arn(IamKind::Role,entry).ok_or_else(forbidden)?;
                for scope in &scopes{
                    resources.push(Resource{id:arn.clone(),owner:(*scope).to_owned(),name:String::new(),resource_type:"iam-target".into()});
                }
            }
            let requests:Vec<_>=resources.iter().map(|r|("iam:GrantRole",r)).collect();
            let decisions=evaluate_scoped_many(g,actor,&requests,active)?;
            if decisions.len()!=requests.len()||decisions.contains(&Decision::Indeterminate){
                return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定"));
            }
            if decisions.into_iter().all(|d|d==Decision::Allow){Ok(())}else{Err(forbidden())}
        }
        Change::Resource{scope,..}=>check(scope,"iam:RegisterResource",None),
        Change::MoveResource{id,scope}=>{
            let target=g.resources.get(id).ok_or_else(not_found)?;
            check(&target.owner,"iam:MoveResource",None)?;
            check(scope,"iam:MoveResource",None)
        }
    }
}
