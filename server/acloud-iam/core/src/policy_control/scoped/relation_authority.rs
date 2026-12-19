//! Scope proofs for one inspected user. No group or role result is an
//! authorization request; only trusted workspace attributes vary.
use super::*;
use crate::iam_runtime::workspace_project_projection::{self as project, Visibility};
use workspace_project_authority::ProjectAttachments;

#[derive(Clone,Copy,Eq,Ord,PartialEq,PartialOrd)]
pub(super) enum Collection { Groups, Roles, RestrictedRoles }
impl Collection {
    pub(super) fn actions(self)->&'static [&'static str]{
        match self{
            Self::Groups=>&["iam:ListGroups"],
            Self::Roles=>&["iam:ListRoles"],
            Self::RestrictedRoles=>&["iam:ListRoles","iam:ListRoleGrants","iam:ListScopeRoleGrants"],
        }
    }
}

fn unavailable()->Fault{Fault(StatusCode::SERVICE_UNAVAILABLE,"无法确认用户关系范围权限")}

enum CheckSlot { Absent, Compiled(usize) }
struct ProjectChecks {
    source:Vec<CheckSlot>,
    collection:Vec<CheckSlot>,
}

pub(super) struct Window<'a>{
    g:&'a Graph,
    viewer:&'a str,
    accounts:Option<account_collection::Authority<'a>>,
    projects:BTreeMap<&'a str,Option<usize>>,
    programs:Vec<ProjectChecks>,
    projections:Vec<Option<project::Plan>>,
}

impl<'a> Window<'a>{
    pub(super) fn load(g:&'a Graph,viewer:&'a str,subject_arn:&str,
        collection:Option<Collection>,owners:BTreeSet<&'a str>)->R<Self>{
        let mut accounts=BTreeSet::new();
        let mut per_account=BTreeMap::<&str,Vec<&Scope>>::new();
        for id in owners{
            let Some(scope)=g.scopes.get(id).filter(|_|g.access(viewer,id))else{continue;};
            match scope.kind.as_str(){
                "account"=>{accounts.insert(id);},
                "project"=>per_account.entry(scope.parent.as_str()).or_default().push(scope),
                _=>(),
            }
        }
        let accounts=if accounts.is_empty(){None}else{
            Some(account_collection::Authority::inspected_relation(g,viewer,subject_arn,collection,accounts)?)
        };
        let mut projects=BTreeMap::new();
        let mut programs=Vec::new();
        let mut requests=Vec::new();
        let actions=[Some(("iam:ViewMemberPermissions","iam-target",true)),Some(("iam:GetUser","user",true)),
            Some(("iam:GetProject","project",false))];
        let actions=actions.into_iter().flatten().chain(collection.into_iter().flat_map(Collection::actions)
            .map(|&action|(action,"iam-target",false))).collect::<Vec<_>>();
        for (account,scopes) in per_account{
            let (common,overrides,classes)=ProjectAttachments::load(g,viewer,account,None).input_classes(g)?;
            let mut active=BTreeMap::<usize,usize>::new();
            for seed in scopes{
                let pos=overrides.get(seed.id.as_str()).copied().unwrap_or(common);
                let resolved=if let Some(pos)=pos{
                    Some(if let Some(&i)=active.get(&pos){i}else{
                        let arn=g.scope_arn(seed).ok_or_else(unavailable)?;
                        let mut slots=Vec::new();
                        for &(action,kind,fixed) in &actions{
                            if !g.registry_action(action){
                                slots.push(CheckSlot::Absent);
                                continue;
                            }
                            let resource=Resource{id:if fixed{subject_arn.into()}else{arn.clone()},
                                owner:seed.id.clone(),name:String::new(),resource_type:kind.into()};
                            slots.push(CheckSlot::Compiled(requests.len()));
                            requests.push(attachment_input(g,viewer,action,&resource,&classes[pos]));
                        }
                        // The optional collection check is independent of
                        // these three source-visibility checks.
                        let collection=slots.split_off(3);
                        let i=programs.len();
                        programs.push(ProjectChecks{source:slots,collection});
                        active.insert(pos,i);
                        i
                    })
                }else{None};
                projects.insert(seed.id.as_str(),resolved);
            }
        }
        let mut projections=Vec::new();
        // Bound both projection count and work per RPC; evaluate no raw
        // target decisions. Policy can decline an unsupported program.
        for chunk in requests.chunks(project::MAX_CHECKS/4){
            let bases="a".repeat(chunk.len());
            let result=g.workspace_project_plans(chunk.to_vec(),g.decision_log(viewer,None,&bases))?;
            if result.len()!=chunk.len(){return Err(unavailable());}
            projections.extend(result);
        }
        Ok(Self{g,viewer,accounts,projects,programs,projections})
    }

    pub(super) fn matching_account_roles(g:&'a Graph,viewer:&'a str,subject_arn:&str,
        owners:BTreeSet<&'a str>)->R<Self>{
        let accounts=Some(account_collection::Authority::inspected_role_and_source(g,viewer,subject_arn,owners)?);
        Ok(Self{g,viewer,accounts,projects:BTreeMap::new(),programs:Vec::new(),projections:Vec::new()})
    }

    pub(super) fn contains_source(&self,scope:&Scope)->R<bool>{
        if !self.g.access(self.viewer,&scope.id){return Ok(false);}
        match scope.kind.as_str(){
            "account"=>self.accounts.as_ref().ok_or_else(unavailable)?.project_account_label(scope),
            "project"=>self.contains_project(scope,false),
            _=>Err(unavailable()),
        }
    }

    pub(super) fn contains(&self,scope:&Scope)->R<bool>{
        if !self.g.access(self.viewer,&scope.id){return Ok(false);}
        match scope.kind.as_str(){
            "account"=>self.accounts.as_ref().ok_or_else(unavailable)?.contains(scope),
            "project"=>self.contains_project(scope,true),
            _=>Ok(false),
        }
    }

    fn contains_project(&self,scope:&Scope,include_collection:bool)->R<bool>{
        let Some(pos)=self.projects.get(scope.id.as_str()).ok_or_else(unavailable)? else{return Ok(false);};
        let Some(id)=scope.public_id.as_deref() else{return Err(unavailable());};
        let checks=self.programs.get(*pos).ok_or_else(unavailable)?;
        let mut allowed=true;
        for slot in checks.source.iter().chain(checks.collection.iter().filter(|_|include_collection)){
            match slot{
                CheckSlot::Absent=>allowed=false,
                CheckSlot::Compiled(index)=>match self.projections.get(*index).and_then(Option::as_ref).and_then(|p|p.lookup(id)){
                    Some(Visibility::Allow)=>(),
                    Some(Visibility::Deny)=>allowed=false,
                    _=>return Err(unavailable()),
                }
            }
        }
        Ok(allowed)
    }
}
