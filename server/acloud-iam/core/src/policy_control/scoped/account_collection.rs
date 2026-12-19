//! Policy-backed account directory: compile actor binding groups, never
//! submit selected result rows to the PDP as individual resources.
use super::*;
use crate::iam_runtime::account_collection_projection::{AccountProof,MAX_CHECKS,MAX_LOCAL_DOMAIN};

const CONSOLE:&str="iam:ViewAccountConsole";
const METADATA:&str="iam:GetAccount";

#[derive(Clone,Copy)]
enum Purpose<'a>{Directory,ProjectManagement,ConsoleWitness,ProductWitness,WorkspaceMetadata,WorkspaceWindowMetadata,SubjectMetadata,DnsNavigation,ViewerRelation(&'a str),InspectedRelation(&'a str,Option<super::relation_authority::Collection>,bool)}
impl Purpose<'_>{
    fn actions(self)->&'static [(&'static str,&'static str)]{
        match self{
            Self::Directory|Self::ConsoleWitness=> &[(METADATA,"account"),(CONSOLE,"iam-target")],
            Self::ProductWitness=> &[(CONSOLE,"iam-target")],
            Self::ProjectManagement=> &[("iam:ListProjects","iam-target"),(METADATA,"account")],
            Self::WorkspaceMetadata|Self::WorkspaceWindowMetadata|Self::SubjectMetadata=> &[(METADATA,"account")],
            Self::DnsNavigation=> &[("dns:ListZones","dns-scope")],
            Self::ViewerRelation(_)|Self::InspectedRelation(_,None,_)=> &[(METADATA,"account"),("iam:GetUser","user"),("iam:ViewMemberPermissions","iam-target")],
            Self::InspectedRelation(_,Some(super::relation_authority::Collection::Groups),_)=>
                &[(METADATA,"account"),("iam:GetUser","user"),("iam:ViewMemberPermissions","iam-target"),("iam:ListGroups","iam-target")],
            Self::InspectedRelation(_,Some(super::relation_authority::Collection::RestrictedRoles),_)=>
                &[(METADATA,"account"),("iam:GetUser","user"),("iam:ViewMemberPermissions","iam-target"),
                  ("iam:ListRoles","iam-target"),("iam:ListRoleGrants","iam-target"),("iam:ListScopeRoleGrants","iam-target")],
            Self::InspectedRelation(_,Some(super::relation_authority::Collection::Roles),_)=>
                &[(METADATA,"account"),("iam:GetUser","user"),("iam:ViewMemberPermissions","iam-target"),("iam:ListRoles","iam-target")],
        }
    }
}

fn unavailable()->Fault{Fault(StatusCode::SERVICE_UNAVAILABLE,"无法确认账号目录权限")}
fn target(scope:&Scope,arn:String,resource_type:&str)->Resource{
    Resource{id:arn,owner:scope.id.clone(),name:String::new(),resource_type:resource_type.into()}
}

pub(super) type WorkspaceMetadata<'a>=BTreeMap<&'a str,R<bool>>;

pub(super) fn workspace_metadata(labels:&WorkspaceMetadata<'_>,scope:&Scope,accessible:bool)->R<bool>{
    match labels.get(scope.id.as_str()){
        Some(Ok(readable))=>Ok(*readable),
        Some(Err(Fault(status,reason)))=>Err(Fault(*status,*reason)),
        None if !accessible=>Ok(false),
        None=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"无法确认账号目录权限")),
    }
}

pub(super) fn prime_workspace_metadata<'a>(g:&'a Graph,actor:&'a str,labels:&mut WorkspaceMetadata<'a>,
                    accounts:impl Iterator<Item=&'a Scope>)->R<()>{
    let ids:BTreeSet<_>=accounts.filter(|scope|g.access(actor,&scope.id))
        .map(|scope|scope.id.as_str()).filter(|id|!labels.contains_key(id)).collect();
    if ids.is_empty(){return Ok(());}
    let proof=account_collection::Authority::workspace_metadata_window(g,actor,ids.clone())?;
    for id in ids{labels.insert(id,proof.contains(&g.scopes[id]));}
    Ok(())
}

pub(super) struct ContinuationBindings<'a>{
    global:Vec<&'a str>,
    local:BTreeMap<&'a str,BTreeSet<&'a str>>,
}
impl<'a> ContinuationBindings<'a>{
    pub(super) fn load(g:&'a Graph,actor:&str)->R<Self>{
        let root=g.scopes.get("system").ok_or_else(unavailable)?;
        let resource=target(root,"arn:acloud:iam:::workspace/system".into(),"iam-target");
        let global=g.resolve(actor,&resource,None);
        let system_principal=g.system_principal(actor);
        let mut local=BTreeMap::<&str,BTreeSet<&str>>::new();
        for (role,scope) in g.bindings(actor){
            if !g.account_catalog_ids.contains(scope)||!g.access_with_principal(actor,scope,||system_principal){continue;}
            if let Some(role)=g.roles.get(role){
                local.entry(scope).or_default().extend(g.linked_policy_ids(role));
            }
        }
        Ok(Self{global,local})
    }
}

pub(super) struct Authority<'a>{
    g:&'a Graph,
    actor:&'a str,
    // Every custom account binding is assigned to a compiled attachment
    // program; all other candidate accounts share the system program.
    overrides:BTreeMap<&'a str,Option<usize>>,
    common:Option<usize>,
    programs:Vec<Option<AccountProof>>,
    label_programs:Vec<Option<AccountProof>>,
    system_entry:bool,
    domain:Option<BTreeSet<&'a str>>,
}

impl<'a> Authority<'a>{
    pub(super) fn load(g:&'a Graph,actor:&'a str)->R<Self>{
        Self::load_for(g,actor,Purpose::Directory)
    }

    /// A search domain may constrain row visibility, never the separate
    /// paired proof that admits callers through an account outside the search.
    pub(super) fn for_searched_rows(g:&'a Graph,actor:&'a str,domain:BTreeSet<&'a str>)->R<Self>{
        match Self::try_system_rows(g,actor,domain)?{
            Some(scoped)=>Ok(scoped),
            None=>Self::load(g,actor),
        }
    }

    pub(super) fn try_system_rows(g:&'a Graph,actor:&'a str,domain:BTreeSet<&'a str>)->R<Option<Self>>{
        let scoped=Self::directory_rows(g,actor,domain)?;
        Ok(scoped.system_entry.then_some(scoped))
    }

    pub(super) fn directory_rows(g:&'a Graph,actor:&'a str,domain:BTreeSet<&'a str>)->R<Self>{
        Self::load_for_requester(g,actor,actor,Purpose::Directory,Some(domain))
    }

    pub(super) fn paired_rows(g:&'a Graph,actor:&'a str,domain:BTreeSet<&'a str>,inputs:&ContinuationBindings<'a>)->R<Self>{
        Self::load_with_bindings(g,actor,actor,Purpose::ConsoleWitness,Some(domain),Some(inputs))
    }

    pub(super) fn has_system_entry(&self)->bool{self.system_entry}

    // A standalone entry check already checked its exact system target.
    // Pair GetAccount and ViewAccountConsole on the same account in
    // preference order, rather than submit individual candidate accounts.
    pub(super) fn require_account_witness(g:&'a Graph,actor:&'a str)->R<()>{
        Self::account_witness(g,actor,Purpose::ConsoleWitness)
    }

    /// Product admission is existential ViewAccountConsole. It neither grants
    /// access to account metadata nor requires GetAccount.
    pub(super) fn require_product_witness(g:&'a Graph,actor:&'a str)->R<()>{
        let system=default_roles::require(g,actor,"system",CONSOLE,None,None);
        if system.is_ok(){return Ok(());}
        let accounts=Self::account_witness(g,actor,Purpose::ProductWitness);
        // Like the exact evaluator, a verified account Allow can witness
        // admission even if the independent system attempt was inconclusive.
        account_console_witness([system,accounts])
    }

    fn account_witness(g:&'a Graph,actor:&'a str,purpose:Purpose<'_>)->R<()>{
        let ordered=matches!(purpose,Purpose::ConsoleWitness);
        let mut candidates=account_paging::account_candidates(g,actor,"")
            .filter(|id|g.access(actor,id)).peekable();
        if candidates.peek().is_none(){return Err(forbidden());}
        let action=|compiled:&Self,id:&str|->R<()>{
            if compiled.contains(&g.scopes[id])?{Ok(())}else{Err(forbidden())}
        };
        // Shared policies commonly cover all memberships with one proof.
        // Only a large number of distinct local documents needs windows.
        if !account_paging::many_account_documents(g,actor,64){
            let compiled=Self::load_for(g,actor,purpose)?;
            if ordered{return compiled.require_console();}
            return account_console_witness(candidates.map(|id|action(&compiled,id)));
        }
        let mut incomplete=None;
        let mut width=8;
        loop{
            let window:Vec<_>=candidates.by_ref().take(width).collect();
            if window.is_empty(){return Err(incomplete.unwrap_or_else(forbidden));}
            let domain=window.iter().map(|id|id.as_str()).collect();
            let compiled=Self::load_for_requester(g,actor,actor,purpose,Some(domain))?;
            for id in window{
                match action(&compiled,id){
                    Ok(())=>return Ok(()),
                    Err(Fault(StatusCode::FORBIDDEN,_))=>(),
                    Err(error) if ordered=>return Err(error),
                    Err(error)=>{if incomplete.is_none(){incomplete=Some(error);}},
                }
            }
            // Keep room for two actions per program and the common program.
            width=MAX_CHECKS/2-1;
        }
    }

    pub(super) fn project_management(g:&'a Graph,actor:&'a str,domain:BTreeSet<&'a str>)->R<Self>{
        Self::load_for_requester(g,actor,actor,Purpose::ProjectManagement,Some(domain))
    }

    pub(super) fn workspace_metadata_window(g:&'a Graph,actor:&'a str,domain:BTreeSet<&'a str>)->R<Self>{
        Self::load_for_requester(g,actor,actor,Purpose::WorkspaceWindowMetadata,Some(domain))
    }

    pub(super) fn dns_choices(g:&'a Graph,actor:&'a str,domain:BTreeSet<&'a str>)->R<(Self,Self)>{
        let navigation=Self::load_for_requester(g,actor,actor,Purpose::DnsNavigation,Some(domain.clone()))?;
        let metadata=Self::load_for_requester(g,actor,actor,Purpose::WorkspaceMetadata,Some(domain))?;
        Ok((navigation,metadata))
    }

    pub(super) fn subject_metadata(g:&'a Graph,viewer:&'a str,subject:&'a str,domain:BTreeSet<&'a str>)->R<Self>{
        Self::load_for_requester(g,subject,viewer,Purpose::SubjectMetadata,Some(domain))
    }

    pub(super) fn viewer_relation(g:&'a Graph,viewer:&'a str,subject_arn:&str,domain:BTreeSet<&'a str>)->R<Self>{
        Self::load_for_requester(g,viewer,viewer,Purpose::ViewerRelation(subject_arn),Some(domain))
    }

    pub(super) fn inspected_relation(g:&'a Graph,viewer:&'a str,subject_arn:&str,
                        collection:Option<super::relation_authority::Collection>,domain:BTreeSet<&'a str>)->R<Self>{
        Self::load_for_requester(g,viewer,viewer,Purpose::InspectedRelation(subject_arn,collection,false),Some(domain))
    }

    pub(super) fn inspected_role_and_source(g:&'a Graph,viewer:&'a str,subject_arn:&str,
                        domain:BTreeSet<&'a str>)->R<Self>{
        let roles=super::relation_authority::Collection::Roles;
        Self::load_for_requester(g,viewer,viewer,Purpose::InspectedRelation(subject_arn,Some(roles),true),Some(domain))
    }

    fn load_for(g:&'a Graph,actor:&'a str,purpose:Purpose<'_>)->R<Self>{
        Self::load_for_requester(g,actor,actor,purpose,None)
    }

    fn load_for_requester(g:&'a Graph,actor:&'a str,requester:&'a str,purpose:Purpose<'_>,
                          domain:Option<BTreeSet<&'a str>>)->R<Self>{
        Self::load_with_bindings(g,actor,requester,purpose,domain,None)
    }

    fn load_with_bindings(g:&'a Graph,actor:&'a str,requester:&'a str,purpose:Purpose<'_>,
                          domain:Option<BTreeSet<&'a str>>,inputs:Option<&ContinuationBindings<'a>>)->R<Self>{
        let actions=purpose.actions();
        let width=actions.len();
        let check_system=matches!(purpose,Purpose::Directory);
        let root=g.scopes.get("system").ok_or_else(unavailable)?;
        let system_target=target(root,"arn:acloud:iam:::workspace/system".into(),"iam-target");
        let global=inputs.map_or_else(||g.resolve(actor,&system_target,None),|bindings|bindings.global.clone());
        let admission=if !check_system||global.is_empty()||!g.registry_action(CONSOLE){vec![]}
            else{vec![attachment_input(g,actor,CONSOLE,&system_target,&global)]};
        let mut overrides=BTreeMap::new();
        let mut programs=BTreeMap::<BTreeSet<usize>,usize>::new();
        let mut documents=BTreeMap::<&str,usize>::new();
        let mut requests=Vec::new();
        let mut common=None;
        let project_management=matches!(purpose,Purpose::ProjectManagement);
        let strict=matches!(purpose,Purpose::InspectedRelation(..))||project_management;
        let enabled:Vec<_>=actions.iter().copied().filter(|(action,_)|g.registry_action(action)).collect();
        let missing_action=enabled.len()!=width;
        let use_actions=if strict { enabled.as_slice() } else { actions };
        let width=use_actions.len();
        if width>0&&(strict||!missing_action){
            let mut add=|scope:&Scope,scopes:Vec<&'a str>|->R<Option<usize>>{
                if scopes.is_empty(){return Ok(None);}
                // Document identity, not policy name, determines which
                // identity statements enter the evaluator. Identical
                // documents/duplicates have identical Allow/Deny semantics.
                let mut signature=BTreeSet::new();
                for id in &scopes{
                    let (_,document)=g.policies.get(*id).ok_or_else(unavailable)?;
                    let next=documents.len();
                    signature.insert(*documents.entry(document.as_str()).or_insert(next));
                }
                if let Some(&pos)=programs.get(&signature){return Ok(Some(pos));}
                if requests.len()+width>MAX_CHECKS{return Err(unavailable());}
                // This single canonical tuple establishes the shape and
                // trusted context for the whole program. Its ARN is not a
                // row candidate and the edge does not return its verdict.
                let arn=g.scope_arn(scope).ok_or_else(unavailable)?;
                let pos=requests.len()/width;
                for &(action,kind) in use_actions{
                    let resource=match purpose{
                        Purpose::DnsNavigation=>dns_resource(g,actor,scope,None).ok_or_else(unavailable)?.id,
                        Purpose::ViewerRelation(user)|Purpose::InspectedRelation(user,_,_)
                            if matches!(action,"iam:GetUser"|"iam:ViewMemberPermissions")=>user.to_owned(),
                        _=>arn.clone(),
                    };
                    requests.push(attachment_input(g,actor,action,&target(scope,resource,kind),&scopes));
                }
                programs.insert(signature,pos);
                Ok(Some(pos))
            };
            if !global.is_empty(){
                let candidates:Box<dyn Iterator<Item=&str>>=if let Some(domain)=&domain{
                    Box::new(domain.iter().copied())
                }else{
                    Box::new(account_paging::account_candidates(g,actor,"").map(String::as_str))
                };
                if let Some(scope)=candidates.filter_map(|key|g.scopes.get(key))
                    .find(|s|g.access(actor,&s.id)&&s.public_id.is_some()){
                    common=add(scope,global.clone())?;
                }
            }
            // An account's ancestors are only itself and system.
            // Walk actor bindings once, then merge inherited attachments
            // on each bound account; project wildcard grants do not apply
            // to account objects.
            let mut local=BTreeMap::<&str,BTreeSet<&str>>::new();
            if let (Some(bindings),Some(domain))=(inputs,&domain){
                local.extend(domain.iter().filter_map(|scope|
                    bindings.local.get(scope).map(|attached|(*scope,attached.clone()))));
            }else{
                // The domain only removes irrelevant grants from consideration.
                // All retained grants still cross the same membership and Policy checks.
                for (role,scope) in g.bindings_in(actor,|scope|
                    domain.as_ref().is_none_or(|ids|ids.contains(scope))&&g.account_catalog_ids.contains(scope)){
                    if !g.access(actor,scope){continue;}
                    if let Some(role)=g.roles.get(role){
                        local.entry(scope).or_default().extend(g.linked_policy_ids(role));
                    }
                }
            }
            for (id,mut attached) in local{
                let scope=g.scopes.get(id).ok_or_else(unavailable)?;
                attached.extend(global.iter().copied());
                let all:Vec<_>=attached.into_iter().collect();
                if all!=global{
                    let program=add(scope,all)?;
                    if program!=common{overrides.insert(id,program);}
                }
            }
        }
        if requests.is_empty()&&admission.is_empty()&&matches!(purpose,Purpose::ProjectManagement|Purpose::WorkspaceMetadata|Purpose::WorkspaceWindowMetadata|Purpose::SubjectMetadata|Purpose::DnsNavigation|Purpose::ViewerRelation(_)|Purpose::InspectedRelation(..)){
            // Project-only actors need no account metadata proof. Their
            // separate self and child-project checks still use Policy.
            return Ok(Self{g,actor,overrides,common,programs:Vec::new(),label_programs:Vec::new(),system_entry:false,domain});
        }
        // Local override programs are only consumed at the accounts in this
        // reverse index. Never constrain the common program: unbound accounts
        // also use it. Scope IDs come from the same pinned graph as the checks.
        let mut domains=BTreeMap::new();
        if matches!(purpose,Purpose::Directory|Purpose::ConsoleWitness|Purpose::ProductWitness
            |Purpose::ProjectManagement|Purpose::WorkspaceWindowMetadata
            |Purpose::ViewerRelation(_)|Purpose::InspectedRelation(..)|Purpose::SubjectMetadata){
            let mut local_domains=BTreeMap::<usize,Vec<String>>::new();
            for (&scope,&program) in &overrides{
                let (Some(index),Some(number))=(program,g.scopes[scope].public_id.as_ref()) else{continue;};
                let ids=local_domains.entry(index).or_default();
                if ids.len()<=MAX_LOCAL_DOMAIN{ids.push(number.clone());}
            }
            for (index,ids) in local_domains{
                if ids.len()<=MAX_LOCAL_DOMAIN{
                    for offset in 0..width{domains.insert(index*width+offset,ids.clone());}
                }
            }
        }
        let bases="a".repeat(requests.len());
        let (proof,system)=g.account_collection_plans(requests,admission,domains,g.decision_log(requester,None,&bases))?;
        let system_entry=default_roles::check_outcome(&system)?;
        if proof.len()%width!=0{return Err(unavailable());}
        let plans_for=|action|->Vec<Option<AccountProof>>{
            let slot=use_actions.iter().position(|(candidate,_)|*candidate==action);
            proof.chunks_exact(width).map(|row|match slot{
                Some(pos)=>row[pos].clone(),
                None=>Some(AccountProof::denied()),
            }).collect()
        };
        let inspected=|selected:&[(&str,&str)]|->Vec<Option<AccountProof>>{
            // Ignore unrelated slots, including unsupported ones. An unknown
            // in a selected slot must still override a local denial.
            proof.chunks_exact(width).map(|row|{
                let mut checks=use_actions.iter().zip(row).filter(|(action,_)|selected.contains(action))
                    .map(|(_,plan)|plan.as_ref());
                let missing=use_actions.iter().filter(|action|selected.contains(action)).count()!=selected.len();
                let Some(first)=checks.next()else{return Some(AccountProof::denied());};
                let combined=checks.try_fold(first?.clone(),|acc,scope|Some(acc.all_known(scope?)))?;
                Some(if missing{combined.with_missing_action()}else{combined})
            }).collect()
        };
        let label_programs=if project_management{
            plans_for(METADATA)
        }else if let Purpose::InspectedRelation(subject,_,true)=purpose{
            inspected(Purpose::InspectedRelation(subject,None,false).actions())
        }else{Vec::new()};
        let programs=if project_management{
            plans_for("iam:ListProjects")
        }else if strict{
            proof.chunks_exact(width).map(|p|{
                let mut checks=p.iter();
                let first=checks.next()?.as_ref()?.clone();
                let combined=checks.try_fold(first,|acc,scope|Some(acc.all_known(scope.as_ref()?)))?;
                Some(if missing_action{combined.with_missing_action()}else{combined})
            }).collect()
        }else if width==1{proof}else if matches!(purpose,Purpose::ViewerRelation(_)){
            proof.chunks_exact(3).map(|p|p[0].as_ref().map(|metadata|
                metadata.then_optional(p[1].as_ref()).then_optional(p[2].as_ref()))).collect()
        }else{
            proof.chunks_exact(2).map(|pair|
                pair[0].as_ref().zip(pair[1].as_ref()).map(|(metadata,admission)|metadata.then(admission)))
                .collect()
        };
        Ok(Self{g,actor,overrides,common,programs,label_programs,system_entry,domain})
    }

    pub(super) fn contains(&self,scope:&Scope)->R<bool>{
        self.contains_in(scope,&self.programs)
    }

    pub(super) fn project_account_label(&self,scope:&Scope)->R<bool>{
        self.contains_in(scope,&self.label_programs)
    }

    fn contains_in(&self,scope:&Scope,programs:&[Option<AccountProof>])->R<bool>{
        if self.domain.as_ref().is_some_and(|ids|!ids.contains(scope.id.as_str())){return Err(unavailable());}
        if !self.g.access(self.actor,&scope.id){return Ok(false);}
        let Some(number)=scope.public_id.as_deref() else{return Ok(false);};
        let Some(index)=self.overrides.get(scope.id.as_str()).copied().unwrap_or(self.common) else{return Ok(false);};
        programs.get(index).and_then(Option::as_ref).ok_or_else(unavailable)?
            .admits(number).map_err(|_|unavailable())
    }

    pub(super) fn require_console(&self)->R<()>{
        if self.system_entry{return Ok(());}
        for id in account_paging::account_candidates(self.g,self.actor,""){
            if self.contains(&self.g.scopes[id])?{return Ok(());}
        }
        Err(forbidden())
    }
}
