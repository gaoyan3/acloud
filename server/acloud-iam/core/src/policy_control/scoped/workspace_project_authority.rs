//! Group project visibility by real account and attached policy documents.
use super::*;
use crate::iam_runtime::workspace_project_projection::{self,Plan,Visibility};
type PolicyIds<'a> = BTreeSet<&'a str>;

pub(super) struct ProjectAttachments<'a>{
    common:PolicyIds<'a>,
    local:BTreeMap<&'a str,PolicyIds<'a>>,
}

impl<'a> ProjectAttachments<'a>{
    pub(super) fn load(g:&'a Graph,actor:&'a str,account:&'a str,selected:Option<&ActiveRole>)->Self{
        let mut attachments=Self{common:BTreeSet::new(),local:BTreeMap::new()};
        if g.account_disabled(actor,account)||selected.is_some_and(|r|r.account!=account){
            return attachments;
        }
        let selected=selected.map(|a|a.role.as_str());
        for (role_id,owner) in g.bindings(actor){
            if selected.is_some_and(|id|id!=role_id)||!g.access(actor,owner){continue;}
            let Some(role)=g.roles.get(role_id)else{continue;};
            if owner=="system"||owner==account{
                attachments.common.extend(g.linked_policy_ids(role));
            }else if g.scopes.get(owner).is_some_and(|scope|scope.kind=="project"&&scope.parent==account){
                attachments.local.entry(owner).or_default().extend(g.linked_policy_ids(role));
            }
        }
        // Only project targets may use these bindings. roles_for_account
        // preserves the stricter recipient-membership requirement.
        for role in project_wildcard::roles_for_account(g,actor,account){
            if selected.is_some_and(|id|id!=role){continue;}
            if let Some(role)=g.roles.get(role){attachments.common.extend(g.linked_policy_ids(role));}
        }
        attachments
    }

    fn reusable_for_picker(&self)->bool{
        // When most projects share the same role policy, the same proof
        // can serve later windows without replaying Policy. Limit this to
        // a few distinct local attachment sets; authorization itself does
        // not depend on this optimization.
        const MAX_LOCAL_VARIANTS:usize=4;
        let mut variants=BTreeSet::new();
        for local in self.local.values(){
            let only_local:Vec<_>=local.difference(&self.common).copied().collect();
            if !only_local.is_empty(){
                variants.insert(only_local);
                if variants.len()>MAX_LOCAL_VARIANTS{return false;}
            }
        }
        true
    }

    pub(super) fn input_classes(&self,g:&Graph)->R<(Option<usize>,BTreeMap<&'a str,Option<usize>>,Vec<Vec<&'a str>>)>{
        self.input_classes_for_projects(g,None)
    }

    fn input_classes_for_projects(&self,g:&Graph,project_subset:Option<&BTreeSet<&str>>)->R<(Option<usize>,BTreeMap<&'a str,Option<usize>>,Vec<Vec<&'a str>>)>{
        // Actual Policy evaluation indexes semantic documents. If distinct
        // IDs hold identical policies, all and selected must still compare
        // behavioral equality; duplicates must not grow the wire.
        let mut documents=BTreeMap::<&str,usize>::new();
        let mut signatures=BTreeMap::<BTreeSet<usize>,usize>::new();
        let mut programs=Vec::new();
        let mut register=|ids:&PolicyIds<'a>|->R<Option<usize>>{
            if ids.is_empty(){return Ok(None);}
            let mut signature=BTreeSet::new();
            for id in ids{
                let Some((_,text))=g.policies.get(*id)else{
                    return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"无法读取项目策略"));
                };
                let next=documents.len();
                signature.insert(*documents.entry(text).or_insert(next));
            }
            let pos=*signatures.entry(signature).or_insert_with(||{
                let pos=programs.len();
                programs.push(ids.iter().copied().collect());
                pos
            });
            Ok(Some(pos))
        };
        let common=register(&self.common)?;
        let mut overrides=BTreeMap::new();
        for (&id,local) in &self.local{
            if project_subset.is_some_and(|needed|!needed.contains(id)){continue;}
            let all:PolicyIds=self.common.union(local).copied().collect();
            let program=register(&all)?;
            if program!=common{overrides.insert(id,program);}
        }
        Ok((common,overrides,programs))
    }
}

fn unavailable()->Fault{Fault(StatusCode::SERVICE_UNAVAILABLE,"无法确认项目范围权限")}

struct Basis<'a>{
    common:Option<usize>,
    overrides:BTreeMap<&'a str,Option<usize>>,
}
impl Basis<'_>{
    fn position(&self,project:&str)->Option<usize>{
        self.overrides.get(project).copied().unwrap_or(self.common)
    }
}
struct Account<'a>{all:Basis<'a>,selected:Option<Basis<'a>>}

// The picker can span accounts. Scope programs are submitted in bounded
// groups, then retained for this request. A project never becomes a raw
// GetProject input; representative ARNs only establish the trusted shape.
pub(super) struct Authority<'a>{
    g:&'a Graph,
    actor:&'a str,
    requester:&'a str,
    active:Option<&'a ActiveRole>,
    action:&'static str,
    resource_type:&'static str,
    fixed_arn:Option<String>,
    accounts:BTreeMap<&'a str,Account<'a>>,
    programs:Vec<Option<Plan>>,
}
impl<'a> Authority<'a>{
    pub(super) fn new(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>)->Self{
        Self::with_requester(g,actor,actor,active)
    }
    pub(super) fn for_inspected_subject(g:&'a Graph,requester:&'a str,subject:&'a str)->Self{
        Self::with_requester(g,subject,requester,None)
    }
    fn with_requester(g:&'a Graph,actor:&'a str,requester:&'a str,active:Option<&'a ActiveRole>)->Self{
        Self{g,actor,requester,active,action:"iam:GetProject",resource_type:"project",fixed_arn:None,accounts:BTreeMap::new(),programs:Vec::new()}
    }

    pub(super) fn for_collection(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,action:&'static str)->Self{
        Self{action,resource_type:"iam-target",..Self::new(g,actor,active)}
    }

    pub(super) fn for_dns(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>)->Self{
        Self{action:"dns:ListZones",resource_type:"dns-scope",..Self::new(g,actor,active)}
    }

    fn prepare(&mut self,scopes:impl Iterator<Item=&'a Scope>)->R<(Vec<Value>,String)>{
        self.prepare_with_scope_limit(scopes,false)
    }

    fn prepare_with_scope_limit(&mut self,scopes:impl Iterator<Item=&'a Scope>,limit:bool)->R<(Vec<Value>,String)>{
        let g=self.g;
        let mut seeds=BTreeMap::<&str,(&Scope,Option<BTreeSet<&str>>)>::new();
        for project in scopes{
            if self.accounts.contains_key(project.parent.as_str())||project.public_id.is_none()
                ||!g.access(self.actor,&project.id){continue;}
            let (_,subset)=seeds.entry(&project.parent).or_insert_with(||(project,limit.then(BTreeSet::new)));
            if let Some(ids)=subset{ids.insert(project.id.as_str());}
        }
        if seeds.is_empty(){return Ok((Vec::new(),String::new()));}
        let mut requests=Vec::new();
        let mut bases=String::new();
        for (account,(scope,subset)) in seeds {
            let arn=if self.resource_type=="dns-scope"{
                dns_resource(g,self.actor,scope,self.active).map(|resource|resource.id)
            }else{self.fixed_arn.clone().or_else(||g.scope_arn(scope))};
            let Some(arn)=arn else{continue;};
            let mut basis=|selected:Option<&ActiveRole>|->R<Basis<'a>>{
                if !g.registry_action(self.action){
                    return Ok(Basis{common:None,overrides:BTreeMap::new()});
                }
                let (common,mut overrides,programs)=ProjectAttachments::load(g,self.actor,account,selected).input_classes_for_projects(g,subset.as_ref())?;
                let start=self.programs.len()+requests.len();
                let resource=Resource{id:arn.clone(),owner:scope.id.clone(),name:String::new(),resource_type:self.resource_type.into()};
                for policies in programs{
                    requests.push(attachment_input(g,self.actor,self.action,&resource,&policies));
                    bases.push(if selected.is_some(){'s'}else{'a'});
                }
                for index in overrides.values_mut(){*index=index.map(|p|start+p);}
                Ok(Basis{common:common.map(|p|start+p),overrides})
            };
            let all=basis(None)?;
            let selected=self.active.map(|active|basis(Some(active))).transpose()?;
            self.accounts.insert(account,Account{all,selected});
        }
        Ok((requests,bases))
    }

    fn evaluate(&self,requests:&[Value],bases:&str)->R<Vec<Option<Plan>>>{
        self.evaluate_domains(requests,bases,&BTreeMap::new())
    }

    fn evaluate_domains(&self,requests:&[Value],bases:&str,domains:&BTreeMap<usize,Vec<String>>)
        ->R<Vec<Option<Plan>>>{
        let mut out=Vec::new();
        for (i,chunk) in requests.chunks(workspace_project_projection::MAX_CHECKS).enumerate(){
            let start=i*workspace_project_projection::MAX_CHECKS;
            let end=start+chunk.len();
            let local=domains.range(start..end).map(|(&slot,ids)|(slot-start,ids.clone())).collect();
            let rows=self.g.workspace_project_domain_plans(chunk.to_vec(),local,
                self.g.decision_log(self.requester,self.active,&bases[start..end]))?;
            if rows.len()!=chunk.len(){return Err(unavailable());}
            out.extend(rows);
        }
        Ok(out)
    }

    pub(super) fn compile(&mut self,scopes:impl Iterator<Item=&'a Scope>)->R<()>{
        let (requests,bases)=self.prepare(scopes)?;
        let rows=self.evaluate(&requests,&bases)?;
        self.programs.extend(rows);
        Ok(())
    }

    // All relevant placements are known for a single explicitly selected
    // role. Do not compile unrelated project-local policy programs.
    pub(super) fn compile_bindings(&mut self,scopes:impl Iterator<Item=&'a Scope>)->R<()>{
        let (requests,bases)=self.prepare_with_scope_limit(scopes,true)?;
        self.programs.extend(self.evaluate(&requests,&bases)?);
        Ok(())
    }

    // Compile both independent actions in the same Policy request, and
    // keep their proofs separate. A denied coverage check means the
    // associated role preview is not observable, even if List was unknown.
    pub(super) fn entitlement_preview(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,
        scope_ids:&[&'a str],covered:&mut BTreeMap<&'a str,bool>,previews:&mut BTreeMap<&'a str,bool>)->R<()>{
        let mut coverage=Self::for_collection(g,actor,active,"iam:ViewEntitlements");
        let mut list=Self::for_collection(g,actor,active,"iam:ListRoles");
        let (mut requests,mut bases)=coverage.prepare_with_scope_limit(scope_ids.iter().copied()
            .filter(|id|!covered.contains_key(id)).map(|id|&g.scopes[id]),true)?;
        let split=requests.len();
        let (other,other_bases)=list.prepare_with_scope_limit(scope_ids.iter().map(|&id|&g.scopes[id]),true)?;
        requests.extend(other);
        bases.push_str(&other_bases);
        let mut rows=coverage.evaluate(&requests,&bases)?;
        list.programs=rows.split_off(split);
        coverage.programs=rows;
        for &id in scope_ids{
            let scope=&g.scopes[id];
            let allow=if let Some(&value)=covered.get(id){value}else{
                let value=coverage.visible(scope)?;
                covered.insert(id,value);
                value
            };
            previews.insert(id,allow&&list.visible(scope)?);
        }
        Ok(())
    }

    // The policy's canonical ARN (and thus resource/principal account)
    // never changes. Only the independently resolved workspace varies.
    pub(super) fn inverse_policy(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,arn:String,
        views:&[(&'a str,bool)])->R<Vec<(bool,bool)>>{
        let mut policy=Self{action:"iam:GetPolicy",resource_type:"policy",fixed_arn:Some(arn),..Self::new(g,actor,active)};
        let mut list=Self::for_collection(g,actor,active,"iam:ListRoles");
        // Only these views consume either proof. Unrelated project-local
        // policies must not use this request's work and response budgets.
        let (mut requests,mut bases)=policy.prepare_with_scope_limit(
            views.iter().filter(|(_,cached)|!*cached).map(|(id,_)|&g.scopes[*id]),true)?;
        let split=requests.len();
        let (other,other_bases)=list.prepare_with_scope_limit(views.iter().map(|(id,_)|&g.scopes[*id]),true)?;
        requests.extend(other);
        bases.push_str(&other_bases);
        let mut rows=policy.evaluate(&requests,&bases)?;
        list.programs=rows.split_off(split);
        policy.programs=rows;
        views.iter().map(|(id,cached)|{
            let scope=&g.scopes[*id];
            let can_read=*cached||policy.visible(scope)?;
            // List is independent: keep the existing error behavior when
            // it is indeterminate and GetPolicy newly evaluated to Deny.
            let can_list=list.visible(scope)?;
            Ok((can_read,can_list))
        }).collect()
    }

    // All three exact, same-scope gates must succeed. Unlike role
    // preview, any indeterminate gate makes this listing unavailable.
    // A fully compiled, same-snapshot proof can serve more than one window
    // only when the account has a small number of attachment classes.
    pub(super) fn shared_grant_scopes(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,
        account:&'a str,batch:&[&'a str])->R<Option<[Self;3]>>{
        if !ProjectAttachments::load(g,actor,account,None).reusable_for_picker()
            ||active.is_some_and(|role|!ProjectAttachments::load(g,actor,account,Some(role)).reusable_for_picker()){
            return Ok(None);
        }
        let mut proofs=[
            Self::for_collection(g,actor,active,"iam:ListScopeRoleGrants"),
            Self::for_collection(g,actor,active,"iam:ListRoleGrants"),
            Self::new(g,actor,active),
        ];
        let mut requests=Vec::new();
        let mut bases=String::new();
        let mut widths=[0;3];
        for (proof,width) in proofs.iter_mut().zip(&mut widths){
            let (prepared,labels)=proof.prepare(batch.iter().map(|&id|&g.scopes[id]))?;
            *width=prepared.len();
            requests.extend(prepared);
            bases.push_str(&labels);
        }
        let plans=proofs[0].evaluate(&requests,&bases)?;
        // A whole-account proof may not fit even if exact windows do. Only
        // retry the original bounded path on an unavailable projection, not
        // a transport/stale-revision error.
        if plans.iter().any(Option::is_none){return Ok(None);}
        let mut plans=plans.into_iter();
        for (proof,width) in proofs.iter_mut().zip(widths){
            proof.programs.extend(plans.by_ref().take(width));
        }
        Ok(Some(proofs))
    }

    pub(super) fn grant_scope_rows(proofs:&[Self;3],batch:&[&'a str])->R<Vec<bool>>{
        batch.iter().map(|&id|{
            let scope=&proofs[0].g.scopes[id];
            let can_see_scope=proofs[0].visible(scope)?;
            let can_see_grants=proofs[1].visible(scope)?;
            let can_see_metadata=proofs[2].visible(scope)?;
            Ok(can_see_scope&&can_see_grants&&can_see_metadata)
        }).collect()
    }

    pub(super) fn grant_scopes(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,
        batch:&[&'a str])->R<Vec<bool>>{
        let mut scope_grants=Self::for_collection(g,actor,active,"iam:ListScopeRoleGrants");
        let mut role_grants=Self::for_collection(g,actor,active,"iam:ListRoleGrants");
        let mut metadata=Self::new(g,actor,active);
        Self::compile_window(&mut [&mut scope_grants,&mut role_grants,&mut metadata],batch)?;
        Self::grant_scope_rows(&[scope_grants,role_grants,metadata],batch)
    }

    pub(super) fn inspection_window(g:&'a Graph,viewer:&'a str,active:Option<&'a ActiveRole>,
        account:&'a str,count:usize)->usize{
        const DEFAULT:usize=16;
        const REUSED:usize=128;
        if count>DEFAULT
            &&ProjectAttachments::load(g,viewer,account,None).reusable_for_picker()
            &&active.is_none_or(|r|ProjectAttachments::load(g,viewer,account,Some(r)).reusable_for_picker()){
            REUSED
        }else{DEFAULT}
    }

    // The target user is fixed; the same viewer, selected role and workspace
    // basis are independently resolved for each of the three existing gates.
    pub(super) fn inspected_user_scopes(g:&'a Graph,viewer:&'a str,active:Option<&'a ActiveRole>,
        subject_arn:Option<&str>,batch:&[&'a str])->R<Vec<bool>>{
        Self::inspected_user_scope_results(g,viewer,active,subject_arn,batch,None)?.into_iter().collect()
    }

    pub(super) fn inspected_user_scope_results(g:&'a Graph,viewer:&'a str,active:Option<&'a ActiveRole>,
        subject_arn:Option<&str>,batch:&[&'a str],collection:Option<&'static str>)->R<Vec<R<bool>>>{
        Self::inspected_user_scope_plans(g,viewer,active,subject_arn,batch,collection,&[]).map(|(required,_)|required)
    }

    pub(super) fn inspected_user_role_label_scope_results(g:&'a Graph,viewer:&'a str,active:Option<&'a ActiveRole>,
        subject_arn:Option<&str>,batch:&[&'a str],labels:&[&'a str])->R<(Vec<R<bool>>,Vec<R<bool>>)>{
        with_optional_labels(!labels.is_empty(),|include_labels|{
            Self::inspected_user_scope_plans(g,viewer,active,subject_arn,batch,Some("iam:ListRoles"),
                if include_labels{labels}else{&[]})
        })
    }

    fn inspected_user_scope_plans(g:&'a Graph,viewer:&'a str,active:Option<&'a ActiveRole>,
        subject_arn:Option<&str>,batch:&[&'a str],collection:Option<&'static str>,labels:&[&'a str])
        ->R<(Vec<R<bool>>,Vec<R<bool>>)>{
        let mut metadata=Self::new(g,viewer,active);
        let mut members=subject_arn.map(|arn|Self{action:"iam:ViewMemberPermissions",
            resource_type:"iam-target",fixed_arn:Some(arn.into()),..Self::new(g,viewer,active)});
        let mut user=subject_arn.map(|arn|Self{action:"iam:GetUser",
            resource_type:"user",fixed_arn:Some(arn.into()),..Self::new(g,viewer,active)});
        let mut listed=collection.map(|action|Self::for_collection(g,viewer,active,action));
        let mut scopes=vec![&mut metadata];
        scopes.extend(members.iter_mut());
        scopes.extend(user.iter_mut());
        scopes.extend(listed.iter_mut());
        let mut policy_labels=(!labels.is_empty()).then(||Self::for_collection(g,viewer,active,"iam:ListPolicies"));
        let mut windows:Vec<_>=scopes.into_iter().map(|authority|(authority,batch)).collect();
        windows.extend(policy_labels.iter_mut().map(|authority|(authority,labels)));
        Self::compile_distinct_windows_in(&mut windows,true)?;
        let required=batch.iter().map(|&id|{
            // Do not short-circuit an indeterminate gate just because a
            // different gate denies the project.
            let scope=&g.scopes[id];
            let metadata=metadata.visible(scope)?;
            let member=members.as_ref().map(|x|x.visible(scope)).transpose()?.unwrap_or(true);
            let user=user.as_ref().map(|x|x.visible(scope)).transpose()?.unwrap_or(true);
            if !(metadata&&member&&user){return Ok(false);}
            listed.as_ref().map(|policy|policy.visible(scope)).transpose().map(|allowed|allowed.unwrap_or(true))
        }).collect();
        let optional=policy_labels.iter().flat_map(|proof|labels.iter().map(|&id|proof.visible(&g.scopes[id]))).collect();
        Ok((required,optional))
    }

    pub(super) fn for_role_subjects(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,arn:&str)->Self{
        Self{fixed_arn:Some(arn.into()),..Self::for_collection(g,actor,active,"iam:ListRoleSubjects")}
    }

    // Optional reusable proof for later windows in the same account-user
    // page. Only bounded attachment families qualify. Evaluate visibility
    // for the exact projects the caller actually needs, not all members.
    pub(super) fn shared_account_user_collection(g:&'a Graph,actor:&'a str,account:&'a str,
        batch:&[&'a str])->R<Option<Self>>{
        if !ProjectAttachments::load(g,actor,account,None).reusable_for_picker(){return Ok(None);}
        let mut proof=Self::for_collection(g,actor,None,"iam:ListUsers");
        proof.compile(batch.iter().map(|&id|&g.scopes[id]))?;
        if proof.programs.iter().any(Option::is_none){return Ok(None);}
        Ok(Some(proof))
    }

    pub(super) fn project_collection_window(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,
        action:&'static str,batch:&[&'a str])->R<Vec<R<bool>>>{
        let mut policy=Self::for_collection(g,actor,active,action);
        Self::compile_window(&mut [&mut policy],batch)?;
        Ok(batch.iter().map(|&id|policy.visible(&g.scopes[id])).collect())
    }

    pub(super) fn picker_window(
        shared:&mut Self, bounded:&mut Self, candidates:&[&'a Scope],
        reusable:&mut BTreeMap<&'a str,bool>,
    )->R<()>{
        let mut small=Vec::new();
        let mut window=Vec::new();
        for &scope in candidates{
            let owner=scope.parent.as_str();
            let use_shared=*reusable.entry(owner).or_insert_with(||{
                ProjectAttachments::load(shared.g,shared.actor,owner,None).reusable_for_picker()
                    &&shared.active.is_none_or(|r|
                        ProjectAttachments::load(shared.g,shared.actor,owner,Some(r)).reusable_for_picker())
            });
            if use_shared{small.push(scope);}else{window.push(scope);}
        }
        let (mut requests,mut bases)=shared.prepare(small.into_iter())?;
        let split=requests.len();
        let (extra,extra_bases)=bounded.prepare_with_scope_limit(window.into_iter(),true)?;
        requests.extend(extra);
        bases.push_str(&extra_bases);
        let mut plans=shared.evaluate(&requests,&bases)?;
        bounded.programs.extend(plans.split_off(split));
        shared.programs.extend(plans);
        Ok(())
    }

    pub(super) fn dns_picker_window(
        navigation:&mut Self, metadata:&mut Self, batch:&[&'a str],
    )->R<()>{
        Self::compile_window(&mut [navigation,metadata],batch)
    }

    fn compile_window(authorities:&mut [&mut Self],batch:&[&'a str])->R<()>{
        Self::compile_distinct_windows(&mut authorities.iter_mut().map(|authority|(&mut **authority,batch)).collect::<Vec<_>>())
    }

    fn compile_distinct_windows(windows:&mut [(&mut Self,&[&'a str])])->R<()>{
        Self::compile_distinct_windows_in(windows,false)
    }

    // Only inspected-user windows use this proof after compilation. Each
    // request slot's consumers are the admitted graph's exact project IDs;
    // a shared attachment class uses the old whole proof if its domain is big.
    fn local_domains(&self,batch:&[&'a str],pending:usize)->BTreeMap<usize,Vec<String>>{
        let mut ids=BTreeMap::<usize,BTreeSet<&str>>::new();
        for &key in batch{
            let scope=&self.g.scopes[key];
            let Some(id)=scope.public_id.as_deref().filter(|_|self.g.access(self.actor,key))else{continue;};
            let Some(account)=self.accounts.get(scope.parent.as_str())else{continue;};
            for basis in std::iter::once(&account.all).chain(account.selected.iter()){
                if let Some(slot)=basis.position(key).and_then(|i|i.checked_sub(self.programs.len())).filter(|i|*i<pending){
                    ids.entry(slot).or_default().insert(id);
                }
            }
        }
        ids.into_iter().filter(|(_,ids)|ids.len()<=workspace_project_projection::MAX_LOCAL_DOMAIN)
            .map(|(slot,ids)|(slot,ids.into_iter().map(str::to_owned).collect())).collect()
    }

    fn compile_distinct_windows_in(windows:&mut [(&mut Self,&[&'a str])],finite:bool)->R<()>{
        let Some((first,_))=windows.first()else{return Ok(());};
        let g=first.g;
        let mut requests=Vec::new();
        let mut bases=String::new();
        let mut widths=Vec::new();
        let mut domains=BTreeMap::new();
        for (authority,batch) in windows.iter_mut(){
            // In this path the exact prepared batch is the only consumer.
            // Navigation callers can intentionally compile a wider account.
            let (prepared,labels)=authority.prepare_with_scope_limit(batch.iter().map(|&id|&g.scopes[id]),true)?;
            if finite{
                let start=requests.len();
                domains.extend(authority.local_domains(batch,prepared.len()).into_iter().map(|(slot,ids)|(start+slot,ids)));
            }
            widths.push(prepared.len());
            requests.extend(prepared);
            bases.push_str(&labels);
        }
        let mut results=windows[0].0.evaluate_domains(&requests,&bases,&domains)?.into_iter();
        for ((authority,_),width) in windows.iter_mut().zip(widths){
            authority.programs.extend(results.by_ref().take(width));
        }
        Ok(())
    }

    pub(super) fn covers_parent(&self,project:&Scope)->bool{
        self.accounts.contains_key(project.parent.as_str())
    }

    pub(super) fn visible(&self,project:&Scope)->R<bool>{
        let Some(id)=project.public_id.as_deref().filter(|_|self.g.access(self.actor,&project.id))else{return Ok(false);};
        let Some(account)=self.accounts.get(project.parent.as_str())else{return Ok(false);};
        let applies=|basis:&Basis<'_>|->R<bool>{
            let Some(pos)=basis.position(&project.id)else{return Ok(false);};
            let plan=self.programs.get(pos).and_then(Option::as_ref).ok_or_else(unavailable)?;
            match plan.lookup(id){
                Some(Visibility::Allow)=>Ok(true),
                Some(Visibility::Deny)=>Ok(false),
                _=>Err(unavailable()),
            }
        };
        if !applies(&account.all)?{return Ok(false);}
        if let Some(selected)=&account.selected{applies(selected)}else{Ok(true)}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classes_match_graph_resolution_with_roles_and_cross_account_membership(){
        let a="a/engineering";let b="a/external";
        let p="a/engineering/project-0";let p1="a/engineering/project-1";
        let x="a/external/project-0";
        let wire:Wire=serde_json::from_value(json!({
            "revision":7,"registry":{"actions":{"iam:GetProject":{
                "resource_types":{"project":"arn:acloud:iam::*:*"},"required_types":["project"]
            }}},
            "scopes":{
                "system":{"id":"system","parent":"","name":"root","kind":"system","slug":"system"},
                (a):{"id":a,"parent":"system","name":"engineering","kind":"account","slug":"engineering"},
                (b):{"id":b,"parent":"system","name":"external","kind":"account","slug":"external"},
                (p):{"id":p,"parent":a,"kind":"project","name":"p","slug":"p"},
                (p1):{"id":p1,"parent":a,"kind":"project","name":"p1","slug":"p1"},
                (x):{"id":x,"parent":b,"kind":"project","name":"x","slug":"x"}
            },
            "users":{"engineer":false,"project-only":false},
            "members":{"engineer":{(a):false,(x):false},"project-only":{(p):false}},
            "policies":{},"roles":{},"role_policies":{},"resources":{},"groups":{},"user_groups":{},"grants":[]
        })).unwrap();
        let mut g=wire.compile().unwrap();
        let mut add=|id:&str,owner:&str,kind:&str,subject:&str,scope:&str,reusable:bool|{
            let policy=format!("{id}-policy");
            let doc=json!({"Version":"2012-10-17","Statement":[{"Sid":id.replace("/",""),
                "Effect":"Allow","Action":"iam:GetProject","Resource":"*"}]}).to_string();
            let role=Entry{id:id.into(),owner:owner.into(),name:id.into(),reusable};
            g.policies.insert(policy.clone(),(role.clone(),doc));
            g.role_policies.insert(id.into(),BTreeSet::from([policy]));
            g.roles.insert(id.into(),role);
            if kind=="wildcard"{
                g.project_wildcards.entry(("user".into(),subject.into())).or_default().insert((scope.into(),id.into()));
            }else{
                g.grants.entry((kind.into(),subject.into())).or_default().push((id.into(),scope.into()));
            }
        };
        add("a/engineering/account-role",a,"user","engineer",a,true);
        add("a/engineering/special-project",a,"user","engineer",p,true);
        add("a/engineering/project-wildcard",a,"wildcard","engineer",a,true);
        add("a/external/project-role",b,"user","engineer",x,true);
        add("a/engineering/just-project",a,"user","project-only",p,true);
        let selected=ActiveRole{account:a.into(),role:"a/engineering/special-project".into()};
        for (actor,account,active) in [("engineer",a,None),("engineer",a,Some(&selected)),
            ("engineer",b,None),("engineer",b,Some(&selected)),("project-only",a,None)]{
            let inputs=ProjectAttachments::load(&g,actor,account,active);
            let (common,delta,programs)=inputs.input_classes(&g).unwrap();
            for scope in g.scopes.values().filter(|s|s.parent==account&&s.kind=="project"&&g.access(actor,&s.id)){
                let target=Resource{id:"not-needed".into(),owner:scope.id.clone(),name:String::new(),resource_type:"project".into()};
                let old=g.resolve(actor,&target,active);
                let slot=delta.get(scope.id.as_str()).copied().unwrap_or(common);
                let new=slot.map(|index|programs[index].clone()).unwrap_or_default();
                assert_eq!(new,old,"{actor} {}",scope.id);
            }
        }
    }
}


// An unavailable speculative label batch must not block an ordinary role
// match. A revision advance is different: the whole pinned read must restart.
fn with_optional_labels<T>(labels:bool,mut evaluate:impl FnMut(bool)->R<T>)->R<T>{
    match evaluate(labels){
        Err(Fault(StatusCode::SERVICE_UNAVAILABLE,reason)) if labels&&reason!=POLICY_EDGE_ADVANCED=>evaluate(false),
        result=>result,
    }
}

#[cfg(test)]
mod optional_label_tests{
    use super::*;

    #[test]
    fn optional_failure_retries_required_gates_but_revision_advance_escapes(){
        let mut attempts=Vec::new();
        let result=with_optional_labels(true,|include|{
            attempts.push(include);
            if include{Err(Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_UNAVAILABLE))}else{Ok("required")}
        });
        assert!(matches!(result,Ok("required")));
        assert_eq!(attempts,vec![true,false]);

        attempts.clear();
        let result=with_optional_labels(true,|include|{
            attempts.push(include);
            Err::<(),_>(Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_EDGE_ADVANCED))
        });
        assert!(matches!(result,Err(Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_EDGE_ADVANCED))));
        assert_eq!(attempts,vec![true]);

        attempts.clear();
        let result=with_optional_labels(false,|include|{
            attempts.push(include);
            Err::<(),_>(Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_UNAVAILABLE))
        });
        assert!(matches!(result,Err(Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_UNAVAILABLE))));
        assert_eq!(attempts,vec![false]);
    }
}
