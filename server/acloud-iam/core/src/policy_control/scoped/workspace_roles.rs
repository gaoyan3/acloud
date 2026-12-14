//! Roles the signed-in person may select in one current workspace.
use super::*;
use std::ops::Bound::{Excluded,Unbounded};

#[derive(Deserialize,Serialize)]
#[serde(rename_all="snake_case")]
enum Product { Dns }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query{
    account:String,
    scope:String,
    #[serde(default)]
    query:String,
    limit:usize,
    cursor:Option<String>,
    selected_role:Option<String>,
    product:Option<Product>,
}
fn read_scope(g:&Graph,actor:&str,scope:&Scope)->R<bool>{
    let kind=match scope.kind.as_str(){
        "project"=>IamKind::Project,"account"=>IamKind::Account,
        "system"=>return Ok(g.access(actor,"system")),_=>return Ok(false),
    };
    g.iam_read_checked(actor,&scope.id,None,kind,g.scope_arn(scope).as_deref())
}
fn workspace<'a>(g:&'a Graph,actor:&str,q:&Query)->R<(&'a Scope,bool)>{
    let account=g.scopes.get(&q.account).filter(|s|s.kind=="account").ok_or_else(forbidden)?;
    let scope=g.scopes.get(&q.scope).filter(|s|s.id==account.id||s.kind=="project"&&s.parent==account.id)
        .ok_or_else(forbidden)?;
    if q.product.is_some(){
        // A DNS choice reads a person's own bindings, not IAM catalogue
        // entries. Use precisely the DNS resource and action for this scope.
        let Some(resource)=dns_resource(g,actor,scope,None) else{return Err(forbidden());};
        return match evaluate_scoped_resource(g,actor,"dns:ListZones",&resource,None)?{
            Decision::Allow=>Ok((scope,false)),
            Decision::Indeterminate=>Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成 DNS 范围鉴权")),
            _=>Err(forbidden()),
        };
    }
    if read_scope(g,actor,scope)?{return Ok((scope,true));}
    // A project-only member can open the parent picker using a real
    // project read. The choices remain limited to their own bindings.
    if scope.id==account.id&&g.has_account_membership(actor,&account.id)
        &&read_batch::any_readable_project(g,actor,&account.id)?{return Ok((scope,false));}
    Err(forbidden())
}
pub(super) fn visible(g:&Graph,actor:&str,at:&Scope,role:&Entry,bindings:&BTreeSet<&str>,
           scope_cache:&mut BTreeMap<String,bool>)->R<bool>{
    for binding in bindings {
        let scope=&g.scopes[*binding];
        if at.kind=="project"&&!g.contains(binding,&at.id){continue;}
        if !g.can_reference(role,binding){continue;}
        let view=if let Some(view)=scope_cache.get(*binding){*view}else{
            let view=read_scope(g,actor,scope)?;
            scope_cache.insert(binding.to_string(),view);
            view
        };
        // Own workspace discovery is independently authorized by the
        // caller. GetRole controls a role's management detail, not an
        // actual binding from the caller's own role selector.
        if view{return Ok(true);}
    }
    Ok(false)
}

fn matches_scope(scope:&Scope,query:&str)->bool{
    [&scope.name,&scope.slug,&scope.id].into_iter().map(String::as_str)
        .chain(scope.public_id.as_deref())
        .any(|value|value.to_lowercase().contains(query))
}

#[derive(Default)]
struct GrantSummary<'a>{
    total:usize,
    matched_scope:Option<&'a Scope>,
    preview:Vec<&'a Scope>,
}
impl<'a> GrantSummary<'a>{
    fn add(&mut self,scope:&'a Scope,query:&str){
        self.total+=1;
        if self.matched_scope.is_none()&&!query.is_empty()&&matches_scope(scope,query){
            self.matched_scope=Some(scope);
        }
        // Keep account and system bindings before projects; project IDs
        // already have stable seek order within an account.
        if scope.kind!="project" || self.preview.len()<3{
            let index=if scope.kind=="project"{self.preview.len()}else{0};
            self.preview.insert(index,scope);
            self.preview.truncate(3);
        }
    }
}

pub(super) fn page(g:&Graph,actor:&str,q:&Query)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256
        ||q.selected_role.as_ref().is_some_and(|r|r.len()>512){return Err(bad("分页或搜索参数无效"));}
    default_roles::require_self(g,actor,"iam:ListOwnWorkspaces")?;
    let (at,direct)=workspace(g,actor,q)?;
    let query=q.query.trim().to_lowercase();
    let key=if q.product.is_some(){json!([actor,&q.account,&q.scope,&query,&q.product])}
        else{json!([actor,&q.account,&q.scope,&query])};
    let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(&key)
        .map_err(|_|bad("分页参数无效"))?);
    let after=q.cursor.as_ref().map(|raw|->R<String>{
        if raw.len()>2048{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (hash,key):(String,String)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if hash!=context{return Err(bad("分页位置无效"));}
        Ok(key)
    }).transpose()?.unwrap_or_default();
    // ListOwnWorkspaces covers discovery of the caller's own bindings.
    // A role name comes from an eligible binding, never the full directory.
    let mut candidates=g.account_roles(actor,&q.account);
    if at.kind=="project"{
        for id in project_wildcard::roles(g,actor,at){
            candidates.entry(id).or_default().insert(&at.id);
        }
    }
    if q.product.is_some(){
        // The all-roles workspace proof above has already enforced carried
        // Deny. Now prove each option can list this scope on its own. This
        // keeps session-only roles out without recognizing their names.
        let resource=dns_resource(g,actor,at,None).ok_or_else(forbidden)?;
        let applies=|role:&Entry,bindings:&BTreeSet<&str>|bindings.iter().any(|binding|
            g.contains(binding,&at.id)&&g.can_reference(role,binding));
        let row=|id:&str,role:&Entry|json!({"id":id,"name":role.name});
        let verdicts=|roles:&[&Entry]|->R<Vec<Decision>>{
            let batch=roles.iter().map(|role|{
                let policies:Vec<_>=g.linked_policy_ids(role).collect();
                attachment_input(g,actor,"dns:ListZones",&resource,&policies)
            }).collect();
            let decisions=read_batch::run(g,actor,None,'s',batch)?;
            if decisions.len()!=roles.len()
                ||decisions.iter().any(|d|matches!(d,Decision::Indeterminate|Decision::Stale|Decision::Cancelled)){
                return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成 DNS 角色鉴权"));
            }
            Ok(decisions)
        };
        let mut selected=None;
        if let Some((id,role))=q.selected_role.as_deref().and_then(|id|
            candidates.get(id).zip(g.roles.get(id)).filter(|(bindings,role)|applies(role,bindings))
                .map(|(_,role)|(id,role))){
            if verdicts(&[role])?[0]==Decision::Allow{selected=Some(row(id,role));}
        }
        let mut items=Vec::with_capacity(q.limit);
        let mut last=None;
        let mut next=None;
        let mut roles=candidates.range::<&str,_>((Excluded(after.as_str()),Unbounded)).filter_map(|(&id,bindings)|{
            let role=&g.roles[id];
            (applies(role,bindings)&&(query.is_empty()||
                [id,role.name.as_str()].iter().any(|v|v.to_lowercase().contains(&query)))).then_some(role)
        });
        'pages:loop{
            let batch:Vec<_>=roles.by_ref().take((q.limit-items.len()+1).clamp(16,64)).collect();
            if batch.is_empty(){break;}
            for (role,decision) in batch.iter().zip(verdicts(&batch)?){
                if decision!=Decision::Allow{continue;}
                if items.len()==q.limit{
                    let token=serde_json::to_vec(&(&context,last)).map_err(|_|bad("分页位置无效"))?;
                    next=Some(URL_SAFE_NO_PAD.encode(token));break 'pages;
                }
                items.push(row(&role.id,role));
                last=Some(role.id.as_str());
            }
        }
        return Ok(json!({"revision":g.revision,"items":items,"next_cursor":next,"selected_role":selected}));
    }

    let row=|id:&str,role:&Entry|json!({"id":id,"name":role.name,"arn":g.entry_arn(IamKind::Role,role)});
    let mut scope_cache=BTreeMap::new();
    scope_cache.insert(at.id.clone(),direct);
    let mut selected=None;
    if let Some(id)=q.selected_role.as_deref(){
        if let Some((binding,role))=candidates.get(id).zip(g.roles.get(id)){
            if visible(g,actor,at,role,binding,&mut scope_cache)?{selected=Some(row(id,role));}
        }
    }
    let mut next=None;
    let mut last=None;
    let mut items=Vec::with_capacity(q.limit);
    let summarize=at.kind=="account";
    let mut roles=candidates.range::<&str,_>((Excluded(after.as_str()),Unbounded)).filter_map(|(&id,bindings)|{
        let role=&g.roles[id];
        let role_matches=query.is_empty()||[role.name.as_str(),id].into_iter().any(|v|v.to_lowercase().contains(&query));
        (role_matches||summarize&&bindings.iter().any(|binding|matches_scope(&g.scopes[*binding],&query)))
            .then_some((id,role,bindings,role_matches))
    });
    'pages:loop{
        let chunk:Vec<_>=roles.by_ref().take((q.limit-items.len()+1).clamp(16,64)).collect();
        if chunk.is_empty(){break;}
        let is_selected=|id:&str|q.selected_role.as_deref()==Some(id)&&selected.is_some();
        let bindings=||chunk.iter().filter(|(id,_,_,_)|summarize||!is_selected(id)).flat_map(|&(id,role,bindings,_)|{
            bindings.iter().copied().filter(move|binding|
                (at.kind!="project"||g.contains(binding,&at.id))&&g.can_reference(role,binding))
                .map(move|binding|(id,role,binding))
        });
        let missing=bindings().map(|(_,_,binding)|binding).filter(|b|!scope_cache.contains_key(*b))
            .collect::<BTreeSet<_>>();
        let mut scope_checks=Vec::new();
        for binding in missing{
            let scope=&g.scopes[binding];
            scope_cache.insert(binding.to_owned(),false);
            let kind=match scope.kind.as_str(){
                "project"=>IamKind::Project,"account"=>IamKind::Account,
                "system"=>{scope_cache.insert(binding.to_owned(),g.access(actor,binding));continue;},
                _=>continue,
            };
            if g.access(actor,binding){scope_checks.push(Ok((binding,read_batch::Check::one(binding,kind,g.scope_arn(scope)))));}
        }
        for binding in read_batch::rows(g,actor,None,63,scope_checks.into_iter()){
            scope_cache.insert(binding?.to_owned(),true);
        }
        let mut allows=BTreeMap::<_,GrantSummary>::new();
        // Scope labels are governed by scope visibility, cached across
        // roles. Never make an independent GetRole request for each choice.
        for (id,_,binding) in bindings(){
            if scope_cache.get(binding)!=Some(&true){continue;}
            let summary=allows.entry(id).or_default();
            if summarize{summary.add(&g.scopes[binding],&query);}
        }
        for (id,role,_,role_matches) in chunk{
            let proof=allows.remove(id);
            if !role_matches&&!proof.as_ref().is_some_and(|p|p.matched_scope.is_some()){continue;}
            if proof.is_none()&&(!is_selected(id)||summarize){continue;}
            if items.len()==q.limit{
                let token=serde_json::to_vec(&(&context,last.take().unwrap())).map_err(|_|bad("分页位置无效"))?;
                next=Some(URL_SAFE_NO_PAD.encode(token));break 'pages;
            }
            let mut item=row(id,role);
            if let Some(mut proof)=proof.filter(|_|summarize){
                // If the matched project is beyond the preview, show it so
                // the user can tell why the role matched the search.
                if let Some(matched)=proof.matched_scope{
                    if !proof.preview.iter().any(|scope|scope.id==matched.id){
                        proof.preview.pop();
                        proof.preview.push(matched);
                    }
                }
                item["grant_scope_count"]=json!(proof.total);
                item["grant_scope_preview"]=json!(proof.preview.iter().map(|scope|
                    json!({"id":scope.id,"kind":scope.kind,"name":scope.name})).collect::<Vec<_>>());
            }
            items.push(item);
            last=Some(id);
        }
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next,"selected_role":selected}))
}

#[cfg(test)]
mod tests{
    use super::*;
    fn scope(id:&str,kind:&str,name:&str)->Scope{
        Scope{id:id.into(),kind:kind.into(),name:name.into(),slug:id.into(),
            parent:String::new(),description:String::new(),public_id:None}
    }
    #[test]
    fn own_role_labels_remain_bounded_with_account_first(){
        let projects=[scope("p0","project","Zero"),scope("p1","project","One"),
            scope("p2","project","Two"),scope("p3","project","Three")];
        let account=scope("a","account","Account");
        let mut grants=GrantSummary::default();
        for project in &projects{grants.add(project,"");}
        grants.add(&account,"");
        assert_eq!(grants.total,5);
        assert_eq!(grants.preview.iter().map(|v|v.id.as_str()).collect::<Vec<_>>(),["a","p0","p1"]);
    }
    #[test]
    fn own_role_search_can_match_an_admitted_scope_after_the_preview(){
        let projects=[scope("p0","project","Zero"),scope("p1","project","One"),
            scope("p2","project","Two"),scope("p3","project","Three")];
        let mut grants=GrantSummary::default();
        for project in &projects{grants.add(project,"three");}
        assert_eq!(grants.matched_scope.map(|v|v.id.as_str()),Some("p3"));
        assert!(!grants.preview.iter().any(|v|v.id=="p3"));
    }
}
