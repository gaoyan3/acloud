//! Roles the signed-in person may select in one current workspace.
use super::*;
use std::ops::Bound::{Excluded,Unbounded};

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
}
fn read_scope(g:&Graph,actor:&str,scope:&Scope)->R<bool>{
    let kind=match scope.kind.as_str(){
        "project"=>IamKind::Project,"account"=>IamKind::Account,
        "system"=>return Ok(g.access(actor,"system")),_=>return Ok(false),
    };
    g.iam_read_checked(actor,&scope.id,None,kind,g.scope_arn(scope).as_deref())
}
fn workspace(g:&Graph,actor:&str,q:&Query)->R<()>{
    let account=g.scopes.get(&q.account).filter(|s|s.kind=="account").ok_or_else(forbidden)?;
    let scope=g.scopes.get(&q.scope).filter(|s|s.id==account.id||s.kind=="project"&&s.parent==account.id)
        .ok_or_else(forbidden)?;
    if read_scope(g,actor,scope)?{return Ok(());}
    // A project-only member can open the parent picker, but rows still
    // need their own project and GetRole proof in one binding scope.
    if scope.id==account.id&&!g.access(actor,&account.id)
        &&read_batch::any_readable_project(g,actor,&account.id)?{return Ok(());}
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
        if view&&g.iam_entry_refs_read_checked(actor,binding,None,IamKind::Role,role)?{return Ok(true);}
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
    workspace(g,actor,q)?;
    let at=&g.scopes[&q.scope];
    let query=q.query.trim().to_lowercase();
    let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(&json!([actor,&q.account,&q.scope,&query]))
        .map_err(|_|bad("分页参数无效"))?);
    let after=q.cursor.as_ref().map(|raw|->R<String>{
        if raw.len()>2048{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (hash,key):(String,String)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if hash!=context{return Err(bad("分页位置无效"));}
        Ok(key)
    }).transpose()?.unwrap_or_default();
    // This prefilters binding membership in one account. Each candidate and
    // the visible lookahead still go through the same actual IAM Policy.
    let mut candidates=g.account_roles(actor,&q.account);
    if at.kind=="project"{
        for id in project_wildcard::roles(g,actor,at){
            candidates.entry(id).or_default().insert(&at.id);
        }
    }
    let row=|id:&str,role:&Entry|json!({"id":id,"name":role.name,"arn":g.entry_arn(IamKind::Role,role)});
    let mut scope_cache=BTreeMap::new();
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
        let checks=bindings().filter(|(_,_,binding)|scope_cache.get(*binding)==Some(&true))
            .map(|(id,role,binding)|Ok(((id,binding),read_batch::Check::entry(g,binding,IamKind::Role,role))));
        let mut allows=BTreeMap::<_,GrantSummary>::new();
        for allow in read_batch::collection_rows(g,actor,None,63,checks){
            let (id,binding)=allow?;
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
