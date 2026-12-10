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
    let mut roles=candidates.range::<&str,_>((Excluded(after.as_str()),Unbounded)).filter_map(|(&id,bindings)|{
        let role=&g.roles[id];
        (query.is_empty()||[role.name.as_str(),id].into_iter().any(|v|v.to_lowercase().contains(&query)))
            .then_some((id,role,bindings))
    });
    'pages:loop{
        let chunk:Vec<_>=roles.by_ref().take((q.limit-items.len()+1).clamp(16,64)).collect();
        if chunk.is_empty(){break;}
        let is_selected=|id:&str|q.selected_role.as_deref()==Some(id)&&selected.is_some();
        let checks=chunk.iter().filter(|(id,_,_)|!is_selected(id)).flat_map(|&(id,role,bindings)|{
            bindings.iter().copied().filter(move|binding|
                (at.kind!="project"||g.contains(binding,&at.id))&&g.can_reference(role,binding))
                .map(move|binding|(id,role,binding))
        }).filter_map(|(id,role,binding)| (||->R<_>{
            let view=match scope_cache.get(binding){
                Some(view)=>*view,
                None=>{let view=read_scope(g,actor,&g.scopes[binding])?;
                    scope_cache.insert(binding.to_owned(),view);view},
            };
            Ok(view.then(||(id,read_batch::Check::entry(g,binding,IamKind::Role,role))))
        })().transpose());
        let allows=read_batch::rows(g,actor,None,63,checks).collect::<R<BTreeSet<_>>>()?;
        for (id,role,_) in chunk{
            if !is_selected(id)&&!allows.contains(id){continue;}
            if items.len()==q.limit{
                let token=serde_json::to_vec(&(&context,last.take().unwrap())).map_err(|_|bad("分页位置无效"))?;
                next=Some(URL_SAFE_NO_PAD.encode(token));break 'pages;
            }
            items.push(row(id,role));
            last=Some(id);
        }
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next,"selected_role":selected}))
}
