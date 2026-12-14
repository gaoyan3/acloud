//! IAM's own available accounts. Not the system Account administration directory.
use super::*;
use std::ops::Bound::{Excluded,Unbounded};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    #[serde(default)]
    query:String,
    limit:usize,
    cursor:Option<String>,
}
pub(super) fn page(g:&Graph,actor:&str,q:Query)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    default_roles::require_self(g,actor,"iam:ListOwnWorkspaces")?;
    let query=q.query.trim().to_lowercase();
    let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(&json!([actor,query]))
        .map_err(|_|bad("分页参数无效"))?);
    let after=q.cursor.as_ref().map(|raw|->R<String>{
        if raw.len()>2048{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (hash,key):(String,String)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if hash!=context{return Err(bad("分页位置无效"));}
        Ok(key)
    }).transpose()?.unwrap_or_default();
    // A navigation-only account needs a readable child project, whether
    // reached through direct membership or a grant inherited from the account.
    let mut via_projects=BTreeMap::<&str,Vec<&Scope>>::new();
    for p in g.members.get(actor).into_iter().flat_map(|m|m.keys()).filter_map(|id|g.scopes.get(id)){
        if p.kind=="project"&&!g.account_disabled(actor,&p.parent){via_projects.entry(&p.parent).or_default().push(p);}
    }
    let mut items=Vec::with_capacity(q.limit);
    let mut next=None;
    let mut last=None;
    let mut children=workspace_project_authority::Authority::new(g,actor,None);
    let labels=account_collection::Authority::workspace_metadata(g,actor)?;

    let mut accounts=g.account_catalog_ids.range::<str,_>((Excluded(after.as_str()),Unbounded)).filter_map(|id|{
        let s=&g.scopes[id];
        if !g.access(actor,id)&&!via_projects.contains_key(id.as_str()){return None;}
        if !query.is_empty()&&![s.name.as_str(),s.slug.as_str(),s.public_id.as_deref().unwrap_or(""),id]
            .into_iter().any(|v|v.to_lowercase().contains(&query)){return None;}
        Some((id,s))
    });
    'pages:loop{
        let chunk:Vec<_>=accounts.by_ref().take((q.limit-items.len()+1).clamp(16,64)).collect();
        if chunk.is_empty(){break;}
        let mut direct=BTreeSet::new();
        for &(id,scope) in &chunk{
            if labels.contains(scope)?{direct.insert(id);}
        }
        // Split the account label grant from navigation through its
        // children. Each scope set applies to authorized membership and
        // never submits project rows to Policy.
        let candidate_children=|id:&str|{
            let inherited=g.access(actor,id)||project_wildcard::roles_for_account(g,actor,id).next().is_some();
            let explicit=via_projects.get(id);
            (inherited,explicit)
        };
        let mut seeds=Vec::new();
        for &(id,s) in &chunk{
            if direct.contains(id)
                ||(!query.is_empty()&&![s.slug.as_str(),id].into_iter().any(|v|v.to_lowercase().contains(&query))){
                continue;
            }
            let (inherited,explicit)=candidate_children(id);
            let first=explicit.and_then(|p|p.iter().copied().find(|p|p.public_id.is_some()&&g.access(actor,&p.id)))
                .or_else(||inherited.then(||g.catalog_index.projects_in(id).into_iter().flatten()
                    .filter_map(|id|g.scopes.get(id)).find(|p|p.public_id.is_some()&&g.access(actor,&p.id))).flatten());
            if let Some(first)=first{seeds.push(first);}
        }
        children.compile(seeds.into_iter())?;
        for (id,s) in chunk{
            let readable=direct.contains(id);
            // Search only fields this actor can receive; a nonmatching
            // navigation-only account does not consume a result or cursor slot.
            if !readable&&![s.slug.as_str(),id].into_iter().any(|v|v.to_lowercase().contains(&query)){continue;}
            if !readable{
                let (inherited,explicit)=candidate_children(id);
                let mut child_has_access=false;
                for project in explicit.into_iter().flatten().copied(){
                    if children.visible(project)?{child_has_access=true;break;}
                }
                if !child_has_access&&inherited{
                    for project in g.catalog_index.projects_in(id).into_iter().flatten().filter_map(|id|g.scopes.get(id)){
                        if children.visible(project)?{child_has_access=true;break;}
                    }
                }
                if !child_has_access{continue;}
            }
            if items.len()==q.limit{
                next=Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&context,last.take().unwrap()))
                    .map_err(|_|bad("分页位置无效"))?));break 'pages;
            }
            last=Some(id);
            items.push(workspace_context::row(g,s,readable));
        }
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next}))
}
