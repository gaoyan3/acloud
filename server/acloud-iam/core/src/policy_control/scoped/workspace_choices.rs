//! Mixed system/account/project picker; not a permission to mutate the target.
use super::*;
use std::ops::Bound::{Excluded,Unbounded};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query{
    #[serde(default)]
    query:String,
    limit:usize,
    cursor:Option<String>,
    within:Option<String>,
    #[serde(default)]
    include_ancestors:bool,
}

pub(super) fn page(g:&Graph,actor:&str,q:Query)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256
        ||q.within.as_ref().is_some_and(|id|id.is_empty()||id.len()>256){return Err(bad("分页或搜索参数无效"));}
    default_roles::require_self(g,actor,"iam:ListOwnWorkspaces")?;
    let query=q.query.trim().to_lowercase();
    let hash=crate::scoped_policy::fingerprint(&serde_json::to_vec(&json!([actor,query,q.within,q.include_ancestors]))
        .map_err(|_|bad("分页参数无效"))?);
    let after=q.cursor.as_ref().map(|raw|->R<String>{
        if raw.len()>2048{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (context,key):(String,String)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if context!=hash{return Err(bad("分页位置无效"));}
        Ok(key)
    }).transpose()?.unwrap_or_default();
    let mut items=Vec::with_capacity(q.limit);
    let mut next=None;
    let mut last=None;
    let mut parent_cache=BTreeMap::<&str,bool>::new();
    // Exact projects and account subtrees never scan unrelated workspaces.
    let candidates:Box<dyn Iterator<Item=&Scope>>=match q.within.as_ref().and_then(|id|g.scopes.get(id)){
        Some(s) if s.kind=="project"=>{
            let mut ids=if q.include_ancestors{g.ancestry(&s.id)}else{vec![s.id.as_str()]};
            ids.sort_unstable();
            Box::new(ids.into_iter().filter(|id|*id>after.as_str()).filter_map(|id|g.scopes.get(id)))
        }
        Some(s) if s.kind=="account"=>{
            let tail=q.include_ancestors.then(||g.scopes.get("system")).flatten().into_iter();
            Box::new(std::iter::once(s).chain(
                g.catalog_index.projects_in(&s.id).into_iter().flat_map(|ids|
                    ids.range::<str,_>((Excluded(after.as_str()),Unbounded))).map(|id|&g.scopes[id])
            ).chain(tail).filter(|s|s.id.as_str()>after.as_str()))
        }
        None if q.within.is_some()=>Box::new(std::iter::empty()),
        _=>Box::new(g.scopes.range::<str,_>((Excluded(after.as_str()),Unbounded)).map(|(_,s)|s)),
    };
    for s in candidates{
        let id=&s.id;
        let parent=g.scopes.get(&s.parent).filter(|_|s.kind=="project");
        let own_match=query.is_empty()||[s.name.as_str(),s.slug.as_str(),s.id.as_str(),s.public_id.as_deref().unwrap_or("")]
            .into_iter().any(|v|v.to_lowercase().contains(&query));
        if !own_match&&!parent.is_some_and(|a|[a.name.as_str(),a.slug.as_str()]
            .into_iter().any(|v|v.to_lowercase().contains(&query))){continue;}
        let (visible,direct)=if s.kind=="account"{workspace_context::read_account(g,actor,s)?}else{
            let allow=workspace_context::read_scope(g,actor,s)?;(allow,allow)
        };
        if !visible{continue;}
        let parent_name=if let Some(a)=parent{
            // This child already passed GetProject, so only the exact
            // account metadata decision remains.
            let readable=match parent_cache.entry(&a.id){
                std::collections::btree_map::Entry::Occupied(e)=>*e.get(),
                std::collections::btree_map::Entry::Vacant(e)=>*e.insert(workspace_context::read_scope(g,actor,a)?),
            };
            Some(workspace_context::name(a,readable))
        }else{None};
        let visible_match=own_match&&(direct||[s.slug.as_str(),id]
            .into_iter().any(|v|v.to_lowercase().contains(&query)));
        if !visible_match&&!parent_name.is_some_and(|name|name.to_lowercase().contains(&query)){continue;}
        if items.len()==q.limit{
            next=Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&hash,last.take().unwrap())).map_err(|_|bad("分页位置无效"))?));
            break;
        }
        let mut item=workspace_context::row(g,s,direct);
        if let Some(name)=parent_name{item["parent_name"]=json!(name);}
        items.push(item);last=Some(id);
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next}))
}
