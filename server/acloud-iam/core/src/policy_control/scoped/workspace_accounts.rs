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
    // An account with no direct read can appear only if the person has a direct,
    // still visible project membership or a wildcard with a readable project,
    // never just because the account exists.
    let mut via_projects=BTreeMap::<&str,Vec<&Scope>>::new();
    for p in g.members.get(actor).into_iter().flat_map(|m|m.keys()).filter_map(|id|g.scopes.get(id)){
        if p.kind=="project"&&!g.account_disabled(actor,&p.parent){via_projects.entry(&p.parent).or_default().push(p);}
    }
    let mut items=Vec::with_capacity(q.limit);
    let mut next=None;
    let mut last=None;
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
        let direct=chunk.iter().filter(|(id,_)|g.access(actor,id)).map(|&(id,s)|
            Ok((id,read_batch::Check::one(id,IamKind::Account,g.scope_arn(s)))));
        let direct=read_batch::rows(g,actor,None,63,direct).collect::<R<BTreeSet<_>>>()?;
        let via=chunk.iter().filter(|(id,_)|!direct.contains(id)).flat_map(|&(id,_)|
            via_projects.get(id.as_str()).into_iter().flatten().map(move|p|
                Ok((id,read_batch::Check::one(&p.id,IamKind::Project,g.scope_arn(p))))));
        let via=read_batch::rows(g,actor,None,63,via).collect::<R<BTreeSet<_>>>()?;
        for (id,s) in chunk{
            let readable=direct.contains(id);
            if !readable&&!via.contains(id)&&!workspace_context::has_readable_wildcard_project(g,actor,id)?{continue;}
            let arn=g.scope_arn(s);
            if items.len()==q.limit{
                next=Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&context,last.take().unwrap()))
                    .map_err(|_|bad("分页位置无效"))?));break 'pages;
            }
            last=Some(id);
            items.push(json!({"id":id,"kind":"account","parent":"system","slug":s.slug,
                "name":s.name,"public_id":s.public_id,"arn":arn,"access":readable}));
        }
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next}))
}
