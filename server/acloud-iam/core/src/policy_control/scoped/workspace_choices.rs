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

fn metadata(labels:Option<&account_collection::Authority<'_>>,scope:&Scope)->R<bool>{
    labels.map(|proof|proof.contains(scope)).transpose().map(|v|v.unwrap_or(false))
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
    let mut labels=None;
    let mut witnesses=workspace_project_authority::Authority::new(g,actor,None);
    let mut shared=workspace_project_authority::Authority::new(g,actor,None);
    let mut reusable=BTreeMap::new();
    let mut sparse_parents=BTreeMap::new();
    let mut direct_projects=BTreeMap::<&str,Vec<&Scope>>::new();
    for project in g.members.get(actor).into_iter().flat_map(|m|m.keys()).filter_map(|id|g.scopes.get(id)){
        if project.kind=="project"&&g.access(actor,&project.id){
            direct_projects.entry(&project.parent).or_default().push(project);
        }
    }
    let children=|account:&Scope|->Box<dyn Iterator<Item=&Scope>>{
        let inherited=g.access(actor,&account.id)||project_wildcard::roles_for_account(g,actor,&account.id).next().is_some();
        let catalogue=if inherited{g.catalog_index.projects_in(&account.id)}else{None};
        Box::new(catalogue.into_iter().flatten().filter_map(|id|g.scopes.get(id))
            .chain(direct_projects.get(account.id.as_str()).into_iter().flatten().copied()))
    };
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
    let mut candidates=candidates.filter_map(|s|{
        let parent=g.scopes.get(&s.parent).filter(|_|s.kind=="project");
        let own_match=query.is_empty()||[s.name.as_str(),s.slug.as_str(),s.id.as_str(),s.public_id.as_deref().unwrap_or("")]
            .into_iter().any(|v|v.to_lowercase().contains(&query));
        (own_match||parent.is_some_and(|a|[a.name.as_str(),a.slug.as_str()]
            .into_iter().any(|v|v.to_lowercase().contains(&query)))).then_some((s,parent,own_match))
    });
    'pages:loop{
        let chunk:Vec<_>=candidates.by_ref().take((q.limit-items.len()+8).clamp(16,64)).collect();
        if chunk.is_empty(){break;}
        if labels.is_none()&&chunk.iter().any(|(s,_,_)|s.kind=="account"){
            labels=Some(account_collection::Authority::workspace_metadata(g,actor)?);
        }
        // Account navigation needs one readable child. Try the first
        // two in their original order, reusing the same projected proof
        // as any project rows from that parent in this page window.
        let mut first_children=BTreeMap::new();
        // A sparse result can force several windows to consume the same
        // parent. Only navigation parents the old path compiled in full
        // can widen here, and only once a later window needs that parent.
        witnesses.compile(chunk.iter().filter_map(|(scope,_,_)|{
            if scope.kind!="project"{return None;}
            sparse_parents.remove(scope.parent.as_str())
        }))?;
        let mut current:Vec<_>=chunk.iter().map(|(scope,_,_)|*scope)
            .filter(|scope|scope.kind=="project"&&!witnesses.covers_parent(scope)).collect();
        for &(scope,_,_) in &chunk{
            if scope.kind!="account"||!g.account_visible(actor,&scope.id)||!matches!(metadata(labels.as_ref(),scope),Ok(false)){
                continue;
            }
            let mut seen=BTreeSet::new();
            let mut eligible=children(scope).filter(|project|project.public_id.is_some()
                &&g.access(actor,&project.id)&&seen.insert(project.id.as_str()));
            let Some(first)=eligible.next()else{continue;};
            if witnesses.covers_parent(first){continue;}
            let second=eligible.next();
            current.extend(std::iter::once(first).chain(second));
            first_children.insert(scope.id.as_str(),(scope,first));
        }
        let mut bounded=workspace_project_authority::Authority::new(g,actor,None);
        workspace_project_authority::Authority::picker_window(&mut shared,&mut bounded,&current,&mut reusable)?;
        let mut decisions=BTreeMap::new();
        let mut remaining=Vec::new();
        let prepared:BTreeSet<_>=current.iter().map(|project|project.id.as_str()).collect();
        for (owner,(account,first)) in first_children{
            if reusable.get(owner)==Some(&true){continue;}
            let mut seen=BTreeSet::new();
            let mut result=Ok(false);
            let mut needs_fallback=false;
            for child in children(account).filter(|project|project.public_id.is_some()
                &&g.access(actor,&project.id)&&seen.insert(project.id.as_str())){
                // Reuse the page window only while it covers the ordered
                // child prefix. Never skip over an unexamined child.
                if !prepared.contains(child.id.as_str()){needs_fallback=true;break;}
                result=bounded.visible(child);
                if !matches!(result,Ok(false)){break;}
            }
            if needs_fallback{remaining.push(first);}
            else{
                if matches!(result,Ok(true)){sparse_parents.insert(owner,first);}
                decisions.insert(owner,result);
            }
        }
        // A bounded proof cannot answer for the rest of a parent. Only
        // a definite denial of the prefix triggers the full fallback.
        witnesses.compile(remaining.into_iter())?;
        for (s,parent,own_match) in chunk{
            let id=&s.id;
            let (visible,direct)=match s.kind.as_str(){
                "account"=>{
                    let direct=metadata(labels.as_ref(),s)?;
                    let mut visible=direct;
                    if !direct&&g.account_visible(actor,id){
                        if let Some(proof)=decisions.remove(id.as_str()){
                            visible=proof?;
                        }else{
                            for project in children(s){
                                let proof=if witnesses.covers_parent(project){&witnesses}else{&shared};
                                if proof.visible(project)?{visible=true;break;}
                            }
                        }
                    }
                    (visible,direct)
                },
                "project"=>{
                    let proof=if witnesses.covers_parent(s){&witnesses}
                        else if reusable.get(s.parent.as_str())==Some(&true){&shared}else{&bounded};
                    let visible=proof.visible(s)?;
                    (visible,visible)
                },
                "system"=>{let visible=workspace_context::read_scope(g,actor,s)?;(visible,visible)},
                _=>(false,false),
            };
            if !visible{continue;}
            let parent_name=if let Some(a)=parent{
                // A denied child needs no parent metadata. Delay the
                // proof until the first visible project outside accounts.
                if labels.is_none(){labels=Some(account_collection::Authority::workspace_metadata(g,actor)?);}
                Some(workspace_context::name(a,metadata(labels.as_ref(),a)?))
            }else{None};
            let visible_match=own_match&&(direct||[s.slug.as_str(),id]
                .into_iter().any(|v|v.to_lowercase().contains(&query)));
            if !visible_match&&!parent_name.is_some_and(|name|name.to_lowercase().contains(&query)){continue;}
            if items.len()==q.limit{
                next=Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&hash,last.take().unwrap())).map_err(|_|bad("分页位置无效"))?));
                break 'pages;
            }
            let mut item=workspace_context::row(g,s,direct);
            if let Some(name)=parent_name{item["parent_name"]=json!(name);}
            items.push(item);last=Some(id);
        }
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next}))
}
