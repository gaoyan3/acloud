use super::*;
use std::ops::Bound::{Excluded,Unbounded};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query{
    account:Option<String>,
    #[serde(default)]
    query:String,
    limit:usize,
    cursor:Option<String>,
    active_role:Option<ActiveRole>,
    // Console pickers do not display parent account labels. A search that
    // matches only the private label still uses its existing read proof.
    #[serde(default)]
    omit_account_label:bool,
}
type Key=(bool,String);
#[derive(Clone,Copy)]
enum Purpose<'a>{WorkspacePicker,Management,GrantOptions,AccountDetails(&'a Scope)}

pub(super) fn account_page(view:account_detail::AccountProjectView<'_>,query:String,limit:usize,cursor:Option<String>)->R<Value>{
    let (g,actor,scope)=view.parts();
    page_with_parent(g,actor,Query{account:Some(scope.id.clone()),query,limit,cursor,active_role:None,omit_account_label:false},Purpose::AccountDetails(scope))
}

pub(super) fn page(g:&Graph,actor:&str,q:Query)->R<Value>{
    page_with_parent(g,actor,q,Purpose::WorkspacePicker)
}

pub(super) fn management(g:&Graph,actor:&str,q:Query)->R<Value>{
    page_with_parent(g,actor,q,Purpose::Management)
}

pub(super) fn grant_options(g:&Graph,actor:&str,q:Query)->R<Value>{
    if q.account.is_none(){return Err(bad("请选择授权账号"));}
    page_with_parent(g,actor,q,Purpose::GrantOptions)
}

fn page_with_parent(g:&Graph,actor:&str,q:Query,purpose:Purpose<'_>)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    // Account Details already proved ListProjects on this parent. The
    // standalone workspace switcher still needs its own-session permission.
    let picker=matches!(purpose,Purpose::WorkspacePicker);
    let grant_options=matches!(purpose,Purpose::GrantOptions);
    let management=matches!(purpose,Purpose::Management|Purpose::GrantOptions);
    let readable_parent=if let Purpose::AccountDetails(parent)=purpose{Some(parent)}else{None};
    if picker{default_roles::require_self(g,actor,"iam:ListOwnWorkspaces")?;}
    let active=q.active_role.as_ref();
    let all=active.is_some_and(|role|project_wildcard::roles_for_account(g,actor,&role.account).any(|id|id==role.role));
    let active_scopes=if let Some(role)=active{
        if all{None}else{Some(g.account_roles(actor,&role.account).remove(role.role.as_str()).ok_or_else(forbidden)?)}
    }else{None};
    let account=q.account.as_deref().or_else(||active.map(|r|r.account.as_str()));
    if let Some(account)=account{
        if active.is_some_and(|r|r.account!=account)||!g.account_visible(actor,account){return Err(forbidden());}
    }
    let query=q.query.trim().to_lowercase();
    let mut params=vec![json!(actor),json!(account),json!(query),json!(active.map(|r|[&r.account,&r.role]))];
    if grant_options{params.push(json!("grant_project_options"));}
    else if management{params.push(json!("project_management"));}
    let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(&params).map_err(|_|bad("分页参数无效"))?);
    // The collection grant belongs to a real account; it cannot authorize
    // a different account or a child the selected role cannot structurally use.
    let list_coverage=std::cell::RefCell::new(BTreeMap::<&str,bool>::new());
    let can_list=|id:&str|->R<bool>{
        let scope=g.scopes.get(id).filter(|p|p.kind=="account").ok_or_else(forbidden)?;
        match list_coverage.borrow_mut().entry(&scope.id){
            std::collections::btree_map::Entry::Occupied(entry)=>Ok(*entry.get()),
            std::collections::btree_map::Entry::Vacant(entry)=>{
                let visible=if grant_options{
                    // This is one account collection action. The canonical
                    // evaluator packs all-roles Deny and role narrowing into the same RPC.
                    match default_roles::require(g,actor,&scope.id,"iam:ListProjects",None,active){
                        Ok(())=>true,
                        Err(Fault(StatusCode::FORBIDDEN,_))=>false,
                        Err(e)=>return Err(e),
                    }
                }else{read_batch::collection_scope(g,actor,active,scope,"iam:ListProjects")?};
                Ok(*entry.insert(visible))
            },
        }
    };
    if management&&account.is_some_and(|id|!g.access(actor,id)){return Err(forbidden());}
    let mut management_label=None;
    if let Some(id)=account.filter(|_|management){
        if grant_options{
            if !can_list(id)?{return Err(forbidden());}
        }else{
            let scope=g.scopes.get(id).filter(|scope|scope.kind=="account").ok_or_else(forbidden)?;
            if let Some(role)=active{g.selected_at(actor,role,&scope.id)?;}
            let collection=read_batch::Check::workspace(g,scope,"iam:ListProjects");
            let label=read_batch::Check::one(&scope.id,IamKind::Account,g.scope_arn(scope));
            let decisions=read_batch::parent_collection_visibility(g,actor,active,&[&collection,&label])?;
            let [list,label]=decisions.as_slice() else{
                return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));
            };
            if !default_roles::check_outcome(&[*list])?{return Err(forbidden());}
            list_coverage.borrow_mut().insert(scope.id.as_str(),true);
            // A readable project list does not authorize its account label.
            // Keep the independent verdict, using it only for search/render.
            management_label=Some((scope.id.as_str(),*label));
        }
    }
    let after:Option<Key>=q.cursor.as_ref().map(|raw|->R<Key>{
        if raw.len()>2048{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (hash,key):(String,Key)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if hash!=context{return Err(bad("分页位置无效"));}
        Ok(key)
    }).transpose()?;
    if management&&!grant_options&&account.is_none()&&active.is_none(){
        return cross_account_management(g,actor,&query,q.limit,&context,after.as_ref());
    }
    if picker&&account.is_none()&&active.is_none(){
        return cross_account_picker(g,actor,&query,q.limit,&context,after.as_ref());
    }
    let omit_account_label=picker&&account.is_some()&&q.omit_account_label;
    let prefix=account.map(|id|format!("{id}/")).unwrap_or_default();
    let mut items=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut next=None;
    // The nested detail path already checked the same parent label.
    // Management uses the independent account verdict from its paired request.
    let parent_read=std::cell::RefCell::new(BTreeMap::<&str,bool>::from_iter(
        readable_parent.filter(|p|active.is_none()&&account==Some(p.id.as_str())).map(|p|(p.id.as_str(),true))));
    let read_parent=|parent_id:&str|->R<bool>{
        if let Some((_,decision))=management_label.filter(|(id,_)|*id==parent_id){
            return default_roles::check_outcome(&[decision]);
        }
        let parent=&g.scopes[parent_id];
        match parent_read.borrow_mut().entry(&parent.id){
            std::collections::btree_map::Entry::Occupied(e)=>Ok(*e.get()),
            std::collections::btree_map::Entry::Vacant(e)=>Ok(*e.insert(
                g.iam_read_checked(actor,&parent.id,active,IamKind::Account,g.scope_arn(parent).as_deref())?)),
        }
    };
    let mut shared=workspace_project_authority::Authority::new(g,actor,active);
    let mut reusable=BTreeMap::new();
    'pages:for ordinary in [false,true]{
        if after.as_ref().is_some_and(|k|ordinary<k.0){continue;}
        let start=after.as_ref().filter(|k|ordinary==k.0).map(|k|k.1.as_str()).unwrap_or(&prefix);
        let candidates:Box<dyn Iterator<Item=(&String,&Scope)>>=if !ordinary{
            if let Some(account)=account{
                // A single account has at most one default. Avoid scanning all
                // its ordinary projects to fill the first slot of the page.
                let id=format!("{account}/default");
                Box::new(g.scopes.get_key_value(&id).into_iter().filter(move |(id,_)|id.as_str()>start))
            }else{
                let account_after=after.as_ref().filter(|k|!k.0).and_then(|k|k.1.strip_suffix("/default")).unwrap_or("");
                Box::new(g.account_catalog_ids.range::<str,_>((Excluded(account_after),Unbounded))
                    .filter_map(|id|g.scopes.get_key_value(&format!("{id}/default"))))
            }
        }else{
            Box::new(g.scopes.range::<str,_>((Excluded(start.max(&prefix)),Unbounded))
                .take_while(|(id,_)|id.starts_with(&prefix)))
        };
        let candidates=candidates.filter_map(|(id,s)|{
            // A parent-label search is allowed only if the label itself is
            // visible. Cache that separate account check across child rows.
            let candidate=(||->R<_>{
            if s.kind!="project" || s.is_default_project()==ordinary || !g.access(actor,id){return Ok(None);}
            if active_scopes.as_ref().is_some_and(|bindings|!bindings.contains(id.as_str())
                &&!bindings.contains(s.parent.as_str())){return Ok(None);}
            if management&&!can_list(&s.parent)?{return Ok(None);}
            let own_match=query.is_empty()||[Some(s.slug.as_str()),Some(s.name.as_str()),(!grant_options).then_some(s.public_id.as_deref()).flatten(),
                (!grant_options).then_some(s.description.as_str())]
                .into_iter().flatten().any(|v|v.to_lowercase().contains(&query));
            if !own_match{
                if grant_options{return Ok(None);}
                let p=&g.scopes[&s.parent];
                // The slug is safe navigation. Search by the full display
                // name only after the same GetAccount proof used to render it.
                if !p.slug.to_lowercase().contains(&query)
                    &&(!p.name.to_lowercase().contains(&query)||!read_parent(&p.id)?){return Ok(None);}
            }
            let arn=if grant_options{None}else{g.scope_arn(s)};
            Ok(Some((id,s,arn)))
            })();
            candidate.transpose()
        });
        let mut candidates=candidates;
        let limit=q.limit;
        let mut pending=Vec::new().into_iter();
        let shared=&mut shared;
        let reusable=&mut reusable;
        let rows=std::iter::from_fn(move||{
            if !picker{return candidates.next();}
            loop{
                if let Some(row)=pending.next(){return Some(row);}
                // Scope proofs cover only this ordered lookahead.
                // A local project policy beyond the page cannot consume
                // the budget for this window's independent verdicts.
                // A few denied rows should not force another round trip
                // merely to find the next visible row for the cursor.
                let chunk=candidates.by_ref().take(limit.saturating_add(8).clamp(16,64))
                    .collect::<R<Vec<_>>>();
                let chunk=match chunk{Ok(rows) if rows.is_empty()=>return None,Ok(rows)=>rows,Err(e)=>return Some(Err(e))};
                let mut bounded=workspace_project_authority::Authority::new(g,actor,active);
                let scopes:Vec<_>=chunk.iter().map(|(_,scope,_)|*scope).collect();
                if let Err(e)=workspace_project_authority::Authority::picker_window(shared,&mut bounded,&scopes,reusable){
                    return Some(Err(e));
                }
                let mut visible=Vec::new();
                for row in chunk{
                    let authority=if reusable.get(row.1.parent.as_str())==Some(&true){&*shared}else{&bounded};
                    match authority.visible(row.1){
                        Ok(true)=>visible.push(Ok(row)),
                        Ok(false)=>{},
                        Err(e)=>{visible.push(Err(e));break;},
                    }
                }
                pending=visible.into_iter();
            }
        });
        for row in rows{
            let (id,s,arn)=row?;
            if items.len()==q.limit{
                next=Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&context,last.take().unwrap()))
                    .map_err(|_|bad("分页位置无效"))?));
                break 'pages;
            }
            if grant_options{
                // The picker only needs a stable ID and two visible labels.
                // No per-project GetProject or unrelated GetAccount label lookup.
                items.push(json!({"id":s.id,"slug":s.slug,"name":s.name}));
            }else{
                let parent=&g.scopes[&s.parent];
                let label=(!omit_account_label&&read_parent(&parent.id)?).then_some(&parent.name);
                items.push(json!({"id":s.id,"parent":s.parent,"account_name":label,"kind":s.kind,"slug":s.slug,"name":s.name,
                    "description":s.description,"public_id":s.public_id,"arn":arn,"is_default":s.is_default_project()}));
            }
            last=Some((ordinary,id.clone()));
        }
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next}))
}


// Account labels used in search or rows are independent of project
// visibility, and only need proofs for the matching scopes in this page.
fn cross_account_picker(g:&Graph,actor:&str,query:&str,limit:usize,context:&str,after:Option<&Key>)->R<Value>{
    use account_collection::{prime_workspace_metadata as prime,workspace_metadata as metadata,WorkspaceMetadata};
    let account_after=after.filter(|key|!key.0).and_then(|key|key.1.strip_suffix("/default")).unwrap_or("");
    let defaults=g.account_catalog_ids.range::<str,_>((Excluded(account_after),Unbounded))
        .filter(|_|after.is_none_or(|key|!key.0))
        .filter_map(|id|g.scopes.get(&format!("{id}/default")))
        .filter(|scope|scope.kind=="project"&&scope.is_default_project());
    let start=after.filter(|key|key.0).map(|key|key.1.as_str()).unwrap_or("");
    let ordinary=g.scopes.range::<str,_>((Excluded(start),Unbounded)).map(|(_,scope)|scope)
        .filter(|scope|scope.kind=="project"&&!scope.is_default_project());
    let mut candidates=defaults.chain(ordinary).filter_map(|scope|{
        if !g.access(actor,&scope.id){return None;}
        let parent=g.scopes.get(&scope.parent)?;
        let public_match=query.is_empty()||[scope.slug.as_str(),scope.name.as_str(),scope.description.as_str(),
            scope.public_id.as_deref().unwrap_or(""),parent.slug.as_str()]
            .into_iter().any(|part|part.to_lowercase().contains(query));
        (public_match||parent.name.to_lowercase().contains(query)).then_some((scope,parent,!public_match))
    });
    let mut labels=WorkspaceMetadata::new();
    let mut shared=workspace_project_authority::Authority::new(g,actor,None);
    let mut reusable=BTreeMap::new();
    let mut visible=Vec::with_capacity(limit);
    let mut has_next=false;
    'page:loop{
        let raw=candidates.by_ref().take((limit+8).clamp(16,64)).collect::<Vec<_>>();
        if raw.is_empty(){break;}
        // A match using only the parent's private display label requires
        // that label's proof before the child can become a candidate.
        prime(g,actor,&mut labels,raw.iter().filter_map(|(_,parent,label_needed)|label_needed.then_some(*parent)))?;
        let mut chunk=Vec::with_capacity(raw.len());
        for (scope,parent,label_needed) in raw{
            if !label_needed||metadata(&labels,parent,g.access(actor,&parent.id))?{
                chunk.push((scope,parent));
            }
        }
        if chunk.is_empty(){continue;}
        let mut bounded=workspace_project_authority::Authority::new(g,actor,None);
        let scopes:Vec<_>=chunk.iter().map(|(scope,_)|*scope).collect();
        workspace_project_authority::Authority::picker_window(&mut shared,&mut bounded,&scopes,&mut reusable)?;
        for (scope,parent) in chunk{
            let auth=if reusable.get(scope.parent.as_str())==Some(&true){&shared}else{&bounded};
            if !auth.visible(scope)?{continue;}
            if visible.len()==limit{has_next=true;break 'page;}
            visible.push((scope,parent));
        }
    }
    // A sparse page can need several project windows. Enrich its actual
    // results once, excluding the lookahead row that establishes the cursor.
    prime(g,actor,&mut labels,visible.iter().map(|(_,parent)|*parent))?;
    let cursor=if has_next{
        let last=visible.last().map(|(scope,_)|(!scope.is_default_project(),scope.id.as_str()));
        Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(context,last)).map_err(|_|bad("分页位置无效"))?))
    }else{None};
    let mut items=Vec::with_capacity(visible.len());
    for (scope,parent) in visible{
        let label=metadata(&labels,parent,g.access(actor,&parent.id))?.then_some(&parent.name);
        items.push(json!({"id":scope.id,"parent":scope.parent,"account_name":label,"kind":scope.kind,"slug":scope.slug,
            "name":scope.name,"description":scope.description,"public_id":scope.public_id,"arn":g.scope_arn(scope),
            "is_default":scope.is_default_project()}));
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":cursor}))
}

// Cross-account management is ordered exactly like the scoped listing.
// Use bounded batches of structurally eligible projects and compile the
// distinct parent accounts. Failed or denied rows never decide the cursor.
fn cross_account_management(g:&Graph,actor:&str,query:&str,limit:usize,context:&str,after:Option<&Key>)->R<Value>{
    let account_after=after.filter(|key|!key.0).and_then(|key|key.1.strip_suffix("/default")).unwrap_or("");
    let defaults=g.account_catalog_ids.range::<str,_>((Excluded(account_after),Unbounded))
        .filter(|_|after.is_none_or(|key|!key.0))
        .filter_map(|id|g.scopes.get(&format!("{id}/default")))
        .filter(|scope|scope.is_default_project());
    let start=after.filter(|key|key.0).map(|key|key.1.as_str()).unwrap_or("");
    let ordinary=g.scopes.range::<str,_>((Excluded(start),Unbounded)).map(|(_,scope)|scope)
        .filter(|scope|scope.kind=="project"&&!scope.is_default_project());
    let mut candidates=defaults.chain(ordinary).filter_map(|scope|{
        if !g.access(actor,&scope.id){return None;}
        let parent=g.scopes.get(&scope.parent)?;
        let own=[scope.slug.as_str(),scope.name.as_str(),scope.public_id.as_deref().unwrap_or(""),scope.description.as_str(),
            parent.slug.as_str()].iter().any(|value|value.to_lowercase().contains(query));
        (own||parent.name.to_lowercase().contains(query)).then_some((scope,parent,!own))
    });
    let mut proofs=BTreeMap::<&str,(R<bool>,R<bool>)>::new();
    let known=|decision:&R<bool>|decision.as_ref().copied().map_err(|e|Fault(e.0,e.1));
    let mut items=Vec::with_capacity(limit);
    let mut last=None;
    loop{
        let batch=candidates.by_ref().take((limit+8).clamp(48,108)).collect::<Vec<_>>();
        if batch.is_empty(){break;}
        let unseen:BTreeSet<_>=batch.iter().map(|(_,parent,_)|parent.id.as_str())
            .filter(|id|!proofs.contains_key(*id)).collect();
        if !unseen.is_empty(){
            let proof=account_collection::Authority::project_management(g,actor,unseen.clone())?;
            for id in unseen{
                let parent=&g.scopes[id];
                proofs.insert(id,(proof.contains(parent),proof.project_account_label(parent)));
            }
        }
        for (scope,parent,label_needed) in batch{
            let (list,label)=&proofs[parent.id.as_str()];
            if !known(list)?||(label_needed&&!known(label)?){continue;}
            if items.len()==limit{
                let cursor=URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(context,last))
                    .map_err(|_|bad("分页位置无效"))?);
                return Ok(json!({"revision":g.revision,"items":items,"next_cursor":cursor}));
            }
            let label=known(label)?.then_some(&parent.name);
            items.push(json!({"id":scope.id,"parent":scope.parent,"account_name":label,"kind":scope.kind,
                "slug":scope.slug,"name":scope.name,"description":scope.description,"public_id":scope.public_id,
                "arn":g.scope_arn(scope),"is_default":scope.is_default_project()}));
            last=Some((!scope.is_default_project(),scope.id.clone()));
        }
    }
    if proofs.is_empty(){
        // No eligible candidates still requires the pinned Policy revision,
        // but don't invent an account resource or a row-level check.
        g.account_collection_plans(Vec::new(),Vec::new(),BTreeMap::new(),g.decision_log(actor,None,""))?;
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":null}))
}
