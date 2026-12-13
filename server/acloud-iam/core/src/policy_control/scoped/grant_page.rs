//! Console role bindings, not the legacy identity export.
use super::*;
use std::cell::Cell;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    scope: String,
    user: Option<String>,
    group: Option<String>,
    #[serde(default)]
    all_projects: bool,
    #[serde(default)]
    query: String,
    limit: usize,
    cursor: Option<String>,
    active_role: Option<ActiveRole>,
}

type Key=(String,bool,String,String,String);

fn gate(g:&Graph,actor:&str,scope:&str,action:&str,active:Option<&ActiveRole>)->R<bool>{
    match default_roles::require(g,actor,scope,action,None,active){
        Ok(())=>Ok(true),
        Err(Fault(StatusCode::NOT_FOUND|StatusCode::FORBIDDEN,_))=>Ok(false),
        Err(e)=>Err(e),
    }
}

pub(super) fn page(g:&Graph,actor:&str,q:Query)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    let scope=q.scope.as_str();
    let obj=g.scopes.get(scope).ok_or_else(forbidden)?;
    if q.user.is_some()&&q.group.is_some(){return Err(bad("只能指定一种授权主体"));}
    let exact=q.user.as_deref().map(|id|("user",id)).or_else(||q.group.as_deref().map(|id|("group",id)));
    if let Some((_,id))=exact{
        if id.is_empty()||id.len()>256||id.chars().any(char::is_control){
            return Err(bad("授权主体或范围无效"));
        }
    }
    if q.all_projects&&obj.kind!="account"{return Err(bad("全部项目筛选仅适用于账号"));}
    let active=q.active_role.as_ref();
    if let Some(role)=active{g.selected_at(actor,role,scope)?;}
    let exact_user=q.user.as_deref();
    let exact_projects:BTreeSet<_>=exact.filter(|_|q.all_projects).into_iter()
        .flat_map(|(kind,id)|g.grants.get(&(kind.into(),id.into())))
        .flatten().map(|(_,target)|target.as_str())
        .filter(|&target|g.scopes.get(target).is_some_and(|p|p.kind=="project"&&p.parent==scope)
            &&exact_user.is_none_or(|user|g.access(user,target))).collect();
    let children=||{
        let mut exact_targets=exact_projects.iter().copied();
        let mut catalogue=g.catalog_index.projects_in(scope).into_iter().flatten().map(String::as_str);
        std::iter::from_fn(move||if exact.is_some(){exact_targets.next()}else{catalogue.next()})
            .filter(|child|g.access(actor,child))
    };
    let local=if g.access(actor,scope){
        let kind=match obj.kind.as_str(){"account"=>Some(IamKind::Account),"project"=>Some(IamKind::Project),_=>None};
        match kind{
            Some(kind)=>g.iam_read_checked(actor,scope,None,kind,g.scope_arn(obj).as_deref())?,
            None=>true,
        }
    }else{false};
    // A system session role can make structural access true without granting
    // account metadata. A project member still has a separate child-only
    // path; neither the account name nor its bindings are read on that path.
    if !local&&(exact.is_some()||!q.all_projects||!g.account_visible(actor,scope)
        ||g.workspace_member(actor,scope)||!g.has_account_membership(actor,scope)){
        return Err(forbidden());
    }
    let include_children=q.all_projects&&(active.is_none()||exact.is_some());
    let local_list=local&&gate(g,actor,scope,"iam:ListRoleGrants",active)?;
    if !local_list&&exact.is_some(){return Err(forbidden());}
    // A cross-project query may be authorized by a child even when there
    // are no bindings there. Do not mistake row existence for permission.
    let admitted=Cell::new(local);
    let query=q.query.trim().to_lowercase();
    // The token is a continuation hint, never a grant. Context fingerprint
    // prevents accidental reuse in different queries; all rows are rechecked.
    let mut cursor_context=vec![json!(actor),json!(scope),json!(q.all_projects),json!(query),
        json!(active.map(|x|[&x.account,&x.role]))];
    if let Some(user)=q.user.as_deref(){cursor_context.push(json!(user));}
    if let Some(group)=q.group.as_deref(){cursor_context.push(json!(["group",group]));}
    let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(&cursor_context).map_err(|_|bad("分页参数无效"))?);
    let after:Option<Key>=q.cursor.as_ref().map(|raw|->R<Key>{
        if raw.len()>4096{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (hash,key):(String,Key)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if hash!=context||!matches!(key.2.as_str(),"group"|"user")||
            exact.is_some_and(|(kind,id)|key.2!=kind||key.3!=id||
                (key.0!=scope&&(!q.all_projects||!g.scopes.get(&key.0).is_some_and(|p|p.kind=="project"&&p.parent==scope)))){return Err(bad("分页位置无效"));}
        Ok(key)
    }).transpose()?;
    let mut items=Vec::with_capacity(q.limit);
    let mut peers=include_children.then(children).into_iter().flatten().peekable();
    let own=(local_list&&exact.is_none()).then_some(scope);
    // Preserve the scope/subject/role cursor order; skip projects with no
    // candidate bindings before doing any RPC.
    let mut own=own;
    let targets=std::iter::from_fn(move ||{
        if own.is_some_and(|id|peers.peek().is_none_or(|&child|id<child)){own.take()}else{peers.next()}
    });
    let eligible=targets.filter(|&target|{
        !admitted.get() || (!after.as_ref().is_some_and(|key|target<key.0.as_str())
            && (g.grant_order.contains_key(target)||g.wildcard_order.contains_key(target)||exact.is_some()))
    });
    let mut ordered=eligible.peekable();
    let mut pending=Vec::new().into_iter();
    let targets=std::iter::from_fn(|| loop{
        if let Some(pair)=pending.next(){return Some(Ok(pair));}
        // The current scope retains the self-service path: ListRoleGrants
        // alone can show the caller's own direct bindings. Revocation is separate.
        if ordered.peek()==Some(&scope){
            ordered.next();
            return Some((|| {
                let read_others=gate(g,actor,scope,"iam:ListScopeRoleGrants",active)?;
                Ok(Some((scope,read_others)))
            })());
        }
        let batch:Vec<_>=std::iter::from_fn(||{
            if ordered.peek()==Some(&scope){None}else{ordered.next()}
        }).take(if exact.is_some(){21}else{32}).collect();
        if batch.is_empty(){return None;}
        // Child workspaces require both actions; neither project membership
        // nor a single successful gate grants visibility into their bindings.
        let checks=batch.iter().flat_map(|target|{
            let child=&g.scopes[*target];
            [read_batch::Check::workspace(g,child,"iam:ListScopeRoleGrants"),
                read_batch::Check::workspace(g,child,"iam:ListRoleGrants"),
                read_batch::Check::one(target,IamKind::Project,g.scope_arn(child))]
        }).collect::<Vec<_>>();
        let verdicts=match read_batch::visibility(g,actor,active,&checks.iter().collect::<Vec<_>>()){
            Ok(verdicts)=>verdicts,
            Err(e)=>return Some(Err(e)),
        };
        let per_scope=3;
        if verdicts.len()!=batch.len()*per_scope{
            return Some(Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整")));
        }
        let mut allowed=Vec::new();
        for (target,decisions) in batch.into_iter().zip(verdicts.chunks_exact(per_scope)){
            if decisions.iter().all(|d|*d==Decision::Allow){admitted.set(true);allowed.push(Some((target,true)));}
            else if decisions.iter().any(|d|!matches!(d,Decision::Allow|Decision::ExplicitDeny|Decision::ImplicitDeny)){
                return Some(Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定")));
            }
        }
        pending=allowed.into_iter();
    });
    let mut last=None;
    let mut next_cursor=None;
    let (list_check,name)=if exact.is_some(){
        let target=scope;
        let read_others=gate(g,actor,scope,"iam:ListScopeRoleGrants",active)?;
        if let Some(user)=q.user.as_deref(){
            // Never reveal whether another subject has any direct bindings
            // outside the scope-level read permission or the self path.
            let arn=g.user_arn(user).ok_or_else(forbidden)?;
            if (!read_others&&user!=actor)||!g.iam_read_checked(actor,target,active,IamKind::User,Some(arn.as_str()))?{
                return Err(forbidden());
            }
            (Some((target,read_others)),g.users.get(user).map(|u|u.name.as_str()))
        }else if let Some(group)=q.group.as_deref(){
            let entry=g.groups.get(group).filter(|e|g.access(actor,&e.owner)&&g.contains(&e.owner,target)
                &&(!q.all_projects||e.owner==scope))
                .ok_or_else(forbidden)?;
            if !read_others||!g.iam_entry_refs_read_checked(actor,target,active,IamKind::Group,entry)?{
                return Err(forbidden());
            }
            (Some((target,read_others)),Some(entry.name.as_str()))
        }else{
            return Err(forbidden());
        }
    }else{(None,None)};
    let after=&after;
    let query=&query;
    let mut candidates=list_check.into_iter().map(|pair|Ok(Some(pair))).chain(targets)
        .flat_map(|result|read_batch::expand(result,|pair|pair.into_iter().flat_map(|(target,read_others)|{
        [(false,g.grant_order.get(target)),(true,g.wildcard_order.get(target))].into_iter().flat_map(move |(all,entries)|{
        let rows=entries.map(Vec::as_slice).unwrap_or_default();
        let first=exact.map_or(0,|subject_key|{
            rows.partition_point(|(kind,subject,_)| (kind.as_str(),subject.as_str())<subject_key)
        });
        let end=exact.map_or(rows.len(),|subject_key|{
            rows.partition_point(|(kind,subject,_)| (kind.as_str(),subject.as_str())<=subject_key)
        });
        let start=after.as_ref().filter(|key|target==key.0&&all==key.1).map_or(0,|key|{
            rows.partition_point(|(kind,subject,role)| (kind,subject,role)<=(&key.2,&key.3,&key.4))
        });
        let start=if after.as_ref().is_some_and(|key|(target,all)<(key.0.as_str(),key.1)){end}else{first.max(start).min(end)};
        rows[start..end].iter().filter_map(move |(kind,subject,role)|{
            if !read_others&&(kind!="user"||subject!=actor){return None;}
            let r=g.roles.get(role)?;
            let subject_name=if kind=="user"{g.users.get(subject).map(|u|u.username.as_str())}
                else{g.groups.get(subject).map(|e|e.name.as_str())}.unwrap_or(subject);
            if !query.is_empty()&&![subject_name,r.name.as_str(),g.scopes[target].name.as_str(),if all{"全部项目 *"}else{""}]
                .iter().any(|name|name.to_lowercase().contains(query)){return None;}
            g.can_reference(r,target).then_some(Ok((target,read_others,kind,subject,role,r,subject_name,all)))
        })
        })
    })));
    // Resolve unique object checks in bounded chunks across scopes. An
    // identical ARN in another workspace is a different policy check.
    let mut row_bindings=Vec::new();
    'pages:loop{
        let chunk=candidates.by_ref().take((q.limit-items.len()+1).clamp(16,64)).collect::<R<Vec<_>>>()?;
        if chunk.is_empty(){break;}
        let mut seen=BTreeSet::new();
        let checks=chunk.iter().filter_map(|&(target,_,_,_,role,r,_,_)|{
            let key=(target,role.as_str());
            seen.insert(key).then(||Ok((key,read_batch::Check::entry(g,target,IamKind::Role,r))))
        });
        let roles=read_batch::rows(g,actor,active,63,checks).collect::<R<BTreeSet<_>>>()?;
        let mut seen=BTreeSet::new();
        let checks=chunk.iter().filter_map(|&(target,_,kind,subject,role,_,_,_)|{
            let key=(target,kind.as_str(),subject.as_str());
            if !roles.contains(&(target,role.as_str()))||!seen.insert(key){return None;}
            let check=if kind=="user"{read_batch::Check::one(target,IamKind::User,g.user_arn(subject))}
                else{read_batch::Check::entry(g,target,IamKind::Group,g.groups.get(subject)?)};
            Some(Ok((key,check)))
        });
        let subjects=read_batch::rows(g,actor,active,63,checks).collect::<R<BTreeSet<_>>>()?;
        for (target,_,kind,subject,role,r,subject_name,all) in chunk{
            if !roles.contains(&(target,role.as_str()))||!subjects.contains(&(target,kind.as_str(),subject.as_str())){continue;}
            if items.len()==q.limit{
                next_cursor=Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&context,last.take().unwrap()))
                    .map_err(|_|bad("分页位置无效"))?));
                break 'pages;
            }
            last=Some((target.to_owned(),all,kind.clone(),subject.clone(),role.clone()));
            row_bindings.push((target,role.as_str(),all));
            items.push(json!({"kind":kind,"subject":subject,"subject_name":subject_name,"role":role,"role_name":r.name,"role_owner_kind":g.scopes[&r.owner].kind,"role_owner_name":g.scopes[&r.owner].name,
                "scope":target,"scope_name":g.scopes[target].name,"scope_kind":g.scopes[target].kind,"all_projects":all}));
        }
    }
    if !admitted.get(){return Err(forbidden());}
    let can_revoke=default_roles::revoke_permissions(g,actor,active,row_bindings.iter().copied())?;
    for (row,key) in items.iter_mut().zip(row_bindings){
        row["can_revoke"]=json!(can_revoke[&key]);
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next_cursor,"subject_name":name}))
}
