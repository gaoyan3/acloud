//! Paged group directory (separate from member and grant relations).
use super::*;
use std::ops::Bound::{Excluded,Unbounded};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query{
    scope:String,
    #[serde(default)]
    all_projects:bool,
    #[serde(default)]
    project_only:bool,
    active_role:Option<ActiveRole>,
    #[serde(default)]
    query:String,
    limit:usize,
    cursor:Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ItemQuery{
    scope:String,
    group:String,
    active_role:Option<ActiveRole>,
}

/// Read metadata for the exact group in its own workspace, without reading
/// its members or enumerating its owner's catalogue.
pub(super) fn item(g:&Graph,actor:&str,q:ItemQuery)->R<Value>{
    let scope=g.scopes.get(&q.scope).ok_or_else(forbidden)?;
    let group=g.groups.get(&q.group).filter(|group|group.owner==scope.id).ok_or_else(forbidden)?;
    let active=q.active_role.as_ref();
    if let Some(role)=active{g.selected_at(actor,role,&scope.id)?;}
    // An exact group read does not require listing its workspace. The
    // group lookup above pins ownership and the read helper checks access.
    if !g.iam_entry_refs_read_checked(actor,&scope.id,active,IamKind::Group,group)?{
        return Err(forbidden());
    }
    Ok(json!({"revision":g.revision,"group":{
        "id":group.id,"owner":group.owner,"name":group.name,
        "code":g.group_codes.get(&group.id),
        "description":g.descriptions.get(&("group".into(),group.id.clone())),
        "arn":g.entry_arn(IamKind::Group,group),
        "created_at":g.group_created.get(&group.id),
    }}))
}

pub(super) fn page(g:&Graph,actor:&str,q:Query)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    let active=q.active_role.as_ref();
    let view=q.scope.as_str();
    let s=g.scopes.get(view).ok_or_else(forbidden)?;
    if q.all_projects&&s.kind!="account"{return Err(bad("全部项目筛选仅适用于账号"));}
    if q.project_only&&s.kind!="project"{return Err(bad("仅项目自有对象筛选需要项目范围"));}
    if let Some(role)=active{g.selected_at(actor,role,view)?;}
    let local=read_batch::collection_scope(g,actor,active,s,"iam:ListGroups")?;
    if !local&&(!q.all_projects||!g.account_visible(actor,view)){return Err(forbidden());}
    let mut scopes=BTreeMap::new();
    if local{
        scopes.insert(view,None);
        if !q.project_only{
            for owner in g.ancestry(view).into_iter().filter(|&id|id!=view&&g.access(actor,id)
                &&g.catalog_index.groups_in(id).is_some()
                &&active.is_none_or(|role|g.selected_at(actor,role,id).is_ok())){
                scopes.insert(owner,g.scopes.get(owner));
            }
        }
    }
    if q.all_projects&&g.account_visible(actor,view){
        for id in g.catalog_index.projects_in(view).into_iter().flatten(){
            let Some(p)=g.scopes.get(id).filter(|p|p.kind=="project"&&p.parent==view&&g.access(actor,id)
                &&active.is_none_or(|role|g.selected_at(actor,role,id).is_ok())) else{continue;};
            scopes.insert(p.id.as_str(),Some(p));
        }
    }
    let query=q.query.trim().to_lowercase();
    let mut params=vec![json!(actor),json!(view),json!(q.all_projects),json!(active.map(|r|[&r.account,&r.role])),json!(query)];
    if q.project_only{params.push(json!("project_only"));}
    let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(&params).map_err(|_|bad("分页参数无效"))?);
    let after:Option<(String,String)>=q.cursor.as_ref().map(|raw|->R<(String,String)>{
        if raw.len()>3072{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let(hash,key):(String,(String,String))=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if hash!=context{return Err(bad("分页位置无效"));}
        Ok(key)
    }).transpose()?;
    let mut items=Vec::with_capacity(q.limit);
    let mut next=None;
    let mut last=None;
    let cursor=after.as_ref();
    let eligible=scopes.into_iter().filter(|(owner,_)|!local
        ||(cursor.is_none_or(|k|*owner>=k.0.as_str())&&g.catalog_index.groups_in(owner).is_some()));
    let owners:Box<dyn Iterator<Item=R<&str>>>=if local&&q.all_projects&&!query.is_empty(){
        Box::new(read_batch::searching_collection_owners(g,actor,active,q.limit,"iam:ListGroups",eligible))
    }else if local&&q.all_projects{
        Box::new(read_batch::windowed_collection_owners(g,actor,active,q.limit,"iam:ListGroups",eligible))
    }else{
        Box::new(read_batch::collection_owners(g,actor,active,q.limit,"iam:ListGroups",eligible))
    };
    let mut owners=owners.peekable();
    if !local{
        match owners.peek(){None=>return Err(forbidden()),Some(Err(error))=>return Err(Fault(error.0,error.1)),_=>()}
    }
    let owners=owners.filter(|result|result.as_ref().map_or(true,|owner|cursor.is_none_or(|k|*owner>=k.0.as_str())));
    let search=query.as_str();
    let candidates=owners.flat_map(move|owner|read_batch::expand(owner,move|owner|{
        let start=cursor.filter(|k|k.0==owner).map(|k|k.1.as_str()).unwrap_or("");
        g.catalog_index.groups_in(owner).into_iter().flat_map(move|ids|ids.range::<str,_>((Excluded(start),Unbounded)))
            .filter_map(move|id|{
                let e=&g.groups[id];
                let description=g.descriptions.get(&("group".into(),id.clone())).map(String::as_str).unwrap_or("");
                let code=g.group_codes.get(id);
                if !search.is_empty()&&![e.name.as_str(),description,code.map(String::as_str).unwrap_or("")]
                    .into_iter().any(|v|v.to_lowercase().contains(search)){return None;}
                Some(Ok((owner,id,e,description,code)))
            })
    }));
    for row in candidates{
        let (owner,id,e,description,code)=row?;
        if items.len()==q.limit{
            next=Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&context,last.take().unwrap()))
                .map_err(|_|bad("分页位置无效"))?));break;
        }
        last=Some((owner.to_owned(),id.clone()));
        // Summarize direct bindings in the group's own scope, not grants in
        // other projects that the directory caller might not be able to see.
        let policy_count=g.grants.get(&("group".to_owned(),id.clone())).into_iter().flatten()
            .filter(|(_,scope)|scope==owner).filter_map(|(role,_)|g.role_policies.get(role))
            .flatten().collect::<BTreeSet<_>>().len();
        let user_count=g.members_by_group.get(id).map_or(0,BTreeSet::len);
        items.push(json!({"id":id,"arn":g.entry_arn(IamKind::Group,e),"name":e.name,
            "owner":owner,"ownership":g.ownership(owner),
            "owner_name":g.scopes[owner].name,
            "description":description,"code":code,"reusable":e.reusable,
            "user_count":user_count,"policy_count":policy_count,"created_at":g.group_created.get(id)}));
    }
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next}))
}
