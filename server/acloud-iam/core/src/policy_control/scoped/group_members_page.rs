//! Scoped group membership. Do not enumerate the workspace catalogue for a
//! single group, or derive page continuations from hidden member IDs.
use super::*;
use std::ops::Bound::{Excluded,Unbounded};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    scope: String,
    group: String,
    #[serde(default)]
    query: String,
    limit: usize,
    after: Option<String>,
    active_role: Option<ActiveRole>,
}

fn matches(term:&str, user:&User)->bool{
    term.is_empty()||user.username.to_lowercase().contains(term)||user.name.to_lowercase().contains(term)
}

// Both listing members and excluding existing members from a candidate
// picker disclose the exact group's membership relationship.
pub(super) fn authorize(g:&Graph,actor:&str,target:&Scope,group:&Entry,active:Option<&ActiveRole>)->R<()>{
    // The parent view is navigation context, not an additional permission.
    // ListUsers is checked in the group's owning workspace and GetGroup on
    // the exact group whose metadata is returned. ListUsers covers member rows.
    let checks=[
        read_batch::Check::workspace(g,target,"iam:ListUsers"),
        read_batch::Check::entry(g,&target.id,IamKind::Group,group),
    ];
    let decisions=read_batch::parent_collection_visibility(g,actor,active,&checks.iter().collect::<Vec<_>>())?;
    if decisions.len()!=checks.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
    if !default_roles::check_outcome(&decisions)?{return Err(forbidden());}

    Ok(())
}

pub(super) fn page(g:&Graph,actor:&str,q:Query)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256
        ||q.after.as_ref().is_some_and(|id|id.is_empty()||id.len()>255){
        return Err(bad("分页或搜索参数无效"));
    }
    let active=q.active_role.as_ref();
    let view=g.scopes.get(&q.scope).ok_or_else(forbidden)?;
    let group=g.groups.get(&q.group).ok_or_else(forbidden)?;
    let target=g.scopes.get(&group.owner).ok_or_else(forbidden)?;
    if let Some(role)=active{g.selected_at(actor,role,&view.id)?;}

    let child=view.kind=="account"&&target.parent==view.id;
    if target.id!=view.id&&(!child||!g.account_visible(actor,&view.id)){
        return Err(forbidden());
    }
    if !g.access(actor,&target.id){return Err(forbidden());}
    if child{
        if let Some(role)=active{g.selected_at(actor,role,&target.id)?;}
    }
    authorize(g,actor,target,group,active)?;

    let term=q.query.trim().to_lowercase();
    let mut items=Vec::with_capacity(q.limit);
    let mut next_after=None;
    let mut last_visible=None;
    if let Some(members)=g.members_by_group.get(&group.id){
        let lower=q.after.as_deref().map(Excluded).unwrap_or(Unbounded);
        let candidates=members.range::<str,_>((lower,Unbounded)).filter_map(|id|{
            let description=g.personal_details.get(id).map(|d|d.description.as_str());
            let user=g.users.get(id).filter(|u|matches(&term,u)||description.is_some_and(|d|d.to_lowercase().contains(&term)))?;
            Some((id,user,description))
        });
        for (id,user,description) in candidates{
            if items.len()==q.limit{next_after=last_visible;break;}
            items.push(json!({"id":id,"username":user.username,"name":user.name,"description":description,
                "added_at":g.group_member_added.get(&(group.id.clone(),id.clone()))}));
            last_visible=Some(id);
        }
    }
    Ok(json!({"revision":g.revision,"group":{"id":group.id,"name":group.name,"arn":g.entry_arn(IamKind::Group,group),"owner":group.owner,
        "code":g.group_codes.get(&group.id),"description":g.descriptions.get(&("group".into(),group.id.clone())),
        "created_at":g.group_created.get(&group.id)},
        "items":items,"next_after":next_after}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn group_member_search_uses_login_and_display_name() {
        let person=User{username:"User-Beijing".into(),name:"甲乙".into()};
        assert!(matches("beijing",&person));
        assert!(matches("乙",&person));
        assert!(matches("",&person));
        assert!(!matches("admin",&person));
    }
}
