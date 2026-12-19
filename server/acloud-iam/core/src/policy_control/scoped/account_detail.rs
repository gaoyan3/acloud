//! Account-console details, restricted to the exact account and readable descendants.
use super::*;
use std::ops::Bound::{Excluded,Unbounded};

#[derive(Clone,Copy,Deserialize,Serialize)]
#[serde(rename_all="snake_case")]
enum Tab { Users, Projects, Groups, Roles, Policies }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    account:String,
    tab:Tab,
    #[serde(default)]
    query:String,
    limit:usize,
    cursor:Option<String>,
}

fn matches(search:&str,fields:&[&str])->bool{
    search.is_empty()||fields.iter().any(|v|v.to_lowercase().contains(search))
}

type Key=(String,String);
fn cursor(raw:Option<&str>,context:&str)->R<Option<Key>>{
    raw.map(|raw|{
        if raw.len()>3072{return Err(bad("分页位置无效"));}
        let bytes=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (hash,key):(String,Key)=serde_json::from_slice(&bytes).map_err(|_|bad("分页位置无效"))?;
        if hash!=context{return Err(bad("分页位置无效"));}
        Ok(key)
    }).transpose()
}

impl Tab {
    fn collection_action(self)->&'static str{
        match self{
            Self::Users=>"iam:ListUsers",
            Self::Projects=>"iam:ListProjects",
            Self::Groups=>"iam:ListGroups",
            Self::Roles=>"iam:ListRoles",
            Self::Policies=>"iam:ListPolicies",
        }
    }
}

fn require_outcome(decision:Decision)->R<()>{
    if default_roles::check_outcome(&[decision])?{Ok(())}else{Err(forbidden())}
}

fn admission(g:&Graph,actor:&str,scope:&Scope,action:&'static str)->R<Decision>{
    if !g.access(actor,&scope.id){return Err(forbidden());}
    let arn=g.scope_arn(scope).ok_or_else(forbidden)?;
    let checks=[
        read_batch::Check::one(&scope.id,IamKind::Account,Some(arn)),
        read_batch::Check::workspace(g,scope,"iam:ViewAccountConsole"),
        read_batch::Check::workspace(g,scope,action),
    ];
    let decisions=read_batch::visibility(g,actor,None,&checks.iter().collect::<Vec<_>>())?;
    let [account,console,tab]=decisions.as_slice()else{
        return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));
    };
    // Keep ordered admission: a later optional read cannot turn the
    // rejection of an earlier gate into success or take precedence.
    require_outcome(*account)?;
    require_outcome(*console)?;
    Ok(*tab)
}

fn objects(g:&Graph,actor:&str,q:&Query,action:&'static str,search:&str,after:Option<&Key>,items:&mut Vec<Value>)->R<Option<Key>>{
    let mut last=None;
    let account=q.account.as_str();
    let ids_for=|owner|match q.tab{
        Tab::Groups=>g.catalog_index.groups_in(owner),
        Tab::Roles=>g.catalog_index.roles_in(owner),
        Tab::Policies=>g.catalog_index.policies_in(owner),
        _=>None,
    };
    let entry_for=|owner:&str,id:&String|{
        let (kind,entry,desckey)=match q.tab{
            Tab::Groups=>(IamKind::Group,g.groups.get(id),"group"),
            Tab::Roles=>(IamKind::Role,g.roles.get(id),"role"),
            Tab::Policies=>(IamKind::Policy,g.policies.get(id).map(|(e,_)|e),"policy"),
            _=>return None,
        };
        let entry=entry?;
        let description=g.descriptions.get(&(desckey.into(),id.clone())).map(String::as_str).unwrap_or("");
        let arn=g.entry_arn(kind,entry);
        let code=g.group_codes.get(id).map(String::as_str).unwrap_or("");
        matches(search,&[&entry.name,id,code,description,arn.as_deref().unwrap_or(""),&g.scopes[owner].name])
            .then_some((entry,description,arn))
    };
    let start_for=|owner:&str|after.filter(|k|k.0==owner).map(|k|k.1.as_str()).unwrap_or("");
    let scopes=std::iter::once(account).chain(g.catalog_index.projects_in(account).into_iter().flatten().map(String::as_str))
        .filter_map(|owner|{
            if after.is_some_and(|k|owner<k.0.as_str())||!g.access(actor,owner){return None;}
            let ids=ids_for(owner)?;
            let child=if owner==account{None}else{Some(g.scopes.get(owner).filter(|s|s.kind=="project"&&s.parent==account)?)};
            // Account/tab admission already succeeded. Search metadata only to
            // establish candidates; a child still needs its Policy list decision.
            if child.is_some()&&!search.is_empty()&&!ids.range::<str,_>((Excluded(start_for(owner)),Unbounded))
                .any(|id|entry_for(owner,id).is_some()){return None;}
            Some((owner,child))
        });
    let scopes=read_batch::windowed_collection_owners(g,actor,None,q.limit,action,scopes);
    let candidates=scopes.flat_map(|owner|read_batch::expand(owner,move|owner|{
        ids_for(owner).into_iter().flat_map(move|ids|ids.range::<str,_>((Excluded(start_for(owner)),Unbounded)))
            .filter_map(move|id|entry_for(owner,id).map(|(entry,description,arn)|Ok((owner,id,entry,description,arn))))
    }));
    for row in candidates{
        let (owner,id,entry,description,arn)=row?;
        if items.len()==q.limit{return Ok(last);}
        let s=&g.scopes[owner];
        items.push(json!({"id":id,"name":entry.name,"arn":arn,"description":description,
            "scope":owner,"scope_name":s.name,"scope_kind":s.kind}));
        last=Some((owner.to_owned(),id.clone()));
    }
    Ok(None)
}

fn users(g:&Graph,actor:&str,q:&Query,search:&str,after:Option<&Key>,items:&mut Vec<Value>)->R<Option<Key>>{
    let account=q.account.as_str();
    let index=&g.workspace_member_index;
    let from=after.map_or("",|k|k.1.as_str());
    // Merge ordered sets so direct and project-only users appear once.
    let mut direct=index.direct.get(account).into_iter().flat_map(|set|set.range::<str,_>((Excluded(from),Unbounded))).peekable();
    let mut extra=index.account_extra.get(account).into_iter().flat_map(|set|set.range::<str,_>((Excluded(from),Unbounded))).peekable();
    let mut projects=BTreeMap::<&str,bool>::new();
    let mut shared=None;
    let mut saw_child_window=false;
    let mut tried_shared=false;
    let mut last=None;
    let prefix=format!("{account}/");
    let mut candidates=std::iter::from_fn(move || match (direct.peek(),extra.peek()){
        (Some(d),Some(e)) if d==e=>{extra.next();direct.next()},
        (Some(d),Some(e)) if d>e=>extra.next(),
        (Some(_),_)=>direct.next(),
        (None,Some(_))=>extra.next(),
        (None,None)=>None,
    }).filter_map(|id|{
        let person=g.users.get(id)?;
        matches(search,&[&person.username,&person.name,id]).then_some((id,person))
    });
    loop {
        let chunk:Vec<_>=candidates.by_ref().take((q.limit-items.len()+1).min(64)).collect();
        if chunk.is_empty(){break;}
        let direct:BTreeSet<_>=chunk.iter().filter_map(|&(id,_)|
            g.members.get(id).is_some_and(|m|m.contains_key(account)).then_some(id)).collect();
        let mut project_candidates=chunk.iter().filter(|(id,_)|!direct.contains(id)).flat_map(|&(id,_)|{
            g.members.get(id).into_iter().flat_map(|m|m.range::<str,_>((Excluded(prefix.as_str()),Unbounded)))
                .take_while(|(p,_)|p.starts_with(&prefix)).map(move |(p,_)|(id,p))
        });
        let mut project=BTreeSet::new();
        loop{
            // Membership edges can be much more numerous than the user page.
            // Bound edge buffering and cache one ListUsers decision per child scope.
            let edges:Vec<_>=project_candidates.by_ref().take(64).collect();
            if edges.is_empty(){break;}
            let missing:BTreeSet<_>=edges.iter().map(|(_,p)|p.as_str())
                .filter(|p|!projects.contains_key(*p)).collect();
            if !missing.is_empty(){
                let children:Vec<_>=missing.iter().copied().filter(|&id|
                    g.scopes.get(id).is_some_and(|s|s.kind=="project"&&s.parent==account&&g.access(actor,id))
                ).collect();
                // Keep the compact initial window for ordinary pages.
                // Sparse pages may need several windows before finding
                // enough users; reuse one proof on the pinned graph there.
                if !children.is_empty(){
                    if saw_child_window&&!tried_shared{
                        tried_shared=true;
                        shared=workspace_project_authority::Authority::shared_account_user_collection(
                            g,actor,account,&children)?;
                    }
                    saw_child_window=true;
                }
                let verdicts=if let Some(authority)=shared.as_ref(){
                    children.iter().map(|&id|authority.visible(&g.scopes[id])).collect()
                }else{
                    workspace_project_authority::Authority::project_collection_window(g,actor,None,"iam:ListUsers",&children)?
                };
                // A denied child list cannot contribute users through its parent.
                for id in missing{projects.insert(id,false);}
                for (project,decision) in children.into_iter().zip(verdicts){
                    projects.insert(project,decision?);
                }
            }
            project.extend(edges.into_iter().filter_map(|(id,p)|
                (projects.get(p.as_str())==Some(&true)).then_some(id)));
        }
        for (id,person) in chunk{
            if !direct.contains(id)&&!project.contains(id){continue;}
            if items.len()==q.limit{return Ok(last);}
            items.push(json!({"id":id,"name":person.name,"username":person.username,"arn":g.user_arn(id),
                "scope_kind":if direct.contains(id){"account"}else{"project"},"disabled":g.account_disabled(id,account)}));
            last=Some((account.to_owned(),id.clone()));
        }
    }
    Ok(None)
}

/// Proof tied to the actor, account and immutable graph of this detail request.
pub(super) struct AccountProjectView<'a>{
    g:&'a Graph,
    actor:&'a str,
    scope:&'a Scope,
}
impl<'a> AccountProjectView<'a>{
    pub(super) fn parts(self)->(&'a Graph,&'a str,&'a Scope){(self.g,self.actor,self.scope)}
}

pub(super) fn page(g:&Graph,actor:&str,q:Query)->R<Value>{
    if !matches!(q.limit,15|30|50)||q.query.len()>256{return Err(bad("分页或搜索参数无效"));}
    let scope=g.scopes.get(&q.account).filter(|s|s.kind=="account").ok_or_else(forbidden)?;
    let action=q.tab.collection_action();
    let tab_decision=admission(g,actor,scope,action)?;
    let account=workspace_context::row(g,scope,true);
    if !matches!(q.tab,Tab::Users){require_outcome(tab_decision)?;}
    if matches!(q.tab,Tab::Projects){
        let mut result=project_page::account_page(AccountProjectView{g,actor,scope},q.query,q.limit,q.cursor)?;
        result["account"]=account;
        return Ok(result);
    }
    let search=q.query.trim().to_lowercase();
    let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(
        &json!(["account_details",actor,q.account,q.tab,search]))
        .map_err(|_|bad("分页参数无效"))?);
    let after=cursor(q.cursor.as_deref(),&context)?;
    let mut items=Vec::with_capacity(q.limit);
    let next=if matches!(q.tab,Tab::Users){
        // The users tab historically validates its cursor before consuming
        // the ListUsers verdict; keep the same externally visible ordering.
        require_outcome(tab_decision)?;
        users(g,actor,&q,&search,after.as_ref(),&mut items)?
    }else{objects(g,actor,&q,action,&search,after.as_ref(),&mut items)?};
    let next_cursor=next.map(|key|serde_json::to_vec(&(&context,key)).map(|bytes|URL_SAFE_NO_PAD.encode(bytes))
        .map_err(|_|bad("分页位置无效"))).transpose()?;
    Ok(json!({"account":account,"revision":g.revision,"items":items,"next_cursor":next_cursor}))
}
