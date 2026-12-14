//! Authorized keyset pages for role and policy metadata in the scoped console.
use super::*;
use std::ops::Bound::{Excluded, Included, Unbounded};

type ByOwner = BTreeMap<String,BTreeSet<String>>;

#[derive(Default)]
pub(super) struct Index {
    roles: ByOwner,
    policies: ByOwner,
    groups: ByOwner,
    children: ByOwner,
}
impl Index {
    pub(super) fn build(scopes:&BTreeMap<String,Scope>,roles:&BTreeMap<String,Entry>,
                        policies:&BTreeMap<String,(Entry,String)>,groups:&BTreeMap<String,Entry>)->Self{
        let mut out=Self::default();
        for r in roles.values(){out.roles.entry(r.owner.clone()).or_default().insert(r.id.clone());}
        for g in groups.values(){out.groups.entry(g.owner.clone()).or_default().insert(g.id.clone());}
        for (p,_) in policies.values(){out.policies.entry(p.owner.clone()).or_default().insert(p.id.clone());}
        for s in scopes.values().filter(|s|s.kind=="project"){
            out.children.entry(s.parent.clone()).or_default().insert(s.id.clone());
        }
        out
    }

    pub(super) fn role_owners(&self)->&BTreeMap<String,BTreeSet<String>>{&self.roles}
    pub(super) fn policy_owners(&self)->&BTreeMap<String,BTreeSet<String>>{&self.policies}

    pub(super) fn roles_in(&self,owner:&str)->Option<&BTreeSet<String>>{self.roles.get(owner)}
    pub(super) fn policies_in(&self,owner:&str)->Option<&BTreeSet<String>>{self.policies.get(owner)}
    pub(super) fn groups_in(&self,owner:&str)->Option<&BTreeSet<String>>{self.groups.get(owner)}
    pub(super) fn projects_in(&self,owner:&str)->Option<&BTreeSet<String>>{self.children.get(owner)}

    fn entries(&self,kind:Kind)->&ByOwner {
        match kind {Kind::Role=>&self.roles,Kind::Policy=>&self.policies}
    }
}

#[derive(Clone,Copy,Deserialize,Serialize)]
#[serde(rename_all="snake_case")]
enum Kind { Role, Policy }
impl Kind {
    fn list(self)->&'static str { match self {Self::Role=>"iam:ListRoles",Self::Policy=>"iam:ListPolicies"} }
    fn iam(self)->IamKind {match self {Self::Role=>IamKind::Role,Self::Policy=>IamKind::Policy}}
    fn find<'a>(self,g:&'a Graph,id:&str)->Option<&'a Entry>{match self{
        Self::Role=>g.roles.get(id), Self::Policy=>g.policies.get(id).map(|(entry,_)|entry),
    }}
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Workspace {
    scope: String,
    #[serde(default)]
    all_projects: bool,
    active_role: Option<ActiveRole>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    workspace: Workspace,
    kind: Kind,
    #[serde(default)]
    search: String,
    limit: usize,
    cursor: Option<String>,
    /// An optional role selects its attached policies at the authorized view.
    linked_role: Option<String>,
    exclude_linked_role: Option<String>,
    view: Option<String>,
    #[serde(default)]
    assignable: bool,
    #[serde(default)]
    project_only: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ItemQuery {
    workspace: Workspace,
    kind: Kind,
    id: String,
    view: Option<String>,
}

fn workspace(g:&Graph,actor:&str,q:&Workspace,project_only:bool)->R<bool>{
    let s=g.scopes.get(&q.scope).ok_or_else(forbidden)?;
    if q.all_projects&&s.kind!="account"{return Err(bad("全部项目筛选仅适用于账号"));}
    if project_only&&s.kind!="project"{return Err(bad("仅项目自有对象筛选需要项目范围"));}
    if let Some(role)=q.active_role.as_ref(){g.selected_at(actor,role,&q.scope)?;}
    if g.access(actor,&q.scope){
        let active=if project_only{q.active_role.as_ref()}else{None};
        if active.is_none(){
            read_batch::require_directory_workspace(g,actor,s)?;
            return Ok(true);
        }
        let kind=match s.kind.as_str(){"project"=>Some(IamKind::Project),"account"=>Some(IamKind::Account),_=>None};
        if let Some(k)=kind{
            if !g.iam_read_checked(actor,&q.scope,active,k,g.scope_arn(s).as_deref())?{return Err(forbidden());}
        }
        default_roles::require(g,actor,&q.scope,"iam:ListWorkspace",None,active)?;
        return Ok(true);
    }
    if q.all_projects&&g.account_visible(actor,&q.scope){
        let candidates=g.catalog_index.children.get(&q.scope).into_iter().flatten().filter_map(|id|{
            let p=g.scopes.get(id).filter(|p|g.access(actor,&p.id))?;
            Some(Ok(((),read_batch::Check::workspace(g,p,"iam:ListWorkspace"))))
        });
        if read_batch::rows(g,actor,None,15,candidates).next().transpose()?.is_some(){return Ok(false);}
    }
    Err(forbidden())
}

fn project_gate(g:&Graph,actor:&str,q:&Workspace,scope:&str)->R<bool>{
    let Some(p)=g.scopes.get(scope).filter(|p|p.kind=="project"&&p.parent==q.scope) else{return Ok(false);};
    if !q.all_projects||!g.iam_read_checked(actor,scope,q.active_role.as_ref(),IamKind::Project,g.scope_arn(p).as_deref())?{
        return Ok(false);
    }
    match default_roles::require(g,actor,scope,"iam:ListWorkspace",None,None){
        Ok(())=>Ok(true),
        Err(Fault(StatusCode::FORBIDDEN|StatusCode::NOT_FOUND,_))=>Ok(false),
        Err(e)=>Err(e),
    }
}

fn readable(g:&Graph,actor:&str,q:&Workspace,kind:Kind,view:&str,entry:&Entry)->R<bool>{
    if !g.can_reference(entry,view){return Ok(false);}
    g.iam_entry_refs_read_checked(actor,view,q.active_role.as_ref(),kind.iam(),entry)
}

fn summary(g:&Graph,kind:Kind,e:&Entry,view:&str)->Value{
    let ty=match kind{Kind::Role=>"role",Kind::Policy=>"policy"};
    let description=g.descriptions.get(&(ty.to_owned(),e.id.clone())).map_or("",String::as_str);
    json!({"id":e.id,"arn":g.entry_arn(kind.iam(),e),"owner":e.owner,"view":view,"ownership":g.ownership(&e.owner),
        "name":e.name,"metadata_protected":false,"description":description,"reusable":e.reusable})
}
fn matches(search:&str,e:&Entry)->bool{
    search.is_empty()||e.name.to_lowercase().contains(search)||e.id.to_ascii_lowercase().contains(search)
}

type Key=(String,String,String);
fn context(actor:&str,q:&Query,search:&str)->R<String>{
    let role=q.workspace.active_role.as_ref().map(|x|[&x.account,&x.role]);
    let mut params=vec![json!(actor),json!(q.workspace.scope),json!(q.workspace.all_projects),json!(q.kind),
        json!(search),json!(&q.linked_role),json!(&q.view),json!(q.assignable),json!(role)];
    if q.project_only{params.push(json!("project_only"));}
    if let Some(id)=&q.exclude_linked_role{params.push(json!(["exclude_linked_role",id]));}
    Ok(crate::scoped_policy::fingerprint(&serde_json::to_vec(&params).map_err(|_|bad("分页参数无效"))?))
}
fn decode(raw:&str,context:&str)->R<Key>{
    if raw.len()>4096{return Err(bad("分页位置无效"));}
    let buf=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
    let (key_context,key):(String,Key)=serde_json::from_slice(&buf).map_err(|_|bad("分页位置无效"))?;
    if key_context!=context{return Err(bad("分页位置无效"));}
    Ok(key)
}
fn encode(context:&str,key:&Key)->R<String>{
    Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(context,key)).map_err(|_|bad("分页位置无效"))?))
}

#[derive(Clone,Copy)]
struct Scan<'a>{
    g:&'a Graph, kind:Kind, term:&'a str, assignable:bool, excluded:Option<&'a BTreeSet<String>>,
}
type Candidate<'a>=(&'a str,&'a str,&'a String,&'a Entry);
impl<'a> Scan<'a>{
    fn candidates(self,view:&'a str,owner:&'a str,ids:&'a BTreeSet<String>,after:&str)->impl Iterator<Item=R<Candidate<'a>>>+'a + use<'a>{
        ids.range::<str,_>((Excluded(after),Unbounded)).filter_map(move|id|{
            let e=self.kind.find(self.g,id)?;
            if self.assignable&&(self.excluded.is_some_and(|links|links.contains(id))){return None;}
            if !matches(self.term,e)||!self.g.can_reference(e,view){return None;}
            Some(Ok((view,owner,id,e)))
        })
    }
}

pub(super) fn page(g:&Graph,actor:&str,q:Query)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.search.len()>256
        ||q.view.is_some()&&q.linked_role.is_none()
        ||q.linked_role.is_some()&&!matches!(q.kind,Kind::Policy)
        ||q.assignable&&(!matches!(q.kind,Kind::Policy)||q.linked_role.is_some())
        ||q.exclude_linked_role.is_some()&&(!q.assignable||q.workspace.all_projects)
        ||q.project_only&&(q.linked_role.is_some()||q.assignable){
        return Err(bad("列表参数无效"));
    }
    let search=q.search.trim().to_lowercase();
    let context=context(actor,&q,&search)?;
    let key=q.cursor.as_deref().map(|s|decode(s,&context)).transpose()?;
    let scope=q.workspace.scope.as_str();
    if let Some(role_id)=q.linked_role.as_deref(){
        return linked_policies(g,actor,&q,&search,&context,key.as_ref(),role_id);
    }
    let listing=!q.assignable;
    let local=if listing{
        let base=g.scopes.get(scope).ok_or_else(forbidden)?;
        if q.workspace.all_projects&&base.kind!="account"{return Err(bad("全部项目筛选仅适用于账号"));}
        if q.project_only&&base.kind!="project"{return Err(bad("仅项目自有对象筛选需要项目范围"));}
        let active=q.workspace.active_role.as_ref();
        if let Some(role)=active{g.selected_at(actor,role,scope)?;}
        let local=read_batch::collection_scope(g,actor,active,base,q.kind.list())?;
        if !local&&(!q.workspace.all_projects||!g.account_visible(actor,scope)){return Err(forbidden());}
        local
    }else{workspace(g,actor,&q.workspace,q.project_only)?};
    let excluded=if let Some(id)=q.exclude_linked_role.as_ref(){
        let role=g.roles.get(id).filter(|r|r.owner==scope).ok_or_else(forbidden)?;
        authorized_item_view(g,actor,&q.workspace,local,Some(scope),role,Kind::Role)?;
        g.role_policies.get(id)
    }else{None};
    let mut items=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut more=false;

    let bounds=key.as_ref();
    let kind=q.kind;
    let active=q.workspace.active_role.as_ref();
    let scan=Scan{g,kind,term:&search,assignable:q.assignable,excluded};
    let project_only=q.project_only;
    let list:Box<dyn Iterator<Item=R<_>>+'_>={
        let local_view=local.then_some(scope).filter(|v|bounds.is_none_or(|key|*v>=key.0.as_str()));
        let children=g.catalog_index.children.get(scope).into_iter().flatten().filter_map(|id|{
            let id=id.as_str();
            if !q.workspace.all_projects||(!listing||local)&&(bounds.is_some_and(|key|id<key.0.as_str())
                ||!g.catalog_index.entries(kind).contains_key(id))||!g.access(actor,id){return None;}
            if listing&&active.is_some_and(|role|g.selected_at(actor,role,id).is_err()){return None;}
            let p=g.scopes.get(id).filter(|p|p.kind=="project"&&p.parent==scope)?;
            Some((id,Some(p)))
        });
        let projects:Box<dyn Iterator<Item=R<&str>>>=if listing{
            let mut rows=read_batch::collection_owners(g,actor,active,q.limit,kind.list(),children).peekable();
            if !local{
                match rows.peek(){None=>return Err(forbidden()),Some(Err(error))=>return Err(Fault(error.0,error.1)),_=>()}
            }
            Box::new(rows.filter(|r|r.as_ref().map_or(true,|id|bounds.is_none_or(|k|*id>=k.0.as_str()))))
        }else{Box::new(read_batch::project_owners(g,actor,active,q.limit,children))};
        let views=local_view.into_iter().map(Ok).chain(projects);
        Box::new(views.flat_map(move|view|read_batch::expand(view,move|view|{
            let owners=if view==scope&&!project_only{g.ancestry(view).into_iter().collect()}else{BTreeSet::from([view])};
            owners.into_iter().filter_map(move|owner|{
                if bounds.is_some_and(|k|view==k.0&&owner<k.1.as_str()){return None;}
                let ids=g.catalog_index.entries(kind).get(owner)?;
                let after=bounds.filter(|k|view==k.0&&owner==k.1).map_or("",|k|k.2.as_str());
                Some((view,owner,ids,after))
            }).flat_map(move|(view,owner,ids,after)|scan.candidates(view,owner,ids,after))
        })))
    };
    // Mutation candidates retain individual policy visibility checks.
    let admitted:Box<dyn Iterator<Item=R<_>>+'_>=if listing{
        list
    }else{Box::new(read_batch::rows(g,actor,active,q.limit,list.map(|row|row.map(|entry|
        (entry,read_batch::Check::entry(g,entry.0,kind.iam(),entry.3))))))};
    for row in admitted{
        let (view,owner,id,e)=row?;
        if items.len()==q.limit{more=true;break;}
        items.push(summary(g,kind,e,view));
        last=Some((view.to_owned(),owner.to_owned(),id.to_owned()));
    }
    let next_cursor=if more{last.as_ref().map(|key|encode(&context,key)).transpose()?}else{None};
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next_cursor}))
}

/// The related-policy table is a list, not the mutation picker. Prove the
/// exact parent role, then ListPolicies for its requested view. Policy
/// documents still require GetPolicy at the separate detail endpoint.
fn linked_policies(g:&Graph,actor:&str,q:&Query,search:&str,context:&str,key:Option<&Key>,role_id:&str)->R<Value>{
    let role=g.roles.get(role_id).ok_or_else(forbidden)?;
    let view=authorized_detail_view(g,actor,&q.workspace,q.view.as_deref(),role,Kind::Role)?;
    let scope=g.scopes.get(view).ok_or_else(forbidden)?;
    let active=q.workspace.active_role.as_ref();
    if !read_batch::collection_scope(g,actor,active,scope,Kind::Policy.list())?{
        return Err(forbidden());
    }
    let scan=Scan{g,kind:Kind::Policy,term:search,assignable:false,excluded:None};
    let after=key.map_or("",|key|key.2.as_str());
    let mut visible=g.role_policies.get(role_id).into_iter()
        .flat_map(|links|scan.candidates(view,"",links,after));
    let mut items=Vec::with_capacity(q.limit);
    let mut last=None;
    for row in visible.by_ref().take(q.limit){
        let (_,owner,id,entry)=row?;
        items.push(summary(g,Kind::Policy,entry,view));
        last=Some((view.to_owned(),owner.to_owned(),id.to_owned()));
    }
    let next_cursor=if visible.next().transpose()?.is_some(){
        last.as_ref().map(|key|encode(context,key)).transpose()?
    }else{None};
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next_cursor}))
}

fn requested_item_view<'a>(g:&Graph,q:&'a Workspace,view:Option<&'a str>,entry:&'a Entry)->&'a str{
    view.unwrap_or_else(||if q.all_projects&&g.scopes.get(&entry.owner).is_some_and(|p|p.parent==q.scope){
        &entry.owner
    }else{&q.scope})
}

fn authorized_item_view<'a>(g:&Graph,actor:&str,q:&'a Workspace,local:bool,view:Option<&'a str>,
                            entry:&'a Entry,kind:Kind)->R<&'a str>{
    let scope=q.scope.as_str();
    let view=requested_item_view(g,q,view,entry);
    if !((view==scope&&local)||(view!=scope&&project_gate(g,actor,q,view)?))
        || !readable(g,actor,q,kind,view,entry)?{
        return Err(forbidden());
    }
    Ok(view)
}

fn authorized_detail_view<'a>(g:&Graph,actor:&str,ws:&'a Workspace,requested:Option<&'a str>,
                              entry:&'a Entry,kind:Kind)->R<&'a str>{
    let base=g.scopes.get(&ws.scope).ok_or_else(forbidden)?;
    if ws.all_projects&&base.kind!="account"{return Err(bad("全部项目筛选仅适用于账号"));}
    let active=ws.active_role.as_ref();
    if let Some(role)=active{g.selected_at(actor,role,&base.id)?;}
    let view=requested_item_view(g,ws,requested,entry);
    if !g.can_reference(entry,view){return Err(forbidden());}

    // Retain the workspace identity boundary, but never require permission
    // to enumerate a workspace or unrelated projects to read a known item.
    if g.access(actor,&base.id){
        let metadata=match base.kind.as_str(){
            "account"=>Some(IamKind::Account),"project"=>Some(IamKind::Project),_=>None,
        };
        if let Some(kind)=metadata{
            if !g.iam_read_checked(actor,&base.id,None,kind,g.scope_arn(base).as_deref())?{return Err(forbidden());}
        }
    }else if view==base.id||!ws.all_projects||!g.account_visible(actor,&base.id){
        return Err(forbidden());
    }
    if view!=base.id{
        let child=g.scopes.get(view).filter(|p|ws.all_projects&&p.kind=="project"&&p.parent==base.id)
            .ok_or_else(forbidden)?;
        if let Some(role)=active{g.selected_at(actor,role,view)?;}
        if !g.iam_read_checked(actor,view,active,IamKind::Project,g.scope_arn(child).as_deref())?{return Err(forbidden());}
    }
    if !g.iam_entry_refs_read_checked(actor,view,active,kind.iam(),entry)?{return Err(forbidden());}
    Ok(view)
}

pub(super) fn item(g:&Graph,actor:&str,q:ItemQuery)->R<Value>{
    let entry=q.kind.find(g,&q.id).ok_or_else(forbidden)?;
    let view=authorized_detail_view(g,actor,&q.workspace,q.view.as_deref(),entry,q.kind)?;
    let mut result=summary(g,q.kind,entry,view);
    // Managed policy and role templates share their id; the grant-level
    // constraint is distinct from template ownership or the requested view.
    if matches!(q.kind,Kind::Policy){result["document"]=json!(g.policies[&q.id].1);}
    Ok(json!({"revision":g.revision,"item":result}))
}


#[derive(Clone,Copy,Deserialize,Serialize)]
#[serde(rename_all="snake_case")]
enum Relation { Users, Groups, Roles }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RelationQuery {
    workspace: Workspace, kind: Kind, id:String, view:Option<String>, relation:Relation,
    #[serde(default)]
    query:String,
    limit:usize, cursor:Option<String>,
}

fn relation_gate(result:R<()>)->R<bool>{
    match result{
        Ok(())=>Ok(true),
        Err(Fault(StatusCode::FORBIDDEN|StatusCode::NOT_FOUND,_))=>Ok(false),
        Err(e)=>Err(e),
    }
}

// Require an exact role-subject permission, independently of workspace management. An explicit denial of an
// earlier gate omits the scope without consulting the later prerequisites.
fn relation_subject_scopes<'a>(
    g:&'a Graph,actor:&str,active:Option<&ActiveRole>,role:&Entry,
    scopes:impl Iterator<Item=&'a Scope>,users:bool,
)->R<BTreeSet<&'a str>>{
    let mut targets:Vec<_>=scopes.filter(|s|g.access(actor,&s.id)
        && active.is_none_or(|a|g.selected_at(actor,a,&s.id).is_ok())).collect();
    let role_arn=g.entry_arn(IamKind::Role,role).ok_or_else(forbidden)?;
    for action in ["iam:ListRoleSubjects","iam:ListRoleGrants","iam:ListUsers"]{
        if targets.is_empty() || (action=="iam:ListUsers"&&!users){break;}
        let checks:Vec<_>=targets.iter().map(|scope|if action=="iam:ListRoleSubjects"{
            read_batch::Check::target(&scope.id,action,Some(role_arn.clone()))
        }else{read_batch::Check::workspace(g,scope,action)}).collect();
        let verdicts=read_batch::visibility(g,actor,active,&checks.iter().collect::<Vec<_>>())?;
        targets=targets.into_iter().zip(verdicts).filter_map(|(target,verdict)|match verdict{
            Decision::Allow=>Some(Ok(target)),
            Decision::ExplicitDeny|Decision::ImplicitDeny=>None,
            _=>Some(Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定"))),
        }).collect::<R<Vec<_>>>()?;
    }
    if targets.is_empty(){return Ok(BTreeSet::new());}
    let checks:Vec<_>=targets.iter().map(|scope|read_batch::Check::entry(g,&scope.id,IamKind::Role,role)).collect();
    let verdicts=read_batch::visibility(g,actor,active,&checks.iter().collect::<Vec<_>>())?;
    targets.into_iter().zip(verdicts).filter_map(|(scope,verdict)|match verdict{
        Decision::Allow=>Some(Ok(scope.id.as_str())),
        Decision::ExplicitDeny|Decision::ImplicitDeny=>None,
        _=>Some(Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定"))),
    }).collect()
}

pub(super) fn relations(g:&Graph,actor:&str,q:RelationQuery)->R<Value>{
    if !(1..=100).contains(&q.limit)||q.query.len()>256||q.id.is_empty()||q.id.len()>256
        ||!matches!((q.kind,q.relation),(Kind::Role,Relation::Users|Relation::Groups)|(Kind::Policy,Relation::Roles)){
        return Err(bad("关联分页参数无效"));
    }
    let entry=q.kind.find(g,&q.id).ok_or_else(forbidden)?;
    let view=if matches!(q.relation,Relation::Roles){
        authorized_detail_view(g,actor,&q.workspace,q.view.as_deref(),entry,q.kind)?
    }else{
        let local=workspace(g,actor,&q.workspace,false)?;
        authorized_item_view(g,actor,&q.workspace,local,q.view.as_deref(),entry,q.kind)?
    };
    let active=q.workspace.active_role.as_ref();
    let search=q.query.trim().to_lowercase();
    let context=crate::scoped_policy::fingerprint(&serde_json::to_vec(&json!([
        actor,&q.workspace.scope,q.workspace.all_projects,active.map(|a|[&a.account,&a.role]),&q.id,q.kind,view,q.relation,&search
    ])).map_err(|_|bad("关联分页参数无效"))?);
    let after=q.cursor.as_deref().map(|raw|->R<(bool,String,String)>{
        if raw.len()>4096{return Err(bad("分页位置无效"));}
        let payload=URL_SAFE_NO_PAD.decode(raw).map_err(|_|bad("分页位置无效"))?;
        let (hash,key):(String,(bool,String,String))=serde_json::from_slice(&payload).map_err(|_|bad("分页位置无效"))?;
        if hash!=context{return Err(bad("分页位置无效"));}
        Ok(key)
    }).transpose()?.unwrap_or_default();
    let search_matches=|name:&str,id:&str,arn:Option<&str>,scope:&str|
        search.is_empty()||[name,id,arn.unwrap_or(""),scope].iter()
            .any(|text|text.to_lowercase().contains(&search));
    let mut items=Vec::with_capacity(q.limit);
    let mut last=None;
    let mut more=false;
    match q.relation{
        Relation::Roles=>{
            let scope=g.scopes.get(view).ok_or_else(forbidden)?;
            let local=read_batch::collection_scope(g,actor,active,scope,Kind::Role.list())?;
            let include_children=q.workspace.all_projects&&scope.kind=="account"&&view==q.workspace.scope;
            if !local&&!include_children{return Err(forbidden());}
            let mut owner_gates=BTreeMap::new();
            if !local{
                // Establish whether any child list is allowed even when the
                // current search or cursor has no candidates in that child.
                let children=g.catalog_index.children.get(view).into_iter().flatten()
                    .filter_map(|id|g.scopes.get(id).filter(|p|p.kind=="project"&&p.parent==view))
                    .filter(|p|g.access(actor,&p.id)&&active.is_none_or(|r|g.selected_at(actor,r,&p.id).is_ok()))
                    .map(|p|(p.id.as_str(),Some(p)));
                let mut any=false;
                for id in read_batch::collection_owners(g,actor,active,q.limit,Kind::Role.list(),children){
                    owner_gates.insert(id?,true);
                    any=true;
                }
                if !any{return Err(forbidden());}
            }
            let mut candidates=g.entitlements_index.roles_of(&q.id).into_iter()
                .flat_map(|ids|ids.range::<str,_>((Excluded(after.2.as_str()),Unbounded)))
                .filter_map(|id|{
                    let role=g.roles.get(id)?;
                    let owner=&g.scopes[&role.owner];
                    let child=if g.can_reference(role,view){
                            if !local{return None;}
                            None
                        }else if include_children&&owner.kind=="project"&&owner.parent==view
                            &&g.access(actor,&owner.id)&&active.is_none_or(|r|g.selected_at(actor,r,&owner.id).is_ok()){
                            Some(owner)
                        }
                        else{return None;};
                    let arn=g.entry_arn(IamKind::Role,role);
                    search_matches(&role.name,id,arn.as_deref(),&owner.name).then_some((id,role,owner,arn,child))
                });
            // Cache the list gate per distinct project in this request.
            let mut empty_stripe=false;
            'stripes:loop{
                let previous=items.len();
                let width=(q.limit-previous+1).clamp(if empty_stripe{16}else{4},64);
                let stripe:Vec<_>=candidates.by_ref().take(width).collect();
                if stripe.is_empty(){break;}
                let missing:BTreeSet<_>=stripe.iter().filter_map(|(_,_,_,_,child)|child.map(|p|p.id.as_str()))
                    .filter(|id|local&&!owner_gates.contains_key(id)).collect();
                if !missing.is_empty(){
                    let allowed=read_batch::collection_owners(g,actor,active,width,Kind::Role.list(),missing.iter()
                        .map(|&id|(id,Some(&g.scopes[id])))).collect::<R<BTreeSet<_>>>()?;
                    owner_gates.extend(missing.iter().map(|&id|(id,allowed.contains(id))));
                }
                for (id,role,owner,arn,_) in stripe.into_iter().filter(|(_,_,_,_,child)|
                    child.is_none_or(|p|owner_gates.get(p.id.as_str())==Some(&true))){
                    if items.len()==q.limit{more=true;break 'stripes;}
                    last=Some((false,String::new(),id.clone()));
                    items.push(json!({"id":id,"name":role.name,"arn":arn,"scope":owner.id,"scope_name":owner.name}));
                }
                empty_stripe=items.len()==previous;
            }
        }
        relation=>{
            let wanted=if matches!(relation,Relation::Users){"user"}else{"group"};
            let role_arn=g.entry_arn(IamKind::Role,entry).ok_or_else(forbidden)?;
            if !(relation_gate(default_roles::require(g,actor,view,"iam:ListRoleSubjects",Some(role_arn),active))?
                &&relation_gate(default_roles::require(g,actor,view,"iam:ListRoleGrants",None,active))?
                &&(wanted!="user"||relation_gate(default_roles::require(g,actor,view,"iam:ListUsers",None,active))?)){
                return Err(forbidden());
            }
            let mut scopes=[
                (false,g.entitlements_index.subjects_of(&q.id),&g.grant_order),
                (true,g.entitlements_index.wildcard_subjects_of(&q.id),&g.wildcard_order),
            ].into_iter().filter(|(all,_,_)|!after.0||*all).flat_map(|(all,index,order)|{
                let start=if all==after.0{after.1.as_str()}else{""};
                index.into_iter().flat_map(move |by_scope|by_scope.range::<str,_>((Included(start),Unbounded)))
                    .map(move |(scope,offsets)|(all,order,scope,offsets))
            }).filter_map(|(all,order,scope,offsets)|{
                    let target=g.scopes.get(scope)?;
                    let in_view=scope==view||g.contains(scope,view)
                        ||(g.scopes[view].kind=="account"&&target.parent==view&&q.workspace.all_projects);
                    if !in_view||!g.can_reference(entry,scope){return None;}
                    let rows=&order[scope];
                    let after_id=if all==after.0&&scope==&after.1{after.2.as_str()}else{""};
                    let start=offsets.partition_point(|i|{let (kind,id,_)=&rows[*i];
                        (kind.as_str(),id.as_str())<=(wanted,after_id)});
                    let first=offsets.get(start)?;
                    (rows[*first].0==wanted).then_some((target,rows,&offsets[start..],all))
                }).peekable();
            let mut empty_stripe=false;
            let mut scope_gates=BTreeMap::new();
            'scopes:loop{
                let previous=items.len();
                let width=(q.limit-previous+1).clamp(if empty_stripe{16}else{4},64);
                // Do not prefetch unrelated projects for a page already
                // satisfied by a dense account or single-project scope.
                let count=if scopes.peek().is_some_and(|(s,rows,offsets,_)|s.id==view
                    ||offsets.get(width-1).is_some_and(|i|rows[*i].0==wanted)){1}else{width};
                let stripe:Vec<_>=scopes.by_ref().take(count).collect();
                if stripe.is_empty(){break;}
                let missing:BTreeSet<_>=stripe.iter().map(|(target,_,_,_)|target.id.as_str())
                    .filter(|id|*id!=view&&!scope_gates.contains_key(id)).collect();
                let permitted=relation_subject_scopes(g,actor,active,entry,
                    missing.iter().map(|&id|&g.scopes[id]),wanted=="user")?;
                scope_gates.extend(missing.into_iter().map(|id|(id,permitted.contains(id))));
                // The collection is authorized above. An individual subject's
                // Get permission is for its detail, not for membership rows.
                let candidates=stripe.into_iter().filter(|(target,_,_,_)|target.id==view
                    ||scope_gates.get(target.id.as_str())==Some(&true))
                    .flat_map(|(target,rows,offsets,all)|{
                        let search_matches=&search_matches;
                        let search=&search;
                        offsets.iter().map(|i|&rows[*i]).take_while(move |(kind,_,_)|kind==wanted)
                            .filter_map(move |(_,id,_)| {
                                let (name,arn)=if wanted=="group"{
                                    let group=g.groups.get(id)?;
                                    let arn=g.entry_arn(IamKind::Group,group);
                                    if !search_matches(&group.name,id,arn.as_deref(),&target.name)
                                        ||!g.access(actor,&group.owner){return None;}
                                    (group.name.as_str(),arn)
                                }else{
                                    let user=g.users.get(id)?;
                                    let arn=g.user_arn(id);
                                    if !(search_matches(&user.name,id,arn.as_deref(),&target.name)||user.username.to_lowercase().contains(search)){
                                        return None;
                                    }
                                    (user.name.as_str(),arn)
                                };
                                Some((target,id,name,arn,all))
                            })
                    });
                for (target,id,name,arn,all) in candidates{
                    if items.len()==q.limit{more=true;break 'scopes;}
                    last=Some((all,target.id.clone(),id.clone()));
                    let mut row=json!({"id":id,"name":name,"arn":arn,"scope":target.id,"scope_name":target.name,"all_projects":all});
                    if wanted=="group"{
                        if let Some(owner)=g.groups.get(id).and_then(|group|g.scopes.get(&group.owner)){
                            row["owner_kind"]=json!(owner.kind);
                            row["owner_name"]=json!(owner.name);
                        }
                    }
                    items.push(row);
                }
                empty_stripe=items.len()==previous;
            }
        }
    }
    if matches!(q.relation,Relation::Users|Relation::Groups){
        let bindings=items.iter().map(|row|Ok((row["scope"].as_str().ok_or_else(not_found)?,
            entry.id.as_str(),row["all_projects"]==true))).collect::<R<Vec<_>>>()?;
        let allowed=default_roles::revoke_permissions(g,actor,active,bindings.iter().copied())?;
        let values=bindings.iter().map(|key|allowed[key]).collect::<Vec<_>>();
        for (row,value) in items.iter_mut().zip(values){row["can_revoke"]=json!(value);}
    }
    let next_cursor=if more{Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&context,last.unwrap()))
        .map_err(|_|bad("关联分页参数无效"))?))}else{None};
    Ok(json!({"revision":g.revision,"items":items,"next_cursor":next_cursor}))
}
