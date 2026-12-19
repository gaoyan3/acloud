//! Read configured project-restricted bindings, never effective permissions.
use super::*;

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case", deny_unknown_fields)]
enum Filter {
    User(String),
    InheritedUser(String),
    Group(String),
    Role(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    scope: String,
    active_role: Option<ActiveRole>,
    #[serde(default)]
    overview: bool,
    filter: Option<Filter>,
    limit: usize,
    cursor: Option<String>,
}

impl Filter {
    fn id(&self) -> &str {
        match self {
            Self::User(id) | Self::InheritedUser(id) | Self::Group(id) | Self::Role(id) => id,
        }
    }
    fn sql(&self,g:&Graph,actor:&str,scope:&Scope) -> String {
        let id = bin(self.id());
        // Keep the indexable ASCII equality and independently require an exact ID.
        match self {
            Self::User(_) => format!(" AND b.subject_kind='user' AND b.subject_id=CONVERT({id} USING ascii) AND BINARY b.subject_id={id}"),
            Self::InheritedUser(user) => {
                if !g.member_scope_for_inspection(actor,user,&scope.id) {
                    return " AND FALSE".into();
                }
                let owners=g.ancestry(&scope.id).into_iter()
                    .filter(|owner|g.member_scope_for_inspection(actor,user,owner))
                    .map(|owner|format!("CONVERT({} USING ascii)",bin(owner)))
                    .collect::<Vec<_>>().join(",");
                // One SQL membership predicate inside the version-pinned read.
                // Restrict the group to its authorized ancestor, never sibling projects.
                format!(" AND b.subject_kind='group' AND EXISTS (
                    SELECT 1 FROM scoped_group_member m JOIN scoped_group gp ON gp.id=m.group_id
                    WHERE m.user_id=CONVERT({id} USING ascii) AND BINARY m.user_id={id}
                      AND m.group_id=b.subject_id AND BINARY m.group_id=BINARY b.subject_id
                      AND gp.owner IN ({owners}))")
            }
            Self::Group(_) => format!(" AND b.subject_kind='group' AND b.subject_id=CONVERT({id} USING ascii) AND BINARY b.subject_id={id}"),
            Self::Role(_) => format!(" AND b.role_id=CONVERT({id} USING ascii) AND BINARY b.role_id={id}"),
        }
    }
}

pub(super) fn page(s: &App, actor: &str, q: Query) -> R<Value> {
    if !(1..=100).contains(&q.limit) || q.filter.as_ref().is_some_and(|f| {
        let id = f.id();
        id.is_empty() || id.len()>200 || !id.is_ascii() || id.chars().any(char::is_control)
    }) {
        return Err(bad("受限授权分页或筛选参数无效"));
    }
    let g = s.live.load_full();
    let scope = g.scopes.get(&q.scope).ok_or_else(forbidden)?;
    if scope.kind!="project" {
        return Err(bad("受限授权只能按单个项目查询"));
    }
    let owner = scope.public_id.as_deref().ok_or_else(forbidden)?;
    let active = q.active_role.as_ref();
    if q.overview && q.filter.is_some() { return Err(bad("授权全览不支持主体筛选")); }
    match q.filter.as_ref() {
        Some(Filter::Role(id)) => {
            let role = g.roles.get(id).filter(|entry| g.can_reference(entry,&scope.id))
                .ok_or_else(forbidden)?;
            let arn = g.entry_arn(IamKind::Role,role).ok_or_else(forbidden)?;
            default_roles::require(&g,actor,&scope.id,"iam:ListRoleSubjects",Some(arn),active)?;
        }
        Some(Filter::InheritedUser(id)) => grant_page::authorize_inherited_restricted(&g,actor,scope,active,id)?,
        Some(Filter::User(id)) => grant_page::authorize_restricted(&g,actor,scope,active,Some(id),None,false)?,
        Some(Filter::Group(id)) => grant_page::authorize_restricted(&g,actor,scope,active,None,Some(id),false)?,
        None => grant_page::authorize_restricted(&g,actor,scope,active,None,None,q.overview)?,
    }
    // Keep direct-binding and overview continuations distinct.
    let key = crate::scoped_policy::fingerprint(json!([
        if q.overview {"restricted-overview"} else {"restricted-bindings"},actor,&q.scope,owner,active.map(|r|[&r.account,&r.role]),q.filter,
    ]).to_string().as_bytes());
    let after = q.cursor.as_deref().map(|raw|decode_cursor(raw,&key,g.revision)).transpose()?;
    let mut condition = format!("b.scope_id=CONVERT({} USING ascii) AND BINARY b.scope_id={} AND b.owner_id={}",
        bin(&q.scope),bin(&q.scope),bin(owner));
    if let Some(filter) = q.filter.as_ref() {
        condition.push_str(&filter.sql(&g,actor,scope));
    }
    if let Some(id) = after {
        condition.push_str(&format!(" AND b.grant_id>{}",bin(&id)));
    }
    let db = Db::open(&s.db)?;
    let (found,mut rows) = db.read_only(|| {
        let found = revision(&db,false)?;
        let mut rows = Vec::new();
        if found!=g.revision { return Ok((found,rows)); }
        each(&db,&format!(
            "SELECT b.grant_id,b.subject_kind,b.subject_id,b.role_id,b.service,b.resource_type,b.mode,
                 (SELECT COUNT(*) FROM scoped_limited_grant_resource r WHERE r.grant_id=b.grant_id)
             FROM scoped_limited_grant b WHERE {condition} ORDER BY b.grant_id LIMIT {}",q.limit+1
        ),|row|{
            let [id,kind,subject,role,service,ty,mode,count]:[String;8]=row.try_into()
                .map_err(|_|"restricted binding row shape")?;
            let count=count.parse::<usize>().map_err(|_|"invalid binding resource count")?;
            rows.push((id,json!({"scope":q.scope,"subject_kind":kind,"subject":subject,
                "role":role,"service":service,"resource_type":ty,"mode":mode,"resource_count":count})));
            Ok(())
        })?;
        Ok((found,rows))
    })?;
    if found!=g.revision || s.live.load().revision!=g.revision { return Err(conflict()); }
    let more = rows.len()>q.limit;
    if more { rows.pop(); }
    let next_cursor = if more { rows.last().map(|(id,_)|
        URL_SAFE_NO_PAD.encode(json!([key,g.revision,id]).to_string())) } else { None };
    Ok(json!({"revision":g.revision,"items":rows.into_iter().map(|(_,v)|v).collect::<Vec<_>>(),
        "next_cursor":next_cursor}))
}

fn decode_cursor(raw:&str,key:&str,revision:u64)->R<String>{
    let invalid=||bad("无效的受限授权分页位置");
    if raw.len()>256{return Err(invalid());}
    let data=URL_SAFE_NO_PAD.decode(raw).map_err(|_|invalid())?;
    let (checked,rev,id):(String,u64,String)=serde_json::from_slice(&data).map_err(|_|invalid())?;
    if checked!=key || id.len()!=32 ||
        !id.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')) {return Err(invalid());}
    if revision!=rev{return Err(conflict());}
    Ok(id)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Detail {
    scope:String,
    subject_kind:String,
    subject:String,
    role:String,
    expected_revision:u64,
    active_role:Option<ActiveRole>,
    #[serde(default)]
    overview:bool,
}

pub(super) async fn detail(s:&Arc<App>,actor:String,q:Detail)->R<Value>{
    let g=s.live.load_full();
    let worker=s.clone();
    let snapshot=g.clone();
    let (revision,scope,owner,total,visible)=blocking_with_policy_entry(move||->R<_>{
        let g=&snapshot;
        let project=g.scopes.get(&q.scope).filter(|scope|scope.kind=="project").ok_or_else(forbidden)?;
        let active=q.active_role.as_ref();
        match q.subject_kind.as_str(){
            "user"=>grant_page::authorize_restricted(g,&actor,project,active,Some(&q.subject),None,q.overview)?,
            "group"=>grant_page::authorize_restricted(g,&actor,project,active,None,Some(&q.subject),q.overview)?,
            _=>return Err(bad("无效的受限授权主体")),
        }
        if q.expected_revision!=g.revision{return Err(conflict());}
        let owner=project.public_id.as_ref().ok_or_else(forbidden)?;
        let row=g.limited.configured_binding(&q.subject_kind,&q.subject,&q.scope,&q.role,data_scope::TargetKind::DnsZone)
            .ok_or_else(not_found)?;
        let configured=row.resources.iter().map(|id|format!("{id:032x}")).collect::<Vec<_>>();
        let count=configured.len();
        let visible=dns_scope_plan::visible_grant_targets(g,&actor,project,active,configured)?;
        ensure_current(&worker,g.revision)?;
        Ok((g.revision,q.scope,owner.to_owned(),count,visible))
    }).await.map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"受限授权明细暂不可用"))??;
    let entries=s.lifecycle.dns_names(&scope,&owner,&visible).await?;
    let worker=s.clone();
    tokio::task::spawn_blocking(move||ensure_current(&worker,revision)).await
        .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"受限授权明细暂不可用"))??;
    Ok(json!({"revision":revision,"scope":scope,"resource_count":total,
        "unavailable_count":total.checked_sub(entries.len()).ok_or_else(conflict)?,"items":entries}))
}

pub(super) fn ensure_current(s:&App,expected:u64)->R<()>{
    let db=Db::open(&s.db)?;
    if revision(&db,false)?!=expected||s.live.load().revision!=expected{return Err(conflict());}
    Ok(())
}
