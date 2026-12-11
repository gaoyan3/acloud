//! Durable, exact-workspace history for explicit binding APIs.
//! Deliberately does not infer legacy history from overloaded audit target strings.
use super::*;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all="snake_case")]
pub(super) enum Operation { Grant, Revoke }
impl Operation {
    fn label(self)->&'static str{
        match self{Self::Grant=>"grant",Self::Revoke=>"revoke"}
    }
}

fn scope_number<'a>(g:&'a Graph,scope:&str)->R<&'a str>{
    let s=g.scopes.get(scope).ok_or_else(forbidden)?;
    if s.kind=="system"{Ok("system")}else{s.public_id.as_deref().ok_or_else(forbidden)}
}

pub(super) fn record(db:&Db,g:&Graph,actor:&str,operation:Operation,kind:&str,subject:&str,role:&str,scopes:&[&str])->R<()>{
    record_inner(db,g,actor,operation,kind,subject,role,scopes,false)
}
pub(super) fn record_project_wildcard(db:&Db,g:&Graph,actor:&str,operation:Operation,kind:&str,subject:&str,role:&str,account:&str)->R<()>{
    record_inner(db,g,actor,operation,kind,subject,role,&[account],true)
}
fn record_inner(db:&Db,g:&Graph,actor:&str,operation:Operation,kind:&str,subject:&str,role:&str,scopes:&[&str],all:bool)->R<()>{

    let revision=g.revision.checked_add(1).ok_or_else(conflict)?;
    let role_entry=g.roles.get(role).ok_or_else(forbidden)?;
    let role_arn=g.entry_arn(IamKind::Role,role_entry).unwrap_or_default();
    let subject_arn=match kind{
        "user"=>g.user_arn(subject),
        "group"=>g.groups.get(subject).and_then(|r|g.entry_arn(IamKind::Group,r)),
        _=>None,
    }.unwrap_or_default();
    let subject_name=if kind=="user"{g.users.get(subject).map(|u|u.username.as_str())}
        else{g.groups.get(subject).map(|r|r.name.as_str())}.unwrap_or(subject);
    let username=g.users.get(actor).ok_or_else(forbidden)?.username.as_str();
    for scope in scopes{
        let number=scope_number(g,scope)?;
        let target=if all{format!("{scope}/*")}else{scope.to_string()};
        db.exec(&format!(
            "INSERT INTO scoped_role_grant_audit (scope_number,revision,scope_id,operation,actor,actor_username,subject_kind,subject_id,subject_arn,subject_name,role_id,role_arn,role_name,created_at) VALUES ({},{revision},{},{},{},{},{},{},{},{},{},{},{},UTC_TIMESTAMP(6))",
            bin(number),bin(target),bin(operation.label()),bin(actor),bin(username),bin(kind),bin(subject),bin(&subject_arn),bin(subject_name),bin(role),bin(&role_arn),bin(&role_entry.name)))?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    scope:String, active_role:Option<ActiveRole>, operation:Option<Operation>,
    limit:usize, cursor:Option<String>, filter:Option<Filter>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all="snake_case")]
enum Field { Actor, Subject, Role }

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all="snake_case")]
enum MatchKind { Id, Arn }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter { field:Field, value:String, match_kind:Option<MatchKind> }

impl Field {
    // The caller selects a typed field, never a column or SQL expression.
    fn columns(self,kind:Option<MatchKind>)->R<&'static [&'static str]>{
        Ok(match (self,kind){
            (Self::Actor,None)=>&["actor_username"],
            (Self::Actor,Some(_))=>return Err(bad("操作者仅支持按登录名筛选")),
            (Self::Subject,None)=>&["subject_name","subject_id","subject_arn"],
            (Self::Subject,Some(MatchKind::Id))=>&["subject_id"],
            (Self::Subject,Some(MatchKind::Arn))=>&["subject_arn"],
            (Self::Role,None)=>&["role_name","role_id","role_arn"],
            (Self::Role,Some(MatchKind::Id))=>&["role_id"],
            (Self::Role,Some(MatchKind::Arn))=>&["role_arn"],
        })
    }
}

fn cursor_key(actor:&str,number:&str,q:&Query,filter:Option<(Field,&str,Option<MatchKind>)>)->String{
    let role=q.active_role.as_ref().map(|r|[&r.account,&r.role]);
    let shape=match filter{
        Some((field,value,Some(kind)))=>json!([actor,number,role,q.operation.map(Operation::label),field,value,kind]),
        Some((field,value,None))=>json!([actor,number,role,q.operation.map(Operation::label),field,value]),
        None=>json!([actor,number,role,q.operation.map(Operation::label)]),
    };
    crate::scoped_policy::fingerprint(shape.to_string().as_bytes())
}
pub(super) fn decode_cursor(value:&str,key:&str)->R<u64>{
    let bad_cursor=||bad("无效的变更记录游标");
    if value.len()>180{return Err(bad_cursor());}
    let decoded=URL_SAFE_NO_PAD.decode(value).map_err(|_|bad_cursor())?;
    let (checked,revision):(String,u64)=serde_json::from_slice(&decoded).map_err(|_|bad_cursor())?;
    if checked!=key||revision==0{return Err(bad_cursor());}
    Ok(revision)
}

pub(super) fn read(s:&App,actor:&str,q:Query)->R<Value>{
    if !(1..=100).contains(&q.limit){return Err(bad("每页数量必须为 1 到 100"));}
    let g=s.live.load_full();
    let number=scope_number(&g,&q.scope)?;
    // This action grants visibility of the exact workspace's historical binding
    // events, including objects since deleted. It never implies child aggregation.
    default_roles::require(&g,actor,&q.scope,"iam:ListGrantAudit",None,q.active_role.as_ref())?;
    let filter=q.filter.as_ref().map(|f|{
        let value=f.value.trim();
        if value.is_empty()||value.len()>600||value.chars().any(char::is_control){
            return Err(bad("无效的授权记录筛选值"));
        }
        Ok((f.field,value,f.match_kind))
    }).transpose()?;
    let key=cursor_key(actor,number,&q,filter);
    let before=q.cursor.as_deref().map(|v|decode_cursor(v,&key)).transpose()?;
    let mut filters=format!("scope_number={}",bin(number));
    if let Some(marker)=before{filters.push_str(&format!(" AND revision<{marker}"));}
    if let Some(operation)=q.operation{filters.push_str(&format!(" AND operation={}",bin(operation.label())));}
    if let Some((field,value,kind))=filter{
        let literal=bin(value);
        let matches=field.columns(kind)?.iter().map(|col|format!("CAST({col} AS BINARY)={literal}")).collect::<Vec<_>>().join(" OR ");
        // ASCII equality narrows the actor index range, including on older
        // collations. The existing binary comparison remains authoritative
        // for case and padding; non-ASCII inputs keep the original path.
        if matches!(field, Field::Actor) && value.is_ascii() {
            filters.push_str(&format!(" AND actor_username=CONVERT({literal} USING ascii)"));
        }
        filters.push_str(&format!(" AND ({matches})"));
    }
    let db=Db::open(&s.db)?;
    let (found_revision,mut events)=db.read_only(||{
        let found=revision(&db,false)?;
        if found!=g.revision{return Ok((found,Vec::new()));}
        let mut events=Vec::new();
        each(&db,&format!(
            "SELECT revision,operation,actor,actor_username,subject_kind,subject_id,subject_arn,subject_name,role_id,role_arn,role_name,scope_id,
                    DATE_FORMAT(created_at,'%Y-%m-%dT%H:%i:%s.%fZ')
             FROM scoped_role_grant_audit WHERE {filters} ORDER BY revision DESC LIMIT {}",q.limit+1),|r|{
            let [rev,operation,actor,username,kind,subject,subject_arn,subject_name,role,role_arn,role_name,target_scope,created_at]:[String;13]=r.try_into()
                .map_err(|_|"grant audit row shape")?;
            let rev=rev.parse::<u64>().map_err(|_|"invalid grant audit revision")?;
            events.push((rev,json!({"revision":rev,"operation":operation,"scope":q.scope,"all_projects":target_scope.ends_with("/*"),"actor":actor,
                "actor_username":username,"subject_kind":kind,"subject":subject,"subject_arn":(!subject_arn.is_empty()).then_some(subject_arn),"subject_name":subject_name,
                "role":role,"role_arn":(!role_arn.is_empty()).then_some(role_arn),"role_name":role_name,"created_at":created_at})));
            Ok(())
        })?;
        Ok((found,events))
    })?;
    if found_revision!=g.revision||s.live.load().revision!=g.revision{return Err(conflict());}
    let more=events.len()>q.limit;
    if more{events.pop();}
    let next_cursor=if more{events.last().map(|(rev,_)|URL_SAFE_NO_PAD.encode(json!([key,rev]).to_string()))}else{None};
    Ok(json!({"revision":g.revision,"items":events.into_iter().map(|(_,row)|row).collect::<Vec<_>>(),"next_cursor":next_cursor}))
}
