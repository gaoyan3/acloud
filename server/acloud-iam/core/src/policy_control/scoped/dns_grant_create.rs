//! Fenced DNS restricted binding creation/replacement, intentionally not routed.
use super::*;

pub(super) struct Request {
    pub expected_revision: u64,
    pub subject_kind: String,
    pub subject: String,
    pub scope: String,
    pub role: String,
    pub ids: Vec<String>,
    pub active_role: Option<ActiveRole>,
}

pub(super) struct Pending {
    actor: String,
    request: Request,
    owner: String,
    change: ScopeChange,
}

#[derive(Clone,Copy)]
enum ScopeChange {
    Create,
    Narrow,
    Replace(u128),
    Expand(u128),
}

// A verified DNS ownership response is required whenever the new mode is INCLUDE.
pub(super) struct Verified(Pending);
// Expansion is a separate operation, never inferred from absent/empty IDs.
pub(super) struct Expansion(Pending);

fn authorize(g:&Graph,actor:&str,q:&Request,change:ScopeChange)->R<String>{
    if g.revision!=q.expected_revision {return Err(conflict());}
    let to_include=!matches!(change,ScopeChange::Expand(_));
    if to_include {
        workspace_lifecycle::validate_dns_ids(&q.ids)?;
    }else if !q.ids.is_empty(){
        return Err(bad("全量授权不能携带指定域名"));
    }
    let scope=g.scopes.get(&q.scope).filter(|p|p.kind=="project").ok_or_else(forbidden)?;
    let role=g.roles.get(&q.role).filter(|entry|g.can_reference(entry,&scope.id))
        .ok_or_else(forbidden)?;
    let active=q.active_role.as_ref();
    let grant=default_roles::binding_check(g,actor,&scope.id,role,false,false,active)?;
    let revoke=if !matches!(change,ScopeChange::Create){
        Some(default_roles::binding_check(g,actor,&scope.id,role,true,false,active)?)
    }else{None};
    let checks=std::iter::once(&grant).chain(revoke.as_ref()).collect::<Vec<_>>();
    let decisions=read_batch::parent_collection_visibility(g,actor,active,&checks)?;
    if decisions.len()!=checks.len() {return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_UNAVAILABLE));}
    if !default_roles::check_outcome(&decisions)? {return Err(forbidden());}
    let subject=if matches!(change,ScopeChange::Create){
        checked_grant(g,actor,&q.subject_kind,&q.subject,&q.role,&scope.id)?
    }else{
        let subject=grant_subject(g,actor,&q.subject_kind,&q.subject,&q.role,&scope.id)?;
        let full=g.grants.get(&(q.subject_kind.clone(),subject.to_owned())).into_iter().flatten()
            .any(|(r,s)|r==&q.role&&s==&q.scope);
        match change {
            ScopeChange::Narrow=>{
                if !full{return Err(not_found());}
                if g.limited.contains(&q.subject_kind,subject,&q.scope,&q.role){return Err(conflict());}
            }
            ScopeChange::Replace(id)|ScopeChange::Expand(id)=>{
                if full{return Err(conflict());}
                g.limited.exact_binding(&q.subject_kind,subject,&q.scope,&q.role,data_scope::TargetKind::DnsZone,id)
                    .ok_or_else(not_found)?;
            }
            ScopeChange::Create=>return Err(conflict()),
        }
        subject
    }.to_owned();
    if to_include {dns_scope_plan::require_grant_target_visibility(g,actor,scope,active,&q.ids)?;}
    Ok(subject)
}

pub(super) fn prepare(g:&Graph,actor:&str,request:Request)->R<Pending>{
    prepare_change(g,actor,request,ScopeChange::Create)
}

pub(super) fn prepare_replace(g:&Graph,actor:&str,request:Request,grant_id:&str)->R<Pending>{
    let id=data_scope::id(grant_id).map_err(|_|bad("无效的受限授权标识"))?;
    prepare_change(g,actor,request,ScopeChange::Replace(id))
}

pub(super) fn prepare_narrow(g:&Graph,actor:&str,request:Request)->R<Pending>{
    prepare_change(g,actor,request,ScopeChange::Narrow)
}

pub(super) fn prepare_expand(g:&Graph,actor:&str,request:Request,grant_id:&str)->R<Expansion>{
    let id=data_scope::id(grant_id).map_err(|_|bad("无效的受限授权标识"))?;
    Ok(Expansion(prepare_change(g,actor,request,ScopeChange::Expand(id))?))
}

fn prepare_change(g:&Graph,actor:&str,mut request:Request,change:ScopeChange)->R<Pending>{
    request.subject=authorize(g,actor,&request,change)?;
    request.ids.sort_unstable();
    let owner=g.scopes[&request.scope].public_id.clone().ok_or_else(forbidden)?;
    Ok(Pending{actor:actor.into(),request,owner,change})
}

impl Pending {
    fn check_snapshot(&self,g:&Graph)->R<()>{
        if g.revision!=self.request.expected_revision || !g.scopes.get(&self.request.scope)
            .is_some_and(|p|p.kind=="project"&&p.public_id.as_deref()==Some(self.owner.as_str())) {
            return Err(conflict());
        }
        Ok(())
    }

    /// Must run outside the IAM publisher and MySQL revision locks.
    pub(super) async fn verify(self,g:&Graph,dns:&workspace_lifecycle::Lifecycle)->R<Verified>{
        self.check_snapshot(g)?;
        if matches!(self.change,ScopeChange::Expand(_)){return Err(conflict());}
        dns.verify_dns_targets(g,&self.request.scope,&self.request.ids).await?;
        Ok(Verified(self))
    }
}

impl Verified {
    /// Stage the binding, exact resource list and audit within the caller's
    /// existing revision transaction. The caller rebuilds/publishes the Graph
    /// using the staged revision; a later error rolls everything back.
    pub(super) fn stage(self,db:&Db,g:&Graph)->R<(u64,String)>{
        stage_change(self.0,db,g)
    }
}

impl Expansion {
    pub(super) fn stage(self,db:&Db,g:&Graph)->R<(u64,String)>{
        stage_change(self.0,db,g)
    }
}

/// Apply prepared writes through the same publication ordering as ordinary IAM
/// mutations. Only the transaction closure constructs a new Graph; publish it
/// after MySQL confirms the commit. This function is not an HTTP entry point.
fn commit_and_publish(
    s:&App,stage:impl FnOnce(&Db,&Graph)->R<(u64,String)>,
)->R<(u64,String)>{
    let _lock=s.publisher.lock().map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"更新暂不可用"))?;
    let g=s.live.load_full();
    let db=Db::open(&s.db)?;
    let (next,result)=db.committed(||->R<_>{
        let result=stage(&db,&g)?;
        if result.0==g.revision{return Ok((None,result));}
        let graph=load(&db,&s.registry,&s.remote,Some(&g))
            .map_err(|_|bad("无法编译作用域或策略；整次写入已回滚"))?;
        if graph.revision!=result.0{return Err(conflict());}
        Ok((Some(graph),result))
    })?;
    if let Some(next)=next{
        let rev=next.revision;
        s.live.store(Arc::new(next));
        s.published.send_replace(rev);
    }
    Ok(result)
}

impl Verified {
    pub(super) fn publish(self,s:&App)->R<(u64,String)>{
        commit_and_publish(s,|db,g|self.stage(db,g))
    }
}
impl Expansion {
    pub(super) fn publish(self,s:&App)->R<(u64,String)>{
        commit_and_publish(s,|db,g|self.stage(db,g))
    }
}

fn stage_change(pending:Pending,db:&Db,g:&Graph)->R<(u64,String)>{
    let q=&pending.request;
    pending.check_snapshot(g)?;
    if revision(db,true)?!=q.expected_revision {return Err(conflict());}
    let (scope,owner,kind,subject,role,actor)=(bin(&q.scope),bin(&pending.owner),bin(&q.subject_kind),
        bin(&q.subject),bin(&q.role),bin(&pending.actor));
    if db.one(&format!("SELECT public_id FROM scoped_workspace_number
        WHERE scope_id={scope} AND public_id={owner} FOR UPDATE"))?.is_none(){return Err(conflict());}
    if authorize(g,&pending.actor,q,pending.change)?!=q.subject {return Err(conflict());}
    let key=format!("subject_kind={kind} AND subject_id={subject} AND scope_id={scope} AND role_id={role}");
    let full=db.one(&format!("SELECT 1 FROM scoped_grant WHERE {key} FOR UPDATE"))?.is_some();
    if full!=matches!(pending.change,ScopeChange::Narrow){return Err(conflict());}

    let mut before=Vec::new();
    let id=match pending.change {
        ScopeChange::Create|ScopeChange::Narrow=>{
            if db.one(&format!("SELECT 1 FROM scoped_limited_grant WHERE {key} FOR UPDATE"))?.is_some(){
                return Err(conflict());
            }
            let id=format!("{:032x}",u128::from_be_bytes(random::<16>()
                .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"生成受限授权标识失败"))?));
            let grant=bin(&id);
            if full{db.exec(&format!("DELETE FROM scoped_grant WHERE {key}"))?;}
            db.exec(&format!("INSERT INTO scoped_limited_grant
                (grant_id,subject_kind,subject_id,role_id,scope_id,owner_id,service,resource_type,mode)
                VALUES ({grant},{kind},{subject},{role},{scope},{owner},'dns','zone','include')"))?;
            write_resources(db,&grant,&q.ids)?;
            id
        }
        ScopeChange::Replace(id)|ScopeChange::Expand(id)=>{
            let row=g.limited.exact_binding(&q.subject_kind,&q.subject,&q.scope,&q.role,
                data_scope::TargetKind::DnsZone,id).ok_or_else(conflict)?;
            before=data_scope::lock_binding_resources(db,&q.subject_kind,&q.subject,&pending.owner,&row)?;
            let id=format!("{id:032x}");
            let grant=bin(&id);
            if matches!(pending.change,ScopeChange::Expand(_)){
                db.exec(&format!("DELETE FROM scoped_limited_grant WHERE grant_id={grant}"))?;
                add_grant(db,&q.subject_kind,&q.subject,&q.role,&q.scope)?;
            }else{
                if before==q.ids{return Ok((q.expected_revision,id));}
                db.exec(&format!("DELETE FROM scoped_limited_grant_resource WHERE grant_id={grant}"))?;
                write_resources(db,&grant,&q.ids)?;
            }
            id
        }
    };
    let grant=bin(&id);
    let next=q.expected_revision.checked_add(1).ok_or_else(conflict)?;
    let operation=if matches!(pending.change,ScopeChange::Create){"grant_limited"}else{"replace_grant_scope"};
    db.exec(&format!("INSERT INTO scoped_audit (revision,actor,operation,target)
        VALUES ({next},{actor},'{operation}',{grant})"))?;
    let encode=|ids:&[String]|serde_json::to_string(ids).map(|s|bin(&s)).map_err(|_|bad("无法保存受限授权范围"));
    let after=encode(&q.ids)?;
    if matches!(pending.change,ScopeChange::Create){
        db.exec(&format!("INSERT INTO scoped_limited_grant_creation
            (revision,grant_id,scope_id,owner_id,subject_kind,subject_id,role_id,service,resource_type,resource_ids)
            VALUES ({next},{grant},{scope},{owner},{kind},{subject},{role},'dns','zone',CONVERT({after} USING utf8mb4))"))?;
    }else{
        let before=encode(&before)?;
        let before_mode=if full{"all"}else{"include"};
        let after_mode=if matches!(pending.change,ScopeChange::Expand(_)){"all"}else{"include"};
        db.exec(&format!("INSERT INTO scoped_limited_grant_replacement
            (revision,grant_id,scope_id,owner_id,subject_kind,subject_id,role_id,service,resource_type,
             before_mode,before_resources,after_mode,after_resources)
            VALUES ({next},{grant},{scope},{owner},{kind},{subject},{role},'dns','zone',
                '{before_mode}',CONVERT({before} USING utf8mb4),'{after_mode}',CONVERT({after} USING utf8mb4))"))?;
    }
    db.exec(&format!("UPDATE scoped_revision SET revision={next} WHERE id=1"))?;
    Ok((next,id))
}

fn write_resources(db:&Db,grant:&str,ids:&[String])->R<()>{
    let values=ids.iter().map(|id|format!("({grant},{})",bin(id))).collect::<Vec<_>>().join(",");
    db.exec(&format!("INSERT INTO scoped_limited_grant_resource (grant_id,resource_id) VALUES {values}"))?;
    Ok(())
}

#[cfg(test)]
#[path="dns_grant_session_test.rs"]
mod session_test;

#[cfg(test)]
mod tests {
    use super::*;
    const PROJECT:&str="a/demo/prod";
    const OWNER:&str="1234567890123456";
    const ROLE:&str="grant-operator";

    fn request(revision:u64,kind:&str,subject:&str)->Request{
        Request{expected_revision:revision,subject_kind:kind.into(),subject:subject.into(),
            scope:PROJECT.into(),role:"reader".into(),ids:vec![format!("{:032x}",11),format!("{:032x}",10)],
            active_role:Some(ActiveRole{account:"a/demo".into(),role:ROLE.into()})}
    }

    pub(super) async fn dns_fixture()->(workspace_lifecycle::Lifecycle,tokio::task::JoinHandle<std::io::Result<()>>){
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url=listener.local_addr().unwrap();
        let token=format!("{:032x}",u128::from_be_bytes(random::<16>().unwrap()));
        let expected=format!("Bearer {token}");
        let app=Router::new().route("/internal/dns/grant-targets",axum::routing::post(
            move|headers:axum::http::HeaderMap,Json(body):Json<Value>|async move{
                assert_eq!(headers["authorization"].to_str().unwrap(),expected);
                assert_eq!(body["scope"],PROJECT);
                assert_eq!(body["owner"],OWNER);
                let ids=body["ids"].as_array().unwrap();
                if [[10,11],[11,12]].into_iter().any(|expected|
                    ids==&expected.map(|id|json!(format!("{id:032x}")))){
                    (StatusCode::OK,Json(json!({"status":"verified"})))
                }else{
                    (StatusCode::NOT_FOUND,Json(json!({"error":"not found"})))
                }
            }));
        let server=tokio::spawn(async move{axum::serve(listener,app).await});
        (workspace_lifecycle::Lifecycle::dns_grant_fixture(url,token),server)
    }

    #[tokio::test]
    async fn creation_plan_checks_policy_then_requires_complete_ownership_proof(){
        let mut g=data_scope::dns_create_fixture();
        let mut bad_ids=request(7,"user","alice");
        bad_ids.ids.push(bad_ids.ids[0].clone());
        assert_eq!(prepare(&g,"bob",bad_ids).err().unwrap().0,StatusCode::BAD_REQUEST);
        let mut narrow=request(7,"user","alice");
        narrow.active_role.as_mut().unwrap().role="exit-operator".into();
        assert_eq!(prepare(&g,"bob",narrow).err().unwrap().0,StatusCode::FORBIDDEN);
        assert_eq!(prepare(&g,"alice",request(7,"user","alice")).err().unwrap().0,StatusCode::FORBIDDEN);
        let (dns,server)=dns_fixture().await;
        assert!(prepare(&g,"bob",request(7,"group","dev")).ok().unwrap().verify(&g,&dns).await.is_ok());
        let mut mixed=request(7,"user","alice");
        mixed.ids[0]=format!("{:032x}",99);
        assert_eq!(prepare(&g,"bob",mixed).ok().unwrap().verify(&g,&dns).await.err().unwrap().0,
            StatusCode::FORBIDDEN);
        let pending=prepare(&g,"bob",request(7,"user","alice")).ok().unwrap();
        g.scopes.get_mut(PROJECT).unwrap().public_id=Some("1234567890123458".into());
        assert_eq!(pending.verify(&g,&dns).await.err().unwrap().0,StatusCode::CONFLICT);
        server.abort();
    }

    #[tokio::test(flavor="multi_thread",worker_threads=4)]
    #[ignore = "requires freshly initialized, isolated MySQL 8.4 IAM DDL and Policy binary"]
    async fn mysql_dns_limited_lifecycle_is_revision_fenced_and_atomic() -> Result<(),String>{
        if std::env::var("ACLOUD_TEST_ISOLATED_MYSQL").as_deref()!=Ok("1")
            ||std::env::var("POLICY_MYSQL_HOST").as_deref()!=Ok("127.0.0.1")
            ||std::env::var("POLICY_MYSQL_DB").as_deref()!=Ok("acloud-iam")
            ||std::env::var_os("POLICY_MYSQL_SOCKET").is_some(){
            return Err("requires disposable loopback IAM test database".into());
        }
        let config=Config::load()?;
        let db=Db::open(&config)?;
        if db.one("SELECT id FROM scoped_scope LIMIT 1")?.is_some()
            ||db.one("SELECT id FROM scoped_revision LIMIT 1")?.is_some(){
            return Err("test requires an empty prepared schema".into());
        }
        let mut g=data_scope::dns_create_fixture();
        db.committed(||->Result<(),String>{
            db.exec("INSERT INTO scoped_revision VALUES (1,7)")?;
            db.exec("INSERT INTO scoped_scope VALUES
                ('system',NULL,'system','system','System'),('a/demo','system','account','demo','Demo'),
                ('a/demo/prod','a/demo','project','prod','Prod')")?;
            db.exec("INSERT INTO scoped_workspace_number VALUES
                ('123456789012','a/demo'),('1234567890123456','a/demo/prod')")?;
            db.exec("INSERT INTO scoped_role VALUES
                ('reader','a/demo/prod','Reader',0),('grant-operator','a/demo','Grant operator',1),
                ('replace-operator','a/demo','Replace operator',1),('expand-operator','a/demo','Expand operator',1)")?;
            db.exec("INSERT INTO scoped_group VALUES ('dev','a/demo/prod','Development')")?;
            db.exec("INSERT INTO scoped_grant VALUES ('user','bob','grant-operator','a/demo'),
                ('user','bob','replace-operator','a/demo'),('user','bob','expand-operator','a/demo')")
        })?;
        let (dns,server)=dns_fixture().await;
        let verified=|g:&Graph,q:Request|prepare(g,"bob",q).ok().unwrap();
        let stale=verified(&g,request(7,"user","alice")).verify(&g,&dns).await.ok().unwrap();
        let other=Db::open(&config)?;
        other.committed(||->Result<(),String>{
            assert_eq!(revision(&other,true)?,7);
            other.exec("DELETE FROM scoped_grant WHERE subject_id='bob' AND role_id='grant-operator'")?;
            other.exec("INSERT INTO scoped_audit (revision,actor,operation,target)
                VALUES (8,'alice','fixture_revoke','grant-operator')")?;
            other.exec("UPDATE scoped_revision SET revision=8 WHERE id=1")
        })?;
        let result=db.committed(||stale.stage(&db,&g));
        assert_eq!(result.err().unwrap().0,StatusCode::CONFLICT);
        g.revision=8;
        g.grants.get_mut(&("user".into(),"bob".into())).unwrap()
            .retain(|(role,_)|role!=ROLE);
        assert_eq!(prepare(&g,"bob",request(8,"user","alice")).err().unwrap().0,StatusCode::FORBIDDEN);
        assert!(db.one("SELECT grant_id FROM scoped_limited_grant LIMIT 1")?.is_none());
        assert!(db.one("SELECT revision FROM scoped_limited_grant_creation LIMIT 1")?.is_none());
        other.committed(||->Result<(),String>{
            assert_eq!(revision(&other,true)?,8);
            other.exec("INSERT INTO scoped_grant VALUES ('user','bob','grant-operator','a/demo')")?;
            other.exec("INSERT INTO scoped_audit (revision,actor,operation,target)
                VALUES (9,'alice','fixture_restore','grant-operator')")?;
            other.exec("UPDATE scoped_revision SET revision=9 WHERE id=1")
        })?;
        g=data_scope::dns_create_fixture();
        g.revision=9;
        for inconsistent in [
            "INSERT INTO scoped_grant VALUES ('user','alice','reader','a/demo/prod')",
            "UPDATE scoped_workspace_number SET public_id='1234567890123459' WHERE scope_id='a/demo/prod'",
        ]{
            let current=verified(&g,request(9,"user","alice")).verify(&g,&dns).await.ok().unwrap();
            let rejected=db.committed(||->R<_>{
                db.exec(inconsistent)?;
                current.stage(&db,&g)
            });
            assert_eq!(rejected.err().unwrap().0,StatusCode::CONFLICT);
        }
        let aborted=verified(&g,request(9,"user","alice")).verify(&g,&dns).await.ok().unwrap();
        let result=db.committed(||->R<()>{
            let (next,_)=aborted.stage(&db,&g)?;
            assert_eq!(next,10);
            assert!(data_scope::load(&db,&g)?.contains("user","alice",PROJECT,"reader"));
            Err(bad("fixture post-write failure"))
        });
        assert_eq!(result.err().unwrap().0,StatusCode::BAD_REQUEST);
        assert_eq!(revision(&db,false)?,9);
        for table in ["scoped_limited_grant","scoped_limited_grant_resource","scoped_limited_grant_creation"]{
            assert!(db.one(&format!("SELECT 1 FROM {table} LIMIT 1"))?.is_none());
        }
        assert!(db.one("SELECT 1 FROM scoped_audit WHERE revision=10")?.is_none());
        let mut grants=Vec::new();
        for (rev,kind,subject) in [(9,"user","alice"),(10,"group","dev")]{
            let usable=verified(&g,request(rev,kind,subject)).verify(&g,&dns).await.ok().unwrap();
            let (next,grant,index)=db.committed(||->R<_>{
                let (next,grant)=usable.stage(&db,&g)?;
                let index=data_scope::load(&db,&g)?;
                Ok((next,grant,index))
            }).map_err(|e|e.1.to_string())?;
            assert_eq!(next,rev+1);
            let detail=db.one(&format!("SELECT a.operation,c.owner_id,JSON_LENGTH(c.resource_ids),
                JSON_UNQUOTE(JSON_EXTRACT(c.resource_ids,'$[0]'))
                FROM scoped_audit a JOIN scoped_limited_grant_creation c USING (revision)
                WHERE a.revision={next} AND a.target={}",bin(&grant)))?.unwrap();
            assert_eq!(detail,[b"grant_limited".to_vec(),OWNER.as_bytes().to_vec(),b"2".to_vec(),
                format!("{:032x}",10).into_bytes()]);
            assert!(index.contains(kind,subject,PROJECT,"reader"));
            grants.push(grant);
            g.limited=index;
            g.revision=next;
            assert_eq!(prepare(&g,"bob",request(next,kind,subject)).err().unwrap().0,StatusCode::CONFLICT);
        }
        assert_eq!(revision(&db,false)?,11);
        let replace=|revision,kind:&str,subject:&str,last:u128,selected:&str| {
            let mut q=request(revision,kind,subject);
            q.ids=vec![format!("{last:032x}"),format!("{:032x}",11)];
            q.active_role.as_mut().unwrap().role=selected.into();
            q
        };
        let user=&grants[0];
        let group=&grants[1];
        for selected in [ROLE,"exit-operator"]{
            assert_eq!(prepare_replace(&g,"bob",replace(11,"user","alice",12,selected),user)
                .err().unwrap().0,StatusCode::FORBIDDEN);
        }
        assert_eq!(prepare_replace(&g,"bob",replace(11,"user","alice",12,"replace-operator"),group)
            .err().unwrap().0,StatusCode::NOT_FOUND);
        let invalid=prepare_replace(&g,"bob",replace(11,"user","alice",99,"replace-operator"),user)
            .ok().unwrap().verify(&g,&dns).await;
        assert_eq!(invalid.err().unwrap().0,StatusCode::FORBIDDEN);
        let verified=|g:&Graph,rev,kind:&str,subject:&str,grant:&str,last| {
            prepare_replace(g,"bob",replace(rev,kind,subject,last,"replace-operator"),grant).ok().unwrap()
        };
        let no_op=verified(&g,11,"user","alice",user,10).verify(&g,&dns).await.ok().unwrap();
        assert_eq!(db.committed(||no_op.stage(&db,&g)).map_err(|e|e.1.to_string())?,(11,user.to_owned()));
        let stale=verified(&g,11,"user","alice",user,12).verify(&g,&dns).await.ok().unwrap();
        other.committed(||->Result<(),String>{
            assert_eq!(revision(&other,true)?,11);
            other.exec("INSERT INTO scoped_audit (revision,actor,operation,target)
                VALUES (12,'alice','fixture_advance','project')")?;
            other.exec("UPDATE scoped_revision SET revision=12 WHERE id=1")
        })?;
        assert_eq!(db.committed(||stale.stage(&db,&g)).err().unwrap().0,StatusCode::CONFLICT);
        g.revision=12;
        let failed=verified(&g,12,"user","alice",user,12).verify(&g,&dns).await.ok().unwrap();
        assert_eq!(db.committed(||->R<()>{
            assert_eq!(failed.stage(&db,&g)?,(13,user.to_owned()));
            Err(bad("fixture post-replacement failure"))
        }).err().unwrap().0,StatusCode::BAD_REQUEST);
        assert_eq!(revision(&db,false)?,12);
        assert!(db.one("SELECT 1 FROM scoped_audit WHERE revision=13")?.is_none());
        assert!(db.one("SELECT 1 FROM scoped_limited_grant_replacement LIMIT 1")?.is_none());
        assert!(db.one(&format!("SELECT 1 FROM scoped_limited_grant_resource WHERE grant_id={} AND resource_id={}",
            bin(user),bin(&format!("{:032x}",10))))?.is_some());
        for (rev,kind,subject,id) in [(12,"user","alice",user),(13,"group","dev",group)]{
            let usable=verified(&g,rev,kind,subject,id,12).verify(&g,&dns).await.ok().unwrap();
            let ((next,stable),index)=db.committed(||->R<_>{
                let result=usable.stage(&db,&g)?;
                Ok((result,data_scope::load(&db,&g)?))
            }).map_err(|e|e.1.to_string())?;
            assert_eq!((next,stable),(rev+1,id.to_owned()));
            let exact=index.exact_binding(kind,subject,PROJECT,"reader",data_scope::TargetKind::DnsZone,
                data_scope::id(id)?).unwrap();
            assert_eq!(exact.resources,&[11,12]);
            let detail=db.one(&format!("SELECT a.operation,r.subject_kind,r.owner_id,
                JSON_UNQUOTE(JSON_EXTRACT(r.before_resources,'$[0]')),
                JSON_UNQUOTE(JSON_EXTRACT(r.after_resources,'$[1]'))
                FROM scoped_audit a JOIN scoped_limited_grant_replacement r USING (revision)
                WHERE a.revision={next} AND a.target={}",bin(id)))?.unwrap();
            assert_eq!(detail,[b"replace_grant_scope".to_vec(),kind.as_bytes().to_vec(),OWNER.as_bytes().to_vec(),
                format!("{:032x}",10).into_bytes(),format!("{:032x}",12).into_bytes()]);
            g.limited=index;
            g.revision=next;
        }
        server.abort();
        let _=server.await; // Revoking needs neither DNS read permission nor a running DNS server.
        let revoke=|rev,kind:&str,subject:&str,id:&str,selected:&str| dns_grant_revoke::Request {
            expected_revision:rev, scope:PROJECT.into(), subject_kind:kind.into(), subject:subject.into(),
            role:"reader".into(), grant_id:id.into(), active_role:Some(ActiveRole {
                account:"a/demo".into(),role:selected.into(),
            }),
        };
        let cases=[
            (revoke(13,"user","alice",user,"exit-operator"),StatusCode::CONFLICT),
            (revoke(14,"user","alice",user,ROLE),StatusCode::FORBIDDEN),
            (revoke(14,"user","alice",group,"exit-operator"),StatusCode::NOT_FOUND),
        ];
        for (request,status) in cases {
            assert_eq!(db.committed(||request.stage(&db,&g,"bob")).err().unwrap().0,status);
        }
        let memberships=g.grants.get_mut(&("user".into(),"bob".into())).unwrap();
        memberships.push(("exit-deny-revoke".into(),"a/demo".into()));
        assert_eq!(db.committed(||revoke(14,"user","alice",user,"exit-operator").stage(&db,&g,"bob"))
            .err().unwrap().0,StatusCode::FORBIDDEN);
        g.grants.get_mut(&("user".into(),"bob".into())).unwrap()
            .retain(|(role,_)|role!="exit-deny-revoke");
        for tamper in [
            "UPDATE scoped_workspace_number SET public_id='1234567890123459' WHERE scope_id='a/demo/prod'".into(),
            format!("DELETE FROM scoped_limited_grant_resource WHERE grant_id={} AND resource_id={}",
                bin(user),bin(&format!("{:032x}",11))),
        ] {
            let rejected=db.committed(||->R<_>{
                db.exec(&tamper)?;
                revoke(14,"user","alice",user,"exit-operator").stage(&db,&g,"bob")
            });
            assert_eq!(rejected.err().unwrap().0,StatusCode::CONFLICT);
        }
        let failed=db.committed(||->R<()>{
            assert_eq!(revoke(14,"user","alice",user,"exit-operator").stage(&db,&g,"bob")?,15);
            let index=data_scope::load(&db,&g)?;
            assert!(!index.contains("user","alice",PROJECT,"reader"));
            assert!(index.contains("group","dev",PROJECT,"reader"));
            Err(bad("fixture post-revocation failure"))
        });
        assert_eq!(failed.err().unwrap().0,StatusCode::BAD_REQUEST);
        assert_eq!(revision(&db,false)?,14);
        assert!(db.one("SELECT 1 FROM scoped_audit WHERE revision=15")?.is_none());
        assert!(db.one("SELECT 1 FROM scoped_limited_grant_audit LIMIT 1")?.is_none());
        assert!(data_scope::load(&db,&g)?.contains("user","alice",PROJECT,"reader"));
        for (rev,kind,subject,id) in [(14,"user","alice",user),(15,"group","dev",group)] {
            let request=revoke(rev,kind,subject,id,"exit-operator");
            let (next,index)=db.committed(||->R<_>{
                let next=request.stage(&db,&g,"bob")?;
                Ok((next,data_scope::load(&db,&g)?))
            }).map_err(|e|e.1.to_string())?;
            assert_eq!(next,rev+1);
            assert!(!index.contains(kind,subject,PROJECT,"reader"));
            let audit=db.one(&format!("SELECT a.operation,r.subject_kind,r.subject_id,r.owner_id,
                JSON_LENGTH(r.removed_resources),JSON_UNQUOTE(JSON_EXTRACT(r.removed_resources,'$[0]'))
                FROM scoped_audit a JOIN scoped_limited_grant_audit r USING (revision)
                WHERE a.revision={next} AND a.target={}",bin(id)))?.unwrap();
            assert_eq!(audit,[b"revoke_limited".to_vec(),kind.as_bytes().to_vec(),
                subject.as_bytes().to_vec(),OWNER.as_bytes().to_vec(),b"2".to_vec(),
                format!("{:032x}",11).into_bytes()]);
            assert!(db.one(&format!("SELECT 1 FROM scoped_limited_grant_creation WHERE grant_id={}",bin(id)))?.is_some());
            assert!(db.one(&format!("SELECT 1 FROM scoped_limited_grant_resource WHERE grant_id={}",bin(id)))?.is_none());
            g.revision=next;
            g.limited=index;
        }
        assert_eq!(revision(&db,false)?,16);
        assert!(g.limited.is_empty());

        let (dns,server)=dns_fixture().await;
        let target=|revision,kind:&str,subject:&str,selected:&str,all:bool|{
            let mut q=request(revision,kind,subject);
            q.active_role.as_mut().unwrap().role=selected.into();
            if all{q.ids.clear();}
            q
        };
        let audit_pair=|next:u64,grant:&str|->Result<Vec<Vec<u8>>,String>{
            db.one(&format!("SELECT before_mode,JSON_LENGTH(before_resources),after_mode,JSON_LENGTH(after_resources)
                FROM scoped_limited_grant_replacement WHERE revision={next} AND grant_id={}",bin(grant)))?
                .ok_or_else(||"missing conversion audit".into())
        };
        let only_subject=|kind:&str,subject:&str|format!(
            "subject_kind={} AND subject_id={} AND role_id='reader' AND scope_id={}",bin(kind),bin(subject),bin(PROJECT));
        let exists=|table:&str,key:&str|->Result<bool,String>{
            Ok(db.one(&format!("SELECT 1 FROM {table} WHERE {key}"))?.is_some())
        };
        let subjects=[("user","alice"),("group","dev")];
        db.committed(||->R<()>{
            assert_eq!(revision(&db,true)?,16);
            for (kind,subject) in subjects{add_grant(&db,kind,subject,"reader",PROJECT)?;}
            db.exec("UPDATE scoped_revision SET revision=17 WHERE id=1")?;
            Ok(())
        }).map_err(|e|e.1.to_string())?;
        g.revision=17;
        for (kind,subject) in subjects{
            g.grants.entry((kind.into(),subject.into())).or_default().push(("reader".into(),PROJECT.into()));
        }
        let mut restricted=Vec::new();
        for (kind,subject) in subjects{
            let key=only_subject(kind,subject);
            let rev=g.revision;
            let q=|selected,all|target(rev,kind,subject,selected,all);
            // Missing IDs cannot expand a binding on an INCLUDE path; an
            // existing full grant cannot silently become a duplicate.
            assert_eq!(prepare_narrow(&g,"bob",q("replace-operator",true)).err().unwrap().0,StatusCode::BAD_REQUEST);
            assert_eq!(prepare(&g,"bob",q("replace-operator",false)).err().unwrap().0,StatusCode::CONFLICT);
            assert_eq!(prepare_narrow(&g,"bob",q("expand-operator",false)).err().unwrap().0,StatusCode::FORBIDDEN);
            let plan=||prepare_narrow(&g,"bob",q("replace-operator",false)).ok().unwrap();
            let invalid=plan().verify(&g,&dns).await.ok().unwrap();
            assert_eq!(db.committed(||->R<_>{
                db.exec(&format!("DELETE FROM scoped_grant WHERE {key}"))?;
                invalid.stage(&db,&g)
            }).err().unwrap().0,StatusCode::CONFLICT);
            let rollback=plan().verify(&g,&dns).await.ok().unwrap();
            assert_eq!(db.committed(||->R<()>{
                rollback.stage(&db,&g)?;
                assert!(!exists("scoped_grant",&key)?);
                assert!(exists("scoped_limited_grant",&key)?);
                Err(bad("fixture aborts full-to-limited"))
            }).err().unwrap().0,StatusCode::BAD_REQUEST);
            assert!(exists("scoped_grant",&key)?&&!exists("scoped_limited_grant",&key)?);
            assert_eq!(revision(&db,false)?,rev);
            assert!(db.one(&format!("SELECT 1 FROM scoped_limited_grant_replacement WHERE revision={}",rev+1))?.is_none());
            let proof=plan().verify(&g,&dns).await.ok().unwrap();
            let (next,id)=db.committed(||proof.stage(&db,&g)).map_err(|e|e.1.to_string())?;
            assert_eq!(next,rev+1);
            assert!(!exists("scoped_grant",&key)?&&exists("scoped_limited_grant",&key)?);
            assert_eq!(audit_pair(next,&id)?,[b"all".to_vec(),b"0".to_vec(),b"include".to_vec(),b"2".to_vec()]);
            g.grants.get_mut(&(kind.into(),subject.into())).unwrap()
                .retain(|(role,scope)|role!="reader"||scope!=PROJECT);
            g.revision=next;
            g.limited=data_scope::load(&db,&g)?;
            assert!(g.limited.contains(kind,subject,PROJECT,"reader"));
            restricted.push((kind,subject,id));
        }

        server.abort();
        let _=server.await;
        for (kind,subject,id) in restricted{
            let key=only_subject(kind,subject);
            let rev=g.revision;
            let q=|selected,all|target(rev,kind,subject,selected,all);
            // Expanding requires an explicit mode and both IAM permissions,
            // but not ListZones or a live DNS service.
            assert_eq!(prepare_expand(&g,"bob",q("expand-operator",false),&id).err().unwrap().0,StatusCode::BAD_REQUEST);
            assert_eq!(prepare_expand(&g,"bob",q(ROLE,true),&id).err().unwrap().0,StatusCode::FORBIDDEN);
            let corrupt=prepare_expand(&g,"bob",q("expand-operator",true),&id).ok().unwrap();
            assert_eq!(db.committed(||->R<_>{
                add_grant(&db,kind,subject,"reader",PROJECT)?;
                corrupt.stage(&db,&g)
            }).err().unwrap().0,StatusCode::CONFLICT);
            let rollback=prepare_expand(&g,"bob",q("expand-operator",true),&id).ok().unwrap();
            assert_eq!(db.committed(||->R<()>{
                rollback.stage(&db,&g)?;
                assert!(exists("scoped_grant",&key)?);
                assert!(!exists("scoped_limited_grant",&key)?);
                Err(bad("fixture aborts limited-to-full"))
            }).err().unwrap().0,StatusCode::BAD_REQUEST);
            assert!(!exists("scoped_grant",&key)?&&exists("scoped_limited_grant",&key)?);
            assert_eq!(revision(&db,false)?,rev);
            assert!(db.one(&format!("SELECT 1 FROM scoped_limited_grant_replacement WHERE revision={}",rev+1))?.is_none());
            let proof=prepare_expand(&g,"bob",q("expand-operator",true),&id).ok().unwrap();
            let (next,previous)=db.committed(||proof.stage(&db,&g)).map_err(|e|e.1.to_string())?;
            assert_eq!((next,previous),(rev+1,id.clone()));
            assert!(exists("scoped_grant",&key)?&&!exists("scoped_limited_grant",&key)?);
            assert!(!exists("scoped_limited_grant_resource",&format!("grant_id={}",bin(&id)))?);
            assert_eq!(audit_pair(next,&id)?,[b"include".to_vec(),b"2".to_vec(),b"all".to_vec(),b"0".to_vec()]);
            g.grants.entry((kind.into(),subject.into())).or_default().push(("reader".into(),PROJECT.into()));
            g.revision=next;
            g.limited=data_scope::load(&db,&g)?;
            assert!(!g.limited.contains(kind,subject,PROJECT,"reader"));
        }
        assert_eq!(revision(&db,false)?,21);
        session_test::verify(&db).await
    }
}
