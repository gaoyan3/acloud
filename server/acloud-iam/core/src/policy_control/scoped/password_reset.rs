//! Opt-in internal IAM stages for administrative password reset.
//! Account updates the credential after begin commits; only its receipt permits completion.
use super::*;

const ACTION: &str = "iam:ResetPersonalPassword";
pub(super) const VIEW_ACTION:&str="iam:ViewPersonalPasswordReset";

pub(super) const INTERNAL_ROUTE:&str="/internal/iam/account-admin/reset-password";
pub(super) const STATUS_ROUTE:&str="/internal/iam/account-admin/reset-password-status";

pub(super) struct Service {
    write_slots:tokio::sync::Semaphore,
    read_slots:tokio::sync::Semaphore,
}
const BUSY:Fault=Fault(StatusCode::TOO_MANY_REQUESTS,"密码重置请求过多");
const UNAVAILABLE:Fault=Fault(StatusCode::SERVICE_UNAVAILABLE,"密码重置暂不可用；请用同一操作 ID 核对或重试");

pub(super) fn from_env(dev_console:bool,shared_sessions:bool)->Result<Option<Service>,String>{
    match std::env::var("ACLOUD_IAM_PASSWORD_RESET_INTERNAL").as_deref(){
        Ok("0")|Err(std::env::VarError::NotPresent)=>Ok(None),
        Ok("1") if dev_console&&shared_sessions=>Ok(Some(Service{write_slots:tokio::sync::Semaphore::new(2),read_slots:tokio::sync::Semaphore::new(2)})),
        Ok("1")=>Err("ACLOUD_IAM_PASSWORD_RESET_INTERNAL requires the product console and shared sessions".into()),
        _=>Err("ACLOUD_IAM_PASSWORD_RESET_INTERNAL must be 0 or 1".into()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command{
    expected_revision:u64,
    user:String,
    operation_id:String,
    active_role:Option<ActiveRole>,
    password:String,
}
impl Command {
    fn request(&self)->Request<'_>{
        Request{expected_revision:self.expected_revision,user:&self.user,
            operation_id:&self.operation_id,active_role:self.active_role.as_ref()}
    }
    fn valid(&self)->bool{
        self.request().valid()&&self.password.len()<=1024&&!self.password.trim().is_empty()
            &&self.password.chars().take(12).count()==12
    }
}

fn authenticated_cookie(app:&App,req:&super::Request)->R<[u8;32]> {
    app.identity.require_service(req.headers())?;
    if req.uri().query().is_some(){return Err(bad("此接口不接受查询参数"));}
    token(req.headers()).ok_or(Fault(StatusCode::UNAUTHORIZED,"请先登录"))
}

async fn authenticated_session(app:&App,key:[u8;32])->R<(String,u64)>{
    let store=app.shared_sessions.as_ref().ok_or(UNAVAILABLE)?;
    store.lookup(&app.db,key).await?.ok_or(Fault(StatusCode::UNAUTHORIZED,"请先登录"))
}

pub(super) async fn handle_internal(app:&Arc<App>,req:super::Request)->R<Response>{
    let service=app.password_reset.as_ref().ok_or_else(not_found)?;
    let key=authenticated_cookie(app,&req)?;
    let (actor,revision)=authenticated_session(app,key).await?;
    let _permit=service.write_slots.try_acquire().map_err(|_|BUSY)?;
    let command:Command=body(req).await?;
    if !command.valid(){return Err(bad("无效的改密请求"));}
    snapshot_refresh::Refresh::require_observed(app,Some(revision)).await?;

    let mutating_app=app.clone();
    let (started,command,actor)=blocking_with_policy_entry(move||{
        let started=begin(&mutating_app,&actor,key,command.request())?;
        Ok::<_,Fault>((started,command,actor))
    }).await.map_err(|_|UNAVAILABLE)??;
    let (state,revision)=if let Begun::Completed(revision)=started{
        // This status is historical, not confirmation of the newly supplied
        // credential. In particular, never send it to Account.
        ("already_completed",revision)
    }else{
        // Locks and DB handles from begin have been released. No internal
        // retry: an uncertain reply leaves the hold in place.
        let receipt=app.identity.reset_password(&command.user,&command.operation_id,&command.password).await?;
        drop(command.password);
        snapshot_refresh::Refresh::require(app).await?;
        let mutating_app=app.clone();
        let result=blocking_with_policy_entry(move||complete(&mutating_app,&actor,receipt))
            .await.map_err(|_|UNAVAILABLE)??;
        match result{
            Finished::New(revision)=>("completed",revision),
            Finished::Already(revision)=>("already_completed",revision),
        }
    };
    Ok(([(header::CACHE_CONTROL,"no-store")],
        Json(json!({"state":state,"revision":revision,"operation_id":command.operation_id}))).into_response())
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusQuery{
    user:String,
    operation_id:Option<String>,
    active_role:Option<ActiveRole>,
}

pub(super) async fn handle_status(app:&Arc<App>,req:super::Request)->R<Response>{
    let service=app.password_reset.as_ref().ok_or_else(not_found)?;
    let key=authenticated_cookie(app,&req)?;
    let (actor,observed)=authenticated_session(app,key).await?;
    let _permit=service.read_slots.try_acquire().map_err(|_|BUSY)?;
    let q:StatusQuery=body(req).await?;
    if !slug(&q.user)||q.operation_id.as_deref().is_some_and(|id|!valid_operation(id)){
        return Err(bad("无效的改密状态查询"));
    }
    snapshot_refresh::Refresh::require_observed(app,Some(observed)).await?;
    let app=app.clone();
    let result=blocking_with_policy_entry(move||read_status(&app,&actor,key,q)).await.map_err(|_|UNAVAILABLE)??;
    Ok(Json(result).into_response())
}

fn read_status(app:&App,actor:&str,key:[u8;32],q:StatusQuery)->R<Value>{
    let g=app.live.load_full();
    let db=Db::open_session(&app.db,2,true)?;
    let read=||->R<Value>{
        if revision(&db,false)?!=g.revision{return Err(conflict());}
        if g.signin_blocked.contains(actor)||db.one(&format!("SELECT 1 FROM scoped_console_session
            WHERE digest={} AND user_id={} AND expires_at>UTC_TIMESTAMP(6)",bin(key),bin(actor)))?.is_none(){
            return Err(forbidden());
        }
        let target=g.user_arn(&q.user).filter(|_|g.users.contains_key(&q.user)).ok_or_else(forbidden)?;
        default_roles::require(&g,actor,"system","iam:ViewAccountConsole",None,q.active_role.as_ref())?;
        default_roles::require(&g,actor,"system",VIEW_ACTION,Some(target),q.active_role.as_ref())?;
        let user=bin(&q.user);
        let filter=match q.operation_id.as_deref(){
            Some(id)=>format!("o.operation_id={} AND o.user_id={user}",bin(id)),
            None=>format!("h.user_id={user}"),
        };
        let row=db.one(&format!("SELECT o.operation_id,o.started_revision,
            COALESCE(CAST(o.completed_revision AS CHAR),''),h.operation_id IS NOT NULL
            FROM scoped_person_reset_operation o LEFT JOIN scoped_person_reset_hold h
                ON h.operation_id=o.operation_id AND h.user_id=o.user_id
            WHERE {filter} LIMIT 1"))?;
        let Some(row)=row else{return Ok(json!({"state":"none","revision":g.revision}));};
        let operation=utf8(&row[0])?;
        let started=number(&row[1])?;
        let held=number(&row[3])?==1;
        if started>g.revision{return Err(UNAVAILABLE);}
        if row[2].is_empty()&&held{
            Ok(json!({"state":"iam_pending","revision":g.revision,"operation_id":operation,"started_revision":started}))
        }else if !row[2].is_empty()&&!held{
            let completed=number(&row[2])?;
            if completed<=started||completed>g.revision{return Err(UNAVAILABLE);}
            Ok(json!({"state":"iam_completed","revision":g.revision,"operation_id":operation,
                "started_revision":started,"completed_revision":completed}))
        }else{
            Err(UNAVAILABLE)
        }
    };
    let result=db.read_only(||Ok(read()))??;
    // The graph and SQL rows are from one revision; don't return it following
    // an intervening commit, including one that revokes the reader's Policy.
    if revision(&db,false)?!=g.revision{return Err(conflict());}
    Ok(result)
}

fn valid_operation(operation:&str)->bool{
    operation.len()==32 && operation.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))
}

pub(super) struct Request<'a> {
    pub(super) expected_revision: u64,
    pub(super) user: &'a str,
    pub(super) operation_id: &'a str,
    pub(super) active_role: Option<&'a ActiveRole>,
}

impl Request<'_> {
    fn valid(&self) -> bool {
        slug(self.user)&&valid_operation(self.operation_id)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Begun {
    // Safe to proceed to Account only after the transaction has committed.
    New(u64),
    Pending,
    // Informational only: not a confirmation of any submitted password.
    Completed(u64),
}

pub(super) fn begin(app: &App, actor: &str, session: [u8;32], q: Request<'_>) -> R<Begun> {
    if app.shared_sessions.is_none() {
        return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"改密需要启用共享会话"));
    }
    if !q.valid() { return Err(bad("无效的改密请求")); }
    let _publisher = app.publisher.lock().map_err(|_| Fault(StatusCode::SERVICE_UNAVAILABLE,"更新暂不可用"))?;
    let graph = app.live.load_full();
    let db = Db::open(&app.db)?;
    let (outcome,next) = db.committed(|| -> R<_> {
        let current = revision(&db,true)?;
        if current != graph.revision || current != q.expected_revision { return Err(conflict()); }
        // A request admitted before logout or global disable cannot use that
        // stale session to start a new identity operation.
        if graph.signin_blocked.contains(actor) || db.one(&format!("SELECT 1 FROM scoped_console_session
            WHERE digest={} AND user_id={} AND expires_at>UTC_TIMESTAMP(6) FOR SHARE",bin(session),bin(actor)))?.is_none() {
            return Err(forbidden());
        }
        let target = graph.user_arn(q.user).filter(|_|graph.users.contains_key(q.user)).ok_or_else(forbidden)?;
        default_roles::require(&graph,actor,"system","iam:ViewAccountConsole",None,q.active_role)?;
        default_roles::require(&graph,actor,"system",ACTION,Some(target),q.active_role)?;
        let outcome = stage(&db,actor,&q,current)?;
        let next = if let Begun::New(revision) = outcome {
            let next = load(&db,&app.registry,&app.remote,Some(&graph))
                .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"改密暂停未能提交"))?;
            if next.revision != revision || !next.signin_blocked.contains(q.user) { return Err(conflict()); }
            Some(next)
        } else { None };
        Ok((outcome,next))
    })?;
    if let Some(graph) = next {
        let rev = graph.revision;
        app.live.store(Arc::new(graph));
        app.published.send_replace(rev);
    }
    Ok(outcome)
}

// Caller owns the scoped_revision write lock and transaction, and has
// authorized this exact target. Session issuance uses a shared lock on it.
fn stage(db: &Db, actor: &str, q: &Request<'_>, revision: u64) -> R<Begun> {
    let user = bin(q.user);
    let operation = bin(q.operation_id);
    let held = db.one(&format!("SELECT operation_id FROM scoped_person_reset_hold WHERE user_id={user} FOR UPDATE"))?;
    if let Some(row) = db.one(&format!("SELECT user_id,COALESCE(CAST(completed_revision AS CHAR),'')
        FROM scoped_person_reset_operation WHERE operation_id={operation} FOR UPDATE"))? {
        if utf8(&row[0])? != q.user { return Err(conflict()); }
        if !row[1].is_empty() { return Ok(Begun::Completed(number(&row[1])?)); }
        if held.as_ref().is_some_and(|r| r[0].as_slice()==q.operation_id.as_bytes()) {
            return Ok(Begun::Pending);
        }
        return Err(conflict());
    }
    if held.is_some() { return Err(conflict()); }
    let next = revision.checked_add(1).ok_or_else(conflict)?;
    db.exec(&format!("INSERT INTO scoped_person_reset_operation(operation_id,user_id,started_revision)
        VALUES({operation},{user},{next})"))?;
    db.exec(&format!("INSERT INTO scoped_person_reset_hold(user_id,operation_id) VALUES({user},{operation})"))?;
    db.exec(&format!("DELETE FROM scoped_console_session WHERE user_id={user}"))?;
    db.exec(&format!("INSERT INTO scoped_audit(revision,actor,operation,target)
        VALUES({next},{},'begin_person_password_reset',{user})",bin(actor)))?;
    db.exec(&format!("UPDATE scoped_revision SET revision={next} WHERE id=1"))?;
    Ok(Begun::New(next))
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Finished { New(u64), Already(u64) }

pub(super) fn complete(app:&App,actor:&str,receipt:account_product::ResetReceipt)->R<Finished>{
    if app.shared_sessions.is_none(){
        return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"改密需要启用共享会话"));
    }
    let _publisher=app.publisher.lock().map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"更新暂不可用"))?;
    let graph=app.live.load_full();
    let db=Db::open(&app.db)?;
    let (result,next)=db.committed(||->R<_>{
        let current=revision(&db,true)?;
        if current!=graph.revision{return Err(conflict());}
        let result=finish(&db,actor,&receipt,current)?;
        let next=if let Finished::New(revision)=result{
            let next=load(&db,&app.registry,&app.remote,Some(&graph))
                .map_err(|_|Fault(StatusCode::SERVICE_UNAVAILABLE,"改密完成状态未能提交"))?;
            if next.revision!=revision{return Err(conflict());}
            Some(next)
        }else{None};
        Ok((result,next))
    })?;
    if let Some(graph)=next{
        let revision=graph.revision;
        app.live.store(Arc::new(graph));
        app.published.send_replace(revision);
    }
    Ok(result)
}

// Only an exact Account receipt may complete the still-current hold. A
// replay must never clear a newer hold or delete a fresh session.
fn finish(db:&Db,actor:&str,receipt:&account_product::ResetReceipt,revision:u64)->R<Finished>{
    let user=bin(receipt.subject());
    let operation=bin(receipt.operation());
    let held=db.one(&format!("SELECT operation_id FROM scoped_person_reset_hold
        WHERE user_id={user} FOR UPDATE"))?;
    let row=db.one(&format!("SELECT user_id,started_revision,COALESCE(CAST(completed_revision AS CHAR),'')
        FROM scoped_person_reset_operation WHERE operation_id={operation} FOR UPDATE"))?.ok_or_else(conflict)?;
    if row[0]!=receipt.subject().as_bytes()||number(&row[1])?>revision{return Err(conflict());}
    let same_hold=held.as_ref().is_some_and(|r|r[0].as_slice()==receipt.operation().as_bytes());
    if !row[2].is_empty(){
        let completed=number(&row[2])?;
        if same_hold||completed>revision{return Err(conflict());}
        return Ok(Finished::Already(completed));
    }
    if !same_hold{return Err(conflict());}
    let next=revision.checked_add(1).ok_or_else(conflict)?;
    db.exec(&format!("UPDATE scoped_person_reset_operation SET completed_revision={next}
        WHERE operation_id={operation} AND user_id={user} AND completed_revision IS NULL"))?;
    db.exec(&format!("DELETE FROM scoped_person_reset_hold WHERE user_id={user} AND operation_id={operation}"))?;
    db.exec(&format!("INSERT INTO scoped_audit(revision,actor,operation,target)
        VALUES({next},{},'finish_person_password_reset',{user})",bin(actor)))?;
    db.exec(&format!("UPDATE scoped_revision SET revision={next} WHERE id=1"))?;
    Ok(Finished::New(next))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OP: &str = "1234567890abcdef1234567890abcdef";
    const OTHER: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn validates_only_stable_subject_and_operation_shapes() {
        let q = |user,operation_id| Request{user,operation_id,expected_revision:7,active_role:None};
        assert!(q("user-id",OP).valid());
        assert!(!q("User name",OP).valid());
        assert!(!q("user-id","1234567890ABCDEF1234567890ABCDEF").valid());
        assert!(!q("user-id","").valid());
    }

    #[test]
    #[ignore = "requires isolated empty MySQL IAM schema"]
    fn mysql_password_reset_hold_start_is_atomic_and_idempotent() -> Result<(),String> {
        if std::env::var("ACLOUD_TEST_ISOLATED_MYSQL").as_deref()!=Ok("1")
            ||std::env::var("POLICY_MYSQL_HOST").as_deref()!=Ok("127.0.0.1")
            ||std::env::var("POLICY_MYSQL_DB").as_deref()!=Ok("acloud-iam")
            ||std::env::var_os("POLICY_MYSQL_SOCKET").is_some() {
            return Err("requires disposable loopback IAM test database".into());
        }
        let config=Config::load()?;
        let db=Db::open(&config)?;
        if db.one("SELECT id FROM scoped_user LIMIT 1")?.is_some()
            ||db.one("SELECT id FROM scoped_revision LIMIT 1")?.is_some() {
            return Err("test requires an empty prepared schema".into());
        }
        db.committed(|| -> Result<(),String> {
            db.exec("INSERT INTO scoped_revision VALUES(1,7)")?;
            db.exec("INSERT INTO scoped_user VALUES('target','Target'),('unrelated','Unrelated')")?;
            for (byte,user) in [(1,"target"),(2,"target"),(3,"unrelated")] {
                db.exec(&format!("INSERT INTO scoped_console_session VALUES({},{},UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)",bin([byte;32]),bin(user)))?;
            }
            // An audit insert conflict occurs after staging the hold and deletion.
            db.exec("INSERT INTO scoped_audit(revision,actor,operation,target) VALUES(8,'fixture','fixture','fixture')")?;
            Ok(())
        })?;
        let attempt = |expected_revision,user,operation_id| db.committed(|| -> R<_> {
            let current=revision(&db,true)?;
            if expected_revision!=current { return Err(conflict()); }
            stage(&db,"fixture",&Request{expected_revision,user,operation_id,active_role:None},current)
        });
        let counts = || -> Result<Vec<u64>,String> {
            let row=db.one("SELECT
                (SELECT COUNT(*) FROM scoped_person_reset_operation),
                (SELECT COUNT(*) FROM scoped_person_reset_hold),
                (SELECT COUNT(*) FROM scoped_console_session WHERE user_id='target'),
                (SELECT COUNT(*) FROM scoped_console_session WHERE user_id='unrelated'),
                (SELECT COUNT(*) FROM scoped_audit WHERE operation='begin_person_password_reset'),
                (SELECT revision FROM scoped_revision WHERE id=1)")?.ok_or("missing counts")?;
            row.iter().map(|v|number(v)).collect()
        };
        assert_eq!(attempt(6,"target",OP).unwrap_err().0,StatusCode::CONFLICT);
        assert_eq!(attempt(7,"target",OP).unwrap_err().0,StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(counts()?,[0,0,2,1,0,7]);
        db.exec("DELETE FROM scoped_audit WHERE revision=8 AND operation='fixture'")?;
        assert!(matches!(attempt(7,"target",OP),Ok(Begun::New(8))));
        assert_eq!(counts()?,[1,1,0,1,1,8]);
        assert!(matches!(attempt(8,"target",OP),Ok(Begun::Pending)));
        assert_eq!(attempt(8,"target",OTHER).unwrap_err().0,StatusCode::CONFLICT);
        assert_eq!(attempt(8,"unrelated",OP).unwrap_err().0,StatusCode::CONFLICT);
        assert_eq!(counts()?,[1,1,0,1,1,8]);

        let finish_op=|id,operation|db.committed(||->R<_>{
            let current=revision(&db,true)?;
            finish(&db,"fixture",&account_product::ResetReceipt::fixture(id,operation),current)
        });
        assert_eq!(finish_op("unrelated",OP).unwrap_err().0,StatusCode::CONFLICT);
        assert_eq!(finish_op("target",OTHER).unwrap_err().0,StatusCode::CONFLICT);
        assert_eq!(counts()?,[1,1,0,1,1,8]);
        db.exec("INSERT INTO scoped_person_signin_block VALUES('target')")?;
        db.exec("INSERT INTO scoped_audit(revision,actor,operation,target) VALUES(9,'fixture','fixture','fixture')")?;
        assert_eq!(finish_op("target",OP).unwrap_err().0,StatusCode::SERVICE_UNAVAILABLE);
        assert!(db.one("SELECT 1 FROM scoped_person_reset_operation WHERE completed_revision IS NULL")?.is_some());
        assert_eq!(counts()?,[1,1,0,1,1,8]);
        db.exec("DELETE FROM scoped_audit WHERE revision=9 AND operation='fixture'")?;
        assert_eq!(finish_op("target",OP).unwrap(),Finished::New(9));
        assert_eq!(counts()?,[1,0,0,1,1,9]);
        assert!(db.one("SELECT 1 FROM scoped_person_signin_block WHERE user_id='target'")?.is_some());
        assert!(db.one("SELECT 1 FROM scoped_audit WHERE revision=9 AND operation='finish_person_password_reset'")?.is_some());
        assert_eq!(finish_op("target",OP).unwrap(),Finished::Already(9));
        assert!(matches!(attempt(9,"target",OTHER),Ok(Begun::New(10))));
        assert_eq!(finish_op("target",OP).unwrap(),Finished::Already(9));
        assert_eq!(counts()?,[2,1,0,1,2,10]);
        assert_eq!(db.one("SELECT operation_id FROM scoped_person_reset_hold WHERE user_id='target'")?.unwrap()[0],
            OTHER.as_bytes());
        Ok(())
    }
}
