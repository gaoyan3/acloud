//! IAM half of an administrative password reset. This stage is not routed.
//! A later Account credential update must happen only after the hold commits.
use super::*;

const ACTION: &str = "iam:ResetPersonalPassword";

pub(super) struct Request<'a> {
    pub(super) expected_revision: u64,
    pub(super) user: &'a str,
    pub(super) operation_id: &'a str,
    pub(super) active_role: Option<&'a ActiveRole>,
}

impl Request<'_> {
    fn valid(&self) -> bool {
        slug(self.user)
            && self.operation_id.len() == 32
            && self.operation_id.bytes().all(|b| b.is_ascii_digit() || matches!(b,b'a'..=b'f'))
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

pub(super) fn begin(app: &App, actor: &str, q: Request<'_>) -> R<Begun> {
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
        if graph.signin_blocked.contains(actor) { return Err(forbidden()); }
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
        Ok(())
    }
}
