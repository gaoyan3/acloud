//! Opt-in, primary-DB session storage. Cookies remain opaque, and neither
//! role nor scope is kept in the session row.
use super::*;

const UNAVAILABLE:Fault=Fault(StatusCode::SERVICE_UNAVAILABLE,"IAM 会话存储暂不可用");
const DISABLED:Fault=Fault(StatusCode::UNAUTHORIZED,"用户名或密码错误");
const CAPACITY:Fault=Fault(StatusCode::SERVICE_UNAVAILABLE,"会话容量已满");
const LIMIT:u64=1000;
pub(super) const TTL:u32=28800;

pub(super) struct Store {
    slots:Arc<tokio::sync::Semaphore>,
}

impl Store {
    pub(super) fn from_env(catchup:bool,db:&Db)->Result<Option<Self>,String>{
        match std::env::var("ACLOUD_IAM_SHARED_SESSIONS").as_deref(){
            Ok("0")|Err(std::env::VarError::NotPresent)=>Ok(None),
            Ok("1")=>{
                if !catchup{return Err("ACLOUD_IAM_SHARED_SESSIONS requires ACLOUD_IAM_SNAPSHOT_CATCHUP=1".into());}
                let schema_error=||"shared session schema missing: apply IAM ddl.sql before enabling".to_owned();
                db.one("SELECT digest,user_id,expires_at FROM scoped_console_session LIMIT 0").map_err(|_|schema_error())?;
                db.one("SELECT id FROM scoped_console_session_guard WHERE id=1")
                    .map_err(|_|schema_error())?.ok_or_else(schema_error)?;
                Ok(Some(Self{slots:Arc::new(tokio::sync::Semaphore::new(8))}))
            }
            _=>Err("ACLOUD_IAM_SHARED_SESSIONS must be 0 or 1".into()),
        }
    }

    async fn run<T:Send+'static>(&self,config:&Config,operation:impl FnOnce(&Db)->R<T>+Send+'static)->R<T>{
        let permit=self.slots.clone().try_acquire_owned().map_err(|_|UNAVAILABLE)?;
        let config=config.clone();
        let work=tokio::task::spawn_blocking(move||{
            let _permit=permit;
            let db=Db::open_session(&config,2,true).map_err(|_|UNAVAILABLE)?;
            operation(&db)
        });
        tokio::time::timeout(Duration::from_millis(1500),work).await
            .map_err(|_|UNAVAILABLE)?.map_err(|_|UNAVAILABLE)?
    }

    pub(super) async fn lookup(&self,db:&Config,key:[u8;32])->R<Option<(String,u64)>>{
        self.run(db,move|db|{
            // One statement snapshots the exact indexed digest and the
            // authority's committed revision together. DB time owns expiry.
            let row=db.one(&format!("SELECT revision,COALESCE(
                (SELECT user_id FROM scoped_console_session
                 WHERE digest={} AND expires_at>UTC_TIMESTAMP(6)
                 AND NOT EXISTS (SELECT 1 FROM scoped_person_signin_block b
                                 WHERE b.user_id=scoped_console_session.user_id)
                 AND NOT EXISTS (SELECT 1 FROM scoped_person_reset_hold h
                                 WHERE h.user_id=scoped_console_session.user_id)),'')
                FROM scoped_revision WHERE id=1",bin(key))).map_err(|_|UNAVAILABLE)?
                .ok_or(UNAVAILABLE)?;
            let [rev,user]:[Vec<u8>;2]=row.try_into().map_err(|_|UNAVAILABLE)?;
            let revision=number(&rev).map_err(|_|UNAVAILABLE)?;
            let user=utf8(&user).map_err(|_|UNAVAILABLE)?;
            Ok((!user.is_empty()).then(||(user.to_owned(),revision)))
        }).await
    }

    pub(super) async fn revoke(&self,db:&Config,key:[u8;32])->R<()>{
        self.run(db,move|db|drop_digest(db,key)).await
    }

    pub(super) async fn issue(&self,db:&Config,previous:Option<[u8;32]>,key:[u8;32],user:String,expected:u64)->R<()>{
        self.run(db,move|db|{
            let result=db.committed(||->Result<(),IssueError>{
                // Do not mint a session based on a retired login/policy graph.
                // Lock the version before the session-only lock, consistent
                // with the scoped writer's order for changes to user rows.
                let rev=db.one("SELECT revision FROM scoped_revision WHERE id=1 FOR SHARE")?
                    .ok_or_else(||"missing scoped revision".to_owned())?;
                if number(&rev[0])?!=expected{return Err(IssueError::Store);}
                let id=bin(&user);
                if db.one(&format!("SELECT 1 WHERE
                    EXISTS(SELECT 1 FROM scoped_person_signin_block WHERE user_id={id})
                    OR EXISTS(SELECT 1 FROM scoped_person_reset_hold WHERE user_id={id})"))?.is_some(){
                    return Err(IssueError::Disabled);
                }
                db.one("SELECT id FROM scoped_console_session_guard WHERE id=1 FOR UPDATE")?
                    .ok_or_else(||"missing shared session guard".to_owned())?;
                db.exec("DELETE FROM scoped_console_session WHERE expires_at<=UTC_TIMESTAMP(6)")?;
                if let Some(old)=previous{
                    db.exec(&format!("DELETE FROM scoped_console_session WHERE digest={}",bin(old)))?;
                }
                let count=db.one("SELECT COUNT(*) FROM scoped_console_session")?
                    .ok_or_else(||"missing session count".to_owned())?;
                if number(&count[0])?>=LIMIT{return Err(IssueError::Capacity);}
                db.exec(&format!("INSERT INTO scoped_console_session(digest,user_id,expires_at)
                    VALUES({},{},UTC_TIMESTAMP(6)+INTERVAL {} SECOND)",bin(key),bin(&user),TTL))?;
                Ok(())
            });
            result.map_err(|e|match e{IssueError::Capacity=>CAPACITY,IssueError::Disabled=>DISABLED,IssueError::Store=>UNAVAILABLE})
        }).await
    }
}

enum IssueError { Capacity, Disabled, Store }
impl From<String> for IssueError {
    fn from(_:String)->Self{Self::Store}
}

fn drop_digest(db:&Db,key:[u8;32])->R<()>{
    db.exec(&format!("DELETE FROM scoped_console_session WHERE digest={}",bin(key))).map_err(|_|UNAVAILABLE)
}


// Called only under the scoped mutation transaction, with scoped_revision
// locked. The block, all session deletions and the audit commit together.
pub(super) fn set_signin(db:&Db,user:&str,disabled:bool)->R<()>{
    let id=bin(user);
    if disabled{
        db.exec(&format!("INSERT IGNORE INTO scoped_person_signin_block(user_id) VALUES({id})"))?;
        db.exec(&format!("DELETE FROM scoped_console_session WHERE user_id={id}"))?;
    }else{
        db.exec(&format!("DELETE FROM scoped_person_signin_block WHERE user_id={id}"))?;
    }
    Ok(())
}
