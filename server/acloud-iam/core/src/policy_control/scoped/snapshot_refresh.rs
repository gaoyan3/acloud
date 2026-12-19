//! Opt-in request-driven convergence for a replica on the same MySQL primary.
//! This is not shared-session support or multiple-writer admission.
use super::*;

const UNAVAILABLE:Fault=Fault(StatusCode::SERVICE_UNAVAILABLE,"IAM 授权快照尚未就绪");

pub(super) struct Refresh {
    slots:Arc<tokio::sync::Semaphore>,
}

impl Refresh {
    pub(super) fn enabled()->Self {
        Self{slots:Arc::new(tokio::sync::Semaphore::new(8))}
    }

    pub(super) fn from_env()->Result<Option<Self>,String>{
        match std::env::var("ACLOUD_IAM_SNAPSHOT_CATCHUP").as_deref(){
            Ok("1")=>Ok(Some(Self::enabled())),
            Ok("0")|Err(std::env::VarError::NotPresent)=>Ok(None),
            _=>Err("ACLOUD_IAM_SNAPSHOT_CATCHUP must be 0 or 1".into()),
        }
    }

    pub(super) async fn require(app:&Arc<App>)->R<()>{
        let Some(refresh)=app.snapshot_refresh.as_ref() else{return Ok(());};
        let permit=refresh.slots.clone().try_acquire_owned().map_err(|_|UNAVAILABLE)?;
        let app=app.clone();
        let operation=tokio::task::spawn_blocking(move||{
            let _permit=permit;
            check_or_reload(&app)
        });
        tokio::time::timeout(Duration::from_millis(1500),operation).await
            .map_err(|_|UNAVAILABLE)?.map_err(|_|UNAVAILABLE)?
    }
}

fn check_or_reload(app:&App)->R<()>{
    // This proof is taken after the request arrived, not reused from an old
    // TTL or from the readiness of the independent Policy service.
    let db=Db::open_session(&app.db,2,true).map_err(|_|UNAVAILABLE)?;
    let observed=revision(&db,false).map_err(|_|UNAVAILABLE)?;
    let installed=app.live.load().revision;
    if observed==installed{return Ok(());}
    if observed<installed{return Err(UNAVAILABLE);}

    // Do not queue a burst of redundant compiles or replace a local writer's
    // publication. A busy replica briefly refuses reads rather than reusing
    // stale permissions.
    let _writer=app.publisher.try_lock().map_err(|_|UNAVAILABLE)?;
    let previous=app.live.load_full();
    let current=revision(&db,false).map_err(|_|UNAVAILABLE)?;
    if current==previous.revision{return Ok(());}
    if current<previous.revision||current<observed{return Err(UNAVAILABLE);}

    let candidate=db.read_only(||load(&db,&app.registry,&app.remote,Some(&previous)))
        .map_err(|_|UNAVAILABLE)?;
    if candidate.revision<current||candidate.users.is_empty()
        ||revision(&db,false).map_err(|_|UNAVAILABLE)?!=candidate.revision{
        return Err(UNAVAILABLE);
    }
    let revision=candidate.revision;
    app.live.store(Arc::new(candidate));
    app.published.send_replace(revision);
    eprintln!("{}",json!({"event":"iam_snapshot_catchup","service":"acloud-iam-server",
        "previous_revision":previous.revision,"revision":revision}));
    Ok(())
}
