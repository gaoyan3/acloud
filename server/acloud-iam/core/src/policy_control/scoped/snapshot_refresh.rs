//! Opt-in request-driven convergence for a replica on the same MySQL primary.
//! This is not shared-session support or multiple-writer admission.
use super::*;

const ADMISSION_BUDGET:Duration=Duration::from_millis(1500);
const COALESCE_BUDGET:Duration=Duration::from_millis(500);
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
        Self::require_observed(app,None).await
    }

    pub(super) async fn require_observed(app:&Arc<App>,observed:Option<u64>)->R<()>{
        let Some(refresh)=app.snapshot_refresh.as_ref() else{return Ok(());};
        // The shared-session query may already carry this request's commit
        // proof. A mismatch always falls through to a fresh check.
        if observed==Some(app.live.load().revision){return Ok(());}
        tokio::time::timeout(ADMISSION_BUDGET,async{
            let AtLeast(required)=refresh.probe(app).await? else{return Ok(());};
            // The first probe has released its blocking DB slot. Take a new
            // receiver here: its current value covers a publish between the
            // busy response and subscription.
            let published=app.published.subscribe();
            tokio::time::timeout(COALESCE_BUDGET,wait_until_published(published,required)).await
                .map_err(|_|UNAVAILABLE)??;
            // A watch notification is not a freshness proof. Probe the DB
            // again after waking; do not wait or replay a request repeatedly.
            match refresh.probe(app).await? {
                Current=>Ok(()),
                AtLeast(_)=>Err(UNAVAILABLE),
            }
        }).await.map_err(|_|UNAVAILABLE)?
    }

    async fn probe(&self,app:&Arc<App>)->R<Admission>{
        let permit=self.slots.clone().try_acquire_owned().map_err(|_|UNAVAILABLE)?;
        let app=app.clone();
        tokio::task::spawn_blocking(move||{
            let _permit=permit;
            check_or_reload(&app)
        }).await.map_err(|_|UNAVAILABLE)?
    }
}

enum Admission { Current, AtLeast(u64) }
use Admission::{AtLeast,Current};

async fn wait_until_published(mut published:tokio::sync::watch::Receiver<u64>,required:u64)->R<()>{
    loop{
        if *published.borrow_and_update()>=required{return Ok(());}
        published.changed().await.map_err(|_|UNAVAILABLE)?;
    }
}

fn check_or_reload(app:&App)->R<Admission>{
    // This proof is taken after the request arrived, not reused from an old
    // TTL or from the readiness of the independent Policy service.
    let db=Db::open_session(&app.db,2,true).map_err(|_|UNAVAILABLE)?;
    let observed=revision(&db,false).map_err(|_|UNAVAILABLE)?;
    let installed=app.live.load().revision;
    if observed==installed{return Ok(Current);}
    if observed<installed{return Err(UNAVAILABLE);}

    // Do not queue blocking compiles behind an active publication.
    let _writer=match app.publisher.try_lock(){
        Ok(writer)=>writer,
        Err(std::sync::TryLockError::WouldBlock)=>return Ok(AtLeast(observed)),
        Err(std::sync::TryLockError::Poisoned(_))=>return Err(UNAVAILABLE),
    };
    let previous=app.live.load_full();
    let current=revision(&db,false).map_err(|_|UNAVAILABLE)?;
    if current==previous.revision{return Ok(Current);}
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
    Ok(Current)
}

#[cfg(test)]
mod tests{
    use super::*;

    #[tokio::test]
    async fn catches_publication_before_subscribing(){
        let (tx,_)=tokio::sync::watch::channel(4);
        tx.send_replace(6);
        assert!(wait_until_published(tx.subscribe(),6).await.is_ok());
    }

    #[tokio::test]
    async fn refuses_to_wake_for_an_older_graph(){
        let (tx,rx)=tokio::sync::watch::channel(4);
        let pending=wait_until_published(rx,6);
        tokio::pin!(pending);
        tx.send_replace(5);
        assert!(tokio::time::timeout(Duration::from_millis(5),&mut pending).await.is_err());
        tx.send_replace(6);
        assert!(pending.await.is_ok());
    }

    #[tokio::test]
    async fn closed_channel_without_required_graph_is_unavailable(){
        let (tx,rx)=tokio::sync::watch::channel(4);
        drop(tx);
        let error=wait_until_published(rx,6).await.unwrap_err();
        assert_eq!(error.0,StatusCode::SERVICE_UNAVAILABLE);
    }
}
