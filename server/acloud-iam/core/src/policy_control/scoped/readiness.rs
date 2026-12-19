//! Read-only readiness probe. It never loads or publishes a graph, and never
//! replaces per-request authorization or the publisher's liveness endpoint.
use super::*;

const NOT_READY:Fault=Fault(StatusCode::SERVICE_UNAVAILABLE,"未就绪");

pub(super) async fn is_ready(app:&Arc<App>)->bool{
    let Ok(permit)=app.readiness_slots.clone().try_acquire_owned() else{return false;};
    let view=app.live.load_full();
    let Evaluator::Remote{client,hash,..}=&view.evaluator else{return false;};
    let expected=view.revision;
    let permit=Arc::new(permit);
    let db_permit=permit.clone();
    let worker=app.clone();
    let db_proof=tokio::task::spawn_blocking(move||{
        // Keep the slot while the blocking SQL worker is alive, even if
        // its HTTP caller has already hit the readiness deadline.
        let _permit=db_permit;
        let db=Db::open_session(&worker.db,2,true).map_err(|_|NOT_READY)?;
        db.read_only(||{
            if revision(&db,false)?!=expected{return Err("snapshot revision mismatch".into());}
            db.one("SELECT user_id,operation_id FROM scoped_person_reset_hold LIMIT 0")?;
            if worker.shared_sessions.is_some(){
                db.one("SELECT digest,user_id,expires_at FROM scoped_console_session LIMIT 0")?;
                db.one("SELECT user_id FROM scoped_person_signin_block LIMIT 0")?;
                db.one("SELECT id FROM scoped_console_session_guard WHERE id=1")
                    ?.ok_or_else(||"session guard unavailable".to_owned())?;
            }
            Ok(())
        }).map_err(|_|NOT_READY)
    });
    let proof=async{
        tokio::try_join!(
            async {db_proof.await.map_err(|_|NOT_READY)?},
            async {client.probe_snapshot(expected,hash).await.map_err(|_|NOT_READY)},
        )?;
        // No readiness for a graph replaced while its proofs were in flight.
        if !Arc::ptr_eq(&view,&app.live.load_full()){return Err(NOT_READY);}
        Ok::<_,Fault>(())
    };
    matches!(tokio::time::timeout(Duration::from_millis(900),proof).await,Ok(Ok(())))
}
