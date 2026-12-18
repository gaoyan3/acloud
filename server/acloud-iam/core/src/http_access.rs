//! HTTP access logging with only server-defined fields. The bounded buffer and
//! dedicated writer keep the HTTP path independent of container log I/O.
use axum::{
    extract::{Request, State},
    http::Method,
    middleware::Next,
    response::Response,
};
use serde::Serialize;
use std::{
    io::{self, Write},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, SyncSender},
        Arc,
    },
    time::Instant,
};

const CAPACITY: usize = 1024;
const POLICY_ROWS_CAPACITY: usize = 4096;

#[derive(Clone, Copy)]
pub struct Route {
    name: &'static str,
    quiet_on_success: bool,
}

impl Route {
    pub const fn named(name: &'static str) -> Self {
        Self {
            name,
            quiet_on_success: false,
        }
    }

    /// Suppress successful health probes and repetitive sync polls, not errors.
    pub const fn quiet(name: &'static str) -> Self {
        Self {
            name,
            quiet_on_success: true,
        }
    }

    pub const fn unmatched() -> Self {
        Self::named("unmatched")
    }
}

/// An optional response extension for an already-computed authorization result.
/// Never include request identities, actions, resources, policies, or tokens.
#[derive(Clone, Copy, Default, Serialize)]
pub struct DecisionCounts {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    pub allow: usize,
    pub explicit_deny: usize,
    pub implicit_deny: usize,
    pub indeterminate: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub stale: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub cancelled: usize,
    #[cfg(feature = "scoped-policy")]
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub(crate) policy_failure: Option<PolicyFailure>,
}

/// Fixed codes from the authenticated Policy handler, carried only in local
/// response extensions. No raw request values or snapshot fingerprints.
#[cfg(feature = "scoped-policy")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PolicyFailureReason {
    NoActiveSnapshot,
    SnapshotBehind,
    SnapshotAhead,
    SnapshotFingerprintMismatch,
    SnapshotWaitExpired,
    RevisionFloorAhead,
    WorkspaceProjectComputeLimit,
    WorkspaceProjectResponseLimit,
    KubernetesCollectionCheckLimit,
    KubernetesCollectionComputeLimit,
    KubernetesCollectionResponseLimit,
    AccountCollectionComputeLimit,
    AccountCollectionResponseLimit,
    GroupSourceComputeLimit,
    GroupSourceResponseLimit,
}

#[cfg(feature = "scoped-policy")]
#[derive(Clone, Copy, Serialize)]
pub(crate) struct PolicyFailure {
    pub requested_revision: u64,
    pub policy_failure_reason: PolicyFailureReason,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Explicit allowlist for trusted scoped Policy details, never raw HTTP data.
#[derive(Clone, Serialize)]
pub(crate) struct PolicyLogRow {
    pub check_index: usize,
    pub principal: String,
    pub action: String,
    pub resource: String,
    pub resource_type: String,
    pub policy_basis: &'static str,
    pub decision: Option<&'static str>,
}

#[derive(Clone,Copy,Default,Serialize)]
pub(crate) struct WorkspaceProjectionStats{
    pub bounded_programs:usize,
    pub unavailable_programs:usize,
    pub compiled_programs:usize,
    pub reused_programs:usize,
    pub compile_work_units:usize,
    pub projected_nodes:usize,
}

#[derive(Clone,Copy,Default,Serialize)]
pub(crate) struct GroupSourceProjectionStats{
    pub bounded_programs:usize,
    pub unavailable_programs:usize,
    pub compile_work_units:usize,
    pub projected_nodes:usize,
}

#[derive(Clone)]
pub(crate) struct PolicyLogDetails {
    pub caller_service: &'static str,
    pub entry_service: Option<&'static str>,
    pub requester: Option<String>,
    pub username: Option<String>,
    pub selected_role: Option<String>,
    pub requested_revision: u64,
    pub rows: Vec<PolicyLogRow>,
    pub omitted: usize,
    pub account_collection_programs: Option<usize>,
    pub group_source_programs: Option<usize>,
    pub group_source_projection_stats: Option<GroupSourceProjectionStats>,
    pub workspace_project_programs: Option<usize>,
    pub workspace_projection_stats: Option<WorkspaceProjectionStats>,
}

/// Local response metadata, never sent to the caller.
#[derive(Clone, Copy)]
pub(crate) struct PolicySnapshotWait(pub u64);

static POLICY_REQUEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Serialize)]
struct Event {
    event: &'static str,
    service: &'static str,
    method: &'static str,
    route: &'static str,
    status: u16,
    duration_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_wait_us: Option<u64>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    decisions: Option<DecisionCounts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dropped_before: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_request_id: Option<u64>,
    #[serde(skip)]
    policy: Option<PolicyLogDetails>,
}

/// Timings from a completed installation; never contains bundle contents or fingerprints.
#[cfg(feature = "scoped-policy")]
#[derive(Clone, Copy, Serialize)]
pub(crate) struct PolicyInstallTimings {
    pub revision: u64,
    pub bundle_bytes: usize,
    pub body_read_us: u64,
    pub worker_queue_us: u64,
    pub verify_compile_us: u64,
    pub hash_us: u64,
    pub predecessor_us: u64,
    pub incoming_decode_us: u64,
    pub snapshot_build_us: u64,
    pub persist_activate_us: u64,
}

enum Record {
    Request(Event),
    #[cfg(feature = "scoped-policy")]
    PolicySync {
        service: &'static str,
        phase: &'static str,
        reason: &'static str,
        http_status: Option<u16>,
        active_revision: Option<u64>,
    },
    #[cfg(feature = "scoped-policy")]
    PolicySnapshotActive {
        service: &'static str,
        revision: u64,
    },
    #[cfg(feature = "scoped-policy")]
    PolicyInstall {
        service: &'static str,
        timings: PolicyInstallTimings,
    },
}

impl Record {
    fn write(self, out: &mut impl Write, dropped: u64) -> io::Result<()> {
        match self {
            Self::Request(mut event) => {
                event.dropped_before = (dropped != 0).then_some(dropped);
                write_event(out, &event)
            }
            #[cfg(feature = "scoped-policy")]
            record => {
                let mut payload = match record {
                    Self::PolicySync { service, phase, reason, http_status, active_revision } =>
                        serde_json::json!({"event":"policy_sync","service":service,"status":"unavailable",
                                           "phase":phase,"reason":reason,"http_status":http_status,
                                           "active_revision":active_revision}),
                    Self::PolicySnapshotActive { service, revision } =>
                        serde_json::json!({"event":"startup","service":service,"phase":"snapshot",
                                           "status":"active","revision":revision}),
                    Self::PolicyInstall { service, timings } =>
                        serde_json::json!({"event":"policy_snapshot_install","service":service,
                                           "status":"installed","timings":timings}),
                    Self::Request(_) => unreachable!(),
                };
                if dropped != 0 {
                    payload["dropped_before"] = dropped.into();
                }
                serde_json::to_writer(&mut *out, &payload)?;
                out.write_all(b"\n")
            }
        }
    }
}

fn write_event(out: &mut impl Write, event: &Event) -> io::Result<()> {
    serde_json::to_writer(&mut *out, event)?;
    out.write_all(b"\n")?;
    if let Some(policy) = &event.policy {
        if let Some(programs)=policy.account_collection_programs {
            serde_json::to_writer(&mut *out, &serde_json::json!({
                "event":"account_collection_projection", "service":event.service,
                "policy_request_id":event.policy_request_id, "username":policy.username,
                "evaluation_programs":programs, "status":event.status,
            }))?;
            out.write_all(b"\n")?;
        }
        if let Some(programs)=policy.group_source_programs {
            let mut projection=serde_json::json!({
                "event":"group_source_projection", "service":event.service,
                "policy_request_id":event.policy_request_id, "username":policy.username,
                "evaluation_programs":programs, "status":event.status,
            });
            if let Some(stats)=policy.group_source_projection_stats{
                projection["compile_stats"]=serde_json::to_value(stats)?;
            }
            serde_json::to_writer(&mut *out,&projection)?;
            out.write_all(b"\n")?;
        }
        if let Some(programs)=policy.workspace_project_programs {
            let mut projection=serde_json::json!({
                "event":"workspace_project_projection", "service":event.service,
                "policy_request_id":event.policy_request_id, "username":policy.username,
                "evaluation_programs":programs, "status":event.status,
            });
            if let Some(stats)=policy.workspace_projection_stats{
                projection["compile_stats"]=serde_json::to_value(stats)?;
            }
            serde_json::to_writer(&mut *out,&projection)?;
            out.write_all(b"\n")?;
        }
        for row in &policy.rows {
            let target_service = row.action.split_once(':').map(|(name, _)| name);
            let line = serde_json::json!({
                "event":"policy_decision", "service":event.service,
                "policy_request_id":event.policy_request_id, "caller_service":policy.caller_service,
                "entry_service":policy.entry_service,
                "requester":policy.requester.as_deref().unwrap_or(&row.principal), "username":policy.username,
                "selected_role":policy.selected_role, "target_service":target_service,
                "revision":event.decisions.and_then(|d|d.revision), "requested_revision":policy.requested_revision,
                "check_index":row.check_index, "principal":row.principal, "action":row.action, "resource":row.resource,
                "resource_type":row.resource_type, "policy_basis":row.policy_basis,
                "decision":row.decision, "status":event.status,
                "outcome":if row.decision.is_some() {"evaluated"} else {"not_evaluated"},
            });
            serde_json::to_writer(&mut *out, &line)?;
            out.write_all(b"\n")?;
        }
        if policy.omitted != 0 {
            serde_json::to_writer(&mut *out, &serde_json::json!({
                "event":"policy_log_truncated", "service":event.service,
                "policy_request_id":event.policy_request_id, "omitted_checks":policy.omitted
            }))?;
            out.write_all(b"\n")?;
        }
    }
    Ok(())
}

#[derive(Clone)]
pub struct AccessLog {
    service: &'static str,
    classify: fn(&str) -> Route,
    sender: SyncSender<Record>,
    dropped: Arc<AtomicU64>,
    queued_policy_rows: Arc<AtomicUsize>,
}

impl AccessLog {
    pub fn new(service: &'static str, classify: fn(&str) -> Route) -> Self {
        let (sender, receiver) = mpsc::sync_channel::<Record>(CAPACITY);
        let dropped = Arc::new(AtomicU64::new(0));
        let writer_dropped = Arc::clone(&dropped);
        let queued_policy_rows = Arc::new(AtomicUsize::new(0));
        let writer_policy_rows = Arc::clone(&queued_policy_rows);
        if std::thread::Builder::new()
            .name("http-access-log".into())
            .spawn(move || {
                // One writer per process. Never hold the stderr lock across
                // receiver.recv() or startup/error diagnostics could deadlock.
                for record in receiver {
                    match &record {
                        Record::Request(Event { policy: Some(policy), .. }) => {
                            writer_policy_rows.fetch_sub(policy.rows.len(), Ordering::Relaxed);
                        }
                        _ => {}
                    }
                    let n = writer_dropped.swap(0, Ordering::Relaxed);
                    // Buffer and serialize only on the writer thread, emitting JSONL.
                    let mut lines = Vec::new();
                    if record.write(&mut lines, n).is_ok() {
                        let _ = io::stderr().lock().write_all(&lines);
                    }
                }
            })
            .is_err()
        {
            let _ = writeln!(io::stderr(), "{service}: could not start HTTP access log");
        }
        Self {
            service,
            classify,
            sender,
            dropped,
            queued_policy_rows,
        }
    }

    #[cfg(feature = "scoped-policy")]
    pub(crate) fn policy_sync_failure(
        &self,
        phase: &'static str,
        reason: &'static str,
        http_status: Option<u16>,
        active_revision: Option<u64>,
    ) {
        self.send_policy_record(Record::PolicySync {
            service: self.service, phase, reason, http_status, active_revision,
        });
    }

    #[cfg(feature = "scoped-policy")]
    pub(crate) fn policy_snapshot_active(&self, revision: u64) {
        self.send_policy_record(Record::PolicySnapshotActive { service: self.service, revision });
    }

    #[cfg(feature = "scoped-policy")]
    pub(crate) fn policy_snapshot_installed(&self, timings: PolicyInstallTimings) {
        self.send_policy_record(Record::PolicyInstall { service: self.service, timings });
    }

    #[cfg(feature = "scoped-policy")]
    fn send_policy_record(&self, record: Record) {
        if self.sender.try_send(record).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record(
        &self,
        method: &'static str,
        route: Route,
        status: u16,
        duration_us: u64,
        decisions: Option<DecisionCounts>,
        mut policy: Option<PolicyLogDetails>,
        snapshot_wait: Option<PolicySnapshotWait>,
    ) {
        if route.quiet_on_success && (200..400).contains(&status) {
            return;
        }
        let reserved = if let Some(details) = &mut policy {
            let rows = details.rows.len();
            if rows != 0 && self.queued_policy_rows.fetch_update(Ordering::Relaxed, Ordering::Relaxed,
                |count| (count + rows <= POLICY_ROWS_CAPACITY).then_some(count + rows)).is_err() {
                details.omitted += rows;
                details.rows.clear();
                0
            } else { rows }
        } else { 0 };
        if self
            .sender
            .try_send(Record::Request(Event {
                event: "http_request",
                service: self.service,
                method,
                route: route.name,
                status,
                duration_us,
                snapshot_wait_us: snapshot_wait.map(|wait| wait.0),
                decisions,
                dropped_before: None,
                policy_request_id: policy.as_ref().map(|_| POLICY_REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)),
                policy,
            }))
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            if reserved != 0 { self.queued_policy_rows.fetch_sub(reserved, Ordering::Relaxed); }
        }
    }
}

fn standard_method(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::CONNECT => "CONNECT",
        Method::OPTIONS => "OPTIONS",
        Method::TRACE => "TRACE",
        Method::PATCH => "PATCH",
        _ => "OTHER",
    }
}

pub async fn access(State(log): State<AccessLog>, request: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = standard_method(request.method());
    let route = (log.classify)(request.uri().path());
    let mut response = next.run(request).await;
    let policy = response.extensions_mut().remove::<PolicyLogDetails>();
    log.record(
        method,
        route,
        response.status().as_u16(),
        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        response.extensions().get::<DecisionCounts>().copied(),
        policy,
        response.extensions().get::<PolicySnapshotWait>().copied(),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_event(record: Record) -> Event {
        match record {
            Record::Request(event) => event,
            #[cfg(feature = "scoped-policy")]
            _ => panic!("expected HTTP request log"),
        }
    }

    #[cfg(feature = "scoped-policy")]
    #[test]
    fn policy_runtime_diagnostics_use_the_bounded_queue() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let log = AccessLog {
            service: "acloud-iam-policy",
            classify: |_| Route::unmatched(),
            sender,
            dropped: Arc::new(AtomicU64::new(0)),
            queued_policy_rows: Arc::new(AtomicUsize::new(0)),
        };
        log.policy_sync_failure("headers", "upstream_http_error", Some(503), Some(42));
        log.policy_snapshot_active(43); // full: must not wait
        let timings = PolicyInstallTimings { revision: 43, bundle_bytes: 120, body_read_us: 10,
            worker_queue_us: 5, verify_compile_us: 30, hash_us: 2, predecessor_us: 8,
            incoming_decode_us: 5, snapshot_build_us: 13, persist_activate_us: 15 };
        log.policy_snapshot_installed(timings); // full: must not wait
        assert_eq!(log.dropped.load(Ordering::Relaxed), 2);
        let mut lines = Vec::new();
        receiver.try_recv().unwrap().write(&mut lines, 1).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&lines).unwrap(),
            serde_json::json!({"event":"policy_sync","service":"acloud-iam-policy","status":"unavailable",
                               "phase":"headers","reason":"upstream_http_error","http_status":503,
                               "active_revision":42,"dropped_before":1})
        );
        log.policy_snapshot_installed(timings);
        let mut lines = Vec::new();
        receiver.try_recv().unwrap().write(&mut lines, 0).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&lines).unwrap(),
            serde_json::json!({"event":"policy_snapshot_install","service":"acloud-iam-policy","status":"installed",
                "timings":{"revision":43,"bundle_bytes":120,"body_read_us":10,
                           "worker_queue_us":5,"verify_compile_us":30,"hash_us":2,"predecessor_us":8,
                           "incoming_decode_us":5,"snapshot_build_us":13,"persist_activate_us":15}})
        );
    }


    #[test]
    fn bounded_nonblocking_log_keeps_errors_and_drops_when_full() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let log = AccessLog {
            service: "test",
            classify: |_| Route::unmatched(),
            sender,
            dropped: Arc::new(AtomicU64::new(0)),
            queued_policy_rows: Arc::new(AtomicUsize::new(0)),
        };
        let probe = Route::quiet("/ready");
        log.record("GET", probe, 200, 1, None, None, None);
        assert!(receiver.try_recv().is_err());
        log.record("GET", probe, 503, 5, None, None, None);
        log.record("GET", probe, 503, 6, None, None, None);
        assert_eq!(log.dropped.load(Ordering::Relaxed), 1);
        let json = serde_json::to_value(http_event(receiver.try_recv().unwrap())).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "event":"http_request", "service":"test", "method":"GET",
                "route":"/ready", "status":503, "duration_us":5
            })
        );
    }

    #[test]
    fn row_budget_drops_details_not_the_http_event() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let budget = Arc::new(AtomicUsize::new(POLICY_ROWS_CAPACITY));
        let log = AccessLog {
            service: "test", classify: |_| Route::unmatched(), sender,
            dropped: Arc::new(AtomicU64::new(0)), queued_policy_rows: Arc::clone(&budget),
        };
        let details = PolicyLogDetails {
            caller_service:"test", entry_service:None, requester:None, username:None, selected_role:None, requested_revision:1,
            rows:vec![PolicyLogRow{check_index:0,principal:"fixture".into(),action:"docs:Get".into(),resource:"sample".into(),
                resource_type:"object".into(),policy_basis:"all_roles",decision:Some("allow")}],
            omitted:0, account_collection_programs:None,group_source_programs:None,group_source_projection_stats:None,workspace_project_programs:None,workspace_projection_stats:None,
        };
        log.record("POST", Route::named("/check"), 200, 2, None, Some(details.clone()), None);
        let event = http_event(receiver.try_recv().unwrap());
        assert_eq!(event.policy.as_ref().unwrap().rows.len(), 0);
        let mut lines = Vec::new();
        write_event(&mut lines, &event).unwrap();
        let lines=String::from_utf8(lines).unwrap();
        assert!(lines.contains("policy_log_truncated") && lines.contains("\"omitted_checks\":1"));
        assert_eq!(budget.load(Ordering::Relaxed), POLICY_ROWS_CAPACITY);

        budget.store(0, Ordering::Relaxed);
        log.record("POST", Route::named("/check"), 200, 2, None, Some(details.clone()), None);
        log.record("POST", Route::named("/check"), 200, 2, None, Some(details), None);
        assert_eq!(budget.load(Ordering::Relaxed), 1);
        assert_eq!(log.dropped.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn middleware_keeps_response_and_does_not_copy_request_data() {
        use axum::{http::StatusCode, routing::post, Router};
        use std::io::{Read, Write};
        let (sender, receiver) = mpsc::sync_channel(2);
        let log = AccessLog {
            service: "test",
            classify: |path| {
                if path.starts_with("/records/") {
                    Route::named("/records/{id}")
                } else {
                    Route::unmatched()
                }
            },
            sender,
            dropped: Arc::new(AtomicU64::new(0)),
            queued_policy_rows: Arc::new(AtomicUsize::new(0)),
        };
        let app = Router::new()
            .route("/records/{id}", post(|| async { StatusCode::FORBIDDEN }))
            .layer(axum::middleware::from_fn_with_state(log, access));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let serving = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let response = tokio::task::spawn_blocking(move || {
            let mut tcp = std::net::TcpStream::connect(address).unwrap();
            tcp.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
            tcp.write_all(b"POST /records/private-id?token=query-secret HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer credential-secret\r\nCookie: session=cookie-secret\r\nConnection: close\r\nContent-Length: 11\r\n\r\nbody-secret").unwrap();
            let mut response = String::new();
            tcp.read_to_string(&mut response).unwrap();
            response
        }).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 403 Forbidden"));
        let event = http_event(receiver.recv_timeout(std::time::Duration::from_secs(1)).unwrap());
        let line = serde_json::to_string(&event).unwrap();
        let json = serde_json::to_value(event).unwrap();
        assert_eq!(json["route"], "/records/{id}");
        assert_eq!(json["status"], 403);
        assert_eq!(json["method"], "POST");
        for secret in ["private-id", "query-secret", "credential-secret", "cookie-secret", "body-secret"] {
            assert!(!line.contains(secret));
        }
        serving.abort();
    }

    #[cfg(feature = "scoped-policy")]
    #[test]
    fn policy_failure_is_in_the_summary_even_without_decision_rows() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let log = AccessLog {
            service: "acloud-iam-policy",
            classify: |_| Route::named("/v1/scoped/evaluate"),
            sender,
            dropped: Arc::new(AtomicU64::new(0)),
            queued_policy_rows: Arc::new(AtomicUsize::new(0)),
        };
        log.record(
            "POST",
            Route::named("/v1/scoped/evaluate"),
            503,
            7,
            Some(DecisionCounts {
                revision: Some(4),
                policy_failure: Some(PolicyFailure {
                    requested_revision: 4,
                    policy_failure_reason: PolicyFailureReason::SnapshotFingerprintMismatch,
                }),
                ..Default::default()
            }),
            None,
            Some(PolicySnapshotWait(6)),
        );
        let mut lines = Vec::new();
        receiver.try_recv().unwrap().write(&mut lines, 0).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&lines).unwrap();
        assert_eq!(json["event"], "http_request");
        assert_eq!(json["status"], 503);
        assert_eq!(json["revision"], 4);
        assert_eq!(json["requested_revision"], 4);
        assert_eq!(json["snapshot_wait_us"], 6);
        assert_eq!(json["policy_failure_reason"], "snapshot_fingerprint_mismatch");
        assert!(json.get("fingerprint").is_none());
        assert!(json.get("policy_request_id").is_none());
    }

    #[test]
    fn custom_methods_are_redacted_and_decisions_are_flat_numeric_fields() {
        assert_eq!(
            standard_method(&Method::from_bytes(b"CLIENT_SECRET").unwrap()),
            "OTHER"
        );
        let (sender, receiver) = mpsc::sync_channel(1);
        let log = AccessLog {
            service: "test",
            classify: |_| Route::unmatched(),
            sender,
            dropped: Arc::new(AtomicU64::new(0)),
            queued_policy_rows: Arc::new(AtomicUsize::new(0)),
        };
        log.record(
            "POST",
            Route::named("/check"),
            200,
            7,
            Some(DecisionCounts {
                revision: Some(4),
                explicit_deny: 2,
                ..Default::default()
            }),
            None,
            None,
        );
        let json = serde_json::to_value(http_event(receiver.try_recv().unwrap())).unwrap();
        assert_eq!(json["revision"], 4);
        assert_eq!(json["explicit_deny"], 2);
        assert!(json.get("stale").is_none());
        assert!(json.get("snapshot_wait_us").is_none());
        assert!(json.get("decisions").is_none());
    }
}
