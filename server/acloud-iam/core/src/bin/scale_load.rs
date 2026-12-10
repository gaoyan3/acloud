//! Repeatable closed-loop, fixed-arrival and internal-phase tests.
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    client::conn::http1::{self, SendRequest},
    Request,
};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    env,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    sync::{mpsc, Barrier},
};

type Client = SendRequest<Full<Bytes>>;
type Job = (usize, Instant);
const ACCOUNT: &str = "111111111111";

#[derive(Clone, Copy)]
enum Class {
    Exact,
    Prefix,
    Opaque,
}
impl Class {
    fn name(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Prefix => "prefix",
            Self::Opaque => "opaque",
        }
    }
}
fn query(n: usize, mixed: bool) -> (Value, Class, &'static str) {
    let class = if mixed && n % 20 == 0 {
        Class::Opaque
    } else if n % 10 == 1 {
        Class::Prefix
    } else {
        Class::Exact
    };
    // 104729 is co-prime to both ranges; the first 100k IDs are unique
    // within each namespace. Opaque requests have unique operand strings.
    let (i, action, resource) = match class {
        Class::Exact => {
            let i = (n * 104729 + 37) % 9_000_000;
            (i, format!("docs:Fast-{:04}", i / 9000), i % 9000)
        }
        Class::Prefix => {
            let i = (n * 104729 + 37) % 500_000;
            (
                9_000_000 + i,
                format!("docs:Prefix-{:03}-Read", i / 5000),
                i % 5000,
            )
        }
        Class::Opaque => (n, "docs:Opaque".into(), n % 9000),
    };
    let team = if n % 11 == 0 { "other" } else { "ops" };
    let result = if matches!(class, Class::Opaque) {
        "non_decision"
    } else if team != "ops" {
        "implicit_deny"
    } else if i % 7 == 0 {
        "explicit_deny"
    } else {
        "allow"
    };
    (
        json!({
            "revision_floor":10,"action":action,
            "caller":{"kind":"user","id":"arn:aws:iam::111111111111:user/alice","account":ACCOUNT,
                "identity_scopes":["alice"],"attributes":{"team":team,"sourceip":"192.0.2.4","stamp":"2026-12-01T00:00:00Z",
                    "groups":["ops","red"],"score":80,"approved":true,"role":"arn:aws:iam::111111111111:role/team",
                    "bin":"aGk=","opaque":format!("without-match-{n}")}},
            "checks":[{"action":action,"resource":format!("arn:jaco:docs:::bucket/item-{resource:05}"),
                "resource_type":"object","resource_account":ACCOUNT}]
        }),
        class,
        result,
    )
}

async fn connect(port: u16) -> Client {
    let socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    socket.set_nodelay(true).unwrap();
    let (tx, conn) = http1::handshake(TokioIo::new(socket)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    tx
}
async fn body(response: hyper::Response<Incoming>) -> (u16, Value) {
    let code = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (code, serde_json::from_slice(&bytes).unwrap())
}
fn request(
    port: u16,
    token: &str,
    path: &str,
    payload: Value,
    reverse: bool,
) -> Request<Full<Bytes>> {
    let mut b = Request::post(path)
        .header("Host", format!("127.0.0.1:{port}"))
        .header("Authorization", token)
        .header("Content-Type", "application/json");
    if reverse {
        b = b.header("X-Bench-Reverse", "1");
    }
    b.body(Full::new(Bytes::from(payload.to_string()))).unwrap()
}
struct Row {
    class: Class,
    key: String,
    service_us: u64,
    total_us: u64,
    cand: u64,
    eval: u64,
    precise: bool,
    bad: bool,
}
async fn http(tx: &mut Client, port: u16, token: &str, job: Job, mixed: bool) -> Row {
    let (q, class, expected) = query(job.0, mixed);
    let req = request(port, token, "/v1/iam/check", q, false);
    tx.ready().await.expect("HTTP transport is ready");
    let sent = Instant::now();
    let (code, resp) = body(tx.send_request(req).await.unwrap()).await;
    let end = Instant::now();
    let actual = resp
        .get("decision")
        .or_else(|| resp.get("error"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let precise = code == 200;
    let fail_closed = code == 503
        && matches!(
            actual,
            "budget_exceeded"
                | "expensive evaluation capacity exceeded"
                | "evaluation deadline exceeded"
                | "request capacity exceeded"
        );
    let bad = if precise {
        actual != expected
    } else {
        !fail_closed
    };
    Row {
        class,
        key: actual.to_owned(),
        service_us: end.duration_since(sent).as_micros() as u64,
        total_us: end.saturating_duration_since(job.1).as_micros() as u64,
        cand: resp["candidates"].as_u64().unwrap_or(0),
        eval: resp["evaluated"].as_u64().unwrap_or(0),
        precise,
        bad,
    }
}
fn percentile(v: &[u64], p: usize) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    let mut v = v.to_vec();
    v.sort_unstable();
    Some(v[(v.len() * p).div_ceil(100) - 1] as f64 / 1000.0)
}
fn report(
    rows: &[Row],
    mode: &str,
    n: usize,
    clients: usize,
    elapsed: f64,
    rate: usize,
    dropped: [usize; 3],
) {
    let mut classes = BTreeMap::new();
    for (index, class) in [Class::Exact, Class::Prefix, Class::Opaque]
        .into_iter()
        .enumerate()
    {
        let r: Vec<_> = rows
            .iter()
            .filter(|x| x.class.name() == class.name())
            .collect();
        let count = r.len();
        if count == 0 && dropped[index] == 0 {
            continue;
        }
        let mut outcomes = BTreeMap::<&str, u64>::new();
        let mut us = Vec::new();
        let mut due = Vec::new();
        let mut accurate = Vec::new();
        let mut max_candidates = 0;
        let mut max_evaluated = 0;
        for row in r {
            *outcomes.entry(&row.key).or_default() += 1;
            us.push(row.service_us);
            due.push(row.total_us);
            if row.precise {
                accurate.push(row.service_us);
            }
            max_candidates = max_candidates.max(row.cand);
            max_evaluated = max_evaluated.max(row.eval);
        }
        classes.insert(class.name(),json!({"http_completions":count,"precise":accurate.len(),
             "non_decision":count-accurate.len(),"dropped_arrivals":dropped[index],
             "outcomes":outcomes,"http_p50_ms":percentile(&us,50),"http_p99_ms":percentile(&us,99),
             "precise_http_p99_ms":percentile(&accurate,99),"scheduled_to_response_p99_ms":percentile(&due,99),
             "max_candidates":max_candidates,"max_evaluated":max_evaluated}));
    }
    let bad = rows.iter().filter(|r| r.bad).count();
    println!(
        "{}",
        json!({"mode":mode,"distinct_offered":n,"http_completions":rows.len(),"wrong_or_unexpected":bad,
         "precise":rows.iter().filter(|r|r.precise).count(),"connections":clients,
         "seconds":elapsed,"wall_precise_qps":(rows.iter().filter(|r|r.precise).count() as f64/elapsed).round(),
         "offered_target_qps":rate,"classes":classes})
    );
    assert_eq!(bad, 0);
}
async fn closed(port: u16, token: String, n: usize, clients: usize) {
    let barrier = Arc::new(Barrier::new(clients + 1));
    let mut jobs = Vec::new();
    for i in 0..clients {
        let barrier = Arc::clone(&barrier);
        let token = token.clone();
        jobs.push(tokio::spawn(async move {
            let mut tx = connect(port).await;
            barrier.wait().await;
            let mut rows = Vec::new();
            for j in (i..n).step_by(clients) {
                rows.push(http(&mut tx, port, &token, (j, Instant::now()), false).await);
            }
            rows
        }));
    }
    barrier.wait().await;
    let started = Instant::now();
    let mut rows = Vec::with_capacity(n);
    for j in jobs {
        rows.extend(j.await.unwrap());
    }
    report(
        &rows,
        "closed",
        n,
        clients,
        started.elapsed().as_secs_f64(),
        0,
        [0; 3],
    );
}
async fn fixed(port: u16, token: String, n: usize, clients: usize, rate: usize, mixed: bool) {
    let mut jobs = Vec::new();
    let mut queues = Vec::new();
    let barrier = Arc::new(Barrier::new(clients + 1));
    for _ in 0..clients {
        let (txq, mut rx) = mpsc::channel::<Job>(2);
        queues.push(txq);
        let token = token.clone();
        let barrier = Arc::clone(&barrier);
        jobs.push(tokio::spawn(async move {
            let mut tx = connect(port).await;
            barrier.wait().await;
            let mut rows = Vec::new();
            while let Some(job) = rx.recv().await {
                rows.push(http(&mut tx, port, &token, job, mixed).await);
            }
            rows
        }));
    }
    barrier.wait().await;
    let started = Instant::now();
    let batch = (rate / 1000).max(1);
    let mut drops = [0; 3];
    let planned =
        |i: usize| started + Duration::from_nanos((i as u64 * 1_000_000_000) / rate as u64);
    for base in (0..n).step_by(batch) {
        let until = (base + batch).min(n);
        tokio::time::sleep_until(tokio::time::Instant::from_std(planned(until - 1))).await;
        for i in base..until {
            if queues[i % clients].try_send((i, planned(i))).is_err() {
                drops[if mixed && i % 20 == 0 {
                    2
                } else if i % 10 == 1 {
                    1
                } else {
                    0
                }] += 1;
            }
        }
    }
    drop(queues);
    let mut rows = Vec::with_capacity(n);
    for job in jobs {
        rows.extend(job.await.unwrap());
    }
    assert_eq!(rows.len() + drops.iter().sum::<usize>(), n);
    report(
        &rows,
        if mixed {
            "fixed_mixed"
        } else {
            "fixed_selective"
        },
        n,
        clients,
        started.elapsed().as_secs_f64(),
        rate,
        drops,
    );
}
async fn phases(port: u16, token: String, n: usize) {
    let mut tx = connect(port).await;
    let keys = [
        "parse_ns",
        "pair_plan_ns",
        "pair_eval_ns",
        "resource_plan_ns",
        "resource_eval_ns",
        "pair_candidates",
        "resource_candidates",
        "pair_evaluated",
        "resource_evaluated",
    ];
    let mut samples: [Vec<u64>; 9] = std::array::from_fn(|_| Vec::with_capacity(n));
    let mut reconnects = 0;
    for i in 0..n {
        let (q, _, expected) = query(i, false);
        let mut done = None;
        for _ in 0..3 {
            if tx.ready().await.is_ok() {
                match tx
                    .send_request(request(
                        port,
                        &token,
                        "/v1/iam/profile",
                        q.clone(),
                        i % 2 == 0,
                    ))
                    .await
                {
                    Ok(r) => {
                        done = Some(body(r).await);
                        break;
                    }
                    Err(e) if e.is_canceled() || e.is_closed() => (),
                    Err(e) => panic!("profile client transport: {e}"),
                }
            }
            reconnects += 1;
            tx = connect(port).await;
        }
        let (code, v) = done.expect("profile connection could not be recovered");
        assert_eq!(code, 200, "{v}");
        assert_eq!(v["pair"]["verdict"]["decision"], expected, "{v}");
        assert_eq!(v["resource_only"]["verdict"]["decision"], expected, "{v}");
        let vals = [
            &v["parse_ns"],
            &v["pair"]["plan_ns"],
            &v["pair"]["eval_ns"],
            &v["resource_only"]["plan_ns"],
            &v["resource_only"]["eval_ns"],
            &v["pair"]["verdict"]["candidates"],
            &v["resource_only"]["verdict"]["candidates"],
            &v["pair"]["verdict"]["evaluated"],
            &v["resource_only"]["verdict"]["evaluated"],
        ];
        for (x, col) in vals.into_iter().zip(samples.iter_mut()) {
            col.push(x.as_u64().unwrap());
        }
    }
    let meters:BTreeMap<_,_>=keys.into_iter().zip(samples).map(|(k,v)|{
        let mut data=v;data.sort_unstable();
        (k,json!({"p50":data[n.div_ceil(2)-1],"p99":data[(n*99).div_ceil(100)-1],"max":data[n-1]}))
    }).collect();
    println!(
        "{}",
        json!({"mode":"phases","distinct_requests":n,"matched":n,"diagnostic_connection_retries":reconnects,"measurements":meters})
    );
}
#[tokio::main(worker_threads = 2)]
async fn main() {
    let a: Vec<_> = env::args().skip(1).collect();
    assert_eq!(
        a.len(),
        5,
        "scale_load <port> <closed|fixed|fixed-selective|phases> <requests> <clients> <rate>"
    );
    let port = a[0].parse().unwrap();
    let n: usize = a[2].parse().unwrap();
    let clients: usize = a[3].parse().unwrap();
    let rate: usize = a[4].parse().unwrap();
    assert!((1..=500_000).contains(&n) && (1..=256).contains(&clients));
    let token = format!("Bearer {}", env::var("IAM_CHECK_TOKEN").unwrap());
    tokio::time::timeout(Duration::from_secs(120), async move {
        match a[1].as_str() {
            "closed" => closed(port, token, n, clients).await,
            "fixed" if rate > 0 => fixed(port, token, n, clients, rate, true).await,
            "fixed-selective" if rate > 0 => fixed(port, token, n, clients, rate, false).await,
            "phases" => phases(port, token, n).await,
            _ => panic!("invalid benchmark mode"),
        }
    })
    .await
    .expect("benchmark timed out");
}
