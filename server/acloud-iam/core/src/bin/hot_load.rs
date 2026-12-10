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
    WideMissing,
    WideNumeric,
    WideHit,
}
impl Class {
    const ALL: [Self; 5] = [
        Self::Exact,
        Self::Prefix,
        Self::WideMissing,
        Self::WideNumeric,
        Self::WideHit,
    ];
    fn name(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Prefix => "prefix",
            Self::WideMissing => "wide_literal_miss",
            Self::WideNumeric => "wide_numeric_miss",
            Self::WideHit => "wide_match",
        }
    }
    fn from_request(n: usize, mixed: bool) -> Self {
        if mixed && n % 20 == 0 {
            match n % 80 {
                20 => Self::WideNumeric,
                60 => Self::WideHit,
                _ => Self::WideMissing,
            }
        } else if n % 10 == 1 {
            Self::Prefix
        } else {
            Self::Exact
        }
    }
}
fn query(n: usize, mixed: bool) -> (Value, Class, &'static str) {
    let class = Class::from_request(n, mixed);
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
        Class::WideMissing | Class::WideNumeric | Class::WideHit => {
            (n, "docs:Opaque".into(), n % 9000)
        }
    };
    let team = if n % 11 == 0 { "other" } else { "ops" };
    let (result, opaque, score) = match class {
        Class::WideMissing => ("implicit_deny", format!("without-match-{n}"), 80),
        Class::WideNumeric => (
            "implicit_deny",
            format!("probe-{n}-opaque-{}z", (n * 104729 + 37) % 1000),
            0,
        ),
        Class::WideHit => (
            "explicit_deny",
            format!("probe-{n}-opaque-{}z", (n * 104729 + 37) % 1000),
            1000,
        ),
        _ => (
            if team != "ops" {
                "implicit_deny"
            } else if i % 7 == 0 {
                "explicit_deny"
            } else {
                "allow"
            },
            format!("request-{n}"),
            80,
        ),
    };
    (
        json!({
            "revision_floor":10,"action":action,
            "caller":{"kind":"user","id":"arn:aws:iam::111111111111:user/alice","account":ACCOUNT,
                "identity_scopes":["alice"],"attributes":{"team":team,"sourceip":"192.0.2.4","stamp":"2026-12-01T00:00:00Z",
                    "groups":["ops","red"],"score":score,"approved":true,"role":"arn:aws:iam::111111111111:role/team",
                    "bin":"aGk=","opaque":opaque}},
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
    code: u16,
    phase: String,
    body_us: u64,
}
async fn http(
    tx: &mut Client,
    port: u16,
    token: &str,
    job: Job,
    mixed: bool,
    before: bool,
    immediate: bool,
) -> Row {
    let (q, class, expected) = query(job.0, mixed);
    let req = request(
        port,
        token,
        if before {
            "/v1/iam/check-reference"
        } else if immediate {
            "/v1/iam/check-index-only"
        } else {
            "/v1/iam/check"
        },
        q,
        false,
    );
    if tx.ready().await.is_err() {
        *tx = connect(port).await;
        tx.ready().await.expect("HTTP transport is ready");
    }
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
                | "expensive evaluation queue full"
                | "expensive evaluation queue deadline exceeded"
                | "evaluation deadline exceeded"
                | "request capacity exceeded"
                | "evaluation_deadline"
        )
        || code == 408 && actual == "body deadline exceeded";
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
        code,
        phase: resp["phase"]
            .as_str()
            .unwrap_or_else(|| {
                if actual == "budget_exceeded" {
                    "rule_count"
                } else if actual == "evaluation_deadline" {
                    "eval_deadline"
                } else {
                    ""
                }
            })
            .to_owned(),
        body_us: resp["body_us"].as_u64().unwrap_or(0),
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
    dropped: [usize; 5],
) {
    let mut classes = BTreeMap::new();
    for (index, class) in Class::ALL.into_iter().enumerate() {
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
        let mut phases = BTreeMap::<&str, u64>::new();
        let mut codes = BTreeMap::<u16, u64>::new();
        let mut max_error_body_us = 0;
        let mut max_candidates = 0;
        let mut max_evaluated = 0;
        for row in r {
            *outcomes.entry(&row.key).or_default() += 1;
            *codes.entry(row.code).or_default() += 1;
            if !row.phase.is_empty() {
                *phases.entry(&row.phase).or_default() += 1;
            }
            max_error_body_us = max_error_body_us.max(row.body_us);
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
             "outcomes":outcomes,"statuses":codes,"error_phases":phases,"max_error_body_us":max_error_body_us,"http_p50_ms":percentile(&us,50),"http_p99_ms":percentile(&us,99),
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
                rows.push(
                    http(
                        &mut tx,
                        port,
                        &token,
                        (j, Instant::now()),
                        false,
                        false,
                        false,
                    )
                    .await,
                );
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
        [0; 5],
    );
}
async fn fixed(
    port: u16,
    token: String,
    n: usize,
    clients: usize,
    rate: usize,
    mode: (bool, bool, bool),
) {
    let (mixed, before, immediate) = mode;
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
                rows.push(http(&mut tx, port, &token, job, mixed, before, immediate).await);
            }
            rows
        }));
    }
    barrier.wait().await;
    let started = Instant::now();
    let batch = (rate / 1000).max(1);
    let mut drops = [0; 5];
    let planned =
        |i: usize| started + Duration::from_nanos((i as u64 * 1_000_000_000) / rate as u64);
    for base in (0..n).step_by(batch) {
        let until = (base + batch).min(n);
        tokio::time::sleep_until(tokio::time::Instant::from_std(planned(until - 1))).await;
        for i in base..until {
            if queues[i % clients].try_send((i, planned(i))).is_err() {
                drops[Class::ALL
                    .iter()
                    .position(|x| x.name() == Class::from_request(i, mixed).name())
                    .unwrap()] += 1;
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
        if before {
            "reference"
        } else if immediate {
            "index_only"
        } else if mixed {
            "candidate_queued"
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
const METERS: [&str; 10] = [
    "rtt",
    "auth",
    "body",
    "parse",
    "snapshot",
    "prep",
    "index_in_evaluation",
    "evaluation_and_final_revision_check",
    "serialize",
    "handler_subtotal",
];
async fn single(port: u16, token: String, n: usize, reference_n: usize) {
    let mut tx = connect(port).await;
    let mut groups = BTreeMap::<String, [Vec<u64>; 10]>::new();
    for i in 0..1000 + n + reference_n {
        let wide = i >= 1000 + n;
        let seq = if wide { 80 * (i - 1000 - n) + 20 } else { i };
        let (mut q, class, expected) = query(seq, wide || i % 2 == 0);
        if wide {
            q["caller"]["attributes"]["opaque"] = json!(format!("not-present-{i}"));
        }
        let mut verdicts = [None, None];
        for (profile, tuned) in if i % 2 == 0 {
            [(false, true), (false, false), (true, true), (true, false)]
        } else {
            [(false, false), (false, true), (true, false), (true, true)]
        } {
            if wide && (!profile || !tuned) {
                continue;
            }
            let path = if profile {
                "/v1/iam/single-profile"
            } else if tuned {
                "/v1/iam/check"
            } else {
                "/v1/iam/single-baseline"
            };
            let mut req = request(port, &token, path, q.clone(), false);
            if !tuned && profile {
                req.headers_mut()
                    .insert("x-bench-baseline", "1".parse().unwrap());
            }
            if wide {
                req.headers_mut()
                    .insert("x-bench-reference", "1".parse().unwrap());
            }
            tx.ready().await.unwrap();
            let started = Instant::now();
            let response = tx.send_request(req).await.unwrap();
            let (parts, body) = response.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            let rtt = started.elapsed().as_nanos() as u64;
            let v: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(parts.status, 200, "{v}");
            assert_eq!(v["decision"], expected, "{v}");
            if wide {
                assert_eq!(v["evaluated"], 500_000, "{v}");
            } else if profile {
                assert_eq!(verdicts[tuned as usize].as_ref(), Some(&v));
            } else {
                verdicts[tuned as usize] = Some(v);
            }
            if i < 1000 {
                continue;
            }
            let label = if wide {
                "reference_500k".to_owned()
            } else {
                format!(
                    "{}_{}",
                    class.name(),
                    if tuned { "tuned" } else { "baseline" }
                )
            };
            let entry = groups.entry(label).or_default();
            if !profile || wide {
                entry[0].push(rtt);
            }
            if profile {
                let ns: Vec<u64> = parts.headers["x-bench-single-ns"]
                    .to_str()
                    .unwrap()
                    .split(',')
                    .map(|s| s.parse().unwrap())
                    .collect();
                for (buf, &v) in entry[1..9].iter_mut().zip(&ns) {
                    buf.push(v);
                }
                entry[9].push(
                    ns.iter()
                        .enumerate()
                        .filter(|(i, _)| *i != 5)
                        .map(|(_, v)| v)
                        .sum(),
                );
            }
        }
        if !wide {
            assert_eq!(verdicts[0], verdicts[1]);
        }
    }
    for (class, data) in groups {
        let n = data[0].len();
        let values: BTreeMap<_, _> = METERS
            .into_iter()
            .zip(data)
            .map(|(name, mut v)| {
                v.sort_unstable();
                let n = v.len();
                (
                    name,
                    json!({"p50":v[n.div_ceil(2)-1],"p99":v[(n*99).div_ceil(100)-1]}),
                )
            })
            .collect();
        println!(
            "{}",
            json!({"class":class,"samples":n,"units":"ns","latency":values})
        );
    }
}
async fn numeric_call(
    tx: &mut Client,
    port: u16,
    token: &str,
    q: Value,
    tuned: bool,
) -> (u64, Value) {
    let mut req = request(port, token, "/v1/iam/numeric-ab", q, false);
    if !tuned {
        req.headers_mut()
            .insert("x-bench-numeric-off", "1".parse().unwrap());
    }
    tx.ready().await.unwrap();
    let t = Instant::now();
    let response = tx.send_request(req).await.unwrap();
    let code = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let ns = t.elapsed().as_nanos() as u64;
    let v = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(code, 200, "{v}");
    (ns, v)
}
fn numeric_stats(mut a: Vec<(u64, u64, u64)>) -> Value {
    a.sort_unstable_by_key(|v| v.0);
    let n = a.len();
    let avg = |f: fn(&(u64, u64, u64)) -> u64| a.iter().map(f).sum::<u64>() as f64 / n as f64;
    json!({"n":n,"p50_us":a[n.div_ceil(2)-1].0 as f64/1000.0,
        "p99_us":a[(n*99).div_ceil(100)-1].0 as f64/1000.0,
        "mean_candidates":avg(|x| x.1),"mean_evaluated":avg(|x| x.2),
        "max_candidates":a.iter().map(|x|x.1).max(),"max_evaluated":a.iter().map(|x|x.2).max()})
}
async fn numeric_single(port: u16, token: String, n: usize) {
    let mut tx = connect(port).await;
    let mut samples = BTreeMap::<&str, [Vec<(u64, u64, u64)>; 2]>::new();
    for i in 0..1000 + n {
        let k = i % 5;
        let seq = 80 * (i / 5) + [20, 20, 60, 2, 0][k];
        let (mut q, _, mut expected) = query(seq, true);
        if k == 1 {
            q["caller"]["attributes"]["score"] = json!(250);
            expected = "explicit_deny";
        }
        let name = [
            "numeric_miss",
            "numeric_half",
            "numeric_full_hit",
            "exact",
            "suffix_miss",
        ][k];
        let mut old = None;
        for tuned in if i % 2 == 0 {
            [false, true]
        } else {
            [true, false]
        } {
            let (ns, v) = numeric_call(&mut tx, port, &token, q.clone(), tuned).await;
            assert_eq!(v["decision"], expected, "{q} -> {v}");
            if let Some(prev) = &old {
                assert_eq!(&v["decision"], prev);
            } else {
                old = Some(v["decision"].clone());
            }
            if i >= 1000 {
                samples.entry(name).or_default()[usize::from(tuned)].push((
                    ns,
                    v["candidates"].as_u64().unwrap(),
                    v["evaluated"].as_u64().unwrap(),
                ));
            }
        }
    }
    for (class, [baseline, tuned]) in samples {
        println!(
            "{}",
            json!({"mode":"single_interleaved","class":class,"baseline":numeric_stats(baseline),"tuned":numeric_stats(tuned)})
        );
    }
}
async fn numeric_closed(port: u16, token: String, n: usize, clients: usize) {
    let token = Arc::new(token);
    for (round, tuned) in [false, true, true, false].into_iter().enumerate() {
        let barrier = Arc::new(Barrier::new(clients + 1));
        let mut jobs = Vec::new();
        for c in 0..clients {
            let token = Arc::clone(&token);
            let barrier = Arc::clone(&barrier);
            jobs.push(tokio::spawn(async move {
                let mut tx = connect(port).await;
                barrier.wait().await;
                let mut all = Vec::new();
                let mut miss = Vec::new();
                for i in (c..n).step_by(clients) {
                    let (q, class, expected) = query(i, true);
                    let (ns, v) = numeric_call(&mut tx, port, &token, q, tuned).await;
                    assert_eq!(v["decision"], expected, "{v}");
                    let r = (
                        ns,
                        v["candidates"].as_u64().unwrap(),
                        v["evaluated"].as_u64().unwrap(),
                    );
                    all.push(r);
                    if matches!(class, Class::WideNumeric) {
                        miss.push(r);
                    }
                }
                (all, miss)
            }));
        }
        let start = Instant::now();
        barrier.wait().await;
        let (mut all, mut miss) = (Vec::new(), Vec::new());
        for job in jobs {
            let (a, m) = job.await.unwrap();
            all.extend(a);
            miss.extend(m);
        }
        let seconds = start.elapsed().as_secs_f64();
        println!(
            "{}",
            json!({"mode":"closed_mixed","round":round,"tuned":tuned,"clients":clients,
            "precise_per_s": n as f64/seconds,"all":numeric_stats(all),"numeric_miss":numeric_stats(miss)})
        );
    }
}
async fn bitmap_ab(port: u16, token: String, n: usize, crossing: bool) {
    let mut tx = connect(port).await;
    let mut samples = BTreeMap::<&str, [Vec<(u64, u64, u64)>; 2]>::new();
    for i in 0..1000 + n {
        let (q, class, expected) = if crossing {
            let action = format!("wide:op{:02}", i % 16);
            let resource = format!("arn:jaco:docs:::bucket/g{:02}/obj-{}", (i / 16) % 64, i);
            (
                json!({"revision_floor":39,"action":action,
                  "caller":{"kind":"user","id":"arn:aws:iam::111111111111:user/alice","account":ACCOUNT,"identity_scopes":["alice"],"attributes":{"score":0}},
                  "checks":[{"action":action,"resource":resource,"resource_account":ACCOUNT,"resource_type":"object"}]}),
                "action_resource_cross",
                "implicit_deny",
            )
        } else {
            let (q, c, expected) = query(i, true);
            (q, c.name(), expected)
        };
        let mut answers = Vec::new();
        for use_bits in if i % 2 == 0 {
            [false, true]
        } else {
            [true, false]
        } {
            let mut req = request(port, &token, "/v1/iam/bitmap-ab", q.clone(), false);
            if !use_bits {
                req.headers_mut()
                    .insert("x-bench-bitmap-off", "1".parse().unwrap());
            }
            tx.ready().await.unwrap();
            let t = Instant::now();
            let response = tx.send_request(req).await.unwrap();
            assert_eq!(response.status(), 200);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let ns = t.elapsed().as_nanos() as u64;
            let v: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["decision"], expected, "{v}");
            answers.push((
                use_bits,
                v["candidates"].as_u64().unwrap(),
                v["evaluated"].as_u64().unwrap(),
            ));
            if i >= 1000 {
                samples.entry(class).or_default()[usize::from(use_bits)].push((
                    ns,
                    answers.last().unwrap().1,
                    answers.last().unwrap().2,
                ));
            }
        }
        answers.sort_unstable();
        assert_eq!(answers[0].1, answers[1].1);
        assert!(answers[0].2 >= answers[1].2);
        if crossing {
            assert_eq!((answers[0].2, answers[1].2), (2048, 128));
        }
    }
    for (class, [list, bitmap]) in samples {
        println!(
            "{}",
            json!({"class":class,"mode":"uniform_bitmap_ab","list":numeric_stats(list),"bitmap":numeric_stats(bitmap)})
        );
    }
}
#[tokio::main(worker_threads = 2)]
async fn main() {
    let a: Vec<_> = env::args().skip(1).collect();
    assert_eq!(
        a.len(),
        5,
        "scale_load <port> <closed|fixed|fixed-before|fixed-index-only|fixed-selective|phases> <requests> <clients> <rate>"
    );
    let port = a[0].parse().unwrap();
    let n: usize = a[2].parse().unwrap();
    let clients: usize = a[3].parse().unwrap();
    let rate: usize = a[4].parse().unwrap();
    assert!((1..=500_000).contains(&n) && (1..=n).contains(&clients));
    let token = format!("Bearer {}", env::var("IAM_CHECK_TOKEN").unwrap());
    tokio::time::timeout(Duration::from_secs(120), async move {
        match a[1].as_str() {
            "closed" => closed(port, token, n, clients).await,
            "fixed" if rate > 0 => fixed(port, token, n, clients, rate, (true, false, false)).await,
            "fixed-before" if rate > 0 => {
                fixed(port, token, n, clients, rate, (true, true, false)).await
            }
            "fixed-index-only" if rate > 0 => {
                fixed(port, token, n, clients, rate, (true, false, true)).await
            }
            "fixed-selective" if rate > 0 => {
                fixed(port, token, n, clients, rate, (false, false, false)).await
            }
            "phases" => phases(port, token, n).await,
            "bitmap-ab" => bitmap_ab(port, token, n, rate != 0).await,
            "numeric-single" => numeric_single(port, token, n).await,
            "numeric-closed" => numeric_closed(port, token, n, clients).await,
            "single" => single(port, token, n, rate).await,
            _ => panic!("invalid benchmark mode"),
        }
    })
    .await
    .expect("benchmark timed out");
}
