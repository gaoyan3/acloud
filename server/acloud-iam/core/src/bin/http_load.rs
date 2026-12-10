//! Same-host HTTP/1.1 load test with independent persistent connections.
use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, client::conn::http1, Request};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::{collections::BTreeMap, env, sync::Arc, time::Instant};
use tokio::{net::TcpStream, sync::Barrier};

fn iam_sample(n: usize, count: usize, mode: &str) -> (Value, &'static str) {
    let k = (n * 104729 + 37) % count;
    let stripe = n % 10;
    let i = k / 10 * 10 + (stripe.min(8));
    let (action, res, selector, want) =
        if mode == "iam-opaque" || mode == "iam-mixed" && n % 20 == 0 {
            (
                "docs:Opaque",
                format!("arn:jaco:docs:::bucket/item-{i}"),
                "pass-team".to_owned(),
                "blocked",
            )
        } else {
            let (a, r, s) = match stripe {
                0..=5 => (
                    "docs:Get",
                    format!("arn:jaco:docs:::bucket/item-{i}"),
                    "pass-team".to_owned(),
                ),
                6 | 7 => (
                    "docs:TagRead",
                    format!("arn:jaco:docs:::bucket/item-{i}"),
                    format!("tag-{i}"),
                ),
                _ => (
                    "docs:VarRead",
                    format!("arn:jaco:docs:::bucket/home/alice/item-{i}"),
                    format!("var-{i}"),
                ),
            };
            (a, r, s, if i % 7 == 0 { "explicit_deny" } else { "allow" })
        };
    (
        json!({"revision_floor":7,"action":action,
        "caller":{"kind":"user","id":"arn:aws:iam::111111111111:user/alice","account":"111111111111",
            "identity_scopes":["alice"],"attributes":{"selector":selector,"score":99,"approved":true,
                "sourceip":"192.0.2.10","groups":["ops"],"stamp":"2026-01-01T00:00:00Z",
                "arn":"arn:aws:iam::111111111111:role/team","bin":"aGk="}},
        "checks":[{"action":action,"resource":res,"resource_type":"object","resource_account":"111111111111"}]}),
        want,
    )
}
fn sample(n: usize, count: usize, mode: &str) -> (Value, &'static str) {
    let k = (n * 104729 + 37) % count;
    let stripe = n % 3;
    let i = k / 20 * 20
        + match stripe {
            0 => k % 10,
            1 => 10 + k % 5,
            _ => 15 + k % 4,
        };
    let (action, key, expected) = if mode == "opaque" || mode == "mixed-traffic" && n % 20 == 0 {
        ("bench:opaque", "pass-team".to_owned(), "blocked")
    } else {
        let (a, k) = match stripe {
            0 => ("s3:GetObject", "pass-team".to_owned()),
            1 => ("bench:tag", format!("t-{i}")),
            _ => ("bench:range", "pass-team".to_owned()),
        };
        (a, k, if i % 7 == 0 { "deny" } else { "allow" })
    };
    (
        json!({"tenant":"t1","subject":"alice","action":action,"resource":format!("arn:aws:s3:::bench/item-{i}"),
        "attributes":{"key":key,"score":i*8+1,"flag":true,"ip":"192.0.2.10","groups":["engineering","qa"],
            "stamp":"2026-01-01T00:00:00Z","arn":"arn:aws:iam::1234:role/team","blob":"aGk="}}),
        expected,
    )
}
fn pct(xs: &mut [u64], p: usize) -> Option<f64> {
    if xs.is_empty() {
        return None;
    }
    xs.sort_unstable();
    Some(xs[(xs.len() * p).div_ceil(100) - 1] as f64 / 1000.0)
}
#[tokio::main(worker_threads = 2)]
async fn main() {
    tokio::time::timeout(std::time::Duration::from_secs(60), run())
        .await
        .expect("load test timed out");
}
async fn run() {
    let args: Vec<_> = env::args().skip(1).collect();
    assert_eq!(
        args.len(),
        5,
        "usage: http_load <port> <clients> <queries> <statements> <indexed|mixed-traffic|opaque|iam-indexed|iam-mixed|iam-opaque|iam-guarded>"
    );
    let (port, clients, queries, count) = (
        args[0].parse::<u16>().unwrap(),
        args[1].parse::<usize>().unwrap(),
        args[2].parse::<usize>().unwrap(),
        args[3].parse::<usize>().unwrap(),
    );
    let mode = args[4].as_str();
    assert!(
        clients > 0
            && queries >= clients
            && count >= 20
            && count % 20 == 0
            && matches!(
                mode,
                "indexed"
                    | "mixed-traffic"
                    | "opaque"
                    | "iam-indexed"
                    | "iam-mixed"
                    | "iam-opaque"
                    | "iam-guarded"
            )
    );
    let token = format!("Bearer {}", env::var("IAM_CHECK_TOKEN").unwrap());
    let barrier = Arc::new(Barrier::new(clients + 1));
    let mut jobs = Vec::new();
    for offset in 0..clients {
        let barrier = Arc::clone(&barrier);
        let token = token.clone();
        let mode = mode.to_owned();
        jobs.push(tokio::spawn(async move {
            let io = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            io.set_nodelay(true).unwrap();
            let (mut tx, connection) = http1::handshake(TokioIo::new(io)).await.unwrap();
            tokio::spawn(async move {
                let _ = connection.await;
            });
            barrier.wait().await;
            let mut rows = Vec::new();
            for i in (offset..queries).step_by(clients) {
                let is_iam = mode.starts_with("iam-");
                let (mut q, want) = if is_iam {
                    iam_sample(i, count, &mode)
                } else {
                    sample(i, count, &mode)
                };
                if mode == "iam-guarded" {
                    q["caller"]["scope_down_path"] = json!(["guard-a", "guard-b"]);
                    q["checks"][0]["via_endpoint"] = json!(true);
                    q["checks"][0]["endpoint_scope"] = json!("vpce-bench");
                }
                let req = Request::post(if is_iam { "/v1/iam/check" } else { "/v1/check" })
                    .header("Host", format!("127.0.0.1:{port}"))
                    .header("Content-Type", "application/json")
                    .header("Authorization", &token)
                    .body(Full::new(Bytes::from(q.to_string())))
                    .unwrap();
                let now = Instant::now();
                let res = tx.send_request(req).await.unwrap();
                let status = res.status().as_u16();
                let bytes = res.into_body().collect().await.unwrap().to_bytes();
                let elapsed = now.elapsed().as_micros() as u64;
                let v: Value = serde_json::from_slice(&bytes).unwrap();
                let result = v
                    .get("decision")
                    .or_else(|| v.get("error"))
                    .and_then(Value::as_str)
                    .unwrap();
                if want == "blocked" {
                    assert!(
                        status == 503
                            && matches!(
                                result,
                                "budget_exceeded"
                                    | "expensive evaluation capacity exceeded"
                                    | "evaluation deadline exceeded"
                                    | "request capacity exceeded"
                            ),
                        "{status} {v}"
                    );
                } else {
                    assert_eq!((status, result), (200, want), "{q} {v}");
                }
                rows.push((
                    elapsed,
                    result.to_string(),
                    v["candidates"].as_u64().unwrap_or_default(),
                    v["evaluated"].as_u64().unwrap_or_default(),
                    want == "blocked",
                ));
            }
            rows
        }));
    }
    barrier.wait().await;
    let elapsed = Instant::now();
    let mut counts = BTreeMap::new();
    let (mut fast, mut blocked, mut all) = (Vec::new(), Vec::new(), Vec::new());
    let (mut max_candidates, mut max_evaluated) = (0, 0);
    for job in jobs {
        for (us, status, c, e, b) in job.await.unwrap() {
            *counts.entry(status).or_insert(0_u64) += 1;
            all.push(us);
            if b {
                blocked.push(us);
            } else {
                fast.push(us);
            }
            max_candidates = max_candidates.max(c);
            max_evaluated = max_evaluated.max(e);
        }
    }
    let wall = elapsed.elapsed().as_secs_f64();
    println!(
        "{}",
        json!({"mode":mode,"clients":clients,"queries":all.len(),"wall_s":wall,"qps":(all.len() as f64/wall).round(),
        "decisions":counts,"http_ms":{"all_p50":pct(&mut all,50),"all_p99":pct(&mut all,99),"exact_decision_p99":pct(&mut fast,99),"blocked_p99":pct(&mut blocked,99)},
        "max_candidates":max_candidates,"max_evaluated":max_evaluated,"wrong_or_unexpected":0})
    );
}
