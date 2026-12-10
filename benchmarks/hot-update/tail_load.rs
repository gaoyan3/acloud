use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, client::conn::http1, Request};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::{env, sync::Arc, time::{Duration, Instant}};
use tokio::{net::TcpStream, sync::{Barrier, OnceCell}};
const ACT:&str="docs:GetReportExport";
const ACCOUNT:&str="111111111111";
const TAG:&str="join/grp-01234567890123456789012345678901234567890123456789012345678901234567890123456789-owner-prodzz";
type Sender=http1::SendRequest<Full<Bytes>>;
async fn connect(port:u16)->Sender{
    let tcp=TcpStream::connect(("127.0.0.1",port)).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    let (sender,conn)=http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move { let _=conn.await; });
    sender
}
struct Job {body:Bytes, expected:&'static str, class:&'static str}
fn job(i:usize, mode:&str, revision:u64)->Job{
    let hot=i%500==0 && mode=="mixed" || mode=="hot-scan";
    let u=(i*7919+31)%50_000;
    let (principal,path,attrs,expected,class)=if hot{
        let expected=if i%3==0{"implicit_deny"}else{"explicit_deny"};
        ("u-hot".into(),format!("tenant-{i:08}/projects/us-east/prod/finance/report.csv"),
         json!({"tag":TAG,"mode":"late","score":"0.125","aws:principaltag/skip":"late",
                "aws:principaltag/keep":if expected=="implicit_deny"{"late"}else{"other"}}),expected,"scan")
    } else {
        let mut team=u%100;
        let cross=mode!="hot-exact"&&i%5==0;
        if cross {team=(team+37)%100;}
        let id=if mode=="hot-exact"{(i*104729+37)%900000}else{(i/50_000*2000+i/100)*100+team};
        let expected=if cross{"implicit_deny"}else if id%7==0{"explicit_deny"}else{"allow"};
        (if mode=="hot-exact" {"u-hot".into()} else {format!("u{u:06}")},format!("exact/{id:07}"),json!({}),expected,"indexed")
    };
    Job{body:Bytes::from(json!({
        "action":ACT,"revision_floor":revision,
        "caller":{"kind":"user","id":format!("arn:aws:iam::{ACCOUNT}:user/{principal}"),"account":ACCOUNT,"attributes":attrs},
        "checks":[{"action":ACT,"resource_type":"object","resource_account":ACCOUNT,
            "resource":format!("arn:jaco:docs:::bucket/{path}")}]
    }).to_string()),expected,class}
}
#[derive(Clone)]
struct Row {typ:&'static str,want:&'static str,got:Option<String>,status:u16,us:u64,scheduled:u64,
    n:[Option<u64>;4], phases:Option<Vec<u64>>, revision:Option<u64>,offset_ms:u128}
fn quant(mut data:Vec<u64>,scale:f64)->Value{
    if data.is_empty(){return Value::Null;}
    data.sort_unstable();
    let n=data.len();
    let q=|p:usize| data[(p*n).div_ceil(1000)-1] as f64 / scale;
    json!({"p50":q(500),"p95":q(950),"p99":q(990),"p999":q(999),"max":q(1000)})
}
fn summarize(rows:Vec<&Row>,revision:u64)->Value{
    let mut codes=std::collections::BTreeMap::<u16,usize>::new();
    let mut revisions=std::collections::BTreeMap::<u64,usize>::new();
    let mut verdicts=std::collections::BTreeMap::<&str,usize>::new();
    let mut wrong=vec![];
    for r in &rows{
        *codes.entry(r.status).or_default()+=1;
        if let Some(v)=r.revision{*revisions.entry(v).or_default()+=1;}
        if let Some(s)=r.got.as_deref(){*verdicts.entry(s).or_default()+=1;}
        if r.status!=200||r.got.as_deref()!=Some(r.want)||r.revision.is_none_or(|observed|observed<revision){
            wrong.push(json!({"want":r.want,"got":r.got,"status":r.status,"revision":r.revision}));
        }
    }
    let measures=["candidates","evaluated","resource_checks","condition_checks"];
    let measures:serde_json::Map<_,_>=measures.iter().enumerate().map(|(i,k)|(k.to_string(),
        quant(rows.iter().filter_map(|r|r.n[i]).collect(),1.0))).collect();
    let phase_names=["auth","body","json","snapshot","prepare","index","eval_and_revision","serialize"];
    let phases:serde_json::Map<_,_>=phase_names.iter().enumerate().map(|(i,k)|(k.to_string(),
        quant(rows.iter().filter_map(|r|r.phases.as_ref().and_then(|p|p.get(i)).copied()).collect(),1000.0))).collect();
    let p_total=|r:&Row| r.phases.as_ref().map(|p|p.iter().sum::<u64>());
    let p_engine=|r:&Row| r.phases.as_ref().map(|p|p[3..7].iter().sum::<u64>());
    let non_handler=|r:&Row| p_total(r).map(|t|r.us.saturating_mul(1000).saturating_sub(t));
    let slow_threshold=quant(rows.iter().map(|r|r.us).collect(),1.)["p999"].as_f64().unwrap_or(0.) as u64;
    let slow:Vec<_>=rows.iter().copied().filter(|r|r.us>=slow_threshold).collect();
    let active:Vec<_>=rows.iter().copied().filter(|r|r.offset_ms>=1600 && r.offset_ms<=4000).collect();
    let wrong_n=wrong.len();
    wrong.truncate(4);
    json!({"rows":rows.len(),"wrong":wrong_n,"examples":wrong,"codes":codes,"revisions":revisions,"decisions":verdicts,
      "rtt_ms":quant(rows.iter().map(|r|r.us).collect(),1000.0),
      "engine_us":quant(rows.iter().filter_map(|r|p_engine(r)).collect(),1000.),
      "handler_us":quant(rows.iter().filter_map(|r|p_total(r)).collect(),1000.),
      "outside_handler_ms":quant(rows.iter().filter_map(|r|non_handler(r)).collect(),1e6),
      "slow_engine_us":quant(slow.iter().filter_map(|r|p_engine(r)).collect(),1000.),
      "slow_outside_handler_ms":quant(slow.iter().filter_map(|r|non_handler(r)).collect(),1e6),
      "active_n":active.len(),
      "active_rtt_ms":quant(active.iter().map(|r|r.us).collect(),1000.),
      "active_engine_us":quant(active.iter().filter_map(|r|p_engine(r)).collect(),1000.),
      "scheduled_ms":quant(rows.iter().map(|r|r.scheduled).collect(),1000.0),"work":measures,"profile_us":phases})
}
#[tokio::main(flavor="multi_thread",worker_threads=3)]
async fn main(){
    let a:Vec<_>=env::args().collect();
    assert_eq!(a.len(),8,"PORT MODE N CONNECTIONS RATE(0=closed) REVISION PROFILE(0|1)");
    let port=a[1].parse::<u16>().unwrap();
    let mode=a[2].clone();
    let count:usize=a[3].parse().unwrap();
    let clients:usize=a[4].parse().unwrap();
    let rate:u64=a[5].parse().unwrap();
    let revision:u64=a[6].parse().unwrap();
    let profile=a[7]=="1";
    let host=Arc::new(format!("127.0.0.1:{port}"));
    let token=Arc::new(format!("Bearer {}",env::var("IAM_CHECK_TOKEN").unwrap()));
    let path=if profile{"/v1/iam/single-profile-user"}else{"/v1/iam/check-user"};
    let jobs=Arc::new((0..count).map(|i|job(i,&mode,revision)).collect::<Vec<_>>());
    let barrier=Arc::new(Barrier::new(clients+1));
    let epoch=Arc::new(OnceCell::<Instant>::new());
    let mut tasks=vec![];
    for worker in 0..clients {
        let (jobs,barrier,epoch,token,host)=(jobs.clone(),barrier.clone(),epoch.clone(),token.clone(),host.clone());
        tasks.push(tokio::spawn(async move{
            let mut sender=connect(port).await;
            barrier.wait().await;
            let t0=*epoch.get_or_init(||async {Instant::now()+Duration::from_millis(15)}).await;
            let mut results=Vec::new();
            for i in (worker..count).step_by(clients) {
                let j=&jobs[i];
                let due=if rate==0{if i==worker{t0}else{Instant::now()}}else{t0+Duration::from_nanos(i as u64*1_000_000_000/rate)};
                if due>Instant::now(){tokio::time::sleep_until(tokio::time::Instant::from_std(due)).await;}
                if sender.ready().await.is_err(){sender=connect(port).await;}
                let req=Request::post(path).header("Host",host.as_str()).header("Content-Type","application/json")
                    .header("Authorization",token.as_str()).body(Full::new(j.body.clone())).unwrap();
                let started=Instant::now();
                let r=tokio::time::timeout(Duration::from_secs(30),async{
                    let v=sender.send_request(req).await.ok()?;
                    let status=v.status().as_u16();
                    let phases=v.headers().get("x-bench-single-ns").and_then(|h|h.to_str().ok())
                        .map(|s|s.split(',').filter_map(|v|v.parse::<u64>().ok()).collect());
                    let data=v.into_body().collect().await.ok()?.to_bytes();
                    Some((status,phases,data))
                }).await.ok().flatten();
                let end=Instant::now();
                let (status,phases,data)=r.unwrap_or((0,None,Bytes::new()));
                let v=serde_json::from_slice::<Value>(&data).unwrap_or(Value::Null);
                results.push(Row{typ:j.class,want:j.expected,got:v["decision"].as_str().map(str::to_string),status,
                    us:end.duration_since(started).as_micros() as u64,
                    scheduled:end.saturating_duration_since(due).as_micros() as u64,
                    n:["candidates","evaluated","resource_checks","condition_checks"].map(|k|v[k].as_u64()),
                    offset_ms:started.saturating_duration_since(t0).as_millis(),phases,revision:v["revision"].as_u64()});
            }
            results
        }));
    }
    barrier.wait().await;
    let mut rows=vec![];
    for task in tasks{rows.extend(task.await.unwrap());}
    let secs=epoch.get().unwrap().elapsed().as_secs_f64();
    println!("{}",json!({"mode":mode,"configured_clients":clients,"target_rps":rate,"sent":rows.len(),
      "elapsed_s":secs,"completion_rps":rows.len() as f64/secs,"profile":profile,
      "overall":summarize(rows.iter().collect(),revision),
      "indexed":summarize(rows.iter().filter(|r|r.typ=="indexed").collect(),revision),
      "allow":summarize(rows.iter().filter(|r|r.want=="allow").collect(),revision),
      "explicit_deny":summarize(rows.iter().filter(|r|r.want=="explicit_deny").collect(),revision),
      "implicit_deny":summarize(rows.iter().filter(|r|r.want=="implicit_deny").collect(),revision),
      "scan":summarize(rows.iter().filter(|r|r.typ=="scan").collect(),revision)}));
}
