//! Loopback benchmark. Open-loop arrivals are dispatched only to idle
//! clients. Any generator miss is counted, never disguised as a server error.
use http_body_util::{BodyExt,Full};
use hyper::{body::Bytes,client::conn::http1::{self,SendRequest},Request};
use hyper_util::rt::TokioIo;
use serde_json::{json,Value};
use std::{env,sync::Arc,time::{Duration,Instant}};
use tokio::{net::TcpStream,sync::{mpsc,Barrier}};
type Client=SendRequest<Full<Bytes>>;
const TAG:&str="join/grp-01234567890123456789012345678901234567890123456789012345678901234567890123456789-owner-prodzz";
const ACT:&str="docs:GetReportExport";
#[derive(Clone,Copy,Eq,PartialEq)]
enum Class{Exact,Ordinary,FastDeny,Slow,Combo,Range,Overlap,Unselective,Binary,Fold,Arn,BinaryMiss,Compound,ScanLiteral,ScanVariable,ScanConstantGlob}
impl Class{
 fn get(s:&str,i:usize, rare_every:usize)->Self {match s {
    "scan-literal"=>Self::ScanLiteral,"scan-variable"=>Self::ScanVariable,"scan-constant-glob"=>Self::ScanConstantGlob,
    "cat-compound"=>Self::Compound,
    "exact"=>Self::Exact,"ordinary"=>Self::Ordinary,"fast-deny"=>Self::FastDeny,"slow"=>Self::Slow,
    "combo"=>Self::Combo,"range"=>Self::Range,"overlap"=>Self::Overlap,"unselective"=>Self::Unselective,
    "catalog-mixed" | "catalog-residual" => {
        if s=="catalog-residual" && i%rare_every==0 { return Self::Unselective; }
        match (i*73+7)%100 {
            0..=4 => Self::BinaryMiss,
            5..=9 => Self::Arn,
            10..=14 => Self::Fold,
            15..=24 => Self::Binary,
            25..=34 => Self::Range,
            35..=39 => Self::Ordinary,
            40..=44 => Self::Compound,
            _ => Self::Exact,
        }
    },
    "mixed"=>if i%rare_every==0 {Self::Slow}else{Self::Exact},
    "mixed-residual"=>if i%rare_every==0 {Self::Unselective}else{Self::Exact},_=>panic!("invalid workload")
 }}
 fn name(self)->&'static str {match self{Self::Exact=>"exact",Self::Ordinary=>"ordinary",Self::FastDeny=>"fast-deny",Self::Slow=>"slow",
    Self::Combo=>"combo",Self::Range=>"range",Self::Overlap=>"overlap",Self::Unselective=>"unselective",Self::Binary=>"cat-binary",Self::Fold=>"cat-fold",Self::Arn=>"cat-arn",Self::BinaryMiss=>"cat-binary-miss",Self::Compound=>"cat-compound",Self::ScanLiteral=>"scan-literal",Self::ScanVariable=>"scan-variable",Self::ScanConstantGlob=>"scan-constant-glob"}}
 fn expected(self)->&'static str {match self{Self::Exact=>"allow",Self::Ordinary|Self::BinaryMiss=>"implicit_deny",_=>"explicit_deny"}}
}
type Job=(usize,Instant,Class);
async fn connect(port:u16)->Client {
    let tcp=TcpStream::connect(("127.0.0.1",port)).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    let (tx,conn)=http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {let _=conn.await;}); tx
}
struct Row { class:Class, rtt:u64,total:u64, code:u16, ok:bool, counts:[Option<u64>;9], phases:Option<[u64;11]> }
const PHASES:[&str;11]=["auth","body","json","snapshot","prepare","index","eval_and_revision","serialize","engine","handler_measured","outside_measured"];

const NAMES:[&str;9]=["candidates","evaluated","deny_lookups","allow_lookups","resource_checks","condition_checks","body_checks","gate_checks","bitmap_words"];
async fn hit(tx:&mut Client,port:u16,token:&str,(i,scheduled,class):Job,profile:bool)->Row {
    let ix=(i as u64*104729+37)%100000;
    let j=(i*19417+11)%20000;
    let scope=if class==Class::BinaryMiss {"cat-binary"} else {class.name()};
    let operand=match class {
        Class::Arn=>format!("arn:aws:iam::111111111111:role/key-{j:08}/eu/prod/end2"),
        Class::Fold=>format!("t-{j:08}"),
        Class::Binary|Class::BinaryMiss|Class::Compound=>{
            use base64::Engine;
            let k=if class==Class::BinaryMiss {20000+j}else{j};
            base64::engine::general_purpose::STANDARD.encode(format!("token-{k:08}"))
        },
        _=>String::new(),
    };
    static RBAC:std::sync::OnceLock<(bool,usize)>=std::sync::OnceLock::new();
    let &(local,users)=RBAC.get_or_init(||(env::var("IAM_BENCH_LOCAL_IDENTITY").as_deref()==Ok("1"),
        env::var("IAM_BENCH_IDENTITY_USERS").ok().and_then(|n|n.parse().ok()).unwrap_or(0)));
    let uid=if users==0{"arn:aws:iam::111111111111:user/alice".into()}else{
        format!("arn:aws:iam::111111111111:user/u{:06}",i%users)
    };
    let identity_scopes=if local{vec![]}else{vec![scope]};
    let q=json!({"revision_floor":315,"action":ACT,
        "caller":{"kind":"user","id":uid,"account":"111111111111","identity_scopes":identity_scopes,
            "attributes":{"tag":TAG,"mode":if class==Class::Ordinary{"ordinary"}else{"late"},"score":"0.125",
                          "aws:principaltag/skip":"late","aws:principaltag/keep":"other","when":"2026-01-01T00:00:00Z","ip":"198.51.100.9","val":operand,"secure":true,"groups":["platform","audit"],"probe":i}},
        "checks":[{"action":ACT,"resource_type":"object","resource_account":"111111111111",
            "resource":format!("arn:jaco:docs:::bucket/tenant-{ix:08}/projects/us-east/prod/finance/report.csv")}]});
    let path=match (local,profile){
        (true,true)=>"/v1/iam/single-profile-user",(true,false)=>"/v1/iam/check-user",
        (false,true)=>"/v1/iam/single-profile",(false,false)=>"/v1/iam/check",
    };
    let req=Request::post(path).header("Host",format!("127.0.0.1:{port}"))
        .header("Authorization",token).header("Content-Type","application/json")
        .body(Full::new(Bytes::from(q.to_string()))).unwrap();
    if tx.ready().await.is_err(){*tx=connect(port).await;tx.ready().await.unwrap();}
    let started=Instant::now();
    let resp=tx.send_request(req).await.unwrap();
    let code=resp.status().as_u16();
    let mut phases=if profile && code==200 {
        let mut entries=[0u64;11];
        let v=resp.headers()["x-bench-single-ns"].to_str().unwrap();
        assert_eq!(v.split(',').count(),8);
        for (i,s) in v.split(',').enumerate() { entries[i]=s.parse().unwrap(); }
        entries[8]=entries[4]+entries[5]+entries[6];
        entries[9]=entries[..8].iter().sum();
        Some(entries)
    } else { None };
    let data=resp.into_body().collect().await.unwrap().to_bytes();
    let end=Instant::now();
    let v:Value=serde_json::from_slice(&data).unwrap();
    if let Some(p)=&mut phases { p[10]=(end.duration_since(started).as_nanos() as u64).saturating_sub(p[9]); }
    Row{class,rtt:end.duration_since(started).as_micros() as u64,total:end.saturating_duration_since(scheduled).as_micros() as u64,
        code,ok:(code==200&&v["decision"].as_str()==Some(class.expected()))
            || (code==503 && v["error"].as_str()==Some("policy changed during evaluation")),counts:NAMES.map(|k|v[k].as_u64()),phases}
}
fn quant(mut values:Vec<u64>)->Value {
    if values.is_empty(){return Value::Null;}
    values.sort_unstable();
    let f=|p:usize|values[(values.len()*p).div_ceil(1000)-1] as f64/1000.0;
    json!({"p50_ms":f(500),"p99_ms":f(990),"p999_ms":f(999),"max_ms":f(1000)})
}
fn summary<'a>(rows:impl Iterator<Item=&'a Row>)->Value{
    let rows:Vec<_>=rows.collect();
    let totals:serde_json::Map<_,_>=NAMES.iter().enumerate().map(|(i,k)|{
        let v:Vec<_>=rows.iter().filter_map(|r|r.counts[i]).collect();
        (k.to_string(),if v.is_empty(){Value::Null}else{json!({"mean":v.iter().sum::<u64>() as f64/v.len() as f64,"max":v.iter().max()})})
    }).collect();
    let phase_summary:serde_json::Map<_,_>=PHASES.iter().enumerate().filter_map(|(i,k)|{
        let mut vv:Vec<_>=rows.iter().filter_map(|r|r.phases.map(|x|x[i])).collect();
        if vv.is_empty() {return None;}
        vv.sort_unstable();
        let q=|p:usize| vv[(vv.len()*p).div_ceil(1000)-1] as f64 / 1000.0;
        Some((k.to_string(),json!({"p50_us":q(500),"p99_us":q(990),"p999_us":q(999)})))
    }).collect();
    let mut tail:Vec<_>=rows.iter().filter(|r|r.phases.is_some()).collect();
    tail.sort_unstable_by_key(|r| r.rtt);
    let tail_count=tail.len().div_ceil(100);
    let tail_info=if tail_count==0 {Value::Null} else {
        let items=&tail[tail.len()-tail_count..];
        json!({"samples":tail_count,"rtt_mean_us":items.iter().map(|r|r.rtt).sum::<u64>() as f64/tail_count as f64,
            "phase_mean_us":PHASES.iter().enumerate().map(|(i,k)|(k.to_string(),json!(items.iter().map(|r|r.phases.unwrap()[i]).sum::<u64>() as f64 / (1000.0*tail_count as f64)))).collect::<serde_json::Map<_,_>>()})
    };
    json!({"phase_us":phase_summary,"top_rtt_1pct":tail_info,"completed":rows.len(),"wrong":rows.iter().filter(|r|!r.ok).count(),
        "http_503":rows.iter().filter(|r|r.code==503).count(),"http_rtt":quant(rows.iter().map(|r|r.rtt).collect()),
        "scheduled_to_response":quant(rows.iter().map(|r|r.total).collect()),"work":totals})
}
#[tokio::main(flavor="multi_thread",worker_threads=4)]
async fn main(){
    let a:Vec<_>=env::args().skip(1).collect();
    assert_eq!(a.len(),5,"stable_eval_load PORT WORKLOAD REQUESTS CLIENTS RATE(0=closed)");
    let port=a[0].parse().unwrap();let mode=&a[1];let n:usize=a[2].parse().unwrap();
    let workers:usize=a[3].parse().unwrap();let rate:usize=a[4].parse().unwrap();
    assert!(workers>0&&n>0);
    let token=Arc::new(format!("Bearer {}",env::var("IAM_CHECK_TOKEN").unwrap()));
    let mut tasks=Vec::new();
    let profile=env::var("IAM_QA_PROFILE").as_deref()==Ok("1");
    let rare_every:usize=env::var("IAM_QA_RARE_EVERY").ok().and_then(|s|s.parse().ok()).unwrap_or(500);
    assert!(rare_every>0);
    let mut missing=[0usize;16];
    let b=Arc::new(Barrier::new(workers+1));
    let started;
    if rate==0 {
        for w in 0..workers {
            let (token,b,mode)=(Arc::clone(&token),Arc::clone(&b),mode.clone());
            tasks.push(tokio::spawn(async move{
                let mut tx=connect(port).await;
                assert!(hit(&mut tx,port,&token,(w,Instant::now(),Class::Exact),false).await.ok);
                b.wait().await;
                let mut rows=Vec::new();
                for i in (w..n).step_by(workers){rows.push(hit(&mut tx,port,&token,(i,Instant::now(),Class::get(&mode,i,rare_every)),profile).await);}
                rows
            }));
        }
        b.wait().await;started=Instant::now();
    } else {
        let (idle_tx,mut idle_rx)=mpsc::unbounded_channel();
        let mut senders=Vec::new();
        for w in 0..workers{
            let (txjob,mut rxjob)=mpsc::channel::<Job>(1);senders.push(txjob);
            let (token,b,idle_tx)=(Arc::clone(&token),Arc::clone(&b),idle_tx.clone());
            tasks.push(tokio::spawn(async move{
                let mut tx=connect(port).await;
                assert!(hit(&mut tx,port,&token,(w,Instant::now(),Class::Exact),false).await.ok);
                idle_tx.send(w).unwrap();b.wait().await;
                let mut rows=Vec::new();
                while let Some(job)=rxjob.recv().await{
                    rows.push(hit(&mut tx,port,&token,job,profile).await);
                    if idle_tx.send(w).is_err(){break;}
                }
                rows
            }));
        }
        drop(idle_tx);
        b.wait().await;started=Instant::now();
        let batch=(rate/1000).max(1);
        let at=|i:usize|started+Duration::from_nanos((i as u64*1_000_000_000)/rate as u64);
        for start in (0..n).step_by(batch){
            let end=(start+batch).min(n);
            tokio::time::sleep_until(tokio::time::Instant::from_std(at(end-1))).await;
            for i in start..end{
                let class=Class::get(mode,i,rare_every);
                if let Ok(w)=idle_rx.try_recv(){senders[w].try_send((i,at(i),class)).unwrap();}
                else{missing[class as usize]+=1;}
            }
        }
        drop(senders);
    }
    let mut rows=Vec::with_capacity(n);
    for t in tasks {rows.extend(t.await.unwrap());}
    assert_eq!(rows.len()+missing.iter().sum::<usize>(),n);
    let elapsed=started.elapsed().as_secs_f64();
    let mut by=serde_json::Map::new();
    for c in [Class::Exact,Class::Ordinary,Class::FastDeny,Class::Slow,Class::Combo,Class::Range,Class::Overlap,Class::Unselective,Class::Binary,Class::Fold,Class::Arn,Class::BinaryMiss,Class::Compound,Class::ScanLiteral,Class::ScanVariable,Class::ScanConstantGlob]{
        let mut stats=summary(rows.iter().filter(|r|r.class==c));
        stats["not_started"]=json!(missing[c as usize]);
        if stats["completed"]!=0||missing[c as usize]!=0{by.insert(c.name().to_owned(),stats);}
    }
    let total=summary(rows.iter());
    println!("{}",json!({"workload":mode,"profile":profile,"rare_every":rare_every,"connections":workers,"offered_target":rate,"scheduled":n,
        "not_started":missing.iter().sum::<usize>(),"elapsed_s":elapsed,
        "completed_per_sec":rows.len() as f64/elapsed,"overall":total,"classes":by}));
    assert!(rows.iter().all(|r|r.ok));
}
