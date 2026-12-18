"""Cross-check Account directory admission, search and pagination at scale."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
import json
import os
import runpy
import secrets
import math
import statistics
import time
from pathlib import Path
parser=argparse.ArgumentParser()
parser.add_argument("--bin-dir",type=Path,required=True)
parser.add_argument("--out",type=Path,required=True)
parser.add_argument("--mode",choices=("first","last","none","unknown-second","paged","system"),required=True)
parser.add_argument("--benchmark-pairs",type=int,default=0,
                    help="Repeat verified first/terminal page pairs in paged mode (1–128).")
parser.add_argument("--benchmark-direct",action="store_true",
                    help="Measure 1/4/8 concurrent clients over direct Policy HTTP; paged mode only.")
parser.add_argument("--benchmark-mixed-load",action="store_true",
                    help="Pace first-page reads while 0/2/6 clients repeatedly read the terminal page.")
parser.add_argument("--verify-revocation",action="store_true",
                    help="Revoke and restore one account grant between pages in paged mode.")
parser.add_argument("--accounts",type=int,choices=(270,512,1024,2048),default=270,
                    help="Synthetic account-directory size (default: 270).")
parser.add_argument("--mix-group-grants",action="store_true",
                    help="Derive alternating account grants through user-group membership in paged mode.")
args=parser.parse_args()
if args.mix_group_grants and args.mode!="paged":
    parser.error("--mix-group-grants requires --mode paged")
if args.verify_revocation and args.mode!="paged":
    parser.error("--verify-revocation requires --mode paged")
if not 0<=args.benchmark_pairs<=128 or (args.benchmark_pairs and args.mode!="paged"):
    parser.error("--benchmark-pairs must be 0–128 and nonzero only with --mode paged")
if args.benchmark_direct and (args.mode!="paged" or not args.benchmark_pairs or args.verify_revocation or args.benchmark_mixed_load):
    parser.error("--benchmark-direct requires paged mode, --benchmark-pairs, and a separate revocation run")

if args.benchmark_mixed_load and (args.mode!="paged" or args.benchmark_pairs or args.verify_revocation):
    parser.error("--benchmark-mixed-load requires paged mode and a separate revocation run")

def direct_projections(path,offset,actor,expected,revision):
    # Join the Policy projection and HTTP access logs by request ID.
    # Allow bounded time for the last log entries to flush.
    for _ in range(30):
        with path.open("rb") as log:
            log.seek(offset)
            events=[json.loads(line) for line in log if line.startswith(b"{") and line.endswith(bytes([10]))]
        widths={line["policy_request_id"]:line["evaluation_programs"] for line in events
                if line.get("event")=="account_collection_projection" and line.get("username")==actor}
        completed={line["policy_request_id"]:line for line in events if line.get("event")=="http_request"
                   and line.get("policy_request_id") in widths}
        if len(completed)>=sum(expected.values()):
            break
        time.sleep(.01)
    observed=Counter(width for key,width in widths.items() if key in completed)
    assert observed==expected,(observed,expected)
    assert all(line["revision"]==revision and line["status"]==200 for line in completed.values())
    durations={}
    for key,width in widths.items():
        if key in completed:
            durations.setdefault(width,[]).append(completed[key]["duration_us"]/1000)
    return durations

def latency(samples):
    ordered=sorted(samples)
    return dict(p50_ms=round(statistics.median(ordered),3),
                p95_ms=round(ordered[math.ceil(len(ordered)*.95)-1],3))

def terminal_widths(n):
    # This fixture has 21 visible accounts, limit 15, and 15 candidates
    # consumed before the second page. One 48-program batch, one 18-program
    # admission proof, then continuation windows of up to 255 account scopes.
    remaining=n-15-23
    full,last=divmod(remaining,255)
    expected=Counter({48:1,18:1})
    expected[512]+=full
    if last:
        expected[2*(last+1)]+=1
    return expected

def direct_benchmark(path,send,cases,actor,revision,n,pairs):
    expected=terminal_widths(n)+Counter({48:1})
    rows=[]
    for workers in (1,4,8,4,1):
        start=path.stat().st_size
        barrier=Barrier(workers)
        def client(_):
            barrier.wait(timeout=15)
            measured=[]
            for _ in range(pairs):
                for label,payload,reference in cases:
                    begin=time.perf_counter()
                    status,response,_=send(payload)
                    measured.append((label,(time.perf_counter()-begin)*1000))
                    assert status==200 and response==reference,(label,status)
            return measured
        begin=time.perf_counter()
        with ThreadPoolExecutor(max_workers=workers) as executor:
            measured=[sample for result in executor.map(client,range(workers)) for sample in result]
        elapsed=time.perf_counter()-begin
        counts=Counter({width:count*workers*pairs for width,count in expected.items()})
        durations=direct_projections(path,start,actor,counts,revision)
        row=dict(clients=workers,pages=len(measured),pages_per_second=round(len(measured)/elapsed,2),
                 policy_requests=sum(counts.values()),policy_batch_widths=dict(sorted(counts.items())),
                 page_latency={label:latency(ms for name,ms in measured if name==label) for label,_,_ in cases},
                 policy_handler_latency={width:latency(times) for width,times in sorted(durations.items())})
        rows.append(row)
        print(json.dumps(row),flush=True)
    return rows

def mixed_load_benchmark(path,send,cases,actor,revision,n):
    (_,first,first_reference),(_,terminal,terminal_reference)=cases
    terminal_counts=terminal_widths(n)
    rows=[]
    for workers in (0,2,6,6,2,0):
        offset=path.stat().st_size
        done=Event()
        barrier=Barrier(workers+1)

        def read(payload,reference):
            begin=time.perf_counter()
            status,response,_=send(payload)
            assert status==200 and response==reference,status
            return (time.perf_counter()-begin)*1000

        def terminal_client():
            samples=[]
            barrier.wait(timeout=15)
            while not done.is_set():
                samples.append(read(terminal,terminal_reference))
            return samples

        with ThreadPoolExecutor(max_workers=max(1,workers)) as executor:
            futures=[executor.submit(terminal_client) for _ in range(workers)]
            barrier.wait(timeout=15)
            start=time.perf_counter()
            first_deadline=start+0.15
            first_samples=[]
            scheduling_delay=[]
            try:
                for i in range(120):
                    deadline=first_deadline+i*0.035
                    time.sleep(max(0,deadline-time.perf_counter()))
                    scheduling_delay.append(max(0,time.perf_counter()-deadline)*1000)
                    first_samples.append(read(first,first_reference))
                foreground_seconds=time.perf_counter()-first_deadline
            finally:
                done.set()
            terminal_samples=[sample for f in futures for sample in f.result()]
        assert bool(terminal_samples)==bool(workers)
        counts=Counter({w:c*len(terminal_samples) for w,c in terminal_counts.items() if terminal_samples})
        counts[48]+=len(first_samples)
        durations=direct_projections(path,offset,actor,counts,revision)
        row=dict(terminal_clients=workers,first_pages=len(first_samples),terminal_pages=len(terminal_samples),
                 first_pages_per_second=round(len(first_samples)/foreground_seconds,2),
                 first_latency=latency(first_samples),first_scheduling_delay=latency(scheduling_delay),
                 terminal_latency=latency(terminal_samples) if terminal_samples else None,
                 policy_requests=sum(counts.values()),policy_batch_widths=dict(sorted(counts.items())),
                 policy_handler_latency={w:latency(d) for w,d in sorted(durations.items())})
        print(json.dumps(row),flush=True)
        rows.append(row)
    return rows

helpers=runpy.run_path(str(Path(__file__).with_name("workspace-role-version-local.py").resolve()))
console,Relay=helpers["console"],helpers["Relay"]
actor="fixture-large-account-directory-reader"
password=secrets.token_urlsafe(24)
relay=Relay(trace_actor=actor)
n=args.accounts
args.out.mkdir(parents=True,exist_ok=True)
with console.fixture.servers(mysqld=os.environ["ACLOUD_REVIEW_MYSQLD"],mysql=os.environ["ACLOUD_REVIEW_MYSQL"]) as db:
    creds=console.fixture.bootstrap(db,admin_hash=console.fixture.fixture_argon2id(password))
    db["account"].root(f"""USE `acloud-account`;
        INSERT INTO scoped_user (id,name,password_hash) SELECT '{actor}','Cold account fixture',u.password_hash
          FROM scoped_user u JOIN scoped_user_login l ON l.user_id=u.id AND l.username='admin';
        INSERT INTO scoped_user_login VALUES ('{actor}','{actor}');
    """)
    iam=db["iam"]
    iam.root(f"""USE `acloud-iam`;
      INSERT INTO scoped_user VALUES ('{actor}','Cold account fixture');
      INSERT INTO scoped_user_login VALUES ('{actor}','{actor}');
      INSERT INTO scoped_grant VALUES ('user','{actor}','system/personal-self-service','system');
    """)
    chosen={"first":{0},"last":{n-1},"none":set(),"unknown-second":{2},"paged":set(range(21)),"system":set(range(21))}[args.mode]
    if args.mode=="system":
        iam.root(f"""USE `acloud-iam`;
          INSERT INTO scoped_role VALUES ('system/fixture-directory-entry','system','Fixture entry',0);
          INSERT INTO scoped_policy VALUES ('system/fixture-directory-entry','system','Fixture entry',0,
            '{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"iam:ViewAccountConsole","Resource":"arn:acloud:iam:::workspace/system"}}]}}');
          INSERT INTO scoped_role_policy VALUES ('system/fixture-directory-entry','system/fixture-directory-entry');
          INSERT INTO scoped_grant VALUES ('user','{actor}','system/fixture-directory-entry','system');
        """)
    sql=[]
    for i in range(n):
        slug=f"cold-scale-{i:03}"; scope="a/"+slug; p=scope+"/default"; num=773900000000+i*100; role=scope+"/query"
        target=f"arn:acloud:iam::{num}:account/{num}"
        # Variable exact labels avoid a single identical shared program.
        rules=[{"Effect":"Allow","Action":"iam:GetAccount","Resource":f"arn:acloud:iam::{num+j}:account/{num+j}"}
               for j in range(1,33)]
        if i in chosen or (i==1 and args.mode=="unknown-second"):
            rules.append({"Effect":"Allow","Action":"iam:GetAccount","Resource":target})
        if i==0 and args.mode in ("last","unknown-second"):
            rules.extend({"Effect":effect,"Action":"iam:GetAccount","Resource":target}
                         for effect in ("Allow","Deny"))
        if i in chosen or (args.mode in ("none","unknown-second") and i==1) or (args.mode=="last" and i==0):
            rules.append({"Effect":"Allow","Action":"iam:ViewAccountConsole","Resource":target})
        if args.mode=="none" and i==0:
            rules.append({"Effect":"Allow","Action":"iam:GetAccount","Resource":target})
        if args.mode=="unknown-second" and i==1:
            rules.append({"Effect":"Deny","Action":"iam:GetAccount","Resource":target,
                          "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}})
        doc=json.dumps({"Version":"2012-10-17","Statement":rules})
        group=f"{scope}/readers"
        via_group=args.mix_group_grants and i%2==1
        group_sql=(f"INSERT INTO scoped_group VALUES ('{group}','{scope}','Fixture readers');"
                   f"INSERT INTO scoped_group_member VALUES ('{group}','{actor}');" if via_group else "")
        kind,subject=("group",group) if via_group else ("user",actor)
        sql.append(f"""INSERT INTO scoped_scope VALUES ('{scope}','system','account','{slug}','{slug}'),
             ('{p}','{scope}','project','default','Default project');
           INSERT INTO scoped_workspace_number VALUES ('{num}','{scope}'),('{num}0000','{p}');
           INSERT INTO scoped_member VALUES ('{actor}','{scope}');
           INSERT INTO scoped_role VALUES ('{role}','{scope}','Catalogue reader',0);
           INSERT INTO scoped_policy VALUES ('{role}','{scope}','Catalogue reader',0,'{doc}');
           INSERT INTO scoped_role_policy VALUES ('{role}','{role}');
           {group_sql}
           INSERT INTO scoped_grant VALUES ('{kind}','{subject}','{role}','{scope}');""")
    for i in range(0,len(sql),16): iam.root("USE `acloud-iam`;\n"+"\n".join(sql[i:i+16]))
    with console.serve(args.bin_dir.resolve(),db,creds,args.out.resolve(),fixture_password=password,policy_proxy=None if args.benchmark_direct or args.benchmark_mixed_load else relay.listen) as (ports,unavailable):
        _,headers=console.expect(console.request(ports["iam"],"/api/login",method="POST",
            payload={"username":actor,"password":password}),{200},"fixture login")
        cookie=headers["set-cookie"].split(";",1)[0]

        def call(path,payload,expected,*,samples=None):
            mark=len(relay.trace)
            started=time.perf_counter()
            status,response,_=console.request(ports["account"],path,method="POST" if payload else "GET",
                cookie=cookie,payload=payload,intent="account-admin" if payload else None)
            elapsed_ms=(time.perf_counter()-started)*1000
            trace=relay.trace[mark:]
            widths=[len(t[1]) for t in trace]
            if samples is None:
                print(json.dumps(dict(mode=args.mode,path=path,query=(payload or {}).get("query"),status=status,
                    account_ids=[row["id"] for row in response.get("accounts",[])],authenticated=response.get("authenticated"),
                    widths=widths,policy_status=[t[2] for t in trace])),flush=True)
            else:
                assert all(t[2]==200 for t in trace),widths
                samples.append(elapsed_ms)
            assert status==expected,(status,response,widths)
            return response,widths

        directory="/api/account/accounts-page"
        expected={"first":200,"last":200,"none":403,"unknown-second":503,"paged":200,"system":200}[args.mode]
        def rows(reply):
            return [item["id"] for item in reply["accounts"]]
        wanted=[f"a/cold-scale-{i:03}" for i in sorted(chosen)]
        page,widths=call(directory,{"limit":15},expected)
        if expected!=200:
            assert set(page)=={"error"},page
            invalid,_=call(directory,{"limit":17},expected)
            assert set(invalid)=={"error"},invalid
            conditional,_=call(directory,{"limit":15,"query":"cold-scale-002"},expected)
            assert set(conditional)=={"error"},conditional
        else:
            assert rows(page)==wanted[:15],page
            assert bool(page["next_after"])==(len(wanted)>15),page
            if args.mode=="system":
                assert len(widths)==1,widths
            first=page["revision"]
            if len(wanted)>15:
                continuation={"limit":15,"after":page["next_after"],"revision":first}
                end,end_widths=call(directory,continuation,200)
                assert rows(end)==wanted[15:] and end["next_after"] is None,end
                if args.benchmark_direct or args.benchmark_mixed_load:
                    def send(payload):
                        return console.request(ports["account"],directory,method="POST",cookie=cookie,
                                               payload=payload,intent="account-admin")
                    cases=(("first",{"limit":15},page),("terminal",continuation,end))
                    params=(args.out/"policy.log",send,cases,actor,first,n)
                    summary=dict(accounts=n,visible=len(wanted))
                    if args.benchmark_mixed_load:
                        summary["phases"]=mixed_load_benchmark(*params)
                        filename="account-directory-mixed-load.json"
                    else:
                        summary.update(pairs_per_client=args.benchmark_pairs,
                                       phases=direct_benchmark(*params,args.benchmark_pairs))
                        filename="account-directory-direct-benchmark.json"
                    (args.out/filename).write_text(json.dumps(summary,indent=2)+"\n")
                elif args.benchmark_pairs:
                    measurements={"first":[],"terminal":[]}
                    cases=(("first",{"limit":15},page,widths),
                           ("terminal",continuation,end,end_widths))
                    for _ in range(args.benchmark_pairs):
                        for label,payload,reference,expected_widths in cases:
                            repeated,seen=call(directory,payload,200,samples=measurements[label])
                            assert repeated==reference and seen==expected_widths,(label,seen,expected_widths)
                    summary=dict(accounts=n,visible=len(wanted),page_size=15,pairs=args.benchmark_pairs)
                    for label,_,_,observed_widths in cases:
                        ordered=sorted(measurements[label])
                        summary[label]=dict(median_ms=round(statistics.median(ordered),3),
                            p95_ms=round(ordered[math.ceil(len(ordered)*.95)-1],3),
                            policy_rpcs_per_page=len(observed_widths),policy_batch_widths=observed_widths)
                    (args.out/"account-directory-benchmark.json").write_text(json.dumps(summary,indent=2)+"\n")
                    print(json.dumps(summary),flush=True)
            exact,widths=call(directory,{"limit":15,"query":wanted[-1].removeprefix("a/")},200)
            assert rows(exact)==wanted[-1:] and exact["next_after"] is None,exact
            if args.mode=="system":
                assert len(widths)==1 and widths[0]<=4,widths
            missing,_=call(directory,{"limit":15,"query":"not-a-directory-fixture"},200)
            assert missing["accounts"]==[],missing
            if args.mode=="last":
                unmatched,_=call(directory,{"limit":15,"query":"cold-scale-000"},200)
                assert unmatched["accounts"]==[],unmatched
            call(directory,{"limit":17},400)
            call(directory,{"limit":15,"after":wanted[0],"revision":first-1},409)
            if args.mode=="first":
                with unavailable("policy"):call(directory,{"limit":15},503)
                recovered,_=call(directory,{"limit":15},200)
                assert recovered==page,(recovered,page)
            if args.verify_revocation:
                _,admin_headers=console.expect(console.request(ports["iam"],"/api/login",method="POST",
                    payload={"username":"admin","password":password}),{200},"editor login")
                editor=admin_headers["set-cookie"].split(";",1)[0]
                removed=wanted[17]
                kind,subject=("group",removed+"/readers") if args.mix_group_grants else ("user",actor)
                grant=dict(scope=removed,role=removed+"/query",subject_kind=kind,subject=subject)

                def write(kind,revision):
                    result,_=console.expect(console.request(ports["iam"],"/api/scoped/changes",method="POST",
                        cookie=editor,payload={"expected_revision":revision,"change":dict(grant,kind=kind)}),
                        {201},kind)
                    new_revision=result["revision"]
                    assert new_revision>revision
                    console.wait_policy_revision(ports["policy"],new_revision)
                    return new_revision

                def at_revision(payload,expected,revision):
                    mark=len(relay.trace)
                    result,batches=call(directory,payload,expected)
                    assert 1<=len(batches)<=len(end_widths),batches
                    assert all(t[0]==revision and t[2]==200 for t in relay.trace[mark:]),batches
                    return result

                # Pause after the first two proofs but before the next window
                # reaches the real Policy service. Then publish revocation.
                mark=len(relay.trace)
                gate=relay.arm(skip=0,account_width=end_widths[2])
                with ThreadPoolExecutor(max_workers=1) as executor:
                    pending=executor.submit(console.request,ports["account"],directory,method="POST",
                                            cookie=cookie,payload=continuation,intent="account-admin")
                    try:
                        assert gate["arrived"].wait(3),"pending tail never reached its next Policy window"
                        admitted=relay.trace[mark:]
                        assert [len(t[1]) for t in admitted]==end_widths[:2],admitted
                        assert all(t[0]==first and t[2]==200 for t in admitted),admitted
                        revoked=write("revoke",first)
                    finally:
                        gate["release"].set()
                    raced_status,raced,_=pending.result(timeout=8)
                assert raced_status==503 and set(raced)=={"error"},(raced_status,raced)
                after=relay.trace[mark+2:]
                assert [(r,len(a),status,hint) for r,a,status,hint in after]==[
                    (first,end_widths[2],503,str(revoked))],after
                stale=at_revision(continuation,409,revoked)
                assert set(stale)=={"error"},stale
                new_first=at_revision({"limit":15},200,revoked)
                assert rows(new_first)==wanted[:15] and new_first["revision"]==revoked,new_first
                fresh={"limit":15,"after":new_first["next_after"],"revision":revoked}
                new_tail=at_revision(fresh,200,revoked)
                assert rows(new_tail)==[x for x in wanted[15:] if x!=removed],new_tail
                assert new_tail["revision"]==revoked and new_tail["next_after"] is None,new_tail
                hidden=at_revision({"limit":15,"query":removed.removeprefix("a/")},200,revoked)
                assert rows(hidden)==[],hidden

                with unavailable("policy"):
                    failed,_=call(directory,fresh,503)
                    assert set(failed)=={"error"},failed
                resumed=at_revision(fresh,200,revoked)
                assert resumed==new_tail,(resumed,new_tail)

                restored=write("grant",revoked)
                stale=at_revision(fresh,409,restored)
                assert set(stale)=={"error"},stale
                back=at_revision({"limit":15},200,restored)
                assert rows(back)==wanted[:15] and back["revision"]==restored,back
                back_tail=at_revision({"limit":15,"after":back["next_after"],"revision":restored},200,restored)
                assert rows(back_tail)==wanted[15:] and back_tail["next_after"] is None,back_tail
                assert back_tail["revision"]==restored,back_tail
                print(json.dumps(dict(revocation_same_session=True,inflight_tail_no_rows=True,stale_cursors_rejected=True,outage_no_rows=True,
                    tail_before=len(wanted[15:]),tail_after=len(new_tail["accounts"]),
                    tail_restored=len(back_tail["accounts"]))),flush=True)
