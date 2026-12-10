#!/usr/bin/env python3
"""CPU-affinity-only experiment against the frozen IAM release binary."""
from pathlib import Path
import argparse,http.client,json,os,resource,secrets,socket,subprocess,time
p=argparse.ArgumentParser()
p.add_argument("binary",type=Path);p.add_argument("driver",type=Path);p.add_argument("fixture",type=Path);p.add_argument("out",type=Path)
a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
cpus=sorted(os.sched_getaffinity(0));assert len(cpus)>=9,cpus
srv,client=cpus[:6],cpus[6:9]
def cpulist(xs):return ",".join(str(x) for x in xs)
def sstat(pid):
    stat=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
    sec=(int(stat[11])+int(stat[12]))/os.sysconf("SC_CLK_TCK")
    status=Path(f"/proc/{pid}/status").read_text().splitlines()
    counts={k:int(v.strip()) for line in status if ":" in line for k,v in [line.split(":",1)]
            if k in ("nonvoluntary_ctxt_switches","voluntary_ctxt_switches")}
    return sec,counts
def driver_meta():
    s=resource.getrusage(resource.RUSAGE_CHILDREN)
    return s.ru_utime+s.ru_stime
def run(proc,tag,n,conn,rate,worker,count,round_,port,tok):
    env={**os.environ,"IAM_QA_PROFILE":"0","IAM_CHECK_TOKEN":tok}
    start=driver_meta(); b0,c0=sstat(proc.pid)
    t0=time.monotonic()
    load=subprocess.run(["taskset","-c",cpulist(client),str(a.driver.resolve()),str(port),tag,str(n),str(conn),str(rate)],
          check=True,env=env,text=True,capture_output=True)
    wall=time.monotonic()-t0
    b1,c1=sstat(proc.pid); end=driver_meta()
    r=json.loads(load.stdout)
    assert r["scheduled"]==r["not_started"]+r["overall"]["completed"]
    print(json.dumps(dict(round=round_,server_vcpu=count,workers=worker,client_vcpu=len(client),client_cpu_s=end-start,
        server_cpu_s=b1-b0,wall_s=wall,server_core_equiv=(b1-b0)/wall,client_core_equiv=(end-start)/wall,
        main_thread_ctx_diff={k:c1[k]-v for k,v in c0.items()},**r)),flush=True)
token=secrets.token_hex(24)
for round_,workers in enumerate((3,6,6,3),1):
    with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
    with (a.out/f"server-{round_}.log").open("w") as log:
        proc=subprocess.Popen(["taskset","-c",cpulist(srv),str(a.binary.resolve()),"iam-serve",str(a.fixture.resolve()),f"127.0.0.1:{port}"],
            env={**os.environ,"IAM_WORKERS":str(workers),"IAM_CHECK_TOKEN":token,"IAM_BENCH_PHASES":"1"},stdout=log,stderr=log)
        try:
            for _ in range(900):
                c=http.client.HTTPConnection("127.0.0.1",port,timeout=1)
                try:
                    c.request("GET","/ready"); r=c.getresponse();buf=r.read()
                    if r.status==200:
                        (a.out/f"ready-{round_}.json").write_bytes(buf);break
                except OSError:
                    if proc.poll() is not None:raise RuntimeError("server stopped")
                    time.sleep(.1)
                finally:c.close()
            else:raise RuntimeError("never ready")
            for count in ((3,6) if round_%2 else (6,3)):
                expected=set(srv[:count])
                subprocess.run(["taskset","-a","-p","-c",cpulist(sorted(expected)),str(proc.pid)],capture_output=True,check=True)
                assert all(os.sched_getaffinity(int(t.name))==expected for t in Path(f"/proc/{proc.pid}/task").iterdir())
                with (a.out/"affinity.jsonl").open("a") as f:
                    print(json.dumps(dict(round=round_,workers=workers,server=sorted(expected),client=client,
                        tasks=len(list(Path(f"/proc/{proc.pid}/task").iterdir())))),file=f)
                subprocess.run(["taskset","-c",cpulist(client),str(a.driver.resolve()),str(port),"exact","8000","64","0"],
                    check=True,capture_output=True,env={**os.environ,"IAM_CHECK_TOKEN":token,"IAM_QA_PROFILE":"0"})
                for n in ((64,512) if round_%2 else (512,64)):
                    run(proc,"exact",100000,n,0,workers,count,round_,port,token)
                if count==6 and workers==6:
                    for n in ((64,512) if round_%2 else (512,64)):
                        run(proc,"exact",60000,n,30000,workers,count,round_,port,token)
                if count==workers and round_ in (1,2):
                    run(proc,"unselective",32,1,0,workers,count,round_,port,token)
        finally:
            proc.terminate();proc.wait(timeout=5)
