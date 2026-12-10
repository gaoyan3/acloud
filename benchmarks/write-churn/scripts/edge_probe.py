#!/usr/bin/env python3
"""Lab-only wrapper: instrument existing edge methods, no policy bytes in logs."""
import importlib.util,json,os,sys,time
from pathlib import Path
path=Path(sys.argv.pop(1))
spec=importlib.util.spec_from_file_location("policy_edge",path)
edge=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=edge
spec.loader.exec_module(edge)
log=open(os.environ["CHURN_EDGE_TIMINGS"],"a",buffering=1)
def emit(stage,ts,rev,**kw):
    end=time.monotonic_ns()
    log.write(json.dumps(dict(stage=stage,started_ns=ts,done_ns=end,revision=rev,**kw),separators=(",",":"))+"\n")
event=edge.Control.event
ack=edge.Control.ack
read=edge.Http.read
def log_event(self,after,*a,**kw):
    ts=time.monotonic_ns()
    v=event(self,after,*a,**kw)
    if v is not None:emit("fetch",ts,v[0])
    return v
def log_ack(self,rev,*a,**kw):
    ts=time.monotonic_ns()
    v=ack(self,rev,*a,**kw)
    emit("ack",ts,rev)
    return v
def log_read(self,path,*a,**kw):
    if path!="/admin/update":return read(self,path,*a,**kw)
    ts=time.monotonic_ns()
    code,data=read(self,path,*a,**kw)
    if code==200:
        m=json.loads(data)
        emit("apply",ts,m["revision"],compile_us=m.get("compile_us"),transaction_us=m.get("transaction_us"),
             publish_us=m.get("publish_us"),pages_touched=m.get("pages_touched"))
    return code,data
edge.Control.event=log_event
edge.Control.ack=log_ack
edge.Http.read=log_read
raise SystemExit(edge.main())
