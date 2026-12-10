#!/usr/bin/env python3
"""Snapshot public AWS service-reference metadata; never produce Allow decisions."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

HOST="servicereference.us-east-1.amazonaws.com"
ROOT=f"https://{HOST}/"
GLOBAL=ROOT+"v1/global-condition-keys.json"
LIMIT=32*1024*1024
class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        raise ValueError("redirected AWS service-reference request")

OPENER=build_opener(RejectRedirect())
SERVICE=re.compile(r"[a-z0-9][a-z0-9-]*\Z")
def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError(f"duplicate JSON key {k}")
        out[k]=v
    return out
def decode(b):
    return json.loads(b,object_pairs_hook=unique)
def digest(b):
    return sha256(b).hexdigest()
def permitted(url):
    u=urlparse(url)
    return u.scheme=="https" and u.netloc==HOST and not u.query and not u.fragment
def get(url):
    if not permitted(url):raise ValueError("non-AWS reference URL")
    for n in range(3):
        try:
            with OPENER.open(Request(url,headers={"User-Agent":"iam-gateway-reference-audit/0.3.1"}),timeout=12) as stream:
                if stream.geturl()!=url or not permitted(stream.geturl()):raise ValueError("unexpected redirect")
                b=stream.read(LIMIT+1)
                if len(b)>LIMIT:raise ValueError("reference exceeds size limit")
                return b
        except HTTPError as e:
            if e.code not in (408,429,500,502,503,504) or n==2:raise
            time.sleep(2**n)
        except URLError:
            if n==2:raise
            time.sleep(2**n)
def read_at(directory,name,url,fetch):
    if fetch:
        data=get(url)
        decode(data)
        path=directory/name
        path.with_suffix(".pending").write_bytes(data)
        path.with_suffix(".pending").replace(path)
        return data
    return (directory/name).read_bytes()
def validate_index(data):
    if not isinstance(data,list) or not data:raise ValueError("empty or invalid service index")
    out={}
    for row in data:
        s=row["service"];url=row["url"]
        if not SERVICE.fullmatch(s) or not permitted(url) or url!=f"{ROOT}v1/{s}/{s}.json":raise ValueError("invalid service reference path")
        if s in out:raise ValueError(f"duplicate service {s}")
        out[s]=url
    return out
def records(doc,key):
    value=doc.get(key,[])
    if not isinstance(value,list) or any(not isinstance(x,dict) or not isinstance(x.get("Name"),str) for x in value):
        raise ValueError(f"invalid {key}")
    return value
def service(name,url,folder,fetch):
    try:
        data=read_at(folder,f"{name}.json",url,fetch)
        d=decode(data)
        if d.get("Name")!=name:raise ValueError(f"service response Name={d.get('Name')!r}")
        actions=records(d,"Actions")
        if len({x["Name"].lower() for x in actions})!=len(actions):raise ValueError("duplicate case-insensitive action")
        resources=records(d,"Resources")
        condition_keys=records(d,"ConditionKeys")
        ops=records(d,"Operations")
        action_info={}
        for a in actions:
            # Absent is null, never inferred as empty, non-resource-scoped
            # or unconditional permission.
            action_info[a["Name"].lower()]={"name":a["Name"],"resources":a.get("Resources"),
                "condition_keys":a.get("ActionConditionKeys"),"annotations":a.get("Annotations")}
        result={"sha256":digest(data),"version":d.get("Version"),"actions":len(actions),"resources":len(resources),
            "condition_keys":len(condition_keys),"operations":len(ops),
            "operations_without_action_mapping":sum("AuthorizedActions" not in x for x in ops),
            "actions_without_resource_field":sum("Resources" not in x for x in actions),
            "has_operations_field":"Operations" in d}
        return name,result,{"actions":action_info,"resources":resources,"condition_keys":condition_keys,"operations":ops}
    except (OSError,ValueError,TypeError,AttributeError,KeyError) as e:
        return name,{"error":str(e)},None

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("snapshot",type=Path,help="destination/cache containing original reference JSON")
    p.add_argument("--fetch",action="store_true",help="explicitly refresh only the public AWS reference")
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--normalized",type=Path)
    p.add_argument("--workers",type=int,default=8)
    a=p.parse_args()
    if not 1<=a.workers<=12:p.error("workers must be 1..12")
    a.snapshot.mkdir(parents=True,exist_ok=True)
    index=read_at(a.snapshot,"index.json",ROOT,a.fetch)
    sources=validate_index(decode(index))
    global_data=read_at(a.snapshot,"global-condition-keys.json",GLOBAL,a.fetch)
    globals_=decode(global_data)
    if not isinstance(globals_,list) or any(not isinstance(x,dict) or not isinstance(x.get("Name"),str) for x in globals_):
        raise ValueError("invalid global condition keys")
    with ThreadPoolExecutor(max_workers=a.workers) as pool:
        results=list(pool.map(lambda kv:service(*kv,a.snapshot,a.fetch),sources.items()))
    totals={}
    for i in ("actions","resources","condition_keys","operations","operations_without_action_mapping","actions_without_resource_field"):
        totals[i]=sum(meta.get(i,0) for _,meta,_ in results)
    meta={name:meta for name,meta,_ in results}
    missing=[name for name,entry in meta.items() if "error" in entry]
    without_operations=[name for name,entry in meta.items() if entry.get("has_operations_field") is False]
    report={"source":ROOT,"run_at_utc":datetime.now(timezone.utc).isoformat(),
            "index_sha256":digest(index),"global_keys_sha256":digest(global_data),
            "global_condition_keys":len(globals_),"listed_services":len(sources),"accepted_services":len(sources)-len(missing),
            "failed_services":missing,"services_without_operations_field":without_operations,**totals,
            "services":meta,"execution_parity":"not_evaluated"}
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    if a.normalized and not missing:
        a.normalized.write_text(json.dumps({"global_condition_keys":globals_,"services":{n:v for n,_,v in results}},separators=(",",":"))+"\n")
    print(json.dumps({k:v for k,v in report.items() if k not in ("services","services_without_operations_field")},indent=2))
    if missing:
        print("incomplete AWS feed; no normalized catalog was published",file=sys.stderr)
        return 2
    return 0
if __name__=="__main__":
    try: raise SystemExit(main())
    except (OSError,ValueError,TypeError,KeyError) as e:
        print(f"catalog failed: {e}",file=sys.stderr)
        raise SystemExit(2)

