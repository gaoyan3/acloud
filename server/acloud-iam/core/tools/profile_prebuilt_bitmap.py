#!/usr/bin/env python3
"""Sample the existing phase header over one persistent loopback connection."""
import http.client, json, math, os, sys
token=os.environ["IAM_CHECK_TOKEN"]
account="111111111111"; action="docs:GetReportExport"
con=http.client.HTTPConnection("127.0.0.1",int(sys.argv[1]),timeout=10)
def run(scope):
    request={"revision_floor":315,"action":action,"caller":{"kind":"user","id":f"arn:aws:iam::{account}:user/alice","account":account,
             "identity_scopes":[scope],"attributes":{"when":"2026-01-01T00:00:00Z","ip":"198.51.100.9"}},
             "checks":[{"action":action,"resource_type":"object","resource_account":account,
             "resource":"arn:jaco:docs:::bucket/tenant-00000001/projects/us-east/prod/finance/report.csv"}]}
    body=json.dumps(request)
    names=("auth","body","json","snapshot","prepare","lookup","eval_and_revision","serialize")
    rows=[]
    for i in range(1100):
        con.request("POST","/v1/iam/single-profile",body,{"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        r=con.getresponse();v=json.loads(r.read());assert r.status==200 and v["decision"]=="explicit_deny",(r.status,v)
        if i>=100:rows.append([int(s) for s in r.getheader("x-bench-single-ns").split(",")])
    def pct(values,p):
        s=sorted(values);return s[math.ceil(len(s)*p)-1]/1000
    print(json.dumps({"workload":scope,"units":"us",**{k:dict(p50=pct(v,.5),p99=pct(v,.99)) for k,v in zip(names,zip(*rows))}}))
try:
    for scope in ("combo","range","overlap"):run(scope)
finally:con.close()
