#!/usr/bin/env python3
"""Publish a changed snapshot and check that no request mixes revisions."""
import concurrent.futures, http.client, json, os, pathlib, secrets, shutil, socket, subprocess, sys, tempfile, time

binary, fixture=map(lambda p:pathlib.Path(p).resolve(),sys.argv[1:])
account="111111111111"
action="docs:GetReportExport"
resource="arn:jaco:docs:::bucket/tenant-00000001/projects/us-east/prod/finance/report.csv"
q={"revision_floor":315,"action":action,"caller":{"kind":"user","id":f"arn:aws:iam::{account}:user/alice","account":account,
    "identity_scopes":["range"],"attributes":{"when":"2026-01-01T00:00:00Z","ip":"198.51.100.9"}},
   "checks":[{"action":action,"resource":resource,"resource_type":"object","resource_account":account}]}
check,admin=secrets.token_hex(32),secrets.token_hex(32)
with tempfile.TemporaryDirectory() as folder:
    bundle, stage=(pathlib.Path(folder)/name for name in ("bundle.jsonl","next.jsonl"))
    shutil.copyfile(fixture,bundle)
    with bundle.open("rb") as src,stage.open("wb") as out:
        header=json.loads(src.readline());header["revision"]=316
        out.write(json.dumps(header).encode()+b"\n")
        old=src.readline()
        for line in src:
            out.write(old)
            old=line
        last=json.loads(old)
        assert last["scope"]=="range" and last["policy"]["Statement"]["Sid"]=="Stmt00099999"
        last["policy"]["Statement"]["Effect"]="Allow"
        out.write(json.dumps(last).encode()+b"\n")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    with (pathlib.Path(folder)/"server.log").open("w+") as log:
        proc=subprocess.Popen([binary,"iam-serve",bundle,f"127.0.0.1:{port}"],
            env={**os.environ,"IAM_CHECK_TOKEN":check,"IAM_ADMIN_TOKEN":admin,"IAM_WORKERS":"6","IAM_BENCH_PHASES":"1"},stderr=log)
        def req(path, token="", body=None):
            with_sock=http.client.HTTPConnection("127.0.0.1",port,timeout=90)
            try:
                with_sock.request("GET" if path=="/ready" else "POST",path,body,
                                  {"Authorization":"Bearer "+token,"Content-Type":"application/json"})
                r=with_sock.getresponse()
                return r.status,json.loads(r.read())
            finally:
                with_sock.close()
        def mem():
            fields=pathlib.Path(f"/proc/{proc.pid}/status").read_text().splitlines()
            return {l.split(":")[0]:int(l.split()[1]) for l in fields if l.startswith(("VmRSS:","VmHWM:"))}
        def one(allow_transition=False):
            code,v=req("/v1/iam/check",check,json.dumps(q))
            if allow_transition and code==503:
                assert "policy changed during evaluation" in str(v),v
                return None
            assert code==200,(code,v)
            pair=(v["revision"],v["decision"])
            assert pair in {(315,"explicit_deny"),(316,"allow")},v
            return pair
        try:
            for _ in range(1600):
                try:
                    assert req("/ready")[1]["revision"]==315
                    break
                except (ConnectionError,OSError):
                    if proc.poll() is not None: raise
                    time.sleep(.05)
            else: raise RuntimeError("never ready")
            seen=[one()];assert seen[-1]==(315,"explicit_deny")
            initial=mem()
            stage.replace(bundle)
            now=time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                result=pool.submit(req,"/admin/reload",admin)
                while not result.done():
                    seen.append(one(True));time.sleep(.01)
                status,reply=result.result()
            duration_ms=round((time.monotonic()-now)*1000,1)
            assert status==200 and reply["revision"]==316,(status,reply)
            seen.append(one()); assert seen[-1]==(316,"allow")
            resolved=[x for x in seen if x is not None]
            assert resolved==sorted(resolved),seen
            print(json.dumps(dict(old_checks=seen.count((315,"explicit_deny")),new_checks=seen.count((316,"allow")),
                transition_503=seen.count(None),duration_ms=duration_ms,before_kib=initial,after_kib=mem())))
        finally:
            proc.terminate();proc.wait(timeout=5)
