import json,pathlib,resource,subprocess,sys,time,os
p=pathlib.Path(sys.argv[1]);arm=sys.argv[2]
t=time.monotonic()
cp=subprocess.run([p/f"engine-{arm}","iam-validate",p/"prebuilt-data.jsonl"],capture_output=True,text=True,env={**os.environ,"IAM_BENCH_PHASES":"1"})
assert cp.returncode==0,cp.stderr
print(json.dumps(dict(arm=arm,elapsed_s=time.monotonic()-t,rss_peak_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                     stdout=cp.stdout.strip(),stderr=cp.stderr.strip())))
