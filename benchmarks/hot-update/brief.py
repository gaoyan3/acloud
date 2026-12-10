import csv,json,sys
from pathlib import Path
def reports(paths):
    for fn in paths:
        for line in Path(fn).read_text().splitlines():
            k=json.loads(line)
            if k["event"]!="phase":continue
            a=k["authorization"]
            for cl in ["overall","allow","explicit_deny","implicit_deny"]:
                v=a[cl]
                yield {"experiment":Path(fn).stem,"phase":k["label"],"class":cl,"N":v["rows"],"wrong":v["wrong"],
                    "auth_completion_rps":round(a["completion_rps"],2),
                    "write_changes":k.get("logical_changes",k.get("writes")),
                    "write_rate":k.get("achieved_changes_per_s",k.get("effective_update_rps")),
                    "write_layout":k.get("layout","edge only"),
                    "RTT_P99_ms":v["rtt_ms"]["p99"],"RTT_P99.9_ms":v["rtt_ms"]["p999"],
                    "due_to_response_P99.9_ms":v["scheduled_ms"]["p999"],
                    "engine_P99_us":v["engine_us"]["p99"],"engine_P99.9_us":v["engine_us"]["p999"],
                    "slow_sample_engine_median_us":v["slow_engine_us"]["p50"],
                    "slow_sample_outside_handler_median_ms":v["slow_outside_handler_ms"]["p50"],
                    **{"stage_"+s+"_P99.9_us":z["p999"] for s,z in v["profile_us"].items()}}
rows=list(reports(sys.argv[1:]))
if rows:
    w=csv.DictWriter(sys.stdout,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
