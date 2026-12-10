#!/usr/bin/env python3
import sys,json
from pathlib import Path
for file in sys.argv[1:]:
 print(file)
 for r in [json.loads(s) for s in Path(file).read_text().splitlines() if s]:
    if r['event']!='phase':print(r);continue
    a=r['authorization']['overall']; b=r['nodes']['edge-b']
    q=lambda k,p:b.get(k,{}).get(p) if b.get(k) else None
    print(r['label'], 'auth',round(r['authorization']['completion_rps']),a['rtt_ms'],'sched',a['scheduled_ms']['p99'],a['codes'],a['wrong'],
          'commits',r['committed_revisions'],'writes/s',r['achieved_changes_per_s'],'conflicts',r['attempt_codes'].get('409',0),
          'lag',b['max_lag_at_commit_response'],'active99',q('response_to_active_ms','p99'),'offered99',q('offered_to_active_ms','p99'),
          'drain',b['final_ack_after_last_response_ms'],'commit50/99',q('sqlite_commit_ms','p50'),q('sqlite_commit_ms','p99'),
          'compile50/99',q('compile_ms','p50'),q('compile_ms','p99'),
          'fetch50',q('fetch_wait_ms','p50'),'ack50',q('ack_http_ms','p50'),
          'probes',r.get('actual_changing_resource_probes'),r.get('edge_authorization_probe_us'))
