#!/usr/bin/env python3
"""Add an independent 100k rule high-cardinality Date/CIDR workload."""
from datetime import datetime, timezone
from pathlib import Path
import json, sys
src, dest = map(Path,sys.argv[1:])
wild = "arn:jaco:docs:::bucket/*projects*finance*/*.csv"
point = 1767225600 # 2026-01-01T00:00:00Z
with src.open("rb") as f, dest.open("wb") as o:
    import shutil
    shutil.copyfileobj(f,o)
    for i in range(100_000):
        sec=point-50003+i if i!=99_999 else point-50004
        stamp=datetime.fromtimestamp(sec,timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        row=dict(Sid=f"Stmt{i:08}",Effect="Deny",Action="docs:*Get*Report*Export*",Resource=wild,
            Condition={"DateGreaterThan":{"when":stamp},"IpAddress":{"ip":"198.51.100.9/32" if i>=50003 else "203.0.113.0/24"}})
        # With the fixed request date, the Date side hits 50,004 different
        # thresholds. The IP side has ~50,000 hits and the only overlap is last.
        o.write((json.dumps(dict(kind="identity",scope="range",policy=dict(Version="2012-10-17",Statement=row)),separators=(",",":"))+"\n").encode())
