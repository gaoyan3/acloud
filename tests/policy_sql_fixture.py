"""Test fixtures only: provision disposable databases before launching servers."""
import json
import sqlite3
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def seed_rows(bundle):
    lines = bundle.splitlines(keepends=True)
    header = lines[0]
    revision = json.loads(header)["revision"]
    rows = []
    for seq, line in enumerate(lines[1:], 1):
        row = json.loads(line)
        policy = row["policy"]
        count = len(policy["Statement"]) if isinstance(policy["Statement"], list) else 1
        rows.append((seq, f"seed-{seq}", row["kind"], row["scope"], json.dumps(policy), count))
    return header, revision, rows


def seed_sqlite(path, cluster, bundle):
    header, revision, rows = seed_rows(bundle)
    with sqlite3.connect(path) as db:
        db.executescript((REPO / "tools/sqlite/10-policy-schema.sql").read_text())
        db.execute("CREATE TABLE policy_sync_lineage (id INTEGER PRIMARY KEY CHECK(id=1), cluster_id TEXT NOT NULL)")
        db.execute("INSERT INTO policy_sync_lineage VALUES (1,?)", (cluster,))
        db.executemany("INSERT INTO meta(k,v) VALUES (?,?)", [
            ("header", header.decode().rstrip("\n")), ("revision", str(revision)), ("next_seq", str(len(rows) + 1)),
        ])
        db.executemany("INSERT INTO bindings VALUES (?,?,?,?,?,?)", rows)
        db.executemany("INSERT OR IGNORE INTO scopes VALUES (?,?)", [(r[2], r[3]) for r in rows])
