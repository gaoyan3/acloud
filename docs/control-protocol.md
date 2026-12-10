# MySQL control plane details

Use a dedicated database on a writable MySQL primary. MySQL Connector/C via
`libmariadb.so.3` is the client implementation; the server is MySQL (the
server guard checks both `read_only` and `super_read_only`). This delivery
was verified with MySQL Community 8.4; MariaDB Server and other MySQL server
releases were not tested.

| Configuration | Meaning |
| --- | --- |
| `POLICY_CLUSTER_ID` | Stable authority lineage ID (ASCII letters, digits, `-`, `_`, `.`, at most 128 bytes) |
| `POLICY_MYSQL_DB`, `POLICY_MYSQL_USER` | Dedicated database and service account |
| `POLICY_MYSQL_PASSWORD` | Authentication secret |
| `POLICY_MYSQL_HOST`, `POLICY_MYSQL_PORT` | TCP target; default `127.0.0.1:3306` |
| `POLICY_MYSQL_SOCKET` | Optional local Unix socket, instead of TCP |
| `POLICY_CONTROL_NOTIFY` | Defaults to `binlog`; explicitly use `poll` for the former 500 ms behavior during migration/rollback |
| `POLICY_BINLOG_USER`, `POLICY_BINLOG_PASSWORD` | Dedicated binlog account, normally distinct from the control SQL account |
| `POLICY_BINLOG_ALLOW_SHARED_USER` | Optional, set to `1` only for the isolated K3s lab to share the SQL account |
| `POLICY_BINLOG_SERVER_ID` | Stable nonzero uint32, unique per control process, distinct from MySQL servers and other replication clients |
| `POLICY_ADMIN_TOKEN` | Admin API bearer, different from the replication token |
| `POLICY_SYNC_TOKEN` | Seed/event/head/ACK bearer; treat as confidential |
| `POLICY_HEAD_TOKEN` | Optional separate gateway credential, usable only for GET /v1/head |
| `POLICY_CONTROL_WORKERS` | Number of Tokio workers, default 4 |
| `POLICY_TARGET_NODES` | Comma-separated deployment node IDs for new releases; unset/blank is deliberately untracked |
| `POLICY_NODE_STALE_SECONDS` | Treat node status reports as stale after this many seconds; default 6, range 1–86400 |

The HTTP listener is loopback-only. Use the private HTTP proxy, network
isolation, secret rotation and audit logging. Do not expose
MySQL directly, and never put credentials on process command lines. Allow
DDL in this dedicated schema for startup checks. For durability configure
`innodb_flush_log_at_trx_commit=1` and `sync_binlog=1`. Do not promote a database replica
that is missing acknowledged commits (use your database failover tooling).
A restored copy with discarded history needs a **new** lineage and a planned
edge reset. Guesses based on `read_only` do not protect against a misconfigured
writable split brain.

## Protocol

* First startup accepts an immutable JSONL seed (the existing action registry
  header followed by policy binding lines). Initial IDs are `seed-1`,
  `seed-2`, and so on, in file row order. Restart reconstructs validator
  registration from MySQL; a new local seed never overwrites installed data.
* Admin `POST /v1/changes`: normal edge `Update` payload with operation ID
  and expected current revision. Compiler pre-validation preserves raw JSON.
  The authority row is locked before reading idempotency history. Materialized
  bindings, event and new revision commit in a single InnoDB transaction.
  Replaying the same operation and canonical document returns its original
  revision. The same operation with different document bytes conflicts.
* `GET /v1/head`: reads committed authoritative revision directly from the
  primary, with `Cache-Control: no-store`. The write ACK means MySQL commit,
  not that every edge replica has activated its index.
* `GET /v1/bootstrap`: immutable original seed stream with
  `X-Policy-Cluster-ID` and `X-Policy-Seed-Revision`. Data is transferred in
  bounded chunks, without a large open MySQL result. This initial version
  retains complete log history; do not prune it before a latest-version seed
  checkpoint mechanism exists.
* `GET /v1/events?after=40&wait_ms=20000`: next durable event, or HTTP 204
  timeout, or HTTP 409 invalid revision cursor. Local publications wake
  long polls directly; a MySQL binlog subscription wakes the other control
  replicas on commit. The 20-second value is an idle wait, not dispatch latency.
  Poll waits do not hold database connections or transactions. The first
  version opens a short-lived SQL connection per DB job; the strict
  per-request freshness reference is not a throughput benchmark or
  production-scale gateway release barrier.
* `GET /v1/sync-status` (admin or sync bearer): `mode`, `stream_connected`,
  `stream_sessions`, `policy_commit_notifications`, and `observed_revision`.
  This is per control process and should be scraped directly rather than
  through a load balancer. Connected means a stream event has been received
  and the session has not yet detected a failure; it is not proof of fleet
  convergence. Alert on a disconnected stream and target revision lag.
* `POST /v1/ack`: records the maximum activated revision per node;
  `GET /v1/nodes` is admin-only. ACKs with the shared sync token are metrics,
  not admission, leases or authority for permitting access.
* An update request is limited to 4 MiB to keep the hex-encoded connector
  SQL safely under normal MySQL packet limits; split larger updates at
  application transaction boundaries. The seed, overall history and
  policy count are not limited by that request cap.

Writes and reads are designed for the same authoritative MySQL primary;
never use a read replica for `/v1/head` or cache the head in strict mode.


## Event-driven delivery setup (MySQL 8.4)

Reference: [MySQL binary log](https://dev.mysql.com/doc/refman/8.4/en/binary-log.html)
and [SHOW BINARY LOG STATUS](https://dev.mysql.com/doc/refman/8.4/en/show-binary-log-status.html).

1. On the authoritative MySQL, enable binary logging, use `ROW`, keep
   `binlog_transaction_compression=OFF`, and do not filter the policy
   schema out of the binlog. The native client uses file/position
   `COM_BINLOG_DUMP`, so keep rotation below the 32-bit position limit
   (the MySQL default is 1 GiB). Do not enable compressed transactions
   dynamically on this source.
2. Create a replication-only account constrained to the private control-plane
   network. It does not need DDL/DML or access through the SQL read path.
   Example grants, after creating the account with a generated secret:
   ```sql
   GRANT REPLICATION SLAVE, REPLICATION CLIENT ON *.* TO 'policy_feed'@'<control-host>';
   ```
   MySQL replication privilege can read the **whole source binlog**, not
   just the Policy schema. Use a dedicated source/instance where that
   matters; filtering in this service is not a privilege boundary.
3. Set `POLICY_BINLOG_USER`, `POLICY_BINLOG_PASSWORD`, and a unique
   `POLICY_BINLOG_SERVER_ID` for each replica. Build source with Rust
   1.85+, a C compiler, pkg-config, and MariaDB Connector/C development
   headers (Debian: `libmariadb-dev`); `POLICY_MARIADB_INCLUDE` can point to
   a non-default include directory. Runtime still uses `libmariadb.so.3`.
   The SQLite engine and edge protocol are unchanged. Roll control
   replicas one by one and check `/v1/sync-status`. If binlog setup is
   not possible, explicitly set `POLICY_CONTROL_NOTIFY=poll`; the service
   does not silently switch to timer-based polling.

Each control replica opens one persistent replication stream to the primary and holds
an ordinary persistent SQL reader for confirmation. An inserted row in this
schema's `policy_events` only triggers after its transaction commit marker.
The SQL reader verifies the primary, lineage and committed revision, then
wakes pending long polls; the responses still come from exact numbered
rows read from MySQL. Heartbeats and ACK writes do not trigger this feed.
The stream requests idle transport heartbeats (one second) and uses a
five-second socket read timeout; they are **not** version queries.

On subscription start/reconnect, the controller takes the new binlog cursor
**before** reconciling current MySQL head, then starts streaming from that
cursor. An update in the reconciliation window is covered by the stream.
The durable event log, not the subscription offset, supplies all missing
versions. Edge reconnects can go to any replica at the common control URL and
replay from the local active version. Reconnects use exponential backoff
(50 ms to 2 s between attempts). A slow or disconnected stream is visible
in status but does not change regular authorization availability or apply a
partially committed policy. While partitioned the edge can still serve the
previous policy in default async mode. For an operation that cannot tolerate
stale authorization, route only to a node with the required revision using
the existing opt-in trusted revision guard.

## Asynchronous release tracking

The change transaction records the **target set at publication time**, not the
current configuration of the control process. Use the same
`POLICY_TARGET_NODES` for equally configured control replicas; changing it
affects only future operations published through that configuration, including
after a restart. An idempotent retry keeps the original target set. Empty,
missing and pre-upgrade target sets are untracked, not applied. The immutable
bootstrap revision is not a change operation and is not a release record.

An admin can poll `GET /v1/releases/{revision}`:

```json
{
  "cluster_id": "production",
  "revision": 43,
  "operation_id": "add-sales-view",
  "status": "pending",
  "target_count": 2,
  "applied_count": 1,
  "targets": [
    {"node_id": "policy-a", "last_ack_revision": 43, "last_reported_revision": 43, "last_seen_at": "2026-12-05T07:05:00.123456Z", "sync_status": "in_sync"},
    {"node_id": "policy-b", "last_ack_revision": null, "last_reported_revision": null, "last_seen_at": null, "sync_status": "unknown"}
  ]
}
```

* `pending`: at least one targeted node has no ACK at or above that revision.
* `applied`: every explicitly targeted node has **previously** acknowledged
  local activation of this revision or a later one.
* `untracked`: no target nodes were captured.
* An unknown or uncommitted release revision returns HTTP 404.

ACKs are historical observations, not proof a node is currently live, routed,
using its previously acknowledged local DB, or healthy. The metric relies on
trusted replicas using their own stable node IDs. This status is never checked
by authorization and never triggers gating. During convergence, asynchronous
authorization may use a node's earlier local version. Opt-in strict freshness
uses the trusted head/edge version check, not the release status.


## Current replica observations

The sync-token-only `POST /v1/node-status` takes
`{"cluster_id":"production","node_id":"policy-a","revision":43}` and returns
HTTP 204 after recording the latest report. Edge reports are periodic and
carry the active local revision. This endpoint accepts a lower observed
revision (within the durable seed-to-head range): a node can restart with a
recreated cache. Do not run multiple processes with one deployment node ID
or submit multiple in-flight heartbeat samples for that ID. ACKs continue to
record the maximum acknowledged activation in a separate table.

`GET /v1/nodes` includes tracked deployments even before their first report.
Each row separates `last_ack_revision` (historical) from
`last_reported_revision` (last heartbeat), `last_seen_at` (RFC3339 UTC),
and `sync_status`. A recent report at or above the comparison revision is
`in_sync`; a recent lower report is `behind`; a missing or expired heartbeat
is `unknown`, even if an older observation is displayed. Fleet rows compare
against the response's MySQL head; release target rows compare against the
requested release revision. Staleness uses the MySQL clock, not edge clocks.

A release can stay historically `applied` while one of its targeted nodes is
currently `behind` or `unknown`. These control-plane status reads never decide
whether a Policy request is admitted or reject a request while nodes converge.

## User, group and role changes

The existing admin `POST /v1/changes` also accepts `identity_changes`. A
request must include at least one change in `changes` or `identity_changes`.
A mixed policy-and-identity request is one MySQL transaction and emits one
ordered event/revision: no replica applies half the configuration.

```json
{
  "operation_id": "give-audit-team-read",
  "expected_revision": 42,
  "identity_changes": [
    {"op":"put","kind":"user","id":"arn:aws:iam::111111111111:user/alice",
     "value":{"account":"111111111111","enabled":true,"groups":["auditors"]}},
    {"op":"put","kind":"group","id":"auditors","value":{"roles":["audit-reader"]}},
    {"op":"put","kind":"role","id":"audit-reader","value":{"policy_scopes":["audit-read"]}}
  ]
}
```

Use the authenticated IAM user ARN as a user ID, including the same 12-digit
account as the user record. Group and role IDs are separate namespaces. New
user-to-group and user/group-to-role assignments must refer to live
objects in the final transaction state. That permits forward references in
the same batch but rejects misspelled or deleted identities. A role associates
named policy scopes, not a policy document itself. Naming a scope without
a live rule does not confer any permission.

Delete using only `op`, `kind` and `id`. Deleting an unknown or already
deleted identity is invalid. A deleted user, group or role leaves a permanent
tombstone in its type's ID namespace and cannot be recreated under the same
stable ID. Existing membership edges to deleted IDs confer no grants, without
rewriting every referring user or group. Use a new entity ID when establishing
a new relationship after deletion.

Old policy-only events and the seed bundle format are unchanged. The seed
continues to hold policy data only, and fresh replicas receive identities
through ordered event replay. Identical operation IDs and payloads replay
their original committed revision without rewriting either graph or release
targets.

## Administration catalogs

The console uses these admin-token-only, no-store endpoints:

* `GET /v1/policies?limit=50&after=...`: ordered binding summary rows
  `{id,kind,scope}`; `?id=...` returns an exact match with `policy_json`
  (the original JSON as a string, with precise numeric values).
* `GET /v1/identities?kind=user|group|role&limit=50&after=...`: active
  records only, each `{id,kind}`. Passing `id` instead of `after` returns
  an exact match with its public identity fields in `value`.

They return `{revision,next_cursor,items}`; exact lookup for a missing or
deleted ID has an empty item list. The returned rows and revision share one
MySQL repeatable-read snapshot. Page cursors are binding/entity IDs ordered
as binary values. Pages may observe newer revisions; this is a live catalog,
not historical export. Use the detail's revision with `POST /v1/changes`;
the existing conflict check prevents overwriting a newer configuration.
Catalog routes never run during authorization or change the edge protocol.

### Console relationship views

The session API `GET /api/relations` proxies an administrator-only control-plane
`GET /v1/relations`. The page and its `revision` come from one MySQL read
snapshot. `view` accepts `grants` (global), `user-grants`, `group-grants`,
`group-users`, `role-users`, `role-groups`, or `role-policies`. Except for
`grants`, send an exact `id` of the source entity. Page forward with the previous
`next_cursor` as `after`. The default page size is 30, or set `limit` (1–100).
The user list can opt in to a small association preview with
`GET /api/identities?kind=user&summary=1`.

Grant rows are identity-policy attachment paths rather than final authorization
decisions. A user can have separate direct and inherited paths to the same
policy; an enabled flag does not imply permissions are allowed. A disabled
user is labeled as disabled. Group membership and new role assignments still
use the existing revision-checked `POST /api/changes`; no authorization worker
queries these views. Global enumeration can be expensive on large authorities:
use exact user/group views to inspect individual subjects.

The table shows the latest commit timestamp among related records when known,
not when an edge node applied the publication and not an expiration. For
pre-migration revisions, old timestamps are not invented. The existing release
status remains the place to check per-node application. This change does not
implement timed authorization or tenant isolation.

### Fleet and release target pages

`GET /v1/nodes` and `GET /v1/releases/{revision}` accept optional `limit`
(default 50, range 1–100) and `after` (the previous response's
`next_cursor`). These routes still require the administrator credential.
Continue until `next_cursor` is null. Fleet results merge configured nodes,
acknowledgements, and heartbeats by immutable node ID; release
`target_count`, `applied_count`, and `status` describe the full release, not
just the current page. Historical acknowledgements are not serving leases.
