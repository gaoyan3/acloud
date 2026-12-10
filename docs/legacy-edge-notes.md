# Historical Python data-plane deployment

> Archive only. The current Rust edge uses internal HTTP and does not use the settings below. See [K3s deployment](../deploy/k3s/README.md).

Deploy one copy of this supervisor with each Policy instance and give each
instance its own writable, locally mounted SQLite directory. Replicas carry no
unique source-of-truth state; the database is a disposable materialization of the
control log. Do not share the SQLite or lock files between instances. A replica
may reuse its own pinned cache after restart.

```
export POLICY_CONTROL_URL=https://policy-control.internal
export POLICY_CLUSTER_ID=prod-policy-01
export POLICY_NODE_ID=policy-edge-a
# Inject distinct POLICY_SYNC_TOKEN, IAM_ADMIN_TOKEN and IAM_CHECK_TOKEN
# through your deployment's secret provider (24–512 visible ASCII characters).
python3 edge/policy_edge.py /absolute/path/iam-gateway /var/lib/policy/policy.sqlite 127.0.0.1:8080
```

The supervisor is Unix-only and uses Python 3.9+ standard libraries.
Control HTTPS verifies the hostname and configured CA; certificate verification
may be configured through the system trust store or `SSL_CERT_FILE`.
The client neither follows HTTP redirects nor inherits proxy environment
settings. Only local tests may enable `POLICY_ALLOW_INSECURE_LOOPBACK=1` and use
literal-loopback HTTP. No external network connection accepts plaintext.

**Default authorization mode is asynchronous.** The evaluator requires no
revision floor and performs no control-plane lookup. It pins a verified,
committed local snapshot for the duration of each request, even if a newer
snapshot is published before that request completes. Authorization results
include the revision used. If a replica is disconnected or lagging, it continues
to use its last active version, and an unreceived revocation can still be allowed.
Monitor the node ACK and publication lag; async does not give a fixed upper bound
on stale-policy exposure during a partition. It never starts with an invented
empty policy: a new cache must import a verified bootstrap bundle. A supplied
higher `revision_floor` still gets retryable stale 503; independent policy
evaluation errors remain errors rather than being converted to allow.

**Use `POLICY_AUTH_MODE=strict` where a fresh policy matters more than
partition availability.** Keep the Rust listener and its local admin endpoints
private in either mode. Only trusted authorization ingress gets `IAM_CHECK_TOKEN`.
For strict mode that ingress must read the current, noncached authoritative head
for every authorization attempt (or implement a separately proven publication
barrier), populate/overwrite `revision_floor` itself, and refuse if the lookup
fails. Never forward a caller-supplied floor. Missing/nonpositive floor gets
428; a floor above the node's snapshot or a check crossing a publication gets
a retryable 503. Do not retry with a lower floor. The ingress freshness lookup
is outside Policy's evaluator; Policy does not read the network or DB per check.
Neither mode retroactively terminates already-started operations.

**Recovery:** the synchronizer saves the expected authority identity inside the
cache before initializing it. It rejects unmarked databases, a mismatched authority,
and a head below the local cursor; it does not erase or roll back the old state.
A fresh cache gets the immutable bootstrap bundle, and both fresh and restarted
nodes fetch only the next contiguous event following their local active revision.
Updates preserve the exact textual JSON of the event's policy, including JSON
numbers. ACKs are emitted only after a successful active local publication; they
are informational and do not grant permission to serve. The control log is retained
in this version; Pruning/replacing control history, migrating an old unmarked cache,
and restoring a control DB are operator actions. Never fork or restore history under
a reused cluster identifier: use a new ID with new edge cache paths for a different
lineage. No automatic log-pruning or checkpoint handoff is assumed by this runner.

**Locally managed identities:** use `POST /v1/iam/check-user` for authenticated
IAM users. Forward the user's authenticated ARN and account, not
`identity_scopes` or a caller-supplied role. For deployments where the regular
check route must also require local user resolution, set
`IAM_REQUIRE_LOCAL_IDENTITY=1`. Do not expose the old trusted-scope path to
untrusted callers. Policy resolves the user → direct/group roles → policy
scopes from the same immutable local revision as the rules. Unknown, disabled
or deleted users do not receive a locally managed grant.

The existing bootstrap bundle still contains only policies. The synchronizer
replays ordered identity-only or mixed policy/identity events from the same
control log. Identity records, policy changes, operations and revision commit
in the same SQLite transaction; no request can observe only one half of a
committed mixed batch. SQLite retains stable user/group/role deletion markers
across restart and compaction. Use disable/enable for a reversible suspension;
deletion is permanent for that stable ID. Reads never need SQLite or MySQL.
In asynchronous mode a disconnected node can still use both an older rule set
and older identity relationships; use strict mode for an urgent revocation.
`/ready` returns counts of current users, groups and roles, plus active revision.

**Monitoring:** after local readiness, a dedicated thread immediately reports
the worker's active revision to `POST /v1/node-status` and repeats every two
seconds (`POLICY_HEARTBEAT_INTERVAL_S`, 0.2–60). This is separate from activation
ACKs: a restarted node with an older cache may accurately report a lower active
revision than its historical ACK. An unready/stopped worker does not emit a new
healthy observation. The control plane uses its own receipt time to judge
freshness: choose a stale threshold several heartbeats wide. Reports are best
effort, never gate authorization, and cannot block the update long poll.
Use a distinct `POLICY_NODE_ID` per simultaneously running replica. A missing
heartbeat means observation is stale, not proof of why the node disappeared.

The supervisor uses `iam-serve-async-sqlite` by default and
`iam-serve-synced-sqlite` in strict mode. It checks the startup readiness
mode, so it cannot silently fall back to the wrong server CLI. Use the supervisor,
not the bare server, to join the replicated setup. Linux child lifetime follows the supervisor's
lifetime (including a supervisor SIGKILL); elsewhere keep them under the same
process supervision group. For an explicit data-plane maintenance compaction,
access the local admin endpoint only with the node-local admin token.

```
python3 edge/test_policy_edge.py
```
