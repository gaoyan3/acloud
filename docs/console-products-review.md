# Local product-console regression

The supported local review uses the actual IAM, Account, DNS and Kubernetes
service modes and web builds with disposable MySQL data. There is no
separate demo login bridge. The review harness does not contact the deployed
cluster.

After building the web projects and the Rust workspace, run from the repository
root (set the local MySQL and Chromium paths if not on PATH):

```sh
ACLOUD_TEST_PRODUCT_DOMAINS=1 ACLOUD_TEST_WORKSPACE_CONTEXT_SCALE=36 python3 tests/default-console-local.py target/debug/acloud-iam-api ./review-console
python3 tests/iam-browser-smoke.py --bin-dir target/debug --out ./review-browser --dns-dist web/acloud-dns/dist --account-dist web/acloud-account/dist
python3 tests/four-service-console-local.py --bin-dir target/debug --out ./review-integration
```

These checks exercise product navigation, login and session handling, and
backend Policy decisions. The integration harness creates four separate
schemas on its own temporary MySQL instance.

To check that opening the launcher does not preflight product write permissions:

```sh
ACLOUD_TEST_PRODUCT_DOMAINS=1 ACLOUD_TEST_HOME_COMPACT=1 \
  python3 tests/default-console-local.py target/debug/acloud-iam-api "$(mktemp -d)"
```

The signed-in reload uses one workspace-context request to check the identity
and current workspace used by the product links. An invalid scope or failed
context check must not pass a scope to the destination product. It must not fetch hidden option lists or evaluate write actions.
The test reports browser API calls and actual Policy HTTP calls separately,
including collection requests that do not emit individual decision log rows.
For each product it verifies same-cookie navigation, one entry request and one
initial list request, with no write action checks and the exact Policy version.

For IAM entry, identity, own-workspace discovery and system-workspace listing
remain distinct Policy decisions even when transported together. Denied discovery
leaves an authenticated user without a selected workspace; denied system
listing does not hide separately permitted project access.

The signed-out launcher gets the login form state from one request without
Policy evaluation. It contains no user, workspace or role; direct IAM and
Kubernetes entry still require authentication.
