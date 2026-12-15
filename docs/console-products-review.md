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
