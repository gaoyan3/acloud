#!/usr/bin/env bash
set -euo pipefail
export POLICY_MYSQL_HOST=mysql POLICY_MYSQL_PORT=3306
export ACLOUD_ACCOUNT_ORIGIN=http://127.0.0.1:18094
export ACLOUD_DNS_ORIGIN=http://127.0.0.1:18095
export ACLOUD_KUBE_ORIGIN=http://127.0.0.1:18093
export ACLOUD_SCOPED_POLICY_URL=http://127.0.0.1:17800
# Random process-local tokens. None are advertised outside this container.
for label in ACCOUNT_IAM DNS_IAM DNS_LIFECYCLE KUBE_IAM KUBE_LIFECYCLE SCOPED_SYNC SCOPED_CHECK; do
  printf -v "ACLOUD_${label}_TOKEN" '%s' "$(node -p 'require("node:crypto").randomBytes(32).toString("hex")')"
  export "ACLOUD_${label}_TOKEN"
done
declare -a children=()
cleanup(){ for pid in "${children[@]}"; do kill "$pid" 2>/dev/null || :; done; wait || :; }
trap cleanup EXIT
trap 'exit 0' INT TERM
product(){
  local name="$1" password="$2"; shift 2
  POLICY_MYSQL_DB="acloud-$name" POLICY_MYSQL_USER="acloud-$name" POLICY_MYSQL_PASSWORD="$password" "$@" &
  children+=("$!")
}
product iam "$ACLOUD_IAM_DB_PASSWORD" acloud-iam-api scoped-console 127.0.0.1:18091 /opt/acloud/examples/initial.jsonl
product account "$ACLOUD_ACCOUNT_DB_PASSWORD" acloud-iam-api account-console 127.0.0.1:18094 http://127.0.0.1:18091
product kubernetes "$ACLOUD_KUBERNETES_DB_PASSWORD" acloud-iam-api kubernetes-console 127.0.0.1:18093 http://127.0.0.1:18091
export ACLOUD_DNS_LISTEN=127.0.0.1:18095 ACLOUD_DNS_IAM_ORIGIN=http://127.0.0.1:18091
product dns "$ACLOUD_DNS_DB_PASSWORD" acloud-dns-server
acloud-iam-policy scoped-policy 127.0.0.1:17800 http://127.0.0.1:18091 /var/lib/acloud/scoped-policy.sqlite &
children+=("$!")
(cd /opt/acloud/web && PORTAL_WEB_HOST=0.0.0.0 PORTAL_WEB_PORT=18090 PORTAL_BACKEND_URL=http://127.0.0.1:18091 \
  PORTAL_KUBE_BACKEND_URL="$ACLOUD_KUBE_ORIGIN" PORTAL_ACCOUNT_BACKEND_URL="$ACLOUD_ACCOUNT_ORIGIN" \
  PORTAL_DNS_BACKEND_URL="$ACLOUD_DNS_ORIGIN" PORTAL_IAM_DIST=/opt/acloud/iam-dist \
  PORTAL_KUBE_DIST=/opt/acloud/kubernetes-dist exec node serve.mjs) &
children+=("$!")
wait -n "${children[@]}"
