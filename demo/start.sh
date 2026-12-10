#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
command -v docker >/dev/null
docker compose version >/dev/null
docker info >/dev/null
: "${ACLOUD_ROOT_PASSWORD:?Set ACLOUD_ROOT_PASSWORD to the local MySQL root password}"
if [ "${#ACLOUD_ROOT_PASSWORD}" -lt 12 ] || [[ "$ACLOUD_ROOT_PASSWORD" == *"'"* || "$ACLOUD_ROOT_PASSWORD" == *'\'* || "$ACLOUD_ROOT_PASSWORD" == *$'\n'* ]]; then
  echo "Use a password of at least 12 characters without apostrophes, backslashes or line breaks." >&2
  exit 1
fi
export ACLOUD_ROOT_PASSWORD
for product in IAM ACCOUNT DNS KUBERNETES; do
  key="ACLOUD_${product}_DB_PASSWORD"
  [[ -n "${!key:-}" ]] || { echo "先初始化四库，然后设置 $key" >&2; exit 1; }
done
docker compose -f compose.yaml config --quiet
docker compose -f compose.yaml up --detach --build
for ((i=0;i<150;i++)); do
  if curl -fsS --max-time 2 http://127.0.0.1:18090/api/health >/dev/null 2>&1; then
    printf '\nWeb: http://127.0.0.1:18090\n'
    printf '登录用户: admin（密码由 Account SQL 中指定的哈希决定）\n'
    exit 0
  fi
  sleep 2
done
docker compose -f compose.yaml logs --tail=40
echo "Web not ready; inspect the logs above before retrying." >&2
exit 1
