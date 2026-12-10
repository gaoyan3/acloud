#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  echo "Docker Engine and Docker Compose v2 are required." >&2
  exit 127
fi
# Docker selects an explicit context before DOCKER_HOST.
if [ -n "${DOCKER_CONTEXT:-}" ]; then
  endpoint="$(env -u DOCKER_HOST docker context inspect --format '{{.Endpoints.docker.Host}}' "$DOCKER_CONTEXT")"
elif [ -n "${DOCKER_HOST:-}" ]; then
  endpoint="$DOCKER_HOST"
else
  endpoint="$(docker context inspect --format '{{.Endpoints.docker.Host}}')"
fi
case "$endpoint" in
  unix://*|npipe://*) ;;
  *) echo "This fixture requires a local Docker context, not a remote engine." >&2; exit 2 ;;
esac
# Pin the tested endpoint for every daemon operation, including teardown.
unset DOCKER_CONTEXT DOCKER_HOST
docker_local=(docker --host "$endpoint")
if ! "${docker_local[@]}" info >/dev/null 2>&1; then
  echo "Start the local Docker engine first." >&2
  exit 1
fi
random_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
export ACLOUD_FIXTURE_PASSWORD="$(random_hex 24)"
nonce="$(random_hex 8)"
export ACLOUD_FIXTURE_MARKER="acloud_fixture_$nonce"
compose=("${docker_local[@]}" compose -p "acloud-four-$nonce" -f demo/compose.four-test.yaml)
# Only resources belonging to this freshly generated Compose project.
cleanup() {
  local rc=$?
  trap - EXIT
  if ! "${compose[@]}" down --volumes --remove-orphans; then
    echo "Could not clean up test project acloud-four-$nonce; check the Docker engine." >&2
    if [ "$rc" -eq 0 ]; then rc=1; fi
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"${compose[@]}" up --build --abort-on-container-exit --exit-code-from integration
