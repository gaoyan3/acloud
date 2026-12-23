#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
die() { echo "$*" >&2; exit 1; }
[[ $# == 0 || ( $# == 1 && $1 == --rebuild ) ]] || die "Usage: $0 [--rebuild]"
export K3S_NAME=${K3S_NAME:-acloud-k8s} K3S_PORT=${K3S_PORT:-16443}
export WEB_PORT=${WEB_PORT:-3000} WATCH_PORT=${WATCH_PORT:-6443}
[[ $K3S_NAME =~ ^[a-z][a-z0-9-]{0,50}[a-z0-9]$ ]] || die 'Invalid K3S_NAME'
for port in "$K3S_PORT" "$WEB_PORT" "$WATCH_PORT"; do
  [[ $port =~ ^[1-9][0-9]{3,4}$ && $port -ge 1024 && $port -le 65535 ]] || die 'Invalid port'
done
[[ $K3S_PORT != "$WEB_PORT" && $K3S_PORT != "$WATCH_PORT" && $WEB_PORT != "$WATCH_PORT" ]] || die 'Choose distinct ports'
unset DOCKER_CONTEXT DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH
export DOCKER_HOST=unix:///var/run/docker.sock
export PATH="/opt/codex/runtimes/codex-primary-runtime/dependencies/node/bin:$PATH"
for tool in docker python3 flock curl tar sha256sum; do
  command -v "$tool" >/dev/null || die "Missing $tool"
done
python3 -c 'import yaml' || die 'Python 3 with PyYAML required'
state=/workspace/$K3S_NAME-debug
export LAB_DIR=$state/lab
mkdir -p "$LAB_DIR"
exec 8>"$LAB_DIR/restore.lock"
flock -n 8 || die 'Restore already running'
if [[ -e $state/config || -e $LAB_DIR/database.json || -d $LAB_DIR/private ||
      ( $K3S_NAME == acloud-k8s && -d /workspace/stack/private ) ]]; then
  docker container inspect "$K3S_NAME" >/dev/null 2>&1 ||
    die 'Existing state but node missing. Recover the original Docker storage or use a new name and ports.'
fi
deploy/k3s/local-debug.sh start
source "$state/env.sh"
python3 deploy/k3s/lab/stack.py "$@"
python3 deploy/k3s/lab/preview.py
echo "kubectl: source $state/env.sh"
login=$LAB_DIR/private/admin-login.txt
if [[ $K3S_NAME == acloud-k8s && ! -f $login ]]; then login=/workspace/stack/private/admin-login.txt; fi
if [[ -f $login ]]; then echo "Initial credentials: $login"; fi
