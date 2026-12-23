#!/usr/bin/env bash
# Linux amd64 + rootless Docker. See local-debug.md.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
name=${K3S_NAME:-acloud-k8s}
port=${K3S_PORT:-16443}
state="/workspace/$name-debug"
action=${1:-deploy}
die() { echo "$*" >&2; exit 1; }
[[ $name =~ ^[a-z][a-z0-9-]{0,50}[a-z0-9]$ ]] || die 'Invalid K3S_NAME'
[[ $port =~ ^[1-9][0-9]{3,4}$ && $port -ge 1024 && $port -le 65535 ]] || die 'Invalid K3S_PORT'
case $action in deploy|start|verify) ;; *) die "Usage: $0 [deploy|start|verify]";; esac
[[ $(uname -sm) == 'Linux x86_64' ]] || die 'Requires Linux amd64'
unset DOCKER_CONTEXT DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH
export DOCKER_HOST=unix:///var/run/docker.sock
[[ $(docker info --format '{{json .SecurityOptions}}') == *name=rootless* ]] || die 'Requires local rootless Docker'
mkdir -p "$state/bin"
exec 9>"$state/lock"
flock -n 9 || die "Another deployment is running for $name"
tmp=$(mktemp -d "$state/build.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
export KUBECONFIG="$state/config"
export PATH="$state/bin:$PATH"

fetch_binary() {
  local path=$1 url=$2 hash=$3
  if ! echo "$hash  $path" | sha256sum -c --status 2>/dev/null; then
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 "$url" -o "$tmp/download"
    echo "$hash  $tmp/download" | sha256sum -c -
    install -m 755 "$tmp/download" "$path"
  fi
}
fetch_binary "$state/bin/kubectl" https://dl.k8s.io/release/v1.34.5/bin/linux/amd64/kubectl \
  6a17dd8387783b3144a65535e38d02c351027e9718ea34a6c360476cb26d28bb

create_node() {
  mkdir "$tmp/node"
  fetch_binary "$state/crun" https://github.com/containers/crun/releases/download/1.32/crun-1.32-linux-amd64 \
    5774caf8c8829ddd80581b8cb43b49ead741bc07d647c80b857d66674764bae7
  cp "$state/crun" "$tmp/node/"
  # The enclosing VM owns the cgroups. Only change the runtime inside this node.
  cat > "$tmp/node/runc" <<'EOF'
#!/bin/sh
exec /bin/crun --cgroup-manager=disabled "$@"
EOF
  chmod 755 "$tmp/node/runc"
  docker build -t "$name-local:1.34.5" -f - "$tmp/node" <<'EOF'
FROM rancher/k3s:v1.34.5-k3s1
COPY crun runc /bin/
EOF
  docker run -d --name "$name" --hostname "$name" --restart unless-stopped \
    --privileged -p "127.0.0.1:$port:6443" --entrypoint /bin/sh "$name-local:1.34.5" -ec '
      export NO_PROXY="$NO_PROXY,localhost,127.0.0.1,$(hostname),$(hostname -i),10.42.0.0/16,10.43.0.0/16,.dev.k8s.example.test"
      export no_proxy="$NO_PROXY"
      # The guest has no kernel message device for kubelet.
      [ -e /dev/kmsg ] || mkfifo /dev/kmsg
      exec 3<>/dev/kmsg
      exec /bin/k3s server --cluster-domain=dev.k8s.example.test \
        --disable=traefik,servicelb,metrics-server --disable-network-policy \
        --flannel-backend=host-gw --snapshotter=native \
        --kubelet-arg=feature-gates=KubeletInUserNamespace=true \
        --kubelet-arg=cgroups-per-qos=false --kubelet-arg=enforce-node-allocatable= \
        --kube-proxy-arg=conntrack-max-per-core=0 \
        --kube-proxy-arg=conntrack-tcp-timeout-established=0s \
        --kube-proxy-arg=conntrack-tcp-timeout-close-wait=0s'
}

if docker container inspect "$name" >/dev/null 2>&1; then
  image=$(docker inspect -f '{{.Config.Image}}' "$name")
  [[ $image == "$name-local:1.34.5" || ($name == acloud-k8s && $image == acloud-k3s-local:1.34.5) ]] ||
    die "Unrecognized container: $name"
  if [[ $(docker inspect -f '{{.State.Running}}' "$name") != true ]]; then
    [[ $action != verify ]] || die 'Node stopped'
    docker start "$name"
  fi
else
  [[ $action != verify ]] || die 'Node missing'
  create_node
fi
[[ $(docker port "$name" 6443/tcp) == "127.0.0.1:$port" ]] || die 'Unexpected API port'
for i in {1..90}; do
  if docker exec "$name" kubectl get --raw /readyz 2>/dev/null | grep -qx ok; then break; fi
  sleep 1
done
docker exec "$name" cat /etc/rancher/k3s/k3s.yaml |
  sed "s/127.0.0.1:6443/127.0.0.1:$port/" > "$tmp/config"
kubectl --kubeconfig="$tmp/config" get --raw /readyz
kubectl --kubeconfig="$tmp/config" config set-context --current --namespace=acloud
mv "$tmp/config" "$KUBECONFIG"
printf 'export PATH="%s/bin:$PATH"\nexport KUBECONFIG="%s/config"\n' "$state" "$state" > "$state/env.sh"
cat > "$state/bin/k8s-import" <<EOF
#!/bin/bash
set -eo pipefail
unset DOCKER_CONTEXT DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH
export DOCKER_HOST=unix:///var/run/docker.sock
docker save "\$@" | docker exec -i $name ctr images import --local --snapshotter native -
EOF
chmod 700 "$state/bin/k8s-import"
echo "source $state/env.sh"
if [[ $action != verify ]]; then
  kubectl create namespace acloud --dry-run=client -o yaml | kubectl apply -f -
  for img in rancher/mirrored-pause:3.6 rancher/mirrored-coredns-coredns:1.14.1 \
             rancher/local-path-provisioner:v0.0.34 rancher/mirrored-library-busybox:1.37.0; do
    if ! docker exec "$name" crictl inspecti "$img" >/dev/null 2>&1; then
      docker image inspect "$img" >/dev/null 2>&1 || docker pull "$img"
      k8s-import "$img"
    fi
  done
fi
kubectl wait --for=condition=Ready "node/$name" --timeout=120s
for addon in coredns local-path-provisioner; do
  kubectl -n kube-system wait --for=create "deployment/$addon" --timeout=120s
  kubectl -n kube-system rollout status "deployment/$addon" --timeout=120s
done
[[ $action != start ]] || exit 0

if [[ $action == deploy ]]; then
  # Build from the working tree without replacing the developer's node_modules or dist.
  mkdir "$tmp/web"
  tar -C web --exclude=node_modules --exclude=dist -cf - acloud-home packages/console-shell packages/http-access.mjs |
    tar -C "$tmp/web" -xf -
  (cd "$tmp/web/acloud-home" && npm ci --no-audit && npm run build)
  tag="acloud-home-web:$(git rev-parse --short HEAD)-$(date +%s)"
  docker build -t "$tag" -f - "$tmp/web" <<'EOF'
FROM node:24-bookworm-slim
ENV NODE_ENV=production PORTAL_WEB_HOST=0.0.0.0
WORKDIR /app/web/acloud-home
COPY --chown=node:node acloud-home/dist ./dist
COPY --chown=node:node acloud-home/serve.mjs .
COPY --chown=node:node packages/http-access.mjs /app/web/packages/http-access.mjs
USER node
EXPOSE 8090
CMD ["node","serve.mjs"]
EOF
  k8s-import "$tag"
  sed -e "s|image: .*acloud-home-web:latest|image: $tag|" \
      -e 's/imagePullPolicy: Always/imagePullPolicy: Never/' \
      deploy/k3s/web/acloud-home-web.yaml > "$tmp/home.yaml"
  grep -qF "image: $tag" "$tmp/home.yaml" || die 'Unexpected home manifest'
  kubectl apply -f "$tmp/home.yaml"
fi
kubectl rollout status deployment/acloud-home-web --timeout=120s
# During a rolling update the old pod may still be terminating.
pod=$(kubectl get pods -l app=acloud-home-web --sort-by=.metadata.creationTimestamp -o name | tail -1)
[[ -n $pod ]] || die 'No home pod found'
kubectl wait --for=condition=Ready "$pod" --timeout=90s
# Service endpoints can lag behind the Deployment readiness condition.
for attempt in {1..15}; do
  if kubectl exec "$pod" -- node -e '
  fetch("http://acloud-home-web.acloud.svc.dev.k8s.example.test:8090/", {signal: AbortSignal.timeout(10000)})
    .then(async r => {
      if (r.status !== 200 || !(await r.text()).includes("ACloud")) process.exit(1)
      console.log("DNS + Service + ACloud HTTP 200")
    })' > "$tmp/check.log" 2>&1; then
    cat "$tmp/check.log"
    break
  fi
  if (( attempt == 15 )); then
    cat "$tmp/check.log" >&2
    exit 1
  fi
  sleep 2
done
kubectl logs "$pod" --tail=1
kubectl get pods,svc
