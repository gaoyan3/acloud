#!/usr/bin/env bash
set -euo pipefail
: "${LAB_DIR:?}" "${TAG:?}"
deploy/k3s/lab/toolchain.sh
source "$LAB_DIR/build-env.sh"
node -e 'process.exit(+process.versions.node.split(".")[0] < 22 ? 1 : 0)'
make build
tmp=$(mktemp -d "$LAB_DIR/build.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
repo=$PWD
mkdir "$tmp/web"
tar -C web --exclude=node_modules --exclude=dist --exclude='.env*' --exclude=.npmrc \
  -cf - acloud-{home,iam,account,kubernetes,dns} packages | tar -C "$tmp/web" -xf -
(cd "$tmp" && npm_config_audit=false make -f "$repo/Makefile" web)

base=$tmp/backend
mkdir -p "$base/lib" "$base/bin"
for file in "$CARGO_TARGET_DIR"/release/acloud-{dns-server,iam-api,iam-policy} /usr/bin/curl; do
  install -m755 "$file" "$base/bin/"
  ldd "$file" | awk '$2=="=>" && $3~/^\// {print $3}' | while read -r lib; do
    cp -L "$lib" "$base/lib/"
  done
done
chmod 755 "$base"/{lib,bin}
chmod 644 "$base"/lib/*
install -m644 "$LAB_DIR/tools/sysroot/usr/lib/x86_64-linux-gnu/libmariadb3/plugin/caching_sha2_password.so" "$base/"
docker build -t "acloud-services:$TAG" -f - "$base" <<'DOCKER'
FROM debian:trixie-slim
COPY caching_sha2_password.so /usr/lib/x86_64-linux-gnu/libmariadb3/plugin/
COPY lib/ /opt/acloud/lib/
COPY bin/ /usr/local/bin/
ENV LD_LIBRARY_PATH=/opt/acloud/lib
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/acloud-iam-api"]
DOCKER
docker run --rm --entrypoint curl "acloud-services:$TAG" --version
images=("acloud-services:$TAG")
for svc in home account dns iam kubernetes; do
  dir="$tmp/$svc"
  mkdir "$dir"
  cp -r "$tmp/web/acloud-$svc/dist" web/packages/http-access.mjs "$dir/"
  image="acloud-$svc-web:$TAG"
  if [[ $svc == home ]]; then
    cp web/acloud-home/serve.mjs "$dir/"
    docker build -t "$image" -f - "$dir" <<'DOCKER'
FROM node:24-bookworm-slim
ENV NODE_ENV=production PORTAL_WEB_HOST=0.0.0.0
WORKDIR /app/web/acloud-home
COPY --chown=node:node dist ./dist
COPY --chown=node:node serve.mjs .
COPY --chown=node:node http-access.mjs /app/web/packages/http-access.mjs
USER node
CMD ["node","serve.mjs"]
DOCKER
  else
    cp web/packages/static-server.mjs "$dir/"
    docker build -t "$image" -f - "$dir" <<DOCKER
FROM node:24-bookworm-slim
ENV NODE_ENV=production ACLOUD_PRODUCT_HOST=0.0.0.0 ACLOUD_PRODUCT_PREFIX=/$svc/
WORKDIR /app
COPY --chown=node:node . .
USER node
CMD ["node","static-server.mjs"]
DOCKER
  fi
  images+=("$image")
done
k8s-import "${images[@]}"
