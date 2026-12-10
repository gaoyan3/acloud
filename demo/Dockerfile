FROM rust:1.85.1-bookworm AS rust-build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libmariadb-dev libsqlite3-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --locked --release --workspace
FROM node:24-bookworm-slim AS web-build
COPY web/ /web/
RUN cd /web/acloud-home && npm ci && npm run build
RUN cd /web/acloud-iam && npm ci && npm run build -- --base=/iam/
RUN cd /web/acloud-kubernetes && npm ci && npm run build -- --base=/kubernetes/
FROM node:24-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl libmariadb3 libsqlite3-0 && rm -rf /var/lib/apt/lists/* \
 && install -d -m 0750 -o node -g node /var/lib/acloud
WORKDIR /opt/acloud
COPY --from=rust-build /src/target/release/acloud-iam-api /usr/local/bin/acloud-iam-api
COPY --from=rust-build /src/target/release/acloud-iam-policy /usr/local/bin/acloud-iam-policy
COPY --from=rust-build /src/target/release/acloud-iam-server /usr/local/bin/acloud-iam-server
COPY --from=rust-build /src/target/release/acloud-dns-server /usr/local/bin/acloud-dns-server
COPY --from=web-build /web/acloud-home/dist /opt/acloud/web/dist
COPY --from=web-build /web/acloud-home/serve.mjs /opt/acloud/web/serve.mjs
COPY --from=web-build /web/packages/http-access.mjs /opt/acloud/packages/http-access.mjs
COPY --from=web-build /web/acloud-iam/dist /opt/acloud/iam-dist
COPY --from=web-build /web/acloud-kubernetes/dist /opt/acloud/kubernetes-dist
COPY server/acloud-iam/core/examples /opt/acloud/examples
COPY demo/entrypoint.sh /opt/acloud/demo-entrypoint.sh
USER node
EXPOSE 18090
ENTRYPOINT ["bash", "/opt/acloud/demo-entrypoint.sh"]
