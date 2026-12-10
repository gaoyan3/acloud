FROM rust:1.85.1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev pkg-config libsqlite3-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY . .
RUN cargo build --locked --release -p acloud-iam-policy --bin acloud-iam-policy
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl libsqlite3-0 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 acloud && useradd -u 10001 -g 10001 -M acloud \
 && install -d -o 10001 -g 10001 -m 0750 /var/lib/acloud
COPY --from=build /build/target/release/acloud-iam-policy /usr/local/bin/acloud-iam-policy
USER 10001:10001
EXPOSE 7800
CMD ["sync", "/var/lib/acloud/policy.sqlite", "127.0.0.1:7800"]
ENTRYPOINT ["/usr/local/bin/acloud-iam-policy"]
