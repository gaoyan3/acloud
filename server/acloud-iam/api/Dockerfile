FROM rust:1.85.1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev pkg-config libmariadb-dev libsqlite3-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY . .
RUN cargo build --locked --release -p acloud-iam-api --bin acloud-iam-api
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl libmariadb3 libsqlite3-0 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 acloud && useradd -u 10001 -g 10001 -M acloud \
 && install -d -o 10001 -g 10001 -m 0750 /var/lib/acloud
COPY --from=build /build/target/release/acloud-iam-api /usr/local/bin/acloud-iam-api
USER 10001:10001
EXPOSE 7700
CMD ["127.0.0.1:7700"]
ENTRYPOINT ["/usr/local/bin/acloud-iam-api"]
