FROM rust:1.85.1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc pkg-config libmariadb-dev libsqlite3-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY . .
RUN cargo build --locked --release -p acloud-dns-server
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libmariadb3 libsqlite3-0 && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/target/release/acloud-dns-server /usr/local/bin/acloud-dns-server
USER 10001:10001
EXPOSE 8095
ENTRYPOINT ["/usr/local/bin/acloud-dns-server"]
