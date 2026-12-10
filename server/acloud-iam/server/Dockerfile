FROM rust:1.85.1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY . .
RUN cargo build --locked --release -p acloud-iam-server --bin acloud-iam-server
FROM debian:bookworm-slim
RUN groupadd -g 10001 acloud && useradd -u 10001 -g 10001 -M acloud \
 && install -d -o 10001 -g 10001 -m 0750 /var/lib/acloud
COPY --from=build /build/target/release/acloud-iam-server /usr/local/bin/acloud-iam-server
USER 10001:10001
EXPOSE 8091
ENV PORTAL_HOST=0.0.0.0
ENTRYPOINT ["/usr/local/bin/acloud-iam-server"]
