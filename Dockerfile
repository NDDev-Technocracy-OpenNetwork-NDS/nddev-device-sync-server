FROM rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS build
WORKDIR /build
ARG TARGETARCH
COPY rust-toolchain.toml ./
RUN test "$(dpkg --print-architecture)" = "$TARGETARCH" && rustup show active-toolchain && rustc --version
ARG NDS_SOURCE_COMMIT
ENV NDS_SOURCE_COMMIT=${NDS_SOURCE_COMMIT}
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY migrations ./migrations
RUN test -n "$NDS_SOURCE_COMMIT" && cargo build --locked --release --jobs 4

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 nds && useradd --uid 10001 --gid 10001 --no-create-home nds
COPY --from=build /build/target/release/nddev-device-sync-server /usr/local/bin/nddev-device-sync-server
USER 10001:10001
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/nddev-device-sync-server"]
CMD ["serve"]
