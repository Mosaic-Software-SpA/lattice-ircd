# Lattice IRC server container image.
#
# Build stages are pinned by digest. The runtime image contains only the two
# binaries, the example configuration, the licenses, and a statically linked
# OpenSSL 4 CLI (needed by lattice-ircd-cert for ML-DSA credentials). It runs
# as an unprivileged system user and keeps the CA private key out of the image.

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS openssl

ARG OPENSSL_VERSION=4.1.1
ARG OPENSSL_SHA256=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential ca-certificates perl wget \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/openssl-src
RUN wget -q "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
 && echo "${OPENSSL_SHA256}  openssl-${OPENSSL_VERSION}.tar.gz" | sha256sum -c - \
 && tar -xzf "openssl-${OPENSSL_VERSION}.tar.gz" --strip-components=1 \
 && ./Configure --prefix=/opt/openssl --libdir=lib no-shared no-docs no-tests \
 && make -j"$(nproc)" \
 && make install_sw \
 && install -Dm644 apps/openssl.cnf /opt/openssl/ssl/openssl.cnf

FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS builder

RUN apt-get update \
 && apt-get install -y --no-install-recommends clang cmake perl pkg-config \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

ARG SOURCE_DATE_EPOCH=0
ENV CARGO_INCREMENTAL=0 \
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    RUSTFLAGS="--remap-path-prefix=/src=/usr/src/lattice-ircd"

RUN cargo build --release --locked --all-features

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime

ARG VERSION=0.0.0
ARG REVISION=unknown

LABEL org.opencontainers.image.title="Lattice IRC server" \
      org.opencontainers.image.description="Security-first IRC server with mandatory post-quantum mutual TLS" \
      org.opencontainers.image.source="https://github.com/Mosaic-Software-SpA/lattice-ircd" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

RUN apt-get update \
 && apt-get install -y --no-install-recommends libgcc-s1 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 999 lattice \
 && useradd --system --uid 999 --gid lattice \
      --home-dir /var/lib/lattice-ircd --shell /usr/sbin/nologin lattice \
 && install -d -o lattice -g lattice -m 0755 \
      /etc/lattice-ircd /var/lib/lattice-ircd

COPY --from=openssl /opt/openssl /opt/openssl
ENV PATH=/opt/openssl/bin:${PATH} \
    OPENSSL_CONF=/opt/openssl/ssl/openssl.cnf

COPY --from=builder /src/target/release/ircd /usr/local/bin/lattice-ircd
COPY --from=builder /src/target/release/ircd-cert /usr/local/bin/lattice-ircd-cert

COPY ircd.example.toml /etc/lattice-ircd/ircd.toml.example
COPY motd.example.txt /etc/lattice-ircd/motd.example.txt
COPY README.md SECURITY.md CHANGELOG.md /usr/share/doc/lattice-ircd/
COPY LICENSE-MIT LICENSE-APACHE /usr/share/licenses/lattice-ircd/

WORKDIR /var/lib/lattice-ircd
USER lattice
EXPOSE 6697
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/lattice-ircd", "--version"]

ENTRYPOINT ["/usr/local/bin/lattice-ircd", "--config", "/etc/lattice-ircd/ircd.toml"]
