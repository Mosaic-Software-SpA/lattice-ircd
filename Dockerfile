# Lattice IRC server container image.
#
# Every stage is pinned by digest. The default target is a scratch server
# image containing only the statically linked server binary, the example
# configuration, and the licenses. There is no shell, package manager, libc,
# dynamic loader, credential tool, or OpenSSL in the server image.
#
# `--target tools` builds a separate scratch image with the static credential
# tool and OpenSSL CLI for offline CA operations.

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS openssl

ARG OPENSSL_VERSION=4.1.1
ARG OPENSSL_SHA256=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62

RUN apk add --no-cache build-base ca-certificates file linux-headers perl wget

WORKDIR /tmp/openssl-src
RUN wget -q "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
 && echo "${OPENSSL_SHA256}  openssl-${OPENSSL_VERSION}.tar.gz" | sha256sum -c - \
 && tar -xzf "openssl-${OPENSSL_VERSION}.tar.gz" --strip-components=1 \
 && LDFLAGS="-static" ./Configure --prefix=/opt/openssl --libdir=lib no-shared no-docs no-tests \
 && make -j"$(nproc)" \
 && make install_sw \
 && strip /opt/openssl/bin/openssl \
 && install -Dm644 apps/openssl.cnf /opt/openssl/ssl/openssl.cnf \
 && install -Dm644 LICENSE.txt /opt/openssl/LICENSE.txt \
 && file /opt/openssl/bin/openssl | grep -q 'statically linked'

FROM rust:1.100.0-alpine3.22@sha256:f8ddfd4b265d9a9e7fd7c36821af4a55771aee2ac3894294687a66c709319be9 AS builder

RUN apk add --no-cache build-base clang cmake linux-headers perl pkgconf

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

ARG SOURCE_DATE_EPOCH=0
ENV CARGO_INCREMENTAL=0 \
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    RUSTFLAGS="--remap-path-prefix=/src=/usr/src/lattice-ircd"

RUN cargo build --release --locked --all-features \
 && strip target/release/ircd target/release/ircd-cert

FROM scratch AS tools

ARG VERSION=0.0.0
ARG REVISION=unknown

LABEL org.opencontainers.image.title="Lattice credential tool" \
      org.opencontainers.image.description="Offline ML-DSA credential issuance for Lattice" \
      org.opencontainers.image.source="https://github.com/Mosaic-Software-SpA/lattice-ircd" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

ENV PATH=/usr/local/bin \
    OPENSSL_CONF=/etc/ssl/openssl.cnf \
    HOME=/var/lib/lattice-ircd

COPY --from=openssl /opt/openssl/bin/openssl /usr/local/bin/openssl
COPY --from=openssl /opt/openssl/ssl/openssl.cnf /etc/ssl/openssl.cnf
COPY --from=openssl /opt/openssl/LICENSE.txt /usr/share/licenses/openssl/LICENSE
COPY --from=builder /src/target/release/ircd-cert /usr/local/bin/lattice-ircd-cert
COPY LICENSE-MIT LICENSE-APACHE /usr/share/licenses/lattice-ircd/

WORKDIR /var/lib/lattice-ircd
USER 999:999

ENTRYPOINT ["/usr/local/bin/lattice-ircd-cert"]

FROM scratch AS server

ARG VERSION=0.0.0
ARG REVISION=unknown

LABEL org.opencontainers.image.title="Lattice IRC server" \
      org.opencontainers.image.description="Security-first IRC server with mandatory post-quantum mutual TLS" \
      org.opencontainers.image.source="https://github.com/Mosaic-Software-SpA/lattice-ircd" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

ENV PATH=/usr/local/bin \
    HOME=/var/lib/lattice-ircd

COPY --from=builder /src/target/release/ircd /usr/local/bin/lattice-ircd

COPY ircd.example.toml /etc/lattice-ircd/ircd.toml.example
COPY motd.example.txt /etc/lattice-ircd/motd.example.txt
COPY README.md SECURITY.md CHANGELOG.md /usr/share/doc/lattice-ircd/
COPY LICENSE-MIT LICENSE-APACHE /usr/share/licenses/lattice-ircd/

WORKDIR /var/lib/lattice-ircd
USER 999:999
EXPOSE 6697
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/lattice-ircd", "--config", "/etc/lattice-ircd/ircd.toml", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/lattice-ircd", "--config", "/etc/lattice-ircd/ircd.toml"]
