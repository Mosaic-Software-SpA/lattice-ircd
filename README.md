# Lattice — a post-quantum IRC server

Lattice is a security-first IRC server whose default and only network transport
is **TLS 1.3 with post-quantum key exchange and post-quantum mutual
authentication**. The source workspace and Cargo targets are named `ircd`;
distribution packages install the binaries as `lattice-ircd` and
`lattice-ircd-cert`.
A client that cannot complete that handshake — no certificate, a classical-only
key exchange, a certificate from another CA, or a revoked certificate — never
reaches the IRC protocol.

The implementation follows RFC 1459/2812/2811/2813 and the project design
document, and deliberately leaves out features that cannot be secured cheaply
(server links, services, ident, reverse DNS, IRCv3).

## Security properties

| Property | Implementation |
| --- | --- |
| Transport | TLS 1.3 only (`rustls`, aws-lc-rs provider) |
| Key exchange | `X25519MLKEM768` only; every other group is removed from the provider |
| Server identity | ML-DSA-65 certificate issued by the configured CA, SAN checked by the client |
| Client identity | Mandatory ML-DSA-65 client certificate signed by the configured CA (mTLS) |
| Resumption / 0-RTT | Disabled (`send_tls13_tickets = 0`, `max_early_data_size = 0`) |
| Handshake lifetime | Configurable deadline (default 10 s), then the socket is closed |
| Revocation | SHA-256 certificate-fingerprint denylist, checked after the handshake; reloadable with `REHASH` |
| Plaintext | Refused unless `[tls] allow_insecure_plaintext = true`; documented as loopback-test only |
| Passwords | Argon2id PHC strings with an enforced cost-parameter floor; verification in constant time; `PASS`/`OPER` arguments zeroized |
| Authentication throttling | Failed `OPER` attempts are throttled per user and address |
| Flood control | Per-connection token bucket, drop-not-queue |
| Memory bounds | Per-connection send queue cap, mask caps, channel/target caps, 512-byte frames |
| Timeouts | Registration, PING liveness, and TLS handshake deadlines |
| Logging | No message bodies at default level; no credentials, keys, or tokens |
| Memory safety | `unsafe_code = "forbid"` workspace-wide; no `unwrap`/`expect`/`panic` in non-test code |
| Parsing | The parser, serialiser, mask matcher, and validators are property-tested against arbitrary bytes |
| Registration | Browser-side ML-DSA-65 key generation; possession proof; proof of work; salted IP/subnet limits; isolated CA signer; 30-day certificates |
| Renewal | `lattice-client` signs a domain-separated challenge, pins the CA, and atomically replaces the certificate |

Certificate material never appears in the repository. Keys are created `0600` by
`ircd-cert`; the server only reads them.

## Requirements

- Supported platforms: Linux (x86_64, aarch64), **OpenBSD 8.0+** (amd64), and
  **FreeBSD 15.1+** (amd64). See
  [`docs/adr/0004-bsd-platform-support.md`](docs/adr/0004-bsd-platform-support.md).
- Rust **1.100.0** (pinned by `rust-toolchain.toml`). FreeBSD 15.1 provides
  that release through the official rustup distribution. OpenBSD 8.0 packages
  Rust 1.98.1 and the OpenBSD ports tree currently carries 1.99.1, so OpenBSD
  builds use `--ignore-rust-version` until the port reaches 1.100.0, or the
  pinned toolchain is built from source. The exact 1.100.0 toolchain was built
  and exercised natively on OpenBSD 8.0; see
  [`docs/bsd-rust-1.100.md`](docs/bsd-rust-1.100.md).
- OpenSSL **4.x** (or ≥ 3.5 with ML-DSA enabled) for `ircd-cert`, the signer's import verification, and the PQ test
  fixtures. FreeBSD 15.1 base OpenSSL qualifies. On OpenBSD the package
  installs the ML-DSA implementation as `/usr/local/bin/eopenssl35`; expose it
  as `openssl` in `PATH` for the credential tool and tests. The server itself
  links no OpenSSL.
- `wasm-pack` and the `wasm32-unknown-unknown` target to build the registration
  UI (`crates/registrar-ui/build-static.sh`).

## Quickstart

```bash
# 1. Build
cargo build --release

# 2. Create a CA, server certificate, and one client credential
mkdir -p dev-certs
cargo run -p ircd-cert -- init-ca --dir dev-certs --name "Example IRC CA"
cargo run -p ircd-cert -- issue-server --dir dev-certs \
    --name irc.example.com --san IP:127.0.0.1
cargo run -p ircd-cert -- issue-client --dir dev-certs --name alice

# 3. Configure and start
cp ircd.example.toml ircd.toml   # edit server.name and paths
cargo run --release -p ircd -- --config ircd.toml

# 4. Connect (OpenSSL 4.x validates and presents the post-quantum certificate)
openssl s_client -connect 127.0.0.1:6697 -tls1_3 \
    -groups X25519MLKEM768 \
    -cert dev-certs/alice.pem -key dev-certs/alice-key.pem \
    -CAfile dev-certs/ca.pem -verify_return_error
```

`scripts/gen-certs.sh` performs step 2 with safe defaults.

## Crates

| Crate | Purpose |
| --- | --- |
| `ircd-core` | Pure protocol, state machine, limits, configuration validation |
| `ircd` | TLS listener, runtime, actor, logging |
| `ircd-tls` | Shared TLS 1.3 / `X25519MLKEM768` / ML-DSA policy |
| `ircd-cert` | CA and credential tool, also exposed as a library |
| `lattice-client` | Loopback PQ bridge with automatic certificate renewal |
| `registrar` | Public web service and isolated CA signer |
| `registrar-ui` | WASM browser key generation and proof of work |

## Registration and automatic renewal

The optional registration portal lets a user request a 30-day client
certificate from a browser. The browser generates the ML-DSA-65 keypair and
keeps the private key; the server receives only the public key, a possession
signature, and a proof-of-work solution. The public web service holds no CA key
and reaches the isolated signer over a Unix socket. See
[`docs/registration.md`](docs/registration.md) for the architecture, threat
model, OpenBSD/systemd deployment, API, and separate-signing-host guidance.

The recommended client is `lattice-client`. It accepts plaintext IRC on
`127.0.0.1:6667` only, opens a fresh post-quantum mutual-TLS connection for each
local client, and renews the certificate automatically:

```bash
lattice-client import \
  --account alice \
  --server irc.mosiac.software:6697 \
  --registrar https://irc.mosiac.software/register \
  --cert alice.pem --key alice-key.pem --ca ca.pem
lattice-client run
```

Point Halloy or another IRC client at `127.0.0.1:6667` with TLS disabled. The
loopback hop never leaves the machine; the server still sees mandatory PQ
mutual TLS. Loopback is reachable by every local user, so on a shared machine
set `local_password` in the client configuration and enter it as the server
password in the IRC client; the bridge then refuses any local connection that
does not send it. See [`docs/client-access.md`](docs/client-access.md) for the
socat/OpenSSL fallback and the direct-connection configuration.

A failure to connect almost always means one of: the client sent no certificate,
the client certificate was not signed by `client_ca_file`, the client offered only
classical groups, or the fingerprint is in the revocation list. The server logs the
reason at `warn` without logging certificate contents.

## Configuration

The server reads TOML with `deny_unknown_fields` and validates the whole file
before binding any socket. Unknown keys, missing TLS material on a TLS listener,
plaintext listeners without the explicit opt-in, malformed fingerprints, and
non-Argon2id password hashes all fail closed at startup.

See `ircd.example.toml` for a complete annotated file. The tables are:

| Table | Purpose |
| --- | --- |
| `[server]` | Name (must contain a dot), description, network, MOTD path, optional registration password hash, `DIE`/`RESTART` gates |
| `[limits]` | Nick/channel/mask/target caps, send queue bytes, PING and registration timeouts, KILL nickname delay |
| `[access]` | Allow/deny host masks (an empty allow list is refused, not read as "everyone") and the per-IP connection cap |
| `[tls]` | Plaintext opt-in, mandatory client certificates, handshake timeout, inline and file-based revocation fingerprints |
| `[flood]` | Token-bucket rate/burst (finite, positive) and operator exemption |
| `[[listen]]` | Bind address/port; a TLS listener requires `cert_file`, `key_file`, `client_ca_file` |
| `[[operator]]` | Operator name, host mask, Argon2id hash |
| `[admin]` | Contact details returned by `ADMIN` |

Generate an operator hash interactively (never pass passwords on the command line):

```bash
cargo run -p ircd-cert -- hash-password
```

## Certificate authority and revocation

`ircd-cert` is a thin, injection-proof wrapper around the system OpenSSL. It
uses argument arrays (never a shell), refuses to overwrite existing keys or
certificates, restricts private keys to `0600`, and validates every name and
SAN before it reaches OpenSSL.

```text
init-ca        create an ML-DSA CA (ca.pem, ca-key.pem)
issue-server   issue an ML-DSA server certificate with DNS/IP SANs
issue-client   issue an ML-DSA client certificate (short validity recommended)
sign-public-key issue a client certificate for an externally generated key
show           print subject, issuer, dates, signature algorithm, fingerprint
fingerprint    print the sha256:<hex> value used by the revocation list
hash-password  read and confirm an operator password, print an Argon2id hash
```

To revoke a client, add its fingerprint to `[tls] revoked_fingerprints` or to the
file named by `[tls] revocation_file`, then send `REHASH` as an operator. Revoked
connections are refused immediately after the TLS handshake, before registration.
The file accepts one `sha256:<hex>` (or bare 64-hex) value per line and `#`
comments.

Client certificates are short-lived. The public portal issues 30-day
certificates and `lattice-client` renews them automatically; manually issued
credentials default to 90 days and should be unique per device or user. The
IRC server never reads the CA private key. The optional registration signer
holds it, runs without a network listener, and should be separated onto its own
host or an HSM for high-assurance deployments; see `docs/registration.md`.

## Protocol support

Implemented: registration (`PASS`, `NICK`, `USER`), welcome burst (`001`–`004`,
`LUSERS`, `MOTD`), `PING`/`PONG`, `QUIT`, `PRIVMSG`, `NOTICE`, channel lifecycle
(`JOIN`, `PART`, `TOPIC`, `NAMES`, `LIST`, `INVITE`, `KICK`), channel and user
modes (`b e I k l a m n p q r s t v o`), queries (`WHO`, `WHOIS`, `WHOWAS`,
`LUSERS`, `MOTD`, `VERSION`, `STATS`, `TIME`, `ADMIN`, `INFO`, `LINKS`, `TRACE`,
`AWAY`, `ISON`, `USERHOST`), and the operator surface (`OPER`, `KILL`, `WALLOPS`,
`REHASH`, config-gated `DIE`/`RESTART`).

Deliberately unsupported: server-to-server links, services, IRCv3
(`CAP`/`SASL`/message tags), ident, reverse DNS (numeric hosts are used),
`SUMMON`/`USERS`/`SERVICE`/`SERVLIST`/`SQUERY` (rejected), and `!` safe channels
(parsed and rejected with `476`).

## Testing

The suite is TDD-derived, with human-readable test names. It includes real-socket
PQ handshakes, rejection tests for missing/classical/revoked credentials, protocol
integration tests against an in-process server, and property tests over arbitrary
bytes for every parser.

A separate live call/response suite (`crates/ircd/tests/commands_e2e.rs`) boots
the real runtime on a TLS listener and drives it with real mutual-TLS clients,
asserting the exact numeric contract for registration, messaging, channels,
modes, queries, oper commands, rehash, and shutdown.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo nextest run --all-features
cargo test --doc --all-features
cargo llvm-cov nextest --all-features --fail-under-lines 80
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
cargo deny check
cargo build --release
```

Tests that need ML-DSA certificates skip with an explicit message when the system
OpenSSL predates ML-DSA. Set `IRCD_REQUIRE_PQ_TESTS=1` to turn that skip into a
failure; the dedicated CI job does so on a toolchain that supports ML-DSA.
The full test suite (166 tests at the time) and a live PQ mutual-TLS session were verified natively
on OpenBSD 8.0/amd64 (packaged Rust 1.98.1 with `--ignore-rust-version`, and a
source-built Rust 1.100.0 without it) and FreeBSD 15.1/amd64 (pinned Rust
1.100.0); see ADR 0004 and [`docs/bsd-rust-1.100.md`](docs/bsd-rust-1.100.md).

## Reproducible builds

`scripts/reproducible-build.sh` builds the release binaries twice from different
source paths and fails unless the outputs are byte-for-byte identical. The
`reproducible` workflow runs this on every `v*` tag; prebuilt release payloads
include a `SHA256SUMS` file. See [`docs/reproducible-builds.md`](docs/reproducible-builds.md)
for the exact normalization and limitations.

## Container image

Multi-architecture images (`linux/amd64`, `linux/arm64`) are built on native
GitHub runners and published to GHCR on release tags as
`ghcr.io/mosaic-software-spa/lattice-ircd:<version>` and `:latest`. The runtime
is `scratch` and server-only: it contains the statically linked musl server
binary, the example configuration, documentation, and the licenses. There is no
shell, package manager, libc, dynamic loader, credential tool, OpenSSL, or
writable `/tmp`, and the image runs as UID/GID 999. The CA private key is never
included. Configuration and certificates are mounted read-only:

```bash
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 6697:6697 \
  -v /etc/lattice-ircd/ircd.toml:/etc/lattice-ircd/ircd.toml:ro \
  -v /etc/lattice-ircd/certs:/etc/lattice-ircd/certs:ro \
  ghcr.io/mosaic-software-spa/lattice-ircd:0.2.0
```

The container starts only when `ircd.toml` exists and validates. Generate all
credentials on the CA host with `lattice-ircd-cert` (from the AUR package or a
source build), then mount only the server certificate, server key, and `ca.pem`.
The example configuration is available inside the image at
`/etc/lattice-ircd/ircd.toml.example`. A separate scratch tools image, built
with `docker build --target tools -t lattice-ircd-tools .`, contains only the
credential tool and a static OpenSSL 4.1.1; run it with a writable CA directory
mounted at `/ca` and `--entrypoint /usr/local/bin/lattice-ircd-cert`.

GHCR creates the package private. Anonymous pulls work only after an
organization owner sets the package visibility to public once in the package
settings; GitHub's REST Packages API has no visibility endpoint:
<https://github.com/orgs/Mosaic-Software-SpA/packages/container/lattice-ircd/settings>.

## Connecting clients

Lattice requires TLS 1.3 with `X25519MLKEM768` and an ML-DSA-65 client
certificate; there is no classical-crypto fallback. See
[`docs/client-access.md`](docs/client-access.md) for direct client
configuration, a loopback TLS bridge for clients that cannot negotiate
post-quantum TLS yet (with a Halloy example), and the security constraints of
that bridge.

## Repository layout

```text
crates/ircd-core   pure protocol and state machine: parser, commands, modes,
                   flood control, authentication, configuration validation
crates/ircd        runtime: TLS policy, listeners, connection actor, config loading
crates/ircd-tls    shared TLS 1.3 / PQ-group / ML-DSA policy
crates/ircd-cert   CA and credential issuance around the system OpenSSL
crates/lattice-client  loopback PQ bridge and automatic renewal
crates/registrar   registration web service and isolated signer
crates/registrar-ui    browser WASM key generation and proof of work
docs/adr           architecture decisions
scripts            operator helpers
```

## Deployment checklist

- Install the hardened systemd unit, the SysV init script, or the OpenBSD or
  FreeBSD rc.d unit from `packaging/`; see `packaging/README.md` for the
  account, file layout, and commands.
- Run as an unprivileged, dedicated user with no shell.
- Keep the IRC server away from `ca-key.pem`. The registration signer may hold
  it on the same host only as a separate, networkless user; otherwise keep it
  offline or on a dedicated signing host/HSM. See `docs/registration.md`.
- Mount certificate material read-only and verify `0600` key permissions.
- Terminate only this server on the TLS port; do not place a TLS-terminating proxy
  in front of it, which would remove the client certificate identity. The web
  registration UI is the one service that *should* sit behind a TLS terminator.
- Set `RUST_LOG=ircd=info,ircd_core=info` (default) and ship logs to a protected
  sink. Do not enable body-level debug logging in production.
- Back up configuration and revocation data; never back up the CA key to an online
  host.
- Monitor `warn` events for handshake failures, revocations, send-queue overflows,
  and flood drops.

## License

MIT OR Apache-2.0. See `LICENSE-MIT` and `LICENSE-APACHE`.

Security reports: see `SECURITY.md`. Do not open a public issue for a
vulnerability.
