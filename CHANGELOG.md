# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-27

### Changed

- All dependencies are at their latest release, including `rusqlite` 0.44
  (SQLite 3.55.0) and `rpassword` 8. See
  `docs/security/dependency-audit-2026-12-27.md`.
- `RUST_LOG` accepts a comma-separated list of `level`, `target` and
  `target=level`. Span and field filters (`target[span]=level`) are no longer
  supported and select the default filter.

### Removed

- The `hex` dependency and the regular-expression packages behind the
  `env-filter` feature of `tracing-subscriber`, plus dependency entries that
  nothing used.

### Fixed

- An empty `RUST_LOG` selects the default filter; it used to silence every
  message, errors included. Stray spaces and commas are ignored.

## [0.2.0] - 2026-12-07

### Added

- Public certificate registration: a WASM browser form generates an ML-DSA-65
  keypair locally, solves a SHA-256 proof of work, and proves possession of the
  key. The private key never reaches the server.
- `lattice-registrar` and `lattice-signer`: a loopback-only web service with no
  CA key, talking to a networkless signer over a Unix socket. The signer owns
  the CA, account database, one-time challenges, a global daily cap, and renewal
  intervals.
- `lattice-client`: a loopback plaintext-to-PQ-mTLS bridge with automatic
  certificate renewal, CA pinning, atomic certificate replacement, key
  permission checks, and a hard refusal of non-loopback listeners.
- `ircd-tls`: shared TLS 1.3 / `X25519MLKEM768` / ML-DSA policy used by the
  server and the bridge.
- `ircd-cert sign-public-key`: issue a client certificate for an externally
  generated ML-DSA-65 public key without creating a private key.
- Registration API under `/register`: `/api/challenge`, `/api/register`, `/api/renew/challenge`,
  `/api/renew`, `/api/config`, and `/healthz`, with strict JSON, body caps,
  salted per-IP/per-subnet/global limits, a terms version, and no-store API
  responses.
- OpenBSD rc.d, systemd, and SysV init units for the signer and registrar,
  plus a tmpfiles.d entry for the shared socket directory.
- `docs/registration.md` and ADR 0005 covering browser key generation, CA
  custody, bot resistance, privacy, deployment, and separate-signing-host
  guidance.
- CI: wasm-target clippy, `wasm-pack` build, and a Node/OpenSSL smoke test for
  browser keygen, signing, SPKI export, and proof of work.

- Session takeover by client certificate (ADR 0006): registering with a
  certificate that already owns a session replaces the stale session, and
  TCP keepalive detects dead peers sooner.
- `lattice-client`: optional `local_password`. When set, a local IRC client
  must send it as `PASS` before the bridge opens an upstream connection; the
  bridge warns at start-up when it is unset.
- `lattice-ircd --healthcheck`: exits 0 only when every configured listener
  accepts a connection; the container `HEALTHCHECK` uses it.
- The signer deletes portal accounts and certificate records 30 days after
  expiry and abandoned registrations after an hour, as the acceptable use
  policy promises. Revoked and imported accounts are kept.
- `packaging/sysusers/lattice-registrar.conf` for the signer and web accounts.
- `scripts/check-version-bump.sh` and `scripts/check-aur-checksums.sh`, both
  run in CI.

### Changed

- `REHASH` now reloads the TLS certificate, key and client CA, and immediately
  disconnects sessions whose certificate is on the reloaded denylist. A reload
  that fails keeps the previous configuration.
- `RESTART` ends the process with a failure status so a supervisor with
  `Restart=on-failure` starts it again; `DIE` still exits 0. A failed server
  actor also exits non-zero.
- `lattice-signer revoke` denylists every unexpired certificate of the account
  (not only the latest), prints each fingerprint, writes the denylist before
  marking the account, and can be re-run after a failure.
- A new challenge for an account replaces its oldest outstanding one instead
  of being refused once five are pending.
- `PONG` replies are `PONG <server> <token>` (previously the reverse).
- `NICK`, `WHOIS` and `WHOWAS` without a parameter reply 431; `AWAY :` clears
  the away state (305); a nick change that differs only in case is applied;
  `MODE -l` takes no argument; `WHO` reports the server name; a user's quit
  text is prefixed `Quit: `; `STATUSMSG` is no longer advertised.
- `NAMES`, `WHO`, `TRACE` and `LIST` no longer reveal secret or private
  channels, their members, or invisible users to outsiders.
- Anonymous (`+a`) channels hide the actor of JOIN, PART, TOPIC, KICK and
  MODE and never relay QUIT or NICK.
- Ban, exception and invite masks are stored in canonical `nick!user@host`
  form and match case-insensitively. `INVITE` overrides `+i` or a ban only
  when sent by a channel operator.
- `MODE` errors are reported instead of ignored: 472 for an unknown channel
  mode, 441/401 for a target that is not in the channel or does not exist, 467
  when a key is already set, 478 for a full mask list and 461 for a missing
  argument. A user `MODE` reply lists only what changed, and `CHANMODES` in 005
  matches the modes the server accepts.
- `NAMES` replies (353) separate the channel symbol from the channel name, so
  clients can read the user list. Error and end-of-list replies carry the text
  RFC 2812 specifies, `TRACE` lines are labelled, and 221 starts with `+`.
- Input quoted in an error reply can no longer shift the fields after it, and an
  IPv6 host that starts with a colon is sent as `0::1`. Replies never contain
  CR, LF or NUL, even from the MOTD or the configuration.
- `INVITE` refuses an invalid channel name (403).
- The server name must be a well-formed host name (no empty label, no label
  that starts or ends with a hyphen).
- The server refuses to start without a `[[listen]]` section, and
  `--healthcheck` fails for such a configuration.
- A secret or private channel answers outsiders like one that does not exist.
- Comma lists in `JOIN`, `PART`, `NAMES` and `WHOIS` are capped; the first
  dropped entry is reported with 407.
- `OPER` reports a host mismatch (491) only after a correct password, so
  operator names cannot be probed.
- On shutdown every client is sent `ERROR :Server shutting down`, and the
  process waits up to two seconds for each stage of closing connections.
- Certificate serial numbers are random. Issuance no longer uses `ca.srl`, so
  parallel runs cannot fail or reuse a number.
- Account names that differ only in case can no longer be registered
  separately.
- The registration web service handles at most 128 requests at once and
  abandons one after 45 seconds.
- FreeBSD: `ircd_config` in `rc.conf` selects the configuration file.
- Releases: one job creates the draft, publishing also waits for the
  reproducible-build check, and CI verifies the FreeBSD `rustup-init` download.
- One `MODE` line applies at most 12 changes; changes that alter nothing are
  not broadcast.
- Configuration: `[access] allow = []` and non-finite `[flood]` values are
  refused at load time.
- `lattice-client` refuses a configuration directory that other users can
  access instead of changing its permissions, validates the server host and
  registrar before writing an imported credential, never follows HTTP
  redirects during renewal, and keeps running after a failed `accept`.
- `ircd-cert` removes the key it generated when issuance fails, so the
  command can be retried.
- CI: the version check compares the actual workspace version, requires a
  matching changelog section and skips Dependabot; the wasm job cross-checks
  the browser signature with OpenSSL; Docker pull-request builds no longer
  hold a registry write token; manual release runs must start from the tag.
- The manual loopback bridge is now the documented fallback; `lattice-client`
  is the recommended client for long-lived sessions.
- The registration signer calls the `ircd-cert` library directly instead of
  resolving a tool from `PATH`.
- The workspace is now 0.2.0; path-dependency versions are synchronized.

- Channel names must be valid UTF-8 (403 otherwise). Names that differed only in
  undecodable bytes used to be the same channel.
- `lattice-signer import-account` refuses a revoked account unless the new
  `allow_revoked_import` setting is on; it used to make it active again.
- `lattice-client import` refuses a certificate that the given CA did not sign,
  and `--force` keeps the existing `local_password`.
- `ircd-cert`: a validity of zero days, a CA name longer than 64 characters or
  containing `+`, a `DNS:` name with a colon and an `IP:` value that is not an
  address are refused.
- `lattice-client`: an IPv6 server must be written `[address]:port`; a registrar
  URL with a query, a fragment, a missing host or a bad port is refused; empty
  or relative `XDG_CONFIG_HOME`, `HOME` and `APPDATA` values are ignored; and
  `import` needs `--force` to replace an existing `client.toml`.

### Security

- The web process holds no CA key and binds loopback only; the signer has no
  network listener. The signer re-validates every proof and account rule.
- IP addresses are stored only as salted hashes for rate limiting.
- The client pins the CA across renewals and refuses unsolicited CA rotation.
- The web socket directory is group read/execute, not group write.
- The TLS stack verifies and loads ML-DSA-65 credentials only. A classical or
  ML-DSA-44/87 certificate from the trusted CA is refused during the
  handshake, and a non-ML-DSA-65 key is refused at load time.
- `lattice-client` verifies that a renewed certificate is signed by the pinned
  CA before replacing the working one.
- Revocation is checked for every certificate a client presents, not only its
  own.
- Connection events use a bounded queue, so a flooding peer is throttled
  instead of growing server memory. Unfinished TLS handshakes are capped per
  address and overall.
- A caller over its own registration rate limit can no longer consume the
  shared global budget; rejected attempts change no counter.
- Concurrent renewals for one account issue exactly one certificate.
- Nickname history, nickname reservations and operator-failure records are
  bounded and expire. Operator lockout is keyed by certificate, not nickname.
- The registration timeout runs from connection time and cannot be extended
  by sending commands.
- Lines containing an embedded CR or LF are rejected instead of relayed.
- The registrar uses the last `X-Forwarded-For` entry (the one the trusted
  proxy appended) and caches signer health for five seconds.

- An IPv4 client that reaches an IPv6 socket (`::ffff:a.b.c.d`) is treated as
  its IPv4 address. Bans and operator host masks now match it on a `::`
  listener, and the registrar no longer counts all such clients as one subnet.
- A `+` in a CA name can no longer add a second field to the CA subject.
- `ircd-cert` does not write through a dangling symlink.
- The signer socket protocol rejects unknown fields in health messages, and the
  web service checks that a returned fingerprint is hexadecimal.

### Fixed

- A failed `ircd-cert init-ca` removes the key it created, so it can be retried.
- `lattice-client run` logs the warning about a missing `local_password`.
- `lattice-client` refuses a renewed certificate that the TLS stack could not
  load, and an account named `ca`, whose certificate would replace the CA's.
- OpenBSD build with `-D warnings`: keepalive constants unused on that
  platform are no longer compiled there.
- AUR recipes pin the current checksum of `lattice-ircd.service`.
- The SysV registrar script no longer takes ownership of the signer's socket
  directory; the SysV and OpenBSD signer scripts create it at start.
- `signer.example.toml` documented mode `2770` for the socket directory, which
  the signer refuses; it is `2750`.

## [0.1.4] - 2026-12-06

Not tagged separately; these fixes are released as part of 0.2.0.

### Fixed

- The `aur-bin` workflow builds the `lattice-ircd-bin` package from the
  just-built local payload while the GitHub Release is still a draft. Draft
  asset URLs are not publicly downloadable, so `updpkgsums` and `makepkg`
  previously failed with HTTP 404.
- The checked-in AUR recipes match the published 0.1.3 release: the
  `lattice-ircd` source tarball checksum and the `lattice-ircd-bin` x86_64
  payload checksum.

## [0.1.3] - 2026-12-06

### Fixed

- Release automation now uploads assets to a draft GitHub Release and publishes
  the release only after verifying that both architecture payloads and the
  source tarball are attached. GitHub immutable releases reject assets added
  after publication, so the previous create-then-upload sequence failed.
- The source tarball is generated from the release tag instead of the
  checked-out branch, so a manually dispatched release still ships the exact
  tagged source.

## [0.1.2] - 2026-12-04

### Added

- Native OpenBSD 8.0/amd64 and FreeBSD 15.1/amd64 support. Both platforms were
  verified with release builds, all 166 tests (including real PQ TLS), ML-DSA
  credential issuance, a live `X25519MLKEM768` mutual-TLS session, revocation,
  and graceful shutdown.
- OpenBSD and FreeBSD rc.d service definitions under `packaging/`, with install
  guidance for the account, configuration, certificate, and syslog layouts.
- BSD compatibility CI jobs: OpenBSD 8.0 with the packaged Rust toolchain and
  FreeBSD 15.1 with the pinned Rust 1.100.0 toolchain.
- An opt-in `openbsd-exact` CI job that consumes a prebuilt Rust 1.100.0
  toolchain release asset (configured by repository variables) and builds and
  tests the workspace without `--ignore-rust-version`.
- A copy-ready OpenBSD ports skeleton under
  `packaging/openbsd-ports/net/lattice-ircd/`: a `devel/cargo` recipe, the
  `lattice_ircd` rc.d service, the `_lattice_ircd` account, and the ML-DSA
  `security/openssl/3.5` runtime dependency. It is not submitted and gains its
  `distinfo` at release time.
- A FreeBSD rc.d smoke test in the BSD workflow that checks the script with
  `sh -n`, toggles `ircd_enable` through `sysrc`, asserts `service ircd rcvar`,
  and confirms `service ircd status` reports the stopped daemon.
- `docs/adr/0004-bsd-platform-support.md`, covering the supported BSD matrix,
  the `aws-lc-rs`/OpenSSL requirements, and the OpenBSD toolchain gap.
- `docs/bsd-rust-1.100.md`, the verified OpenBSD 8.0 recipe for building the
  pinned Rust 1.100.0 toolchain from source with the OpenBSD 1.99.0 bootstrap;
  the workspace then built and passed all 166 tests without
  `--ignore-rust-version`.

### Changed

- OpenBSD ships ML-DSA OpenSSL as `/usr/local/bin/eopenssl35`; the documentation
  now describes the `openssl` shim required by `ircd-cert` and the PQ fixtures.
- The README and contribution guide document the BSD build and test paths.

### Fixed

- Service logs no longer contain ANSI escape sequences when stdout or stderr is
  not a terminal, so OpenBSD/FreeBSD syslog and systemd journals stay readable.

### Notes

- OpenBSD 8.0 packages Rust 1.98.1 and the ports tree carries 1.99.1. The
  exact 1.100.0 toolchain was built from source on OpenBSD 8.0 and verified;
  the fast OpenBSD CI job still uses the packaged toolchain with
  `--ignore-rust-version`. FreeBSD uses the exact 1.100.0 release.

## [0.1.1] - 2026-12-04

### Added

- Private security reporting guidance with the maintainer's OpenPGP key and
  fingerprint-based encryption instructions (`docs/security/reporting.md`).
- GitHub issue forms, Dependabot configuration, and repository setup commands
  for secure settings, branch protection, and release-tag protection.
- `scripts/reproducible-build.sh` and the `reproducible` workflow: two isolated
  release builds are compared byte for byte.
- A `lattice-ircd-bin` AUR package and `aur-bin` GitHub workflow that builds and
  tests release binaries on a tag, publishes the prebuilt payload, and runs
  `makepkg` for the binary package.
- A dated dependency security audit under `docs/security/`; the resolved graph
  had no known advisories and all direct dependencies are at their latest stable
  versions.
- Hardened systemd and SysV init service definitions under `packaging/`, with
  installation and deployment guidance.
- AUR packaging for the Lattice name under `packaging/aur/lattice-ircd/`,
  including a hardened unit, sysusers account, install message, and build notes.
  Validated with `makepkg` and `namcap`.
- A live end-to-end call/response suite that boots the real TLS listener and
  covers registration, messaging, channels, modes, queries, operator commands,
  rehash, and shutdown with real post-quantum mutual-TLS clients.

### Changed

- The project is named **Lattice**. Distribution packages install
  `lattice-ircd` and `lattice-ircd-cert`; the Cargo workspace and source
  targets remain `ircd`/`ircd-cert`.

### Fixed

- The `aur-bin` workflow no longer fails in the Arch container on git's dubious
  ownership check; `gh release` commands now pass `--repo` and do not depend on
  local git discovery.
- Refreshed the lockfile to the latest semver-compatible transitive crates
  (`cc` 1.13.0, `find-msvc-tools` 0.1.17).
- Replies queued immediately before a fail-closed disconnect (for example
  `464` after a wrong server password) are now flushed before the socket closes.

## [0.1.0] - 2026-12-03

### Added

- TLS 1.3-only listener with `X25519MLKEM768` as the sole key-exchange group.
- Mandatory ML-DSA-65 mutual TLS authenticated against a configured client CA.
- Post-handshake, pre-registration certificate revocation by SHA-256 fingerprint,
  with inline and file-based lists reloadable via `REHASH`.
- `ircd-cert` tool for ML-DSA CA creation, server/client issuance, inspection,
  fingerprints, and Argon2id operator password hashing.
- RFC 1459/2812/2811 IRC implementation: registration and welcome burst,
  messaging, channels and modes, queries, and the operator surface.
- Argon2id operator authentication with host masks and failed-attempt throttling.
- Flood control, send-queue caps, per-IP connection caps, and registration,
  PING, and handshake timeouts.
- Fail-closed TOML configuration with unknown-field rejection.
- Property-based tests over arbitrary input for the parser, serialiser, mask
  matcher, validators, and case folding.
- Real-socket integration tests proving acceptance of PQ mutual TLS and
  rejection of anonymous, classical-only, and revoked clients.
