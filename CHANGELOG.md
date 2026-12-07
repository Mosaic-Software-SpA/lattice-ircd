# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.4] - 2026-12-06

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

### Fixed

- The `aur-bin` workflow no longer fails in the Arch container on git's dubious
  ownership check; `gh release` commands now pass `--repo` and do not depend on
  local git discovery.

## [Unreleased]

### Changed

- The project is named **Lattice**. Distribution packages install
  `lattice-ircd` and `lattice-ircd-cert`; the Cargo workspace and source
  targets remain `ircd`/`ircd-cert`.

### Added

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

### Fixed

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
