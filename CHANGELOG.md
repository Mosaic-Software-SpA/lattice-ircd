# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
