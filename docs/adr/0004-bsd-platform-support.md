# ADR 0004 — BSD platform support

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Project owner (defaults accepted)

## Context

The server was developed and packaged on Linux only. The owner asked for
verified native support on OpenBSD first and FreeBSD second. Both systems use
kqueue, have a POSIX userland, and provide the toolchain pieces the workspace
needs, but the TLS provider and credential tool have platform-specific
requirements.

The security invariants are not negotiable: TLS 1.3 only, `X25519MLKEM768` as
the only key-exchange group, mandatory ML-DSA-65 mutual TLS, no session tickets
or 0-RTT, post-handshake revocation before registration, and no `unsafe` code.
A port must not add a classical fallback or a weaker crypto provider.

## Decision

### Platform matrix

Support the existing Linux targets, plus:

- **OpenBSD 8.0 and newer, amd64.**
- **FreeBSD 15.1 and newer, amd64.**

arm64 is not part of this decision; the verification matrix is amd64 only.

### TLS provider

Keep `rustls` with `aws-lc-rs`. No provider change is authorized by this ADR.

AWS-LC lists FreeBSD in its tested matrix but not OpenBSD. `aws-lc-sys` 0.47.0
nonetheless built natively on OpenBSD 8.0/amd64, and the PQ handshake, ML-DSA
certificate verification, classical-group rejection, and revocation tests all
passed. If a future `aws-lc-sys` update breaks OpenBSD, the owner must approve a
patched/vendored AWS-LC or a BSD-specific provider in a separate ADR before the
crypto stack changes. A `ring` fallback is not acceptable because it cannot
provide `X25519MLKEM768` with the pinned policy.

### Toolchain

Keep the workspace `rust-version`/`rust-toolchain.toml` pinned at **1.100.0**.

- FreeBSD 15.1 provides 1.100.0 through the official `rustup-init` FreeBSD
  distribution. The FreeBSD CI job uses that exact toolchain.
- OpenBSD 8.0 packages Rust **1.98.1**, and the OpenBSD ports tree currently
  carries **1.99.1**. The workspace compiled, linked, passed fmt/clippy, and
  passed all 166 tests with 1.98.1 when Cargo's version gate was bypassed with
  `--ignore-rust-version`.
- The exact **1.100.0** toolchain was also built natively on OpenBSD 8.0 from
  `rustc-1.100.0-src` using the OpenBSD 1.99.0 amd64 bootstrap and the OpenBSD
  `lang/rust` patch set. The workspace then built, passed fmt/clippy/doc tests,
  and passed 166/166 tests **without** `--ignore-rust-version`; the release
  server completed a live PQ mutual-TLS session through the rc.d unit. The
  recipe is in [`docs/bsd-rust-1.100.md`](../bsd-rust-1.100.md).
- The OpenBSD compatibility CI job uses the packaged toolchain and
  `--ignore-rust-version` for speed; the exact source-built path is an operator
  option, not a CI requirement. Lowering the project MSRV to 1.98.1 would be a
  separate policy decision.

### Credential tooling and OpenSSL

`ircd-cert` and the PQ test fixtures invoke the system `openssl` binary and
require ML-DSA support (OpenSSL >= 3.5, or 4.x).

- FreeBSD 15.1 base OpenSSL 3.5.9 provides ML-DSA-65 directly.
- OpenBSD's `openssl` package installs OpenSSL 3.5 as `/usr/local/bin/eopenssl35`
  rather than shadowing the base LibreSSL `openssl`. Put a shim first in `PATH`:
  `ln -s /usr/local/bin/eopenssl35 /usr/local/bin/openssl` (or a per-user copy)
  before running `ircd-cert` or the tests. The server itself links no OpenSSL.

### Services and packaging

Provide source-install rc.d units under `packaging/openbsd/` and
`packaging/freebsd/`. They run the server as the unprivileged `ircd` user, log
to syslog, and deliberately expose no signal-based reload; configuration changes
go through the authenticated IRC `REHASH` command.

### CI

Add a separate `bsd` workflow with two compatibility jobs:

- OpenBSD 8.0: packaged Rust 1.98.1, `--ignore-rust-version`, packaged OpenSSL
  with the `eopenssl35` shim. The manually verified source-built 1.100.0 path
  is documented in [`docs/bsd-rust-1.100.md`](../bsd-rust-1.100.md).
- FreeBSD 15.1: official rustup 1.100.0, base OpenSSL 3.5.

Both jobs run fmt, clippy, the workspace tests, doc tests, and a release build
with `IRCD_REQUIRE_PQ_TESTS=1` so a missing ML-DSA implementation cannot silently
skip PQ coverage.

An opt-in third job, `openbsd-exact`, consumes a prebuilt Rust 1.100.0 toolchain
asset referenced by the repository variables `OPENBSD_RUST_TOOLCHAIN_RELEASE`
and `OPENBSD_RUST_TOOLCHAIN_SHA256`; it is skipped when either variable is unset.
It runs the workspace without `--ignore-rust-version`. See
[`docs/bsd-rust-1.100.md`](../bsd-rust-1.100.md).

The FreeBSD job also smoke-tests the rc.d unit: it installs the script under
`/usr/local/etc/rc.d`, validates it with `sh -n`, toggles `ircd_enable` with
`sysrc`, asserts `service ircd rcvar`, and confirms `service ircd status`
reports the stopped daemon. This catches rc.subr syntax and metadata
regressions before the disposable VM is discarded.

## Consequences

- The checked-in source needs no `cfg(target_os)` portability branches; the
  same workspace builds on both BSDs. *(Amended for 0.2.0: TCP keepalive
  tuning in `crates/ircd/src/runtime.rs` is gated with
  `cfg(target_os = "openbsd")`, because OpenBSD has no per-socket keepalive
  interval or retry count. That is the only platform branch.)*
- OpenBSD users must be told about the packaged Rust gap, the optional
  source-built 1.100.0 path, and the OpenSSL shim. Both are documented in
  README, CONTRIBUTING, packaging/README, and the CI job.
- The BSD jobs add CI time and depend on the third-party `vmactions` images.
  They are pinned by commit SHA like the rest of the workflows.
- A copy-ready OpenBSD ports skeleton lives in
  `packaging/openbsd-ports/net/lattice-ircd/`. It passes
  `--ignore-rust-version` until `lang/rust` reaches 1.100.0 and takes its
  `distinfo` from the release asset with `make makesum`.
- A future AWS-LC, rustls, or OpenSSL upgrade must re-run the BSD matrix; a
  regression is evidence for a new ADR, not a reason to weaken an invariant.

## Alternatives considered

- **Verify only through cross-compilation.** Rejected: it would not prove the
  C/asm build, native linking, kqueue runtime, service scripts, or a real
  post-quantum handshake.
- **Use `ring` on BSD.** Rejected: no `X25519MLKEM768`, so it violates the
  locked TLS policy.
- **Use an OpenSSL-backed rustls provider on OpenBSD.** Deferred: it is a larger
  provider and lifetime change, and the existing AWS-LC stack works as tested.
- **Declare OpenBSD unsupported.** Rejected: the requested platform builds and
  passes the full matrix with both the packaged toolchain and a source-built
  1.100.0 toolchain.
- **Lower the workspace MSRV to 1.98.1.** Deferred to a separate policy
  decision; the current pin is intentional and FreeBSD can satisfy it.
