# Contributing

## Setup

1. Install the pinned toolchain: `rustup toolchain install 1.100.0`.
2. Install the test tools:
   ```bash
   cargo install cargo-nextest cargo-llvm-cov cargo-deny
   ```
3. Install OpenSSL ≥ 3.5 or 4.x with ML-DSA support. The `ircd-cert` binary and
   the post-quantum test fixtures call the system `openssl`.
4. Build: `cargo build --all-features`.

## Workflow

- One concern per change. Security-relevant behaviour changes need a test that
  fails before the change and passes after it.
- Test names are sentences: `a_connection_without_a_client_certificate_is_rejected`,
  not `test_tls`.
- Wire-level behaviour belongs in `crates/ircd/tests/commands_e2e.rs`, which
  boots the real server on a TLS listener and asserts the numeric contract with
  real clients. Use the `support` harness rather than ad-hoc sockets.
- Run the full gauntlet before asking for review, in this order, and paste the
  commands and their results into the pull request description:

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
- Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
- Update the README and `ircd.example.toml` when configuration changes.
- Add an ADR under `docs/adr/` for load-bearing decisions (crypto, trust model,
  scope, new dependencies).

## Non-negotiable security invariants

1. TLS 1.3 only; `X25519MLKEM768` is the only key-exchange group.
2. Client certificates are mandatory; there is no anonymous TLS path.
3. TLS session tickets and 0-RTT stay disabled.
4. Revocation is checked after the handshake and before registration.
5. No plaintext listener without `[tls] allow_insecure_plaintext = true`.
6. No `unsafe`; no `unwrap`/`expect`/`panic` outside tests.
7. Never log credentials, private keys, or message bodies.
8. Configuration rejects unknown fields and unsafe combinations at load time.
9. Protocol limits are enforced before allocation.
10. Operator credentials are Argon2id only, with the cost-parameter floor.

## Review criteria

- Does the change preserve every invariant above?
- Is the failure mode fail-closed? A missing file, malformed value, or network
  error must not silently disable a control.
- Are untrusted inputs bounded before allocation?
- Are errors actionable without leaking secrets?
- Is the change covered by tests that would fail if the security property were
  removed?

## Certificate and test material

Never commit `ca-key.pem`, `server-key.pem`, client keys, issued certificates, or
temporary fixtures. `dev-certs/` and `.tmp-cert-test/` are ignored for this
reason. Tests generate ephemeral material in `tempfile` directories.

## Versioning

The project is pre-1.0. Bump the workspace version in `Cargo.toml` for every
released change and add a matching `CHANGELOG.md` entry. The workspace license is
`MIT OR Apache-2.0`; contributions are accepted under those terms.
