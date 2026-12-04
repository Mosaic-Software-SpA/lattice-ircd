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
- Run the full gauntlet from `AGENTS.md` before asking for review. Paste the
  commands and their results into the pull request description.
- Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
- Update the README and `ircd.example.toml` when configuration changes.
- Add an ADR under `docs/adr/` for load-bearing decisions (crypto, trust model,
  scope, new dependencies).

## Review criteria

- Does the change preserve every invariant in `AGENTS.md`?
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
