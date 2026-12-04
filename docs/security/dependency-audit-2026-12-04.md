# Dependency audit — 2026-12-04

Scope: the workspace at the dependency refresh recorded in `Cargo.lock`, all
transitive crates, and the direct dependency versions listed below.

## Method

- `cargo update` refreshed semver-compatible transitive crates.
- `cargo search <crate> --limit 1` compared every direct dependency with the
  latest stable release on crates.io.
- `cargo deny check advisories` queried the RustSec advisory database.
- An OSV `querybatch` covered every resolved registry crate (name + exact
  version), which aggregates RustSec and GitHub-reviewed advisories.
- `cargo deny check` (all checks) and `cargo tree -d` were reviewed for
  advisories, yanked/unmaintained crates, bans, licenses, and duplicates.

## Result

**No known open security advisories affected any resolved dependency at the time
of the audit.** RustSec returned `advisories ok`; OSV returned an empty result
set for the full graph. No yanked or unmaintained crates were reported.

`cargo update` changed only two transitive build-time crates:

| Crate | Before | After |
| --- | --- | --- |
| `cc` | 1.12.0 | 1.13.0 |
| `find-msvc-tools` | 0.1.16 | 0.1.17 |

## Direct dependency freshness

All direct dependencies are at the latest stable release on crates.io as of
2026-12-04.

| Crate | Version | Notes |
| --- | --- | --- |
| anyhow | 1.0.105 | latest stable |
| argon2 | 0.6.0 | latest stable; Argon2id cost floor enforced at config load |
| clap | 4.6.10 | latest stable |
| proptest | 1.12.0 | dev dependency, latest stable |
| rpassword | 7.5.5 | latest stable |
| rustls | 0.23.48 | latest **stable**; 0.24.0-dev.3 is a pre-release and is not used |
| rustls-pki-types | 1.16.0 | latest stable |
| serde | 1.0.229 | latest stable |
| sha2 | 0.11.3 | latest stable |
| tempfile | 3.27.0 | dev dependency, latest stable |
| thiserror | 2.0.21 | latest stable |
| tokio | 1.54.1 | latest stable |
| tokio-rustls | 0.26.6 | latest stable |
| toml | 1.2.3 | latest stable |
| tracing | 0.1.44 | latest stable |
| tracing-subscriber | 0.3.23 | latest stable |
| zeroize | 1.9.2 | latest stable |

The Rust toolchain remains pinned to stable 1.100.0; `rustup check` reported no
stable update. CI pins OpenSSL to 4.1.1 for the PQ certificate tests.

## Exposure analysis

- **TLS and certificate validation** (`rustls`, `aws-lc-rs`, `rustls-webpki`):
  network-facing, and therefore the highest-value dependency surface. No open
  advisories. The attack surface is deliberately narrow: TLS 1.3 only, one
  key-exchange group, no session tickets, no 0-RTT, mandatory client
  certificates, and a handshake deadline. `aws-lc-rs` includes C code from
  AWS-LC; advisories there would be relevant and are covered by the RustSec/OSV
  checks and `cargo deny` in CI.
- **Credential handling** (`argon2`, `password-hash`, `zeroize`): no open
  advisories. The server enforces Argon2id and a minimum cost parameter set, and
  scrubs parsed messages and operator passwords on drop.
- **Configuration and CLI** (`serde`, `toml`, `clap`): processed only by the
  operator at startup/reload; unknown configuration fields are rejected. Not
  exposed to remote clients.
- **Runtime and logging** (`tokio`, `tracing`, `tracing-subscriber`): no open
  advisories. Logging never includes message bodies or credentials at default
  level.
- **OpenSSL**: not linked into the server. `lattice-ircd-cert` shells out to the
  system OpenSSL for issuance, so OpenSSL advisories affect credential
  operations, not the running daemon. Track OpenSSL 4.x security releases and
  keep the CLI patched.

`cargo tree -d` shows two `syn` versions (2.x for `tracing-attributes`/
`zeroize_derive`, 3.x for `clap`/`serde`/`thiserror`). Both are build-time
proc-macro dependencies; neither is linked into the server. This is harmless
version skew from upstream requirements.

## Residual risk

Advisory databases cover known, published issues; they cannot prove the absence
of unknown defects. This audit is a point-in-time review, not a full code audit
of every dependency. `cargo deny check` runs in CI and the audit should be
repeated for every release and whenever the lockfile changes. A future PR that
introduces a new dependency must include its own review and pass the same gates.

## Reproduce

```bash
cargo update
cargo deny check advisories
cargo metadata --format-version 1 --locked \
  | jq '{queries: [.packages[] | select(.source != null)
        | {package: {name: .name, ecosystem: "crates.io"}, version: .version}]}' \
  > /tmp/osv-queries.json
curl -fsS -X POST https://api.osv.dev/v1/querybatch \
  -H 'Content-Type: application/json' -d @/tmp/osv-queries.json \
  > /tmp/osv-results.json
jq -s '.[0].queries as $q | .[1].results as $r
  | [range(0; ($q|length)) | select(($r[.].vulns // []) | length > 0)
     | {package: $q[.].package.name, version: $q[.].version,
        vulns: [$r[.].vulns[].id]}]' \
  /tmp/osv-queries.json /tmp/osv-results.json
```
