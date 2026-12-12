# Dependency and advisory review — 2026-12-07

This review covers the 0.2.0 workspace, which adds the registration portal,
isolated signer, automatic-renewal client, and browser WASM UI. It is a
point-in-time record; rerun the commands whenever the lockfile changes.

## Commands run

```sh
cargo deny check
cargo tree -d
cargo search <crate>
cargo info <crate>
```

`cargo deny check` reported:

```text
advisories ok, bans ok, licenses ok, sources ok
```

No RustSec advisory, yanked crate, unknown source, or disallowed license was
reported. `multiple-versions = "warn"` remains a warning; the duplicate
`windows-sys` entries come from Windows-only paths in `tokio` and `clap` and do
not affect the Linux/BSD builds.

## New direct dependencies

| Crate | Version | Used by | Notes |
| --- | --- | --- | --- |
| `ml-dsa` | 0.1.2 | client, registrar, UI | RustCrypto FIPS 204 implementation; seed-format PKCS#8, SPKI, deterministic signing; MSRV 1.87 |
| `pkcs8` | 0.11.0 | client, registrar, UI | PEM feature enabled for SPKI/PKCS#8 export; same RustCrypto formats stack |
| `axum` | 0.8.9 | registrar | HTTP routing only; TLS is terminated externally |
| `rusqlite` (`bundled`) | 0.43.0 | registrar | Bundles SQLite, so no system SQLite version skew; database files are mode `0600` in `0700` directories |
| `ureq` | 3.6.0 | client | Rustls + webpki roots for the HTTPS renewal API; global and connect timeouts set |
| `x509-parser` | 0.18.1 | client, registrar | Parses certificate CN, expiry, SPKI, EKU, and algorithm OIDs; no signature verification is delegated to it |
| `wasm-bindgen` | 0.2.130 | UI | Browser bindings; UI is built with `wasm-pack 0.15.x` |
| `getrandom` | 0.4.3 | registrar, UI | Server nonces; the UI uses `crypto.getRandomValues` for the seed, so no WASM ambient-entropy backend is needed |
| `rcgen` | 0.14.12 | client dev only | Generates the self-signed TLS certificate for the renewal integration test |
| `tower` | 0.5.3 | registrar dev only | `ServiceExt::oneshot` for HTTP handler tests |

The existing crypto/TLS stack remains `rustls 0.23.48` with the `aws-lc-rs`
provider. No OpenSSL is linked into the server or bridge; OpenSSL is used only
by `ircd-cert` for X.509 generation and by the signer to verify an imported
administrator certificate.

## Relevant security posture

- **No new parsing of untrusted cryptographic material outside audited
  libraries.** The browser export is parsed by `ml-dsa`; certificates are parsed
  by `x509-parser`; JSON is parsed by `serde` with `deny_unknown_fields` and
  body caps.
- **No private keys leave the browser.** The WASM module derives keys from a
  caller-supplied 32-byte seed, exports SPKI/PKCS#8, and signs; the server only
  verifies.
- **SQLite is bundled** to avoid a distro-dependent library and to keep
  `cargo deny`/reproducible builds meaningful. SQL uses bound parameters; no
  string-built queries.
- **ureq uses webpki roots and refuses plaintext registrar URLs** in
  `ClientConfig::validate`. The renewal path also validates the configuration
  before making a request.
- **OpenSSL 4/3.5 requirement** remains only for X.509 issuance and import
  verification. The registration signer calls the `ircd-cert` library directly,
  so it cannot be redirected by a `PATH` entry.

## Known residual concerns

- `rusqlite`/bundled SQLite is C code outside the Rust `unsafe_code` lint.
  It is a widely used database engine but expands the memory-safety surface.
  The account database contains public keys and metadata, never private keys.
- `axum`, `hyper`, and `tokio` are a large HTTP surface. The web service binds
  loopback, is body-capped, has no uploads, and is expected to sit behind a TLS
  terminator.
- Bot resistance is best-effort. Proof of work, rate limits, a signer-enforced
  global cap, and revocation reduce abuse but do not make it impossible.
- The default deployment keeps the CA key on the same host as the web service.
  The signer has no network listener and a separate user, but host root
  compromise remains out of scope; use a separate signing host or HSM for
  high-assurance deployments.

## Re-run

```sh
cargo update --dry-run
cargo deny check
cargo tree -d
cargo test --workspace --all-features
```
