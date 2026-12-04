# Security policy

## Reporting a vulnerability

Do **not** open a public issue for a vulnerability. Use the private advisory
form or an OpenPGP-encrypted email:

- private advisory:
  <https://github.com/Mosaic-Software-SpA/lattice-ircd/security/advisories/new>
- encrypted email instructions:
  [`docs/security/reporting.md`](docs/security/reporting.md)
- current primary key fingerprint:
  `C955 8BA1 A9A3 33C5 ECE0  6D98 5335 F9AC 431B C24B`
  (`5335F9AC431BC24B`)

The full public key bundle is `docs/security/cassidy-marble.asc`. It contains
historical keys; verify the full fingerprint before encrypting. Include the
affected version/commit, impact, reproduction, and platform details described in
the reporting guide. You should receive an acknowledgement and a triage
decision. Please allow time for a fix and coordinated disclosure before
publishing details.

## Supported versions

The project is pre-1.0; only the current `main` branch is supported. Security
fixes are not backported.

## Threat model

The server protects:

- **Confidentiality and integrity of the transport** — TLS 1.3 with
  `X25519MLKEM768`, so recorded traffic resists both classical and quantum
  cryptanalysis of the key exchange.
- **Server authenticity** — clients validate an ML-DSA-65 server certificate
  against the configured CA and the expected server name.
- **Client authenticity** — every client presents an ML-DSA-65 certificate
  signed by the configured client CA. There is no anonymous TLS path.
- **Revocation** — certificates whose SHA-256 fingerprints appear in the
  configured denylist are refused after the handshake and before registration.
- **Credential handling** — operator passwords are Argon2id PHC hashes;
  verification is constant-time; `PASS`/`OPER` buffers are zeroized and never
  logged. Message bodies are not logged at the default level.
- **Availability under abuse** — per-connection flood token bucket, send-queue
  byte cap, per-IP connection cap, registration/PING/handshake timeouts, and
  bounded parser/state limits.

Out of scope:

- A compromised client device or a stolen client private key. Revoke the
  certificate and issue a new one.
- A compromised CA private key. Rotate the CA, reissue all credentials, and
  update every server and client trust store.
- Side channels in the host OS, hypervisor, or hardware.
- Denial of service below the IRC layer (for example, link saturation).
- An operator deliberately weakening the configuration. Review configuration
  changes like code.

## Dependency advisories

Every change runs `cargo deny check` in CI, which includes the RustSec advisory
database. The most recent full review is
[`docs/security/dependency-audit-2026-12-04.md`](docs/security/dependency-audit-2026-12-04.md):
the resolved graph had no known advisories, no yanked or unmaintained crates,
and every direct dependency was at its latest stable release. Treat that report
as a point-in-time review and repeat it whenever the lockfile changes.

## Security design notes

- **No downgrade path.** The crypto provider is constructed with exactly one
  key-exchange group; a classical-only client cannot negotiate. TLS 1.3 is the
  only enabled protocol version.
- **No resumption or early data.** Session tickets and 0-RTT are disabled, so
  every connection performs a fresh post-quantum handshake and cannot replay
  early application data.
- **Fail-closed configuration.** Serde rejects unknown fields; validation
  refuses TLS listeners without complete material, plaintext listeners without
  the explicit opt-in, malformed revocation fingerprints, and non-Argon2id
  operator hashes. No listener binds until the whole file validates.
- **No `unsafe`.** The workspace forbids unsafe code, and non-test code forbids
  panicking APIs. Untrusted parsing is additionally property-tested against
  arbitrary octets.
- **Deliberate exclusions.** Server links, services, ident, reverse DNS, and
  IRCv3 remain out of scope because they add authentication and trust surfaces
  that cannot be reviewed to the same standard within this project.

## Deployment guidance

- Run as a dedicated unprivileged user; drop all capabilities.
- Keep the CA private key offline. The server needs the CA certificate only for
  verifying clients, not the CA key.
- Use short-lived, per-device client certificates (90 days by default).
- Protect private keys with `0600` ownership and a read-only mount.
- Do not terminate TLS in a proxy: it would remove the client-certificate
  identity that the server relies on.
- Monitor and alert on handshake failures, revocation events, send-queue
  overflow, and flood drops.
- Keep Rust, `rustls`, `aws-lc-rs`, and OpenSSL patched; run `cargo deny check`
  and the rest of the gauntlet in CI.
