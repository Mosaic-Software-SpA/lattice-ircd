# ADR 0001 — Rust, rustls, and post-quantum mutual TLS

- **Status:** Accepted
- **Date:** 2026-12-03
- **Deciders:** Project owner (all defaults accepted)

## Context

The server must resist both classical and quantum adversaries. Recorded traffic
must not be decryptable by a future quantum computer, and the server must not be
impersonated by a quantum-capable attacker. The platform must also be memory-safe
and auditable for a small team.

At the time of writing, rustls 0.23 with the aws-lc-rs provider supports TLS 1.3,
the hybrid `X25519MLKEM768` group, and ML-DSA certificate verification. OpenSSL
4.x can issue ML-DSA-65 keys and certificates.

## Decision

1. Implement the server in Rust, pinned to stable 1.100.0, edition 2024.
2. Use `rustls` with the `aws-lc-rs` provider for all TLS.
3. Restrict the provider's `kx_groups` to exactly `X25519MLKEM768`; enable only
   TLS 1.3. A client that offers only classical groups fails the handshake.
4. Require mutual TLS with an ML-DSA-65 client certificate signed by the
   configured client CA. There is no anonymous client path.
5. Serve an ML-DSA-65 server certificate; clients validate the SAN against the
   server name.
6. Disable TLS 1.3 session tickets and 0-RTT early data. Every connection
   performs a fresh handshake, eliminating resumption and replay surfaces.
7. Generate credentials with `ircd-cert`, a thin wrapper around the system
   OpenSSL 4.x using argument arrays. The server links no OpenSSL.

## Consequences

- Clients must support TLS 1.3, `X25519MLKEM768`, and ML-DSA-65 verification.
  Mainstream browsers and IRC clients do not, so this is not a general-purpose
  public IRC server; it is a closed, credentialed network.
- Handshakes are more expensive than classical TLS and cannot be resumed. The
  cost is accepted for forward secrecy against quantum adversaries.
- Operators need OpenSSL ≥ 3.5/4.x to issue credentials, but the server host
  does not need OpenSSL installed.
- ML-DSA certificate sizes are larger; the 512-byte IRC frame limit is unaffected
  because certificates are carried in TLS, not IRC messages.

## Alternatives considered

- **Classical TLS with a PQ migration flag.** Rejected: downgrade paths are the
  most likely failure mode, and the project requirement is PQ by default.
- **PQ key exchange with classical client certificates.** Rejected: authentication
  would remain quantum-forgeable.
- **`openssl s_server` integration or an FFI TLS stack.** Rejected: more unsafe
  surface and a larger trust boundary.
- **TLS 1.3 resumption.** Rejected: reintroduces session-ticket key management
  and 0-RTT replay risk for negligible benefit at this scale.
