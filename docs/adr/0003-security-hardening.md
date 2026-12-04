# ADR 0003 — Security hardening baseline

- **Status:** Accepted
- **Date:** 2026-12-03
- **Deciders:** Project owner (all defaults accepted)

## Context

Transport security is necessary but not sufficient. The server must also resist
credential theft, flooding, resource exhaustion, parser bugs, and logging leaks.
The design review included libsignal's Rust implementation as a reference for
well-tested security controls.

## Decision

Adopt the following baseline. Each item is enforced in code and covered by tests.

### Credentials and authentication

- Operator passwords are Argon2id PHC strings (`argon2` crate). Verification is
  constant-time inside the password-hash implementation. No fast-hash fallback.
- Configuration rejects non-Argon2id PHC identifiers and Argon2id hashes whose
  cost parameters fall below the OWASP baseline (m ≥ 19456 KiB, t ≥ 2, p ≥ 1),
  so a hand-edited configuration cannot silently weaken password storage.
- `PASS` and `OPER` arguments are stored in zeroizing buffers and never logged.
- Every parsed `Message` scrubs its prefix and parameter buffers on drop, so a
  credential or private message is not left in freed heap memory on error and
  flood-drop paths either.
- `OPER` requires both an Argon2id password match and a configured host mask
  (`user@host`), so a stolen password alone is insufficient.
- Failed `OPER` attempts are throttled per user and peer address.
- The optional server-wide `PASS` hash is checked before registration.

### Revocation and trust

- Client certificates are validated by webpki during the handshake.
- After the handshake and before any IRC state is created, the SHA-256
  fingerprint is checked against a denylist loaded from configuration and an
  optional file. A match sends `ERROR :Client certificate revoked` and closes.
- `REHASH` reloads configuration and revocation data atomically; a failed reload
  keeps the previous configuration.
- This follows the libsignal pattern of checking a revocation set before trusting
  a credential (`rust/protocol/src/sealed_sender.rs`, `ServerCertificate::validate`).

### Bounds and availability

- 512-byte wire frames, 15 parameters, 50-octet channel names, 9-octet default
  nicknames, 23-octet keys.
- Per-connection send queue in bytes, overflow closes the slow connection.
- Per-IP connection cap; allow/deny host masks.
- Token-bucket flood control that drops excess messages rather than queueing.
- Registration, PING, and TLS handshake timeouts.
- Channel, mask, and target caps enforced before allocation.

### Memory safety and parsing

- `unsafe_code = "forbid"`; `unwrap`/`expect`/`panic`/`todo`/`unimplemented`
  denied outside tests.
- The parser rejects NUL, bounds parameters, and never allocates more than the
  input line. The serialiser truncates at 510 octets.
- Property tests feed arbitrary octets to the parser, serialiser, mask matcher,
  identifier validators, and case folder.
- Configuration parsing rejects unknown fields and validates every invariant
  before binding.

### Logging

- Default filter `ircd=info,ircd_core=info`.
- Handshake failures log the peer and error, never certificate contents.
- Message bodies and credentials are never logged at any level implemented by
  the server.

## Libsignal-derived controls

| Control | libsignal reference |
| --- | --- |
| Revocation checked before trusting a credential | `rust/protocol/src/sealed_sender.rs` |
| Constant-time comparison for secrets | `rust/protocol/src/fingerprint.rs`, `rust/core/src/curve.rs`; applied to password verification. Certificate fingerprints are public digests and are compared directly. |
| Connection/authentication throttling with capped backoff | `rust/net/src/connect_state.rs` (`SUGGESTED_CONNECT_PARAMS`, `max_count: 5`) |
| No unsafe code | `rust/protocol/src/lib.rs` (`#![deny(unsafe_code)]`) |
| Fuzzing/property tests for parsers | `rust/protocol/fuzz/` targets |
| Short-lived client credentials | libsignal's certificate validity model |

Where a libsignal control depends on a protocol we do not implement (for example,
sealed-sender certificates), only the underlying principle was adopted; the
citation is evidence for the principle, not code reuse.

## Consequences

- Operators must generate and rotate client credentials out of band.
- Flood control may drop bursts from legitimate scripted clients; operators can
  tune rate and burst, and exempt operators.
- Property tests increase CI time but run in seconds at the configured case count.
- No logging of message bodies limits some debugging; revocations and handshake
  failures remain observable without content.

## Alternatives considered

- **bcrypt/scrypt for operator passwords.** Rejected: Argon2id is the current
  memory-hard recommendation and already available.
- **CRL/OCSP instead of a fingerprint denylist.** Deferred: CRLs add fetching,
  parsing, and staleness handling; the denylist is exact, simple, and reloadable.
  Revisit if the credential population grows beyond manual management.
- **Fail-open on revocation-file errors.** Rejected: a missing revocation source
  is a configuration error and refuses to start.
