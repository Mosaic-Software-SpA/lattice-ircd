# ADR 0005 — Public certificate registration and automatic renewal

- **Status:** Accepted
- **Date:** 2026-12-07
- **Supersedes:** the invite-only credential policy described in ADR 0001
- **Related:** `docs/registration.md`, `docs/client-access.md`

## Context

Lattice access has been certificate-only and invite-only: an operator ran
`ircd-cert issue-client` and handed the certificate and key to a user. The
server's security model (TLS 1.3, `X25519MLKEM768`, mandatory ML-DSA-65 mutual
TLS) does not change, but the credential lifecycle does not scale: users cannot
self-enroll, and 90-day credentials require manual reissuance.

The requested feature is a public web form where anyone can request a client
certificate. That turns the portal into a public CA signing frontend. The crown
jewel is the CA private key: possession allows minting any client identity. A
compromise of the web process must not imply access to the CA key or the
ability to bypass account controls. Users must also not have to repeat manual
certificate installation every few months.

## Decision

1. **Browser-side key generation.** The browser generates an ML-DSA-65 keypair
   from 32 bytes supplied by `crypto.getRandomValues`. The private key never
   leaves the browser. Registration sends only:
   - the canonical SubjectPublicKeyInfo PEM,
   - a possession signature over
     `lattice-register-v1\n<account>\n<nonce>\n<sha256(spki)>`, and
   - the proof-of-work solution.
2. **Split web and signer.** The public web service holds no CA key and binds
   loopback only; TLS for the web UI terminates in relayd/httpd or an
   equivalent. The signer owns the CA key, the account database, and a Unix
   socket; it has no network listener. The web process reaches it over a
   setgid Unix socket directory. The signer re-validates every field, signature,
   challenge, uniqueness rule, and global cap, so a compromised web process
   cannot skip the security checks.
3. **Certificate profile.** CN is the account name. The certificate is
   ML-DSA-65 signed by the existing Lattice CA, has `CA:FALSE`,
   `keyUsage=digitalSignature`, `extendedKeyUsage=clientAuth`, and a 30-day
   lifetime. The certificate is issued for the public key supplied by the
   browser; the signer never generates or sees a client private key.
4. **One-time challenges.** The signer issues 32-byte nonces bound to an
   account and purpose (`register` or `renew`), with a 10-minute lifetime, a
   minimum age, a per-account outstanding cap, a total cap, and single-use
   consumption. Possession signatures and PoW are checked server-side.
5. **Abuse resistance.** Layered and best-effort:
   - SHA-256 proof of work with configurable difficulty (default 18 bits),
   - salted per-IP and per-/24 (or /64) fixed-window limits in the web process,
   - a signer-enforced global daily account cap,
   - unique account names and reserved administrative names,
   - a hidden honeypot field and a minimum challenge age,
   - short certificate lifetimes and operator revocation.
   Email verification and third-party CAPTCHAs are not required or enabled by
   default. Determined bots may still obtain some certificates; the goal is
   cost, detection, and rapid revocation, not impossibility.
6. **Renewal without re-enrollment.** `POST /api/renew/challenge` issues a
   renewal nonce; the client signs `lattice-renew-v1\n<account>\n<nonce>` with
   its current key. The signer verifies the signature against the stored SPKI
   hash, checks that the account is active and the renewal interval is
   satisfied, and issues a new certificate for the same key. Old certificates
   remain valid until expiry, giving overlap. The v1 protocol does not rotate
   keys; a lost key requires admin reset or re-enrollment.
7. **`lattice-client` is the recommended client.** It exposes plaintext IRC on
   loopback only, makes a fresh PQ mutual-TLS connection per local client, and
   embeds the renewal loop (every six hours, renew with ten days remaining,
   atomic write, hot-swap for new connections). Existing Halloy-style clients
   can still use a manual bridge; `lattice-client` removes socat/OpenSSL from
   the user path.
8. **Privacy.** No email address. IP addresses are never stored raw: the web
   process stores SHA-256 hashes with a random salt, retained for no more than
   30 days (the limiter currently prunes after two days).
   Account and certificate metadata are retained until 30 days after expiry.
   Logs contain neither private keys nor request bodies.
9. **TLS split.** Let's Encrypt is used only for the web UI. It cannot issue
   ML-DSA certificates in the current timeframe, and it cannot issue client
   certificates. The IRC listener's ML-DSA server certificate and the private
   client CA are untouched by the portal.

## Alternatives considered

- **Server-side key generation.** Simpler, but puts every user's private key
  through the web service and its backups/logs. Rejected.
- **CSR-only enrollment.** Standard, but a CSR still requires browser key
  generation and a CSR encoder; `openssl x509 -force_pubkey` with a validated
  SPKI is simpler and was verified on OpenSSL 4.1.1 and 3.5.10 (Phase 0 spike).
- **Single process holding the CA key and serving HTTP.** Smaller deployment,
  but the public HTTP parser would share an address space with the CA key.
  Rejected in favour of the Unix-socket split.
- **Turnstile/CAPTCHA by default.** Effective, but adds a third-party
  dependency and requires operator keys. The configuration can add one later;
  PoW + rate limits + caps are the default.
- **Email verification.** Adds PII, deliverability, and account-recovery
  complexity; not required for a pseudonymous IRC service. Rejected for v1.
- **Separate signing host now.** Stronger against same-host root compromise,
  but more operational work. The code already isolates the signer behind a
  narrow socket; `docs/registration.md` documents splitting it onto its own
  host as the recommended hardened deployment.

## Consequences

- The project changes from invite-only to "anyone with a certificate."
  Operators must accept the abuse surface and monitor revocation.
- The CA key remains on the same host as the public web service in the default
  deployment. Logical isolation (separate users, no network in the signer)
  mitigates but does not eliminate a host-root compromise. High-assurance
  deployments should move the signer to a dedicated host or HSM.
- Revocation is explicit: `lattice-signer revoke --name <account>` records the
  fingerprint and appends it to the IRC revocation file; an operator must run
  `REHASH` for the running server to reload it. Automatic propagation is out of
  scope for v1.
- Certificates are short-lived and renewed automatically, so clock skew,
  registrar availability, and CA pinning become operational concerns.
  `lattice-client` refuses a renewal response that changes the pinned CA or
  does not match the account/key.
- The portal adds a public HTTP attack surface. It is loopback-only, body-size
  bounded, strict-JSON, rate-limited, and served behind a TLS terminator with a
  restrictive CSP.
- `lattice-client` is a new distributable binary; release packaging and AUR
  publication follow the normal release process.
