# ADR 0006 — Session takeover by client certificate

- **Status:** Accepted
- **Date:** 2026-12-11
- **Deciders:** Project owner

## Context

Every Lattice client presents an ML-DSA-65 certificate, and its fingerprint is
the only stable identity the server sees before registration. When a transport
fails silently (laptop suspend, Wi-Fi or VPN change, or a server-side path
outage), the server does not learn that the peer is gone until the IRC liveness
sweep expires: up to `ping_interval_s + ping_timeout_s`, six minutes with the
defaults. A client that reconnects inside that window collides with its own
registered session. Without nickname services, the new connection receives
`ERR_NICKNAMEINUSE` for its own nick and can only wait for the stale session to
time out.

The observed symptom is a reconnect loop that ends in
`ERROR :Registration timeout` from the server and only clears when the old
session is reaped.

## Decision

A client certificate identifies one live session on this server. During
registration, after nickname validation and password verification, a new
connection whose certificate fingerprint matches an existing registered
connection disconnects the older session and proceeds.

- The displaced session receives
  `ERROR :Connection replaced by a new session` and is announced to shared
  channels with `QUIT` using the same reason.
- Takeover applies regardless of the nickname the new session requests. Two
  registered connections with the same certificate never coexist.
- The certificate-less plaintext listener (`[tls] allow_insecure_plaintext`)
  has no identity to compare. Such connections are never treated as the same
  credential and keep the previous `ERR_NICKNAMEINUSE` behavior.
- Takeover happens only after TLS 1.3 `X25519MLKEM768` mutual authentication and
  the post-handshake revocation check. It does not weaken either invariant.
- A first `NICK` alone does not displace a live session; replacement happens
  when the new connection has supplied both NICK and USER and has passed the
  server-password check.

## Consequences

- A reconnect after a silent failure reclaims the nickname immediately instead
  of waiting for the liveness sweep.
- Clients that share one certificate across devices will continuously displace
  each other. Deployments must issue one certificate per device; this matches
  the existing recommendation in `docs/client-access.md`.
- Channel peers see a normal `QUIT`; nickname history and `WHOWAS` handling are
  unchanged.
- The `ircd` runtime logs session replacement at info level through the
  connection-close record.
- TCP keepalive is enabled on accepted sockets to shorten silent-failure
  detection, but it does not remove the need for takeover: the IRC sweep is
  still measured in minutes and keepalive configuration varies by platform.
- Tests cover same-nick takeover, different-nick takeover, the
  plaintext/no-certificate exemption, and a real TLS client end to end.

## Alternatives considered

- **Keep `ERR_NICKNAMEINUSE` only.** Rejected: the client cannot recover its
  own nickname without operator intervention or an external service.
- **Take over on the first `NICK`.** Rejected: an incomplete registration
  attempt could displace a live session before USER and PASS checks succeed.
- **Make takeover configurable.** Rejected for now: the mandatory certificate
  already defines a single identity, and a per-server switch would add a way to
  reintroduce the reconnect loop. A future multi-session requirement can
  supersede this ADR.
- **Rely on shorter ping timeouts.** Deferred: the IRC sweep remains measured
  in minutes and cannot completely close the window on its own.
