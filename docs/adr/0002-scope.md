# ADR 0002 — Protocol scope and deliberate exclusions

- **Status:** Accepted
- **Date:** 2026-12-03
- **Deciders:** Project owner (all defaults accepted)

## Context

The design document describes a complete IRC server family (M0–M6). Fully
implementing federation, services, and IRCv3 multiplies the authentication and
trust surface. The project is security-first and must remain reviewable.

## Decision

In scope:

- M1: parser/serialiser, registration, welcome burst, PING/PONG, QUIT,
  PRIVMSG/NOTICE.
- M2: channels, modes, JOIN/PART/TOPIC/NAMES/LIST/KICK/INVITE.
- M3: channel completeness (`e I p s`, mask caps, modeless `+` channels,
  unavailable-name handling, anonymous `a`, quiet `q`).
- M4: queries and the operator surface (WHO/WHOIS/WHOWAS/LUSERS/MOTD/VERSION/
  STATS/TIME/ADMIN/INFO/LINKS/TRACE, OPER/KILL/WALLOPS/REHASH/DIE/RESTART,
  AWAY/ISON/USERHOST).
- M5: hardening: TLS listener, revocation, flood control, send-queue and
  connection caps, timeouts, structured logs.

Out of scope, with explicit failure behaviour:

- Server-to-server links (`CONNECT`, `SQUIT` rejected).
- Services and `SUMMON`/`USERS`/`SERVICE`/`SERVLIST`/`SQUERY` (rejected).
- IRCv3 (`CAP`, SASL, message tags) — not implemented.
- Ident and reverse DNS. Numeric peer addresses are used; this removes a
  blocking DNS dependency and an attacker-controlled lookup from the auth path.
- Safe `!` channels: parsed and rejected with `ERR_SAFECHANNEL` (476).
- Plaintext listeners are permitted only with `[tls] allow_insecure_plaintext =
  true`, intended for loopback tests.
- `DIE` and `RESTART` are disabled unless `allow_die`/`allow_restart` are set.

## Consequences

- The server cannot join an existing federated IRC network.
- IRCv3-only clients lose capabilities but remain usable at the base protocol.
- The smaller surface is materially easier to audit and test; property tests can
  enumerate every command handler.

## Alternatives considered

- **Implement M6 federation now.** Rejected: server links need a separate trust
  model, and PQ mTLS between servers doubles the credential lifecycle work.
- **Implement IRCv3 for compatibility.** Rejected: CAP negotiation and SASL add
  pre-registration state and a second authentication path.
- **Reverse DNS for nicer hostmasks.** Rejected: DNS is spoofable, slow, and not
  needed for security; numeric hosts are unambiguous.
