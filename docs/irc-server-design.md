# Software Design Document — IRC Server ("ircd")

**Status:** Draft for review
**Spec basis:** RFC 1459, RFC 2810, RFC 2811, RFC 2812, RFC 2813, RFC 7194
**Audience:** implementers, reviewers, and whoever operates the server

---

## 1. Introduction and Overview

### 1.1 What is being built

A daemon that speaks the Internet Relay Chat protocol. It accepts TCP connections from IRC
clients, registers them as users, hosts channels, relays messages between users and channels,
and answers the query commands defined by the protocol. It is designed so that server-to-server
linking (RFC 2813) can be added without restructuring, but linking is deliberately deferred to a
later milestone.

### 1.2 Objectives

1. A standard IRC client (irssi, WeeChat, HexChat, mIRC) connects with no special configuration
   and works: register, join, talk, part, quit.
2. Behaviour matches RFC 2812 (client protocol) and RFC 2811 (channel management) wherever those
   two documents are self-consistent. Where RFC 1459 and RFC 2812 disagree, RFC 2812 wins, with
   RFC 1459 fallbacks noted in §9.
3. TLS on port 6697 per RFC 7194, plaintext on 6667.
4. Correct behaviour under abuse: flood control, send-queue caps, connection caps, list-size caps.
5. The state layer and the delivery layer are separate enough that adding peer links later is a
   new module, not a rewrite.

### 1.3 Non-goals for v1

- Server-to-server linking. Designed for (§2.3, §5.12), implemented in M6.
- Services (RFC 2812 §3.1.6 SERVICE / §3.5 SQUERY). The command must be recognised and answered
  with an error rather than being silently unknown.
- Server hostmasking (RFC 2813 §2.1).
- Link compression (RFC 2813 §5.3.1.1).
- IRCv3 extensions (CAP, SASL, message tags). Out of scope, but §5.5 notes where the negotiation
  hook would go so this stays possible.
- SUMMON and USERS (RFC 2812 §4.5, §4.6). Both are disabled by design; the server returns
  `ERR_SUMMONDISABLED` and `ERR_USERSDISABLED`. RFC 2812 itself recommends USERS be off by default.

### 1.4 Background: what the RFCs actually require

The RFC set splits along these lines, and this document follows the same split:

| Document | Covers | Where it lands in this design |
|---|---|---|
| RFC 2810 | Architecture, spanning tree, message classes | §2 |
| RFC 2811 | Channel types, modes, lifetime, delay mechanisms | §3.3, §5.7, §5.8 |
| RFC 2812 | Client protocol: grammar, commands, numerics | §4 |
| RFC 2813 | Server protocol: link handshake, burst, flood control, liveness | §5.11, §5.12 |
| RFC 7194 | TLS on port 6697 | §5.1 |
| RFC 1459 | The original; still the source for config-file guidance and framing tolerance | §7, §9 |

Two framing points that shape everything downstream:

- A message is at most 512 bytes including the trailing CR-LF, so 510 bytes for command and
  parameters. There is no continuation.
- At most 15 parameters. The last one may be introduced with a leading colon and is then allowed
  to contain spaces. After parsing there is no difference between a parameter that arrived with
  the colon and one that did not.

### 1.5 Technology choice

**Recommended: Python 3.12 with `asyncio`.**

Rationale:

- RFC 2813 §5.9 requires non-blocking IO throughout — no blocking DNS, no blocking disk reads in
  the main loop. `asyncio` gives that as the default posture.
- `asyncio.start_server` plus `StreamReader.readuntil(b"\r\n")` maps directly onto the protocol's
  line framing, with `limit=` giving the 512-byte cap for free.
- TLS is a parameter to the listener (`ssl_context=`), not a separate code path, which keeps §5.1
  small.
- Single event loop means the global state is single-threaded and needs no locks. IRC state is a
  large mutable graph and locking it would be the main source of bugs.

The design below is language-agnostic apart from this section and §5.3. If TypeScript on Node is
preferred instead, the mapping is direct: `net.createServer`/`tls.createServer` for listeners, a
`Transform` stream or a manual buffer for framing, `Map` for the indexes, and `socket.write`
back-pressure (the `false` return plus `drain`) in place of the send-queue logic in §5.3.

Dependencies should stay near zero. Standard library only, plus a test runner and a linter.

---

## 2. System Architecture

### 2.1 Model

IRC is client-server with a spanning-tree server topology. Every server holds a copy of the global
state: all servers, all users, all channels it can see. A single server is a valid IRC network
(RFC 2810 §3), which is what makes the single-node v1 legitimate rather than a shortcut.

### 2.2 Process shape

One process, one event loop, one authoritative in-memory state graph. No database. State is
rebuilt from nothing on restart, which matches how the protocol works: users reconnect, channels
are recreated implicitly when the first user joins.

### 2.3 Layers

```mermaid
---
config:
  layout: elk
---
flowchart TD
    L["Listeners<br/>6666 plaintext · 6697 TLS"]
    C["Connection<br/>read buffer, CR-LF framing, 511-byte cap<br/>send queue + high-water mark<br/>flood timer, ping timer"]
    P["Parser<br/>bytes to Message: prefix, command, params"]
    D["Dispatcher<br/>registration gate 450 / 462<br/>permission gate 481 / 482 / 485<br/>command table lookup, 421 on miss"]
    H["Command handlers<br/>registration · channel · messaging · query"]
    S["State<br/>users, channels, memberships,<br/>masks, nick history"]
    R["Router<br/>target resolution<br/>fan-out and dedupe<br/>anonymous masking"]
    Q["Connection send queue"]

    L -->|accept| C
    C -->|raw line| P
    P --> D
    D --> H
    H <-->|read / write| S
    H -->|emit| R
    R -->|enqueue| Q
    Q -.->|flush when writable| C
```

The Router is the seam that makes M6 possible. In v1 every target resolves to a local connection.
When links exist, the Router additionally resolves to "the peer link nearest to that user's
server", and nothing above it changes.

### 2.4 Design decisions and trade-offs

| Decision                               | Alternative                        | Why                                                                                                                                                                              |
|----------------------------------------|------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Single-threaded event loop             | Thread per connection              | The global state graph is touched by nearly every command; locking it is more expensive and more error-prone than serialising. Matches RFC 2813 §5.9.                            |
| State in memory, no persistence        | SQLite/Redis                       | Nothing in the protocol survives a restart. Persisting it would create state the network cannot reconcile. Config and MOTD are files; that is the only durable state.            |
| Router as an explicit component        | Handlers write to sockets directly | Direct writes make M6 a rewrite. The Router is ~200 lines and buys the whole server-linking milestone.                                                                           |
| Command table (dict of name → handler) | if/elif chain                      | The command set is large (~40) and each entry needs metadata: min params, registration required, oper required, penalty seconds. A table holds the metadata next to the handler. |
| Casefold on write, store both forms    | Casefold on every comparison       | Nick and channel lookups happen constantly; the casefolded key is the index key and the display form lives in the object.                                                        |

### 2.5 Message classes and delivery cost

RFC 2810 §5 defines the delivery classes the Router must implement:

- **One-to-one** — PRIVMSG/NOTICE to a nickname. One recipient.
- **One-to-many, channel** — fan out to channel members. Each local connection receives the line
  exactly once; with links, each peer link receives it exactly once and re-fans on the far side.
- **One-to-many, host/server mask** — `PRIVMSG $mask` (server mask) / `PRIVMSG #mask` (host mask).
  Operator-only. The mask must contain at least one dot and must not have a wildcard after the last
  dot. Note that `#` collides with the channel prefix; §5.10 gives the disambiguation rule.
- **One-to-many, list** — a comma-separated target list. Each target is dispatched separately and
  duplicate suppression across targets is not required.
- **Broadcast** — state changes (nick, join, mode, quit) go to everyone who needs to know. In v1
  that means every channel the user shares with someone; in M6 it also means every peer link.

---

## 3. Data Design

### 3.1 Message

```
Message
  prefix : str | None      # servername, or nick[[!user]@host]
  command: str             # letters, or exactly 3 digits
  params : list[str]       # <= 15
```

Invariants: the serialised form including CR-LF is at most 512 bytes; only the final parameter may
contain a space, and only if it is emitted with a leading colon; a parameter that is empty or that
begins with a colon must be emitted as the trailing parameter.

### 3.2 Case folding

IRC case-insensitivity is not ASCII case-insensitivity. Because of the protocol's Scandinavian
origin, `{}|^` are the lowercase forms of `[]\~`. RFC 1459 covers only `{}|` ↔ `[]\`; RFC 2812 adds
`^` ↔ `~`.

Implement as a 256-entry translation table built once at import. Advertise the choice as
`CASEMAPPING=rfc1459` in the `RPL_ISUPPORT` line if that line is emitted (see §9, open question 4).
Every nickname and channel-name key in every index is the folded form.

### 3.3 Entities

```mermaid
---
config:
  layout: elk
---
erDiagram
    SERVER ||--o{ USER : introduces
    CONNECTION ||--o| USER : "registers as"
    USER ||--o{ MEMBERSHIP : joins
    CHANNEL ||--o{ MEMBERSHIP : contains
    CHANNEL ||--o{ MASK_ENTRY : "restricts via b, e, I"
    USER }o--o{ CHANNEL : "invited to, one-shot"
    USER ||--o{ NICK_HISTORY_ENTRY : "leaves behind"

    CONNECTION {
        string state "UNREGISTERED, REGISTERING, REGISTERED, CLOSING"
        bool tls
        bytes recv_buffer
        deque send_queue "capped; overflow closes the connection"
        float flood_timer "see 5.11"
    }
    USER {
        string nick_folded PK "index key"
        string nick "display form"
        string username "tilde-prefixed if ident unverified"
        string hostname "resolved, or numeric address"
        set modes "i w o O r s Z"
        string away_message "null when not away"
    }
    CHANNEL {
        string name_folded PK "index key"
        string name "display form"
        char prefix "hash, ampersand, plus, bang"
        string channel_id "5 chars, bang channels only"
        set modes "a i m n q p s r t"
        string key "mode k, members only"
        int limit "mode l, members only"
        string topic
    }
    MEMBERSHIP {
        string user_nick_folded FK
        string channel_name_folded FK
        bool is_creator "mode O"
        bool is_op "mode o"
        bool has_voice "mode v"
    }
    MASK_ENTRY {
        string channel_name_folded FK
        char kind "b ban, e exception, I invite"
        string mask "nick bang user at host, with wildcards"
        string set_by
        timestamp set_at
    }
    NICK_HISTORY_ENTRY {
        string nick_folded FK "not unique; a deque per nick"
        string username
        string hostname
        string realname
        timestamp left_at
    }
    SERVER {
        string name PK "63 chars max"
        int hopcount "0 for self"
        int token "per-link, not global"
    }
```

`UNAVAILABLE_NAME` (folded name, kind, expiry) stands outside this graph deliberately: it holds
names that no longer belong to any entity, which is the whole point of nick delay and channel delay.

The diagram carries the shape; the block below is the authoritative field list, including the
annotations an ER diagram cannot express.

```
Connection
  socket, peer_ip, peer_host (resolved or None), tls: bool
  state: UNREGISTERED | REGISTERING | REGISTERED | CLOSING
  recv_buffer: bytes
  send_queue: deque[bytes]        # see §5.3 for the cap
  password_given: str | None      # from PASS, checked at registration
  flood_timer: float              # see §5.11
  last_activity: float
  ping_sent_at: float | None
  user: User | None

User
  nick, nick_folded
  username        # from USER, or from ident if enabled; prefixed '~' if unverified
  realname
  hostname        # resolved reverse+forward, else the numeric address
  registered_at, last_message_at   # last_message_at feeds RPL_WHOISIDLE
  modes: set[str]                 # i w o O r s ; 'a' set only via AWAY
  away_message: str | None
  channels: set[Channel]
  connection: Connection
  server: Server                  # self in v1

Channel
  name, name_folded
  prefix: '#' | '&' | '+' | '!'
  channel_id: str | None          # 5 chars, safe channels only
  topic: str | None
  topic_setter, topic_set_at      # not in RFC 2812's RPL_TOPIC; kept for 333 if emitted
  modes: set[str]                 # a i m n q p s r t
  key: str | None                 # mode k
  limit: int | None               # mode l
  members: dict[User, Membership]
  bans, excepts, invite_masks: list[MaskEntry]
  invited: set[User]              # one-shot invitations, cleared on join
  created_at

Membership
  user, channel
  is_creator: bool                # mode O, safe channels only
  is_op: bool                     # mode o
  has_voice: bool                 # mode v

MaskEntry
  mask, set_by, set_at

NickHistoryEntry                  # feeds WHOWAS and the traces in §5.9
  nick, username, hostname, realname, server_name, left_at

UnavailableName                   # feeds ERR_UNAVAILRESOURCE (437)
  name_folded, kind: NICK | CHANNEL, until
```

### 3.4 Indexes

| Index | Key | Purpose |
|---|---|---|
| `users_by_nick` | folded nick | Every nick lookup; uniqueness check on NICK |
| `channels_by_name` | folded channel name | JOIN, PRIVMSG, MODE, everything channel-shaped |
| `connections` | connection id | Iteration for ping sweeps and LUSERS |
| `local_opers` | set of User | WALLOPS, operator counts |
| `nick_history` | folded nick → deque | WHOWAS, bounded per nick and globally |
| `unavailable` | folded name | Nick delay and channel delay (RFC 2811 §5.1, RFC 2813 §5.7) |
| `safe_shortnames` | folded shortname | RFC 2811 §5.2.4 forbids two safe channels with the same short name |

`User.channels` and `Channel.members` are maintained together; a helper does both sides so they
cannot drift.

### 3.5 Limits

These are constants in one module, all overridable from config.

| Limit | Value | Source |
|---|---|---|
| Message length incl. CR-LF | 512 | RFC 2812 §2.3 |
| Parameters per message | 15 | RFC 2812 §2.3 |
| Nickname length | 9 | RFC 2812 §1.2.1 — see §9 open question 1 |
| Channel name length | 50 | RFC 2811 §2.1 |
| Server name length | 63 | RFC 2812 §1.1 |
| Channel key length | 23 | RFC 2812 §2.3.1 grammar |
| Channels per user | 10 | RFC 1459 §8.13 |
| Param-taking mode changes per MODE | 3 | RFC 2812 §3.2.3 |
| Ban/except/invite masks per channel | 50 (config) | RFC 2811 §4.3, §6.4 — the RFC requires a cap, not a number |
| Targets per PRIVMSG | 4 (config) | Implied by `ERR_TOOMANYTARGETS` |
| Send queue per connection | 1 MB (config) | RFC 1459 §8.4 |
| Flood penalty per message | 2 s, ceiling 10 s ahead | RFC 2813 §5.8 |
| Registration timeout | 60 s (config) | Not in the RFCs; needed against dead connections |

Character-set rules worth encoding as validators rather than prose:

- Nickname: first character a letter or one of `[]\`_^{|}`; then up to 8 more of letter, digit,
  that same special set, or `-`.
- Channel name: begins `#`, `&`, `+`, or `!`; contains no space, no NUL, no BEL (0x07), no comma;
  a colon separates the channel mask and so terminates the name proper.
- `!` channels: the prefix is followed by exactly 5 characters from `A-Z0-9` (the channel id) and
  then the short name.
- Username: any octet except NUL, CR, LF, space, `@`.

---

## 4. Interface Design

### 4.1 Wire grammar

Restated compactly; the normative version is RFC 2812 §2.3.1.

```
line     = [ ":" prefix SP ] command params CRLF
prefix   = servername | nick [ [ "!" user ] "@" host ]
command  = 1*ALPHA | 3DIGIT
params   = *14( SP middle ) [ SP ":" trailing ]
         | 14( SP middle ) [ SP [":"] trailing ]
middle   = a non-empty octet run with no NUL/CR/LF/space, not starting with ":"
trailing = a possibly empty octet run with no NUL/CR/LF
```

Parser rules:

1. Split the read buffer on CR-LF. For tolerance, treat a lone CR or a lone LF as a terminator too
   — RFC 1459 §8 and RFC 2813 §5 both record that real implementations do this, and clients rely
   on it.
2. Empty lines are silently ignored. This is what makes a bare CR-LF between messages harmless.
3. NUL is rejected: the line is dropped.
4. A line longer than 512 bytes is truncated at the limit rather than dropping the connection;
   truncation at least preserves the command.
5. After the 14th middle parameter, the remainder of the line is the 15th parameter whether or not
   a colon is present.
6. From a client, a prefix is ignored unless it equals that client's own nick. The two RFCs differ
   on what to do with a mismatch: RFC 1459 §2.3 says ignore the message silently; RFC 2813 §3.3
   says the message MUST be discarded and the link SHOULD be dropped for clients (MUST for
   servers). v1 follows RFC 1459 for client connections — discard the message, keep the connection
   — because clients that set a stale prefix during a nick change are common and dropping them is
   hostile. Link handling in M6 follows the MUST.

Serialiser rules: the server always sends a prefix (its own name for numerics and server-generated
messages, the acting user's `nick!user@host` for relayed user actions). A parameter is emitted as
trailing if it is last and is empty, contains a space, or starts with a colon.

### 4.2 Numeric replies

A numeric is a normal message whose command is three digits and whose **first parameter is always
the recipient's nickname** (`*` if not yet registered). This is the single most common source of
"my client shows nothing" bugs.

Registration burst, in order (RFC 2813 §5.2.1 makes 001–004 mandatory):

| Numeric | Name | Content |
|---|---|---|
| 001 | RPL_WELCOME | Welcome line containing the full `nick!user@host` the client got |
| 002 | RPL_YOURHOST | Server name and version |
| 003 | RPL_CREATED | Server start date |
| 004 | RPL_MYINFO | Server name, version, available user modes, available channel modes |
| 251–255 | RPL_LUSER* | Client/server counts; 251 and 255 always, others only when non-zero |
| 375/372/376 | MOTD | Or 422 `ERR_NOMOTD` if the file is missing |

Command responses to implement, grouped by the command that produces them:

| Command | Numerics |
|---|---|
| JOIN | 332/331 topic, 353/366 names, plus the errors below |
| TOPIC | 331, 332 |
| NAMES | 353, 366 |
| LIST | 322, 323 |
| INVITE | 341, 301 (if target away) |
| MODE (channel) | 324, 325, 367/368, 348/349, 346/347 |
| MODE (user) | 221 |
| WHO | 352, 315 |
| WHOIS | 311, 312, 313, 317, 318, 319, 301 |
| WHOWAS | 314, 312, 369 |
| AWAY | 305, 306 |
| ISON | 303 |
| USERHOST | 302 |
| VERSION / TIME / INFO / ADMIN | 351 / 391 / 371+374 / 256–259 |
| STATS | 211, 212, 219, 242, 243 |
| LINKS | 364, 365 |
| LUSERS | 251–255 |
| OPER | 381 |
| REHASH | 382 |
| TRACE | 200–210, 261, 262 |

Error numerics to implement: 401, 402, 403, 404, 405, 406, 407, 409, 411, 412, 413, 414, 415, 421,
422, 423, 424, 431, 432, 433, 436, 437, 441, 442, 443, 445, 446, 451, 461, 462, 464, 465, 467, 471,
463, 472, 473, 474, 475, 476, 477, 478, 481, 482, 483, 484, 485, 491, 501, 502.

(463 `ERR_NOPERMFORHOST` is what the `[access]` deny list in §6.1 returns; 465
`ERR_YOUREBANNEDCREEP` is the per-user ban equivalent.)

Two rules that are easy to violate:

- A numeric never originates from a client. If one arrives from a client connection, drop it
  silently.
- **NOTICE never generates an automatic reply**, including error numerics. This exists to stop
  loops between automated clients. Every error path must check "was this a NOTICE?" before
  replying.

### 4.3 Command table

Each entry carries: name, handler, minimum parameter count, whether registration is required,
whether operator status is required, and the flood penalty in seconds.

Registration commands: PASS, NICK, USER, OPER, MODE (user form), QUIT, SERVICE (rejected in v1).
Channel commands: JOIN, PART, MODE (channel form), TOPIC, NAMES, LIST, INVITE, KICK.
Messaging: PRIVMSG, NOTICE.
Queries: MOTD, LUSERS, VERSION, STATS, LINKS, TIME, ADMIN, INFO, WHO, WHOIS, WHOWAS, TRACE.
Misc: KILL, PING, PONG, ERROR, AWAY, ISON, USERHOST, WALLOPS, REHASH, DIE, RESTART.
Link commands, answered but inert until M6: CONNECT and SQUIT accept the command, then return 402
`ERR_NOSUCHSERVER` for any target other than this server, because with no links no other server
exists. This is a truthful answer rather than a stub.
Deferred, must return an error rather than 421: SERVICE, SERVLIST, SQUERY.
Disabled by policy: SUMMON (445), USERS (446).

TRACE is implemented in its local form only (M4): with no links there is no chain to walk, so the
reply is the set of local connections — 204/205 per operator and user, 206 for this server, and 262
to close the list. RFC 2812 §3.4.8 requires every server to answer TRACE, and the local answer is
cheap.

Gate order in the dispatcher, because the order is observable:

1. Unknown command → 421 (only for registered clients; unregistered clients get silence).
2. Not registered and the command requires it → 451.
3. Already registered and the command is registration-only → 462.
4. Too few parameters → 461.
5. Operator required and not an operator → 481.
6. Hand to handler.

### 4.4 Internal interfaces

```
Handler = (Connection, Message) -> None

StateStore
  find_user(nick) -> User | None
  find_channel(name) -> Channel | None
  create_channel(name, creator) -> Channel
  destroy_channel_if_empty(channel) -> None
  add_member(user, channel) / remove_member(user, channel)
  record_nick_history(user, reason)
  reserve_unavailable(name, kind, seconds)
  is_unavailable(name, kind) -> bool

Router
  to_user(target: User, msg: Message)
  to_channel(channel, msg, exclude: User | None)
  to_common_channels(user, msg, include_self: bool)     # NICK, QUIT
  to_mask(mask, msg, kind: HOST | SERVER)               # operator-only
  to_opers(msg)                                          # WALLOPS
```

Handlers never touch a socket. They mutate state and call the Router. This is what keeps M6 to one
module.

---

## 5. Component Design

### 5.1 Listeners

Two listeners minimum: 6667 plaintext, 6697 TLS. RFC 7194 documents 6697 as the settled community
default; the IANA-registered plaintext port 194 and TLS port 994 are not used in practice because
they require root.

TLS listener notes from RFC 7194 §2:

- The client connects, the TLS handshake runs immediately, and a normal IRC session then runs
  inside the tunnel. There is no in-band STARTTLS.
- The server certificate should come from a commonly trusted CA and its Common Name should match
  the server's FQDN.
- Optionally set a user mode marking the client as TLS-connected, and optionally allow channels
  that only TLS clients may join. Both are listed as optional and RFC 7194 names no letter for
  either. v1 sets user mode `Z`, which is the widespread convention, and skips the channel flag.
  Because the letter is not standard, it must appear in `RPL_MYINFO`'s available-user-modes field
  so clients can at least see that it exists.
- Client certificates are supported at the TLS layer but nothing is done with them in v1. RFC 7194
  §2.2.2 describes CertFP-style identification against a nick database, which belongs with services.

### 5.2 Connection

Owns the byte-level work: accumulate reads, frame on CR-LF, enforce the 512 cap, hold the send
queue, track the flood timer and the ping timer.

### 5.3 Send queue

RFC 1459 §8.3 and §8.4 are explicit about this. The kernel socket buffer is not enough, especially
during a burst. Each connection gets a FIFO of pending bytes; the loop reads and parses everything
available first, queueing output, then flushes. This batches writes and lets TCP build full
packets.

If the queue exceeds the high-water mark, close the connection. RFC 1459 §8.4: it is better to drop
a slow connection than to let the server block on it. The close path is the standard one — ERROR to
the peer, then a synthetic QUIT to everyone who shares a channel.

### 5.4 Parser and serialiser

Pure functions, no state, no IO. This is where the fuzz tests point (§8.2).

### 5.5 Registration state machine

```mermaid
---
config:
  layout: elk
---
stateDiagram-v2
    [*] --> Connected: TCP or TLS accepted
    Connected --> Connected: PASS — optional, must precede NICK/USER, last one wins
    Connected --> GotNick: NICK
    Connected --> GotUser: USER
    GotNick --> Complete: USER
    GotUser --> Complete: NICK
    Complete --> Registered: password check passes
    Complete --> Closed: password wrong — 464, then close
    Connected --> Closed: registration timeout
    GotNick --> Closed: registration timeout
    GotUser --> Closed: registration timeout
    Registered --> Registered: welcome burst 001-004, LUSERS, MOTD
    Registered --> Closed: QUIT, ERROR, or socket close
    Closed --> [*]
```

Details:

- PASS must arrive before the NICK/USER pair. Multiple PASS commands are allowed before
  registration; only the last counts. After registration, PASS returns 462.
- NICK and USER may arrive in either order. Registration completes when both are present and the
  password check passes.
- The `<mode>` parameter of USER is a bitmask: bit 2 sets user mode `w`, bit 3 sets user mode `i`.
  The `<unused>` parameter is ignored. `<realname>` is the trailing parameter and may contain
  spaces.
- RFC 1459's USER carried `<username> <hostname> <servername> <realname>`, and servers ignored the
  hostname and servername from directly connected clients for security reasons. RFC 2812 formalised
  that by replacing those two fields with `<mode>` and `<unused>`. The server always uses the
  hostname it resolved itself. Parsers should accept either shape, since old clients still send the
  1459 form and the parameter count is the same.
- A failed password gives 464 and closes the connection.
- If a CAP-style negotiation is ever added, it hooks in here: CAP LS before NICK/USER, registration
  blocked until CAP END. Noted so the state machine does not have to be rebuilt later.

### 5.6 Nickname handling

On NICK:

1. Missing parameter → 431.
2. Invalid characters or too long → 432.
3. Folded nick already in `users_by_nick` → 433. (On a single server there is no collision case;
   with links, a genuine collision means KILL for both instances plus a nick-delay reservation —
   RFC 2812 §3.7.1.)
4. Folded nick in `unavailable` → 437.
5. Restricted user (mode `r`) attempting a change → 484.
6. Otherwise: rename, reindex, write a history entry, and relay `:old!user@host NICK newnick` to
   the user themselves and to every user sharing a channel with them.

Nickname history is mandatory (RFC 2813 §5.6). KILL, MODE `+/-o` and `+/-v`, and KICK must consult
it: check the current nick first, then the history within a time window, so a rename racing a kick
does not hit the wrong person. Nothing else consults history except WHOWAS.

Nick delay (RFC 2813 §5.7): when a nick is released by a KILL or by a netsplit, hold it unusable
for a configured period. This measurably reduces collisions and abuse. Relevant in v1 only for
KILL; the netsplit half arrives with M6.

### 5.7 Channel lifecycle

Standard channels (`#`, `&`, `+`) are created implicitly by the first JOIN and cease to exist when
the last member leaves. The creator becomes a channel operator — except on `+` channels, which
support no modes at all and therefore have no operators.

Channel scope:

- `&` — local to this server. Never propagates over links.
- `#` — network-wide.
- `+` — network-wide, modeless; all modes unset except `t`, which is set.
- `!` — "safe" channels. Not created implicitly: the client sends JOIN with `!` alone in place of
  the channel id, and the server generates a 5-character id from the current time, base
  `ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890`. The creator gets mode `O`. A safe channel may persist
  while empty, and joining an existing empty one confers no privileges. Two safe channels may not
  share a short name.

Channel delay (RFC 2811 §5.1): when a split costs a `#` channel its operators, the channel enters a
state where it cannot die. If it empties, the name becomes unavailable to local users (437) until a
remote user rejoins or the delay expires. M6 territory, but the `unavailable` table and the 437
paths are built in v1 so the mechanism has somewhere to land.

Server reop (RFC 2811 §4.2.7, §5.2.5): mode `r` on `!` channels, triggering an automatic re-op of
members after a channel has been opless past the reop delay. Deferred with the rest of safe-channel
support; the RFC's own algorithm is recommended verbatim if it is implemented, so that all servers
on a network behave alike.

### 5.8 Channel modes

| Mode | Argument | Effect |
|---|---|---|
| `O` | nick | Channel creator. Server-set only, `!` channels only. Users may not set it. |
| `o` | nick | Channel operator |
| `v` | nick | Voice — may speak on a moderated channel |
| `a` | — | Anonymous. See below. |
| `i` | — | Invite only |
| `m` | — | Moderated: only ops and voiced users may speak |
| `n` | — | No messages from outside the channel |
| `q` | — | Quiet. Server use only: suppresses join/part/nick traffic so the channel appears to hold one user. Used for server-notice channels. |
| `p` | — | Private |
| `s` | — | Secret |
| `r` | — | Server reop, `!` channels only, creator only |
| `t` | — | Topic settable by operators only |
| `k` | key | Channel key |
| `l` | limit | User limit |
| `b` | mask | Ban |
| `e` | mask | Ban exception |
| `I` | mask | Invitation mask — matching users bypass `+i` |

Rules that are easy to miss:

- `p` and `s` must never both be set. If a server-originated MODE sets `p` while `s` is already
  set, ignore it silently.
- Private conceals the channel from queries about a user; secret additionally makes TOPIC, LIST and
  NAMES behave as if the channel does not exist, and excludes it from masked LUSERS counts. MODE
  still answers correctly for secret channels.
- Anonymous (`a`) rewrites the origin of every message to the channel as
  `anonymous!anonymous@anonymous.`, so the server must forbid the nickname `anonymous`. QUIT is not
  shown to other members of an anonymous channel; a PART is generated instead. WHO, WHOIS and NAMES
  must not reveal other members. It is settable by ops on `&` channels, settable-but-not-unsettable
  by the creator on `!` channels, and unavailable elsewhere.
- The key and the limit are visible only to members, via a MODE query.
- MODE parsing: parse the entire message first, then apply the resulting changes. At most three
  argument-taking changes per command.
- `MODE #chan b` with no mask lists the bans (367/368) rather than setting anything. Same shape for
  `e` and `I`.

Mask matching (`b`, `e`, `I`, and the WHO/PRIVMSG masks) uses `*` for any run and `?` for exactly
one character, with `\` as the escape. There is no way to escape the escape — a known protocol
limitation, so a mask cannot end in a literal backslash before a wildcard. Match against
`nick!user@host`.

### 5.9 JOIN

Order of checks, per channel in the comma-separated list, each producing its own reply:

1. Bad name → 403 (or 476 for a malformed channel mask).
2. Name in `unavailable` → 437.
3. Already at the channel limit → 405.
4. Key set and wrong or missing → 475.
5. Banned (`b` matches) and not exempted (`e` matches) and not carrying an invitation → 474.
6. Invite-only, not invited, no matching `I` mask → 473.
7. Limit reached → 471.

`JOIN 0` is special: treat it as PART from every channel the user is in.

On success: create the channel if needed and op the creator; add the membership; relay
`:nick!user@host JOIN #chan` to the joining user and to all members; send the topic (332, or 331
when unset); send NAMES (353/366). Clear any one-shot invitation.

353 detail: the prefix character before the channel name is `=` for public, `*` for private, `@`
for secret. Member nicks carry `@` for ops and `+` for voiced. Long lists split across several 353
lines, one 366 at the end.

### 5.10 PRIVMSG and NOTICE

Target resolution, in order:

1. **Mask target** — begins with `$` (server mask) or `#` (host mask) **and** contains a wildcard.
   Operator-only broadcast; non-operators get 481. The mask needs at least one dot (else 413) and
   no wildcard after the last dot (else 414).

   This branch must be tested *before* the channel branch, and the ordering is not optional.
   `#` is both a channel prefix and the host-mask prefix, and RFC 2812's `chanstring` permits `*`
   and `?` inside a channel name — the grammar alone cannot disambiguate `#*.edu`. The wildcard
   test is the working rule: a `#` target containing `*` or `?` is treated as a host mask, anything
   else as a channel. A side effect is that a channel whose name literally contains a wildcard is
   unreachable by PRIVMSG. That is the same trade-off every existing implementation makes, and RFC
   2812 §7.2 already flags the wildcard escaping rules as a known weak point.

2. **Channel** — begins with `#`, `&`, `+` or `!` and did not match above. Check `n` (must be a
   member), `m` (must be op or voiced), and bans (a banned member may not speak unless op or
   voiced). Failure → 404. Fan out to all members except the sender.
3. Contains `@` → `user@servername` or `user%host@servername`. Resolve against the local server in
   v1; ambiguity gives 407.
4. Otherwise a nickname → 401 if unknown. If the target is away, send 301 back to the sender —
   for PRIVMSG only, never for NOTICE.

Empty target → 411. Empty text → 412. Too many targets → 407.

NOTICE is identical except that it produces no automatic replies of any kind.

### 5.11 Liveness and flood control

**Liveness** (RFC 2813 §5.1): poll every connection. If nothing has been received from a peer
within the ping interval, send PING. If no PONG arrives within the timeout, close the connection
with an appropriate quit message. PING may be sent even on an active connection.

**Flood control** (RFC 2813 §5.8), applied to every client:

```
if flood_timer < now:  flood_timer = now
read available data
while flood_timer < now + 10:
    parse and execute one message
    flood_timer += 2        # plus any extra penalty for expensive commands
```

Effect: one message every two seconds sustained, with a burst allowance. Commands that generate
network-wide traffic (WHO with a broad mask, LIST, NAMES with no argument) carry extra penalty
seconds in the command table. Messages left unprocessed stay in the buffer for the next pass; the
buffer itself is capped, and overflow closes the connection.

RFC 2813 §5.8 exempts only services, and adds that services MAY be subject to it too. Exempting
operators as well is our decision, not the RFC's; it is conventional and it keeps an operator able
to act during an attack, but it also means a compromised operator account bypasses the main abuse
control. Make the exemption a config flag, defaulting to on.

### 5.12 Server links — what v1 must not preclude

Not implemented in v1, but these are the shapes the rest of the design has to stay compatible with:

- Handshake: PASS with version, flags and options, then SERVER with name, hopcount, token and info.
  A duplicate server name means a cycle in the tree, and the connection must be closed.
- Server tokens are per-link integers, not global identifiers. The `Server` entity therefore needs
  a per-link token map, not one field.
- Users are introduced between servers with the extended NICK form carrying nick, hopcount,
  username, host, server token, user modes and realname — never the client-style NICK/USER pair.
- Channel membership is bursted with NJOIN, which packs a member list with `@@` for creator, `@`
  for operator and `+` for voice.
- Burst order is fixed: servers, then clients, then channels. Server collisions must surface before
  nick collisions, because the collision point is where the network needs to split. Topics are
  deliberately not exchanged.
- A closing link generates one SQUIT per server behind it, and a QUIT for every client behind it,
  with the two-server-names quit message format reserved for splits. Clients must not be able to
  send a quit message in that format.

### 5.13 Async lookups

Both must be non-blocking (RFC 2813 §5.9).

- **DNS**: reverse-resolve the peer address, then forward-confirm. On mismatch or timeout, use the
  numeric address as the hostname. RFC 2812 §2.3.1 note 2: a hostname longer than 63 characters
  forces the numeric address, because messages are capped at 512 bytes. Cache results with a TTL.
  Run it concurrently with registration, not before it.
- **Ident** (RFC 1413): optional, off by default. When on, connect to port 113 with a short timeout
  and use the returned username. When it fails, prefix the client-supplied username with `~` to
  mark it unverified — a universal convention, though none of these RFCs define it. RFC 1459 §4.1.3
  recommends ident precisely because the USER command is trivially forged; it is still not
  authentication.

---

## 6. Operator and Administrator Interface

The server has no GUI. Its human-facing surfaces are the configuration file, the log, and the
operator command set.

### 6.1 Configuration

RFC 1459 §8.12 lists the minimum: which hosts may connect as clients, which may connect as servers,
which servers to connect out to, where the server is located, who administers it, and the
credentials for operator access. Both allow and deny rules are needed.

Proposed file (TOML, reloadable with REHASH):

```toml
[server]
name        = "irc.example.org"      # <= 63 chars; the grammar allows a dotless name,
                                     # but clients assume a dot — require one anyway
description = "Example IRC server"
motd_file   = "/etc/ircd/motd"
network     = "ExampleNet"

[[listen]]
host = "0.0.0.0"
port = 6667
tls  = false

[[listen]]
host      = "0.0.0.0"
port      = 6697
tls       = true
cert_file = "/etc/ircd/fullchain.pem"
key_file  = "/etc/ircd/privkey.pem"

[limits]
nick_length          = 9
channels_per_user    = 10
masks_per_channel    = 50
targets_per_message  = 4
sendq_bytes          = 1048576
ping_interval_s      = 120
ping_timeout_s       = 240
registration_timeout_s = 60

[access]
allow = ["*"]                        # host masks
deny  = []
max_connections_per_ip = 5

[[operator]]
name          = "admin"
host_mask     = "*@192.0.2.*"        # RFC 1459 §8.12.2: two credentials, not one
password_hash = "$argon2id$..."      # never plaintext

[admin]                              # feeds RPL_ADMINME .. RPL_ADMINEMAIL
location     = "City, Country"
organisation = "Example Org"
email        = "admin@example.org"   # required by the RFC
```

### 6.2 Operator commands

- **OPER** `<name> <password>` — checks the host mask first (`ERR_NOOPERHOST` 491 if the host is
  not configured for operator access), then the password (464). On success sets user mode `o` and
  replies 381.
- **KILL** `<nick> <comment>` — closes a client's connection. Operators only. Killing a server is
  refused (483). The comment must state the real reason and accumulates a kill-path as it crosses
  servers. Add the nick to the unavailable table afterwards to avoid kill loops.
- **WALLOPS** — to all users with mode `w`. RFC 2812 §4.7 recommends accepting it only from
  servers, because as a user command it was persistently abused. v1 follows that recommendation and
  exposes it to operators only.
- **REHASH** — re-read the config file, reply 382. Listener changes require a restart; limits,
  operator blocks, access rules and MOTD reload live.
- **DIE**, **RESTART** — both must be fully handled locally and never forwarded. Both gated on
  operator status; both can be disabled in config, since they are exactly the commands an
  illegitimately-obtained operator account would use.
- **CONNECT**, **SQUIT** — M6.

### 6.3 Logging and STATS

Structured logs to stdout: connection open/close with reason, registration, oper attempts (success
and failure), kills, and any protocol error that closes a connection. No message contents at
default level.

STATS queries required by RFC 2812 §3.4.4: `l` (connections with uptime and traffic), `m` (command
usage counts), `o` (configured operators), `u` (server uptime). Restrict `l` and `o` to operators.

---

## 7. Assumptions and Dependencies

**Assumptions**

- One process is enough. A single instance handling a few thousand connections is well within an
  event loop's reach; scaling past that means linking servers, which is the protocol's own answer.
- State lives in memory and is lost on restart. Acceptable, because the protocol assumes it.
- Clients are hostile until proven otherwise; peer servers, once linked, are trusted. RFC 2813 §3.1
  states this asymmetry directly.
- The character encoding is unspecified by the protocol. The server treats parameters as opaque
  bytes and only decodes for logging. Attempting to enforce UTF-8 would break clients.

**Dependencies**

- Python 3.12+, standard library only (`asyncio`, `ssl`, `socket`, `tomllib`).
- Dev-only: `pytest`, `ruff`, `mypy`.
- A TLS certificate for port 6697 (Let's Encrypt is sufficient).
- Ports 6667 and 6697 reachable; neither requires root.

**Constraints**

- The 512-byte message cap is absolute and cascades: it is why the nick limit is 9, why hostnames
  over 63 characters are replaced with numeric addresses, and why long NAMES and WHOIS replies must
  be split across several lines.
- No message ordering guarantees exist beyond per-connection FIFO.
- Compatibility with existing clients outranks strict RFC compliance where the two conflict. RFC
  7194 §2.1 says as much: implementations vary wildly and mostly treat the later RFCs as
  suggestions.

---

## 8. Testing Strategy

### 8.1 Unit

Parser and serialiser round-trips. Case folding, including the `{}|^` ↔ `[]\~` pairs. Mask
matching, including escapes. Mode-string parsing with the three-argument cap. Nick and channel name
validators.

### 8.2 Property and fuzz

Feed the parser random byte strings: it must never raise, never hang, and never produce a message
that violates its own invariants. Split inputs at every possible byte boundary to prove the framing
is buffer-boundary independent.

### 8.3 Integration

A test harness that opens real sockets and drives scripted exchanges, asserting on exact reply
lines. One scenario file per command group. Cases worth naming explicitly:

- Registration in all orders: PASS/NICK/USER, NICK/USER, USER/NICK, PASS after registration.
- Nick collision, nick change relaying, nick change while in three channels.
- JOIN against each of the seven failure conditions in §5.9, in the order given there. No RFC
  fixes that order, so the tests are pinning our choice, not a requirement — worth a comment in the
  test file so nobody "fixes" it later.
- Mode changes racing a KICK, to exercise the nick-history trace.
- PRIVMSG to `+m` as a non-voiced member, as a voiced member, as an operator, as a banned operator.
- NOTICE to a nonexistent nick produces **nothing**.
- A client that never reads: the send queue grows and the connection is dropped.
- A client sending 100 messages in one write: flood control paces it and nothing is lost.

### 8.4 Interoperability

Manual and scripted runs against irssi, WeeChat and HexChat, over both plaintext and TLS. These
clients are the real specification in practice.

### 8.5 Load

A synthetic client swarm: N connections, M channels, sustained message rate. Watch memory per
connection, event-loop lag, and fan-out cost for large channels.

---

## 9. Known Problems and Open Questions

The RFCs are unusually candid about their own defects, and a design document that ignores them just
rediscovers them later.

**Acknowledged protocol problems**

- *Scalability* — every server must know every other server, user and channel, and must be told the
  moment anything changes (RFC 2810 §6.1). This bounds network size.
- *Reliability* — a spanning tree means every link is a single point of failure, and congestion
  causes splits that themselves generate more traffic. Reconnection back-off must be slow on
  purpose (RFC 2810 §6.3).
- *Labels collide* — nicks, channels, servers and services each occupy a flat global namespace with
  user-chosen names. Channel delay and safe channels are mitigations, not fixes (RFC 2811 §6.1).
- *Mode propagation* — every server on the path revalidates a mode change, so a MODE can take
  effect on part of the network only (RFC 2811 §6.2).
- *Channel collisions are inclusive* — when a split heals, the merged channel contains everyone from
  both sides, and `k`/`l` conflicts have no resolution rule. This is the classic channel-takeover
  vector (RFC 2811 §6.3, §7.2).
- *Weak authentication* — PASS and OPER cross the wire in plaintext, and hostname/ident data is not
  trustworthy. TLS is the only real mitigation (RFC 2813 §7).
- *Resource exhaustion* — a single channel operator can set unlimited masks unless capped (RFC 2811
  §6.4).
- *Anonymity is cosmetic* — mode `a` masks origins client-side only; nothing is hidden at the
  server-to-server level, and clients should warn users (RFC 2811 §7.3).

**Open questions for review**

1. **Nick length.** RFC 2812 says 9, and also says clients should accept longer. Every modern
   network uses 16–32. Proposal: default 9 for conformance, config-overridable, advertised via
   `NICKLEN`.
2. **Safe channels.** Full `!` support is a large chunk of work (channel ids, the abuse window, the
   reop algorithm) for a channel type almost nobody uses. Proposal: parse and reject in v1, revisit
   after M6, when the collision problem it solves actually exists.
3. **`&` local channels.** Cheap now, and they only make sense once links exist. Proposal: support
   them from M2 so the scope logic is exercised early.
4. **`RPL_ISUPPORT` (005).** Not in any of these RFCs — it is a de facto standard every real client
   uses to learn limits. Omitting it makes clients guess wrong. Proposal: implement it, and note
   that RFC 2812 assigns 005 to `RPL_BOUNCE`, which nobody sends.
5. **`ERR_YOUWILLBEBANNED` (466)** has no defined text in RFC 2812. Proposal: skip it.
6. **Ident.** Default off. It is slow, mostly unanswered on modern hosts, and adds a registration
   round-trip for a username nobody should trust anyway.

---

## 10. Implementation Plan

| Milestone | Contents | Done when |
|---|---|---|
| **M1 — Skeleton** | Listener, Connection, parser/serialiser, dispatcher, registration (PASS/NICK/USER), welcome burst, PING/PONG, QUIT, PRIVMSG/NOTICE between users | Two irssi sessions can private-message each other |
| **M2 — Channels** | JOIN, PART, TOPIC, NAMES, LIST, KICK, INVITE; modes `o v i m n t k l b`; `#` and `&` | Three clients hold a moderated, keyed channel with ops and bans |
| **M3 — Channel completeness** | Modes `e I p s`; mask caps; `+` channels; the `unavailable` table and 437 paths; anonymous `a` and `q` | Every mode in §5.8 has a passing integration test |
| **M4 — Queries and operators** | WHO, WHOIS, WHOWAS, LUSERS, MOTD, VERSION, STATS, TIME, ADMIN, INFO, LINKS; OPER, KILL, WALLOPS, REHASH, DIE, RESTART; AWAY, ISON, USERHOST | A client's `/whois` and `/who` output is fully populated |
| **M5 — Hardening** | TLS on 6697, flood control, send-queue caps, connection caps, async DNS, registration timeout, structured logging | Load test at target connection count with no leaks |
| **M6 — Linking** | PASS/SERVER handshake, tokens, extended NICK, NJOIN, burst ordering, SQUIT, netsplit QUIT generation, nick and channel delay | Two instances link, share channels, survive a split and rejoin |

M1–M4 are the functional server. M5 is what makes it safe to expose. M6 is the one that turns the
Router from an abstraction into the reason the abstraction existed.

---

## 11. Traceability

| Requirement | Source | Component | Milestone |
|---|---|---|---|
| 512-byte framing, 15 params | RFC 2812 §2.3 | Parser (§5.4) | M1 |
| `{}|^` case folding | RFC 2812 §2.2 | Case folding (§3.2) | M1 |
| Registration order, USER bitmask | RFC 2812 §3.1 | Registration (§5.5) | M1 |
| Numerics 001–004 mandatory | RFC 2813 §5.2.1 | Registration (§5.5) | M1 |
| Channel types and scope | RFC 2811 §2.1–2.2 | Channel lifecycle (§5.7) | M2 |
| Channel mode semantics | RFC 2811 §4 | Channel modes (§5.8) | M2/M3 |
| Ban/exception/invite masks | RFC 2811 §4.3 | Channel modes (§5.8) | M3 |
| Mask-count cap | RFC 2811 §4.3, §6.4 | Limits (§3.5) | M3 |
| NOTICE generates no replies | RFC 2812 §3.3.2 | Dispatcher (§4.2) | M1 |
| Nick history for KILL/MODE/KICK | RFC 2813 §5.6 | Nickname handling (§5.6) | M4 |
| Nick delay | RFC 2813 §5.7 | `unavailable` table (§3.4) | M3 |
| Channel delay | RFC 2811 §5.1 | `unavailable` table (§3.4) | M6 |
| Ping-based liveness | RFC 2813 §5.1 | Liveness (§5.11) | M1 |
| Flood control algorithm | RFC 2813 §5.8 | Flood control (§5.11) | M5 |
| Send queue, drop on overflow | RFC 1459 §8.3–8.4 | Send queue (§5.3) | M5 |
| Non-blocking DNS and ident | RFC 2813 §5.9 | Async lookups (§5.13) | M5 |
| TLS on 6697 | RFC 7194 §1, §2 | Listeners (§5.1) | M5 |
| Config file contents | RFC 1459 §8.12 | Configuration (§6.1) | M4 |
| Operator host mask + password | RFC 1459 §8.12.2 | Operator commands (§6.2) | M4 |
| Link handshake and burst order | RFC 2813 §4.1, §5.3.2 | Server links (§5.12) | M6 |
| NJOIN membership burst | RFC 2813 §4.2.2 | Server links (§5.12) | M6 |
| SQUIT and split QUIT format | RFC 2813 §4.1.5–4.1.6 | Server links (§5.12) | M6 |

---

## 12. Glossary

**Ban mask** — a `nick!user@host` pattern with `*` and `?` wildcards; matching users cannot join
(mode `b`) unless an exception (`e`) matches.

**Burst** — the bulk state exchange when two servers link: servers, then clients, then channels.

**Casemapping** — the rule making nicks and channel names case-insensitive, including the
`{}|^` ↔ `[]\~` equivalences.

**Channel creator** — the user who created a `!` channel (mode `O`); can toggle modes ordinary
operators cannot.

**Channel delay** — a `#` channel that lost its operators to a split becomes temporarily
unavailable rather than being recreated.

**Channel operator (chanop)** — a member with mode `o`, shown as `@`; may KICK, MODE, INVITE and
TOPIC.

**Fan-out** — sending one message to many recipients, once per link rather than once per user.

**Hopcount** — distance in servers from a user or server to the receiving server; a local
connection is 0.

**IRC operator (oper)** — a user with mode `o`, authenticated via OPER; may KILL, SQUIT, CONNECT.

**Netsplit** — a server link failing, partitioning the network; produces SQUIT plus a QUIT per
affected client.

**Nick delay** — holding a released nickname unusable for a period after a KILL or split.

**Numeric reply** — a three-digit response code; the first parameter is always the recipient's
nick.

**Prefix** — the optional `:origin` at the start of a message identifying the true sender.

**Reop** — automatically restoring operator status on a `!` channel that has been opless too long
(mode `r`).

**Safe channel** — a `!` channel whose name includes a server-generated 5-character id, making
name collisions very unlikely.

**Send queue (sendq)** — per-connection outbound buffer; exceeding its cap closes the connection.

**Service** — a non-user client with restricted commands and broader access to server state; cannot
join channels.

**Spanning tree** — the only permitted server topology: acyclic, exactly one path between any two
servers.

**Token** — a per-link numeric identifier for a server, used in NICK and SERVICE messages between
servers. Not global.

**Trailing parameter** — the final parameter, introduced with a colon, allowed to contain spaces.

**Voice** — mode `v`, shown as `+`; lets a member speak on a moderated (`+m`) channel.

---

## 13. Review Log

Corrections made after a second pass against the RFC texts. Kept in the document so reviewers can
see what was checked and what changed.

**Errors found and fixed**

1. **PRIVMSG target resolution had the wrong branch order** (§5.10). The channel branch was tested
   first, which would have swallowed every `#`-prefixed host mask, since `#*.edu` matches both
   forms. RFC 2812's `chanstring` allows `*` and `?` inside channel names, so the grammar alone
   cannot separate them. Mask now tested first, keyed on the presence of a wildcard.
2. **Misstated RFC 2813 §3.3** (§4.1 rule 6). The document claimed a bad prefix from a client is
   "not fatal" per the RFC. It actually says the message MUST be discarded and the link SHOULD be
   dropped for clients, MUST for servers. RFC 1459 §2.3 says ignore silently. Both are now stated,
   with our choice and its reason.
3. **TRACE was contradictory.** §4.2 listed its numerics as in scope, §4.3 listed the command as
   deferred, and the milestone table omitted it. Resolved in favour of implementing the local-only
   form in M4, which RFC 2812 §3.4.8 requires and which costs almost nothing on a single server.
   CONNECT and SQUIT now have a defined answer (402) instead of being unspecified stubs.
4. **Flood-control exemptions overstated the RFC** (§5.11). RFC 2813 §5.8 exempts services only.
   Exempting operators is our decision and is now labelled as one, with the risk noted and a config
   flag proposed.
5. **USER parameters conflated the two RFCs** (§5.5). RFC 1459's `<hostname> <servername>` were
   replaced in RFC 2812 by `<mode> <unused>`; the text described the 2812 form and then explained
   why the 1459 fields are ignored, without saying they were different revisions.
6. **`ERR_NOPERMFORHOST` (463) was missing** from the error list (§4.2) even though §6.1 defines a
   host deny list that has to return it.
7. **Three cross-references pointed at the wrong sections** (§1.3, §1.4 table, §1.5): TLS is §5.1,
   not §5.2; the language-specific material is §5.3; the Router is described in §2.3.

**Claims that were unstated conventions, now labelled as such**

- User mode `Z` for TLS-connected clients (§5.1). RFC 7194 makes the mode optional and names no
  letter.
- The `~` prefix on unverified usernames (§5.13). Universal in practice, in none of these RFCs.
- The JOIN check ordering (§5.9, §8.3). No RFC fixes it; the tests pin our choice.
- A dot in the server name (§6.1). The `hostname` grammar permits a single label.

**Verified correct, no change needed**

All size limits against their sources: 512-byte messages and 15 parameters (RFC 2812 §2.3),
9-character nicknames (§1.2.1), 50-character channel names (RFC 2811 §2.1), 63-character server
names, 23-character keys, 10 channels per user (RFC 1459 §8.13), 3 argument-taking mode changes per
MODE (RFC 2812 §3.2.3).

Case folding including the `^` ↔ `~` pair that RFC 2812 adds to RFC 1459's `{}|` ↔ `[]\`, and the
resulting `CASEMAPPING=rfc1459` label.

The full channel mode set and its restrictions: `O` server-set only on `!` channels, `a` available
on `&` (ops) and `!` (creator, set-only) and nowhere else, `q` server-use-only, `r` creator-only on
`!`, `p` and `s` never both set, key and limit visible only to members.

The anonymous-channel rules: origin rewritten to `anonymous!anonymous@anonymous.`, the nickname
`anonymous` forbidden, QUIT replaced by PART, and WHO/WHOIS/NAMES concealment.

Safe-channel creation: `!` in place of the identifier on JOIN, a 5-character identifier over
`ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890`, and the ban on two safe channels sharing a short name.

The `RPL_NAMREPLY` visibility prefixes (`=` public, `*` private, `@` secret) and member prefixes
(`@` op, `+` voice).

Every numeric number-to-name pairing used in §4.2, including 005 being `RPL_BOUNCE` rather than
`RPL_ISUPPORT`, and 466 having no defined text.

The registration burst requirement (RFC 2813 §5.2.1), the NOTICE no-automatic-reply rule, the
numeric-never-from-a-client rule, `ERR_UNKNOWNCOMMAND` being for registered clients only, the
flood-control algorithm's constants, the nick-history obligation for KILL/MODE/KICK, the burst
ordering for links, the NJOIN prefix characters, and every RFC 7194 detail about port 6697.
