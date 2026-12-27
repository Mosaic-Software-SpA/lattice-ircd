# Registration service and automatic renewal

The registration portal issues short-lived ML-DSA-65 client certificates for
Lattice. It does not change the IRC listener's policy: TLS 1.3,
`X25519MLKEM768`, and a client certificate from the Lattice CA are still
mandatory. The portal only changes how a user obtains that certificate and how
it is renewed.

## Architecture

```text
Browser (WASM)                         Public host
  ML-DSA-65 keygen                        relayd/httpd (TLS, Let's Encrypt)
  proof of work                            |
  possession signature                     v
        |                              lattice-registrar (loopback :8080, no CA key)
        | HTTPS                                  |
        +--------------------------------------->+
                                               | Unix socket
                                               v
                                         lattice-signer (no network)
                                               |
                                               v
                                         Lattice CA key + SQLite
```

- The **web service** validates input, enforces salted IP/subnet/global rate
  limits, serves the static UI, and forwards a narrow JSON request over a Unix
  socket. It never reads `ca-key.pem`.
- The **signer** owns the CA key, the account database, challenge state, and the
  global daily cap. It has no network listener and re-validates every request.
- The **browser** generates the keypair and keeps the private key. The server
  receives only the public key, a signature proving possession, and the PoW
  solution.
- **`lattice-client`** is the recommended bridge and renewal client. It exposes
  plaintext IRC on `127.0.0.1` only, makes a fresh PQ mutual-TLS connection per
  local client, and renews automatically.

The full design rationale and rejected alternatives are in
[`docs/adr/0005-public-registration.md`](adr/0005-public-registration.md).

## Build

```bash
cargo build --release --locked --all-features

# Static UI (requires wasm-pack and the wasm32-unknown-unknown target)
rustup target add wasm32-unknown-unknown
crates/registrar-ui/build-static.sh
```

The static UI is written to `crates/registrar-ui/static/`:

```text
static/index.html
static/app.js
static/style.css
static/aup.txt
static/pkg/registrar_ui.js
static/pkg/registrar_ui_bg.wasm
```

Binaries:

- `target/release/lattice-registrar` — public web service
- `target/release/lattice-signer` — isolated signer and admin CLI
- `target/release/lattice-client` — user bridge and renewal client

## First-time setup (OpenBSD, same host as the IRC server)

This is the deployment the project owner chose: the portal is on the same host
as the IRC listener, and the CA key remains on that host. The web and signer
processes are separated by user and Unix socket (OpenBSD has no network
namespaces; the signer simply opens no network socket, and under systemd it
additionally runs with `PrivateNetwork=true`). For a
higher-assurance deployment, see **Separate signing host** below.

### 1. Accounts and directories

```sh
groupadd _lattice_signer
groupadd _lattice_registrar
useradd -c "Lattice signer" -d /var/db/lattice-signer -g _lattice_signer \
  -G _lattice_registrar -s /sbin/nologin _lattice_signer
useradd -c "Lattice registrar" -d /var/db/lattice-registrar -g _lattice_registrar \
  -s /sbin/nologin _lattice_registrar

install -d -o _lattice_signer -g _lattice_signer -m 700 /var/db/lattice-signer
install -d -o _lattice_registrar -g _lattice_registrar -m 700 /var/db/lattice-registrar
install -d -o _lattice_signer -g _lattice_registrar -m 2750 /var/run/lattice-registrar
install -d -o root -g wheel -m 755 /etc/lattice-registrar
install -d -o root -g wheel -m 755 /var/www/lattice-registrar
```

The setgid bit on `/var/run/lattice-registrar` makes the signer's socket group
`_lattice_registrar`, so the web user can connect without sharing the signer's
user or the CA directory.

### 2. CA custody

The portal uses the existing CA, moved out of the IRC server's config tree so
the IRC user can never traverse to it:

```sh
install -d -o root -g wheel -m 755 /etc/lattice-signer
mv /etc/lattice-ircd/ca /etc/lattice-signer/ca
chown -R _lattice_signer:_lattice_signer /etc/lattice-signer/ca
chmod 700 /etc/lattice-signer/ca
chmod 600 /etc/lattice-signer/ca/ca-key.pem
```

Only the signer user may read the CA key. Issuing writes a short-lived
extension file in the same directory, so that directory is writable by the signer even though the key
itself is `0600`. The web and IRC server run as different users and cannot read
it.

The IRC server keeps its own copies of `server.pem`, `server-key.pem`, and
`ca.pem` in `/etc/lattice-ircd/certs/`; it needs no access to the CA directory.

### 3. Signer configuration

```sh
install -m 640 -o root -g _lattice_signer \
  signer.example.toml /etc/lattice-registrar/signer.toml
```

Edit `/etc/lattice-registrar/signer.toml`:

- `database = "/var/db/lattice-signer/signer.db"`
- `ca_dir = "/etc/lattice-signer/ca"`
- `socket = "/var/run/lattice-registrar/signer.sock"`
- On OpenBSD set `openssl = "/usr/local/bin/eopenssl35"`. The base-system
  `openssl` is LibreSSL and cannot sign ML-DSA. This path is used for every
  OpenSSL invocation in the signer, including certificate issuance and
  imported-certificate verification; it does not depend on `PATH`.
  Certificate issuance otherwise uses the in-process `ircd-cert` library.

Start it:

```sh
rcctl enable lattice_signer
rcctl start lattice_signer
```

The signer refuses to start if the CA files are missing, `ca-key.pem` is
group/world-readable, or another process is already listening on the socket.

### 4. Web configuration

```sh
openssl rand -out /etc/lattice-registrar/rate-salt 32
chown _lattice_registrar:_lattice_registrar /etc/lattice-registrar/rate-salt
chmod 600 /etc/lattice-registrar/rate-salt

install -m 640 -o root -g _lattice_registrar \
  registrar-web.example.toml /etc/lattice-registrar/web.toml
```

Edit `/etc/lattice-registrar/web.toml`:

- `static_dir = "/var/www/lattice-registrar"`
- `irc_server = "irc.mosiac.software:6697"`
- `trust_forwarded_for = true` only because the TLS terminator is loopback.

Copy the UI:

```sh
cp -R crates/registrar-ui/static/. /var/www/lattice-registrar/
find /var/www/lattice-registrar -type d -exec chmod 755 {} \;
find /var/www/lattice-registrar -type f -exec chmod 644 {} \;
```

Start it:

```sh
rcctl enable lattice_registrar
rcctl start lattice_registrar
```

The web process binds `127.0.0.1:8080` and refuses a non-loopback bind.

### 5. Public TLS with Let's Encrypt

Use Let's Encrypt only for the web UI. It does not replace the IRC listener's
ML-DSA certificate and cannot issue client certificates. A minimal OpenBSD
setup:

`/etc/acme-client.conf`:

```conf
authority letsencrypt {
    api url "https://acme-v02.api.letsencrypt.org/directory"
    account key "/etc/acme/letsencrypt-privkey.pem"
}

domain irc.mosiac.software {
    alternative names { }
    domain key "/etc/ssl/private/irc-web.key"
    domain full chain certificate "/etc/ssl/irc-web.crt"
    sign with letsencrypt
}
```

`/etc/httpd.conf` serves only the ACME challenge on port 80:

```conf
server "irc.mosiac.software" {
    listen on * port 80
    location "/.well-known/acme-challenge/*" {
        root "/acme"
        request strip 2
    }
    location "*" {
        block return 404
    }
}
```

`/etc/relayd.conf` terminates TLS and forwards to the loopback web service.
`keypair` is a TLS option in the protocol block, and certificate and key are
separate `tls` directives:

```conf
table <registrar> { 127.0.0.1 }

http protocol "https" {
    match header set "X-Forwarded-For" value "$REMOTE_ADDR"
    match header set "X-Forwarded-Proto" value "https"
    tcp { nodelay }
    tls keypair "irc.mosiac.software" cert "/etc/ssl/irc-web.crt"
    tls keypair "irc.mosiac.software" key "/etc/ssl/private/irc-web.key"
}

relay "registrar" {
    listen on egress port 443 tls
    protocol "https"
    forward to <registrar> port 8080
}
```

Run `acme-client irc.mosiac.software`, then enable `httpd` and `relayd`.
Allow TCP 80 (ACME) and 443 in `pf.conf`; keep 8080 loopback-only. Renew daily
from root's crontab; `relayd` reloads the certificate on `HUP`:

```cron
17 3 * * * acme-client irc.mosiac.software && rcctl reload relayd
```

The application sets HSTS, CSP, `X-Content-Type-Options`, frame denial, and
no-store caching for API responses.

### 6. Bootstrap the existing administrator

The public form reserves administrative names. Import the existing manual
credential so it can use the renewal API:

```sh
lattice-signer --config /etc/lattice-registrar/signer.toml \
  import-account --name admin --cert /etc/lattice-signer/ca/admin.pem
```

This verifies the certificate against the CA with OpenSSL, stores only its
public key and metadata, and does **not** copy the private key. Keep the
private key with the administrator.

A revoked account, in any upper/lower-case spelling, cannot be imported. To
make one active again deliberately, set `allow_revoked_import = true` in
`signer.toml`, import a newly issued certificate, and set it back to `false`.
Certificates that were revoked stay in the revocation file.

### 7. Firewall and service checks

```sh
pfctl -sr | grep -E '6697|443'
netstat -an -f inet | grep -E '6697|8080'
rcctl check lattice_signer
rcctl check lattice_registrar
curl -fsS http://127.0.0.1:8080/healthz
```

`/healthz` checks the signer over the Unix socket. It returns 503 if the signer
is down.

## systemd and SysV init

Linux service files are under `packaging/systemd/` and `packaging/init.d/`.
Create the service accounts with `packaging/sysusers/lattice-registrar.conf`
(`systemd-sysusers`), or by hand: users `lattice-signer` and
`lattice-registrar`, each with its own group, and `lattice-signer` also a
member of `lattice-registrar`. Install
`packaging/tmpfiles/lattice-registrar.conf` in `/etc/tmpfiles.d/` (or create
`/run/lattice-registrar` as a `2750` directory owned by
`lattice-signer:lattice-registrar`; the SysV signer script creates it at every
start). The units confine state to `/var/lib/lattice-signer` and
`/var/lib/lattice-registrar`, so set `database` to a path under those
directories and the socket to `/run/lattice-registrar/signer.sock` in both
configuration files. Then:

```sh
systemctl daemon-reload
systemctl enable --now lattice-signer lattice-registrar
```

The signer unit has `PrivateNetwork=true` and allows only `AF_UNIX`. The web
unit allows loopback TCP and the signer socket. Both use `ProtectSystem=strict`,
`NoNewPrivileges`, an empty capability set, and a syscall filter.

## Separate signing host (recommended hardened deployment)

The signer's only interface is a Unix socket. To move it to another host:

1. Run `lattice-signer` on a dedicated host with its own copy (or HSM-backed
   equivalent) of the CA key. Do not put the CA key on the web host.
2. Carry the signer socket over an authenticated, encrypted transport. One
   option is WireGuard plus a Unix-socket proxy on each side:

   ```sh
   # signer host, inside the WireGuard interface address space
   socat TCP-LISTEN:9000,bind=10.44.0.2,reuseaddr,fork \
     UNIX-CONNECT:/var/run/lattice-registrar/signer.sock

   # web host
   socat UNIX-LISTEN:/var/run/lattice-registrar/signer.sock,fork,mode=660 \
     TCP:10.44.0.2:9000
   ```

   Firewall TCP 9000 so only the web host's WireGuard address can reach it,
   and keep both listeners off the public interface. Alternatively, forward
   the Unix socket over an SSH stream and terminate it locally with the same
   `socat` pattern.

3. Keep the signer's filesystem, database, and CA key on separate disks or
   volumes from the public web service. Rotate the CA only with a planned
   re-enrollment.
4. If a signing appliance or HSM is used, replace the in-process `ircd-cert`
   call in `crates/registrar/src/issuer.rs` with the appliance API and keep the
   same `CertificateIssuer` trait so validation remains in Rust.

The default same-host deployment is a deliberate tradeoff: it isolates the CA
key by user and socket (plus a private network namespace under systemd) but
does not survive host root
compromise.

## API

All bodies are strict JSON (`deny_unknown_fields`), capped at 32 KiB by
default. Errors are `{"error":"..."}` with 400, 403, 409, 429, or 503. API
responses are `Cache-Control: no-store`.

### `GET /register/api/config`

```json
{"registration_enabled":true,"terms_version":"2026-12-07","irc_server":"irc.mosiac.software:6697"}
```

### `POST /register/api/challenge`

```json
{"account":"alice"}
```

```json
{"nonce":"<64 hex>","difficulty":18,"expires_at":1765000000}
```

The challenge is bound to the account and purpose, expires in ten minutes, and
can be consumed once.

### `POST /register/api/register`

```json
{
  "account": "alice",
  "spki_pem": "-----BEGIN PUBLIC KEY-----\n...",
  "signature": "<6618 hex>",
  "nonce": "<challenge nonce>",
  "pow_solution": "<hex counter>",
  "accepted_terms": true,
  "terms_version": "2026-12-07",
  "website": ""
}
```

The signed message is:

```text
lattice-register-v1
<account>
<nonce>
<sha256 of the canonical DER SubjectPublicKeyInfo, lowercase hex>
```

`website` is a honeypot and must be empty. On success the response is a
[`IssuedCertificate`](#issued-certificate).

### `POST /register/api/renew/challenge`

```json
{"account":"alice"}
```

Same shape as `/register/api/challenge`; the nonce purpose is `renew`.

### `POST /register/api/renew`

```json
{"account":"alice","nonce":"<nonce>","signature":"<6618 hex>"}
```

The signed message is:

```text
lattice-renew-v1
<account>
<nonce>
```

The signer verifies the signature against the stored public key, requires an
active account, and enforces the minimum renewal interval outside the renewal
window. The response is an `IssuedCertificate`. Old certificates remain valid
until expiry.

### Issued certificate

```json
{
  "account": "alice",
  "certificate_pem": "-----BEGIN CERTIFICATE-----\n...",
  "ca_pem": "-----BEGIN CERTIFICATE-----\n...",
  "fingerprint": "sha256:<64 hex>",
  "expires_at": 1767000000
}
```

## User flow with `lattice-client`

The portal offers three downloads: `<account>.pem`, `<account>-key.pem`, and
`ca.pem`. On the user's machine:

```sh
lattice-client import \
  --account alice \
  --server irc.mosiac.software:6697 \
  --registrar https://irc.mosiac.software/register \
  --cert alice.pem --key alice-key.pem --ca ca.pem

lattice-client run
```

`import` verifies that the certificate names the account, contains the key's
public key and is signed by the given CA, then installs the directory `0700`, the key `0600`, and the
certificate/CA `0644`. It refuses to overwrite existing files without
`--force`. A forced import resets the other client settings but keeps
`local_password`; when the existing file cannot be read it stops instead of
dropping the password.

`run` listens on `127.0.0.1:6667`, refuses a non-loopback listener, opens a
fresh TLS 1.3 `X25519MLKEM768` mutual-TLS connection per local client, and
checks for renewal every six hours. At ten days remaining it requests a new
certificate, verifies the returned certificate and CA pin, and atomically
replaces the certificate. New connections use the new certificate; existing
IRC sessions continue on the old one until reconnect.

`lattice-client status` shows the account, CN, fingerprint, days remaining,
whether renewal is due, and the configured server. `lattice-client renew
--force` performs an immediate renewal (still subject to the signer's
interval unless inside the renewal window).

### Halloy

```toml
[servers.lattice]
nickname = "alice"
server = "127.0.0.1"
port = 6667
use_tls = false
channels = ["#lattice"]
autoconnect = true
```

The local hop is plaintext but loopback-only. Do not expose the bridge port.

## Administration

```sh
# list / stats
lattice-signer --config /etc/lattice-registrar/signer.toml list
lattice-signer --config /etc/lattice-registrar/signer.toml stats

# revoke
lattice-signer --config /etc/lattice-registrar/signer.toml revoke --name alice
```

Revocation appends the fingerprint of every unexpired certificate the account
was issued (not only the latest: a renewed-away certificate stays valid until
it expires) to `revocation_file`, then sets the account to `revoked` and
refuses future challenges. The command prints each fingerprint it denylisted.
If the file cannot be written the account stays active and the command fails;
run it again, it is idempotent. The IRC server does not watch the file: run
the operator `REHASH` command, which reloads the denylist and immediately
disconnects any session using a revoked certificate. The account
name cannot be re-registered publicly after revocation; an administrator can
re-import a new certificate or delete the row deliberately.

## Security controls

| Control | Where |
| --- | --- |
| Browser-side keygen; private key never sent | WASM UI |
| Possession signature over a domain-separated challenge | Signer |
| One-time, account/purpose-bound, expiring nonces | Signer SQLite |
| SHA-256 proof of work | Browser + signer |
| Per-IP, per-subnet, global fixed-window limits | Web SQLite |
| Salted IP hashes only (no raw addresses) | Web |
| Global daily account cap enforced by signer | Signer |
| Unique and reserved account names | Signer |
| CA key unreadable by web/IRC users | Filesystem + process split |
| Signer has no network listener | systemd/rc.d + code |
| Strict JSON, body caps, no unknown fields | Web |
| CSP with `wasm-unsafe-eval`, HSTS, nosniff, frame denial | Web middleware |
| CA pinning on renewal | `lattice-client` |
| Atomic certificate replacement; key permissions checked | `lattice-client` |
| Loopback-only plaintext bridge | `lattice-client` |

## Privacy and retention

- No email address is collected.
- The web process stores only salted SHA-256 hashes of addresses and /24 or
  /64 networks, with fixed windows and an automatic cleanup horizon; no raw
  IP is retained and nothing older than the documented maximum is kept.
- The signer stores account name, public key, SPKI hash, certificate
  fingerprint, expiry, timestamps, status, and source. No private keys.
- Logs contain no private keys, request bodies, or raw IP addresses.
- Account and certificate metadata is retained until 30 days after expiry.
  The signer deletes portal accounts and certificate records past that point
  (hourly, while it is serving requests), which frees the name; abandoned
  registrations are deleted after an hour. Revoked accounts and
  administrator-imported accounts are kept: a revoked name must stay taken,
  and revocation records persist while the server uses the denylist.

## Tests

```bash
# Signer, web, real CA, Unix socket, and real PQ bridge
cargo test -p registrar

# Client import, bridge, PQ echo server, and TLS renewal
cargo test -p lattice-client

# CA signing command
cargo test -p ircd-cert

# Static UI build and Node smoke test
crates/registrar-ui/build-static.sh
wasm-pack build crates/registrar-ui --target nodejs --out-dir /tmp/lattice-ui-node
node scripts/test-registrar-ui.mjs /tmp/lattice-ui-node
```

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `healthz` returns 503 | signer is down, socket group/mode is wrong, or `/run/lattice-registrar` is not setgid |
| `cannot restrict permissions on .../ca-key.pem` | signer user does not own the CA directory |
| `OpenSSL failed: Algorithm ML-DSA-65 not found` | `openssl` on `PATH` is LibreSSL or too old; use `eopenssl35` or the shim |
| Browser says "registration is unavailable" | web cannot reach the signer socket, or TLS termination is misconfigured |
| Renewal says "certificate is not due" | outside the 10-day window and inside the 7-day minimum interval |
| `challenge is too new` | client posted before the 2-second minimum age; retry after the challenge |
| Halloy cannot connect | bridge not running, wrong loopback port, or `use_tls = true` |
| `certificate verify failed` in the IRC handshake | certificate not signed by the configured CA, expired, revoked, or wrong server name |
