# Connecting clients

Lattice accepts only:

- TLS 1.3;
- the `X25519MLKEM768` key-exchange group;
- a client certificate signed by the configured CA, using an ML-DSA key;
- a client that verifies the server certificate against `ca.pem` and checks the
  configured server name.

A client without all of those cannot complete the handshake. There is no
plaintext or classical-crypto fallback.

## Recommended: `lattice-client`

`lattice-client` is the supported bridge for IRC clients that cannot negotiate
post-quantum TLS, and the supported path for automatic renewal. It accepts
plaintext IRC on `127.0.0.1:6667` only and opens a fresh TLS 1.3
`X25519MLKEM768` mutual-TLS connection to Lattice for every local client. It
renews the certificate automatically and atomically swaps it in for new
connections.

```bash
lattice-client import \
  --account alice \
  --server irc.mosiac.software:6697 \
  --registrar https://irc.mosiac.software/register \
  --cert alice.pem --key alice-key.pem --ca ca.pem

lattice-client run
lattice-client status
```

`import` verifies that the certificate names the account and contains the
private key's public key, and installs the directory `0700`, key `0600`, and
certificate/CA `0644`. `run` refuses a non-loopback listener. At ten days
remaining (checked every six hours) it signs a renewal challenge with the
current key, verifies the returned certificate against the pinned CA and the
local public key, and replaces the certificate atomically. Existing IRC
sessions continue on the old certificate until reconnect.

Browser-issued keys are seed-format PKCS#8 and are signed in-process without
OpenSSL. If you imported a legacy OpenSSL expanded key on OpenBSD, set
`openssl = "/usr/local/bin/eopenssl35"` in `client.toml` (or expose an
`openssl` shim in `PATH`).

Point Halloy at the bridge:

```toml
[servers.lattice]
nickname = "alice"
server = "127.0.0.1"
port = 6667
use_tls = false
channels = ["#lattice"]
autoconnect = true
```

The loopback hop is plaintext but never leaves the machine. Do not bind the
bridge to a non-loopback address; the client refuses it.

## Direct connection (PQ-capable clients)

The client's TLS library must support TLS 1.3, `X25519MLKEM768`, and ML-DSA
certificates. With OpenSSL 4.1.1:

```bash
openssl version
openssl list -signature-algorithms | grep ML-DSA-65
```

Issue a client credential on the CA host:

```bash
lattice-ircd-cert issue-client --dir /path/to/ca --name mynick
```

Copy only `mynick.pem`, `mynick-key.pem`, and `ca.pem` to the client host. The
CA private key stays with the signer/CA host and is never placed on a client.

Smoke-test the connection before configuring the client:

```bash
openssl s_client -connect irc.example.com:6697 -tls1_3 \
  -groups X25519MLKEM768 \
  -cert mynick.pem -key mynick-key.pem \
  -CAfile ca.pem \
  -verify_return_error \
  -verify_hostname irc.example.com -servername irc.example.com
```

A successful handshake prints `Verification: OK` and
`Negotiated TLS1.3 group: X25519MLKEM768`. Configure the client to use TLS with
the same certificate, key, CA, and server name.

## Legacy manual bridge for clients without PQ TLS

Some clients cannot negotiate post-quantum TLS yet. Halloy 2026.10, for
example, pins rustls with the `ring` provider, which supports neither
`X25519MLKEM768` nor ML-DSA. Such clients can connect through a small
loopback-only bridge. The bridge accepts plaintext IRC on `127.0.0.1` and makes
the PQ mutual-TLS connection to Lattice using the client certificate.

The server still enforces PQ mutual TLS. Only the client-local hop is
plaintext, and it is bound to loopback.

### 1. Requirements

- `socat`
- OpenSSL 4.1.1 with ML-DSA and `X25519MLKEM768` support
- a dedicated client certificate, key, and `ca.pem`

### 2. Install the client credential

On the client host:

```bash
install -d -m 700 "$HOME/.config/lattice-ircd/client"
install -m 644 mynick.pem ca.pem "$HOME/.config/lattice-ircd/client/"
install -m 600 mynick-key.pem "$HOME/.config/lattice-ircd/client/"
```

### 3. Create the bridge script

`~/.config/lattice-ircd/lattice-bridge.sh`:

```sh
#!/bin/sh
exec openssl s_client \
  -connect 127.0.0.1:6697 \
  -tls1_3 \
  -groups X25519MLKEM768 \
  -cert "$HOME/.config/lattice-ircd/client/mynick.pem" \
  -key "$HOME/.config/lattice-ircd/client/mynick-key.pem" \
  -CAfile "$HOME/.config/lattice-ircd/client/ca.pem" \
  -verify_return_error \
  -verify_hostname irc.example.com \
  -servername irc.example.com \
  -quiet
```

```bash
chmod 700 "$HOME/.config/lattice-ircd/lattice-bridge.sh"
```

Change `irc.example.com` to the server name in the certificate (or use
`-verify_ip 127.0.0.1` when the certificate carries that IP SAN and you connect
by address).

### 4. Run the bridge as a user service

`~/.config/systemd/user/lattice-bridge.service`:

```ini
[Unit]
Description=Lattice post-quantum TLS bridge
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/socat TCP-LISTEN:6667,bind=127.0.0.1,reuseaddr,fork EXEC=%h/.config/lattice-ircd/lattice-bridge.sh
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now lattice-bridge
```

Verify it before starting the client:

```bash
{ printf 'NICK test\r\nUSER test 0 * :test\r\n'; sleep 2; } \
  | timeout 6 nc 127.0.0.1 6667
```

A `001` welcome numeric means the bridge, PQ handshake, client certificate,
and server are all working.

### 5. Configure Halloy

Add this to Halloy's `config.toml` (Flatpak path:
`~/.var/app/org.squidowl.halloy/config/halloy/config.toml`):

```toml
[servers.lattice]
nickname = "mynick"
server = "127.0.0.1"
port = 6667
use_tls = false
channels = ["#lattice"]
autoconnect = true
```

Reload Halloy's configuration from the sidebar or restart Halloy. The
`lattice` network appears and connects through the bridge.

### Native Halloy configuration (future PQ-capable builds)

Halloy uses `sasl.external` as the place where it loads a TLS client
certificate, even though Lattice does not implement SASL. Once Halloy's TLS
provider supports `X25519MLKEM768` and ML-DSA, the direct configuration is:

```toml
[servers.lattice-native]
nickname = "mynick"
server = "irc.example.com"
port = 6697
use_tls = true
root_cert_path = "/path/to/ca.pem"

[servers.lattice-native.sasl.external]
cert = "/path/to/mynick.pem"
key = "/path/to/mynick-key.pem"
disconnect_on_failure = false
```

For Flatpak, files referenced by Halloy must live inside the sandbox, for
example under `~/.var/app/org.squidowl.halloy/config/halloy/client/`. Keep the
private key `0600`. The bridge setup above avoids this because `socat` runs
outside the sandbox.

Do not use the native block with Halloy 2026.10: its rustls+ring TLS stack
cannot negotiate the required PQ group or verify an ML-DSA certificate. It will
fail the handshake even with the correct certificate paths.

## Security notes

- One live session per client certificate. Registering again with a certificate
  that already owns a registered session disconnects the older session with
  `ERROR :Connection replaced by a new session`. Issue a separate certificate
  per device; sharing one certificate makes the devices displace each other.
- The bridge listener must remain bound to `127.0.0.1`. Binding it to
  `0.0.0.0` exposes a plaintext credential-bearing endpoint to the network.
- Loopback is not private to one user: without a bridge password, **any
  process of any local user** can connect to the bridge and use the client
  certificate. Set `local_password` in the client configuration (16 to 128
  printable ASCII characters) and enter the same value as the "server
  password" in the IRC client. The bridge then requires `PASS <password>` as
  the first line, checks it in constant time, never forwards it, and opens no
  upstream connection for a client that does not send it. The password crosses
  loopback in plaintext, so it stops other local users but not root or a
  process that can read the configuration file. On a multi-user host, set it.
- The client keeps its configuration and credential in a directory only the
  owner can enter (mode `0700`). It creates that directory if it is missing,
  but it never changes the permissions of an existing one: pointing `--config`
  at a file in a shared directory is refused with an error.
- The CA private key must never be placed on the IRC server or the client. The
  optional registration signer holds it in a separate, networkless process; the
  client needs only its own certificate/key and `ca.pem`.
- The bridge is a client-side adapter, not a TLS-terminating proxy in front of
  the server. The server always sees a PQ mutual-TLS connection.
- Remove the bridge and use a native client configuration once the client's TLS
  stack supports `X25519MLKEM768` and ML-DSA.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `tls alert handshake failure` | client did not offer `X25519MLKEM768`; verify the client TLS library and the bridge `-groups` option |
| `certificate verify failed` | wrong CA, wrong server name, or expired certificate |
| `no peer certificate` | CA or hostname verification failed before the client certificate was requested |
| `connection refused` | server not listening, or `lattice-bridge` is not running |
| `socat: not found` | install `socat` |
| bridge works with `nc` but not Halloy | reload Halloy's configuration or check that it points at `127.0.0.1:6667` with `use_tls = false` |
