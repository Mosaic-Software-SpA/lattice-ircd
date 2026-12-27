# Service installation

These are source-install units for the upstream `ircd` target. systemd, SysV,
and OpenBSD/FreeBSD rc.d units are provided. Distribution packages use the
project name **Lattice** and the binary names `lattice-ircd` and
`lattice-ircd-cert`; the units below use the source-install name `ircd`.

AUR variants:

- `packaging/aur/lattice-ircd/` builds from source;
- `packaging/aur/lattice-ircd-bin/` installs a prebuilt x86_64 payload produced
  by `.github/workflows/aur-bin.yml`.

Each directory has its own README with build and submission steps.

## AUR release checklist

The AUR recipes are updated after the owner tags a release; they intentionally
stay at the last published version until then.

1. Create and push `vX.Y.Z`. The `aur-bin` workflow builds and tests the
   release, attaches `lattice-ircd-X.Y.Z.tar.gz` and the per-architecture
   prebuilt payloads, and uploads a `lattice-ircd-bin` artifact containing a
   refreshed `PKGBUILD` and `.SRCINFO`.
2. In a checkout of the tag, update `packaging/aur/lattice-ircd/PKGBUILD`
   (`pkgver`, and the source checksum printed in the workflow summary), then
   regenerate the metadata:

   ```sh
   cd packaging/aur/lattice-ircd
   makepkg --printsrcinfo > .SRCINFO
   namcap PKGBUILD
   ```

3. For `lattice-ircd-bin`, use the `PKGBUILD`/`.SRCINFO` from the workflow
   artifact, or fetch the published payload and run `updpkgsums` locally.
4. Commit the recipe updates in each AUR repository.

## OpenBSD ports skeleton

`packaging/openbsd-ports/net/lattice-ircd/` is a copy-ready port for the
OpenBSD ports tree. It uses `devel/cargo`, installs the binaries as
`lattice-ircd` and `lattice-ircd-cert`, ships the `lattice_ircd` rc.d service
and `_lattice_ircd` account, and depends on `security/openssl/3.5` for ML-DSA
credential issuance. The service name uses an underscore because OpenBSD rc.d
rejects dashes in script names.

The skeleton is not submitted and has no `distinfo` until the matching release
asset exists. Release-day steps (`make makesum`, `make update-plist`,
`portcheck`, the `user.list` entry) are in its README. Until `lang/rust`
reaches 1.100.0, the port passes `--ignore-rust-version`, matching the OpenBSD
CI job.

The units run `ircd` as an unprivileged `ircd` user and assume this layout:

| Path | Purpose |
| --- | --- |
| `/usr/local/bin/ircd` | release binary (`cargo build --release`) |
| `/etc/ircd/ircd.toml` | validated configuration (Linux and OpenBSD) |
| `/etc/ircd/certs/` | certificate material (Linux and OpenBSD) |
| `/usr/local/etc/ircd/ircd.toml` | validated configuration (FreeBSD ports layout) |
| `/usr/local/etc/ircd/certs/` | certificate material (FreeBSD ports layout) |
| `/run/ircd/ircd.pid` | SysV init pid file (created at start) |
| `/var/run/ircd.pid` | FreeBSD rc.d pid file (created by daemon(8)) |

The CA **private** key belongs to the isolated registration signer, never in
the IRC server's configuration directory and never readable by the IRC or web
users. Issue client credentials with the signer (or on a dedicated CA host) and
copy only the server certificate, server key, and CA certificate to the IRC
server. A same-host deployment is supported by the signer/web split; see
[`docs/registration.md`](../docs/registration.md) for the separate-host option.

## Registration and client units

The optional registration split adds these source-install units:

| Path | Purpose |
| --- | --- |
| `/usr/local/bin/lattice-signer` | isolated CA signer (no network) |
| `/usr/local/bin/lattice-registrar` | loopback web API |
| `/usr/local/bin/lattice-client` | user bridge and renewal client |
| `/etc/lattice-registrar/signer.toml` | signer configuration |
| `/etc/lattice-registrar/web.toml` | web configuration |
| `/var/db/lattice-signer/` | signer database |
| `/var/db/lattice-registrar/` | rate-limit database |
| `/var/run/lattice-registrar/` | setgid socket directory (`2750`, signer owns, web group can connect) |
| `/etc/lattice-registrar/rate-salt` | random 32-byte salt, mode `0600` |
| `/var/www/lattice-registrar/` | built UI, read-only to the web user |

The service users are `lattice-signer`/`lattice-registrar` on Linux and
`_lattice_signer`/`_lattice_registrar` on OpenBSD. The signer unit has
`PrivateNetwork=true` and only `AF_UNIX`; the web unit binds loopback and
terminates public TLS in relayd/nginx/Caddy. Install
`packaging/sysusers/lattice-registrar.conf` for the service accounts and
`packaging/tmpfiles/lattice-registrar.conf` for the shared socket directory.
On systemd hosts the units confine state to `/var/lib/lattice-signer` and
`/var/lib/lattice-registrar` and the socket to `/run/lattice-registrar`; the
`/var/db` and `/var/run` paths in the table are the OpenBSD layout.

```bash
# Linux
install -m 0644 packaging/systemd/lattice-signer.service /etc/systemd/system/
install -m 0644 packaging/systemd/lattice-registrar.service /etc/systemd/system/
install -m 0644 packaging/tmpfiles/lattice-registrar.conf /etc/tmpfiles.d/
systemctl daemon-reload
systemctl enable --now lattice-signer lattice-registrar

# OpenBSD
install -m 0755 packaging/openbsd/lattice_signer /etc/rc.d/lattice_signer
install -m 0755 packaging/openbsd/lattice_registrar /etc/rc.d/lattice_registrar
rcctl enable lattice_signer lattice_registrar
rcctl start lattice_signer lattice_registrar
```

## Create the account and layout

```bash
useradd --system --home-dir /var/lib/ircd --shell /usr/sbin/nologin ircd
install -d -o root -g ircd -m 0750 /etc/ircd /etc/ircd/certs
install -o root -g ircd -m 0640 server-key.pem /etc/ircd/certs/server-key.pem
install -o root -g ircd -m 0644 server.pem ca.pem /etc/ircd/certs/
install -o root -g ircd -m 0640 ircd.toml /etc/ircd/ircd.toml
```

The service needs read access to the server key. The unit sets `UMask=0077`,
`ProtectSystem=strict`, and `ReadOnlyPaths=/etc/ircd`; the server writes nothing.

## systemd

```bash
install -m 0644 packaging/systemd/ircd.service /etc/systemd/system/ircd.service
systemctl daemon-reload
systemctl enable --now ircd
systemctl status ircd
journalctl -u ircd -f
```

The unit is hardened with an empty capability set, `NoNewPrivileges`,
`PrivateDevices`, `PrivateTmp`, `ProtectSystem=strict`, `ProtectHome`,
`ProtectProc=invisible`, a `@system-service` syscall filter, and a single
address-family allowlist. It binds an unprivileged port. To use a port below
1024, add `CAP_NET_BIND_SERVICE` to both `CapabilityBoundingSet` and
`AmbientCapabilities`; do not disable the rest of the sandbox. `ProtectProc` and
`ProcSubset` require systemd 247 or newer; remove those two lines on older
releases and keep the remaining hardening.

There is intentionally no `ExecReload`: a signal cannot authenticate a
configuration change. Reload with `REHASH` from an oper session, which also
reloads the revocation list.

## SysV init

```bash
install -m 0755 packaging/init.d/ircd /etc/init.d/ircd
update-rc.d ircd defaults     # Debian/Ubuntu
# chkconfig --add ircd        # RHEL-family SysV
service ircd start
service ircd status
```

The script requires `start-stop-daemon` and runs the daemon with `--chuid
ircd:ircd`. Override `DAEMON`, `CONFIG`, `USER`, `GROUP`, `PIDFILE`, or
`RUST_LOG` in `/etc/default/ircd`.

`reload` returns LSB status 3 (unimplemented) and explains that `REHASH` is the
authenticated path; `force-reload` restarts the service.

## OpenBSD rc.d

Create the service account and the layout (as root):

```sh
groupadd ircd
useradd -g ircd -s /sbin/nologin -d /var/ircd -m ircd
install -d -o root -g ircd -m 0750 /etc/ircd /etc/ircd/certs
install -o root -g ircd -m 0640 server-key.pem /etc/ircd/certs/server-key.pem
install -o root -g ircd -m 0644 server.pem ca.pem /etc/ircd/certs/
install -o root -g ircd -m 0640 ircd.toml /etc/ircd/ircd.toml
```

Install and start the unit:

```sh
install -m 0755 packaging/openbsd/ircd /etc/rc.d/ircd
rcctl enable ircd
rcctl start ircd
rcctl check ircd
```

The service runs as `ircd`, logs to syslog with tag `ircd` at `daemon.info`,
and uses `/etc/ircd/ircd.toml` by default. Override the default arguments with
`ircd_flags` in `/etc/rc.conf.local`; the rc.d script deliberately does not
implement `rcctl reload` because a signal cannot authenticate a configuration
change. A reload attempt is logged to syslog and points at the authenticated
`REHASH` command.

OpenBSD's `openssl` package installs the ML-DSA-capable binary as
`/usr/local/bin/eopenssl35`. `ircd-cert` and the PQ test fixtures call
`openssl` from `PATH`, so expose it under that name for those commands (the
server itself does not use OpenSSL):

```sh
mkdir -p "$HOME/bin"
ln -s /usr/local/bin/eopenssl35 "$HOME/bin/openssl"
PATH="$HOME/bin:$PATH" ircd-cert show --cert /etc/ircd/certs/server.pem
```

## FreeBSD rc.d

Create the service account and the layout (as root):

```sh
pw groupadd ircd
pw useradd -n ircd -g ircd -s /usr/sbin/nologin -d /var/db/ircd -m
install -d -o root -g ircd -m 0750 /usr/local/etc/ircd /usr/local/etc/ircd/certs
install -o root -g ircd -m 0640 server-key.pem /usr/local/etc/ircd/certs/server-key.pem
install -o root -g ircd -m 0644 server.pem ca.pem /usr/local/etc/ircd/certs/
install -o root -g ircd -m 0640 ircd.toml /usr/local/etc/ircd/ircd.toml
```

Install and start the unit:

```sh
install -m 0755 packaging/freebsd/ircd /usr/local/etc/rc.d/ircd
sysrc ircd_enable=YES
service ircd start
service ircd status
```

The unit runs the server through `daemon(8)`, drops to the `ircd` user, writes
`/var/run/ircd.pid`, and sends output to syslog with tag `ircd` at `notice`
priority. Set `ircd_config` in `/etc/rc.conf` to use another configuration
file; `ircd_flags` would be passed to `daemon(8)`. `service ircd reload` intentionally fails and points at the authenticated `REHASH` command.
FreeBSD 15.1 base OpenSSL 3.5 already provides ML-DSA, so the default
`/usr/bin/openssl` is sufficient for `ircd-cert`.

## Verify the deployment

```sh
openssl s_client -connect <host>:6697 -tls1_3 -groups X25519MLKEM768 \
    -cert client.pem -key client-key.pem -CAfile ca.pem -verify_return_error
```

On OpenBSD, prefix the command with the `PATH` containing the `openssl` shim
described above. On FreeBSD, the base OpenSSL works.

A client without a certificate, with a classical-only key exchange, or with a
revoked fingerprint must not reach the `001` welcome.
