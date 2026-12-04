# Service installation

These are source-install units for the upstream `ircd` target. Distribution
packages use the project name **Lattice** and the binary names `lattice-ircd`
and `lattice-ircd-cert`.

AUR variants:

- `packaging/aur/lattice-ircd/` builds from source;
- `packaging/aur/lattice-ircd-bin/` installs a prebuilt x86_64 payload produced
  by `.github/workflows/aur-bin.yml`.

Each directory has its own README with build and submission steps.

Both units run `ircd` as an unprivileged `ircd` user and assume this layout:

| Path | Purpose |
| --- | --- |
| `/usr/local/bin/ircd` | release binary (`cargo build --release`) |
| `/etc/ircd/ircd.toml` | validated configuration |
| `/etc/ircd/certs/` | server certificate, server key, client CA certificate |
| `/run/ircd/ircd.pid` | SysV init pid file (created at start) |

The CA **private** key belongs offline, never in `/etc/ircd`. Issue client
credentials on the CA host and copy only the server certificate, server key, and
CA certificate to the server.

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

## Verify the deployment

```bash
openssl s_client -connect <host>:6697 -tls1_3 -groups X25519MLKEM768 \
    -cert client.pem -key client-key.pem -CAfile ca.pem -verify_return_error
```

A client without a certificate, with a classical-only key exchange, or with a
revoked fingerprint must not reach the `001` welcome.
