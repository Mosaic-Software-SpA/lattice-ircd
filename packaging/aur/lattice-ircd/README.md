# AUR package — `lattice-ircd`

Lattice is the distribution name for this post-quantum IRC server. The Cargo
targets remain `ircd` and `ircd-cert`; the package installs them as
`lattice-ircd` and `lattice-ircd-cert`.

A prebuilt x86_64 alternative is available as `lattice-ircd-bin`; the two
packages conflict because they own the same paths.

## Installed layout

| Path | Contents |
| --- | --- |
| `/usr/bin/lattice-ircd` | server binary |
| `/usr/bin/lattice-ircd-cert` | ML-DSA CA/credential and Argon2id tool |
| `/etc/lattice-ircd/ircd.toml.example` | annotated configuration |
| `/etc/lattice-ircd/motd.example.txt` | example MOTD |
| `/usr/lib/systemd/system/lattice-ircd.service` | hardened unit |
| `/usr/lib/sysusers.d/lattice-ircd.conf` | unprivileged service account |

The service account is `lattice-ircd:lattice-ircd`, with no home, no shell, and
no supplementary groups. The unit runs with an empty capability set,
`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateDevices`,
`PrivateTmp`, `ProtectProc=invisible`, a `@system-service` syscall filter, an
address-family allowlist, and journal-only logging. It reads `/etc/lattice-ircd`
read-only and binds an unprivileged port.

## Build locally

```bash
cd packaging/aur/lattice-ircd
makepkg -f          # build only
makepkg -si         # build and install (resolves dependencies)
```

The committed `source` entry is the published release tarball
(`lattice-ircd-0.1.3.tar.gz`) and its checksum. The tarball is generated
deterministically by `scripts/make-release-tarball.sh`: it builds from the
tagged commit, honors `.gitattributes` export-ignore (which excludes
`packaging/aur`), sorts archive entries, fixes ownership and mtimes, and
disables the gzip timestamp. To build an unreleased checkout, generate the
tarball locally, point `source` at `lattice-ircd-$pkgver.tar.gz`, and run
`updpkgsums`:

```sh
scripts/make-release-tarball.sh 0.1.3 dist
cd packaging/aur/lattice-ircd
# edit source=("lattice-ircd-$pkgver.tar.gz" ...)
updpkgsums
```

On a machine whose Rust comes from rustup rather than the Arch packages, use
`makepkg -f --nodeps` after installing the build tools.

## Before uploading to the AUR

1. Generate the release tarball and publish it at a stable URL:
   ```bash
   scripts/make-release-tarball.sh 0.1.3 dist
   ```
2. Point `source` at that URL and update `sha256sums`.
   `sha256sum dist/lattice-ircd-0.1.3.tar.gz` prints the deterministic hash.
3. Regenerate metadata and validate:
   ```bash
   makepkg --printsrcinfo > .SRCINFO
   namcap PKGBUILD
   namcap lattice-ircd-*.pkg.tar.zst
   ```
4. Submit the directory (PKGBUILD, `.SRCINFO`, unit, sysusers, install file).

## After installation

```bash
cp /etc/lattice-ircd/ircd.toml.example /etc/lattice-ircd/ircd.toml
install -d -o root -g lattice-ircd -m 0750 /etc/lattice-ircd/certs
# issue and copy server.pem, server-key.pem, ca.pem, then:
systemctl enable --now lattice-ircd
journalctl -u lattice-ircd -f
```

Configuration and revocation reload through the operator-authenticated IRC
`REHASH` command. There is deliberately no `ExecReload`: a signal cannot carry
the authentication a trust-store change deserves.
