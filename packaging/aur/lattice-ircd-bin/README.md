# AUR package — `lattice-ircd-bin`

This is the prebuilt variant of `lattice-ircd`. It installs the release binaries
as `/usr/bin/lattice-ircd` and `/usr/bin/lattice-ircd-cert`, the hardened unit,
the sysusers account, example configuration, docs, and licenses. It does not
compile anything and conflicts with the source package (`lattice-ircd`).

The payload is a release asset named:

```text
lattice-ircd-<pkgver>-x86_64.tar.gz
```

with this layout:

```text
lattice-ircd-<pkgver>-x86_64/
  usr/bin/lattice-ircd
  usr/bin/lattice-ircd-cert
  usr/share/doc/lattice-ircd/{README,SECURITY,CHANGELOG}.md
  usr/share/licenses/lattice-ircd-bin/{LICENSE-MIT,LICENSE-APACHE}
  etc/lattice-ircd/ircd.toml.example
  etc/lattice-ircd/motd.example.txt
```

The unit and sysusers file are AUR auxiliary sources, not part of the payload.

## Building

The GitHub workflow `.github/workflows/aur-bin.yml` runs on a `v*` tag. It:

1. builds and tests the release binaries inside an `archlinux:latest` container;
2. creates the payload and attaches it to the matching GitHub Release;
3. substitutes the real repository into `_github_repo`, refreshes checksums with
   `updpkgsums`, and runs `makepkg` for `lattice-ircd-bin`;
4. uploads the built package, PKGBUILD, and generated `.SRCINFO` as workflow
   artifacts.

For a local build, publish the payload first and set `_github_repo` to the
repository that hosts the release. Then:

```bash
cd packaging/aur/lattice-ircd-bin
updpkgsums
makepkg -f
```

The committed payload checksum matches the current published release
(`0.1.3`). The `aur-bin` workflow rewrites `pkgver` and refreshes all
checksums with `updpkgsums` in a scratch copy before building, so a release
does not modify the recipe in this tree. The unit and sysusers checksums are
stable.

## AUR notes

- `provides=('lattice-ircd')` and `conflicts=('lattice-ircd')` prevent installing
  the prebuilt and source packages side by side; they own the same paths.
- The prebuilt package is `x86_64` only. `aarch64` needs a native or cross build
  and a matching `arch` entry plus release asset.
- Publish the package by copying the generated `PKGBUILD`, `.SRCINFO`, unit,
  sysusers, and install file into your AUR checkout and pushing.
- Configuration and revocation reload through the operator-authenticated IRC
  `REHASH` command; there is no `ExecReload`.
