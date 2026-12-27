# OpenBSD ports skeleton — `net/lattice-ircd`

This is a copy-ready skeleton for the OpenBSD ports tree. It is **not
submitted**. It still describes 0.1.3 and has no `distinfo`: `make makesum`
creates that in a ports tree. For a newer release, set `V` in the `Makefile`
and regenerate `crates.inc` first; the steps below use 0.1.3 as the example.

## Layout

| Path | Purpose |
| --- | --- |
| `Makefile` | port recipe using `devel/cargo` |
| `crates.inc` | 142 crate distfiles from `Cargo.lock`, with licenses |
| `pkg/DESCR` | package description |
| `pkg/PLIST` | files, `_lattice_ircd` account, `@sample` configs |
| `pkg/README` | pkg_add message: certificates, OpenSSL shim, rcctl |
| `pkg/lattice_ircd.rc` | rc.d script; service name is `lattice_ircd` |

The binaries are installed under the distribution names `lattice-ircd` and
`lattice-ircd-cert`, not the upstream Cargo target names. OpenBSD rc.d script
names may contain only letters, digits, and underscores, so the service is
`lattice_ircd` even though the package is `lattice-ircd`.

The port uses Rust's `--ignore-rust-version` because OpenBSD 8.0 packages Rust
1.98.1 while the workspace pins 1.100.0. Remove those overrides when
`lang/rust` reaches 1.100.0. See
[`docs/adr/0004-bsd-platform-support.md`](../../../../docs/adr/0004-bsd-platform-support.md).

`security/openssl/3.5` is a runtime dependency for `lattice-ircd-cert`;
OpenBSD installs it as `eopenssl35`, and `pkg/README` explains the `openssl`
shim. The server links no OpenSSL.

## Release-day steps

The release tarball is produced deterministically by
`scripts/make-release-tarball.sh` and attached to the GitHub release by the
`aur-bin` workflow on a `v*` tag.

1. Tag `v0.1.3` and publish `lattice-ircd-0.1.3.tar.gz` (the `aur-bin` workflow
   does this). Alternatively run:

   ```sh
   scripts/make-release-tarball.sh 0.1.3 dist
   ```

2. Copy the skeleton into a ports tree checkout:

   ```sh
   cp -R packaging/openbsd-ports/net/lattice-ircd /usr/ports/net/
   ```

3. Fetch and hash the main distfile plus all crate distfiles. This creates
   `distinfo`:

   ```sh
   cd /usr/ports/net/lattice-ircd
   make makesum
   ```

4. Re-generate the crate list from the extracted `Cargo.lock` and compare it
   with the committed file:

   ```sh
   make modcargo-gen-crates
   make modcargo-gen-crates-licenses
   ```

5. Check the installed file list and the port:

   ```sh
   make update-plist
   make portcheck 2>/dev/null || /usr/ports/infrastructure/bin/portcheck
   ```

6. Add the account to `infrastructure/db/user.list` (the skeleton uses UID/GID
   906, which was free when it was written; use the ID assigned during review
   if it differs):

   ```text
   906	_lattice_ircd	_lattice_ircd	net/lattice-ircd
   ```

7. Build and test. `make test` skips PQ coverage unless an ML-DSA `openssl` is
   first in `PATH`; use the shim from `pkg/README` and set
   `IRCD_REQUIRE_PQ_TESTS=1` for the full suite:

   ```sh
   make
   make test
   make package
   ```

8. Submit the port to `ports@openbsd.org` with `sendbug(1)`, or attach the
   directory as described in the OpenBSD porting guide.

## Why `--locked` in the recipe

`MODCARGO_BUILD_ARGS` and `MODCARGO_TEST_ARGS` pass `--locked`, so the port
always builds the exact dependency set recorded in `Cargo.lock`. `crates.inc`
must be regenerated whenever that lockfile changes.
