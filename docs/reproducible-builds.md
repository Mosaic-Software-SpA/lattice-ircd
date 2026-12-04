# Reproducible builds

The release binaries are built twice from different source paths with normalized
compiler paths, a fixed `SOURCE_DATE_EPOCH`, and incremental compilation off.
The two outputs must be byte-for-byte identical.

## Verify locally

```bash
scripts/reproducible-build.sh
```

The script extracts `HEAD` twice, builds each copy with:

- `SOURCE_DATE_EPOCH` set to the commit time;
- `CARGO_INCREMENTAL=0`;
- `RUSTFLAGS=--remap-path-prefix=<source>=/usr/src/lattice-ircd`;
- `CFLAGS`/`CXXFLAGS` with `-ffile-prefix-map` and `-fdebug-prefix-map` for the
  same virtual path;
- `cargo build --release --locked`.

It prints the two SHA-256 values for `ircd` and `ircd-cert` and exits non-zero if
they differ. A typical successful run looks like:

```text
ircd       <hash>  <hash>
ircd-cert  <hash>  <hash>
```

The `reproducible` GitHub Actions workflow runs this check on every `v*` tag and
on manual dispatch. It does not replace the normal gauntlet.

## Release payloads

The `aur-bin` workflow writes `SHA256SUMS` for both binaries into the prebuilt
payload before attaching it to the GitHub Release. The payload archive is
written with sorted entries and fixed ownership and mtimes, so identical
binaries produce an identical asset checksum on every run. To verify a
downloaded payload against a local rebuild:

```bash
scripts/reproducible-build.sh
sha256sum -c SHA256SUMS
```

The second command must run inside the extracted payload directory. The hashes
depend on the release tag; do not compare hashes from different releases.

## Limits

Reproducibility is guaranteed for the pinned Rust toolchain, the committed
`Cargo.lock`, and the build environment used by the workflow. Distribution
packages may compile with a different Rust version, C compiler, linker, or
`makepkg.conf` flags (for example LTO), so an AUR rebuild is not expected to
match the release payload byte for byte. The source tarball checksum is
independent of those factors and is verified by the PKGBUILD.

`packaging/aur` is excluded from release source archives through
`.gitattributes export-ignore`; `scripts/make-release-tarball.sh` additionally
sorts entries, fixes ownership and mtimes, normalizes file modes so the
caller's umask cannot leak into the archive, writes a GNU-format tar, and
disables the gzip timestamp. The checksum is therefore stable across
packaging-only commits.

## Source archives

The `aur-bin` workflow publishes `lattice-ircd-<version>.tar.gz` when it is
triggered by a `v*` tag and prints its SHA-256 in the job summary. The
`lattice-ircd` AUR PKGBUILD must use that checksum, because the archive the
PKGBUILD downloads is the one the workflow published. Manual
`workflow_dispatch` runs deliberately do not overwrite the source asset, so a
retry cannot change a checksum that AUR already trusts.
