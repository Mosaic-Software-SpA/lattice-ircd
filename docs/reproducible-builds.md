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
downloaded payload:

```bash
sha256sum -c SHA256SUMS
```

Run it inside the extracted payload directory. This confirms the binaries in
the archive are the ones the workflow built; it does not compare them with a
local rebuild. The payload is compiled in an Arch Linux container with that
distribution's current Rust, so `scripts/reproducible-build.sh` on another
toolchain is not expected to print the same hashes. To reproduce a payload,
rebuild inside the same container image and package versions, at the release
tag. The hashes depend on the release tag; do not compare hashes from
different releases.

## Limits

The `reproducible` workflow shows that two builds with the pinned Rust
toolchain, the committed `Cargo.lock`, and one build environment are
identical. It does not build the published payloads. Distribution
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
PKGBUILD downloads is the one the workflow published. A manual
`workflow_dispatch` run must be started from the tagged commit (the workflow
refuses any other) and re-uploads the assets while the release is still a
draft; the archive is deterministic, so a retry produces the same checksum.
Once the release is published the workflow refuses to touch it.
