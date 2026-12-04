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
payload before attaching it to the GitHub Release. To verify a downloaded
payload against a local rebuild:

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
sorts entries, fixes ownership and mtimes, and disables the gzip timestamp so the
tarball checksum is stable across packaging-only commits.
