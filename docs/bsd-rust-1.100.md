# Building the pinned Rust 1.100.0 toolchain on OpenBSD 8.0

- **Status:** Verified 2026-12-04 on OpenBSD 8.0/amd64.
- **Purpose:** Run the workspace without `--ignore-rust-version` on OpenBSD
  when the packaged Rust is older than the pinned 1.100.0.

OpenBSD 8.0 packages Rust 1.98.1, and the OpenBSD ports tree carries 1.99.1.
The exact pinned toolchain can nevertheless be built from the upstream source
using the OpenBSD 1.99.0 amd64 bootstrap and the OpenBSD `lang/rust` patch set.

The result on OpenBSD 8.0/amd64 was:

```text
rustc 1.100.0 (0ef1bc386 2026-11-09) (built from a source tarball)
cargo 1.100.0 (3acc79c0c 2026-11-05) (built from a source tarball)
rustfmt 1.11.0
clippy 0.1.100
```

The workspace then passed `cargo build --release --workspace --locked`, fmt,
clippy, doc tests, and all 166 tests with `IRCD_REQUIRE_PQ_TESTS=1`, without
`--ignore-rust-version`. The release server also completed a live
`X25519MLKEM768` + ML-DSA-65 mutual-TLS session through the OpenBSD rc.d unit.

## Host requirements

- OpenBSD 8.0 or newer, amd64.
- 8 GiB RAM (the port's `datasize` check needs at least 3 GiB), 8 vCPUs
  recommended, and about 25 GiB of free disk for the source, build tree, and
  installed toolchain.
- Packages: `python-3.14.7p0`, `ninja`, `llvm-22.1.8p10`, `bash`, `tarlz`,
  `lzip`, `cmake`, `gmake`, and `xz`. Base `clang`/`c++` and `perl` are used.
- Raise the datasize soft limit in the build shell: `ulimit -d 8388608`.

## Inputs

| Input | Value |
| --- | --- |
| Rust source | `rustc-1.100.0-src.tar.xz` from `https://static.rust-lang.org/dist/` |
| Source SHA-256 | `90dab90b8084eb57c35ae2b1d0b70c8e5138ace6023b22c60a5a400f586f63b2` |
| Bootstrap | `rustc-bootstrap-amd64-1.99.0.tar.lz` from the OpenBSD port's `semarie/openbsd-rustc-bootstrap` release |
| Bootstrap SHA-256 (base64, as in the port `distinfo`) | `ojiLm9PqxmeNAZBZ6GoqR+/Cr4IF48NxCZT8ewBCqPo=` |
| Patches | `openbsd/ports` `lang/rust` at version 1.99.1, commit `f4828dd81c7cf0bd30ecc7fc5b731f410e965cfd` |

OpenBSD's base `tar` does not auto-decompress xz, so decompress first. `tarlz`
extracts the bootstrap `.tar.lz`.

```sh
xz -dk rustc-1.100.0-src.tar.xz
tar -xf rustc-1.100.0-src.tar
tarlz -xf rustc-bootstrap-amd64-1.99.0.tar.lz
```

## Patches

Apply the OpenBSD `lang/rust` 1.99.1 patch set from the source root with
`patch -p0 --forward --batch`. The set used for this verification was
`openbsd/ports` commit `f4828dd81c7cf0bd30ecc7fc5b731f410e965cfd`. In 1.100.0:

- `compiler/rustc_llvm/build.rs` and `library/unwind/src/lib.rs` already contain
  the upstreamed changes; the attempts are ignored.
- The `src/bootstrap/src/lib.rs` `-O` filter patch no longer has a target (the
  filter is gone).
- The `src/doc/rustc/src/platform-support/openbsd.md` hunk is docs-only and can
  be skipped because `docs = false`.
- The remaining compiler, std, bootstrap, vendor, and script patches apply.

The OpenBSD port's post-patch adjustments are also needed:

```sh
for f in vendor/*/.cargo-checksum.json; do
    sed -i.bak 's/"files":{[^}]*}/"files":{}/' "$f"
done
for f in vendor/openssl-sys*/build/main.rs; do
    sed -i.bak \
        -e "/ => ('.', '.'),/h" \
        -e "/ => ('.', '.', '.'),/h" \
        -e "/_ => version_error(),/{g; s/(.*) =>/_ =>/; }" "$f"
done
```

The vendored OpenSSL-sys in 1.100.0 already understands OpenSSL 3.x/4.x, so the
second loop may be a no-op; keeping it matches the port recipe.

## Build configuration

Place this `config.toml` in the source root. It mirrors the OpenBSD port with a
local install prefix and the vendored crates.

```toml
change-id = 134650

[build]
rustc = "/home/bsd/rustbuild/rust-bootstrap-1.99.0/bin/rustc"
cargo = "/home/bsd/rustbuild/rust-bootstrap-1.99.0/bin/cargo"
python = "/usr/local/bin/python3"
vendor = true
extended = true
tools = ["cargo", "clippy", "rustdoc", "rustfmt"]
docs = false
verbose = 2
host = ["x86_64-unknown-openbsd"]
target = ["x86_64-unknown-openbsd"]

[install]
prefix = "/home/bsd/rust-1.100"
sysconfdir = "/home/bsd/rust-1.100/etc"
mandir = "man"

[rust]
channel = "stable"
codegen-tests = false
verbose-tests = true
deny-warnings = false
lld = false
compress-debuginfo = "off"
dist-src = false

[llvm]
static-libstdcpp = false
ninja = true
cxxflags = "-O2 -pipe -fno-ret-protector -mno-retpoline"

[target.x86_64-unknown-openbsd]
llvm-config = "/usr/local/bin/llvm-config-22"
```

## Build and install

```sh
export PATH=/home/bsd/rustbuild/rust-bootstrap-1.99.0/bin:/usr/local/bin:$PATH
export LD_LIBRARY_PATH=/home/bsd/rustbuild/rust-bootstrap-1.99.0/lib
export CARGO_HOME=/home/bsd/rustbuild/cargo-home
export TMPDIR=/home/bsd/rustbuild/tmp
export LIBGIT2_NO_PKG_CONFIG=1 LIBSSH2_NO_PKG_CONFIG=1
ulimit -d 8388608
python3 x.py build --stage 2 --jobs=8
python3 x.py install --jobs=8
```

The stage-2 build completed in about 20 minutes and the install in about
15 minutes on 8 vCPUs; the install rebuilt some tools and used roughly 5.4 GiB
for `build/`. The installed toolchain is about 487 MiB. The installed `rustc`,
`cargo`, `rustfmt`, and `clippy` all work without `LD_LIBRARY_PATH`; the build
shell below sets it defensively for the bootstrap and build tools.

## CI: prebuilt toolchain

`.github/workflows/bsd.yml` contains an opt-in `openbsd-exact` job. It consumes
a prebuilt toolchain asset instead of building Rust in CI:

1. Publish `rust-1.100.0-x86_64-unknown-openbsd.tar.gz` as an asset on a
   GitHub Release (for example tag `rust-toolchain-1.100.0`). The archive must
   contain the top-level `rust-1.100/` directory produced by `x.py install`.
2. Set these repository variables (Settings → Secrets and variables → Actions →
   Variables):
   - `OPENBSD_RUST_TOOLCHAIN_RELEASE` = the release tag, e.g.
     `rust-toolchain-1.100.0`
   - `OPENBSD_RUST_TOOLCHAIN_SHA256` = the SHA-256 of the uploaded asset

The job downloads and verifies the asset on the Ubuntu host, syncs it into the
OpenBSD VM, extracts it to `$HOME`, and runs fmt/clippy/tests/doc/release without
`--ignore-rust-version`. If either variable is unset, the job is skipped and the
packaged-Rust compatibility job remains the fast path.

The toolchain built for this verification is available locally at
`/home/cassidy/.cache/irc-bsd/openbsd/rust-1.100.0-x86_64-unknown-openbsd.tar.gz`
with SHA-256
`73ccc84a94f926c3295eeb2990cb5586c5f2eda4c4f81c1fe99875276d1786ee`. Publish that
asset (or a rebuilt equivalent) and use its actual digest for the variable.

## Using it for this workspace

```sh
cd irc
export PATH=/home/bsd/rust-1.100/bin:/home/bsd/bin:/usr/local/bin:$PATH
export LD_LIBRARY_PATH=/home/bsd/rust-1.100/lib
export RUSTC=/home/bsd/rust-1.100/bin/rustc
cargo build --release --workspace --locked
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
IRCD_REQUIRE_PQ_TESTS=1 cargo test --workspace --locked
```

No `--ignore-rust-version` is needed once the custom 1.100.0 `cargo` and
`rustc` are first in `PATH`. The packaged OpenBSD Rust 1.98.1 compatibility
path remains available for CI and for users who do not want to build a
compiler.
