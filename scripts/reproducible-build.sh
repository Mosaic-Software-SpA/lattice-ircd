#!/bin/sh
# Verify that a release build is reproducible from two different source paths.
#
# Usage: scripts/reproducible-build.sh [VERSION]
#
# The script extracts HEAD twice, normalizes the source path in Rust and C
# compilation, fixes SOURCE_DATE_EPOCH to the commit time, disables incremental
# compilation, builds twice, and compares the two binaries byte for byte.
set -eu

VERSION=${1:-}
if [ -z "$VERSION" ]; then
    VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
fi
if [ -z "$VERSION" ]; then
    echo "error: cannot determine the workspace version" >&2
    exit 1
fi

EPOCH=$(git log -1 --format=%ct)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT INT TERM

for variant in a b; do
    source_dir="$WORK/$variant/lattice-ircd-$VERSION"
    mkdir -p "$source_dir"
    git archive --format=tar HEAD | tar -x -C "$source_dir"

    (
        cd "$source_dir"
        SOURCE_DATE_EPOCH=$EPOCH \
        CARGO_INCREMENTAL=0 \
        RUSTFLAGS="--remap-path-prefix=$source_dir=/usr/src/lattice-ircd" \
        CFLAGS="-O2 -ffile-prefix-map=$source_dir=/usr/src/lattice-ircd -fdebug-prefix-map=$source_dir=/usr/src/lattice-ircd" \
        CXXFLAGS="-O2 -ffile-prefix-map=$source_dir=/usr/src/lattice-ircd -fdebug-prefix-map=$source_dir=/usr/src/lattice-ircd" \
        cargo build --release --locked --quiet
    )
done

status=0
for binary in ircd ircd-cert; do
    first="$WORK/a/lattice-ircd-$VERSION/target/release/$binary"
    second="$WORK/b/lattice-ircd-$VERSION/target/release/$binary"
    first_hash=$(sha256sum "$first" | cut -d' ' -f1)
    second_hash=$(sha256sum "$second" | cut -d' ' -f1)
    printf '%-10s %s  %s\n' "$binary" "$first_hash" "$second_hash"
    if [ "$first_hash" != "$second_hash" ]; then
        echo "error: $binary is not reproducible" >&2
        status=1
    fi
done

exit "$status"
