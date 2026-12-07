#!/bin/sh
# Create a deterministic source tarball for a release.
#
# Usage: scripts/make-release-tarball.sh [VERSION] [OUTPUT_DIR] [GIT_REF]
# Defaults: the workspace version from Cargo.toml, dist/, and HEAD
#
# The archive is built from GIT_REF, honors .gitattributes export-ignore
# (packaging/aur is excluded), sorts entries, fixes ownership and mtime, and
# disables the gzip timestamp, so the checksum is reproducible.
set -eu

# Keep the archive independent of the caller's umask and locale.
umask 022
LC_ALL=C
export LC_ALL

VERSION=${1:-}
if [ -z "$VERSION" ]; then
    VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
fi
if [ -z "$VERSION" ]; then
    echo "error: cannot determine the workspace version" >&2
    exit 1
fi
OUTPUT_DIR=${2:-dist}
GIT_REF=${3:-HEAD}
ROOT="lattice-ircd-$VERSION"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT INT TERM
mkdir -p "$STAGE/$ROOT"
git archive --format=tar "$GIT_REF" | tar -x -C "$STAGE/$ROOT"

# git archive stores 644/755, but extraction can apply the caller's umask.
# Normalize so the same commit always produces the same modes.
find "$STAGE/$ROOT" -type d -exec chmod 755 {} +
find "$STAGE/$ROOT" -type f -perm -u+x -exec chmod 755 {} +
find "$STAGE/$ROOT" -type f ! -perm -u+x -exec chmod 644 {} +

mkdir -p "$OUTPUT_DIR"
tar --format=gnu --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner \
    -C "$STAGE" -cf - "$ROOT" | gzip -n -9 > "$OUTPUT_DIR/$ROOT.tar.gz"

echo "$OUTPUT_DIR/$ROOT.tar.gz"
sha256sum "$OUTPUT_DIR/$ROOT.tar.gz"
