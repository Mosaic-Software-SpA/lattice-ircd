#!/bin/sh
# Verify that every local source file named in an AUR recipe matches the
# checksum pinned in its PKGBUILD and .SRCINFO. A stale pin makes `makepkg`
# refuse the package.
#
# Usage: scripts/check-aur-checksums.sh [recipe-directory...]
set -eu

if [ "$#" -eq 0 ]; then
    set -- packaging/aur/lattice-ircd packaging/aur/lattice-ircd-bin
fi

status=0
for recipe in "$@"; do
    for file in "$recipe"/*.service "$recipe"/*.sysusers; do
        [ -f "$file" ] || continue
        sum=$(sha256sum "$file" | cut -d' ' -f1)
        for pinned in "$recipe/PKGBUILD" "$recipe/.SRCINFO"; do
            if [ ! -f "$pinned" ]; then
                echo "::error::$pinned is missing" >&2
                status=1
            elif ! grep -q "$sum" "$pinned"; then
                echo "::error::$pinned does not pin the sha256 of $file ($sum)" >&2
                status=1
            fi
        done
    done
done
exit "$status"
