#!/bin/sh
# Require that the working tree bumps the workspace version relative to a base
# revision and that CHANGELOG.md has a section for the new version.
#
# Usage: scripts/check-version-bump.sh <base-revision>
set -eu

base=${1:?usage: check-version-bump.sh <base-revision>}

# The first `version = "..."` line of the root manifest is the workspace
# version; every crate inherits it.
workspace_version() {
    sed -n 's/^version = "\(.*\)"/\1/p' | head -n1
}

new=$(workspace_version < Cargo.toml)
old=$(git show "$base:Cargo.toml" | workspace_version)

if [ -z "$new" ] || [ -z "$old" ]; then
    echo "::error::cannot read the workspace version" >&2
    exit 1
fi
if [ "$new" = "$old" ]; then
    echo "::error::PR must bump the workspace version (still $old)" >&2
    exit 1
fi
# The new version must sort strictly after the old one.
highest=$(printf '%s\n%s\n' "$old" "$new" | sort -V | tail -n1)
if [ "$highest" != "$new" ]; then
    echo "::error::workspace version went backwards: $old -> $new" >&2
    exit 1
fi
if ! grep -q "^## \[$(printf '%s' "$new" | sed 's/\./\\./g')\]" CHANGELOG.md; then
    echo "::error::CHANGELOG.md has no '## [$new]' section" >&2
    exit 1
fi
echo "workspace version $old -> $new with a changelog section"
