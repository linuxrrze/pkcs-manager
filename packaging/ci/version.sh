#!/bin/sh
# Print the version of the next release: x.y.z, with z one higher than the last one.
#
# The releases are the git tags vX.Y.Z, which CI sets when it publishes. x.y comes from
# Cargo.toml: raising the version there (0.2.0) starts a new series at that number.
# Needs the tags (actions/checkout: fetch-depth 0).
set -eu
cd "$(dirname "$0")/../.."
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
printf '%s\n' "$version" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' || { echo "Cargo.toml: not x.y.z: $version" >&2; exit 2; }
series=${version%.*} next=${version##*.}
last=$(git tag --list "v$series.*" | sed "s/^v$series\.//" | grep -Ex '[0-9]+' | sort -n | tail -n 1 || true)
if [ -n "$last" ] && [ "$last" -ge "$next" ]; then next=$((last + 1)); fi
echo "$series.$next"
