#!/bin/bash
# packaging/ci/version.sh: the version of the next release, from the tags. Needs git.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed=0
next_is() { # next_is VERSION WHAT
    local got
    got=$("$work/packaging/ci/version.sh") || got="exit code $?"
    if [ "$got" = "$1" ]; then echo "ok   $2"; else echo "FAIL $2: $got, not $1"; failed=1; fi
}
mkdir -p "$work/packaging/ci"
cp "$repo/packaging/ci/version.sh" "$work/packaging/ci/"
printf 'version = "0.1.0"\n' > "$work/Cargo.toml"
git -C "$work" init -q
git -C "$work" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m t
next_is 0.1.0 "the first version is 0.1.0"
git -C "$work" tag v0.1.0
next_is 0.1.1 "then 0.1.1"
git -C "$work" tag v0.1.9
git -C "$work" tag v0.1.10
next_is 0.1.11 "0.1.11 after 0.1.10"
printf 'version = "0.2.0"\n' > "$work/Cargo.toml"
next_is 0.2.0 "a new series starts where Cargo.toml says"
exit $failed
