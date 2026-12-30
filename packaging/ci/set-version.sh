#!/bin/sh
# Put the version of a release into Cargo.toml and Cargo.lock, for the time of a build.
#
#   packaging/ci/set-version.sh <version>
set -eu
[ $# -eq 1 ] || { echo "usage: $0 <version>" >&2; exit 2; }
cd "$(dirname "$0")/../.."
sed -i "0,/^version = \".*\"\$/s//version = \"$1\"/" Cargo.toml
sed -i "/^name = \"pkcs11-manager\"\$/{n;s/^version = \".*\"\$/version = \"$1\"/}" Cargo.lock
