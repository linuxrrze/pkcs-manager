#!/bin/sh
# Put the program for Windows, already built, into a ZIP file. Runs in Git's bash on Windows.
#
#   packaging/ci/build-zip.sh <version> <out-dir>
set -eu
[ $# -eq 2 ] || { echo "usage: $0 <version> <out-dir>" >&2; exit 2; }
version=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
cd "$(dirname "$0")/../.."
name=pkcs11-manager-$version-windows-x64
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/$name"
cp "${CARGO_TARGET_DIR:-target}/release/pkcs11-manager.exe" "$work/$name/"
cp LICENSE "$work/$name/LICENSE.txt"
sed "s/@VERSION@/$version/" packaging/windows/README.txt > "$work/$name/README.txt"
cd "$work"
7z a -tzip -mx=9 -bso0 -bsp0 "$name.zip" "$name"
mv "$name.zip" "$out/"
