#!/bin/sh
# Build the program's package and the keyring package.
#
#   packaging/ci/build-packages.sh <version> <codename> <suffix> <out-dir>
#   packaging/ci/build-packages.sh "$(packaging/ci/version.sh)" resolute ubuntu26.04 debs
#
# The packages get the version "<version>~<suffix>", so that builds for several
# distributions can share one repository. Needs cargo-deb, dpkg-dev and the git tags.
set -eu
[ $# -eq 4 ] || { echo "usage: $0 <version> <codename> <suffix> <out-dir>" >&2; exit 2; }
version=$1 codename=$2 suffix=$3
mkdir -p "$4"
out=$(cd "$4" && pwd)
cd "$(dirname "$0")/../.."

# The version and the changelog of this build, taken back afterwards
kept=$(mktemp -d)
cp Cargo.toml Cargo.lock packaging/changelog "$kept/"
restore() {
    cat "$kept/Cargo.toml" > Cargo.toml
    cat "$kept/Cargo.lock" > Cargo.lock
    cat "$kept/changelog" > packaging/changelog
    rm -rf "$kept"
}
trap restore EXIT
trap 'exit 1' HUP INT TERM
sed -i "0,/^version = \".*\"\$/s//version = \"$version\"/" Cargo.toml
sed -i "/^name = \"pkcs11-manager\"\$/{n;s/^version = \".*\"\$/version = \"$version\"/}" Cargo.lock
{
    printf 'pkcs11-manager (%s) %s; urgency=medium\n\n' "$version~$suffix" "$codename"
    last=$(git tag --list 'v[0-9]*' --merged HEAD --sort=-version:refname | head -n 1)
    if [ -n "$last" ] && [ "$(git rev-list --count "$last..HEAD")" -gt 0 ]; then
        git log --no-merges --format='  * %s' "$last..HEAD"
    else
        echo "  * New build."
    fi
    printf '\n -- %s  %s\n' "$(sed -n 's/^maintainer = "\(.*\)"$/\1/p' Cargo.toml)" "$(date -R)"
} > packaging/changelog

cargo deb --locked --deb-version "$version~$suffix" --output "$out/pkcs11-manager_$version~${suffix}_amd64.deb"
packaging/apt/build-keyring.sh "$version~$suffix" "$out"
