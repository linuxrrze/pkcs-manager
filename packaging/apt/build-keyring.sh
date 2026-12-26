#!/bin/sh
# Build pkcs11-manager-archive-keyring: the key that signs the APT repository, and the
# repository as an APT source.
#
#   packaging/apt/build-keyring.sh <version> <public-key> <out-dir>
#
#   version     its own, not the program's: the day its content changed, as 2026.12.26
#   public-key  the ASCII-armored public key; publish.sh gives the one it signs with
#
# Environment:
#   APT_REPO_URL  the repository's public URL
set -eu
[ $# -eq 3 ] || { echo "usage: $0 <version> <public-key> <out-dir>" >&2; exit 2; }
version=$1 key=$2 out=$3
here=$(cd "$(dirname "$0")" && pwd)
url=${APT_REPO_URL:-https://linuxrrze.github.io/pkcs-manager}
name=pkcs11-manager-archive-keyring
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pkg=$work/pkg
doc=$pkg/usr/share/doc/$name
install -d -m 0755 "$pkg" "$pkg/DEBIAN" "$doc"
install -D -m 0644 "$key" "$pkg/usr/share/keyrings/$name.asc"
maintainer=$(sed -n 's/^maintainer = "\(.*\)"$/\1/p' "$here/../../Cargo.toml")

cat > "$pkg/DEBIAN/control" <<EOF
Package: $name
Version: $version
Architecture: all
Maintainer: $maintainer
Section: misc
Priority: optional
Homepage: https://github.com/linuxrrze/pkcs-manager
Description: OpenPGP key and APT source of the PKCS#11 Manager repository
 This package contains the key that signs the APT repository of PKCS#11
 Manager, a graphical manager for certificates and keys on tokens. When no
 source for the repository is configured yet, it adds the stable channel in
 /etc/apt/sources.list.d. Later keys arrive as updates of this package.
EOF
for script in postinst postrm; do
    sed "s|@URL@|$url|g" "$here/keyring.$script" > "$pkg/DEBIAN/$script"
    chmod 0755 "$pkg/DEBIAN/$script"
done
# The day in the version, so that the same version always has the same content
day=$(printf '%s' "$version" | sed -n 's/^\([0-9]\{4\}\)\.\([0-9][0-9]\)\.\([0-9][0-9]\).*/\1-\2-\3/p')
[ -n "$day" ] || { echo "the version must start with a day like 2026.12.26: $version" >&2; exit 2; }
printf '%s (%s) unstable; urgency=medium\n\n  * Automated build.\n\n -- %s  %s\n' "$name" "$version" "$maintainer" "$(LC_ALL=C date -u -R -d "$day")" |
    gzip -9n > "$doc/changelog.gz"
cat > "$doc/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: pkcs11-manager
Source: https://github.com/linuxrrze/pkcs-manager

Files: *
Copyright: 2026 Marcel Ritter
License: GPL-3
 On Debian systems, the full text of the GNU General Public License version 3
 is in /usr/share/common-licenses/GPL-3.
EOF
chmod 0644 "$doc"/*
dpkg-deb --root-owner-group -Zxz --build "$pkg" "$out/${name}_${version}_all.deb"
