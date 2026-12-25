#!/bin/sh
# Build pkcs11-manager-archive-keyring: the key that signs the APT repository, and the
# repository as an APT source.
#
#   packaging/apt/build-keyring.sh <version> <out-dir>
#
# Environment:
#   APT_REPO_URL  the repository's public URL
set -eu
[ $# -eq 2 ] || { echo "usage: $0 <version> <out-dir>" >&2; exit 2; }
version=$1 out=$2
here=$(cd "$(dirname "$0")" && pwd)
url=${APT_REPO_URL:-https://linuxrrze.github.io/pkcs-manager}
name=pkcs11-manager-archive-keyring
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pkg=$work/pkg
doc=$pkg/usr/share/doc/$name
install -d -m 0755 "$pkg" "$pkg/DEBIAN" "$doc"
install -D -m 0644 "$here/$name.asc" "$pkg/usr/share/keyrings/$name.asc"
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
printf '%s (%s) unstable; urgency=medium\n\n  * Automated build.\n\n -- %s  %s\n' "$name" "$version" "$maintainer" "$(date -R)" |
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
