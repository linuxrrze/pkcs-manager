#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de>
# After fast-rdp-server's script of the same name.
# Build the signed APT repository tree (reprepro) for GitHub Pages.
#
#   packaging/apt/publish.sh <debs-dir> <old-site> <new-site>
#
#   debs-dir  the new packages, one directory per distro codename: <debs-dir>/resolute/*.deb
#   old-site  the tree published before (given by publish-gh-pages.sh). Not used: every
#             publish holds the latest release only, so nothing is carried over.
#   new-site  output directory (recreated)
#
# Environment:
#   APT_SIGNING_KEY_ID          key (fingerprint) to sign Release files with (required)
#   APT_SIGNING_KEY_PASSPHRASE  passphrase of that key (optional)
#   GNUPGHOME                   keyring holding the secret key (gpg default otherwise)
#   APT_REPO_URL                public URL, only used in the generated index.html
set -eu

[ $# -eq 3 ] || { echo "usage: $0 <debs-dir> <old-site> <new-site>" >&2; exit 2; }
debs=$1 out=$3
: "${APT_SIGNING_KEY_ID:?set APT_SIGNING_KEY_ID}"

here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/conf"
cp "$here/distributions" "$work/conf/distributions"
find "$out" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +

rr() { reprepro --basedir "$work" --outdir "$out" --silent "$@"; }

codenames=$(sed -n 's/^Codename: //p' "$work/conf/distributions")
for cn in $codenames; do
    distro=${cn%-*}
    found=0
    for deb in "$debs/$distro"/*.deb; do
        [ -e "$deb" ] || continue
        case $deb in *-dbgsym_*) continue ;; esac
        rr includedeb "$cn" "$deb"
        found=1
    done
    [ $found = 1 ] || { echo "no packages for $cn in $debs/$distro" >&2; exit 1; }
    echo "$cn: new build"
done
rr export

gpg --armor --export "$APT_SIGNING_KEY_ID" > "$out/pkcs11-manager-archive-keyring.asc"
gpg --export "$APT_SIGNING_KEY_ID" > "$out/pkcs11-manager-archive-keyring.gpg"
[ -s "$out/pkcs11-manager-archive-keyring.gpg" ] || { echo "public key export failed" >&2; exit 1; }
fpr=$(gpg --with-colons --fingerprint "$APT_SIGNING_KEY_ID" | awk -F: '/^fpr:/ {print $10; exit}')

# pkcs11-manager-archive-keyring: the key in every version in the pool must be the signing key
# (clients that install it trust only that key). The newest one also goes to a fixed
# name, the download that bootstraps a client (docs/packaging.md).
keyring=
for deb in $(find "$out/pool" -name 'pkcs11-manager-archive-keyring_*.deb' | sort -V); do
    dpkg-deb --fsys-tarfile "$deb" | tar -xO ./usr/share/keyrings/pkcs11-manager-archive-keyring.asc > "$work/keyring.asc"
    k=$(gpg --show-keys --with-colons "$work/keyring.asc" 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}')
    if [ "$k" != "$fpr" ]; then
        echo "$(basename "$deb") has key ${k:-none}, the repository is signed with $fpr:" \
            "update packaging/apt/pkcs11-manager-archive-keyring.asc" >&2
        exit 1
    fi
    keyring=$deb
done
[ -z "$keyring" ] || cp "$keyring" "$out/pkcs11-manager-archive-keyring.deb"

# Sign: InRelease (inline) and Release.gpg (detached) for every suite.
set -- --batch --yes --local-user "$APT_SIGNING_KEY_ID" --digest-algo SHA512
if [ -n "${APT_SIGNING_KEY_PASSPHRASE:-}" ]; then
    printf '%s' "$APT_SIGNING_KEY_PASSPHRASE" > "$work/pass"
    set -- "$@" --pinentry-mode loopback --passphrase-file "$work/pass"
fi
for rel in "$out"/dists/*/Release; do
    d=$(dirname "$rel")
    gpg "$@" --clearsign --output "$d/InRelease" "$rel"
    gpg "$@" --armor --detach-sign --output "$d/Release.gpg" "$rel"
done

url=${APT_REPO_URL:-https://linuxrrze.github.io/pkcs-manager}
touch "$out/.nojekyll"
{
    cat <<EOF
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>PKCS#11 Manager APT repository</title></head>
<body>
<h1>PKCS#11 Manager APT repository</h1>
<p>Setup: see docs/packaging.md in the
<a href="https://github.com/linuxrrze/pkcs-manager/blob/main/docs/packaging.md">source repository</a>.</p>
<pre>
# key + APT source  in one package:
curl -fsSLO $url/pkcs11-manager-archive-keyring.deb
sudo apt install ./pkcs11-manager-archive-keyring.deb &amp;&amp; sudo apt update
</pre>
<p>Or by hand:</p>
<pre>
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/pkcs11-manager.asc $url/pkcs11-manager-archive-keyring.asc
# /etc/apt/sources.list.d/pkcs11-manager.sources
Types: deb
URIs: $url
Suites: &lt;codename&gt;-stable
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/pkcs11-manager.asc
</pre>
<h2>Suites</h2>
<ul>
EOF
    for d in "$out"/dists/*/; do
        cn=$(basename "$d")
        printf '<li><code>%s</code>: %s</li>\n' "$cn" \
            "$(sed -n 's/^Description: //p' "$d/Release" | sed 's/&/\&amp;/g; s/</\&lt;/g')"
    done
    cat <<EOF
</ul>
<p>Source: <a href="https://github.com/linuxrrze/pkcs-manager">github.com/linuxrrze/pkcs-manager</a>, GPL-3.0.</p>
<p>Signing key: <a href="pkcs11-manager-archive-keyring.asc">pkcs11-manager-archive-keyring.asc</a>
(fingerprint <code>$fpr</code>)</p>
</body></html>
EOF
} > "$out/index.html"
echo "published to $out"
