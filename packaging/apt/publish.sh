#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de>
# After fast-rdp-server's script of the same name.
# Build the signed APT repository tree (reprepro) for GitHub Pages.
#
#   packaging/apt/publish.sh <debs-dir> <old-site> <new-site>
#
#   debs-dir  the new packages, one directory per distro codename: <debs-dir>/resolute/*.deb
#   old-site  the tree published before (given by publish-gh-pages.sh). Every publish holds
#             the latest release only, so nothing is carried over. But if it was signed with
#             another key this one stops: whoever installed from there would be cut off.
#             Its keyring package is taken over as long as a new one would be the same.
#   new-site  output directory (recreated)
#
# Environment:
#   APT_SIGNING_KEY_ID          key (fingerprint) to sign Release files with (required)
#   APT_SIGNING_KEY_PASSPHRASE  passphrase of that key (optional)
#   GNUPGHOME                   keyring holding the secret key (gpg default otherwise)
#   APT_REPO_URL                public URL, only used in the generated index.html
set -eu

[ $# -eq 3 ] || { echo "usage: $0 <debs-dir> <old-site> <new-site>" >&2; exit 2; }
debs=$1 old=$2 out=$3
: "${APT_SIGNING_KEY_ID:?set APT_SIGNING_KEY_ID}"

here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/conf"
cp "$here/distributions" "$work/conf/distributions"
find "$out" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +

fingerprint() { awk -F: '/^fpr:/ {print $10; exit}'; }
fpr=$(gpg --with-colons --fingerprint "$APT_SIGNING_KEY_ID" | fingerprint)
gpg --armor --export "$APT_SIGNING_KEY_ID" > "$out/pkcs11-manager-archive-keyring.asc"
gpg --export "$APT_SIGNING_KEY_ID" > "$out/pkcs11-manager-archive-keyring.gpg"
[ -s "$out/pkcs11-manager-archive-keyring.gpg" ] || { echo "public key export failed" >&2; exit 1; }
if [ -f "$old/pkcs11-manager-archive-keyring.asc" ]; then
    before=$(gpg --show-keys --with-colons "$old/pkcs11-manager-archive-keyring.asc" | fingerprint)
    if [ "$before" != "$fpr" ]; then
        echo "the published repository is signed with ${before:-an unknown key}, this key is $fpr:" \
            "nothing published (docs/packaging.md)" >&2
        exit 1
    fi
fi

rr() { reprepro --basedir "$work" --outdir "$out" --silent "$@"; }

# The keyring package has a version of its own, so that it is an update only if its content
# (the key, the address or its scripts) changed. The same file serves every distribution.
name=pkcs11-manager-archive-keyring
version=$(date -u +%Y.%m.%d)
mkdir "$work/keyring" "$work/again"
if [ -f "$old/$name.deb" ]; then
    last=$(dpkg-deb -f "$old/$name.deb" Version)
    if "$here/build-keyring.sh" "$last" "$out/$name.asc" "$work/again" > /dev/null 2>&1; then
        dpkg-deb -R "$old/$name.deb" "$work/again/old"
        dpkg-deb -R "$work/again/${name}_${last}_all.deb" "$work/again/new"
        if diff -r "$work/again/old" "$work/again/new" > /dev/null; then
            cp "$old/$name.deb" "$work/keyring/${name}_${last}_all.deb"
            echo "keyring: unchanged since $last"
        fi
    fi
    # A second change on one day
    dpkg --compare-versions "$version" gt "$last" || version=$last.1
fi
if [ ! -e "$work/keyring/${name}_${last:-}_all.deb" ]; then
    "$here/build-keyring.sh" "$version" "$out/$name.asc" "$work/keyring" > /dev/null
    echo "keyring: new version $version"
fi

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
    rr includedeb "$cn" "$work/keyring"/*.deb
    echo "$cn: new build"
done
rr export
# The one for a client's first installation, and for the next publish to compare with
cp "$work/keyring"/*.deb "$out/$name.deb"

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
Architectures: amd64 arm64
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
