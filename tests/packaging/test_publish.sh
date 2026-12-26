#!/bin/bash
# shellcheck disable=SC2016,SC2329  # functions and snippets run through check()
# packaging/apt/publish.sh and the real keyring builder with throwaway keys and dummy
# packages, as CI runs them: two releases in a row, a wrong key, the version numbers, and apt reading the result. Needs reprepro, gpg, gpgv, dpkg-deb, apt-get; no root.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
for tool in reprepro gpg gpgv dpkg-deb apt-get; do
    command -v $tool >/dev/null || { echo "missing: $tool" >&2; exit 1; }
done
work=$(mktemp -d)
export GNUPGHOME=$work/gnupg
trap 'gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
install -d -m 0700 "$GNUPGHOME"
printf 'default-cache-ttl 0\nmax-cache-ttl 0\n' > "$GNUPGHOME/gpg-agent.conf"
failed=0
check() { # check WHAT COMMAND...
    local what=$1
    shift
    if "$@" > "$work/out" 2>&1; then echo "ok   $what"; else echo "FAIL $what"; sed 's/^/     | /' "$work/out" | tail -8; failed=1; fi
}
refused() { # refused WHAT MESSAGE COMMAND...: it must fail with MESSAGE, and sign nothing
    local what=$1 message=$2
    shift 2
    rm -rf "$work/refused"
    if "$@" "$work/refused" > "$work/out" 2>&1; then echo "FAIL $what: accepted"; failed=1
    elif ! grep -q -- "$message" "$work/out"; then echo "FAIL $what: other message"; tail -5 "$work/out"; failed=1
    elif [ -d "$work/refused" ] && find "$work/refused" -name InRelease | grep -q .; then echo "FAIL $what: signed"; failed=1
    else echo "ok   $what"; fi
}
new_key() {
    gpg --batch --pinentry-mode loopback --passphrase "$2" --quick-gen-key "$1" ed25519 sign 1d 2>/dev/null
    gpg --with-colons --list-secret-keys "$1" 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}'
}
key=$(new_key 'test repository <test@example.invalid>' test-pass)
other=$(new_key 'someone else <other@example.invalid>' other-pass)
export APT_SIGNING_KEY_ID=$key APT_SIGNING_KEY_PASSPHRASE=test-pass APT_REPO_URL=https://example.invalid/repo

publish=$repo/packaging/apt/publish.sh

packages() { # packages DIR VERSION: for both distributions and architectures
    local d=$work/build pair distro arch
    for pair in resolute:ubuntu26.04 trixie:deb13; do
        distro=${pair%:*}
        for arch in amd64 arm64; do
            rm -rf "$d"
            mkdir -p "$d/DEBIAN" "$d/usr/share/doc/pkcs11-manager" "$1/$distro"
            printf 'Package: pkcs11-manager\nVersion: %s\nArchitecture: %s\nSection: utils\nPriority: optional\nMaintainer: Test <test@example.invalid>\nDescription: test\n' "$2~${pair#*:}" "$arch" > "$d/DEBIAN/control"
            dpkg-deb --root-owner-group -Zxz --build "$d" "$1/$distro/pkcs11-manager_$2~${pair#*:}_$arch.deb" >/dev/null
        done
    done
}
listed() { # listed SITE SUITE NAME VERSION
    awk '/^Package:/ {p=$2} /^Version:/ {print p, $2}' "$1/dists/$2/main/binary-amd64/Packages" | grep -qxF "$3 $4"
}

keyring_of() { dpkg-deb -f "$1/pkcs11-manager-archive-keyring.deb" Version; }
old='0.1.0~ubuntu26.04'
new='0.1.1~ubuntu26.04'
packages "$work/debs1" 0.1.0
packages "$work/debs2" 0.1.1
s1=$work/site1 s2=$work/site2
check "first publish" "$publish" "$work/debs1" "$work/none" "$s1"
check "it has the program" listed "$s1" resolute-stable pkcs11-manager "$old"
today=$(keyring_of "$s1")
check "the keyring's version is a day" grep -qxE '20[0-9]{2}\.[0-9]{2}\.[0-9]{2}' <<< "$today"
check "and it is listed" listed "$s1" resolute-stable pkcs11-manager-archive-keyring "$today"
check "the next release" "$publish" "$work/debs2" "$s1" "$s2"
check "it has the new version" listed "$s2" resolute-stable pkcs11-manager "$new"
check "it is there for arm64" grep -qx "Version: $new" "$s2/dists/resolute-stable/main/binary-arm64/Packages"
check "and for Debian 13" listed "$s2" trixie-stable pkcs11-manager '0.1.1~deb13'
check "with the same keyring" listed "$s2" trixie-stable pkcs11-manager-archive-keyring "$today"
check "which is the very file of the release before" cmp "$s1/pkcs11-manager-archive-keyring.deb" "$s2/pkcs11-manager-archive-keyring.deb"
# Published on an earlier day, it keeps that day's version; one of the program's versions, as
# it had at first, gives way to a day.
s3=$work/site3 s4=$work/site4 s5=$work/site5
before=$work/before
mkdir -p "$before"
cp "$s1/pkcs11-manager-archive-keyring.asc" "$before/"
"$repo/packaging/apt/build-keyring.sh" 2026.01.02 "$before/pkcs11-manager-archive-keyring.asc" "$before" > /dev/null
mv "$before"/*_all.deb "$before/pkcs11-manager-archive-keyring.deb"
check "a publish on a later day" "$publish" "$work/debs2" "$before" "$s3"
check "leaves an unchanged keyring alone" test "$(keyring_of "$s3")" = 2026.01.02
dpkg-deb -R "$before/pkcs11-manager-archive-keyring.deb" "$work/first"
sed -i 's/^Version: .*/Version: 0.1.14~ubuntu26.04/' "$work/first/DEBIAN/control"
dpkg-deb --root-owner-group -Zxz --build "$work/first" "$before/pkcs11-manager-archive-keyring.deb" > /dev/null
check "a publish after the old numbering" "$publish" "$work/debs2" "$before" "$s4"
check "gives the keyring its own" dpkg --compare-versions "$(keyring_of "$s4")" gt 2026.01.02
key_of() { [ "$(dpkg-deb --fsys-tarfile "$1" | tar -xO ./usr/share/keyrings/pkcs11-manager-archive-keyring.asc | gpg --show-keys --with-colons | awk -F: '/^fpr:/ {print $10; exit}')" = "$2" ]; }
check "the keyring package has the key that signs" key_of "$s2/pkcs11-manager-archive-keyring.deb" "$key"
check "the repository is signed" gpgv --keyring "$s2/pkcs11-manager-archive-keyring.gpg" "$s2/dists/resolute-stable/InRelease"
check "no secret key is published" bash -c '! grep -rlq "PRIVATE KEY" "$1"' _ "$s2"
check "the keyring package has a fixed name" dpkg-deb -f "$s2/pkcs11-manager-archive-keyring.deb" Package
check "0.1.10 is newer than 0.1.9" dpkg --compare-versions '0.1.10~ubuntu26.04' gt '0.1.9~ubuntu26.04'
cp -r "$s2" "$work/unchanged"
gpg --batch --pinentry-mode loopback --passphrase test-pass --quick-set-expire "$key" 2d
check "a publish with the key's life extended" "$publish" "$work/debs2" "$work/unchanged" "$s5"
check "makes a newer keyring" dpkg --compare-versions "$(keyring_of "$s5")" gt "$today"
check "that is listed" listed "$s5" trixie-stable pkcs11-manager-archive-keyring "$(keyring_of "$s5")"
refused "another key than before is refused" "the published repository is signed with $key" \
    env APT_SIGNING_KEY_ID="$other" APT_SIGNING_KEY_PASSPHRASE=other-pass "$publish" "$work/debs2" "$s1"
refused "no packages is an error" "no packages for resolute-stable" "$publish" "$work/none" "$s2"

# The version of the next release, from the tags
mkdir -p "$work/tags/packaging/ci"
cp "$repo/packaging/ci/version.sh" "$work/tags/packaging/ci/"
printf 'version = "0.1.0"\n' > "$work/tags/Cargo.toml"
git -C "$work/tags" init -q
git -C "$work/tags" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m t
next_is() { [ "$("$work/tags/packaging/ci/version.sh")" = "$1" ]; }
check "the first version is 0.1.0" next_is 0.1.0
git -C "$work/tags" tag v0.1.0
check "then 0.1.1" next_is 0.1.1
git -C "$work/tags" tag v0.1.9
git -C "$work/tags" tag v0.1.10
check "0.1.11 after 0.1.10" next_is 0.1.11
printf 'version = "0.2.0"\n' > "$work/tags/Cargo.toml"
check "a new series starts where Cargo.toml says" next_is 0.2.0

# The scripts of the keyring package, in a directory that stands for a system
root=$work/root
mkdir -p "$root/etc/apt/sources.list.d" "$work/control"
echo 'VERSION_CODENAME=resolute' > "$root/etc/os-release"
dpkg-deb -e "$s2/pkcs11-manager-archive-keyring.deb" "$work/control"
source_file=$root/etc/apt/sources.list.d/pkcs11-manager.sources
check "installing adds the APT source" env DPKG_ROOT="$root" "$work/control/postinst" configure
check "of the stable channel" grep -qx 'Suites: resolute-stable' "$source_file"
check "with the address of this repository" grep -qx "URIs: $APT_REPO_URL" "$source_file"
check "purging runs" env DPKG_ROOT="$root" "$work/control/postrm" purge
check "and removes it" test ! -e "$source_file"

# apt itself
apt_with() { # apt_with KEYFILE COMMAND...
    local a=$work/apt keyfile=$1
    shift
    rm -rf "$a"
    mkdir -p "$a"/{state/lists/partial,cache/archives/partial,sources,parts,trusted,prefs}
    : > "$a/status"
    printf 'Types: deb\nURIs: file:%s\nSuites: resolute-stable\nComponents: main\nArchitectures: amd64\nSigned-By: %s\n' "$s2" "$keyfile" > "$a/sources/test.sources"
    cat > "$a/apt.conf" <<EOF
Dir::State "$a/state";
Dir::State::status "$a/status";
Dir::Cache "$a/cache";
Dir::Etc::SourceList "/dev/null";
Dir::Etc::SourceParts "$a/sources";
Dir::Etc::Parts "$a/parts";
Dir::Etc::Trusted "/dev/null";
Dir::Etc::TrustedParts "$a/trusted";
Dir::Etc::PreferencesParts "$a/prefs";
Debug::NoLocking "true";
APT::Sandbox::User "root";
APT::Update::Error-Mode "any";
APT::Architecture "amd64";
APT::Architectures { "amd64"; };
EOF
    APT_CONFIG=$a/apt.conf apt-get update && (cd "$a" && APT_CONFIG=$a/apt.conf "$@")
}
check "apt accepts the repository and a package" apt_with "$s2/pkcs11-manager-archive-keyring.asc" apt-get download "pkcs11-manager=$new"
gpg --armor --export "$other" > "$work/other.asc"
rejects() { ! apt_with "$1" true && grep -qiE "NO_PUBKEY|not signed|no good signature|missing key" "$work/out"; }
check "apt rejects it with another key" rejects "$work/other.asc"
exit $failed
