# Packages and APT repository

GitHub Actions (`.github/workflows/packages.yml`) builds packages for
**Ubuntu 26.04 (resolute)** and **Debian 13 (trixie)**, each for amd64 and arm64,
and publishes them in a signed APT repository on GitHub Pages. The setup comes from
[fast-rdp-server](https://github.com/linuxrrze/fast-rdp-server/blob/main/docs/packaging.md),
which explains the reasons in more detail.

## Installing from the repository

    curl -fsSLO https://linuxrrze.github.io/pkcs-manager/pkcs11-manager-archive-keyring.deb
    sudo apt install ./pkcs11-manager-archive-keyring.deb
    sudo apt update
    sudo apt install pkcs11-manager

The keyring package holds the repository's key and adds
`/etc/apt/sources.list.d/pkcs11-manager.sources`. Updates then arrive with the
system's own.

## Versions

Every push to `main` that passes the tests is a release: `0.1.0`, `0.1.1`,
`0.1.2` and so on. The workflow takes the last tag `v0.1.z`, adds one, sets that
tag, publishes the packages (`0.1.1~ubuntu26.04`, `0.1.1~deb13`) and creates a GitHub release.
Several commits pushed together are one release. If pushes follow each other
faster than they are built, those in between are left out.

`Cargo.toml` in the repository keeps the version the series starts with; the
real one is put in while building. For a new series, set it there, for example
to `0.2.0`, and run `cargo build` for `Cargo.lock`.

Pull requests are built and tested but not published.

## Setting it up once

1. **Secrets** (Settings > Secrets and variables > Actions):

   | Secret | Value |
   | --- | --- |
   | `APT_SIGNING_KEY` | the secret key, ASCII-armored (`gpg --armor --export-secret-keys <fingerprint>`), exactly one |
   | `APT_SIGNING_KEY_PASSPHRASE` | only if the key has a passphrase |

2. **Pages** (Settings > Pages > Source): *GitHub Actions*.
3. The environment `github-pages` must allow deployments from `main`.

The keyring package has a version of its own: the day its content last changed, such as
`2026.12.26`. Each publish takes over the published file. Only if the key (a new expiry
date, for example), the repository's address or the package's scripts changed, a new one
is built, which then reaches everyone as an update.

The public key is taken from the secret: `publish.sh` puts it into the keyring
package and on the site, whose front page shows the fingerprint. Keep a copy of
the secret key; GitHub does not show it again.

If the secret holds another key than the published repository was signed with,
nothing is published: computers that use the repository trust only the old key.
To change the key all the same, delete the branch `gh-pages` before the next
publish; the keyring package then has to be installed again by hand everywhere.

The address of the repository contains the name of the GitHub repository.
Renaming that one breaks the APT source on every computer that uses it.

## Building by hand

    cargo deb    # version 0.1.0-1
    packaging/ci/build-packages.sh 0.1.0 resolute ubuntu26.04 debs # as in CI

`tests/packaging/test_publish.sh` tries out the repository with throwaway keys. It
needs `reprepro`.
