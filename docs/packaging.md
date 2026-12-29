# Packages

GitHub Actions (`.github/workflows/packages.yml`) builds packages for
**Ubuntu 26.04 (resolute)** and **Debian 13 (trixie)**, each for amd64 and arm64,
and attaches them to a
[GitHub release](https://github.com/linuxrrze/pkcs-manager/releases). The APT
repository is made from these releases by a project of its own,
[deb-repos](https://github.com/linuxrrze/deb-repos).

## Installing from the APT repository

For Debian 13 and Ubuntu 24.04 or newer. First the key, then the repository:

    sudo install -d -m 0755 /etc/apt/keyrings
    sudo curl -fsSLo /etc/apt/keyrings/deb-repos.asc https://linuxrrze.github.io/deb-repos/deb-repos.asc

    sudo tee /etc/apt/sources.list.d/pkcs-manager.sources <<EOF
    Types: deb
    URIs: mirror+https://linuxrrze.github.io/deb-repos/pkcs-manager/mirrors.txt
    Suites: stable
    Components: main
    Architectures: $(dpkg --print-architecture)
    Signed-By: /etc/apt/keyrings/deb-repos.asc
    EOF

    sudo apt update
    sudo apt install pkcs11-manager

Updates then arrive with the system's own. The
[README of deb-repos](https://github.com/linuxrrze/deb-repos#readme) has more: older
versions, unattended upgrades, removal.

The repository has the Debian 13 build only (`~deb13`), which runs on Ubuntu too.

### Moving from the earlier repository

Up to version 0.1.22 this project had an APT repository of its own, at
`https://linuxrrze.github.io/pkcs-manager`. It gets no new versions, and apt does not
say so. Whoever installed from there adds the new repository as above and removes the
old one:

    sudo apt purge pkcs11-manager-archive-keyring

This also removes the source that package added
(`/etc/apt/sources.list.d/pkcs11-manager.sources`). If you had set the repository up by
hand, delete that file and `/etc/apt/keyrings/pkcs11-manager.asc` instead. The program
stays installed. On Ubuntu, an installed `0.1.22~ubuntu26.04` stays until 0.1.23 is out.

## Versions

Every push to `main` that passes the tests is a release: `0.1.0`, `0.1.1`,
`0.1.2` and so on. The workflow takes the last tag `v0.1.z`, adds one, sets that
tag and creates a GitHub release with the packages (`0.1.1~ubuntu26.04`,
`0.1.1~deb13`).
Several commits pushed together are one release. If pushes follow each other
faster than they are built, those in between are left out.

`Cargo.toml` in the repository keeps the version the series starts with; the
real one is put in while building. For a new series, set it there, for example
to `0.2.0`, and run `cargo build` for `Cargo.lock`.

Pull requests are built and tested but not published.

## How releases reach the APT repository

deb-repos looks for new releases every three hours, so an update can take that long to
show up. It is not started from here, and this project needs no signing key and no
GitHub Pages.

It takes the files with `.deb13_` in their names from the five newest releases (GitHub
turns the `~` in a file name into a dot). If the names of the packages or of the GitHub
repository change, `.github/workflows/update.yml` in deb-repos has to change with them.

## Building by hand

    cargo deb    # version 0.1.0-1
    packaging/ci/build-packages.sh 0.1.0 resolute ubuntu26.04 debs # as in CI

`tests/packaging/test_version.sh` checks how the next version is found.
