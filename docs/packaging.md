# Packages

GitHub Actions (`.github/workflows/packages.yml`) builds packages for
**Ubuntu 26.04 (resolute)** and **Debian 13 (trixie)**, each for amd64 and arm64,
and attaches them to a
[GitHub release](https://github.com/linuxrrze/pkcs-manager/releases). The APT
repository is made from these releases by a project of its own,
[deb-repos](https://github.com/linuxrrze/deb-repos).

## Installing from the APT repository

The commands are in the [README](../README.md#install). The
[README of deb-repos](https://github.com/linuxrrze/deb-repos#readme) has more: older
versions, unattended upgrades, removal.

The repository has the Debian 13 build only (`~deb13`), which runs on Ubuntu too.

### Moving from the earlier repository

Up to version 0.1.22 this project had an APT repository of its own, at
`https://linuxrrze.github.io/pkcs-manager`. It gets no new versions, and apt does not
say so. Whoever installed from there adds the new repository
([README](../README.md#install)) and removes the old one:

    sudo apt purge pkcs11-manager-archive-keyring

This also removes the source that package added
(`/etc/apt/sources.list.d/pkcs11-manager.sources`). If you had set the repository up by
hand, delete that file and `/etc/apt/keyrings/pkcs11-manager.asc` instead. The program
stays installed and is updated from the new repository.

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

After a release, the workflow starts the one in deb-repos, so an update shows up a few
minutes later. That needs the secret `DEB_REPOS_TOKEN`: a fine-grained token for
`linuxrrze/deb-repos` with only the permission *Actions: read and write*. Without it, or
once it has expired, the release only gets a warning; deb-repos also looks for new
releases itself every three hours. This project needs no signing key and no GitHub Pages.

It takes the files with `.deb13_` in their names from the five newest releases (GitHub
turns the `~` in a file name into a dot). If the names of the packages or of the GitHub
repository change, `.github/workflows/update.yml` in deb-repos has to change with them.

## Building by hand

    cargo deb    # version 0.1.0-1
    packaging/ci/build-packages.sh 0.1.0 resolute ubuntu26.04 debs # as in CI

`tests/packaging/test_version.sh` checks how the next version is found.
