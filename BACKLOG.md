# Backlog

- **Delete an (empty) entry under TOKENS.** There is no way to remove an entry
  from the list, for example a "New token" that is not initialised.
  - PKCS#11 has no function to delete a token or a slot; it can only initialise
    a token again, which erases it.
  - SoftHSM always offers one token that is not initialised, so that entry can
    only be hidden. Its other tokens can be deleted with
    `softhsm2-util --delete-token`, outside PKCS#11.
  - To decide: hide entries that are not initialised (with a way to show them
    again), really delete SoftHSM tokens, or both.
- **Build the Debian package automatically and provide an APT repository.** Same
  setup as in `fast-rdp-server` (its `docs/packaging.md`,
  `.github/workflows/packages.yml` and `packaging/apt/publish.sh`):
  - GitHub Actions runs the tests, builds and checks (lintian) the package for
    each supported release (there: Ubuntu 26.04 and Debian 13), and publishes a
    signed repository on GitHub Pages with `reprepro`: `<codename>-testing` from
    `main`, `<codename>-stable` from a tag `vX.Y.Z`, which also makes a GitHub
    release.
  - Here `cargo deb` builds the package already. It has to be built on each
    release, for its versions of the libraries, and needs a version that grows
    with every build: so far it is always 0.1.0-1.
  - A keyring package, so that later signing keys reach the users.
  - To decide: a signing key of its own or the one of `fast-rdp-server`, a
    repository of its own or a common one, and which releases and architectures.
  - Replace the packages called `hsm-manager` (`Conflicts`, `Replaces`), if any
    are still installed somewhere.
