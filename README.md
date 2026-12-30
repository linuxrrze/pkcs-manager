# PKCS#11 Manager

A graphical manager for certificates and keys on PKCS#11 tokens: smartcards, USB
tokens, HSMs and SoftHSM. Written in Rust with [Slint](https://slint.dev) and
[cryptoki](https://crates.io/crates/cryptoki).

Its main purpose is to get an S/MIME certificate onto a token and to tell you
whether it will work in a mail program such as MailCraft.

![A certificate that is ready for mail, with its key tested](docs/images/key-test.png)

**[Usage guide with screenshots](docs/usage.md)**

## What it does

- **Any PKCS#11 module.** Finds the modules installed on the computer (OpenSC,
  SoftHSM, YKCS11, p11-kit proxy, vendor modules, p11-kit's configuration) and
  takes any other by path. Tokens that are plugged in or removed show up by
  themselves.
- **All tokens in one list.** Asks every installed module for its tokens and
  shows them together, each with the module it comes from. Choosing a token loads
  its module. A device that several modules show is listed once, through the
  module that suits it best; the others are one click away. Modules can be
  switched off.
- **The right module for the token.** On Linux it recognises a connected
  YubiKey, YubiHSM 2, Nitrokey, SafeNet eToken or smartcard reader and recommends
  the module for it. If none is installed, it names the package.
- **Certificates.** Lists them with owner, issuer, expiry and full details, and
  gives each a verdict: *Ready*, *Expires soon*, *Not paired*, *No key*,
  *Issuer*. The "Ready for mail?" list explains every point: private key
  present and matching, validity, e-mail address, key usage, purpose, issuer.
- **Chain and trust.** Follows each certificate to its issuers, on the token
  and in the computer's list of trusted authorities, and verifies every
  signature on the way: *Trusted issuer*, *Issuer not trusted here*, *Chain not
  complete*, *Chain broken*.
- **Revocation.** "Check revocation" looks the certificate and its issuers up in
  the issuers' revocation lists, and asks an issuer's OCSP responder when there
  is no usable list.
- **Missing issuers.** When a certificate says where its issuer's certificate
  can be had, "Get issuer" downloads it to the token. This and "Check
  revocation" are the only things that use the network, and only when you ask.
- **Key test.** Signs a random message with the key on the token and verifies
  it against the certificate; for RSA it also decrypts a test secret. This
  proves that key and certificate belong together.
- **SSH keys.** Generates Ed25519 keys on tokens that can, and exports RSA, EC and
  Ed25519 keys as a line for `authorized_keys`
  ([guide](docs/usage.md#use-a-key-with-ssh)).
- **Enrolment.** Generates RSA or EC key pairs on the token, builds a
  certificate request (PKCS#10) signed by that key, and pairs the issued
  certificate with its key when you import it.
- **YubiKeys.** Through Yubico's module, new keys, issued certificates and `.p12` files
  go into the slot you choose. The program shows what is in each slot and replaces
  nothing without asking.
- **Renewal.** A certificate that runs out says so, and "Renew" starts a new
  request with the same name and addresses, by default for a new key pair.
- **Self-signed certificates.** For tests, or for people who exchange
  certificates by hand: signed by the key on the token itself.
- **Search.** Narrows the lists down by name, address, issuer, state ("expired"),
  or six and more digits of a serial number or fingerprint.
- **Import and export.** One import for every format, which it recognises by itself,
  with a look at the contents first. Certificates as PEM or DER, also from PKCS#7 bundles
  (`.p7b`), or as PEM to the clipboard; PKCS#12 files (`.p12`,
  `.pfx`) with key, certificate and issuer chain. Imported keys are stored as
  sensitive and not extractable. Public keys as PEM, DER or an OpenSSH line.
- **Certificates in Windows.** On Windows, your personal certificates there are listed and
  checked too. You can import them with their keys, rename and delete them
  ([guide](docs/usage.md#certificates-in-windows)).
- **Keys that ask for the PIN every time.** Keys marked
  `CKA_ALWAYS_AUTHENTICATE` (signature cards, YubiKey PIV slot 9c) can be used
  for requests, certificates and the key test: the PIN is asked for where it is
  needed. New keys can be made this way too.
- **Repair pairing.** A certificate whose key sits under another `CKA_ID` is
  recognised by its public key and fixed with one click.
- **Token administration.** Unlock and lock, change PIN and SO-PIN, unblock the
  user PIN with the SO-PIN, initialise a token, and see its mechanisms.

## Install

### Debian and Ubuntu

On Debian 13 and Ubuntu 24.04 or newer (amd64, arm64), install it with apt from the
repository [deb-repos](https://github.com/linuxrrze/deb-repos). First add the key and
the repository:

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

Then install the program:

    sudo apt update
    sudo apt install pkcs11-manager

Updates then arrive with the system's own.

If you used this project's earlier repository (`linuxrrze.github.io/pkcs-manager`),
[move to the new one](docs/packaging.md#moving-from-the-earlier-repository): the old one
gets no updates any more.

Single `.deb` files are with each
[release](https://github.com/linuxrrze/pkcs-manager/releases).

### Windows

For 64-bit Windows 10 or 11 (x64). There is no installer: the program is a single file
and needs no administrator rights.

1. From the newest [release](https://github.com/linuxrrze/pkcs-manager/releases/latest),
   download `pkcs11-manager-<version>-windows-x64.zip`.
2. Right-click the file, choose *Extract All…* and a folder that can stay, for example
   `%LOCALAPPDATA%\Programs`.
3. Start `pkcs11-manager.exe` in the new folder. To find it again, right-click it and
   choose *Pin to Start*.

The program is not signed, so Windows may show "Windows protected your PC". If you have
the file from the release page above, choose *More info*, then *Run anyway*.

For a token you also need its PKCS#11 module, in the 64-bit version:

| Token | Install |
| --- | --- |
| YubiKey | [Yubico PIV Tool](https://developers.yubico.com/yubico-piv-tool/Releases/) (the `win64` file), or OpenSC |
| Smartcards, Nitrokey | [OpenSC](https://github.com/OpenSC/OpenSC/releases) (the `win64` file) |
| Others | the software of the token's vendor |

The program looks for modules in their usual folders; any other is chosen by its `.dll`
file in the [settings](docs/usage.md#settings). For the
[certificates in Windows](docs/usage.md#certificates-in-windows) no module is needed.

To update, close the program and replace the folder with that of the new version. To
remove it, delete the folder; the settings are in `%APPDATA%\pkcs11-manager`, downloaded
issuers in `%LOCALAPPDATA%\pkcs11-manager`.

## Build

Needs a current Rust toolchain (built here with 1.100) and, on Debian or Ubuntu:

    sudo apt install build-essential pkg-config libfontconfig1-dev

    cargo build --release
    target/release/pkcs11-manager

At run time the usual desktop libraries are loaded (X11 or Wayland,
`libxkbcommon`, `libfontconfig1`), and a PKCS#11 module for your token, for
example `opensc-pkcs11` or `softhsm2`.

On Windows the toolchain needs Microsoft's C++ build tools with the Windows SDK, and
nothing else; the program is `target\release\pkcs11-manager.exe`
([how it is packed](docs/packaging.md#the-zip-file-for-windows)).

A Debian package is built with [cargo-deb](https://crates.io/crates/cargo-deb):

    cargo deb
    sudo apt install ./target/debian/pkcs11-manager_*.deb

## Use

    pkcs11-manager                     # the module used last time, at first the one for your token
    pkcs11-manager /path/to/module.so  # this module
    PKCS11_MANAGER_MODULE=/path/to/module.so pkcs11-manager

The [usage guide](docs/usage.md) goes through every task with screenshots. In
short, a typical way to a new mail certificate:

1. Unlock the token with its PIN.
2. **New request**: name the key, keep "RSA 3072", and fill in name and e-mail
   address. Save the request and send it to your certificate authority.
3. **Import certificate** when the certificate comes back. It is paired with
   its key automatically, and its issuers come along if they are in the file.
4. **Test the key**, then point your mail program at the same module.

For MailCraft, name the module in its settings or start it with
`MAILCRAFT_PKCS11_MODULE=/path/to/module.so`. MailCraft signs with RSA and EC
keys but decrypts only with RSA keys, which is why RSA is the default here.

## Language

PKCS#11 Manager speaks English and German and follows the language of the system.
To choose one for this program alone, start it with `PKCS11_MANAGER_LANG=en` or
`PKCS11_MANAGER_LANG=de`. The usage guide is in English only.

Dates and times are shown in the computer's time zone and in the form of its
region (`LC_TIME`), which may differ from the language of the texts:

| Setting | Example |
| --- | --- |
| `de_DE` and other German ones | 24.12.2026, 13:05 UTC+1 |
| `en_US` | Dec 24, 2026, 1:05 PM UTC+1 |
| `en_GB` and most other English ones | 24 Dec 2026, 13:05 UTC+1 |
| all others, `en_DK`, plain `en` | 2026-12-24 13:05 UTC+1 |

`PKCS11_MANAGER_LANG` sets the form of dates too, so `PKCS11_MANAGER_LANG=en_GB` gives
English texts with British dates.

## Keyboard

Everything can be done without the mouse.

| Key | Does |
| --- | --- |
| Tab, Shift+Tab | To the next or previous control. In a dialog they stay inside it. |
| Space, Enter | Press the button, tab or token that has the focus |
| Up, Down, Home, End, Page Up, Page Down | Move through the list of certificates or keys |
| Ctrl+1, Ctrl+2, Ctrl+3 | Certificates, Keys, Token |
| Ctrl+F | Search the list of certificates or keys |
| F5 | Look for tokens again |
| Enter in a dialog | Confirm it (from a text field, or when no button has the focus) |
| Escape | Close the dialog, or clear the search |

## Safety

- A PKCS#11 module is code that runs inside this program. Load only modules you
  trust. At the very first start the module for a connected YubiKey, Nitrokey or
  eToken is loaded without asking, if it is one of those installed in the usual
  places or configured.
- To find all tokens, the program loads each installed module that is switched
  on, in a process of its own that ends after a few seconds. A module that
  crashes or hangs there does no harm and is left alone until its file changes.
  This protects against faulty modules, not against malicious ones: they run
  with your rights. The scan never uses a PIN, and does not run while a card is
  unlocked. Off unless you switch them on are the p11-kit proxy, which repeats
  the others, and modules that need settings or a network (YubiHSM, NetHSM, TPM,
  Luna, Utimaco, nShield, Google Cloud KMS).
- PINs are passed to the module and not stored. Settings
  (`~/.config/pkcs11-manager/config.json`) hold only the paths of modules, which
  are switched on or off, and which crashed.
- Deleting a private key and initialising a token cannot be undone; both ask
  for an explicit confirmation.
- Keys generated on the token cannot be copied out of it. There is no backup
  unless you import the key from a PKCS#12 file that you keep.
- "Check revocation" tells the issuer's server that someone at your address
  asked for its list, but not for which certificate. Only when there is no
  usable list is the OCSP responder asked, and it learns which certificate it
  is about. Both, and the download by "Get issuer", go over plain `http`, so
  others on the way can see them. Nothing else is sent anywhere.
- Lists, answers and downloaded certificates count only if the issuer's
  signature on them verifies, or are marked where it could not be checked. A
  downloaded authority is not trusted for having been downloaded.

## Limits

- A key that asks for the PIN before every use needs a token that signs in
  parts (`C_SignInit`, the PIN, `C_SignUpdate`, `C_SignFinal`) with
  `CKM_SHA256_RSA_PKCS` or `CKM_ECDSA_SHA*`. So far this is tested with SoftHSM
  only, where decryption with such a key cannot be tested.
- "Trusted" means: among the authorities in the computer's certificate bundle or
  those Mozilla trusts for mail
  ([details](docs/usage.md#where-issuers-are-looked-for)). Your correspondents'
  mail programs may trust other authorities.
- Revocation lists, OCSP responders and issuer certificates are asked for over
  `http` only, which is how authorities offer them as a rule.
- Signatures made with RSA-PSS, Ed25519 or curves other than P-256 and P-384
  are not verified; such a link in a chain is matched by name and marked.
- Connected devices are recognised on Linux only, and by their USB numbers: in a
  reader the program sees the reader, not which card is in it. Tested with
  simulated devices so far.
- One module is in use at a time: choosing a token of another module locks the
  one before. A card put into a reader shows up by itself only in the module in
  use; F5 asks the others.
- The same device in two modules is recognised by the name of its reader. Where a
  module makes up its own names, the token is listed twice.
- On a YubiKey, keys and certificates are written through Yubico's module (YKCS11)
  only, not through OpenSC, and cannot be deleted or renamed. The automatic tests use a
  simulated YubiKey; it was tried by hand with a real one.
- Other tokens with fixed object IDs may refuse key generation, import or renaming
  through plain PKCS#11.
- Certificate requests and the key test are tested with RSA and with EC keys on
  P-256 and P-384. Keys are generated as RSA 2048/3072/4096, P-256, P-384 or Ed25519.
- Ed25519 keys are for SSH: they can be generated, shown and exported, but there are no
  requests, certificates or key tests for them, and they are not imported from `.p12`
  files. Tested with SoftHSM, not yet on a YubiKey.
- Self-signed certificates are for end users (not certificate authorities):
  this program does not issue certificates for other keys.

## Development

    cargo test

The end-to-end test in `tests/softhsm.rs` drives the backend against SoftHSM 2
with OpenSSL as certificate authority: initialising a token, generating keys,
requests that OpenSSL verifies, import, PKCS#12, pairing repair, key tests,
self-signed certificates, public keys (compared with `ssh-keygen`), chains,
revocation lists made by OpenSSL, a key that asks for the PIN every time, and
PIN changes. `tests/online.rs` checks downloads and OCSP against OpenSSL's
responder, without the network. `tests/scan.rs` asks modules that crash or hang
(it compiles them with `cc`). They need `openssl` and a SoftHSM module (found in the usual
places, or named with `HSM_TEST_MODULE`); without them it is skipped.

`cargo test -- --ignored` also fetches a real revocation list from the network.

`examples/shots.rs` runs the real window against such a token, saves a
screenshot of every view and dialog, and works through the window with key
presses alone; it fails if a key does not do what it should:

    xvfb-run -a cargo run --example shots -- /usr/lib/softhsm/libsofthsm2.so shots

### Translations

Texts are written in English in the source and marked with `@tr("…")` in `ui`
and with `tr("…")`, `tr!("…", values)` or `n!("…")` in `src`. Every other
language is one file, `lang/<language>/LC_MESSAGES/pkcs11-manager.po`, for both.
It is built into the program. `cargo test --test translations` names each text
that has no translation, is no longer used, or has other places for values.

For a new language add its file, and a line to `CATALOGUES` in `src/i18n.rs`.
Longer texts can break the layout: `PKCS11_MANAGER_LANG=de` in front of the
`shots` command above shows every view and dialog in that language.

Source layout:

| File | Purpose |
| --- | --- |
| `src/backend.rs` | Everything that talks PKCS#11 |
| `src/dates.rs` | Dates and times in the form of the user's region |
| `src/certinfo.rs` | Reading certificates, the readiness checks |
| `src/trust.rs` | Chains of issuers, signatures, revocation lists |
| `src/personal.rs` | The user's certificates in Windows: showing, importing, renaming, deleting |
| `src/windows.rs` | What is asked of Windows: language, devices, certificate stores |
| `src/ocsp.rs` | Questions to OCSP responders and their answers |
| `src/csr.rs`, `src/der.rs` | Requests, self-signed certificates and the DER they need |
| `src/pubkey.rs` | Public keys as PEM, DER and OpenSSH |
| `src/p12.rs` | PKCS#12 files and the private keys in them |
| `src/modules.rs` | Finding installed modules |
| `src/devices.rs` | Recognising connected tokens and the module for each |
| `src/scan.rs` | Asking all modules, each in its own process; one list without duplicates |
| `src/i18n.rs`, `lang` | Languages: choosing one, looking texts up, the translations |
| `src/app.rs` | The window's logic and the worker thread |
| `ui/app.slint`, `ui/theme.slint` | The user interface |

The pictures in `docs/images` come from the same program and are made again
after a change to the interface with:

    xvfb-run -a -s "-screen 0 1400x1200x24" cargo run --example shots -- /usr/lib/softhsm/libsofthsm2.so docs/images --docs

## Licence

GPL-3.0-only. Slint is used under its GPLv3 licence.
