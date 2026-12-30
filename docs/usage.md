# Using PKCS#11 Manager

This guide goes through the tasks in the order most people meet them. The
pictures show an example token with made-up people.

Not installed yet? The [README](../README.md#install) says how to install the program
with apt.

- [Try it without a smartcard](#try-it-without-a-smartcard)
- [1. Choose the module](#1-choose-the-module)
- [2. Prepare a new token](#2-prepare-a-new-token)
- [3. Unlock the token](#3-unlock-the-token)
- [4. Get a certificate](#4-get-a-certificate)
- [5. Check that it is ready for mail](#5-check-that-it-is-ready-for-mail)
- [6. Use it in your mail program](#6-use-it-in-your-mail-program)
- [Bring a certificate you already have](#bring-a-certificate-you-already-have)
- [Renew a certificate](#renew-a-certificate)
- [Repair a certificate that is not paired](#repair-a-certificate-that-is-not-paired)
- [Work with keys](#work-with-keys)
- [Use a key with SSH](#use-a-key-with-ssh)
- [PINs and the token itself](#pins-and-the-token-itself)
- [When something does not work](#when-something-does-not-work)

Everything also works from the keyboard; see the table in the
[README](../README.md#keyboard).

## Try it without a smartcard

SoftHSM is a token made of software, good for getting to know the program. Give
it a folder of its own, so that nothing else is touched:

    sudo apt install softhsm2
    mkdir -p ~/softhsm-test/tokens
    echo "directories.tokendir = $HOME/softhsm-test/tokens" > ~/softhsm-test/softhsm2.conf
    SOFTHSM2_CONF=~/softhsm-test/softhsm2.conf pkcs11-manager

Do not keep keys that matter in it: they are only files on your disk.

## 1. Choose the module

A PKCS#11 module is the driver for your token. Pick one of those found on your
computer, or give the path of the one your vendor supplied and press **Load**.
If a token or reader is connected that the program knows, the module for it is
marked **Recommended**.

You need not know which one you want: the program asks all of them for their
tokens and lists these on the left, each with the module it comes from. Choose
a token there, and its module is loaded.

![Choosing a PKCS#11 module](images/choose-module.png)

| Token | Module |
| --- | --- |
| Most smartcards | OpenSC (package `opensc-pkcs11`) |
| YubiKey PIV | YKCS11 (package `ykcs11`) or OpenSC |
| Software token | SoftHSM (package `softhsm2`) |
| Network HSM | The vendor's own module |

At the very first start this page may not appear: with a YubiKey, Nitrokey or
SafeNet eToken connected, its module is loaded at once. If the token needs a
module that is not installed, the page names the package. The module shows up
by itself once it is installed.

The switch beside a module decides whether it is asked. The p11-kit proxy and
modules for network HSMs start switched off. A module that crashed or did not
answer is marked and left alone; **Try again** gives it another chance.

The list leaves out tokens without certificates, readers without a token, and
tokens that are not initialised yet, such as the "New token" SoftHSM always
offers. **Show … without certificates**, below the list, brings them back: do that
to set up a new token. **Hide those without certificates** leaves them out again.
The token that is open always stays in the list. Certificates that a token shows
only after its PIN was entered do not count until then.

A token itself cannot be deleted from here: PKCS#11 has no function for that. For an
empty SoftHSM token, the **Token** tab shows the command that does it, once the token
is unlocked: `softhsm2-util --delete-token --serial SERIAL`, from the package
`softhsm2`. **Copy command** copies it. Run it in a
terminal, then press F5 here: the token is gone, and the others stay unlocked. The command does not ask, and it
would erase a token with keys just the same. SoftHSM's "New token" entry cannot be
removed, and cards and YubiKeys disappear when you unplug them.

F5 also finds SoftHSM tokens that another program created. If a token is unlocked, the
program asks before it opens such a new one, as that locks the others.

Only one module is loaded at a time. If a token is unlocked and you open one of another
module, the program asks first, because that locks the unlocked one. It also asks before
the settings load a module or switch the loaded one off.

If several modules show the same token, it is listed once. To use it through
another module, open the **Token** tab and press **Use …**.

The program remembers the module for the next start. To change it later, open the
[settings](#settings). A module's code runs inside the program, so
load only modules you trust.

## 2. Prepare a new token

Skip this if your token came ready to use, as cards from an employer or a
university usually do.

A token listed as *New token* on the left must be initialised once. Select it,
press **Initialise token…**, and choose:

- **Token name**, to tell it from others
- **SO-PIN**, the administrator's PIN. Write it down and keep it safe: it is the
  only way to unblock the user PIN.
- **User PIN**, the one you enter every day

### User PIN and SO-PIN

| | User PIN | SO-PIN |
| --- | --- | --- |
| Belongs to | whoever uses the keys | whoever manages the token (SO: security officer) |
| Needed to | sign, decrypt, make, import and delete keys | set a new user PIN, erase the token |
| Can use the keys | yes | no |

On your own token you hold both. Choose different ones. Many smartcards call the
SO-PIN *PUK*.

A **YubiKey** has a PIN, a PUK and a management key. Through Yubico's module
(YKCS11) its SO-PIN is the **management key**, a hexadecimal number of usually 48
digits, and not the PUK. That module cannot unblock the PIN; the PUK does, in a
terminal: `ykman piv access unblock-pin`. **Initialise token** resets the YubiKey's
certificate part (PIV) and sets the PIN you choose, of 6 to 8 characters. The PUK
is `12345678` afterwards: change it with `ykman piv access change-puk`.

### A token already in use

For a token that is already in use, the same dialog is under **Token** →
**Initialise token**. It then **erases every key and certificate**, asks for the
current SO-PIN, and wants an explicit confirmation:

![Initialising a token that is in use](images/initialise.png)

## 3. Unlock the token

Certificates are public and can be seen right away. Private keys cannot: until
the token is unlocked, certificates may show *Locked*, and most buttons are
disabled.

![A locked token](images/locked.png)

Enter the PIN at the top right and press **Unlock**. With a card reader that has
its own keypad, leave the field empty and enter the PIN on the reader.

For a **YubiKey** it is the PIN of its certificate part, the *PIV PIN*, of 6 to 8
characters. If it was never changed it is `123456`; change it then, on the **Token** tab.
The PINs for FIDO2 (passkeys) and OpenPGP are others. Do not try the PUK here: it has 8
digits, so it would count as a wrong PIN.

Careful with guessing: tokens block the PIN after a few wrong attempts. The bar
at the top warns when a wrong PIN was entered and when only one attempt is left.

The list on the left shows the state of every token: a grey padlock means locked, a green
**Unlocked** that its keys can be used. Several tokens of one module can be unlocked at the
same time. Tokens that need no PIN show neither. The list tells only what this program has
unlocked, not what others have.

Press **Lock** when you are done.

## 4. Get a certificate

### Make a key and a request

On the **Certificates** tab press **New request**.

![Generating a new key pair](images/new-key.png)

- **Name** is what this program and mail programs show for the key.
- **Key type**: keep *RSA 3072* for mail. Many mail programs, MailCraft among
  them, can sign with EC keys but not decrypt with them.
- **Ask for the PIN on every use** makes a stricter key. Not every token can do
  this, and mail programs then ask for the PIN for every message.

Generating RSA keys can take a minute on a smartcard. Then fill in the request:

![Filling in the certificate request](images/request.png)

Name and e-mail address are what matters for mail. If you use several addresses,
enter them all, separated by commas. Your certificate authority
decides which of the other fields it keeps. Leave **Ask for S/MIME use** on.

![The finished request](images/request-result.png)

Save the request, or copy its text, and send it to your certificate authority,
often through a web portal. It holds no secret. The key stays on the token and
waits for its certificate.

### On a YubiKey

A YubiKey through Yubico's module (YKCS11) keeps keys in fixed slots, so the dialog
asks for other things:

![A new key pair on a YubiKey](images/yubikey-new-key.png)

- **Slot**: 9a is for general use, 9c for signing (it asks for the PIN every time), 9d
  for decryption, and 82 to 95 for further and older keys. An empty one is suggested.
  If you choose one that is in use, its key **and** its certificate are replaced for
  good, so you have to confirm that. YubiKeys with firmware before 5.3 do not tell about
  a key without a certificate: the slot is then called *perhaps empty*.
- **Key type**: RSA 3072 and 4096 and Ed25519 take firmware 5.7 or later. Ed25519 is for
  [SSH](#use-a-key-with-ssh).
- **Management key**: the YubiKey asks for it whenever something is written. Leave the
  field empty if your YubiKey keeps it protected by the PIN. If you never changed it, it
  is the factory's, which is no secret: Yubico's documentation names it. Neither the
  management key nor the PIN is saved.

Until the certificate arrives, the YubiKey shows a *Placeholder* beside the new key. The
certificate takes its place when you import it.

A key made on the YubiKey has no backup. For mail that is encrypted for you, consider a
key from a `.p12` file that you keep in a safe place.

### Import the certificate

When the certificate arrives, press **Import certificate** and choose the file. The
program recognises the format by itself: PEM, DER, PKCS#7 (`.p7b`) or PKCS#12
(`.p12`, `.pfx`). It lists what is in the file, and nothing is imported before you
press **Import**.

![Importing the certificate](images/import-certificate.png)

It is paired with its key by itself. If the file also holds the certificates of
the issuers, the intermediate ones are ticked too, so that mail programs can send
them along. **Details** shows the issuer, validity and fingerprint of each.

### Or sign it yourself

For tests, or among people who exchange certificates by hand: **Keys** → select
the key → **Self-signed certificate**. Everybody who has not imported such a
certificate gets a warning about it.

## 5. Check that it is ready for mail

Select the certificate. **Ready for mail?** explains every point, and the label
sums it up:

| Label | Meaning |
| --- | --- |
| Ready | Can sign and encrypt mail |
| Look here | Usable, but something needs your attention |
| Expires soon, Expired | Time for a [renewal](#renew-a-certificate) |
| Not paired | The key is there under another ID: [repair it](#repair-a-certificate-that-is-not-paired) |
| No key | The private key is not on this token |
| Wrong key | The key with the same ID belongs to another certificate |
| Not usable | See the points marked red |
| Locked | Unlock the token to find out |
| Issuer | A certificate authority, not for mail itself |

**Test the key** goes further: the token signs, and for RSA decrypts, a random
test message. If this passes, key and certificate belong together and work.

![A certificate that is ready, with the result of the key test](images/key-test.png)

**Check revocation** asks the issuer over the network whether the certificate was
withdrawn: it downloads the issuer's revocation list or, if there is no usable
one, asks the issuer's OCSP responder. If the certificate names neither, the
result says so: that is not the same as "not revoked".

**Certificate chain** shows the way from the certificate over its issuers to the
root, and for each where it was found: on the token, downloaded, in the system's
list, in Mozilla's or, on Windows, in its list of intermediate authorities. Several sources are possible. A missing issuer has a line of
its own. Press a line for the details of that certificate; **Export chain** saves
all of them in one PEM file.

![The chain of a certificate, with the source of each part](images/certificate-chain.png)

*Chain not complete* means that an issuer's certificate is missing, usually that
of an intermediate authority. If the certificate says where to find it, press
**Get issuer**: it is downloaded, checked and put on the token, so that mail
programs can send it along.

With **Always download missing issuers**, there and in the
[settings](#settings), this happens by itself. What is downloaded that way is kept in
`~/.cache/pkcs11-manager/issuers` and not written to the token; **Put on token**
does that. The setting is off at first, because the issuer's server can see that
someone at your address looks at one of its certificates.

*Issuer not trusted here* means that the issuer is not among the authorities
this computer trusts. With an authority internal to your organisation that is
to be expected; people outside it will see a warning.

### Where issuers are looked for

A certificate usually leads over one or more *intermediate* issuers to a *root*.
Every signature on the way is verified.

| Source | What is in it |
| --- | --- |
| The certificates on the token | Intermediates, which are in none of the lists below. A root found only here is shown as *Issuer not trusted here*. |
| Issuers downloaded before, in `~/.cache/pkcs11-manager/issuers` | Mostly intermediates. They show the way to a root, but are not trusted for being there. |
| The system's list: `/etc/ssl/certs/ca-certificates.crt` on Debian and Ubuntu (package `ca-certificates`), or its counterpart on other distributions | Roots. Debian and Ubuntu include only those for web servers, and those you added yourself. |
| Mozilla's list: `libnssckbi.so` (package `libnss3`) | Roots that Mozilla trusts for mail, such as "HARICA Client RSA Root CA 2021". Those only for web servers are not taken from here, nor those Mozilla trusts only for certificates issued before a certain date. |

On Windows the system's list is the store *Trusted Root Certification
Authorities*, as far as Windows accepts its entries for mail. The store
*Intermediate Certification Authorities* helps to find the way to a root; nothing
is trusted for being there. What is in *Untrusted Certificates* is left out of both.

If the environment variable `SSL_CERT_FILE` names a file with certificates in PEM
format, its content is used in place of all these lists.

The lists are read once, when they are first needed: restart the program after a
change. To add an authority of your own on Debian or Ubuntu, for all programs that
use the system's list:

    sudo cp my-ca.crt /usr/local/share/ca-certificates/
    sudo update-ca-certificates

The file must be in PEM format and its name end in `.crt`. The certificates in
Firefox's, Thunderbird's or Chrome's own profiles are not looked at. Nothing is
downloaded unless you press **Get issuer** or **Check revocation**, or switch on
**Always download missing issuers**.

**Copy as PEM**, next to the details, puts the certificate on the clipboard as
text. With many certificates on the token, search the list (Ctrl+F) for a name,
an address, an issuer or a word such as "expired".

## Certificates in Windows

On Windows the list on the left ends with **Certificates in Windows**: the
personal certificates of your Windows account, which Outlook, Edge and other programs
use (in `certmgr.msc` under *Personal*). They get the same checks as those on a token,
and can be searched and exported, without their private keys. The details name the
program that keeps the private key. A token that is unlocked stays so while you look at
them.

- **Import certificate** takes the same files as for a token. From a `.p12` or `.pfx`
  file the private key comes along; it is stored so that Windows does not export it
  again, so keep the file as your backup. A certificate alone is put together with its
  private key if Windows has that. Intermediate authorities go to Windows' list of them.
  Root authorities are not imported: every program would trust them. Add one in Windows
  itself if you must.
- **Rename** changes the name Windows shows for the certificate.
- **Delete** removes the certificate for all programs. Its private key goes only if you
  tick that too, and cannot be restored except from a backup. It is not offered for a key
  that another certificate uses, or that is not in Windows itself but, for example, on a
  smartcard.

With a smartcard, Windows often lists the card's certificates here too, and does so again
when the card is plugged in the next time. Deleting such an entry leaves the card as it
is.

To move a certificate to a token, export it in Windows with its private key as a `.pfx`
file, if Windows allows that, and [import the file](#bring-a-certificate-you-already-have)
there.

## 6. Use it in your mail program

Point the mail program at the same module. The path of the module in use is
in the [settings](#settings). In MailCraft, for example, name it in the settings
or when starting it:

    MAILCRAFT_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so mailcraft

Mail programs find the key by its ID, which must be the same as the
certificate's. PKCS#11 Manager takes care of that when it imports.

## Bring a certificate you already have

A `.p12` or `.pfx` file, for example exported from a browser or another mail
program, holds a certificate with its private key. Import it like any other certificate, with
**Import certificate** on the **Certificates** tab. If the file is protected, you are
asked for its password: enter it and press **Show contents**. Then choose what goes
onto the token.

![The contents of a PKCS#12 file before the import](images/import-p12.png)

Your certificate with its private key and the intermediate authorities above it are
ticked already. Roots are not: they are of no use on a token. Certificates that do
not belong to yours are marked *Not part of the chain*. **Details** shows the
issuer, validity and fingerprint.

Some tokens have no room for an issuer's certificate. The key and your certificate
are imported all the same, and the issuer's is kept on this computer instead, with
the downloaded ones.

On a YubiKey through Yubico's module you also choose the slot for the key, and give the
management key and the PIN, as for a [new key](#on-a-yubikey). Issuers' certificates
stay on this computer.

![Importing a certificate with its key to a YubiKey](images/yubikey-import.png)

On the token the key can no longer be read out. The file still holds a copy:
keep it as a backup in a safe place, or delete it.

Files from older programs often have an outdated encryption; OpenSSL 3 opens them only
with `-legacy`. They are imported all the same, with a warning. Take it seriously if
it says that the private key can be got at without the password: then the file is no
safe backup, however good its password is. Files in the older notation of some browsers
(BER, with open lengths) are read as well.

## Renew a certificate

From 30 days before its end a certificate shows *Expires soon* and a **Renew**
button. The same button is there at any other time too.

![Renewing a certificate](images/renew.png)

**Continue** makes a new key pair and opens a request that is filled in with the
old certificate's name and addresses. From there it goes on as in
[step 4](#4-get-a-certificate).

**Do not delete the old certificate and its key.** Without them you can no
longer read the mail that was encrypted for them.

## Repair a certificate that is not paired

Other programs sometimes store a certificate under another ID than its key. Mail
programs then do not find the key. PKCS#11 Manager recognises the key and offers
**Repair pairing**, which gives the certificate the ID of its key:

![A certificate that is not paired with its key](images/not-paired.png)

## Work with keys

The **Keys** tab lists the key pairs, whether each has a certificate, what it
may be used for, and where it came from.

![The keys on the token](images/keys.png)

**Export public key** writes the half that may be shared: as PEM or DER for
other programs, or as a line for the `authorized_keys` file of OpenSSH.

![Exporting a public key](images/export-public-key.png)

**Delete** cannot be undone. There is no copy of a key that was generated on the
token.

## Use a key with SSH

OpenSSH can log in with a key on the token. It uses the same PKCS#11 module, and the
private key stays on the token. A certificate is not needed: any RSA key will do, an EC
key on P-256, P-384 or P-521, or an Ed25519 key.

For a key of its own, press **Generate key pair** on the **Keys** tab. *Ed25519* is offered there
if the token can make such keys: SoftHSM does, and YubiKeys from firmware 5.7 through
Yubico's module (YKCS11). It is for SSH only, as this program makes no certificates or
requests for it. OpenSSH uses Ed25519 keys on tokens from version 10.1; with an older one,
take RSA or EC.

1. On the **Keys** tab choose the key, press **Export public key** and choose the format
   *OpenSSH*. Add the line to `~/.ssh/authorized_keys` on the server.
2. Look up the module's path in the [settings](#settings), and log in with it:

       ssh -I /path/to/module.so user@server

   SSH asks for the PIN of the token.

To leave out `-I`, name the module in `~/.ssh/config`:

    Host server
        PKCS11Provider /path/to/module.so

To enter the PIN only once, give the keys to the SSH agent:

    ssh-add -s /path/to/module.so

It asks for a passphrase and means the PIN. `ssh-add -L` then lists the keys, and
`ssh-add -e /path/to/module.so` takes them out again. The agent only loads modules from
the system's library folders, such as `/usr/lib`, unless it was started with another
list (`ssh-agent -P`).

## PINs and the token itself

The **Token** tab changes the PINs and shows what the token is and can do.

![The Token tab](images/token.png)

- **Change PIN** and **Change SO-PIN** ask for the current one.
- **Unblock / set user PIN** sets a new user PIN with the SO-PIN, after too many
  wrong attempts or when it was forgotten. Wrong SO-PINs are counted as well,
  and a token whose SO-PIN is blocked may be lost for good. Not for a YubiKey
  through YKCS11: see [User PIN and SO-PIN](#user-pin-and-so-pin).

## Settings

**Settings** at the bottom left opens a page with:

- **Module in use**: its name, version and path. Below are all modules found on
  this computer. Press one to load it; its switch decides whether it is asked for
  tokens.
- **Tokens**: whether those without certificates are left out of the list.
- **Issuers**: whether missing issuers are always downloaded.

![The settings](images/settings.png)

**Back to the tokens**, the button at the bottom left or Escape closes the page.

## When something does not work

| What you see | What to do |
| --- | --- |
| No module was found | Install one (see [step 1](#1-choose-the-module)) or give its path. |
| No token, or *Empty reader* | Plug the token in or insert the card. It appears within a few seconds; F5 asks all modules at once, but not while a card is unlocked. For smartcards and YubiKeys the service `pcscd` must be running. |
| *… connected, but its module … shows no token* | The device is plugged in, but no module lists it. The message gives the reason if it is known. If the module crashed or did not answer, press **Try again** beside it in the settings. |
| A YubiKey is not recommended a module | Its PIV function may be switched off for USB. Turn it on with Yubico's own program. |
| A token is listed twice | Two modules show it under different names. Switch one of them off in the [settings](#settings). |
| Buttons are disabled | Unlock the token. A write-protected token stays read-only. |
| *PIN blocked* | **Token** → **Unblock / set user PIN**, with the SO-PIN. For a YubiKey through YKCS11: `ykman piv access unblock-pin`, with the PUK. |
| The token refuses to generate or import a key | Some tokens allow this only with the vendor's own tool. Make the key there, then come back here to look at it and test it. For a YubiKey, choose Yubico's module (YKCS11) instead of OpenSC. |
| *The management key is wrong* | It is a hexadecimal number, not the PIN and not the PUK. If it is lost, only a reset of the YubiKey's certificate part helps, which erases all its keys: `ykman piv reset`. |
| A YubiKey does not let you delete, rename or sign a certificate yourself | This program cannot do that on a YubiKey. Yubico's `ykman piv` can. |
| *No key* after an import | The key was generated elsewhere, or on another token. Import the `.p12` file, or the certificate on the right token. |
| *Chain not complete* | Press **Get issuer**. Without that button, import the issuer's certificate, which the certificate authority offers for download. If it is a root that is missing, see [Where issuers are looked for](#where-issuers-are-looked-for). |

What the program cannot do yet is listed under
[Limits](../README.md#limits).
