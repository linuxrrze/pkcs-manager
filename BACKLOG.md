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
- **Packages for Debian 13 and other releases**, and for arm64. So far Ubuntu
  26.04 on amd64 only.
- **Find missing intermediate issuers without "Get issuer".** The roots for mail
  are known now (`docs/usage.md`, "Where issuers are looked for"), but "Chain not
  complete" still appears until the intermediate, for example "GEANT S/MIME RSA
  1", is on the token.
  - Idea: keep downloaded intermediates in a cache of the program, so that
    nothing has to be written to the token; say in the message which certificate
    is missing, an intermediate or the root.
  - To decide: download them without asking? It tells the issuer's server that
    someone looks at the certificate.
- **Remove the MailCraft hint "USE IT WITH MAILCRAFT"** from the details of a
  certificate: heading, explanation and the command with
  `MAILCRAFT_PKCS11_MODULE` (`ui/app.slint`), with their German texts.
  - Goes with it: the reference in `docs/usage.md` to that hint, and new
    screenshots.
  - To decide: whether MailCraft may stay as an example in the README, the usage
    guide and the package description.
