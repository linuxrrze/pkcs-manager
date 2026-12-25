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
- **"Chain not complete" is shown for all certificates**, though the root should
  be known to the system.
  - Read today: the certificates on the token, and the first of these that
    exists: `$SSL_CERT_FILE`, `/etc/ssl/certs/ca-certificates.crt` (Ubuntu),
    then the places of other distributions.
  - Reason 1, the likely one if it is every certificate: the *intermediate* is
    missing. System lists hold roots only, so without the intermediate on the
    token the chain stops before the root is looked for. The
    button "Get issuer" fetches it, but only on request.
  - Reason 2: Ubuntu's `ca-certificates` has the roots for TLS servers only.
    Those for S/MIME (HARICA Client, Sectigo Public Email Protection, DigiCert
    SMIME, Telekom Security SMIME, SwissSign SMIME) are missing there. They are
    in Mozilla's full list, `libnssckbi.so` of the package `libnss3`, itself a
    PKCS#11 module that also says what each root is trusted for (e-mail, TLS).
  - Idea: read the roots trusted for e-mail from `libnssckbi.so` in addition;
    keep downloaded intermediates in a cache of the program, so that nothing has
    to be written to the token; say in the message which certificate is missing,
    an intermediate or the root.
  - Seen with a real certificate: both reasons at once. Its issuer "GEANT S/MIME
    RSA 1" (http://crt.harica.gr/HARICA-GEANT-SMIME-R1.cer) is an intermediate,
    and that one's root "HARICA Client RSA Root CA 2021" is only in Mozilla's
    list. With the intermediate alone the chain still ends in "not complete".
  - To decide: download intermediates without asking? It tells the issuer's
    server that someone looks at the certificate.
- **Remove the MailCraft hint "USE IT WITH MAILCRAFT"** from the details of a
  certificate: heading, explanation and the command with
  `MAILCRAFT_PKCS11_MODULE` (`ui/app.slint`), with their German texts.
  - Goes with it: the reference in `docs/usage.md` to that hint, and new
    screenshots.
  - To decide: whether MailCraft may stay as an example in the README, the usage
    guide and the package description.
