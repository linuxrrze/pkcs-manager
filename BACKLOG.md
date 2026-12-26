# Backlog

- **Global settings.** Add a settings page for the whole program, and move the
  **MODULE** part there from the bottom left of the window ("Implementation of
  PKCS11", version, path, **Change module…**).
- **One import for all files.** Check whether **Import certificate** and **.p12**
  can become one: the user only selects the file, and the program finds out its
  format and what is needed to import it (for example, asks for the password of a
  `.p12` file).

## Possible future improvements

Ideas only, not planned yet.

- **Delete empty SoftHSM tokens.** PKCS#11 has no function to delete a token, but
  SoftHSM's own tool can: `softhsm2-util --delete-token --serial SERIAL`. A
  **Delete token…** button could run it:
  - only for SoftHSM tokens, and only if `softhsm2-util` is installed;
  - only when the token is unlocked and holds no keys or certificates, since
    private objects do not show before that;
  - by serial number, as several tokens may have the same name;
  - after asking for confirmation.

  Not possible for SoftHSM's "New token" entry (it always offers a free slot), nor
  for smartcards, YubiKeys and empty readers.
