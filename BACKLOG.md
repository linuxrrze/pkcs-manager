# Backlog

Nothing at the moment.

## Possible future improvements

Ideas only, not planned yet.

- **Delete empty SoftHSM tokens.** PKCS#11 has no function to delete a token, but
  SoftHSM's own tool can: `softhsm2-util --delete-token --serial SERIAL`. The Token
  tab shows this command for an empty token. A
  **Delete token…** button could run it:
  - only for SoftHSM tokens, and only if `softhsm2-util` is installed;
  - only when the token is unlocked and holds no keys or certificates, since
    private objects do not show before that;
  - by serial number, as several tokens may have the same name;
  - after asking for confirmation.

  Not possible for SoftHSM's "New token" entry (it always offers a free slot), nor
  for smartcards, YubiKeys and empty readers.
