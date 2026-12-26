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

- **Change the signing key without cutting anyone off.** APT trusts only keys it has
  already, and `publish.sh` refuses any other key than before. A change would take
  three phases:
  1. the keyring package holds the old and the new key; the old one still signs;
  2. after a few months the new key signs;
  3. much later the old key is removed from the package.

  For this, `publish.sh` has to accept an announced public key beside the signing one,
  put both into the package, and allow the switch only to a key announced before. The
  phases are to be tested with apt itself.

  Not urgent: the key is valid until 2031-10-27, and extending it works already.
  Phase 1 alone, with a spare key kept offline, would protect against losing the key.
  Whoever added the repository by hand with the `.asc` file gets no new key this way.
  fast-rdp-server signs with the same key, so it has to change along.
