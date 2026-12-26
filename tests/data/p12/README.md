Files in the formats of older programs, for the unit tests of `src/p12_old.rs`. Made with
`openssl pkcs12 -export -legacy`; the password is `Gehäim`. The key was made for these
files and is used nowhere else.

The files `open*` hold the same with open lengths (BER), as older browsers write them. A script
made them from the others; `openssl pkcs12 -legacy -info` and `openssl pkcs7` read them.
