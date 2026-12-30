PKCS#11 Manager @VERSION@ for Windows (64-bit)

A graphical manager for certificates and keys on YubiKeys, smartcards and
other PKCS#11 tokens.

START
  Unpack the whole ZIP file to a folder of your choice and start
  pkcs11-manager.exe. Nothing is installed.

  The program is not signed yet, so Windows may warn about an unknown
  publisher. Go on only if you have the file from the project's own page
  (see below): "More info", then "Run anyway".

WHAT YOU NEED
  The PKCS#11 module for your token, in its 64-bit version:
    YubiKey                  Yubico PIV Tool, or OpenSC
    Smartcards, Nitrokey     OpenSC
    Other tokens             the software of the token's vendor
  The program finds modules in their usual folders. For any other, give the
  path of its .dll file on the page "Settings".

REMOVE
  Delete the folder. The settings are in %APPDATA%\pkcs11-manager, and
  downloaded certificates of issuers in %LOCALAPPDATA%\pkcs11-manager.

HELP, SOURCE CODE AND NEW VERSIONS
  https://github.com/linuxrrze/pkcs-manager
  Usage guide: docs/usage.md there

Free software under the GNU General Public License, version 3 (LICENSE.txt).
It comes without any warranty.
