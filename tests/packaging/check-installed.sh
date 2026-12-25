#!/bin/sh
# After installing the packages on a clean system: does the program start there, with what
# the package asks for alone? Needs xvfb and xauth.
#
#   tests/packaging/check-installed.sh <version>
set -eu
version=$1
[ "$(dpkg-query -W -f '${Version}' pkcs11-manager)" = "$version" ]
[ "$(pkcs11-manager --version)" = "pkcs11-manager ${version%%~*}" ]
if ldd /usr/bin/pkcs11-manager | grep "not found"; then exit 1; fi
for file in applications/pkcs11-manager.desktop icons/hicolor/scalable/apps/pkcs11-manager.svg keyrings/pkcs11-manager-archive-keyring.asc; do
    [ -s "/usr/share/$file" ]
done
grep -qx 'Suites: resolute-stable' /etc/apt/sources.list.d/pkcs11-manager.sources
# The window stays open until it is told to go: ended by timeout, not by itself
XDG_CONFIG_HOME=$(mktemp -d)
export XDG_CONFIG_HOME
code=0
timeout 10 xvfb-run -a pkcs11-manager || code=$?
[ "$code" = 124 ] || { echo "the program ended by itself with exit code $code" >&2; exit 1; }
echo "the installed packages work"
