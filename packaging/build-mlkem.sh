#!/bin/sh
# Builds the strongSwan plugin for post-quantum key exchange, for the machine it
# runs on, or with CC for another. Debian has no package with the headers of strongSwan, so they come from
# its release with the version of Debian 13. Usage: packaging/build-mlkem.sh FILE
# Needs gcc and the headers of OpenSSL 3 (libssl-dev).
set -eu
version=6.0.1 sum=874cf1ba677312d2188e507aa163c518340955dbff5e46bfb8676b42b0cc1f10
out=$1
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 5 --retry-all-errors -o "$work/source.tar.gz" \
	"https://github.com/strongswan/strongswan/releases/download/$version/strongswan-$version.tar.gz"
echo "$sum  $work/source.tar.gz" | sha256sum -c --quiet
tar xzf "$work/source.tar.gz" -C "$work"
mkdir -p "$(dirname "$out")"
# The names stand for what ./configure would find out.
# strongSwan has loaded its own library already, so the plugin does not name it.
"${CC:-gcc}" -O2 -Wall -Werror -shared -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now -s \
	-DCONFIG_H_INCLUDED -DHAVE_SIGWAITINFO -DHAVE_EXPLICIT_BZERO \
	-I"$work/strongswan-$version/src/libstrongswan" -o "$out" packaging/mlkem/mlkem.c -lcrypto
