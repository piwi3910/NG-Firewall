#!/bin/sh
# Builds the ZeroTier service for the machine it runs on, or with CC and CXX for
# another. Usage: packaging/build-zerotier.sh FILE [LICENSE-FILE]
# Since 1.16 it is licensed under the MPL 2.0, apart from the controller of
# networks in the directory nonfree, which the build leaves out.
# With CONTROLLER=yes it builds the last version whose controller is free (the
# Business Source License of 1.14 became the Apache License 2.0 on 2026-01-01).
# Only the tests need that one.
set -eu
version=1.16.2 sum=2c607f573c6e38815433af289d364a689a203b18b51125f06c4472014d0657f0 license=LICENSE-MPL.txt
[ "${CONTROLLER:-}" != yes ] || { version=1.14.2 sum=c2f64339fccf5148a7af089b896678d655fbfccac52ddce7714314a59d7bddbb license=LICENSE.txt; }
out=$(realpath -m "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 5 --retry-all-errors -o "$work/source.tar.gz" \
	"https://codeload.github.com/zerotier/ZeroTierOne/tar.gz/refs/tags/$version"
echo "$sum  $work/source.tar.gz" | sha256sum -c --quiet
tar xzf "$work/source.tar.gz" -C "$work"
# Without single sign-on, which needs Rust and a person at a browser.
make -s -C "$work/ZeroTierOne-$version" -j"$(nproc)" CC="${CC:-gcc}" CXX="${CXX:-g++}" ZT_SSO_SUPPORTED=0 \
	LDLIBS="-static-libstdc++ -static-libgcc" one >"$work/log" 2>&1 || { tail -n 50 "$work/log" >&2; exit 1; }
install -Dm755 "$work/ZeroTierOne-$version/zerotier-one" "$out"
"${STRIP:-strip}" "$out" 2>/dev/null || true # that of another architecture may be missing
[ -z "${2:-}" ] || install -Dm644 "$work/ZeroTierOne-$version/$license" "$2"
