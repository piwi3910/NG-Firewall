#!/bin/sh
# Builds mstpd, the daemon for the Rapid Spanning Tree Protocol, for the machine it runs on, or
# with CC for another. Debian 13 does not have it (only later versions do), and the kernel
# itself only knows the STP of 1998. It is under the GPL (version 2), so its source goes along.
# Usage: packaging/build-mstpd.sh DIRECTORY
set -eu
# The commit of the tag. Git checks that what it gets is exactly that.
version=0.2.0 commit=8995e5d11ee89f2251734e34cea711bb5a5bb911
mkdir -p "$1"
out=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git init -q "$work"
cd "$work"
for try in 1 2 3 4 5; do
	git fetch -q --depth 1 https://github.com/mstpd/mstpd.git "$commit" && break
	[ "$try" -lt 5 ] || exit 1
	sleep $((try * 3))
done
git checkout -q "$commit"
# It answers with the process id of who asked, which only a process with CAP_SYS_ADMIN may
# do. Nobody reads that, so it answers without and runs with fewer rights.
sed -i 's/^    l = sendmsg(p->fd, &msg, MSG_NOSIGNAL);/    msg.msg_control = NULL;\n    msg.msg_controllen = 0;\n&/' ctl_socket_server.c
grep -q 'msg.msg_control = NULL;' ctl_socket_server.c
# The source as it is built here, as the GPL asks.
git add ctl_socket_server.c
git archive --mtime="$(git show -s --format=%cI "$commit")" --prefix="mstpd-$version/" "$(git write-tree)" | xz -9 >"$out/mstpd-$version.tar.xz"
# What ./configure would find out.
cat >config.h <<CONFIG
#define PACKAGE_VERSION "$version"
#define HAVE_CLOCK_GETTIME 1
#define HAVE_STRUCT_TIMESPEC 1
CONFIG
compile() {
	program=$1
	shift
	"${CC:-gcc}" -O2 -Wall -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now -s \
		-D_GNU_SOURCE -D_REENTRANT -D__LINUX__ -DMSTPD_PID_FILE='"/run/kvguard-stp/mstpd.pid"' -I. -o "$out/$program" "$@"
}
compile mstpd main.c epoll_loop.c brmon.c bridge_track.c mstp.c packet.c netif_utils.c ctl_socket_server.c \
	hmac_md5.c driver_deps.c libnetlink.c
compile mstpctl ctl_main.c ctl_socket_client.c
