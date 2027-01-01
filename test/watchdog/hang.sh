#!/bin/bash
# Lets virtual machines hang, and checks that the watchdog starts them again. Needs virtme-ng and
# a kernel, like test/e2e/vm.sh.
#   test/watchdog/hang.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
kernel=${KERNEL:-$(basename "$(find /lib/modules -mindepth 1 -maxdepth 1 -name '*[0-9]*' | sort -V | tail -1)")}
mkdir -p build
CGO_ENABLED=0 go build -o build/ ./cmd/kvguard-watchdog
work=$(mktemp -d "$PWD/build/hang.XXXXXX")
trap 'rm -rf "$work"' EXIT
cat >"$work/inside" <<INSIDE
#!/bin/bash
exec >"$work/\$1.log" 2>&1
mount -t tmpfs tmpfs /run; mount -t tmpfs tmpfs /tmp
mkdir -p /tmp/state /run/w; truncate -s 64M /tmp/disk; mkfs.ext4 -q /tmp/disk; modprobe loop; mount -o loop /tmp/disk /tmp/state
echo '{"seconds": 30}' >/tmp/settings
"$PWD/build/kvguard-watchdog" -settings /tmp/settings -state /tmp/state -run /run/w & p=\$!
sleep 5; grep '"state":"active"' /run/w/status.json || exit
case \$1 in
stopped) kill \$p; wait \$p ;;
frozen-disk) fsfreeze -f /tmp/state ;;
stuck-service) kill -STOP \$p ;;
esac
for _ in \$(seq 120); do sleep 1; [ \$1 != stopped ] || [ \$SECONDS -lt 50 ] || break; done
echo "still runs"
INSIDE
chmod +x "$work/inside"
kvm=(); [ -w /dev/kvm ] || kvm=(--disable-kvm)
for what in stopped frozen-disk stuck-service; do
	timeout 170 script -qec "vng -r $kernel ${kvm[*]} --cpus 1 --memory 1G --user root --rw --exec '$work/inside $what'" /dev/null </dev/null >/dev/null 2>&1 &
done
wait
bad=0
for what in stopped frozen-disk stuck-service; do
	grep -q '"state":"active"' "$work/$what.log" || { echo "$what: the watchdog did not start"; cat "$work/$what.log"; bad=1; continue; }
	want=restarted; [ $what != stopped ] || want=runs
	got=restarted; ! grep -q "still runs" "$work/$what.log" || got=runs
	echo "$what: the machine $got"
	[ $got = $want ] || bad=1
done
exit $bad
