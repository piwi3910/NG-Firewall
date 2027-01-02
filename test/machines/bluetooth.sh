#!/bin/bash
# Runs our units for Bluetooth with the real BlueZ and an adapter that exists only in a
# program, and asks as a container does. debian-vm.sh runs this in a virtual machine.
set -euo pipefail
cd "$(dirname "$0")/../.."
apt-get update -q >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -qy --no-install-recommends bluez bluez-test-tools dbus-daemon python3-dbus-fast >/dev/null
systemctl disable --now bluetooth.service
modprobe -r btusb bluetooth 2>/dev/null || true
install -Dm755 kvguard-bluetooth /usr/lib/kvguard/kvguard-bluetooth
install -m644 packaging/files/bluetooth.conf packaging/files/bluetooth-bus.conf /usr/lib/kvguard/
install -m644 packaging/files/modprobe.conf /usr/lib/modprobe.d/ngfw.conf
install -m644 packaging/units/kvguard-bluetooth*.service /etc/systemd/system/
systemd-sysusers "$PWD/packaging/files/sysusers.conf"
systemctl daemon-reload
trap 'journalctl -u "kvguard-bluetooth*" --no-pager | tail -40' ERR
systemctl start kvguard-bluetooth.service
modprobe hci_vhci
btvirt -l2 >/dev/null &
radio=$!
# As a program in a container: root in its own namespace, nobody on the firewall.
ask() {
	setpriv --reuid 100000 --regid 100000 --clear-groups --no-new-privs unshare --user --map-root-user --mount --net \
		sh -c 'mount --bind /run/kvguard-bluetooth /run/dbus && DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket exec "$@"' - "$@"
}
ask python3 -c '
import asyncio
from dbus_fast import BusType
from dbus_fast.aio import MessageBus
async def main():
    for _ in range(30):
        bus = await MessageBus(bus_type=BusType.SYSTEM, negotiate_unix_fd=True).connect()
        o = bus.get_proxy_object("org.bluez", "/", await bus.introspect("org.bluez", "/"))
        found = [p for p, i in (await o.get_interface("org.freedesktop.DBus.ObjectManager").call_get_managed_objects()).items() if "org.bluez.Adapter1" in i]
        if found: break
        await asyncio.sleep(1)
    print("adapters:", found)
    path = found[0]
    o = bus.get_proxy_object("org.bluez", path, await bus.introspect("org.bluez", path))
    a = o.get_interface("org.bluez.Adapter1")
    print(await a.get_address(), "powered", await a.get_powered())
    await a.call_start_discovery()
    print("looking for devices:", await a.get_discovering())
    await a.call_stop_discovery()
asyncio.run(main())
'
systemctl is-active kvguard-bluetooth kvguard-bluetooth-bus kvguard-bluetooth-proxy
kill $radio
systemctl stop kvguard-bluetooth.service
if systemctl is-active kvguard-bluetooth-bus kvguard-bluetooth-proxy; then exit 1; fi
echo "Bluetooth works"
