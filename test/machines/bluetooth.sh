#!/bin/bash
# Runs our units for Bluetooth with the real BlueZ and an adapter that exists only in a
# program, and asks as a container does. For a machine that is thrown away afterwards.
set -euo pipefail
cd "$(dirname "$0")/../.."
test/machines/modules.sh bluetooth btusb hci_vhci
apt-get update -q >/dev/null
apt-get install -qy bluez bluez-test-tools >/dev/null
systemctl disable --now bluetooth.service
modprobe -r btusb bluetooth 2>/dev/null || true
CGO_ENABLED=0 go build -o /usr/lib/kvguard/kvguard-bluetooth ./cmd/kvguard-bluetooth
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
# As a program in a container.
ask() {
	docker run --rm -v /run/kvguard-bluetooth:/run/dbus:ro -e DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket \
		--security-opt no-new-privileges --cap-drop ALL bluetooth-client "$@"
}
docker build -q -t bluetooth-client - <<'IMAGE'
FROM debian:trixie-slim
RUN apt-get update -q && apt-get install -qy --no-install-recommends python3-dbus-fast >/dev/null
IMAGE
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
! systemctl is-active kvguard-bluetooth-bus kvguard-bluetooth-proxy
echo "Bluetooth works"
