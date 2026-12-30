#!/bin/sh
# The installer runs this at the end, with the new system in /target.
set -ex
mkdir -p /target/opt/ngfw-packages
cp /cdrom/ngfw/packages/* /target/opt/ngfw-packages/
cat >/target/etc/apt/sources.list.d/ngfw-install.list <<LIST
deb [trusted=yes] file:/opt/ngfw-packages ./
LIST
in-target apt-get update
in-target apt-get install -y ngfw openssh-server
rm -rf /target/opt/ngfw-packages /target/etc/apt/sources.list.d/ngfw-install.list
cat >/target/etc/apt/sources.list <<LIST
deb http://deb.debian.org/debian trixie main non-free-firmware
deb http://deb.debian.org/debian trixie-updates main non-free-firmware
deb http://security.debian.org/debian-security trixie-security main non-free-firmware
LIST
in-target /usr/lib/ngfw/take-over --yes
