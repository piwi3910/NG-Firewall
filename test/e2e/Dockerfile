# Suricata 8 is only in the backports.
FROM debian:trixie
RUN echo "deb http://deb.debian.org/debian trixie-backports main" >/etc/apt/sources.list.d/backports.list \
 && apt-get update -q && apt-get install -y -q --no-install-recommends \
	linux-image-amd64 virtme-ng qemu-system-x86 virtiofsd busybox-static zstd util-linux udev kmod \
	python3 python3-requests chrony linuxptp nftables iproute2 iputils-ping procps dnsmasq-base iperf3 ethtool conntrack conntrackd isc-dhcp-client bind9-dnsutils \
	ppp pppoe wireguard-tools openvpn charon-systemd strongswan-swanctl libstrongswan-standard-plugins libcharon-extauth-plugins libcharon-extra-plugins netcat-openbsd snmpd snmp nfdump openssh-client openssh-server vsftpd samba e2fsprogs nfs-ganesha nfs-ganesha-vfs rpcbind sshpass ca-certificates curl haproxy systemd frr frr-pythontools unbound tayga igmpproxy iodine tcpdump openssl python3-cryptography suricata/trixie-backports suricata-update dbus-daemon nut-server nut-snmp clamav-daemon freeradius freeradius-utils eapoltest hostapd wpasupplicant iw wireless-regdb \
 && suricata-update --no-test --no-reload >/dev/null
