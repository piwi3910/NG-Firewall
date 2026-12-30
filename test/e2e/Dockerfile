FROM debian:trixie
RUN apt-get update -q && apt-get install -y -q --no-install-recommends \
	linux-image-amd64 virtme-ng qemu-system-x86 virtiofsd busybox-static zstd util-linux udev kmod \
	python3 python3-requests nftables iproute2 iputils-ping procps dnsmasq-base iperf3 conntrack isc-dhcp-client bind9-dnsutils \
	ppp pppoe wireguard-tools charon-systemd strongswan-swanctl libstrongswan-standard-plugins libcharon-extauth-plugins libcharon-extra-plugins netcat-openbsd ca-certificates haproxy systemd unbound igmpproxy tcpdump openssl python3-cryptography suricata suricata-update \
 && suricata-update --no-test --no-reload >/dev/null
