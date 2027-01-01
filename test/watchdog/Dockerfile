ARG BASE=debian:13
FROM $BASE
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus iproute2 && rm -rf /var/lib/apt/lists/*
CMD ["/sbin/init"]
