# The images of the modules. Programs come from Debian and end up in an image
# with nothing but themselves and the libraries they need.
FROM debian:trixie@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c AS debian

FROM debian AS pause-build
RUN apt-get update -q && apt-get install -y -q --no-install-recommends gcc libc6-dev
COPY platform/pause.c /
RUN gcc -Os -Wall -Werror -static -s -o /pause /pause.c

FROM scratch AS pause
COPY --from=pause-build /pause /pause
USER 65535:65535
ENTRYPOINT ["/pause"]

FROM debian AS large-packets-build
RUN apt-get update -q && apt-get install -y -q --no-install-recommends gcc libc6-dev
COPY large-packets.c /
RUN gcc -O2 -Wall -Werror -shared -fPIC -s -o /large-packets.so /large-packets.c

FROM debian AS ips-build
COPY distroless /usr/local/bin/
# Debian 13 itself has Suricata 7.
RUN echo 'deb http://deb.debian.org/debian trixie-backports main' >/etc/apt/sources.list.d/backports.list \
 && apt-get update -q && apt-get install -y -q --no-install-recommends -t trixie-backports suricata \
 && distroless /out /usr/bin/suricata /etc/suricata/reference.config /etc/suricata/threshold.config

FROM scratch AS ips
COPY --from=ips-build /out /
COPY --from=large-packets-build /large-packets.so /usr/lib/ngfw/large-packets.so
ENV LD_PRELOAD=/usr/lib/ngfw/large-packets.so
ENTRYPOINT ["/usr/bin/suricata"]

# Kubernetes in one program, as its makers publish it for amd64 and arm64.
FROM rancher/k3s:v1.36.8-k3s1@sha256:be6b5f16c4979560eb7a6450470bff646e84e7c1f00d6cfc473c6c0894b2a834 AS k3s
