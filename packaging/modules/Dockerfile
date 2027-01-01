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
COPY --from=large-packets-build /large-packets.so /usr/lib/kvguard/large-packets.so
ENV LD_PRELOAD=/usr/lib/kvguard/large-packets.so
ENTRYPOINT ["/usr/bin/suricata"]

FROM golang:1.27-trixie AS first-signatures-build
COPY antivirus/main.go /src/main.go
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /first-signatures /src/main.go

FROM debian AS antivirus-build
COPY distroless /usr/local/bin/
# The certificates are for the download, and in newer versions also for the
# signature on what was downloaded.
RUN apt-get update -q && apt-get install -y -q --no-install-recommends clamav-daemon clamav-freshclam ca-certificates \
 && distroless /out /usr/sbin/clamd /usr/bin/freshclam $(find /etc/clamav/certs -type f 2>/dev/null) \
 && install -Dm644 -t /out/etc/ssl/certs /etc/ssl/certs/ca-certificates.crt

FROM scratch AS antivirus
COPY --from=antivirus-build /out /
COPY --from=first-signatures-build /first-signatures /usr/lib/kvguard/first-signatures
ENTRYPOINT ["/usr/sbin/clamd"]

# The makers of Velero publish no image on Debian, so this compiles it. Its definitions of
# objects are in internal/platform/velero, and have to be those of this version.
FROM golang:1.27-trixie AS backup-build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local VELERO=v1.19.0 STORAGE=v1.15.0
RUN mkdir -p /out/plugins \
 && cd "$(go mod download -json github.com/velero-io/velero@$VELERO | sed -n 's/.*"Dir": "\(.*\)".*/\1/p')" \
 && go build -trimpath -o /out/ -ldflags "-s -w -X github.com/velero-io/velero/pkg/buildinfo.Version=$VELERO \
    -X sigs.k8s.io/controller-runtime/pkg/metrics/server.DefaultBindAddress=0" ./cmd/velero ./cmd/velero-restore-helper \
 && cd "$(go mod download -json github.com/velero-io/velero-plugin-for-aws@$STORAGE | sed -n 's/.*"Dir": "\(.*\)".*/\1/p')" \
 && go build -trimpath -o /out/plugins/ -ldflags "-s -w" ./velero-plugin-for-aws

# Nothing but these programs, which need no library. They talk only to the firewall.
FROM scratch AS backup
COPY --from=backup-build /out /
ENTRYPOINT ["/velero"]

# Kubernetes in one program, as its makers publish it for amd64 and arm64.
FROM rancher/k3s:v1.36.8-k3s1@sha256:be6b5f16c4979560eb7a6450470bff646e84e7c1f00d6cfc473c6c0894b2a834 AS k3s
