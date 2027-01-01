# The DNS filter: Nexora, with PostgreSQL from Debian, in one image. Nexora is
# compiled on Debian from the commit below.
FROM scratch AS source
ADD https://github.com/azrtydxb/nexora.git#8dee4bef06fdc77944a6223f73ce6946de2a9bd7 /

FROM rust:1.97-trixie AS engine
RUN apt-get update -q && apt-get install -y -q --no-install-recommends protobuf-compiler cmake
WORKDIR /src
COPY --from=source Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY --from=source proto proto
COPY --from=source engine engine
RUN NEXORA_VERSION=firewall cargo build --locked --release -p nexora-engine \
 && install -Ds target/release/nexora-engine /out/nexora-engine

FROM node:26-trixie-slim AS web
RUN npm install -g pnpm@10
COPY --from=source mgmt/api/openapi.yaml /src/mgmt/api/openapi.yaml
COPY --from=source web /src/web
WORKDIR /src/web
RUN pnpm install --frozen-lockfile && NEXORA_VERSION=firewall pnpm run build

FROM golang:1.27-trixie AS manager
WORKDIR /src
COPY --from=source go.mod go.sum LICENSE ./
RUN go mod download
COPY --from=source gen gen
COPY --from=source mgmt mgmt
COPY --from=web /src/web/dist mgmt/internal/webui/dist
RUN CGO_ENABLED=1 go build -trimpath -ldflags "-s -w -X main.version=firewall" -o /out/nexora-mgmt ./mgmt/cmd/nexora-mgmt \
 && cp LICENSE /out/

# Building this takes long, so build-modules.sh keeps the result.
FROM scratch AS nexora
COPY --from=engine /out /
COPY --from=manager /out /

FROM golang:1.27-trixie AS database
COPY dnsfilter/main.go /src/main.go
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /database /src/main.go

FROM debian:trixie AS build
COPY distroless /usr/local/bin/
RUN apt-get update -q && apt-get install -y -q --no-install-recommends ca-certificates postgresql-17 tzdata
COPY --from=database /database /usr/lib/kvguard/database
COPY --from=nexora nexora-engine nexora-mgmt /usr/bin/
COPY --from=nexora LICENSE /usr/share/doc/nexora/copyright
# The files of its own database are in English and need no other time zones.
RUN set -e; pg=/usr/lib/postgresql/17; share=/usr/share/postgresql/17; own="/usr/bin/nexora-engine /usr/bin/nexora-mgmt /usr/lib/kvguard/database /usr/share/doc/nexora/copyright /etc/ssl/certs/ca-certificates.crt"; \
    chmod 755 /usr/bin/nexora-*; \
    OWN="$own" distroless /out $own $pg/bin/postgres $pg/bin/pg_isready $pg/lib/plpgsql.so \
      $(find $share/timezonesets $share/tsearch_data /usr/lib/locale/C.utf8 -type f) $share/extension/plpgsql.control /usr/share/zoneinfo/Etc/UTC /usr/share/zoneinfo/UTC; \
    printf 'root:x:0:0::/:/bin/false\nengine:x:10001:10001::/:/bin/false\nmanager:x:65532:65532::/:/bin/false\n' >/out/etc/passwd; \
    printf 'root:x:0:\nengine:x:10001:\nmanager:x:65532:\n' >/out/etc/group; \
    mkdir -p /out/usr/share/kvguard; \
    runuser -u postgres -- $pg/bin/initdb -D /tmp/data -U nexora -A trust --locale=C.UTF-8 -E UTF8 --wal-segsize=4 >/dev/null; \
    echo 'create database nexora' | runuser -u postgres -- $pg/bin/postgres --single -D /tmp/data postgres >/dev/null; \
    cp -r /tmp/data /out/usr/share/kvguard/database; chmod -R a+rX /out/usr/share/kvguard/database

FROM scratch AS filter
COPY --from=build /out /
USER 65532:65532
