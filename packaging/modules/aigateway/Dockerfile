# The AI gateway: Fast LLM Proxy, with PostgreSQL from Debian, in one image. The
# proxy is compiled on Debian from the commit below.
FROM scratch AS source
ADD https://github.com/azrtydxb/Fastllm-proxy.git#f6221b9e0580b6649dd65608f9aa8593488ed0e5 /

FROM node:26-trixie-slim AS web
COPY --from=source web /web
WORKDIR /web
RUN npm ci && npm run build

FROM rust:1.97-trixie AS proxy
WORKDIR /src
COPY --from=source / ./
COPY --from=web /web/dist web/dist
RUN cargo build --locked --release --features control \
 && install -Ds target/release/fastllm-proxy /out/fastllm-proxy && cp LICENSE /out/

# Building this takes long, so build-modules.sh keeps the result.
FROM scratch AS fastllm
COPY --from=proxy /out /

FROM golang:1.27-trixie AS database
COPY dnsfilter/main.go /src/main.go
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /database /src/main.go

FROM debian:trixie AS build
COPY distroless /usr/local/bin/
RUN apt-get update -q && apt-get install -y -q --no-install-recommends ca-certificates postgresql-17 tzdata
COPY --from=database /database /usr/lib/ngfw/database
COPY --from=fastllm fastllm-proxy /usr/bin/
COPY --from=fastllm LICENSE /usr/share/doc/fastllm-proxy/copyright
# The files of its own database are in English and need no other time zones.
RUN set -e; pg=/usr/lib/postgresql/17; share=/usr/share/postgresql/17; own="/usr/bin/fastllm-proxy /usr/lib/ngfw/database /usr/share/doc/fastllm-proxy/copyright /etc/ssl/certs/ca-certificates.crt"; \
    chmod 755 /usr/bin/fastllm-proxy; \
    OWN="$own" distroless /out $own $pg/bin/postgres $pg/bin/pg_isready $pg/lib/plpgsql.so $pg/lib/pgcrypto.so \
      $(find $share/timezonesets $share/tsearch_data /usr/lib/locale/C.utf8 -type f) $share/extension/plpgsql.control $(find $share/extension -name "pgcrypto*") /usr/share/zoneinfo/Etc/UTC /usr/share/zoneinfo/UTC; \
    printf 'root:x:0:0::/:/bin/false\ngateway:x:65532:65532::/:/bin/false\n' >/out/etc/passwd; \
    printf 'root:x:0:\ngateway:x:65532:\n' >/out/etc/group; \
    mkdir -p /out/usr/share/ngfw; \
    runuser -u postgres -- $pg/bin/initdb -D /tmp/data -U fastllm -A trust --locale=C.UTF-8 -E UTF8 --wal-segsize=4 >/dev/null; \
    echo 'create database fastllm' | runuser -u postgres -- $pg/bin/postgres --single -D /tmp/data postgres >/dev/null; \
    cp -r /tmp/data /out/usr/share/ngfw/database; chmod -R a+rX /out/usr/share/ngfw/database

FROM scratch AS gateway
COPY --from=build /out /
USER 65532:65532
