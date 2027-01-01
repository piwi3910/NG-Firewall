# The AI gateway: Fast LLM Proxy, with PostgreSQL from Debian, in one image. The
# proxy is compiled on Debian from the commit below.
FROM scratch AS source
ADD https://github.com/azrtydxb/Fastllm-proxy.git#7035139bffc33ac30498c9ae4d5cc6ddbdd394bb /

FROM node:26-trixie-slim AS web
COPY --from=source web /web
WORKDIR /web
RUN npm ci && npm run build

FROM rust:1.97-trixie AS proxy
WORKDIR /src
COPY --from=source / ./
COPY --from=web /web/dist web/dist
RUN cargo build --locked --release --features control,classifier \
 && install -Ds target/release/fastllm-proxy /out/fastllm-proxy && cp LICENSE /out/

# The model that tells kinds of questions apart, for prompt classes: a table of
# word vectors, which needs no graphics card.
FROM debian:trixie AS model
ADD --checksum=sha256:ca6159081a6e96cebe4ad878e5e8437bfccc761e8db16223370149cd2faa6c0b https://huggingface.co/minishlab/potion-code-16M/resolve/main/model.safetensors /out/
ADD --checksum=sha256:8e84217af15e70e8127c855435fc3d8a4cd91d7bbe686f72e75f188118ec78ae https://huggingface.co/minishlab/potion-code-16M/resolve/main/tokenizer.json /out/
ADD --checksum=sha256:edf07552b5d768d556ded176d19f3a34f25360548de3a246d226ce8e28647914 https://huggingface.co/minishlab/potion-code-16M/resolve/main/config.json /out/
RUN printf 'potion-code-16M by Minishlab, https://huggingface.co/minishlab/potion-code-16M\nLicense: MIT\n' >/out/copyright && chmod -R a+rX /out

# Building this takes long, so build-modules.sh keeps the result.
FROM scratch AS fastllm
COPY --from=proxy /out /
COPY --from=model /out /classifier

FROM golang:1.27-trixie AS database
COPY dnsfilter/main.go /src/main.go
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /database /src/main.go

FROM debian:trixie AS build
COPY distroless /usr/local/bin/
RUN apt-get update -q && apt-get install -y -q --no-install-recommends ca-certificates postgresql-17 tzdata
COPY --from=database /database /usr/lib/kvguard/database
COPY --from=fastllm fastllm-proxy /usr/bin/
COPY --from=fastllm classifier /classifier
COPY --from=fastllm LICENSE /usr/share/doc/fastllm-proxy/copyright
# The files of its own database are in English and need no other time zones.
RUN set -e; pg=/usr/lib/postgresql/17; share=/usr/share/postgresql/17; own="/usr/bin/fastllm-proxy /usr/lib/kvguard/database /usr/share/doc/fastllm-proxy/copyright /etc/ssl/certs/ca-certificates.crt"; \
    chmod 755 /usr/bin/fastllm-proxy; \
    OWN="$own" distroless /out $own $pg/bin/postgres $pg/bin/pg_isready $pg/lib/plpgsql.so $pg/lib/pgcrypto.so \
      $(find $share/timezonesets $share/tsearch_data /usr/lib/locale/C.utf8 -type f) $share/extension/plpgsql.control $(find $share/extension -name "pgcrypto*") /usr/share/zoneinfo/Etc/UTC /usr/share/zoneinfo/UTC; \
    printf 'root:x:0:0::/:/bin/false\ngateway:x:65532:65532::/:/bin/false\n' >/out/etc/passwd; \
    printf 'root:x:0:\ngateway:x:65532:\n' >/out/etc/group; \
    mkdir -p /out/usr/share/kvguard; \
    runuser -u postgres -- $pg/bin/initdb -D /tmp/data -U fastllm -A trust --locale=C.UTF-8 -E UTF8 --wal-segsize=4 >/dev/null; \
    echo 'create database fastllm' | runuser -u postgres -- $pg/bin/postgres --single -D /tmp/data postgres >/dev/null; \
    cp -r /classifier /out/usr/share/kvguard/classifier; chmod -R a+rX /out/usr/share/kvguard/classifier; \
    cp -r /tmp/data /out/usr/share/kvguard/database; chmod -R a+rX /out/usr/share/kvguard/database

FROM scratch AS gateway
COPY --from=build /out /
USER 65532:65532
