VERSION ?= 0.1.0~dev
ARCH ?= $(shell dpkg --print-architecture)

.PHONY: all generate web test e2e deb modules clean

all: web test deb

generate:
	go tool oapi-codegen --config internal/api/oapi.yaml api/openapi.yaml
	cd web && npm run generate

web:
	cd web && npm ci && npm run build

test:
	go vet ./...
	go test ./...

# Checks real traffic between network namespaces. Needs root.
e2e:
	CGO_ENABLED=0 go build -o build/ngfwd ./cmd/ngfwd
	CGO_ENABLED=0 go build -o build/pebble github.com/letsencrypt/pebble/v2/cmd/pebble
	python3 test/e2e/run.py --ngfwd build/ngfwd

deb:
	packaging/build-deb.sh $(ARCH) $(VERSION)

# Needs docker.
modules:
	packaging/build-modules.sh $(ARCH) $(VERSION)

clean:
	rm -rf build web/dist
