VERSION ?= 0.1.0~dev
REDOC = 3.5.0
PLAYWRIGHT = 1.63.0
ARCH ?= $(shell dpkg --print-architecture)

.PHONY: all generate web test e2e operator-image operator-test catalog deb modules docs screenshots clean

all: web test deb

generate:
	go tool oapi-codegen --config internal/api/oapi.yaml api/openapi.yaml
	cd web && npm run generate
	cd dnsproof && go run ./catalog "$$(go list -m -f '{{.Dir}}' github.com/go-acme/lego/v5)" ../internal/dnsproviders/providers.json
	cd operator && go mod tidy && go tool controller-gen object crd paths=./v1alpha1 output:object:dir=v1alpha1 output:crd:stdout | sed 1d > deploy/crd.yaml

web:
	cd web && npm ci && npm test && npm run build

test:
	go vet ./...
	go test ./...
	cd dnsproof && go vet ./... && go test ./...
	cd operator && go vet ./... && go test ./...

# Checks real traffic between network namespaces. Needs root.
e2e:
	CGO_ENABLED=0 go build -o build/ ./cmd/ngfwd ./cmd/ngfw-cni ./cmd/ngfw-apps ./cmd/ngfw-bastion ./cmd/ngfw-portal ./cmd/ngfw-decrypt ./cmd/ngfw-accelerate ./cmd/ngfw-forward ./cmd/ngfw-webfirewall ./cmd/ngfw-ai-gateway ./cmd/ngfw-wifi ./cmd/ngfw-ptp
	gcc -O2 -Wall -Werror -shared -fPIC -o build/large-packets.so packaging/modules/large-packets.c
	packaging/build-mlkem.sh build/ngfw-mlkem.so
	CGO_ENABLED=0 go build -C tailscale -o ../build/ tailscale.com/cmd/tailscaled ./testcontrol
	CGO_ENABLED=0 go build -C cloudflared -o ../build/ github.com/cloudflare/cloudflared/cmd/cloudflared
	CGO_ENABLED=0 go build -C dnsproof -o ../build/ngfw-dnsproof .
	CGO_ENABLED=0 go build -o build/pebble github.com/letsencrypt/pebble/v2/cmd/pebble
	CGO_ENABLED=0 go build -o build/fakemodem ./test/e2e/fakemodem
	python3 test/e2e/run.py --ngfwd build/ngfwd

operator-image:
	docker build -f operator/Dockerfile --build-arg VERSION=$(VERSION) -t ngfw-operator:test .

# The operator in a real cluster, with a real firewall. Needs root and docker.
operator-test: operator-image
	CGO_ENABLED=0 go build -o build/ngfwd ./cmd/ngfwd
	python3 test/operator/run.py --ngfwd build/ngfwd --image ngfw-operator:test

# The app catalogue that the firewall comes with. Run it before a release.
catalog:
	mkdir -p build
	curl -fsSL -o build/catalogue.json https://github.com/azrtydxb/Kuvryn-Guard-Apps/releases/latest/download/catalogue.json
	mv build/catalogue.json internal/catalog/catalogue.json
	go test ./internal/catalog

deb:
	packaging/build-deb.sh $(ARCH) $(VERSION)

# Needs docker.
modules:
	packaging/build-modules.sh $(ARCH) $(VERSION)

# The pictures of the web interface in docs/. Needs Chrome, or another Chromium named in CHROME.
screenshots: web
	go build -o build/ ./cmd/ngfwd ./cmd/kvguard
	npm install --silent --no-save --prefix build/playwright playwright-core@$(PLAYWRIGHT)
	node cmd/ngfw-docs/screenshots.mjs build/ngfwd build/kvguard web/dist

# The website in build/docs. Needs: pip install -r docs/requirements.txt
docs: screenshots
	go run ./cmd/ngfw-docs docs/reference
	cp api/openapi.yaml docs/reference/
	mkdir -p build/redoc && cd build/redoc && npm pack --silent redoc@$(REDOC) && tar xzf redoc-$(REDOC).tgz
	cp build/redoc/package/bundles/redoc.standalone.min.js docs/reference/
	mkdocs build --strict

clean:
	rm -rf build web/dist web/dist-portal
