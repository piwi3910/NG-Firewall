VERSION ?= 0.1.0~dev
REDOC = 3.5.0
PLAYWRIGHT = 1.63.0
ARCH ?= $(shell dpkg --print-architecture)

.PHONY: all generate web test e2e spanning-test operator-image operator-test catalog deb modules docs screenshots clean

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
	cd helm && go vet ./... && go test ./...
	cd operator && go vet ./... && go test ./...
	cd ngrok && go vet ./...
	cd pangolin && go vet ./...

# Checks real traffic between network namespaces. Needs root.
e2e:
	CGO_ENABLED=0 go build -o build/ ./cmd/kvguardd ./cmd/ngfw-cni ./cmd/kvguard-apps ./cmd/kvguard-bastion ./cmd/kvguard-portal ./cmd/kvguard-decrypt ./cmd/kvguard-accelerate ./cmd/kvguard-forward ./cmd/kvguard-storage ./cmd/kvguard-webfirewall ./cmd/kvguard-ai-gateway ./cmd/kvguard-wifi ./cmd/kvguard-ptp ./cmd/kvguard-stp
	gcc -O2 -Wall -Werror -shared -fPIC -o build/large-packets.so packaging/modules/large-packets.c
	packaging/build-mlkem.sh build/kvguard-mlkem.so
	CGO_ENABLED=0 go build -C tailscale -o ../build/ tailscale.com/cmd/tailscaled ./testcontrol
	CGO_ENABLED=0 go build -C cloudflared -o ../build/ github.com/cloudflare/cloudflared/cmd/cloudflared
	CGO_ENABLED=0 go build -C pangolin -o ../build/newt github.com/fosrl/newt
	CGO_ENABLED=0 go build -C pangolin -o ../build/pangolin-standin ./standin
	CGO_ENABLED=0 go build -C ngrok -o ../build/kvguard-ngrok .
	CGO_ENABLED=0 go build -C ngrok -o ../build/ngrok-standin ./standin
	packaging/build-zerotier.sh build/zerotier-one
	CONTROLLER=yes packaging/build-zerotier.sh build/zerotier-controller
	CGO_ENABLED=0 go build -C test/headscale -o ../../build/ github.com/juanfont/headscale/cmd/headscale
	CGO_ENABLED=0 go build -C dnsproof -o ../build/kvguard-dnsproof .
	CGO_ENABLED=0 go build -C helm -o ../build/kvguard-helm .
	CGO_ENABLED=0 go build -o build/pebble github.com/letsencrypt/pebble/v2/cmd/pebble
	CGO_ENABLED=0 go build -o build/fakemodem ./test/e2e/fakemodem
	python3 test/e2e/run.py --kvguardd build/kvguardd

# Makes loops around a bridge. Needs root, and no other bridge with a spanning tree.
spanning-test:
	CGO_ENABLED=0 go build -o build/ ./cmd/kvguard-stp
	packaging/build-mstpd.sh build/mstpd
	python3 test/spanning/run.py

operator-image:
	docker build -f operator/Dockerfile --build-arg VERSION=$(VERSION) -t kvguard-operator:test .

# The operator in a real cluster, with a real firewall. Needs root and docker.
operator-test: operator-image
	CGO_ENABLED=0 go build -o build/kvguardd ./cmd/kvguardd
	python3 test/operator/run.py --kvguardd build/kvguardd --image kvguard-operator:test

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
	go build -o build/ ./cmd/kvguardd ./cmd/kvguard
	npm install --silent --no-save --prefix build/playwright playwright-core@$(PLAYWRIGHT)
	node cmd/kvguard-docs/screenshots.mjs build/kvguardd build/kvguard web/dist

# The website in build/docs. Needs: pip install -r docs/requirements.txt
docs: screenshots
	go run ./cmd/kvguard-docs docs/reference
	cp api/openapi.yaml docs/reference/
	mkdir -p build/redoc && cd build/redoc && npm pack --silent redoc@$(REDOC) && tar xzf redoc-$(REDOC).tgz
	cp build/redoc/package/bundles/redoc.standalone.min.js docs/reference/
	mkdocs build --strict

clean:
	rm -rf build web/dist web/dist-portal
