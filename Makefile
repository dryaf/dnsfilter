# Check if .env file exists and then export variables from it
ifneq (,$(wildcard ./.env))
    include .env
    export
endif

# Extract User and Host from SSH_HOST (format: user@host) for Ansible
SSH_USER := $(firstword $(subst @, ,$(SSH_HOST)))
SSH_HOSTNAME := $(word 2,$(subst @, ,$(SSH_HOST)))
SETUP_CONFIG := $(DNSFILTER_CONFIG)
export SSH_HOST SSH_PORT SETUP_MODE SETUP_CONFIG CONFIG_SOURCE WG_ADDRESS PROBE JSON RECOVERY_SET

# Default to "no" for WireGuard requirement. Use 'make deploy WG=yes' to enable.
WG ?= no
ifneq ($(filter check preflight deploy deploy-config,$(MAKECMDGOALS)),)
ifeq ($(filter yes no,$(WG)),)
$(error Use WG=yes for WireGuard or WG=no for a standalone deployment)
endif
endif

# Use the private sample only for WireGuard, with an explicit override first.
ifeq ($(WG),yes)
ifneq (,$(wildcard config.local.yml))
DNSFILTER_CONFIG ?= $(CURDIR)/config.local.yml
endif
endif
DNSFILTER_CONFIG ?= $(CURDIR)/config.yml
export DNSFILTER_CONFIG WG_NETWORK PEER

LEFTHOOK_VERSION := v2.2.2
GOVULNCHECK_VERSION := v1.9.0
GOLANGCI_LINT_VERSION := v2.15.0

CONTAINER_ENGINE ?= podman
CONTAINER_IMAGE ?= localhost/dnsfilter:local
CONTAINER_ARCH ?= $(shell go env GOHOSTARCH)

.PHONY: setup doctor recover setup-wg check preflight deps help lint format test test-deploy bench bench-lists build dist verify-dist test-wireguard release-check container-binary container-build logs deploy deploy-config

help:
	@echo "Available commands:"
	@echo "  deps          - Install development dependencies"
	@echo "  lint          - Run linters"
	@echo "  test          - Run tests"
	@echo "  bench         - Measure DNS throughput, latency and concurrent bursts"
	@echo "  bench-lists   - Replace a million-entry list in a temporary SQLite database"
	@echo "  test-deploy   - Test deployment recovery locally (requires Ansible)"
	@echo "  build         - Build binary locally (for verification)"
	@echo "  dist          - Package Linux amd64 and arm64 archives and SHA-256 checksums"
	@echo "  verify-dist   - Reproduce both archives and smoke-test the native package"
	@echo "  test-wireguard - Rehearse a packaged upgrade and rollback over isolated WireGuard"
	@echo "  release-check - Run local release checks, build and verify both targets"
	@echo "  container-build - Build a local Podman/Docker image"
	@echo "  setup         - Guide a WireGuard installation or upgrade"
	@echo "  doctor        - Read gateway health (JSON=yes or PROBE=yes optional)"
	@echo "  recover       - Diagnose and review retained recovery sets over SSH"
	@echo "  setup-wg      - Create config.local.yml (set WG_NETWORK to your peer CIDR)"
	@echo "  check         - Review YAML locally (WG=yes and PEER=10.99.0.2 optional)"
	@echo "  preflight     - Check the candidate on the gateway without activating it"
	@echo "  deploy        - Full deploy (binary + config)"
	@echo "  deploy-config - Fast deploy (config only + reload)"
	@echo "  logs          - Stream remote service logs"

deps:
	go install github.com/evilmartians/lefthook/v2@$(LEFTHOOK_VERSION)
	go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

lint:
	golangci-lint run ./...

format:
	golangci-lint fmt ./...

test:
	go test -race -covermode=atomic -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

bench:
	go test ./lib -run '^$$' -bench '^BenchmarkDNS(Burst)?$$' -cpu=1,4 -benchtime=500ms -count=3 -benchmem

bench-lists:
	go test ./internal/policy -run '^$$' -bench '^BenchmarkReplaceMillion$$' -cpu=4 -benchtime=1x -benchmem

test-deploy:
	python3 tests/deployment_test.py
	python3 tests/operations_test.py

dist:
	python3 tasks/dist.py build

verify-dist:
	python3 tasks/dist.py verify

test-wireguard:
	python3 tasks/dist.py verify --wireguard

release-check:
	go mod verify
	go vet ./...
	$(MAKE) lint
	go test -race -count=1 ./...
	$(MAKE) test-deploy
	$(MAKE) dist
	$(MAKE) verify-dist

# Build the Linux binary (Local Verification)
build:
	cd service && GOOS=linux CGO_ENABLED=0 GOARCH=amd64 go build -a -installsuffix cgo -o dns_filter_linux

# Match the binary-mode build context assembled remotely by dryaf/deploy.
container-binary:
	mkdir -p build/container
	CGO_ENABLED=0 GOOS=linux GOARCH="$(CONTAINER_ARCH)" go build -trimpath -ldflags="-s -w" -o build/container/dns-filter ./service

container-build: container-binary
	cp Containerfile .dockerignore build/container/
	$(CONTAINER_ENGINE) build --platform "linux/$(CONTAINER_ARCH)" -f build/container/Containerfile -t "$(CONTAINER_IMAGE)" build/container

# Stream the service logs
logs:
	@echo "Streaming service logs from $(SSH_HOST)..."
	ssh -p $(SSH_PORT) $(SSH_HOST) "journalctl -f -u dns-filter"

setup doctor recover:
	@python3 tasks/controller.py $@

setup-wg:
	@go run ./cmd/setup-wg

check preflight deploy deploy-config: require-config

.PHONY: require-config
require-config:
	@test -f "$$DNSFILTER_CONFIG" && test -r "$$DNSFILTER_CONFIG" || { echo "Check DNSFILTER_CONFIG. Cannot read '$$DNSFILTER_CONFIG'."; exit 1; }

check:
	@echo "Checking $$DNSFILTER_CONFIG"
	@go run ./service -configFile "$$DNSFILTER_CONFIG" -checkSetup -localDNS $(if $(filter yes,$(WG)),-wg) -peer "$$PEER"

preflight deploy deploy-config: require-host

.PHONY: require-host
require-host:
	@test -n "$(SSH_USER)" && test -n "$(SSH_HOSTNAME)" && test -n "$(SSH_PORT)" || { echo "Set SSH_HOST=user@gateway and SSH_PORT in .env (see .env-sample)."; exit 1; }

preflight:
	@echo "Checking $$DNSFILTER_CONFIG on $(SSH_HOSTNAME)"
	ansible-playbook build_and_deploy.yml -i "$(SSH_HOSTNAME)," -u "$(SSH_USER)" \
		-e "ansible_port=$(SSH_PORT)" -e "wg_required=$(WG)" -e "deployment_preflight_only=true"

# Deploy everything
deploy:
	@echo "Configuration $$DNSFILTER_CONFIG"
	@echo "Deploying to $(SSH_HOSTNAME) with user $(SSH_USER)..."
	ansible-playbook build_and_deploy.yml \
		-i "$(SSH_HOSTNAME)," \
		-u "$(SSH_USER)" \
		-e "ansible_port=$(SSH_PORT)" \
		-e "wg_required=$(WG)"

# Deploy config only (Fast)
deploy-config:
	@echo "Configuration $$DNSFILTER_CONFIG"
	@echo "Updating configuration on $(SSH_HOSTNAME)..."
	ansible-playbook build_and_deploy.yml \
		-i "$(SSH_HOSTNAME)," \
		-u "$(SSH_USER)" \
		-e "ansible_port=$(SSH_PORT)" \
		-e "wg_required=$(WG)" \
		--tags "config,dns"
