SHELL := /bin/sh
.DEFAULT_GOAL := help

CACHE = $(if $(filter /%,$(firstword $(XDG_CACHE_HOME))),$(XDG_CACHE_HOME),$(HOME)/.cache)/baomem
OS := $(shell uname -s | tr A-Z a-z)
ARCH := $(shell uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')

GOLANGCI_VERSION := 2.15.0
# The pinned linter lives in a per-user, per-platform cache; make tools
# installs it there. Setting GOLANGCI_LINT uses that binary instead (it must
# be the pinned version).
GOLANGCI_CACHE = $(CACHE)/golangci-lint-v$(GOLANGCI_VERSION)-$(OS)-$(ARCH)
GOLANGCI_LINT ?= $(GOLANGCI_CACHE)/golangci-lint
# Built in a private directory and renamed into place, so concurrent runs never
# use a half-written binary.
GOLANGCI_INSTALL = mkdir -p "$(GOLANGCI_CACHE)" && tmp="$$(mktemp -d "$(GOLANGCI_CACHE)/install.XXXXXX")" && \
	{ GOBIN="$$tmp" GOFLAGS= GOOS= GOARCH= go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v$(GOLANGCI_VERSION) && \
	mv -f "$$tmp/golangci-lint" "$(GOLANGCI_CACHE)/golangci-lint"; status=$$?; rm -rf "$$tmp"; test $$status -eq 0; }

# The OpenBao release the contract runs against, fetched from its GitHub
# release and checked against these digests (the release's checksums.txt).
BAO_VERSION := 2.7.3
BAO_SHA256_linux_amd64 := 131df9a21cf3dd2dff47107110b369c9974cbdaa482bcbc723b81b3403c68ecd
BAO_SHA256_linux_arm64 := b505b07af4206fdf0e81b747fcb7e9e63f2c2b05e26ead973cce62d0ed07d0e0
BAO_SHA256_darwin_amd64 := fff61d45dd5ca7bbae8668fc07e9d6c7a6662e94e5cdf729b798a8cfcb3a8196
BAO_SHA256_darwin_arm64 := 1189f85499b36c0134e8e6bf0bffe71dfe1b085ab5d223324a5bccc2a59d62f7
BAO_ARCHIVE := openbao_$(BAO_VERSION)_$(OS)_$(ARCH).tar.gz
BAO_DIR = $(CACHE)/bao-v$(BAO_VERSION)-$(OS)-$(ARCH)
BAO ?= $(BAO_DIR)/bao

# Test and build scratch stays out of a shared /tmp; with-test-lock's private
# TMPDIR wins. Go refuses a TMPDIR that does not exist, so it is made first.
export TMPDIR := $(if $(TMPDIR),$(TMPDIR),$(CACHE)/tmp)
$(shell mkdir -p "$(TMPDIR)")
# A go.work outside the tree never changes the code under test.
export GOWORK := off

.PHONY: help tools bao need-golangci-lint fmt fmt-check lint test race fast contract gate
help:
	@printf '%s\n' \
	  'make tools      Install the pinned golangci-lint v2 into the per-user cache' \
	  'make bao        Fetch and verify the pinned OpenBao release the contract runs against' \
	  'make fmt        Apply gofumpt, goimports and golines' \
	  'make fmt-check  Check formatting without rewriting' \
	  'make lint       Strict lint, the real-OpenBao harness included' \
	  'make test       The contract against baomem, and unit tests' \
	  'make race       make test under the race detector' \
	  'make fast       fmt-check, lint and test: the gate before every push' \
	  'make contract   The contract against a real bao server -dev (no Docker, no network once fetched)' \
	  'make gate       fast, race and contract: the merge evidence'
tools:
	@$(GOLANGCI_INSTALL)
need-golangci-lint:
	@pinned() { case "$$("$(GOLANGCI_LINT)" version 2>/dev/null)" in *"version $(GOLANGCI_VERSION) "*) ;; *) return 1 ;; esac; }; \
	pinned && exit 0; \
	if [ "$(origin GOLANGCI_LINT)" = file ]; then $(GOLANGCI_INSTALL) && pinned && exit 0; fi; \
	printf 'Pinned golangci-lint v$(GOLANGCI_VERSION) is required at %s; unset GOLANGCI_LINT to install it with make tools.\n' "$(GOLANGCI_LINT)" >&2; exit 1
bao:
	@test -x "$(BAO)" && exit 0; \
	want="$(BAO_SHA256_$(OS)_$(ARCH))"; \
	test -n "$$want" || { printf 'No pinned OpenBao digest for %s/%s.\n' "$(OS)" "$(ARCH)" >&2; exit 1; }; \
	mkdir -p "$(BAO_DIR)" && tmp="$$(mktemp -d "$(BAO_DIR)/fetch.XXXXXX")" && \
	{ curl -fsSL -o "$$tmp/$(BAO_ARCHIVE)" "https://github.com/openbao/openbao/releases/download/v$(BAO_VERSION)/$(BAO_ARCHIVE)" && \
	  got="$$(shasum -a 256 "$$tmp/$(BAO_ARCHIVE)" | cut -d' ' -f1)" && \
	  { test "$$got" = "$$want" || { printf 'OpenBao archive digest %s, want %s.\n' "$$got" "$$want" >&2; false; }; } && \
	  tar -xzf "$$tmp/$(BAO_ARCHIVE)" -C "$$tmp" bao && mv -f "$$tmp/bao" "$(BAO)"; status=$$?; rm -rf "$$tmp"; test $$status -eq 0; }
fmt: need-golangci-lint
	"$(GOLANGCI_LINT)" fmt ./...
fmt-check: need-golangci-lint
	@output="$$("$(GOLANGCI_LINT)" fmt --diff ./...)"; status=$$?; \
	  test $$status -eq 0 || { printf '%s\n' "$$output"; exit $$status; }; \
	  test -z "$$output" || { printf '%s\n' "$$output"; exit 1; }
lint: need-golangci-lint
	"$(GOLANGCI_LINT)" run --allow-parallel-runners ./...
test:
	go test -count=1 ./...
race:
	go test -race -count=1 ./...
fast: fmt-check lint test
contract: bao
	BAOMEM_BAO="$(BAO)" go test -tags contract -count=1 ./contract/
gate: fast race contract
