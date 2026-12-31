.PHONY: all build build-go build-ui test test-go test-ui lint install-local deploy-local release-check release smoke docs-preview docs-build docs-screenshots clean

PREFIX ?= $(shell if [ -w /opt/homebrew/bin ]; then echo /opt/homebrew; elif [ -w /usr/local/bin ]; then echo /usr/local; else echo "$(HOME)/.local"; fi)
XCODE_DEV_DIR := /Applications/Xcode.app/Contents/Developer

# Automatically fall back to TMPDIR caches when ~/Library/Caches is read-only (e.g. inside Seatbelt)
# and select Xcode's matching Swift/SDK toolchain when Xcode.app is installed.
ENV_SETUP = \
	if [ -d "$(XCODE_DEV_DIR)" ] && [ -z "$${DEVELOPER_DIR:-}" ]; then export DEVELOPER_DIR="$(XCODE_DEV_DIR)"; fi; \
	if [ ! -w "$(HOME)/Library/Caches" ]; then \
		CACHE_ROOT="$${TMPDIR:-/tmp}/cagey-build-cache"; \
		mkdir -p "$$CACHE_ROOT/go" "$$CACHE_ROOT/clang" "$$CACHE_ROOT/swiftpm"; \
		export GOCACHE="$${GOCACHE:-$$CACHE_ROOT/go}"; \
		export CLANG_MODULE_CACHE_PATH="$${CLANG_MODULE_CACHE_PATH:-$$CACHE_ROOT/clang}"; \
		export SWIFTPM_MODULECACHE_OVERRIDE="$${SWIFTPM_MODULECACHE_OVERRIDE:-$$CACHE_ROOT/swiftpm}"; \
		SWIFT_EXTRA_FLAGS="--scratch-path $$CACHE_ROOT/swift-scratch -Xcc -fmodules-cache-path=$$CACHE_ROOT/clang -Xswiftc -module-cache-path -Xswiftc $$CACHE_ROOT/swiftpm"; \
		SWIFT_OUT_DIR="$$CACHE_ROOT/swift-scratch/release"; \
	else \
		SWIFT_EXTRA_FLAGS=""; \
		SWIFT_OUT_DIR="macos/CageyUI/.build/release"; \
	fi

all: build

build: build-go build-ui

build-go:
	@$(ENV_SETUP); \
	mkdir -p bin; \
	go build -o bin/cagey ./cmd/cagey

build-ui:
	@if [ -f macos/CageyUI/Package.swift ]; then \
		$(ENV_SETUP); \
		mkdir -p bin; \
		swift build --disable-sandbox --package-path macos/CageyUI -c release $$SWIFT_EXTRA_FLAGS; \
		cp "$$SWIFT_OUT_DIR/cagey-ui" bin/cagey-ui; \
	fi

test: test-go test-ui

test-go:
	@$(ENV_SETUP); \
	go test -race -count=1 ./...

test-ui: build-ui
	./bin/cagey-ui --self-test

lint:
	@$(ENV_SETUP); \
	go vet ./...

install-local: build
	mkdir -p "$(PREFIX)/bin"
	install -m 0755 bin/cagey "$(PREFIX)/bin/cagey"
	@if [ -x bin/cagey-ui ]; then \
		install -m 0755 bin/cagey-ui "$(PREFIX)/bin/cagey-ui"; \
	fi
	@echo "Installed cagey and cagey-ui to $(PREFIX)/bin"

deploy-local:
	./scripts/deploy_local.sh

release-check:
	@if [ -z "$(VERSION)" ]; then echo "Usage: make release-check VERSION=X.Y.Z" >&2; exit 2; fi
	./scripts/release.sh --check "$(VERSION)"

release:
	@if [ -z "$(VERSION)" ]; then echo "Usage: make release VERSION=X.Y.Z [SUMMARY='...']" >&2; exit 2; fi
	./scripts/release.sh $(if $(SUMMARY),--summary "$(SUMMARY)",) $(RELEASE_ARGS) "$(VERSION)"

smoke: build
	./scripts/smoke_e2e.sh

docs-preview:
	hugo server -s docs -D --disableFastRender

docs-build:
	hugo -s docs --gc --minify

docs-screenshots: build-ui
	./bin/cagey-ui --render-docs-screenshots docs/static/images/ui

clean:
	rm -rf bin macos/CageyUI/.build docs/public docs/resources
