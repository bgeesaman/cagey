.PHONY: all build build-go build-ui test test-go test-ui lint install-local smoke docs-preview docs-build docs-screenshots clean

PREFIX ?= $(shell if [ -w /opt/homebrew/bin ]; then echo /opt/homebrew; elif [ -w /usr/local/bin ]; then echo /usr/local; else echo "$(HOME)/.local"; fi)

all: build

build: build-go build-ui

build-go:
	@mkdir -p bin
	go build -o bin/cagey ./cmd/cagey

build-ui:
	@if [ -f macos/CageyUI/Package.swift ]; then \
		mkdir -p bin; \
		swift build --disable-sandbox --package-path macos/CageyUI -c release; \
		cp macos/CageyUI/.build/release/cagey-ui bin/cagey-ui; \
	fi

test: test-go test-ui

test-go:
	go test -race -count=1 ./...

test-ui: build-ui
	./bin/cagey-ui --self-test

lint:
	go vet ./...

install-local: build
	mkdir -p "$(PREFIX)/bin"
	install -m 0755 bin/cagey "$(PREFIX)/bin/cagey"
	@if [ -x bin/cagey-ui ]; then \
		install -m 0755 bin/cagey-ui "$(PREFIX)/bin/cagey-ui"; \
	fi
	@echo "Installed cagey and cagey-ui to $(PREFIX)/bin"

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
