---
name: make-release
description: >-
  Build, verify, tag, and publish a new cagey release (or deploy a local dev build)
  across bgeesaman/cagey and ../homebrew-tap. Use when the user invokes /make-release,
  asks to cut or push a new cagey version/release, update the Homebrew tap, or deploy
  local cagey + cagey-ui changes.
---

# `cagey` Release & Local Deploy Workflow

Use the repository's release and local-deploy scripts instead of running manual multi-step build, tag, tap, and daemon-restart sequences.

## 1. Local Dev Deploy (Uncommitted / Pre-Release Testing)

When testing local Go or `CageyUI` changes without cutting a release:

1. Run local package tests inside the workspace:
   ```bash
   make lint && go test -race ./internal/...
   ```
2. Build, install to `$(PREFIX)/bin`, and schedule a detached daemon + UI restart in one command via [deploy_local.sh](../../scripts/deploy_local.sh) (`make deploy-local`):
   - `scripts/deploy_local.sh` detaches `cagey daemon restart` by 250ms so it exits `0` cleanly before `SIGTERM` stops the old daemon.

## 2. Cutting a Versioned Release (`vX.Y.Z`)

[release.sh](../../scripts/release.sh) automates the full release across `cagey` and `../homebrew-tap`.

### Steps

1. **Check git state**:
   - Check `git status -sb` and `git describe --tags --abbrev=0` (plus `git -C ../homebrew-tap status -sb`).
   - Either commit feature work on `main` beforehand, or pass `--commit-all` to `scripts/release.sh` to fold uncommitted working-tree changes directly into the `Release vX.Y.Z` commit after `make lint test smoke` passes (do not bump version numbers manually — `scripts/release.sh` bumps both `cmd/cagey/main.go` and `internal/mcpserver/mcpserver.go`).
2. **Confirm version and one-line summary** (if the user didn't specify `X.Y.Z`):
   - Propose the next semver (`patch` for bugfixes/small polish, `minor` for new features) and a short summary line.
3. **Run preflight verification (`--check`, on host for nested Seatbelt `smoke_e2e.sh`)**:
   ```bash
   ./scripts/release.sh --commit-all --check <X.Y.Z>
   ```
   Runs git cleanliness checks, `make lint test`, and `./scripts/smoke_e2e.sh` without mutating files or pushing.
4. **Publish the release and tap update (inside the sandbox, NOT `request_host_command`)**:
   ```bash
   ./scripts/release.sh --commit-all --skip-tests --no-brew --summary "<concise summary>" <X.Y.Z>
   ```
   Running this step inside `cagey`'s sandbox keeps every `git commit`, `git tag`, and `git push` on `cagey`'s filtered `ssh-agent` proxy so `CageyUI`'s native hardware-tap HUD shows for each key touch. *(Omit `--commit-all` if feature commits were already committed beforehand; optional `--notes-file <path>` attaches multi-bullet release notes to both the release commit/tag and the GitHub Release.)*
5. **Upgrade local Homebrew install and restart daemon (on host)**:
   ```bash
   ./scripts/release.sh --brew-only
   ```
   Cleans any unlinked local-dev binaries, runs `brew upgrade bgeesaman/tap/cagey`, and schedules a detached `cagey daemon restart`.

### What `scripts/release.sh` verifies and performs
- Checks `cagey` and `../homebrew-tap` are on clean `main` branches and `vX.Y.Z` does not exist.
- Runs `make lint`, `make test` (`go test -race ./...` + `cagey-ui --self-test`), and `./scripts/smoke_e2e.sh`.
- Updates `cmd/cagey/main.go` and `internal/mcpserver/mcpserver.go`, verifies `./bin/cagey --version`, commits `Release vX.Y.Z: <summary>`, creates annotated tag `vX.Y.Z`, pushes `main` + `vX.Y.Z`, and creates the GitHub Release via `gh`.
- Downloads `https://github.com/bgeesaman/cagey/archive/refs/tags/vX.Y.Z.tar.gz`, computes its `sha256`, updates `../homebrew-tap/Formula/cagey.rb`, commits `cagey X.Y.Z`, and pushes `homebrew-tap`.
- Cleans any unlinked local-dev binaries blocking Homebrew linking, runs `brew upgrade bgeesaman/tap/cagey`, and schedules a detached `cagey daemon restart`.
