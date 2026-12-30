---
title: Files & Configuration
type: docs
weight: 2
prev: /reference/cli
---

By default, all `cagey` state lives under `~/.config/cagey` (overridable via `CAGEY_HOME`).

## Directory Layout

`cagey` splits its directory into a world-readable `public/` folder (containing only the local CA certificates that sandboxed tools need to read) and a `0700` `private/` folder that Seatbelt permanently blocks sandboxed processes from accessing:

```text
~/.config/cagey/
├── public/                          # 0755 (read-only inside Seatbelt)
│   ├── rootCA.pem                   # Local Root CA certificate
│   └── ca-bundle.pem                # System CA bundle + Cagey Local Root CA
└── private/                         # 0700 (blocked inside Seatbelt)
    ├── rootCA-key.pem               # 0600 Root CA private key
    ├── config.yaml                  # 0600 Daemon, approval & logging settings
    ├── credentials.yaml             # 0600 Host credential provider definitions
    ├── rules.yaml                   # 0600 Global baseline network rules
    ├── traffic.db                   # 0600 SQLite audit log (sessions, traffic, alerts)
    ├── admin.sock                   # 0600 CLI/hook IPC socket (verified via LOCAL_PEERCRED)
    ├── ui.sock                      # 0600 cagey-ui IPC socket
    ├── projects/                    # 0700 Per-repository YAML permission profiles
    │   └── <slug>-<sha256_8>.yaml
    └── convs/                       # 0711 Per-session Seatbelt profiles & shims
        └── <session-id>/
            ├── sandbox.sb           # Compiled Apple SBPL profile for this session
            └── public/              # 0700 Only subdir reopened inside this session
                └── ssh-agent.sock   # Filtered OpenSSH agent socket
```

On startup, `cagey` verifies ownership and permission bits across `private/`, refusing to run if sensitive files are symlinks or group/world-accessible.

## `config.yaml`

Created automatically at `~/.config/cagey/private/config.yaml` on first run:

```yaml
port: 11111
address: "127.0.0.1:11111"
default_project_mode: "steady"       # steady | learning | lockdown
ignored_harnesses: []                # Suppress unprotected-agent warnings (e.g. ["codex"])

bypass:
  default_minutes: 5                 # Default GUI bypass duration (1..120 minutes)

approval:
  timeout_seconds: 25                # Seconds before an unanswered L7 HTTP popup auto-denies
  tool_timeout_seconds: 180          # Seconds before an unanswered MCP / git push / host-command popup auto-denies

logging:
  max_body_bytes: 262144             # 256 KB cap for logged text/JSON/XML/form bodies
  max_file_write_preview_kb: 0       # 0 = log file path, size, and SHA-256 only
  retention_days: 7                  # Automatic SQLite pruning window
  redact_headers:
    - Authorization
    - Proxy-Authorization
    - Cookie
    - Set-Cookie
    - X-Api-Key
    - X-Goog-Api-Key
    - X-Amz-Security-Token
  secret_filename_globs:
    - ".env"
    - ".env.*"
    - "*secret*"
    - "*key*"
    - "*.pem"
    - "*.p12"
    - "*credentials*"
```

If your corporate network requires a custom upstream root certificate bundle when `cagey` dials external hosts, set `upstream_ca_file` in `config.yaml` (or `CAGEY_UPSTREAM_CA_FILE` in the daemon's environment).

## Per-Project Profiles (`projects/<slug>-<hash>.yaml`)

Each workspace gets its own YAML file keyed by the folder name and the first 8 hex characters of the canonical path's SHA-256 hash (for example, `myapp-8e21a90c.yaml`).

If you run an agent inside a subdirectory of a repository that already has a profile, `cagey` automatically merges any permissions granted to ancestor workspace directories. Each profile also stores that repository's operating `mode` (`steady`, `learning`, or `lockdown`); subdirectories inherit their nearest parent workspace's mode when unset, and a parent workspace in `lockdown` always takes precedence. You can inspect or edit these grants through `cagey-ui` → **Project Trust**, `cagey trust`, or by editing the YAML directly (`cagey daemon` watches `projects/` and hot-reloads changes automatically).

## Environment Variables

Most users never need to set these; they exist primarily for testing `cagey` in isolation without touching your live `~/.config/cagey` or agent settings:

| Variable | Purpose |
| --- | --- |
| `CAGEY_HOME` | Override `~/.config/cagey` state directory. |
| `CAGEY_UPSTREAM_CA_FILE` | Custom CA bundle used by `cagey daemon` for upstream TLS verification. |
| `CAGEY_SKIP_KEYCHAIN` | Set to `1` in CI/tests to skip macOS Login Keychain changes during `init` and `uninstall`. |
| `CAGEY_AGY_HOME` / `CAGEY_GEMINI_HOME` | Override `~/.gemini` config root for Antigravity CLI. |
| `CAGEY_CLAUDE_HOME` | Override `~/.claude` config root for Claude Code. |
| `CAGEY_CODEX_HOME` | Override `~/.codex` config root for Codex CLI. |
| `CAGEY_OMP_HOME` | Override `~/.omp` config root for Oh My Pi. |
| `CAGEY_PI_HOME` | Override `~/.pi` config root for Pi. |
