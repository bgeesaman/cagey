---
title: Sandbox & Network
type: docs
weight: 1
prev: /guide/supported-agents
next: /how-it-works/credentials
---

Every command an agent runs passes through two layers: a `PreToolUse` hook that rewrites the command and checks file paths, followed by `cagey exec`, which compiles and applies a macOS Seatbelt (`sandbox-exec`) profile for that session.

```mermaid
flowchart LR
  Agent["Agent Tool Call"] --> Hook["cagey hook"]
  Hook -->|"strips bypass flags"| Exec["cagey exec (Seatbelt)"]
  Exec -->|"127.0.0.1:11111"| Proxy["Local HTTPS Proxy"]
  Proxy -->|"if allowed for repo"| Remote["Approved Host"]
```

If `cagey daemon` is down and cannot be verified over its local Unix socket, `cagey exec` exits immediately with code `77` instead of running the command unsandboxed.

## Command Rewriting and Pre-Screening

Before a shell tool call runs, `cagey hook` strips any sandbox-escape flags the model passed (such as `dangerouslyDisableSandbox` or `BypassSandbox`) and rewrites the command to run inside `cagey exec` with session and workspace attribution.

`cagey hook` also checks non-shell file tools (`Read`, `Write`, `Edit`, `read_file`, etc.) so an agent cannot sidestep the shell sandbox by reading `~/.ssh/id_ed25519` or your repo's `.env` file through a built-in file-reading tool.

When an agent calls one of `cagey`'s five `request_*` MCP tools, a pre-screener rejects unsafe requests automatically before bothering you with a popup. Requests for `*` HTTP methods, broad parent folders like `~` or `~/code`, sensitive credential paths, or shell-wrapped host commands (`/bin/sh -c ...`) are denied immediately.

## Filesystem Rules Inside Seatbelt

`cagey` compiles an Apple SBPL profile (`~/.config/cagey/private/convs/<session-id>/sandbox.sb`) for each session:

| Access | Paths |
| --- | --- |
| **Read & write** | Current project workspace, an isolated per-session `TMPDIR` (`/tmp/cagey-<uid>-<session>`), and the session's shim directory. |
| **Read-only** | macOS system binaries and frameworks (`/System`, `/usr`, `/bin`, `/sbin`, `/Library/Developer`), `/opt/homebrew`, `/usr/local`, and `~/.config/cagey/public`. |
| **Not mounted by default** | Neighboring repositories, `~/Downloads`, `~/Desktop`, and user build caches (`~/go`, `~/.cargo`, `~/Library/Caches`, etc.) until you grant a mount for that project. |
| **Blocked inside the workspace** | `.env` and `.env.*` files are denied by Seatbelt even though the rest of the workspace is writable. Template files (`.env.example`, `.env.sample`, `.env.template`) stay readable. |
| **Permanently off-limits** | `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config/gcloud`, `~/.kube`, `~/Library/Keychains`, Chrome and Safari profile/cookie directories, macOS pasteboard access, and `~/.config/cagey/private`. |

Those permanently off-limits paths sit at the bottom of the Seatbelt profile as explicit `deny` rules, so they stay blocked even if you accidentally start an agent directly inside your home directory.

## Outbound Network and `localhost` Ports

Inside Seatbelt, direct external TCP and UDP sockets are denied. Processes can only reach two local endpoints by default:

1. `127.0.0.1:11111` (`cagey`'s local HTTP/HTTPS proxy)
2. The session's filtered `ssh-agent.sock`

`cagey exec` sets `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`, and `REQUESTS_CA_BUNDLE` automatically so standard CLIs and SDKs route through the local proxy without extra setup.

In the default `steady` project mode, any request to a host, HTTP method, or URL path that hasn't been approved for the current project immediately gets a structured JSON `403` response from the proxy without dialing upstream. You can switch an individual project into `learning` mode (to prompt directly on unlisted connections), `lockdown`, or a temporary `bypass` without changing how your other repositories behave, and inspect every tool call, network request, matched rule, and blocked call in `cagey-ui`:

![Timeline view in cagey-ui](/images/ui/timeline-inspector.png)

### Localhost test servers

Because arbitrary `localhost` access is off by default, a sandboxed agent cannot poke at local services running on your Mac. When you run tests that spin up local HTTP listeners (like `go test` or `pytest`), the agent can request a `localhost` grant in one of two modes:

- **`ephemeral-test`**: Allows binding and dialing loopback ports for local test suites.
- **`ports`**: Allows specific loopback port numbers (for example, `[5432, 6379]`).

Even with `ephemeral-test` enabled for a repo, Seatbelt keeps sensitive local control ports blocked, including `:9222` (Chrome remote debugging), `:2375` (unencrypted Docker daemon), and active agent harness control ports.

## Per-Project Permissions

Approved permissions are saved per repository in `~/.config/cagey/private/projects/<slug>-<hash>.yaml` rather than globally across your machine. Approving `api.stripe.com` or `~/.cargo` in one repo does not expose them to an agent working in another repo.

Each project profile tracks six kinds of grants:

1. **Network rules** (host, port, HTTP methods, and URL path glob)
2. **Filesystem mounts and `localhost` test grants**
3. **`.env` file policy** (kept kernel-denied with bound placeholder keys, or explicit per-file read overrides)
4. **Third-party MCP tool allowlist** (`server:tool` entries, which prompt on first use per project)
5. **Credential and SSH bindings** (`gcloud`, `aws`, `gh`, `dotenv`, `command`, `ssh`)
6. **Host commands** (specific binary + argument prefixes allowed to run once or for that workspace when a tool genuinely cannot run inside `sandbox-exec`)

You can view and revoke individual grants from the **Project Trust** tab in `cagey-ui` or via `cagey trust` (temporary **Allow Session** network rules also appear here while active, scoped strictly to that single conversation, and clicking any grant shows its originating tool call and recent matched requests):

![Project permissions view in cagey-ui](/images/ui/project-permissions.png)

Whenever you add, revoke, or reset a grant, `cagey` rewrites that session's `sandbox.sb` file immediately so the change takes effect on the very next command without restarting your agent.
