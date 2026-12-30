---
title: CLI Commands
type: docs
weight: 1
prev: /how-it-works/ssh-and-git
next: /reference/configuration
---

Most subcommands accept `--json` when you want machine-readable output for scripts.

## Setup and Lifecycle

```sh
cagey init [--harness agy,claude,codex,omp,pi] [--skip-keychain] [--no-daemon] [--binary <path>] [--json]
cagey uninstall [--harness agy,claude,codex,omp,pi] [--skip-keychain]
cagey daemon [start|stop|restart|status] [--no-ui] [--config <path>]
cagey status [--json]
cagey version [--json]
```

- **`cagey init`**: Initializes `~/.config/cagey`, trusts the local Root CA in your macOS Login Keychain, starts `cagey daemon` (and `cagey-ui`), and configures detected agent CLIs. Pass `--harness` to target specific agents.
- **`cagey uninstall`**: Removes `cagey` hooks/extensions from your agent CLIs, restores `.cagey.bak` config backups, and untrusts the local Root CA from your Login Keychain.
- **`cagey daemon`**: Manages the background proxy and `cagey-ui` supervisor (`start`, `stop`, `restart`, `status`), or runs in the foreground when invoked with no subcommand (used by `brew services start cagey`). Pass `--no-ui` to run headless without launching `cagey-ui`.
- **`cagey status`**: Prints the daemon PID, active proxy mode, listener address, installed agent protection coverage, and active rule counts.
- **`cagey version`**: Prints the installed `cagey` version (`--version` and `-v` are also supported).

## Proxy Modes

```sh
cagey mode                                             # Print the global proxy mode
cagey mode [active|lockdown]                           # Set the global proxy mode
cagey mode --project [dir]                             # Print a project's mode (defaults to cwd)
cagey mode --project [dir] [steady|learning|lockdown]  # Set a project's operating mode
```

**Global modes:**
- **`active` (default)**: Enforces each project's operating mode.
- **`lockdown`**: Blocks all outbound HTTP/HTTPS and SSH traffic and silences approval popups across every session.
- **Bypass (1–120 minutes, GUI-only)**: Available only from `cagey-ui` (never via CLI so an agent or script cannot enable it). Allows and logs unlisted network/SSH traffic until the timer expires, while keeping Seatbelt filesystem boundaries and placeholder-credential checks enforced.

**Per-project modes:**
- **`steady` (default)**: Unlisted outbound hosts immediately return a `403` JSON payload without interrupting you. Agents request access explicitly through `request_network_access` or `request_credential_binding`.
- **`learning`**: Pauses unlisted HTTP/HTTPS and SSH connections and opens an approval prompt directly in `cagey-ui`.
- **`lockdown`**: Blocks all outbound HTTP/HTTPS and SSH traffic and auto-denies permission prompts for that repository (and any subfolders).
- **Bypass (1–120 minutes, GUI-only)**: Temporarily allows and logs unlisted network/SSH traffic for just that repository, then reverts automatically.

## Project Permissions and Global Rules

```sh
cagey trust list [--workspace <dir>|all] [--json]
cagey trust revoke <grant-id> [--workspace <dir>] [--json]
cagey trust reset [--workspace <dir>] [--json]

cagey rules list [--json]
cagey rules add [flags]
cagey rules remove <rule-id>
```

- **`cagey trust`**: Inspects, revokes, or resets the permissions saved for a repository (`--workspace` defaults to the current working directory; `--workspace all` lists every project profile). Revoking or resetting rewrites active `sandbox.sb` files immediately.
- **`cagey rules`**: Manages global baseline network rules in `~/.config/cagey/private/rules.yaml` (useful for permanent machine-wide deny rules).

## Logs, Sessions, and Terminal Approvals

```sh
cagey logs [--timeline] [--session <key|conv>] [--host <host>] [--blocked] [--limit <n>] [--json]
cagey sessions [list|label] [flags]

cagey pending [--json]
cagey approve <request-id> [--scope project|session|once]
cagey deny <request-id>
```

- **`cagey logs`**: Queries recorded network traffic, tool calls, SSH signing events, and security alerts from `~/.config/cagey/private/traffic.db`. Pass `--timeline` for an interleaved chronological stream or `--blocked` to filter down to denied calls and alerts.
- **`cagey sessions`**: Lists attributed sessions across all five supported agents and lets you attach custom human labels to session IDs.
- **`cagey pending` / `approve` / `deny`**: Lets you inspect and approve or reject active permission prompts from another terminal tab instead of clicking in `cagey-ui`.

## Forensic Auditing and Rule Proposals

`cagey` includes a separate read-and-propose MCP mode intended for auditing past agent sessions without giving the auditing session direct write access to your rules:

```sh
cagey mcp --forensics
cagey proposals [list|approve|dismiss] [flags]
```

While regular coding sessions run `cagey mcp` (which only exposes the five `request_*` tools: `request_network_access`, `request_sandbox_mount`, `request_localhost_access`, `request_credential_binding`, and `request_host_command`), `cagey mcp --forensics` exposes ten read-only query and proposal tools:

- `list_sessions`, `get_session_timeline`, `query_tool_calls`, `query_traffic`, `get_request_detail`, `list_blocked`, `trace_credential_hash`, `list_rules`, `list_proposals`, and `propose_rule`.

Any rule addition or removal submitted via `propose_rule` enters a pending queue rather than taking effect on its own. You review, approve, dismiss, or undo proposals in the **Proposals** view of `cagey-ui` or with `cagey proposals`.

## Internal Plumbing Subcommands

You will rarely invoke these directly; `cagey` wires them into agent hooks and environment shims automatically:

- **`cagey exec`** (and **`cagey -c '<cmd>' [-x <token>]`**): Compiles a session's `sandbox.sb` profile, sets proxy and CA environment variables, projects bound placeholder credentials, and runs a command under `/usr/bin/sandbox-exec`.
- **`cagey hook`**: `PreToolUse` / `PostToolUse` JSON handler invoked by Claude Code, Codex CLI, and Antigravity CLI.
- **`cagey ssh-proxy`**: `GIT_SSH_COMMAND` helper that tunnels approved SSH connections through `cagey daemon`.
- **`cagey mcp`**: Stdio MCP server exposing the five `request_*` permission tools to coding sessions.
