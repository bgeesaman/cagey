---
title: Supported Agents
type: docs
weight: 2
prev: /guide/getting-started
next: /how-it-works/sandbox-and-network
---

`cagey init` automatically detects which of the five supported CLI coding agents are present on your Mac (either on your `PATH` or via their home config directory) and configures them in place. If you install another supported agent CLI later, `cagey-ui` and `cagey status` will flag it as unprotected so you can enable `cagey` for it in one click (or ignore it).

## Why `cagey` Disables Built-in Agent Sandboxes

macOS does not allow a process already running inside `sandbox-exec` to invoke a nested `sandbox-exec` profile. Because built-in agent sandboxes tend to share one static policy across an entire session (and let the model bypass that sandbox per command when it hits an error), `cagey init` turns off the agent's built-in static sandbox and runs its own `sandbox-exec` profile on every single command through `cagey exec`.

Before modifying any config file, `cagey init` saves a `.cagey.bak` copy next to it so `cagey uninstall` can put your previous setup back the way it was.

## Agent Configuration Details

### Claude Code (`claude`)

Config directory: `~/.claude` (and `~/.claude.json`)

- **`~/.claude/settings.json`**: Sets `sandbox.enabled` to `false`, points `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, and `CURL_CA_BUNDLE` at `~/.config/cagey/public/ca-bundle.pem`, and prepends `cagey hook --harness=claude` to `PreToolUse` and `PostToolUse` (preserving any existing hooks you already have).
- **`~/.claude.json`**: Registers `cagey mcp --harness=claude` under `mcpServers.cagey` so Claude can call the five `request_*` permission tools.
- **`~/.claude/CLAUDE.md`**: Adds a fenced `<!-- cagey:begin --> ... <!-- cagey:end -->` block explaining how to request permissions cleanly when a command hits `403` or `EPERM`.

### OpenAI Codex CLI (`codex`)

Config directory: `~/.codex`

- **`~/.codex/hooks.json`**: Prepends `cagey hook --harness=codex` to `PreToolUse` and `PostToolUse`.
- **`~/.codex/config.toml`**: Sets top-level `sandbox_mode = "danger-full-access"` (so Codex doesn't double-wrap `sandbox-exec` before `cagey exec` runs) and adds a fenced `[mcp_servers.cagey]` block running `cagey mcp --harness=codex`.
- **`~/.codex/AGENTS.md`**: Adds the fenced `cagey` instruction block.

### Google Antigravity CLI (`agy`)

Config directory: `~/.gemini`

- **`~/.gemini/antigravity-cli/settings.json`**: Sets `enableTerminalSandbox` to `false` and allows reading `~/.config/cagey/public/ca-bundle.pem`.
- **`~/.gemini/config/plugins/cagey/`**: Installs a self-contained plugin bundle (`plugin.json`, `hooks.json`, `mcp_config.json`, `rules/AGENTS.md`, and `skills/cagey/SKILL.md`) and enables it in `~/.gemini/config/config.json` if that file exists.

### Pi (`pi`) and Oh My Pi (`omp`)

Config directories: `~/.pi/agent` and `~/.omp/agent`

- **`extensions/cagey.ts`**: Installs a TypeScript extension that hooks `tool_call` events directly, rewrites shell executions through `cagey exec`, blocks direct reads of `.env` and sensitive host directories, and registers the five `request_*` tools natively without needing an external MCP server entry.
- **`AGENTS.md`**: Adds the fenced `cagey` instruction block.

## Approval Prompts: `cagey-ui` vs Terminal

Across all five supported agents (`claude`, `codex`, `agy`, `pi`, and `omp`), permission requests from `cagey`'s `request_*` tools, hardware-key commit-signing banners, and `git push` confirmations appear in the native `cagey-ui` window (and pending `request_*` calls can also be approved from any terminal tab using `cagey pending` and `cagey approve`).

When running `pi` or `omp` interactively, first-time confirmation prompts for unallowlisted third-party tool calls appear inline inside their terminal UI.
