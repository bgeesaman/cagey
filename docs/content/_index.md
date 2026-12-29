---
linkTitle: Overview
type: docs
toc: true
next: /guide/getting-started
cascade:
  type: docs
---

<div class="cagey-hero-logo" style="margin: 1rem 0 2rem; max-width: 440px;">

![cagey — Put the sand back in the sandbox](/images/cagey-logo.png)
![cagey — Put the sand back in the sandbox](/images/cagey-logo-dark.png)

</div>
<style>
  .cagey-hero-logo p { margin: 0; }
  .cagey-hero-logo img { width: 100%; height: auto; }
  .cagey-hero-logo img[src$="cagey-logo-dark.png"] { display: none; }
  html.dark .cagey-hero-logo img[src$="cagey-logo.png"] { display: none; }
  html.dark .cagey-hero-logo img[src$="cagey-logo-dark.png"] { display: block; }
</style>

Most popular CLI coding agents implement sandboxing in a way that can allow (and sometimes encourage!) commands to run outside the sandbox during a normal coding session, and they also take a casual view on allowing models to handle credentials and access external sites with them in hand. While this optimizes for a streamlined coding experience, it's a non-starter for folks wanting to leverage the benefits of running local CLI agents while keeping control over their system.

`cagey` sits between your coding agent and macOS so you can run terminal agents without giving them the keys to your laptop.

## What Changes When `cagey` Is Running

When an agent tries to run a shell command or read files, `cagey` intercepts the tool call before it executes and enforces four boundaries:

1. **No opting out of the sandbox mid-session.** Agent hooks rewrite every shell command through `cagey exec` and strip sandbox-escape flags (`dangerouslyDisableSandbox`, `BypassSandbox`) before the command runs. Each command executes inside an Apple Seatbelt (`sandbox-exec`) profile scoped to your current repository and an isolated temporary directory.
2. **Sensitive directories stay off-limits.** Your `~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.kube`, `~/.gnupg`, macOS Keychains, browser profiles, and project `.env` files are blocked at the kernel level. Neighboring repositories and build caches outside the current workspace are hidden until you explicitly mount a directory for that project.
3. **Outbound traffic is off until you allow a host.** Direct external TCP and UDP connections are blocked inside Seatbelt. Commands can only talk to `cagey`'s local proxy on `127.0.0.1:11111`, which returns an immediate `403` for any host, HTTP method, or path you haven't approved for that repository.
4. **Real credentials stay outside the sandbox.** Instead of exposing real cloud tokens or `.env` secrets inside the agent's process environment, `cagey` gives the sandbox a placeholder token and swaps the real secret in over TLS inside the local proxy, only when talking to the hosts pinned to that credential.

## How Daily Work Feels

Starting a new repository begins with zero external network access and no extra filesystem mounts. When an agent hits a blocked host (say, `proxy.golang.org` or `api.github.com`) or needs a local compiler cache like `~/Library/Caches/go-build`, it asks for that specific permission through `cagey`'s built-in MCP tools.

You get a small native prompt in `cagey-ui` (or inline in your terminal for TUI agents) showing the exact host, HTTP methods, or directory path and why the agent wants it. Once you approve it for the project, `cagey` saves it to that repo's profile and updates the Seatbelt policy immediately for the next command. You approve a project's normal dependencies once and get back to work.

Git pushes are the exception by design: even after `github.com` is allowed for fetching, every `git push` still stops and asks you to confirm.

## Where to Start

- **[Getting Started](/guide/getting-started/)**: Install `cagey` on macOS, run `cagey init`, and see how your first approval prompt works.
- **[Supported Agents](/guide/supported-agents/)**: Check what `cagey` configures for Claude Code, Codex CLI, Antigravity CLI, Pi, and Oh My Pi.
- **[Sandbox & Network](/how-it-works/sandbox-and-network/)**: See what Seatbelt allows and blocks on disk, on `localhost`, and over HTTPS.
- **[Credentials & `.env` Files](/how-it-works/credentials/)**: Keep `gcloud`, `aws`, `gh`, and `.env` secrets out of the agent environment.
